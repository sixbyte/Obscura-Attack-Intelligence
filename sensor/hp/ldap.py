"""LDAP / LDAPS honeypot (TCP only).

* Bind: simple binds (cleartext DN + password) are recorded; NTLM via SASL
  GSS-SPNEGO / NTLM or Microsoft "Sicily" is challenged and the Net-NTLM
  response captured, then refused.  Anonymous / simple binds are accepted
  or refused according to LDAP_BIND_MODE.
* Search: base DN, scope, decoded filter and requested attributes are
  logged.  A plausible RootDSE is returned; every other search returns no
  entries.  There is no directory behind it.
* Add / modify / delete / modDN / compare / extended operations are logged
  and refused.
* CLDAP (UDP) is deliberately NOT implemented (reflection/amplification).

The BER decoder is strictly bounded (frame size, nesting depth, node count).
"""
from __future__ import annotations

import asyncio
import time
import uuid

from .eventlog import EventLog, ConnLimiter, Quarantine, b64_preview
from .ntlm import Identity, NTLMState, inspect_token, spnego_resp

MAX_MSG = 128 * 1024
MAX_MSGS = 2000
MAX_DEPTH = 24
MAX_NODES = 600

SCOPES = {0: "base", 1: "one", 2: "sub"}
RESULT_SUCCESS, RESULT_PROTOCOL, RESULT_SASL_IN_PROGRESS = 0, 2, 14
RESULT_INVALID_CREDS, RESULT_INSUFFICIENT, RESULT_UNAVAILABLE, RESULT_UNWILLING = 49, 50, 52, 53
EXT_NAMES = {"1.3.6.1.4.1.1466.20037": "StartTLS", "1.3.6.1.4.1.4203.1.11.3": "WhoAmI",
             "1.3.6.1.4.1.4203.1.11.1": "PasswordModify", "1.3.6.1.4.1.1466.101.119.1": "Refresh"}
OPS = {0x60: "bind", 0x42: "unbind", 0x63: "search", 0x66: "modify", 0x68: "add", 0x4A: "delete",
       0x6C: "moddn", 0x6E: "compare", 0x50: "abandon", 0x77: "extended"}
RESP_TAG = {0x66: 0x67, 0x68: 0x69, 0x4A: 0x6B, 0x6C: 0x6D, 0x6E: 0x6F}


class BERError(ValueError):
    pass


# ------------------------------------------------------------------ BER
def read_tlv(buf: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end)."""
    if pos + 2 > end:
        raise BERError("short")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise BERError("multi-byte tag")
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            raise BERError("bad length")
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + ln > end:
        raise BERError("overrun")
    return tag, pos, pos + ln


def children(buf: bytes, start: int, end: int, limit: int = 256) -> list[tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end and len(out) < limit:
        t, s, e = read_tlv(buf, pos, end)
        out.append((t, s, e))
        pos = e
    return out


def as_int(buf: bytes, s: int, e: int) -> int:
    if e - s > 8:
        raise BERError("int too long")
    return int.from_bytes(buf[s:e], "big", signed=True) if e > s else 0


def as_str(buf: bytes, s: int, e: int, limit: int = 4096) -> str:
    return buf[s:min(e, s + limit)].decode("utf-8", "backslashreplace")


def _esc(v: str) -> str:
    return "".join("\\%02x" % ord(c) if c in "*()\\\x00" else c for c in v)


def decode_filter(buf: bytes, s: int, e: int, tag: int, depth: int = 0, budget: list | None = None) -> str:
    budget = budget if budget is not None else [MAX_NODES]
    budget[0] -= 1
    if depth > MAX_DEPTH or budget[0] < 0:
        return "…"
    if tag in (0xA0, 0xA1):
        op = "&" if tag == 0xA0 else "|"
        return "(" + op + "".join(decode_filter(buf, cs, ce, ct, depth + 1, budget)
                                  for ct, cs, ce in children(buf, s, e, 128)) + ")"
    if tag == 0xA2:
        ch = children(buf, s, e, 1)
        return "(!" + (decode_filter(buf, ch[0][1], ch[0][2], ch[0][0], depth + 1, budget) if ch else "") + ")"
    if tag in (0xA3, 0xA5, 0xA6, 0xA8):
        ch = children(buf, s, e, 2)
        if len(ch) < 2:
            return "(?)"
        op = {0xA3: "=", 0xA5: ">=", 0xA6: "<=", 0xA8: "~="}[tag]
        val = buf[ch[1][1]:ch[1][2]]
        try:
            vs = _esc(val.decode("utf-8"))
        except UnicodeDecodeError:
            vs = "".join("\\%02x" % b for b in val[:256])
        return f"({as_str(buf, ch[0][1], ch[0][2], 256)}{op}{vs[:1024]})"
    if tag == 0x87:
        return f"({as_str(buf, s, e, 256)}=*)"
    if tag == 0xA4:
        ch = children(buf, s, e, 2)
        if len(ch) < 2:
            return "(?)"
        parts = {0x80: [], 0x81: [], 0x82: []}
        for t, ss, ee in children(buf, ch[1][1], ch[1][2], 32):
            parts.setdefault(t, []).append(_esc(as_str(buf, ss, ee, 512)))
        init = parts[0x80][0] if parts[0x80] else ""
        fin = parts[0x82][0] if parts[0x82] else ""
        mid = "*".join(parts[0x81])
        return f"({as_str(buf, ch[0][1], ch[0][2], 256)}={init}*{mid + '*' if mid else ''}{fin})"
    if tag == 0xA9:
        items = {t: as_str(buf, ss, ee, 512) for t, ss, ee in children(buf, s, e, 8)}
        return f"({items.get(0x82, '')}:{items.get(0x81, '')}:={_esc(items.get(0x83, ''))})"
    return f"(?tag=0x{tag:02x})"


# -------------------------------------------------------------- encoding
def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, v: bytes) -> bytes:
    return bytes([tag]) + _len(len(v)) + v


def ber_int(tag: int, n: int) -> bytes:
    return tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def octets(v: str | bytes, tag: int = 0x04) -> bytes:
    return tlv(tag, v.encode("utf-8") if isinstance(v, str) else v)


def ldap_msg(mid: int, op: bytes) -> bytes:
    return tlv(0x30, ber_int(0x02, mid) + op)


def result(tag: int, code: int, matched: str | bytes = "", diag: str = "", extra: bytes = b"") -> bytes:
    return tlv(tag, ber_int(0x0A, code) + octets(matched) + octets(diag) + extra)


def entry(dn: str, attrs: dict[str, list[str]]) -> bytes:
    a = b"".join(tlv(0x30, octets(k) + tlv(0x31, b"".join(octets(x) for x in v))) for k, v in attrs.items())
    return tlv(0x64, octets(dn) + tlv(0x30, a))


class LDAPHoneypot:
    def __init__(self, cfg, log: EventLog, limiter: ConnLimiter, quarantine: Quarantine, ident: Identity,
                 port: int, tls_port: int, ssl_ctx, bind_mode: str, timeout: int) -> None:
        self.cfg, self.log, self.limiter, self.quarantine = cfg, log, limiter, quarantine
        self.ident, self.port, self.tls_port, self.ssl_ctx = ident, port, tls_port, ssl_ctx
        self.bind_mode, self.timeout = bind_mode, timeout
        dc = ",".join(f"DC={p}" for p in ident.dns_domain.split(".") if p)
        self.base_dn = dc
        self.rootdse = {
            "currentTime": [time.strftime("%Y%m%d%H%M%S.0Z", time.gmtime())],
            "subschemaSubentry": [f"CN=Aggregate,CN=Schema,CN=Configuration,{dc}"],
            "dsServiceName": [f"CN=NTDS Settings,CN={ident.hostname},CN=Servers,CN=Default-First-Site-Name,"
                              f"CN=Sites,CN=Configuration,{dc}"],
            "namingContexts": [dc, f"CN=Configuration,{dc}", f"CN=Schema,CN=Configuration,{dc}",
                               f"DC=DomainDnsZones,{dc}", f"DC=ForestDnsZones,{dc}"],
            "defaultNamingContext": [dc],
            "rootDomainNamingContext": [dc],
            "configurationNamingContext": [f"CN=Configuration,{dc}"],
            "schemaNamingContext": [f"CN=Schema,CN=Configuration,{dc}"],
            "supportedLDAPVersion": ["3", "2"],
            "supportedSASLMechanisms": ["GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"],
            "dnsHostName": [ident.fqdn],
            "ldapServiceName": [f"{ident.dns_domain}:{ident.hostname.lower()}$@{ident.dns_domain.upper()}"],
            "serverName": [f"CN={ident.hostname},CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,{dc}"],
            "supportedCapabilities": ["1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670", "1.2.840.113556.1.4.1791"],
            "isSynchronized": ["TRUE"], "isGlobalCatalogReady": ["TRUE"],
            "domainFunctionality": ["7"], "forestFunctionality": ["7"], "domainControllerFunctionality": ["7"],
        }

    async def start(self) -> list:
        servers = []
        if self.port:
            servers.append(await asyncio.start_server(lambda r, w: self._handle(r, w, "ldap"), host="0.0.0.0",
                                                      port=self.port, limit=MAX_MSG + 16))
        if self.tls_port and self.ssl_ctx is not None:
            servers.append(await asyncio.start_server(lambda r, w: self._handle(r, w, "ldaps"), host="0.0.0.0",
                                                      port=self.tls_port, ssl=self.ssl_ctx, ssl_handshake_timeout=10,
                                                      limit=MAX_MSG + 16))
        return servers

    async def _handle(self, reader, writer, variant: str) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        sock = writer.get_extra_info("sockname") or ("?", 0)
        ip = str(peer[0])
        if not self.limiter.acquire(ip):
            writer.close()
            return
        base = {"src_ip": ip, "src_port": int(peer[1]), "dst_port": int(sock[1]), "session": uuid.uuid4().hex[:16],
                "tls": variant == "ldaps"}
        conn = _Conn(self, writer, base)
        self.log.emit("ldap", "connect", **base)
        t0 = time.monotonic()
        try:
            await asyncio.wait_for(conn.run(reader), self.timeout)
        except asyncio.TimeoutError:
            pass
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:
            self.log.emit("ldap", "error", error=type(exc).__name__, **base)
        finally:
            self.limiter.release(ip)
            self.log.emit("ldap", "disconnect", duration=round(time.monotonic() - t0, 3), messages=conn.n, **base)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 3)
            except Exception:
                pass


class _Conn:
    def __init__(self, hp: LDAPHoneypot, writer, base: dict) -> None:
        self.hp, self.w, self.base = hp, writer, base
        self.ntlm = NTLMState(hp.ident)
        self.n = 0
        self.bound_as = None

    def emit(self, event: str, **kw) -> None:
        self.hp.log.emit("ldap", event, **self.base, **kw)

    async def _read_msg(self, reader) -> bytes:
        head = await asyncio.wait_for(reader.readexactly(2), 120)
        if head[0] != 0x30:
            rest = await asyncio.wait_for(reader.read(2048), 5)
            raise BERError(b64_preview(head + rest, 2048))
        ln = head[1]
        extra = b""
        if ln & 0x80:
            n = ln & 0x7F
            if n == 0 or n > 4:
                raise BERError("bad length")
            extra = await reader.readexactly(n)
            ln = int.from_bytes(extra, "big")
        if ln > MAX_MSG:
            raise OverflowError(ln)
        return head + extra + await asyncio.wait_for(reader.readexactly(ln), 60)

    async def run(self, reader) -> None:
        while self.n < MAX_MSGS:
            try:
                msg = await self._read_msg(reader)
            except BERError as exc:
                self.emit("raw", raw_b64=str(exc)[:4096])
                return
            except OverflowError as exc:
                self.emit("oversized", size=exc.args[0])
                return
            self.n += 1
            try:
                out, close = self.handle(msg)
            except BERError as exc:
                self.emit("malformed", error=str(exc)[:100], raw_b64=b64_preview(msg, 2048))
                return
            if out:
                self.w.write(out)
                await self.w.drain()
            if close:
                return

    def handle(self, msg: bytes) -> tuple[bytes, bool]:
        _, s, e = read_tlv(msg, 0, len(msg))
        parts = children(msg, s, e, 3)
        if len(parts) < 2 or parts[0][0] != 0x02:
            raise BERError("bad envelope")
        mid = as_int(msg, parts[0][1], parts[0][2])
        tag, os_, oe = parts[1]
        controls = []
        if len(parts) > 2 and parts[2][0] == 0xA0:
            for _, cs, ce in children(msg, parts[2][1], parts[2][2], 32):
                cc = children(msg, cs, ce, 3)
                if cc:
                    controls.append(as_str(msg, cc[0][1], cc[0][2], 128))
        extra = {"msg_id": mid}
        if controls:
            extra["controls"] = controls
        if tag == 0x60:
            return self.bind(msg, os_, oe, mid, extra), False
        if tag == 0x63:
            return self.search(msg, os_, oe, mid, extra), False
        if tag == 0x42:
            self.emit("unbind", **extra)
            return b"", True
        if tag == 0x50:
            self.emit("abandon", **extra)
            return b"", False
        if tag == 0x77:
            items = {t: (ss, ee) for t, ss, ee in children(msg, os_, oe, 4)}
            oid = as_str(msg, *items[0x80], 128) if 0x80 in items else ""
            val = msg[items[0x81][0]:items[0x81][1]] if 0x81 in items else b""
            self.emit("extended", oid=oid, name=EXT_NAMES.get(oid, ""), value_b64=b64_preview(val, 1024), **extra)
            code = RESULT_UNAVAILABLE if oid == "1.3.6.1.4.1.1466.20037" else RESULT_PROTOCOL
            return ldap_msg(mid, result(0x78, code, "", "00000057: unsupported extended operation")), False
        if tag in RESP_TAG:
            self.write_op(msg, tag, os_, oe, extra)
            return ldap_msg(mid, result(RESP_TAG[tag], RESULT_INSUFFICIENT, "",
                                        "00002098: SecErr: DSID-03150F94, problem 4003 (INSUFF_ACCESS_RIGHTS), data 0")), False
        self.emit("unknown_op", op_tag=f"0x{tag:02x}", raw_b64=b64_preview(msg, 1024), **extra)
        return ldap_msg(mid, result(0x78, RESULT_PROTOCOL, "", "unsupported operation")), False

    # ------------------------------------------------------------- bind
    def bind(self, msg: bytes, s: int, e: int, mid: int, extra: dict) -> bytes:
        ch = children(msg, s, e, 3)
        if len(ch) < 3:
            raise BERError("bad bind")
        version = as_int(msg, ch[0][1], ch[0][2])
        name = as_str(msg, ch[1][1], ch[1][2], 1024)
        atag, as_, ae = ch[2]

        def resp(code: int, matched: bytes | str = "", diag: str = "", sasl: bytes = b"") -> bytes:
            return ldap_msg(mid, result(0x61, code, matched, diag, tlv(0x87, sasl) if sasl else b""))

        bad = "80090308: LdapErr: DSID-0C090569, comment: AcceptSecurityContext error, data 52e, v4563"
        if atag == 0x80:  # simple
            pw = msg[as_:ae].decode("utf-8", "backslashreplace")[:1024]
            anonymous = not name and not pw
            ok = self.hp.bind_mode == "any" or (self.hp.bind_mode == "anonymous" and anonymous)
            self.emit("bind", method="simple", version=version, dn=name, password=pw, anonymous=anonymous,
                      success=ok, **extra)
            if ok:
                self.bound_as = name or "(anonymous)"
                return resp(RESULT_SUCCESS)
            return resp(RESULT_INVALID_CREDS, "", bad)
        if atag in (0x89, 0x8A, 0x8B):  # Microsoft Sicily [9] discovery / [10] negotiate / [11] response (ldap3 NTLM)
            if atag == 0x89:
                self.emit("bind", method="sicily_discovery", dn=name, **extra)
                return resp(RESULT_SUCCESS, "NTLM")
            phase, out, info = self.ntlm.step(msg[as_:ae])
            if phase == "negotiate":
                self.emit("ntlm_negotiate", method="sicily", **info, **extra)
                return resp(RESULT_SUCCESS, out or b"")
            self.emit("auth", mechanism="ntlm", method="sicily", dn=name, **info, **extra)
            return resp(RESULT_INVALID_CREDS, "", bad)
        if atag == 0xA3:  # SASL
            sc = children(msg, as_, ae, 2)
            mech = as_str(msg, sc[0][1], sc[0][2], 64) if sc else ""
            cred = msg[sc[1][1]:sc[1][2]] if len(sc) > 1 else b""
            tok = inspect_token(cred)
            if tok["kind"] == "ntlm":
                phase, out, info = self.ntlm.step(tok["ntlm"])
                if phase == "negotiate":
                    self.emit("ntlm_negotiate", method="sasl", mechanism=mech, **info, **extra)
                    token = spnego_resp(1, out) if tok["spnego"] else out
                    return resp(RESULT_SASL_IN_PROGRESS, "", "", token or b"")
                self.emit("auth", mechanism="ntlm", method="sasl", sasl_mech=mech, dn=name, **info, **extra)
                return resp(RESULT_INVALID_CREDS, "", bad)
            self.emit("bind", method="sasl", sasl_mech=mech, token_kind=tok["kind"], dn=name,
                      token_b64=b64_preview(cred, 1024), **extra)
            return resp(RESULT_INVALID_CREDS, "", bad)
        self.emit("bind", method=f"tag_0x{atag:02x}", dn=name, **extra)
        return resp(RESULT_PROTOCOL)

    # ----------------------------------------------------------- search
    def search(self, msg: bytes, s: int, e: int, mid: int, extra: dict) -> bytes:
        ch = children(msg, s, e, 8)
        if len(ch) < 8:
            raise BERError("bad search")
        base = as_str(msg, ch[0][1], ch[0][2], 1024)
        scope = as_int(msg, ch[1][1], ch[1][2])
        size_limit = as_int(msg, ch[3][1], ch[3][2])
        flt = decode_filter(msg, ch[6][1], ch[6][2], ch[6][0])
        attrs = [as_str(msg, a, b, 256) for _, a, b in children(msg, ch[7][1], ch[7][2], 128)]
        self.emit("search", base=base, scope=SCOPES.get(scope, str(scope)), filter=flt[:4096], attributes=attrs,
                  size_limit=size_limit, bound_as=self.bound_as, **extra)
        out = b""
        if base == "" and scope == 0:
            want = {a.lower() for a in attrs}
            sel = {k: v for k, v in self.hp.rootdse.items()
                   if not want or "*" in want or "+" in want or k.lower() in want}
            out += ldap_msg(mid, entry("", sel))
            return out + ldap_msg(mid, result(0x65, RESULT_SUCCESS))
        if self.bound_as is None and self.hp.bind_mode != "any":
            return ldap_msg(mid, result(0x65, 1, "", "000004DC: LdapErr: DSID-0C090A5C, comment: In order to "
                                                     "perform this operation a successful bind must be completed "
                                                     "on the connection., data 0, v4563"))
        return ldap_msg(mid, result(0x65, RESULT_SUCCESS))

    def write_op(self, msg: bytes, tag: int, s: int, e: int, extra: dict) -> None:
        op = OPS.get(tag, hex(tag))
        if tag == 0x4A:
            self.emit(op, dn=as_str(msg, s, e, 1024), **extra)
            return
        ch = children(msg, s, e, 4)
        dn = as_str(msg, ch[0][1], ch[0][2], 1024) if ch else ""
        detail: list = []
        try:
            if tag in (0x66, 0x68) and len(ch) > 1:
                for _, a, b in children(msg, ch[1][1], ch[1][2], 64):
                    item = children(msg, a, b, 2)
                    if tag == 0x66 and len(item) == 2:  # change: operation + partialAttribute
                        opn = as_int(msg, item[0][1], item[0][2])
                        item = children(msg, item[1][1], item[1][2], 2)
                        prefix = {0: "add", 1: "delete", 2: "replace"}.get(opn, str(opn)) + " "
                    else:
                        prefix = ""
                    if len(item) == 2:
                        vals = [as_str(msg, x, y, 512) for _, x, y in children(msg, item[1][1], item[1][2], 16)]
                        detail.append(prefix + as_str(msg, item[0][1], item[0][2], 128) + "=" + "|".join(vals))
            elif len(ch) > 1:
                detail = [as_str(msg, a, b, 512) for _, a, b in ch[1:]]
        except BERError:
            detail.append("(malformed)")
        self.emit(op, dn=dn, changes=detail[:64], bound_as=self.bound_as, **extra)
