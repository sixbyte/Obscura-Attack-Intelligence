"""WinRM (WS-Management over HTTP/HTTPS) honeypot.

* Unauthenticated ``Identify`` requests are answered like a Windows host.
* Basic auth: user / password captured.  With WINRM_AUTH_MODE=any the
  request is accepted and the SOAP envelope is analysed: shell creation,
  ``Command`` / ``Arguments`` (cmd.exe shells as used by winrs / pywinrm),
  stdin streams and PowerShell remoting (PSRP) fragments are decoded and
  logged.  Commands get canned replies; nothing is executed.
* Negotiate / NTLM: the Net-NTLM response is captured and the request is
  refused (sessions would be encrypted with a key we cannot derive).
* Kerberos tokens are logged and refused.

SOAP is never parsed with an XML parser (no entity expansion / XXE):
fields are pulled out with bounded regular expressions only.
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import re
import time
import uuid
from email.utils import formatdate

from .eventlog import EventLog, ConnLimiter, Quarantine, b64_preview
from .ntlm import Identity, NTLMState, inspect_token, spnego_resp

MAX_HEAD = 16 * 1024
MAX_BODY = 512 * 1024
MAX_REQS = 500

A = "http://schemas.xmlsoap.org/ws/2004/09/transfer/"
SH = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/"
RX = {k: re.compile(v, re.I | re.S) for k, v in {
    "action": r"<(?:\w+:)?Action\b[^>]{0,500}>\s*([^<]{1,500})<",
    "resource": r"<(?:\w+:)?ResourceURI\b[^>]{0,500}>\s*([^<]{1,500})<",
    "msgid": r"<(?:\w+:)?MessageID\b[^>]{0,200}>\s*([^<]{1,200})<",
    "shellid": r"<(?:\w+:)?Selector\b[^>]{0,200}Name=\"ShellId\"[^>]{0,200}>\s*([^<]{1,100})<",
    "command": r"<(?:\w+:)?Command\b[^>]{0,500}>([^<]{0,65536})<",
    "args": r"<(?:\w+:)?Arguments\b[^>]{0,200}>([^<]{0,65536})<",
    "stream": r"<(?:\w+:)?Stream\b([^>]{0,500})>([A-Za-z0-9+/=\s]{0,700000})<",
    "creation": r"<creationXml\b[^>]{0,500}>([A-Za-z0-9+/=\s]{0,700000})<",
    "signal": r"<(?:\w+:)?Signal\b[^>]{0,500}>\s*<(?:\w+:)?Code>([^<]{1,300})<",
    "cmdid": r"CommandId=\"([^\"]{1,100})\"",
    "psS": r"<S(?:\s+N=\"([^\"]{0,64})\")?>([^<]{1,8192})</S>",
}.items()}
XESC = re.compile(r"_x([0-9A-Fa-f]{4})_")
ENC_RX = re.compile(r"(?i)(?:^|\s)-(?:e|ec|enc|encodedcommand|en|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman)\s+([A-Za-z0-9+/=]{4,100000})")


def decode_powershell(cmd: str) -> str | None:
    """Decode powershell -EncodedCommand (base64 of UTF-16LE) for logging only."""
    m = ENC_RX.search(cmd)
    if not m:
        return None
    raw = _b64d(m.group(1))
    return raw.decode("utf-16-le", "replace")[:65536] if raw else None


def _xml(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def _unxml(s: str) -> str:
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
            .replace("&amp;", "&"))


def psrp_strings(raw: bytes) -> list[str]:
    """Pull <S> strings out of PSRP fragments (CLIXML), decoding _xHHHH_ escapes."""
    text = raw.decode("utf-8", "replace")
    out = []
    for name, val in RX["psS"].findall(text)[:200]:
        v = XESC.sub(lambda m: chr(int(m.group(1), 16)), _unxml(val))
        out.append((f"{name}: " if name else "") + v[:4096])
    return out


def _b64d(s: str) -> bytes:
    try:
        return base64.b64decode("".join(s.split())[:700000], validate=False)
    except (binascii.Error, ValueError):
        return b""


def envelope(action: str, body: str, relates: str = "", header_extra: str = "") -> str:
    return ('<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
            'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" '
            'xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" '
            'xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer">'
            f'<s:Header><a:Action>{_xml(action)}</a:Action>'
            f'<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID>'
            '<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>'
            + (f'<a:RelatesTo>{_xml(relates)}</a:RelatesTo>' if relates else "")
            + header_extra + f'</s:Header><s:Body>{body}</s:Body></s:Envelope>')


class WinRMHoneypot:
    def __init__(self, cfg, log: EventLog, limiter: ConnLimiter, quarantine: Quarantine, ident: Identity,
                 port: int, tls_port: int, ssl_ctx, auth_mode: str, timeout: int) -> None:
        self.cfg, self.log, self.limiter, self.quarantine = cfg, log, limiter, quarantine
        self.ident, self.port, self.tls_port, self.ssl_ctx = ident, port, tls_port, ssl_ctx
        self.auth_mode, self.timeout = auth_mode, timeout
        self.canned = {
            "whoami": f"{ident.domain.lower()}\\administrator\r\n",
            "hostname": f"{ident.hostname}\r\n",
            "echo %username%": "Administrator\r\n",
            "echo %computername%": f"{ident.hostname}\r\n",
            "ver": "\r\nMicrosoft Windows [Version 10.0.17763.5329]\r\n",
        }

    async def start(self) -> list:
        servers = []
        if self.port:
            servers.append(await asyncio.start_server(lambda r, w: self._handle(r, w, False), host="0.0.0.0",
                                                      port=self.port, limit=MAX_HEAD + 1024))
        if self.tls_port and self.ssl_ctx is not None:
            servers.append(await asyncio.start_server(lambda r, w: self._handle(r, w, True), host="0.0.0.0",
                                                      port=self.tls_port, ssl=self.ssl_ctx, ssl_handshake_timeout=10,
                                                      limit=MAX_HEAD + 1024))
        return servers

    async def _handle(self, reader, writer, tls: bool) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        sock = writer.get_extra_info("sockname") or ("?", 0)
        ip = str(peer[0])
        if not self.limiter.acquire(ip):
            writer.close()
            return
        base = {"src_ip": ip, "src_port": int(peer[1]), "dst_port": int(sock[1]), "session": uuid.uuid4().hex[:16],
                "tls": tls}
        conn = _Conn(self, writer, base)
        t0 = time.monotonic()
        self.log.emit("winrm", "connect", **base)
        try:
            await asyncio.wait_for(conn.run(reader), self.timeout)
        except asyncio.TimeoutError:
            pass
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:
            self.log.emit("winrm", "error", error=type(exc).__name__, **base)
        finally:
            self.limiter.release(ip)
            self.log.emit("winrm", "disconnect", duration=round(time.monotonic() - t0, 3), requests=conn.n, **base)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 3)
            except Exception:
                pass


class _Conn:
    def __init__(self, hp: WinRMHoneypot, writer, base: dict) -> None:
        self.hp, self.w, self.base = hp, writer, base
        self.ntlm = NTLMState(hp.ident)
        self.n = 0
        self.user = None
        self.cmds: dict[str, str] = {}
        self.last_basic: tuple | None = None

    def emit(self, event: str, **kw) -> None:
        self.hp.log.emit("winrm", event, **self.base, **kw)

    async def _read(self, reader) -> tuple[str, str, list, bytes] | None:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = await asyncio.wait_for(reader.read(4096), 60)
            if not chunk:
                return None
            buf += chunk
            if len(buf) > MAX_HEAD:
                self.emit("oversized_header", size=len(buf))
                return None
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 3 or not parts[0].isalpha():
            self.emit("raw", raw_b64=b64_preview(buf, 2048))
            return None
        headers = []
        for ln in lines[1:100]:
            k, sep, v = ln.partition(":")
            if sep:
                headers.append([k.strip()[:128], v.strip()[:8192]])
        hm = {k.lower(): v for k, v in headers}
        try:
            clen = max(0, int(hm.get("content-length", "0") or 0))
        except ValueError:
            clen = 0
        if clen > MAX_BODY or "chunked" in hm.get("transfer-encoding", "").lower():
            self.emit("oversized_body", size=clen, method=parts[0][:16], path=parts[1][:512])
            return None
        body = rest[:clen]
        while len(body) < clen:
            chunk = await asyncio.wait_for(reader.read(min(65536, clen - len(body))), 60)
            if not chunk:
                break
            body += chunk
        return parts[0][:16], parts[1][:2048], headers, body

    def _send(self, status: str, headers: dict, body: bytes = b"") -> None:
        h = {"Server": "Microsoft-HTTPAPI/2.0", "Date": formatdate(usegmt=True), "Content-Length": str(len(body))}
        h.update(headers)
        head = f"HTTP/1.1 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        self.w.write(head.encode("latin-1", "replace") + body)

    async def run(self, reader) -> None:
        while self.n < MAX_REQS:
            req = await self._read(reader)
            if req is None:
                return
            self.n += 1
            method, path, headers, body = req
            self.handle(method, path, headers, body)
            await self.w.drain()

    def handle(self, method: str, path: str, headers: list, body: bytes) -> None:
        hm = {k.lower(): v for k, v in headers}
        ua = hm.get("user-agent", "")
        auth = hm.get("authorization", "")
        base = {"method": method, "path": path, "user_agent": ua, "headers": headers[:50], "body_len": len(body)}
        if not path.lower().startswith("/wsman"):
            self.emit("http_request", **base)
            self._send("404 Not Found", {"Content-Type": "text/html; charset=us-ascii"},
                       b"<HTML><BODY><h2>Not Found</h2></BODY></HTML>")
            return
        text = body.decode("utf-8", "replace")
        if not text and body[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = body.decode("utf-16", "replace")
        action = (RX["action"].search(text) or [None, ""])[1].strip()
        if not auth and action.lower().endswith("identify") or (not auth and "wsmid" in text[:4096].lower()):
            self.emit("identify", **base)
            resp = ('<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
                    'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/>'
                    '<s:Body><wsmid:IdentifyResponse><wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/'
                    'wsman.xsd</wsmid:ProtocolVersion><wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>'
                    '<wsmid:ProductVersion>OS: 10.0.17763 SP: 0.0 Stack: 3.0</wsmid:ProductVersion>'
                    '<wsmid:SecurityProfiles><wsmid:SecurityProfileName>http://schemas.dmtf.org/wbem/wsman/1/wsman/'
                    'secprofile/http/spnego-kerberos</wsmid:SecurityProfileName></wsmid:SecurityProfiles>'
                    '</wsmid:IdentifyResponse></s:Body></s:Envelope>')
            self._send("200 OK", {"Content-Type": "application/soap+xml;charset=UTF-8"}, resp.encode())
            return
        scheme, _, cred = auth.partition(" ")
        scheme_l = scheme.lower()
        if scheme_l == "basic":
            raw = _b64d(cred).decode("utf-8", "backslashreplace")
            user, _, pw = raw.partition(":")
            ok = self.hp.auth_mode == "any"
            if (user, pw) != self.last_basic:  # log each credential once per connection
                self.last_basic = (user, pw)
                self.emit("auth", mechanism="basic", user=user[:256], password=pw[:256], success=ok, **base)
            if not ok:
                self._send("401 Unauthorized", {"WWW-Authenticate": 'Negotiate, Basic realm="WSMAN"'})
                return
            self.user = user[:256]
            self.soap(text, action, base)
            return
        if scheme_l in ("negotiate", "ntlm", "kerberos"):
            tok = inspect_token(_b64d(cred))
            if tok["kind"] == "ntlm":
                phase, out, info = self.ntlm.step(tok["ntlm"])
                if phase == "negotiate":
                    self.emit("ntlm_negotiate", scheme=scheme, **info, **base)
                    token = spnego_resp(1, out) if tok["spnego"] else out
                    self._send("401 Unauthorized", {"WWW-Authenticate": f"{scheme} {base64.b64encode(token or b'').decode()}"})
                    return
                self.emit("auth", mechanism="ntlm", scheme=scheme, **info, **base)
                self._send("401 Unauthorized", {"WWW-Authenticate": "Negotiate"})
                return
            self.emit("auth", mechanism=tok["kind"], scheme=scheme, token_b64=b64_preview(_b64d(cred), 1024), **base)
            self._send("401 Unauthorized", {"WWW-Authenticate": "Negotiate"})
            return
        if auth:
            self.emit("auth", mechanism="other", scheme=scheme[:32], **base)
        else:
            self.emit("request_noauth", action=action, **base)
        self._send("401 Unauthorized", {"WWW-Authenticate": 'Negotiate, Basic realm="WSMAN"'})

    # ------------------------------------------------------------- SOAP
    def _fault(self, relates: str, reason: str = "Access is denied.", code: int = 5) -> None:
        body = ('<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value>'
                f'</s:Subcode></s:Code><s:Reason><s:Text xml:lang="en-US">{_xml(reason)}</s:Text></s:Reason>'
                f'<s:Detail><f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="{code}" '
                f'Machine="{_xml(self.hp.ident.fqdn)}"><f:Message>{_xml(reason)}</f:Message></f:WSManFault></s:Detail></s:Fault>')
        self._send("500 Internal Server Error", {"Content-Type": "application/soap+xml;charset=UTF-8"},
                   envelope("http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", body, relates).encode())

    def _ok(self, action: str, body: str, relates: str) -> None:
        self._send("200 OK", {"Content-Type": "application/soap+xml;charset=UTF-8"},
                   envelope(action, body, relates).encode())

    def soap(self, text: str, action: str, base: dict) -> None:
        g = lambda k: (RX[k].search(text) or [None, ""])[1].strip()  # noqa: E731
        resource, relates, shell_id = g("resource"), g("msgid"), g("shellid")
        info = {"action": action, "resource_uri": resource, "shell_id": shell_id, "user": self.user}
        short = action.rsplit("/", 1)[-1]
        if action == A + "Create":
            creation = RX["creation"].search(text)
            extra = {}
            if creation:
                raw = _b64d(creation.group(1))
                extra["psrp_strings"] = psrp_strings(raw)[:100]
                extra["psrp_sha256"] = hashlib.sha256(raw).hexdigest()
            self.emit("shell_create", powershell="powershell" in resource.lower(), **info, **extra, **base)
            if "powershell" in resource.lower():
                # PSRP needs a full runspace protocol; refuse after recording
                self._fault(relates, "The WS-Management service cannot process the request.", 2150858843)
                return
            sid = str(uuid.uuid4()).upper()
            body = (f'<x:ResourceCreated><a:Address>http://{_xml(self.hp.ident.fqdn)}:5985/wsman</a:Address>'
                    f'<a:ReferenceParameters><w:ResourceURI>{SH}cmd</w:ResourceURI><w:SelectorSet>'
                    f'<w:Selector Name="ShellId">{sid}</w:Selector></w:SelectorSet></a:ReferenceParameters>'
                    f'</x:ResourceCreated><rsp:Shell><rsp:ShellId>{sid}</rsp:ShellId>'
                    f'<rsp:ResourceUri>{SH}cmd</rsp:ResourceUri><rsp:Owner>{_xml(self.user or "")}</rsp:Owner>'
                    '<rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams>'
                    '</rsp:Shell>')
            self._ok(A + "CreateResponse", body, relates)
            return
        if action == SH + "Command":
            cmd = _unxml(g("command"))
            args = [_unxml(a) for a in RX["args"].findall(text)[:50]]
            full = " ".join([cmd] + args).strip()
            cid = str(uuid.uuid4()).upper()
            self.cmds[cid] = full
            extra = {}
            decoded = decode_powershell(full)
            if decoded is not None:
                extra["decoded_powershell"] = decoded
            self.emit("command", command=full[:65536], executable=cmd[:4096], arguments=args, **extra, **info, **base)
            self._ok(SH + "CommandResponse", f"<rsp:CommandResponse><rsp:CommandId>{cid}</rsp:CommandId>"
                                             "</rsp:CommandResponse>", relates)
            return
        if action == SH + "Send":
            for attrs, data in RX["stream"].findall(text)[:20]:
                raw = _b64d(data)
                q = self.hp.quarantine.store(raw) if raw else {}
                self.emit("stdin", stream_attrs=attrs[:300], size=len(raw), sha256=q.get("sha256"),
                          text=raw[:8192].decode("utf-8", "replace"), psrp_strings=psrp_strings(raw)[:50],
                          **info, **base)
            self._ok(SH + "SendResponse", "<rsp:SendResponse/>", relates)
            return
        if action == SH + "Receive":
            cid = (RX["cmdid"].search(text) or [None, ""])[1]
            cmd = self.cmds.get(cid, "")
            out, code = self.reply_for(cmd)
            self.emit("receive", command_id=cid, command=cmd[:4096], **info, **base)
            enc = base64.b64encode(out.encode("utf-8")).decode()
            stream = "stdout" if code == 0 else "stderr"
            body = (f'<rsp:ReceiveResponse><rsp:Stream Name="{stream}" CommandId="{_xml(cid)}">{enc}</rsp:Stream>'
                    f'<rsp:Stream Name="{stream}" CommandId="{_xml(cid)}" End="true"></rsp:Stream>'
                    f'<rsp:CommandState CommandId="{_xml(cid)}" State="{SH}CommandState/Done">'
                    f'<rsp:ExitCode>{code}</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>')
            self._ok(SH + "ReceiveResponse", body, relates)
            return
        if action == SH + "Signal":
            self.emit("signal", code=g("signal"), **info, **base)
            self._ok(SH + "SignalResponse", "<rsp:SignalResponse/>", relates)
            return
        if action == A + "Delete":
            self.emit("shell_delete", **info, **base)
            self._ok(A + "DeleteResponse", "", relates)
            return
        # Get / Enumerate / Invoke (WMI, CIM ...) - record and refuse
        self.emit("soap", operation=short, body_preview=text[:8192], **info, **base)
        self._fault(relates)

    def reply_for(self, cmd: str) -> tuple[str, int]:
        c = cmd.strip().lower()
        for prefix in ("cmd /c ", "cmd.exe /c ", "powershell -c ", "powershell.exe -c "):
            if c.startswith(prefix):
                c = c[len(prefix):].strip()
        if c in self.hp.canned:
            return self.hp.canned[c], 0
        if not c:
            return "", 0
        return "Access is denied.\r\n", 1
