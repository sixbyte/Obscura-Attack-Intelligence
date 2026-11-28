"""Minimal NTLM / SPNEGO handling for credential capture.

The honeypot only ever *issues challenges* and *records* what the client sends
back (user, domain, workstation, Net-NTLMv1/v2 response in hashcat format).
It never verifies a password, derives a session key, or signs/seals traffic.

All parsing is offset/length based with explicit bounds checks; a malformed
message simply yields ``None``.
"""
from __future__ import annotations

import os
import struct
import time

SIG = b"NTLMSSP\x00"
OID_SPNEGO = bytes.fromhex("2b0601050502")
OID_NTLMSSP = bytes.fromhex("2b06010401823702020a")
OID_KRB5 = bytes.fromhex("2a864886f712010202")
OID_MSKRB5 = bytes.fromhex("2a864882f712010202")

F_UNICODE = 0x00000001
F_OEM = 0x00000002
F_REQUEST_TARGET = 0x00000004
F_SIGN = 0x00000010
F_SEAL = 0x00000020
F_NTLM = 0x00000200
F_ALWAYS_SIGN = 0x00008000
F_TARGET_TYPE_DOMAIN = 0x00010000
F_ESS = 0x00080000
F_TARGET_INFO = 0x00800000
F_VERSION = 0x02000000
F_128 = 0x20000000
F_KEY_EXCH = 0x40000000
F_56 = 0x80000000


class Identity:
    """Fake Windows identity advertised in challenges."""

    def __init__(self, domain: str, dns_domain: str, hostname: str) -> None:
        self.domain = domain.upper()[:15] or "CORP"
        self.dns_domain = dns_domain.lower()[:128] or "corp.local"
        self.hostname = hostname.upper()[:15] or "FS01"

    @property
    def fqdn(self) -> str:
        return f"{self.hostname.lower()}.{self.dns_domain}"


# --------------------------------------------------------------- DER bits
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def spnego_init_hint() -> bytes:
    """NegTokenInit2 advertising NTLMSSP only (used in SMB2 NEGOTIATE)."""
    mechs = der(0x30, der(0x06, OID_NTLMSSP))
    hints = der(0xA3, der(0x30, der(0xA0, der(0x1B, b"not_defined_in_RFC4178@please_ignore"))))
    inner = der(0x30, der(0xA0, mechs) + hints)
    return der(0x60, der(0x06, OID_SPNEGO) + der(0xA0, inner))


def spnego_resp(state: int, token: bytes | None = None, with_mech: bool = True) -> bytes:
    """NegTokenResp. state: 0 accept-completed, 1 accept-incomplete, 2 reject."""
    body = der(0xA0, der(0x0A, bytes([state])))
    if with_mech:
        body += der(0xA1, der(0x06, OID_NTLMSSP))
    if token:
        body += der(0xA2, der(0x04, token))
    return der(0xA1, der(0x30, body))


def inspect_token(blob: bytes) -> dict:
    """Classify a GSS/SPNEGO/raw token. Returns {'kind', 'ntlm', 'spnego'}."""
    blob = blob[: 64 * 1024]
    idx = blob.find(SIG)
    spnego = blob[:1] in (b"\x60", b"\xa1")
    if idx >= 0:
        return {"kind": "ntlm", "ntlm": blob[idx:], "spnego": spnego and idx > 0}
    if OID_KRB5 in blob or OID_MSKRB5 in blob or blob[:1] == b"\x6e":
        return {"kind": "kerberos", "ntlm": None, "spnego": spnego}
    return {"kind": "unknown" if blob else "empty", "ntlm": None, "spnego": spnego}


def msg_type(ntlm: bytes) -> int:
    if len(ntlm) < 12 or not ntlm.startswith(SIG):
        return 0
    return struct.unpack_from("<I", ntlm, 8)[0]


# ------------------------------------------------------------ NTLM msgs
def _field(msg: bytes, off: int) -> bytes:
    if off + 8 > len(msg):
        return b""
    ln, _mx, ofs = struct.unpack_from("<HHI", msg, off)
    if ln == 0 or ofs > len(msg) or ofs + ln > len(msg):
        return b""
    return msg[ofs:ofs + ln]


def _txt(b: bytes, unicode: bool) -> str:
    return b.decode("utf-16-le", "replace") if unicode else b.decode("latin-1", "replace")


def parse_negotiate(msg: bytes) -> dict:
    if msg_type(msg) != 1 or len(msg) < 16:
        return {}
    flags = struct.unpack_from("<I", msg, 12)[0]
    out = {"flags": f"0x{flags:08x}"}
    if len(msg) >= 32:
        dom, ws = _field(msg, 16), _field(msg, 24)
        if dom:
            out["domain"] = dom.decode("latin-1", "replace")[:256]
        if ws:
            out["workstation"] = ws.decode("latin-1", "replace")[:256]
    if flags & F_VERSION and len(msg) >= 40:
        major, minor, build = struct.unpack_from("<BBH", msg, 32)
        out["os_version"] = f"{major}.{minor}.{build}"
    out["_flags"] = flags
    return out


def _filetime() -> bytes:
    return struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))


def build_challenge(ident: Identity, client_flags: int) -> tuple[bytes, bytes]:
    """Return (challenge_message, server_challenge)."""
    chal = os.urandom(8)
    flags = (F_UNICODE | F_REQUEST_TARGET | F_NTLM | F_ALWAYS_SIGN | F_TARGET_TYPE_DOMAIN | F_ESS
             | F_TARGET_INFO | F_VERSION | F_128 | F_KEY_EXCH | F_56) | (client_flags & (F_SIGN | F_SEAL))
    target = ident.domain.encode("utf-16-le")

    def av(i: int, v: bytes) -> bytes:
        return struct.pack("<HH", i, len(v)) + v

    info = (av(2, ident.domain.encode("utf-16-le")) + av(1, ident.hostname.encode("utf-16-le"))
            + av(4, ident.dns_domain.encode("utf-16-le")) + av(3, ident.fqdn.encode("utf-16-le"))
            + av(5, ident.dns_domain.encode("utf-16-le")) + av(7, _filetime()) + av(0, b""))
    head_len = 56
    t_off = head_len
    i_off = t_off + len(target)
    msg = (SIG + struct.pack("<I", 2)
           + struct.pack("<HHI", len(target), len(target), t_off)
           + struct.pack("<I", flags) + chal + b"\x00" * 8
           + struct.pack("<HHI", len(info), len(info), i_off)
           + bytes([10, 0]) + struct.pack("<H", 17763) + b"\x00\x00\x00\x0f"
           + target + info)
    return msg, chal


def parse_authenticate(msg: bytes, server_challenge: bytes | None) -> dict | None:
    """Extract identity and a hashcat-compatible Net-NTLM string."""
    if msg_type(msg) != 3 or len(msg) < 64:
        return None
    flags = struct.unpack_from("<I", msg, 60)[0]
    uni = bool(flags & F_UNICODE)
    lm, nt = _field(msg, 12), _field(msg, 20)
    domain = _txt(_field(msg, 28), uni)[:256]
    user = _txt(_field(msg, 36), uni)[:256]
    ws = _txt(_field(msg, 44), uni)[:256]
    out = {"user": user, "domain": domain, "workstation": ws, "flags": f"0x{flags:08x}",
           "anonymous": not user and len(nt) == 0}
    chal = server_challenge.hex() if server_challenge else ""
    if len(nt) > 24:
        out["version"] = "NetNTLMv2"
        out["hashcat_mode"] = 5600
        out["hash"] = f"{user}::{domain}:{chal}:{nt[:16].hex()}:{nt[16:].hex()}"
        # NTLMv2 client blob carries the client's timestamp / target info
        if len(nt) >= 48:
            out["client_ts"] = struct.unpack_from("<Q", nt, 24)[0]
    elif len(nt) == 24:
        out["version"] = "NetNTLMv1"
        out["hashcat_mode"] = 5500
        out["hash"] = f"{user}::{domain}:{lm.hex()}:{nt.hex()}:{chal}"
    else:
        out["version"] = "anonymous" if out["anonymous"] else "unknown"
    return out


class NTLMState:
    """Per-connection NTLM exchange state."""

    def __init__(self, ident: Identity) -> None:
        self.ident = ident
        self.challenge: bytes | None = None
        self.negotiate: dict = {}

    def step(self, ntlm: bytes) -> tuple[str, bytes | None, dict]:
        """Feed a raw NTLM message; returns (phase, reply_ntlm, info)."""
        t = msg_type(ntlm)
        if t == 1:
            self.negotiate = parse_negotiate(ntlm)
            reply, self.challenge = build_challenge(self.ident, self.negotiate.get("_flags", 0))
            info = {k: v for k, v in self.negotiate.items() if not k.startswith("_")}
            return "negotiate", reply, info
        if t == 3:
            return "authenticate", None, parse_authenticate(ntlm, self.challenge) or {}
        return "invalid", None, {"type": t}
