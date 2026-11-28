"""SMB / LDAP / WinRM parsers must stay bounded and never execute anything."""
import base64
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sensor"))

from hp import ldap, ntlm, winrm  # noqa: E402


def test_ntlm_challenge_and_garbage():
    ident = ntlm.Identity("CORP", "corp.local", "FS01")
    st = ntlm.NTLMState(ident)
    neg = ntlm.SIG + struct.pack("<II", 1, ntlm.F_UNICODE | ntlm.F_NTLM) + b"\x00" * 16
    phase, chal, _ = st.step(neg)
    assert phase == "negotiate" and ntlm.msg_type(chal) == 2 and len(st.challenge) == 8
    # absurd offsets must not raise
    bad = ntlm.SIG + struct.pack("<I", 3) + struct.pack("<HHI", 0xFFFF, 0xFFFF, 0xFFFFFFF0) * 6 + b"\x01\x00\x00\x00"
    assert ntlm.parse_authenticate(bad, b"\x00" * 8)["user"] == ""
    assert ntlm.parse_authenticate(b"junk", None) is None


def test_ntlmv2_hash_format():
    # build a minimal AUTHENTICATE with a 48 byte NTLMv2 response
    user, dom = "bob".encode("utf-16-le"), "CORP".encode("utf-16-le")
    nt = os.urandom(16) + b"\x01\x01" + b"\x00" * 30
    payload_off = 64
    fields, payload = [], b""
    for data in (b"", nt, dom, user, b"", b""):
        fields.append(struct.pack("<HHI", len(data), len(data), payload_off + len(payload)))
        payload += data
    msg = ntlm.SIG + struct.pack("<I", 3) + b"".join(fields) + struct.pack("<I", ntlm.F_UNICODE) + payload
    out = ntlm.parse_authenticate(msg, b"\x11" * 8)
    assert out["version"] == "NetNTLMv2" and out["hash"].startswith("bob::CORP:1111111111111111:")


def test_ldap_filter_depth_and_width_bounded():
    def tlv(t, v):
        n = len(v)
        lb = bytes([n]) if n < 128 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([t]) + lb + v
    f = tlv(0x87, b"cn")
    for _ in range(2000):
        f = tlv(0xA0, f)
    _, s, e = ldap.read_tlv(f, 0, len(f))
    out = ldap.decode_filter(f, s, e, 0xA0)
    assert "…" in out and len(out) < 20000
    eq = tlv(0xA3, tlv(4, b"cn") + tlv(4, b"a*(b)\x00"))
    _, s, e = ldap.read_tlv(eq, 0, len(eq))
    assert ldap.decode_filter(eq, s, e, 0xA3) == "(cn=a\\2a\\28b\\29\\00)"


def test_ldap_ber_rejects_overrun():
    try:
        ldap.read_tlv(b"\x30\x84\x7f\xff\xff\xff", 0, 6)
    except ldap.BERError:
        return
    raise AssertionError("overrun accepted")


def test_winrm_helpers_no_xml_entities():
    assert winrm.decode_powershell("powershell -enc " + base64.b64encode("whoami".encode("utf-16-le")).decode()) == "whoami"
    assert winrm.decode_powershell("cmd /c dir") is None
    raw = b'<Obj><MS><S N="Cmd">Get-Process_x000A_</S><S>&lt;x&gt;</S></MS></Obj>'
    assert winrm.psrp_strings(raw) == ["Cmd: Get-Process\n", "<x>"]
    # entity declarations are never expanded: values come from regexes only
    m = winrm.RX["action"].search('<a:Action>&x;</a:Action>')
    assert m.group(1) == "&x;"
