"""SMB honeypot (SMB2 dialect 2.0.2 / 2.1 over direct TCP).

What it does
  * answers SMB1 negotiates that offer SMB2 by upgrading, logs SMB1-only
    negotiates (typical of MS17-010 / EternalBlue scanners) and closes
  * NTLM authentication: captures user / domain / workstation and the
    Net-NTLMv1/v2 response (hashcat format); never verifies anything
  * optionally grants a *guest* session (SMB_AUTH_MODE=guest) so that tree
    connects, file opens, named-pipe opens and IOCTLs can be observed
  * every file / pipe open is refused (ACCESS_DENIED): no file system,
    no DCE/RPC, no named pipes, nothing is ever read, written or executed

All parsing is length checked; frames are capped at SMB_MAX_FRAME bytes.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import struct
import time
import uuid

from .eventlog import EventLog, ConnLimiter, Quarantine, b64_preview
from .ntlm import Identity, NTLMState, inspect_token, spnego_init_hint, spnego_resp

MAX_FRAME = 256 * 1024
MAX_CMDS = 3000

S_OK = 0x00000000
S_MORE = 0xC0000016
S_LOGON_FAILURE = 0xC000006D
S_ACCESS_DENIED = 0xC0000022
S_BAD_NETWORK_NAME = 0xC00000CC
S_NOT_SUPPORTED = 0xC00000BB
S_FILE_CLOSED = 0xC0000128
S_NOT_FOUND = 0xC0000225
S_USER_SESSION_DELETED = 0xC0000203
S_NETWORK_NAME_DELETED = 0xC00000C9
S_INVALID_PARAMETER = 0xC000000D

CMD = {0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT", 4: "TREE_DISCONNECT", 5: "CREATE",
       6: "CLOSE", 7: "FLUSH", 8: "READ", 9: "WRITE", 10: "LOCK", 11: "IOCTL", 12: "CANCEL", 13: "ECHO",
       14: "QUERY_DIRECTORY", 15: "CHANGE_NOTIFY", 16: "QUERY_INFO", 17: "SET_INFO", 18: "OPLOCK_BREAK"}
DISPOSITION = {0: "SUPERSEDE", 1: "OPEN", 2: "CREATE", 3: "OPEN_IF", 4: "OVERWRITE", 5: "OVERWRITE_IF"}
FSCTL = {0x00140204: "FSCTL_VALIDATE_NEGOTIATE_INFO", 0x00060194: "FSCTL_DFS_GET_REFERRALS",
         0x0011C017: "FSCTL_PIPE_TRANSCEIVE", 0x00144064: "FSCTL_SRV_ENUMERATE_SNAPSHOTS",
         0x001401FC: "FSCTL_QUERY_NETWORK_INTERFACE_INFO", 0x00140078: "FSCTL_SRV_REQUEST_RESUME_KEY",
         0x001440F2: "FSCTL_SRV_COPYCHUNK", 0x00110018: "FSCTL_PIPE_WAIT"}
SUPPORTED_DIALECTS = (0x0210, 0x0202)  # highest first; SMB3 needs signing we cannot do


def _filetime() -> bytes:
    return struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))


def _u16(b: bytes) -> str:
    return b.decode("utf-16-le", "replace")


class SMBHoneypot:
    def __init__(self, cfg, log: EventLog, limiter: ConnLimiter, quarantine: Quarantine, ident: Identity,
                 port: int, auth_mode: str, shares: list[str], timeout: int) -> None:
        self.cfg, self.log, self.limiter, self.quarantine = cfg, log, limiter, quarantine
        self.ident, self.port, self.auth_mode, self.timeout = ident, port, auth_mode, timeout
        self.shares = {s.upper() for s in shares} | {"IPC$"}
        self.server_guid = uuid.uuid4().bytes

    async def start(self):
        return await asyncio.start_server(self._handle, host="0.0.0.0", port=self.port, limit=MAX_FRAME + 16)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        sock = writer.get_extra_info("sockname") or ("?", 0)
        ip = str(peer[0])
        if not self.limiter.acquire(ip):
            writer.close()
            return
        conn = _Conn(self, writer, {"src_ip": ip, "src_port": int(peer[1]), "dst_port": int(sock[1]),
                                    "session": uuid.uuid4().hex[:16]})
        self.log.emit("smb", "connect", **conn.base)
        t0 = time.monotonic()
        try:
            await asyncio.wait_for(conn.run(reader), self.timeout)
        except asyncio.TimeoutError:
            pass
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:  # never crash the listener
            self.log.emit("smb", "error", error=type(exc).__name__, **conn.base)
        finally:
            self.limiter.release(ip)
            self.log.emit("smb", "disconnect", duration=round(time.monotonic() - t0, 3), commands=conn.ncmds,
                          **conn.base)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 3)
            except Exception:
                pass


class _Conn:
    def __init__(self, hp: SMBHoneypot, writer, base: dict) -> None:
        self.hp, self.w, self.base = hp, writer, base
        self.ntlm = NTLMState(hp.ident)
        self.session_id = 0
        self.authed = False
        self.trees: dict[int, str] = {}
        self.next_tree = 1
        self.ncmds = 0
        self.dialect = 0
        self.spnego = True

    def emit(self, event: str, **kw) -> None:
        self.hp.log.emit("smb", event, **self.base, **kw)

    async def run(self, reader: asyncio.StreamReader) -> None:
        while self.ncmds < MAX_CMDS:
            hdr = await asyncio.wait_for(reader.readexactly(4), 120)
            if hdr[0] != 0:  # NetBIOS session service message other than "session message"
                self.emit("netbios", nb_type=hdr[0])
                return
            ln = int.from_bytes(hdr[1:], "big")
            if ln > MAX_FRAME:
                self.emit("oversized", size=ln)
                return
            frame = await asyncio.wait_for(reader.readexactly(ln), 60)
            if frame[:4] == b"\xffSMB":
                if not self.smb1(frame):
                    return
            elif frame[:4] == b"\xfeSMB":
                out = self.smb2_chain(frame)
                if out:
                    self.w.write(len(out).to_bytes(4, "big") + out)
                    await self.w.drain()
            else:
                self.emit("raw", raw_b64=b64_preview(frame, 2048), size=len(frame))
                return

    # ------------------------------------------------------------- SMB1
    def smb1(self, frame: bytes) -> bool:
        self.ncmds += 1
        cmd = frame[4] if len(frame) > 4 else -1
        if cmd != 0x72 or len(frame) < 35:
            self.emit("smb1_command", command=cmd, size=len(frame), raw_b64=b64_preview(frame, 512))
            return False
        data = frame[35:]
        dialects = [d.decode("latin-1", "replace")[:64] for d in data.split(b"\x02")[1:] if d][:64]
        dialects = [d.rstrip("\x00") for d in dialects]
        smb2 = [d for d in dialects if d.startswith("SMB 2.")]
        self.emit("negotiate", smb_version=1, dialects=dialects, upgrade=bool(smb2))
        if not smb2:
            return False  # SMB1 only (EternalBlue-style scanners): logged, not served
        self.dialect = 0x02FF if "SMB 2.???" in smb2 else 0x0202
        resp = self._negotiate_resp(self.dialect)
        hdr = self._hdr(0, 0, S_OK, 0, 0, 0, 1)
        out = hdr + resp
        self.w.write(len(out).to_bytes(4, "big") + out)
        return True

    # ------------------------------------------------------------- SMB2
    def _hdr(self, cmd: int, msg_id: int, status: int, tree: int, session: int, flags_in: int, credits: int,
             next_cmd: int = 0) -> bytes:
        flags = 0x00000001 | (flags_in & 0x00000004)  # SERVER_TO_REDIR | RELATED_OPERATIONS
        return (b"\xfeSMB" + struct.pack("<HHIHHII", 64, 0, status, cmd, credits, flags, next_cmd)
                + struct.pack("<QII", msg_id, 0, tree) + struct.pack("<Q", session) + b"\x00" * 16)

    def smb2_chain(self, frame: bytes) -> bytes:
        responses = []
        off = 0
        for _ in range(32):
            if off + 64 > len(frame) or frame[off:off + 4] != b"\xfeSMB":
                break
            nxt = struct.unpack_from("<I", frame, off + 20)[0]
            end = off + nxt if nxt else len(frame)
            if end > len(frame) or (nxt and nxt < 64):
                break
            r = self.smb2(frame[off:end])
            if r is not None:
                responses.append(r)
            if not nxt:
                break
            off = end
        if not responses:
            return b""
        out = bytearray()
        for i, r in enumerate(responses):
            r = bytearray(r)
            if i < len(responses) - 1:
                pad = (-len(r)) % 8
                r += b"\x00" * pad
                struct.pack_into("<I", r, 20, len(r))
            out += r
        return bytes(out)

    def smb2(self, pkt: bytes) -> bytes | None:
        self.ncmds += 1
        if self.ncmds > MAX_CMDS:
            return None
        (_, _, _, cmd, credits_req, flags, _) = struct.unpack_from("<HHIHHII", pkt, 4)
        msg_id = struct.unpack_from("<Q", pkt, 24)[0]
        tree = struct.unpack_from("<I", pkt, 36)[0]
        body = pkt[64:]
        credits = max(1, min(credits_req, 64))

        def reply(status: int, payload: bytes, session: int | None = None, tree_id: int | None = None) -> bytes:
            return self._hdr(cmd, msg_id, status, tree if tree_id is None else tree_id,
                             self.session_id if session is None else session, flags, credits) + payload

        err = struct.pack("<HBBI", 9, 0, 0, 0) + b"\x00"
        if cmd == 12:  # CANCEL: no response
            return None
        if cmd == 0:
            return reply(S_OK, self._smb2_negotiate(body), session=0)
        if cmd == 1:
            status, payload = self._session_setup(body)
            return reply(status, payload)
        if cmd == 13:
            return reply(S_OK, struct.pack("<HH", 4, 0))
        if not self.authed:
            self.emit("command", command=CMD.get(cmd, str(cmd)), status="no_session")
            return reply(S_USER_SESSION_DELETED, err)
        if cmd == 2:
            self.emit("logoff")
            self.authed = False
            return reply(S_OK, struct.pack("<HH", 4, 0))
        if cmd == 3:
            return self._tree_connect(body, reply, err)
        if cmd == 4:
            self.trees.pop(tree, None)
            return reply(S_OK, struct.pack("<HH", 4, 0))
        share = self.trees.get(tree)
        if share is None:
            self.emit("command", command=CMD.get(cmd, str(cmd)), status="bad_tree")
            return reply(S_NETWORK_NAME_DELETED, err)
        if cmd == 5:
            self._create(body, share)
            return reply(S_ACCESS_DENIED, err)
        if cmd == 11:
            return self._ioctl(body, share, reply, err)
        if cmd == 9 and len(body) >= 16:
            doff, dlen = struct.unpack_from("<HI", body, 2)
            data = pkt[doff:doff + min(dlen, MAX_FRAME)] if doff >= 64 else b""
            q = self.hp.quarantine.store(data) if data else {}
            self.emit("write", share=share, length=dlen, sha256=q.get("sha256"), preview_b64=b64_preview(data, 512))
            return reply(S_FILE_CLOSED, err)
        self.emit("command", command=CMD.get(cmd, str(cmd)), share=share)
        return reply(S_FILE_CLOSED if cmd in (6, 7, 8, 10, 14, 15, 16, 17) else S_NOT_SUPPORTED, err)

    def _negotiate_resp(self, dialect: int) -> bytes:
        sec = spnego_init_hint()
        return (struct.pack("<HHH", 65, 0x0001, dialect) + b"\x00\x00" + self.hp.server_guid
                + struct.pack("<IIII", 0x00000001, 65536, 65536, 65536) + _filetime() + b"\x00" * 8
                + struct.pack("<HHI", 128, len(sec), 0) + sec)

    def _smb2_negotiate(self, body: bytes) -> bytes:
        if len(body) < 36:
            return self._negotiate_resp(0x0202)
        cnt, secmode, _, caps = struct.unpack_from("<HHHI", body, 2)
        guid = body[12:28]
        dialects = [struct.unpack_from("<H", body, 36 + 2 * i)[0] for i in range(min(cnt, 64))
                    if 36 + 2 * i + 2 <= len(body)]
        chosen = next((d for d in SUPPORTED_DIALECTS if d in dialects), 0x0202)
        self.dialect = chosen
        self.emit("negotiate", smb_version=2, dialects=[f"0x{d:04x}" for d in dialects], security_mode=secmode,
                  capabilities=f"0x{caps:08x}", client_guid=str(uuid.UUID(bytes_le=guid)) if len(guid) == 16 else "",
                  chosen=f"0x{chosen:04x}")
        return self._negotiate_resp(chosen)

    def _session_setup(self, body: bytes) -> tuple[int, bytes]:
        def resp(flags: int, token: bytes) -> bytes:
            return struct.pack("<HHHH", 9, flags, 72, len(token)) + token

        if len(body) < 24:
            return S_INVALID_PARAMETER, resp(0, b"")
        soff, slen = struct.unpack_from("<HH", body, 12)
        blob = body[soff - 64: soff - 64 + slen] if soff >= 64 else b""
        tok = inspect_token(blob)
        if tok["kind"] != "ntlm":
            self.emit("auth", mechanism=tok["kind"], token_b64=b64_preview(blob, 1024))
            if tok["kind"] == "empty" and self.hp.auth_mode == "guest":
                return S_MORE, resp(0, spnego_init_hint())
            return S_LOGON_FAILURE, resp(0, b"")
        self.spnego = tok["spnego"]
        phase, out, info = self.ntlm.step(tok["ntlm"])
        if phase == "negotiate":
            if not self.session_id:
                self.session_id = int.from_bytes(os.urandom(8), "little") | 1
            self.emit("ntlm_negotiate", **info)
            return S_MORE, resp(0, spnego_resp(1, out) if self.spnego else out)
        if phase == "authenticate":
            self.emit("auth", mechanism="ntlm", **info)
            if self.hp.auth_mode == "guest":
                self.authed = True
                return S_OK, resp(0x0001, spnego_resp(0, None, False) if self.spnego else b"")
            return S_LOGON_FAILURE, resp(0, spnego_resp(2, None, False) if self.spnego else b"")
        self.emit("auth", mechanism="ntlm", phase="invalid", **info)
        return S_LOGON_FAILURE, resp(0, b"")

    def _tree_connect(self, body: bytes, reply, err) -> bytes:
        if len(body) < 8:
            return reply(S_INVALID_PARAMETER, err)
        poff, plen = struct.unpack_from("<HH", body, 4)
        path = _u16(body[poff - 64: poff - 64 + min(plen, 1024)]) if poff >= 64 else ""
        share = path.rsplit("\\", 1)[-1].upper()[:80]
        ok = share in self.hp.shares
        self.emit("tree_connect", path=path, share=share, granted=ok)
        if not ok:
            return reply(S_BAD_NETWORK_NAME, err)
        tid = self.next_tree
        self.next_tree += 1
        self.trees[tid] = share
        stype = 0x02 if share == "IPC$" else 0x01
        return reply(S_OK, struct.pack("<HBBIII", 16, stype, 0, 0x00000030 if stype == 1 else 0, 0, 0x001F01FF),
                     tree_id=tid)

    def _create(self, body: bytes, share: str) -> None:
        if len(body) < 56:
            return
        imp = struct.unpack_from("<I", body, 4)[0]
        access, attrs, shacc, disp, opts, noff, nlen = struct.unpack_from("<IIIIIHH", body, 24)
        name = _u16(body[noff - 64: noff - 64 + min(nlen, 4096)]) if noff >= 64 else ""
        self.emit("create", share=share, path=name, pipe=share == "IPC$", desired_access=f"0x{access:08x}",
                  disposition=DISPOSITION.get(disp, str(disp)), create_options=f"0x{opts:08x}",
                  attributes=f"0x{attrs:08x}", impersonation=imp, write=bool(access & 0x40000116))

    def _ioctl(self, body: bytes, share: str, reply, err) -> bytes:
        if len(body) < 56:
            return reply(S_INVALID_PARAMETER, err)
        ctl = struct.unpack_from("<I", body, 4)[0]
        ioff, ilen = struct.unpack_from("<II", body, 24)
        data = body[ioff - 64: ioff - 64 + min(ilen, 4096)] if ioff >= 64 else b""
        info = {"ctl_code": f"0x{ctl:08x}", "ctl_name": FSCTL.get(ctl, ""), "share": share,
                "input_b64": b64_preview(data, 1024)}
        if ctl == 0x00060194 and len(data) > 2:
            info["dfs_path"] = _u16(data[2:]).rstrip("\x00")[:512]
        self.emit("ioctl", **info)
        if ctl == 0x00060194:
            return reply(S_NOT_FOUND, err)
        return reply(S_NOT_SUPPORTED if ctl == 0x00140204 else S_ACCESS_DENIED, err)


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()
