"""SSH honeypot built on asyncssh.

* every authentication attempt (password / public key / keyboard-interactive)
  is logged; login policy is configurable
* with SSH_MIN_ATTEMPTS < SSH_MAX_ATTEMPTS each source IP gets in after a random
  number of password attempts (counted across its connections), so scanners keep
  sending credentials before they "find" a working one; the accepted credential
  then keeps working for that IP
* SFTP, SCP, port forwarding (local + remote), agent and X11 forwarding are
  all refused (attempts are logged as IOCs)
* sessions are served by the emulated shell in ``fakeshell`` - nothing is
  ever executed on the host
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import random
import time
import uuid
from collections import OrderedDict

import asyncssh

from .config import Config
from .eventlog import EventLog, ConnLimiter, Quarantine, b64_preview
from .fakeshell import Shell, ShellCtx, ExitShell, to_terminal, enc
from .vfs import VFS, build_base

MOTD = (
    "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
    " * Documentation:  https://help.ubuntu.com\n"
    " * Management:     https://landscape.canonical.com\n"
    " * Support:        https://ubuntu.com/pro\n\n"
    "Last login: Mon Nov 24 09:12:44 2025 from 10.0.2.2\n"
)

# a short, deterministic list used when SSH_AUTH_MODE=list
DEFAULT_CRED_FILE = "/app/credentials.txt"


def _load_creds() -> set[tuple[str, str]]:
    path = os.environ.get("SSH_CRED_FILE", DEFAULT_CRED_FILE)
    creds: set[tuple[str, str]] = set()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for ln in fh.read(1024 * 1024).splitlines():
                if ":" in ln and not ln.startswith("#"):
                    u, _, p = ln.partition(":")
                    creds.add((u, p))
    except OSError:
        creds = {("root", "root"), ("root", "123456"), ("root", "password"), ("admin", "admin")}
    return creds


class AttemptTracker:
    """Per source IP password-attempt counter with a random success threshold.

    Bounded in memory (oldest IPs are dropped) and forgotten after ``window`` seconds
    without attempts.  The threshold is drawn with the system RNG, so it cannot be
    predicted from earlier sessions.
    """

    MAX_IPS = 20000
    MAX_ACCEPTED = 8

    def __init__(self, window: int, rng: random.Random | None = None) -> None:
        self.window = window
        self.rng = rng or random.SystemRandom()
        self.ips: OrderedDict[str, dict] = OrderedDict()

    def _state(self, ip: str, lo: int, hi: int, now: float) -> dict:
        st = self.ips.get(ip)
        if st is None or now - st["last"] > self.window:
            st = {"count": 0, "need": self.rng.randint(lo, hi), "last": now, "accepted": []}
        self.ips[ip] = st
        self.ips.move_to_end(ip)
        while len(self.ips) > self.MAX_IPS:
            self.ips.popitem(last=False)
        return st

    def attempt(self, ip: str, cred: tuple[str, str], lo: int, hi: int, require=None,
                now: float | None = None) -> tuple[bool, int, int]:
        """Count one attempt.  Returns (success, attempt number for this IP, attempts needed).

        ``require`` (optional predicate on the credential) must also hold for success
        (SSH_AUTH_MODE=list); it does not start a new round.
        """
        now = time.monotonic() if now is None else now
        st = self._state(ip, lo, max(lo, hi), now)
        st["last"] = now
        if cred in st["accepted"]:
            return True, st["count"], st["need"]
        st["count"] += 1
        count, need = st["count"], st["need"]
        if count < need or (require is not None and not require(cred)):
            return False, count, need
        st["accepted"] = (st["accepted"] + [cred])[-self.MAX_ACCEPTED:]
        # a different credential from the same IP has to go through a new random round
        st["count"], st["need"] = 0, self.rng.randint(lo, max(lo, hi))
        return True, count, need


def ensure_host_keys(cfg: Config) -> list[str]:
    kdir = os.path.join(cfg.data_dir, "ssh")
    os.makedirs(kdir, mode=0o700, exist_ok=True)
    paths = []
    for alg, name in (("ssh-ed25519", "ssh_host_ed25519_key"), ("ssh-rsa", "ssh_host_rsa_key")):
        p = os.path.join(kdir, name)
        if not os.path.exists(p):
            key = asyncssh.generate_private_key(alg, key_size=3072) if alg == "ssh-rsa" else asyncssh.generate_private_key(alg)
            key.write_private_key(p)
            os.chmod(p, 0o600)
        paths.append(p)
    return paths


class SSHHoneypot:
    def __init__(self, cfg: Config, log: EventLog, limiter: ConnLimiter, quarantine: Quarantine,
                 control=None) -> None:
        self.cfg = cfg
        self.log = log
        self.limiter = limiter
        self.quarantine = quarantine
        self.control = control
        self.base_fs = build_base(cfg.ssh_hostname)
        self.creds = _load_creds() if cfg.ssh_auth_mode == "list" else set()
        self.tracker = AttemptTracker(cfg.ssh_attempt_window)

    def attempt_range(self) -> tuple[int, int]:
        if self.control is not None:
            v = self.control.values()
            return v["ssh_min_attempts"], v["ssh_max_attempts"]
        return self.cfg.ssh_min_attempts, self.cfg.ssh_max_attempts

    async def start(self):
        keys = ensure_host_keys(self.cfg)
        return await asyncssh.create_server(
            lambda: _Server(self),
            host="0.0.0.0",
            port=self.cfg.ssh_port,
            server_host_keys=keys,
            server_version=self.cfg.ssh_version,
            process_factory=None,
            session_factory=None,
            sftp_factory=None,
            allow_scp=False,
            agent_forwarding=False,
            x11_forwarding=False,
            allow_pty=True,
            line_editor=True,
            line_history=0,
            max_line_length=4096,
            login_timeout=self.cfg.ssh_login_timeout,
            keepalive_interval=0,
            reuse_address=True,
            encoding="utf-8",
            errors="replace",
        )


class _Server(asyncssh.SSHServer):
    def __init__(self, hp: SSHHoneypot) -> None:
        self.hp = hp
        self.conn: asyncssh.SSHServerConnection | None = None
        self.sid = uuid.uuid4().hex[:16]
        self.src_ip = "?"
        self.src_port = 0
        self.dst_port = 0
        self.attempts = 0
        self.ip_attempt: int | None = None
        self.needed: int | None = None
        self.username = ""
        self.password = None
        self.acquired = False
        self.started = time.time()

    # ---------------------------------------------------------- connection
    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("?", 0)
        sock = conn.get_extra_info("sockname") or ("?", 0)
        self.src_ip, self.src_port, self.dst_port = str(peer[0]), int(peer[1]), int(sock[1])
        if not self.hp.limiter.acquire(self.src_ip):
            conn.abort()
            return
        self.acquired = True
        self.emit("connect")
        loop = asyncio.get_running_loop()
        loop.call_later(self.hp.cfg.ssh_max_session, self._hard_timeout)

    def _hard_timeout(self) -> None:
        if self.conn is not None:
            self.emit("session_timeout")
            self.conn.close()

    def connection_lost(self, exc) -> None:
        if self.acquired:
            self.hp.limiter.release(self.src_ip)
            self.acquired = False
        self.emit("disconnect", duration=round(time.time() - self.started, 2),
                  reason=type(exc).__name__ if exc else None)

    def emit(self, event: str, **fields) -> None:
        self.hp.log.emit("ssh", event, src_ip=self.src_ip, src_port=self.src_port,
                         dst_port=self.dst_port, session=self.sid, **fields)

    # -------------------------------------------------------------- auth
    def begin_auth(self, username: str) -> bool:
        self.username = username[:64]
        conn = self.conn
        if conn is not None:
            self.emit("client_info", client_version=_s(conn.get_extra_info("client_version")),
                      username=self.username)
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def kbdint_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        try:
            fp = key.get_fingerprint("sha256")
            alg = key.get_algorithm()
            pub = key.export_public_key("openssh").decode("ascii", "replace").strip()
        except Exception:
            fp, alg, pub = "?", "?", ""
        self.emit("auth_publickey", username=username, fingerprint=fp, key_type=alg, public_key=pub[:2048], success=False)
        return False  # force password auth so we capture credentials

    def _decide(self, username: str, password: str) -> bool:
        cfg = self.hp.cfg
        self.attempts += 1
        self.ip_attempt = self.needed = None
        if cfg.ssh_auth_mode == "none":
            return False
        lo, hi = self.hp.attempt_range()
        require = (lambda c: c in self.hp.creds) if cfg.ssh_auth_mode == "list" else None
        ok, self.ip_attempt, self.needed = self.hp.tracker.attempt(
            self.src_ip, (username[:256], password[:256]), lo, hi, require)
        return ok

    def _auth_fields(self) -> dict:
        if self.ip_attempt is None:
            return {}
        return {"ip_attempt": self.ip_attempt, "attempts_needed": self.needed}

    def validate_password(self, username: str, password: str) -> bool:
        ok = self._decide(username, password)
        self.emit("auth_password", username=username, password=password, success=ok, attempt=self.attempts,
                  **self._auth_fields())
        if ok:
            self.username, self.password = username[:64], password
        return ok

    def get_kbdint_challenge(self, username, lang, submethods):
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username, responses):
        pw = responses[0] if responses else ""
        if isinstance(pw, bytes):
            pw = pw.decode("utf-8", "backslashreplace")
        ok = self._decide(username, pw)
        self.emit("auth_password", username=username, password=pw, success=ok, attempt=self.attempts,
                  method="keyboard-interactive", **self._auth_fields())
        if ok:
            self.username, self.password = username[:64], pw
        return ok

    # --------------------------------------------- refuse everything else
    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        self.emit("forward_request", kind="direct-tcpip", dest_host=_s(dest_host), dest_port=dest_port)
        return False

    def server_requested(self, listen_host, listen_port):
        self.emit("forward_request", kind="tcpip-forward", listen_host=_s(listen_host), listen_port=listen_port)
        return False

    def unix_connection_requested(self, dest_path):
        self.emit("forward_request", kind="direct-streamlocal", dest_path=_s(dest_path))
        return False

    def unix_server_requested(self, listen_path):
        return False

    def session_requested(self):
        return _Session(self)


def _s(v) -> str | None:
    if v is None:
        return None
    if isinstance(v, bytes):
        return v.decode("utf-8", "backslashreplace")
    return str(v)


class _Session(asyncssh.SSHServerSession):
    """Session served by the emulated shell (asyncssh line editor handles echo)."""

    def __init__(self, server: _Server) -> None:
        self.srv = server
        self.chan: asyncssh.SSHServerChannel | None = None
        self.buf = ""
        self.term = None
        self.cmd_count = 0
        self.closed = False
        self.idle_handle = None
        user = server.username or "root"
        self.ctx = ShellCtx(
            username=user if user.replace("-", "").replace("_", "").isalnum() else "root",
            hostname=server.hp.cfg.ssh_hostname,
            vfs=VFS(server.hp.base_fs),
            on_event=self._on_shell_event,
        )
        self.ctx.cwd = self.ctx.home
        if not self.ctx.vfs.isdir(self.ctx.home):
            self.ctx.vfs.nodes[self.ctx.home] = self.ctx.vfs.nodes["/home/ubuntu"]
        self.ctx.env.update({
            "HOME": self.ctx.home, "USER": self.ctx.username, "SHELL": "/bin/bash", "LANG": "C.UTF-8",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "PWD": self.ctx.home,
            "TERM": "xterm-256color", "HOSTNAME": self.ctx.hostname, "LOGNAME": self.ctx.username,
        })
        self.shell = Shell(self.ctx)

    # ---------------------------------------------------------- plumbing
    def connection_made(self, chan) -> None:
        self.chan = chan
        self._touch()

    def _touch(self) -> None:
        if self.idle_handle:
            self.idle_handle.cancel()
        self.idle_handle = asyncio.get_running_loop().call_later(self.srv.hp.cfg.ssh_idle_timeout, self._idle)

    def _idle(self) -> None:
        self.srv.emit("idle_timeout")
        self._close(0)

    def pty_requested(self, term_type, term_size, term_modes) -> bool:
        self.term = _s(term_type)
        self.srv.emit("pty", term=self.term, size=list(term_size)[:4] if term_size else None)
        return True

    def subsystem_requested(self, subsystem) -> bool:
        self.srv.emit("subsystem_request", subsystem=_s(subsystem))
        return False

    def shell_requested(self) -> bool:
        self.srv.emit("shell_start", username=self.ctx.username, password=self.srv.password)
        asyncio.get_running_loop().call_soon(self._banner)
        return True

    def exec_requested(self, command) -> bool:
        cmd = _s(command) or ""
        self.srv.emit("exec", command=cmd)
        asyncio.get_running_loop().call_soon(self._run_exec, cmd)
        return True

    def _write(self, text: str) -> None:
        if self.chan is None or self.closed:
            return
        data = to_terminal(text)
        if self.term is not None:
            data = data.replace("\r\n", "\n").replace("\n", "\r\n")
        try:
            self.chan.write(data)
        except Exception:
            pass

    def _banner(self) -> None:
        self._write(MOTD + "\n" + self.ctx.prompt())

    def _run_exec(self, cmd: str) -> None:
        out, rc = self._execute(cmd)
        self._write(out)
        self._close(rc)

    def _close(self, rc: int) -> None:
        if self.closed or self.chan is None:
            return
        self.closed = True
        self._flush_payloads()
        try:
            self.chan.exit(rc)
        except Exception:
            pass

    # ------------------------------------------------------------- input
    def data_received(self, data: str, datatype) -> None:
        self._touch()
        if self.closed:
            return
        # raw input as delivered by the client / line editor (keystroke log)
        self.srv.emit("input", data=data[:4096], size=len(data))
        self.buf += data
        if len(self.buf) > 64 * 1024:
            self.buf = self.buf[-64 * 1024:]
        while "\n" in self.buf or "\r" in self.buf:
            idx = min(i for i in (self.buf.find("\n"), self.buf.find("\r")) if i >= 0)
            cmd, self.buf = self.buf[:idx], self.buf[idx + 1:]
            if self.buf.startswith("\n"):
                self.buf = self.buf[1:]
            out, rc = self._execute(cmd)
            if self.closed:
                return
            if rc == -1:
                self._write(out)
                self._close(0)
                return
            self._write(out + self.ctx.prompt())

    def eof_received(self) -> bool:
        if self.buf:
            out, _ = self._execute(self.buf)
            self._write(out)
            self.buf = ""
        self._close(0)
        return False

    def break_received(self, msec) -> bool:
        self._write("^C\n" + self.ctx.prompt())
        return True

    def signal_received(self, signal) -> None:
        pass

    def terminal_size_changed(self, *a) -> None:
        pass

    def connection_lost(self, exc) -> None:
        if self.idle_handle:
            self.idle_handle.cancel()
        self._flush_payloads()
        self.closed = True

    # -------------------------------------------------------------- shell
    def _execute(self, cmd: str) -> tuple[str, int]:
        cmd = cmd.strip("\x00")
        if not cmd.strip():
            return "", 0
        self.cmd_count += 1
        if self.cmd_count > self.srv.hp.cfg.ssh_max_cmds:
            return "Connection to host closed.\n", -1
        self.ctx.history.append(cmd[:1024])
        t0 = time.time()
        try:
            res = self.shell.run_line(cmd)
            out, rc = res.out + res.err, res.rc
        except ExitShell:
            self.srv.emit("command", command=cmd, output="logout", rc=0)
            return "logout\n", -1
        self.srv.emit("command", command=cmd, output=out[:4096], rc=rc, cwd=self.ctx.cwd,
                      ms=round((time.time() - t0) * 1000, 1))
        return out, rc

    def _on_shell_event(self, kind: str, **fields) -> None:
        data = fields.pop("data", None)
        if isinstance(data, (bytes, bytearray)):
            q = self.srv.hp.quarantine.store(bytes(data))
            fields.update(sha256=q["sha256"], md5=q["md5"], size=q["size"], stored=q["stored"],
                          preview=bytes(data[:2048]).decode("utf-8", "backslashreplace"))
        self.srv.emit("shell_" + kind, **fields)

    def _flush_payloads(self) -> None:
        dirty, self.ctx.dirty = self.ctx.dirty, set()
        for p in sorted(dirty)[:200]:
            node = self.ctx.vfs.get(p)
            if node is not None and node.kind == "f" and node.data:
                self._on_shell_event("file_created", path=p, data=node.data, mode=oct(node.mode))
