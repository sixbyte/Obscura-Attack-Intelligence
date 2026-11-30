"""HTTP / HTTPS honeypot.

A deliberately tiny, hand-rolled HTTP/1.x reader: it never interprets the
request beyond picking one of the pre-rendered pages of the active decoy site
(see ``decoys``: no file serving, no templating of attacker data), and answers
unknown paths with the decoy's main page and ``200 OK``.  The decoy can be
switched at runtime from the admin UI (read-only ``control`` file).  All reads
are bounded in size and time.  Raw non-HTTP payloads are logged as well.
"""
from __future__ import annotations

import asyncio
import datetime as _dt
import hashlib
import os
import secrets
import ssl
import uuid
from email.utils import formatdate
from urllib.parse import urlsplit, parse_qsl

from .config import Config
from .decoys import DECOYS, DecoySite, Page
from .eventlog import EventLog, ConnLimiter, Quarantine, b64_preview

STATUS_TEXT = {200: "OK", 302: "Found", 401: "Unauthorized"}

HTTP_METHOD_CHARS = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ-_")


class _TooLarge(Exception):
    pass


def ensure_tls_cert(cfg: Config) -> tuple[str, str]:
    """Return (cert, key) paths, generating a self signed pair on first run."""
    tls_dir = os.path.join(cfg.data_dir, "tls")
    os.makedirs(tls_dir, mode=0o700, exist_ok=True)
    cert_path = os.path.join(tls_dir, "cert.pem")
    key_path = os.path.join(tls_dir, "key.pem")
    if os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cfg.tls_cn)])
    now = _dt.datetime.now(_dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(days=30))
        .not_valid_after(now + _dt.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cfg.tls_cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


class WebHoneypot:
    def __init__(self, cfg: Config, log: EventLog, limiter: ConnLimiter, quarantine: Quarantine,
                 control=None) -> None:
        self.cfg = cfg
        self.log = log
        self.limiter = limiter
        self.quarantine = quarantine
        self.control = control
        apache_body = None
        custom = os.environ.get("HTTP_RESPONSE_FILE", "")
        if custom and os.path.isfile(custom) and os.path.getsize(custom) <= 1024 * 1024:
            with open(custom, "rb") as fh:
                apache_body = fh.read()
        # every decoy is rendered once up front; switching only changes which one is used
        self.sites = {name: DecoySite(name, cfg.web_site_name, cfg.ssh_hostname, apache_body) for name in DECOYS}

    def site(self) -> DecoySite:
        name = self.control.get("web_decoy") if self.control is not None else self.cfg.web_decoy
        return self.sites.get(name) or self.sites["apache"]

    # ------------------------------------------------------------------ TLS
    def ssl_context(self) -> ssl.SSLContext:
        cert, key = ensure_tls_cert(self.cfg)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        ctx.set_alpn_protocols(["http/1.1"])

        def _sni(sslobj, server_name, _ctx):  # record SNI for IOC purposes
            sslobj.sni = server_name  # type: ignore[attr-defined]
            return None

        ctx.sni_callback = _sni
        return ctx

    async def start(self) -> list[asyncio.base_events.Server]:
        servers = []
        if self.cfg.enable_http:
            servers.append(
                await asyncio.start_server(
                    lambda r, w: self._handle(r, w, "http"), host="0.0.0.0",
                    port=self.cfg.http_port, limit=self.cfg.http_max_header_bytes + 1024,
                )
            )
        if self.cfg.enable_https:
            servers.append(
                await asyncio.start_server(
                    lambda r, w: self._handle(r, w, "https"), host="0.0.0.0",
                    port=self.cfg.https_port, ssl=self.ssl_context(),
                    ssl_handshake_timeout=10, limit=self.cfg.http_max_header_bytes + 1024,
                )
            )
        return servers

    # ------------------------------------------------------------- request
    async def _read_head(self, reader: asyncio.StreamReader) -> bytes:
        buf = b""
        while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
            chunk = await reader.read(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > self.cfg.http_max_header_bytes:
                raise _TooLarge(buf)
        return buf

    async def _read_exact_capped(self, reader, n: int, cap: int) -> tuple[bytes, int]:
        """Read n bytes, keep at most cap, return (kept, total_read)."""
        kept = bytearray()
        total = 0
        hard_limit = cap + 64 * 1024  # do not drain gigabytes from a hostile client
        while total < n and total < hard_limit:
            chunk = await reader.read(min(65536, n - total))
            if not chunk:
                break
            total += len(chunk)
            room = cap - len(kept)
            if room > 0:
                kept += chunk[:room]
        return bytes(kept), total

    async def _read_chunked(self, reader, initial: bytes, cap: int) -> tuple[bytes, int, bool]:
        """Very defensive chunked decoder. Returns (body, wire_bytes, complete)."""
        buf = bytearray(initial)
        body = bytearray()
        wire = 0
        while True:
            while b"\r\n" not in buf:
                if len(buf) > 1024:
                    return bytes(body), wire, False
                chunk = await reader.read(4096)
                if not chunk:
                    return bytes(body), wire, False
                buf += chunk
            line, _, rest = bytes(buf).partition(b"\r\n")
            buf = bytearray(rest)
            try:
                size = int(line.split(b";")[0].strip() or b"0", 16)
            except ValueError:
                return bytes(body), wire, False
            if size < 0 or size > 16 * 1024 * 1024:
                return bytes(body), wire, False
            if size == 0:
                return bytes(body), wire, True
            while len(buf) < size + 2:
                if len(body) + len(buf) > cap + 64 * 1024:
                    return bytes(body), wire, False
                chunk = await reader.read(65536)
                if not chunk:
                    return bytes(body), wire, False
                buf += chunk
            data = bytes(buf[:size])
            buf = bytearray(buf[size + 2:])
            wire += size
            room = cap - len(body)
            if room > 0:
                body += data[:room]
            if wire > cap + 64 * 1024:
                return bytes(body), wire, False

    def _response(self, keep_head_only: bool, page: Page | None = None) -> bytes:
        page = page or self.site().default
        body = b"" if keep_head_only else page.body
        lines = [
            f"HTTP/1.1 {page.status} {STATUS_TEXT.get(page.status, 'OK')}",
            f"Date: {formatdate(usegmt=True)}",
            f"Server: {self.cfg.http_server_header}",
            f"Content-Type: {page.ctype}",
            f"Content-Length: {len(page.body)}",
        ]
        lines += [f"{k}: {v}" for k, v in page.headers]
        if page.session_cookie:
            lines.append(f"Set-Cookie: {page.session_cookie}={secrets.token_hex(16)}; Path=/; HttpOnly; SameSite=Lax")
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii", "replace")
        return head + body

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, proto: str) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        sock = writer.get_extra_info("sockname") or ("?", 0)
        src_ip, src_port = str(peer[0]), int(peer[1])
        if not self.limiter.acquire(src_ip):
            writer.close()
            return
        conn_id = uuid.uuid4().hex[:16]
        base = {"src_ip": src_ip, "src_port": src_port, "dst_port": int(sock[1]), "conn": conn_id}
        sslobj = writer.get_extra_info("ssl_object")
        if sslobj is not None:
            base["tls"] = {
                "sni": getattr(sslobj, "sni", None),
                "version": sslobj.version(),
                "cipher": (sslobj.cipher() or [None])[0],
            }
        try:
            await asyncio.wait_for(self._process(reader, writer, proto, base), self.cfg.http_timeout)
        except asyncio.TimeoutError:
            self.log.emit(proto, "timeout", **base)
        except (ConnectionError, ssl.SSLError, OSError):
            pass
        except Exception as exc:  # never let one client crash the sensor
            self.log.emit(proto, "error", error=type(exc).__name__, **base)
        finally:
            self.limiter.release(src_ip)
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), 3)
            except Exception:
                pass

    async def _process(self, reader, writer, proto: str, base: dict) -> None:
        try:
            raw = await self._read_head(reader)
        except _TooLarge as exc:
            raw = exc.args[0]
            self.log.emit(proto, "oversized_header", raw_b64=b64_preview(raw, 4096), size=len(raw), **base)
            writer.write(self._response(False))
            await writer.drain()
            return
        if not raw:
            self.log.emit(proto, "connect_no_data", **base)
            return

        sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
        head, _, rest = raw.partition(sep)
        lines = head.replace(b"\r\n", b"\n").split(b"\n")
        request_line = lines[0]
        parts = request_line.split(b" ")
        is_http = (
            len(parts) >= 2
            and 0 < len(parts[0]) <= 32
            and all(c in HTTP_METHOD_CHARS for c in parts[0])
        )
        if not is_http:
            self.log.emit(proto, "raw", raw_b64=b64_preview(raw, 4096), size=len(raw), **base)
            writer.write(self._response(False))
            await writer.drain()
            return

        method = parts[0].decode("ascii", "replace")
        target = b" ".join(parts[1:-1] if len(parts) > 2 else parts[1:2]).decode("utf-8", "backslashreplace")
        version = parts[-1].decode("ascii", "replace") if len(parts) > 2 else "HTTP/0.9"

        headers: list[list[str]] = []
        hmap: dict[str, str] = {}
        for ln in lines[1:200]:
            if b":" not in ln:
                continue
            k, _, v = ln.partition(b":")
            ks = k.strip().decode("latin-1")
            vs = v.strip().decode("utf-8", "backslashreplace")
            headers.append([ks, vs])
            hmap.setdefault(ks.lower(), vs)

        body = b""
        wire_len = 0
        complete = True
        cap = self.cfg.http_max_body_bytes
        if "chunked" in hmap.get("transfer-encoding", "").lower():
            body, wire_len, complete = await self._read_chunked(reader, rest, cap)
        else:
            try:
                clen = int(hmap.get("content-length", "0").strip() or 0)
            except ValueError:
                clen = 0
            clen = max(0, clen)
            if clen:
                pre = rest[:clen]
                more, got = (b"", 0)
                if len(pre) < clen:
                    more, got = await self._read_exact_capped(reader, clen - len(pre), max(0, cap - len(pre)))
                body = (pre + more)[:cap]
                wire_len = len(pre) + got
                complete = wire_len >= clen
            else:
                body = rest[:cap]
                wire_len = len(rest)

        try:
            split = urlsplit(target)
            path, query = split.path, split.query
            params = parse_qsl(query, keep_blank_values=True)[:100]
        except ValueError:
            path, query, params = target, "", []

        ev = dict(base)
        ev.update(
            method=method,
            target=target,
            path=path,
            query=query,
            params=params,
            version=version,
            host=hmap.get("host"),
            user_agent=hmap.get("user-agent"),
            headers=headers,
            body_len=wire_len,
            body_complete=complete,
            body_truncated=wire_len > len(body),
        )
        if body:
            ev["body_b64"] = b64_preview(body, self.cfg.http_log_body_bytes)
            ev["body_sha256"] = hashlib.sha256(body).hexdigest()
            q = self.quarantine.store(body)
            ev["body_stored"] = q["stored"]
            ev["body_md5"] = q["md5"]
        site = self.site()
        page = site.lookup(method, path)
        ev["decoy"] = site.name
        if page.status != 200:
            ev["status"] = page.status
        self.log.emit(proto, "request", **ev)

        writer.write(self._response(method == "HEAD", page))
        await writer.drain()
