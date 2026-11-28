"""Entry point of the Windows-service sensor (SMB / LDAP / WinRM).

Runs in its own container (see docker-compose.yml) so that these protocol
emulators are isolated from the HTTP/SSH sensor and log to a separate file.
"""
from __future__ import annotations

import asyncio
import logging
import os
import resource
import signal
import ssl

from . import config
from .config import _bool, _int, _str
from .eventlog import EventLog, ConnLimiter, Quarantine
from .ldap import LDAPHoneypot
from .ntlm import Identity
from .smb import SMBHoneypot
from .web import ensure_tls_cert
from .winrm import WinRMHoneypot


def _mode(name: str, default: str, allowed: tuple[str, ...]) -> str:
    v = _str(name, default, 16).lower()
    return v if v in allowed else default


def _tls(cfg) -> ssl.SSLContext:
    cert, key = ensure_tls_cert(cfg)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


async def amain() -> None:
    cfg = config.load()
    if os.geteuid() == 0:
        raise SystemExit("refusing to run as root")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    logging.basicConfig(level=logging.WARNING)
    ident = Identity(_str("WIN_DOMAIN", "CORP", 15), _str("WIN_DNS_DOMAIN", "corp.local", 128),
                     _str("WIN_HOSTNAME", "FS01", 15))
    timeout = _int("WIN_CONN_TIMEOUT", 600, 10, 3600)
    log = EventLog(cfg)
    limiter = ConnLimiter(cfg)
    quarantine = Quarantine(cfg)
    need_tls = _bool("ENABLE_LDAPS", True) or _bool("ENABLE_WINRMS", True)
    ctx = _tls(cfg) if need_tls else None

    servers = []
    enabled = {}
    if _bool("ENABLE_SMB", True):
        shares = [s.strip() for s in _str("SMB_SHARES", "C$,ADMIN$,Users,Public,Backup", 512).split(",") if s.strip()]
        servers.append(await SMBHoneypot(cfg, log, limiter, quarantine, ident, 4445,
                                         _mode("SMB_AUTH_MODE", "guest", ("guest", "none")), shares[:32],
                                         timeout).start())
        enabled["smb"] = 4445
    ldap_port = 10389 if _bool("ENABLE_LDAP", True) else 0
    ldaps_port = 10636 if _bool("ENABLE_LDAPS", True) else 0
    if ldap_port or ldaps_port:
        servers += await LDAPHoneypot(cfg, log, limiter, quarantine, ident, ldap_port, ldaps_port, ctx,
                                      _mode("LDAP_BIND_MODE", "any", ("any", "anonymous", "none")), timeout).start()
        enabled.update(ldap=ldap_port, ldaps=ldaps_port)
    winrm_port = 5985 if _bool("ENABLE_WINRM", True) else 0
    winrms_port = 5986 if _bool("ENABLE_WINRMS", True) else 0
    if winrm_port or winrms_port:
        servers += await WinRMHoneypot(cfg, log, limiter, quarantine, ident, winrm_port, winrms_port, ctx,
                                       _mode("WINRM_AUTH_MODE", "any", ("any", "none")), timeout).start()
        enabled.update(winrm=winrm_port, winrms=winrms_port)
    log.emit("sensor", "start", component="windows", domain=ident.domain, hostname=ident.hostname, **enabled)
    print(f"[winsensor] listening {enabled}", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    log.emit("sensor", "stop", component="windows")
    for s in servers:
        s.close()


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
