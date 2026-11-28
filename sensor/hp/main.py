"""Sensor entry point."""
from __future__ import annotations

import asyncio
import logging
import os
import resource
import signal

from . import config
from .eventlog import EventLog, ConnLimiter, Quarantine
from .web import WebHoneypot
from .ssh_server import SSHHoneypot


async def amain() -> None:
    cfg = config.load()
    if os.geteuid() == 0:
        raise SystemExit("refusing to run as root")
    # keep crash dumps from leaking memory contents
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("asyncssh").setLevel(logging.WARNING)

    log = EventLog(cfg)
    limiter = ConnLimiter(cfg)
    quarantine = Quarantine(cfg)
    servers = []
    servers += await WebHoneypot(cfg, log, limiter, quarantine).start()
    if cfg.enable_ssh:
        servers.append(await SSHHoneypot(cfg, log, limiter, quarantine).start())
    log.emit("sensor", "start", http=cfg.enable_http and cfg.http_port, https=cfg.enable_https and cfg.https_port,
             ssh=cfg.enable_ssh and cfg.ssh_port, ssh_auth_mode=cfg.ssh_auth_mode)
    print(f"[sensor] listening http={cfg.http_port} https={cfg.https_port} ssh={cfg.ssh_port}", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    log.emit("sensor", "stop")
    for s in servers:
        s.close()


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
