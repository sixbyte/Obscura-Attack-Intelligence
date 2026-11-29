"""Who may reach the admin UI: Host names, source-IP allowlist and failed-login throttling.

Default deployment: the admin port is published on 127.0.0.1 only (ADMIN_BIND) and only loopback
Host names are accepted (DNS-rebinding guard).  When ADMIN_BIND is set to a non-loopback address
the UI is "exposed":
  * ADMIN_ALLOWED_HOSTS lists the extra names / IPs the UI may be addressed by (Host header);
    without it remote requests are refused (fail closed)
  * a source-IP allowlist (Settings page, stored in the DB) merged with ADMIN_ALLOW_CIDRS (env, also
    the recovery path) restricts who may connect at all; both empty = no source restriction
  * loopback peers are always allowed
The client address is the TCP peer.  X-Forwarded-For is only used when the peer is one of
ADMIN_TRUSTED_PROXIES (e.g. a local TLS reverse proxy).
"""
from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import time

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}
SETTING_KEY = "setting:admin_allow_cidrs"
MAX_ENTRIES = 100


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, "").replace(";", ",").replace(" ", ",").split(",") if x.strip()]


def parse_cidrs(items) -> tuple[list[str], list[str]]:
    """Normalised CIDRs and error messages for the invalid ones."""
    out, errs = [], []
    for raw in items:
        raw = str(raw).strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            errs.append(f"not an IP address or CIDR: {raw[:60]}")
            continue
        if str(net) not in out:
            out.append(str(net))
    if len(out) > MAX_ENTRIES:
        errs.append(f"at most {MAX_ENTRIES} entries")
    return out, errs


def _in(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in n for n in nets if n.version == addr.version)


def is_loopback(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def default_gateway() -> str:
    """The container's default gateway (Linux /proc), '' if unknown.  Connections that Docker's
    userland proxy forwards (e.g. from the host itself, or on Docker Desktop) appear to come from it."""
    try:
        with open("/proc/net/route", encoding="ascii") as fh:
            for line in fh.readlines()[1:]:
                f = line.split()
                if len(f) > 2 and f[1] == "00000000":
                    return str(ipaddress.IPv4Address(int(f[2], 16).to_bytes(4, "little")))
    except (OSError, ValueError):
        pass
    return ""


class Access:
    def __init__(self, db_path: str | None = None) -> None:
        self.bind = os.environ.get("ADMIN_BIND", "127.0.0.1").strip() or "127.0.0.1"
        self.exposed = not is_loopback(self.bind.strip("[]"))
        self.allowed_hosts = {h.lower() for h in _env_list("ADMIN_ALLOWED_HOSTS")}
        self.env_cidrs, bad = parse_cidrs(_env_list("ADMIN_ALLOW_CIDRS"))
        self.trusted, bad2 = parse_cidrs(_env_list("ADMIN_TRUSTED_PROXIES"))
        self.config_errors = bad + bad2
        self._trusted = [ipaddress.ip_network(c) for c in self.trusted]
        self.db_path = db_path
        self._cache: tuple[float, list] = (0.0, [])
        self.gateway = default_gateway()
        self.failures: dict[str, list[float]] = {}

    # ------------------------------------------------------------ host names
    def host_ok(self, host: str) -> bool:
        host = (host or "").lower()
        if host in LOOPBACK_HOSTS or f"[{host}]" in LOOPBACK_HOSTS:
            return True
        return self.exposed and (host in self.allowed_hosts or host.strip("[]") in self.allowed_hosts)

    # ------------------------------------------------------------ client ip
    def client_ip(self, peer: str | None, xff: str | None) -> str:
        peer = peer or ""
        if xff and self._trusted and _in(peer, self._trusted):
            for hop in reversed([h.strip() for h in xff.split(",")][:20]):
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    break
                if not _in(hop, self._trusted):
                    return hop
        return peer

    # ------------------------------------------------------------ allowlist
    def db_cidrs(self) -> list[str]:
        if not self.db_path:
            return []
        now = time.monotonic()
        if now - self._cache[0] < 3:
            return self._cache[1]
        cidrs: list[str] = []
        try:
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=5)
            try:
                row = conn.execute("SELECT v FROM state WHERE k=?", (SETTING_KEY,)).fetchone()
            finally:
                conn.close()
            if row:
                cidrs, _ = parse_cidrs(json.loads(row[0]))
        except (sqlite3.Error, ValueError, TypeError):
            cidrs = self._cache[1]  # keep the last good list on a transient error
        self._cache = (now, cidrs)
        return cidrs

    def effective(self, db_cidrs: list[str] | None = None) -> list[str]:
        cidrs = self.db_cidrs() if db_cidrs is None else db_cidrs
        return list(dict.fromkeys(cidrs + self.env_cidrs))

    def ip_allowed(self, ip: str, db_cidrs: list[str] | None = None) -> bool:
        """Loopback always; otherwise the IP must be in Settings list + ADMIN_ALLOW_CIDRS (none = no limit)."""
        if is_loopback(ip):
            return True
        cidrs = self.effective(db_cidrs)
        return not cidrs or _in(ip, [ipaddress.ip_network(c) for c in cidrs])

    def invalidate(self) -> None:
        self._cache = (0.0, [])

    # ------------------------------------------------------- failed logins
    def blocked(self, ip: str) -> bool:
        now = time.time()
        for k in list(self.failures):
            self.failures[k] = [t for t in self.failures[k] if now - t < 300]
            if not self.failures[k]:
                del self.failures[k]
        total = sum(len(v) for v in self.failures.values())
        return len(self.failures.get(ip, [])) >= 10 or total >= 200

    def failed(self, ip: str) -> None:
        self.failures.setdefault(ip, []).append(time.time())
