"""enricher: looks up who is behind a source IP (RDAP, reverse DNS, ASN, Tor exit) on request.

Runs in its own container (same image as the admin UI, non-root, read-only root FS, no ports) on
its own network, which the egress guard limits to outbound TCP 443 plus DNS to the resolvers in
ENRICH_DNS.  Like the rules-updater it talks to the admin UI only through a shared volume:

  admin writes    /enrich/queue.json          {"id": "...", "ips": ["198.51.100.7", ...]}
  enricher writes /enrich/results/<n>.json    one file per IP (the facts below)
                  /enrich/status.json         {"id", "state": "running|done|error", "done", "total", ...}

What is sent where (nothing else ever leaves the container):
  * RDAP over HTTPS: the IP itself, to the regional registry that IANA's bootstrap file names
    (data.iana.org, rdap.arin.net, rdap.db.ripe.net, rdap.apnic.net, rdap.lacnic.net,
    rdap.afrinic.net).  TLS verified, redirects only to those hosts, response size capped.
  * DNS to ENRICH_DNS: the IP's reverse name (PTR), the PTR host name (forward confirmation),
    Team Cymru's origin.asn.cymru.com / AS<n>.asn.cymru.com (IP -> ASN, AS name) and the Tor
    Project's dnsel.torproject.org (Tor exit check).

Every response is attacker-influenced (anyone controls their own reverse DNS, registry records are
free text): values are type checked and length limited here, validated again by the admin UI and
only ever rendered as escaped text.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .dnsclient import AAAA, A, PTR, TXT, DNSError, Resolver, reverse_name

SYNC = os.environ.get("ENRICH_SYNC_DIR", "/enrich")
RIR_HOSTS = ("rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net", "rdap.lacnic.net", "rdap.afrinic.net")
ALLOWED_HOSTS = ("data.iana.org",) + RIR_HOSTS
BOOTSTRAP = {4: "https://data.iana.org/rdap/ipv4.json", 6: "https://data.iana.org/rdap/ipv6.json"}
FALLBACK_RDAP = "https://rdap.arin.net/registry/"  # ARIN redirects to the right registry
MAX_BODY = 1024 * 1024
MAX_IPS = 200
S = 200  # max length of any text value


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _t(v, n: int = S) -> str:
    return v.strip()[:n] if isinstance(v, str) else ""


# --------------------------------------------------------------------- HTTPS
class _Conn(http.client.HTTPSConnection):
    """HTTPS to ``host`` at an address resolved by our own resolver (no system DNS in the container)."""

    def __init__(self, host: str, addr: str, timeout: float) -> None:
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self._addr = addr

    def connect(self) -> None:
        sock = socket.create_connection((self._addr, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def https_get_json(url: str, resolver: Resolver, accept: str = "application/rdap+json, application/json") -> dict:
    for _ in range(4):  # original request + up to 3 redirects
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        if u.scheme != "https" or host not in ALLOWED_HOSTS or u.port not in (None, 443):
            raise ValueError(f"host not allowed: {host}")
        addrs = resolver.query(host, A)
        if not addrs:
            raise ValueError(f"cannot resolve {host}")
        conn = _Conn(host, addrs[0], timeout=20)
        try:
            path = u.path + (f"?{u.query}" if u.query else "")
            conn.request("GET", path or "/", headers={"Accept": accept, "User-Agent": "obscura-enricher"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                url = resp.getheader("Location", "")
                continue
            if resp.status == 404:
                return {}
            if resp.status != 200:
                raise ValueError(f"HTTP {resp.status} from {host}")
            body = resp.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise ValueError("response too large")
            doc = json.loads(body)
            return doc if isinstance(doc, dict) else {}
        finally:
            conn.close()
    raise ValueError("too many redirects")


# ---------------------------------------------------------------------- RDAP
def rdap_base(ip: str, bootstrap: dict) -> str:
    """Registry RDAP base URL for an IP from IANA's bootstrap file (fallback: ARIN, which redirects)."""
    addr = ipaddress.ip_address(ip)
    best, best_len = None, -1
    for service in (bootstrap.get("services") or [])[:500]:
        if not (isinstance(service, list) and len(service) == 2):
            continue
        prefixes, urls = service
        url = next((x for x in urls if isinstance(x, str) and x.startswith("https://")), None)
        if not url or (urlsplit(url).hostname or "").lower() not in RIR_HOSTS:
            continue
        for p in prefixes[:2000]:
            try:
                net = ipaddress.ip_network(p, strict=False)
            except (ValueError, TypeError):
                continue
            if net.version == addr.version and addr in net and net.prefixlen > best_len:
                best, best_len = url, net.prefixlen
    base = best or FALLBACK_RDAP
    return base if base.endswith("/") else base + "/"


def _vcard_fn(entity: dict) -> str:
    vc = entity.get("vcardArray")
    if isinstance(vc, list) and len(vc) == 2 and isinstance(vc[1], list):
        for prop in vc[1][:50]:
            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                return _t(prop[3])
    return ""


def _org(doc: dict) -> str:
    ents = [e for e in (doc.get("entities") or [])[:30] if isinstance(e, dict)]
    for role in ("registrant", "administrative", "technical", "abuse"):
        for e in ents:
            roles = e.get("roles") if isinstance(e.get("roles"), list) else []
            if role in roles:
                fn = _vcard_fn(e)
                if fn:
                    return fn
    for r in (doc.get("remarks") or [])[:10]:  # APNIC / RIPE often describe the holder here
        if isinstance(r, dict) and isinstance(r.get("description"), list) and r["description"]:
            d = _t(r["description"][0])
            if d:
                return d
    return ""


def parse_rdap(doc: dict, url: str = "") -> dict:
    """Network facts from an RDAP ip-network object (RFC 9083), all values length limited."""
    if not isinstance(doc, dict) or doc.get("objectClassName") != "ip network":
        return {}
    cidrs = []
    for c in (doc.get("cidr0_cidrs") or [])[:16]:
        if isinstance(c, dict):
            pfx = c.get("v4prefix") or c.get("v6prefix")
            try:
                cidrs.append(str(ipaddress.ip_network(f"{pfx}/{int(c.get('length'))}", strict=False)))
            except (ValueError, TypeError):
                continue
    start, end = _t(doc.get("startAddress"), 64), _t(doc.get("endAddress"), 64)
    if not cidrs and start and end:
        try:
            cidrs = [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(start),
                                                                        ipaddress.ip_address(end))][:16]
        except (ValueError, TypeError):
            pass
    port43 = _t(doc.get("port43"), 100)
    return {"cidrs": cidrs, "start": start, "end": end, "name": _t(doc.get("name")), "handle": _t(doc.get("handle")),
            "country": _t(doc.get("country"), 8), "org": _org(doc), "type": _t(doc.get("type"), 60),
            "registry": port43 or (urlsplit(url).hostname or "")}


# ----------------------------------------------------------------------- DNS
def cymru_origin(ip: str, resolver: Resolver) -> dict:
    addr = ipaddress.ip_address(ip)
    rev = reverse_name(ip).rsplit(".in-addr.arpa", 1)[0].rsplit(".ip6.arpa", 1)[0]
    zone = "origin.asn.cymru.com" if addr.version == 4 else "origin6.asn.cymru.com"
    ans = resolver.query(f"{rev}.{zone}", TXT)
    if not ans:
        return {}
    parts = [p.strip() for p in ans[0].split("|")]
    try:
        asn = int(parts[0].split()[0])
    except (ValueError, IndexError):
        return {}
    out = {"asn": asn, "prefix": _t(parts[1], 64) if len(parts) > 1 else "",
           "cc": _t(parts[2], 8) if len(parts) > 2 else ""}
    names = resolver.query(f"AS{asn}.asn.cymru.com", TXT)
    if names:
        p = [x.strip() for x in names[0].split("|")]
        out["as_name"] = _t(p[4]) if len(p) > 4 else ""
    return out


def ptr_lookup(ip: str, resolver: Resolver) -> tuple[str, bool]:
    """(PTR name, forward-confirmed): the name must resolve back to the same IP."""
    names = resolver.query(reverse_name(ip), PTR)
    if not names:
        return "", False
    name = _t(names[0], 253).rstrip(".").lower()
    if not name:
        return "", False
    addr = ipaddress.ip_address(ip)
    try:
        fwd = resolver.query(name, A if addr.version == 4 else AAAA)
    except (DNSError, ValueError, UnicodeError):
        return name, False
    return name, any(ipaddress.ip_address(x) == addr for x in fwd)


def tor_exit(ip: str, resolver: Resolver) -> bool | None:
    addr = ipaddress.ip_address(ip)
    if addr.version != 4:
        return None
    rev = reverse_name(ip).rsplit(".in-addr.arpa", 1)[0]
    return "127.0.0.2" in resolver.query(f"{rev}.dnsel.torproject.org", A)


# ------------------------------------------------------------------- lookup
class Enricher:
    def __init__(self, resolver: Resolver | None = None, sync: str = SYNC) -> None:
        self.resolver = resolver or Resolver()
        self.sync = sync
        self.bootstrap: dict = {4: {}, 6: {}}
        self.bootstrap_at = 0.0

    def _bootstrap(self, version: int) -> dict:
        if time.time() - self.bootstrap_at > 7 * 86400 or not self.bootstrap.get(version):
            try:
                for v, url in BOOTSTRAP.items():
                    self.bootstrap[v] = https_get_json(url, self.resolver, "application/json")
                self.bootstrap_at = time.time()
            except Exception as exc:
                print(f"[enricher] bootstrap: {type(exc).__name__}: {exc}", flush=True)
        return self.bootstrap.get(version) or {}

    def lookup(self, ip: str) -> dict:
        ip = str(ipaddress.ip_address(ip))
        out: dict = {"ip": ip, "fetched": now(), "errors": []}
        addr = ipaddress.ip_address(ip)
        if not addr.is_global:
            out["errors"].append("not a public address")
            return out
        try:
            url = rdap_base(ip, self._bootstrap(addr.version)) + "ip/" + ip
            out["rdap"] = parse_rdap(https_get_json(url, self.resolver), url)
        except Exception as exc:
            out["errors"].append(f"rdap: {type(exc).__name__}: {str(exc)[:150]}")
        for key, fn in (("asn", cymru_origin), ("ptr", ptr_lookup), ("tor", tor_exit)):
            try:
                val = fn(ip, self.resolver)
                if key == "ptr":
                    out["ptr"], out["ptr_verified"] = val
                else:
                    out[key] = val
            except Exception as exc:
                out["errors"].append(f"{key}: {type(exc).__name__}: {str(exc)[:150]}")
        return out


def write_json(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def main() -> None:
    if os.geteuid() == 0:
        raise SystemExit("refusing to run as root")
    delay = max(0.2, float(os.environ.get("ENRICH_DELAY", "2")))  # seconds between IPs (rate limit)
    results = os.path.join(SYNC, "results")
    os.makedirs(results, mode=0o750, exist_ok=True)
    req_path, status_path = os.path.join(SYNC, "queue.json"), os.path.join(SYNC, "status.json")
    enr = Enricher()
    print(f"[enricher] watching {req_path} (resolvers {', '.join(enr.resolver.servers)})", flush=True)
    last = None
    while True:
        time.sleep(2)
        try:
            with open(req_path, encoding="utf-8") as fh:
                req = json.load(fh)
        except (OSError, ValueError):
            continue
        rid = str(req.get("id", ""))[:64] if isinstance(req, dict) else ""
        if not rid or rid == last:
            continue
        last = rid
        ips = []
        for x in (req.get("ips") or [])[:MAX_IPS]:
            try:
                ips.append(str(ipaddress.ip_address(str(x)[:64])))
            except ValueError:
                continue
        write_json(status_path, {"id": rid, "state": "running", "started": now(), "done": 0, "total": len(ips)})
        for n, ip in enumerate(ips, 1):
            try:
                res = enr.lookup(ip)
            except Exception as exc:
                res = {"ip": ip, "fetched": now(), "errors": [f"{type(exc).__name__}: {str(exc)[:150]}"]}
            write_json(os.path.join(results, f"{time.time_ns()}.json"), res)
            write_json(status_path, {"id": rid, "state": "running", "done": n, "total": len(ips), "updated": now()})
            time.sleep(delay)
        write_json(status_path, {"id": rid, "state": "done", "done": len(ips), "total": len(ips), "finished": now()})
        print(f"[enricher] looked up {len(ips)} IPs", flush=True)


if __name__ == "__main__":
    main()
