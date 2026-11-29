"""Source IP enrichment (admin side) and categorisation.

The admin container never talks to the internet.  It hands IPs to the ``enricher`` container through
the shared /enrich volume, reads the results back (validating every field again: they come from
RDAP / DNS, i.e. partly attacker controlled), stores them in SQLite and assigns each IP a category
from ``ipcategories.yml``.  A manual category set in the UI is stored separately and always wins.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
RULES_FILE = os.environ.get("IP_CATEGORY_FILE", os.path.join(HERE, "ipcategories.yml"))
BATCH = 50              # IPs per request to the enricher
STALE_QUEUE = 30 * 60   # re-queue if the enricher has not finished a batch after this many seconds
MAX_RESULT_FILE = 256 * 1024
TXT = 200

SCHEMA = """
CREATE TABLE IF NOT EXISTS ip_enrich(
  ip TEXT PRIMARY KEY, fetched TEXT, errors TEXT, net_cidr TEXT, net_start TEXT, net_end TEXT, net_name TEXT,
  net_handle TEXT, org TEXT, country TEXT, registry TEXT, asn INTEGER, as_name TEXT, as_prefix TEXT, as_cc TEXT,
  ptr TEXT, ptr_verified INTEGER, tor INTEGER);
CREATE INDEX IF NOT EXISTS ie_cidr ON ip_enrich(net_cidr);
CREATE INDEX IF NOT EXISTS ie_asn ON ip_enrich(asn);
CREATE TABLE IF NOT EXISTS ip_category(ip TEXT PRIMARY KEY, category TEXT, label TEXT, flags TEXT, reasons TEXT,
  updated TEXT);
CREATE INDEX IF NOT EXISTS ic_cat ON ip_category(category);
CREATE TABLE IF NOT EXISTS ip_category_override(ip TEXT PRIMARY KEY, category TEXT, note TEXT, actor TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS ip_enrich_req(ip TEXT PRIMARY KEY, requested TEXT);
CREATE VIEW IF NOT EXISTS ip_effective AS
  SELECT c.ip AS ip, COALESCE(o.category, c.category) AS category,
         CASE WHEN o.ip IS NULL THEN c.label ELSE NULLIF(o.note, '') END AS label,
         o.ip IS NOT NULL AS manual, c.flags AS flags
  FROM ip_category c LEFT JOIN ip_category_override o ON o.ip = c.ip
  UNION ALL
  SELECT o.ip, o.category, NULLIF(o.note, ''), 1, ''
  FROM ip_category_override o WHERE o.ip NOT IN (SELECT ip FROM ip_category);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def init(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


# ----------------------------------------------------------------- classifier
class Classifier:
    def __init__(self, path: str = RULES_FILE) -> None:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        self.version = hashlib.sha256(raw.encode()).hexdigest()[:16]
        doc = yaml.safe_load(raw) or {}
        self.categories = {k: {"label": str(v.get("label", k)), "rank": int(v.get("rank", 50))}
                           for k, v in (doc.get("categories") or {}).items()}
        self.categories.setdefault("unknown", {"label": "Unknown", "rank": 99})
        self.entries = []
        for e in doc.get("entries") or []:
            cat = e.get("category")
            if cat not in self.categories:
                raise ValueError(f"unknown category {cat!r} in {e.get('name')}")
            self.entries.append({
                "name": str(e.get("name", cat)), "category": cat, "verify": bool(e.get("verify_ptr")),
                "asn": {int(a) for a in e.get("asn") or []},
                "cidr": [ipaddress.ip_network(c, strict=False) for c in e.get("cidr") or []],
                "ptr_suffix": [s.lower().strip(".") for s in e.get("ptr_suffix") or []],
                "ptr_regex": re.compile(e["ptr_regex"], re.I) if e.get("ptr_regex") else None,
                "org": re.compile(e["org"], re.I) if e.get("org") else None,
                "ua": re.compile(e["ua"], re.I) if e.get("ua") else None,
                "tor": bool(e.get("tor")),
            })

    def label(self, cat: str) -> str:
        return self.categories.get(cat, {"label": cat})["label"]

    @staticmethod
    def _suffix(ptr: str, suffixes: list[str]) -> bool:
        return any(ptr == s or ptr.endswith("." + s) for s in suffixes)

    def classify(self, ip: str, facts: dict | None, uas: list[str]) -> dict:
        """{category, label, flags, reasons}.  ``facts``: an ip_enrich row as dict (None = not looked up yet)."""
        f = facts or {}
        ptr = (f.get("ptr") or "").lower()
        verified = bool(ptr and f.get("ptr_verified"))
        orgtext = " | ".join(x for x in (f.get("net_name"), f.get("org"), f.get("as_name")) if x)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        hits = []  # (rank, weak, category, name, reason)

        def add(e, reason, weak=False, cat=None):
            c = cat or e["category"]
            hits.append((self.categories[c]["rank"], weak, c, e["name"], reason))

        for e in self.entries:
            ua_hit = next((u for u in uas if e["ua"] and e["ua"].search(u)), None)
            if e["verify"]:
                if verified and self._suffix(ptr, e["ptr_suffix"]):
                    add(e, f"reverse DNS {ptr} (forward-confirmed)")
                elif ua_hit and facts is not None:
                    why = f"PTR {ptr} not forward-confirmed" if ptr and not verified else \
                        f"PTR {ptr or '(none)'} is not {e['name']}'s"
                    add(e, f"User-Agent claims {e['name']} but {why}", cat="spoofed_crawler")
                continue
            if f.get("asn") and f["asn"] in e["asn"]:
                add(e, f"AS{f['asn']} {f.get('as_name') or ''}".strip())
            elif addr and any(addr in n for n in e["cidr"] if n.version == addr.version):
                add(e, "listed network")
            elif ptr and (self._suffix(ptr, e["ptr_suffix"]) or (e["ptr_regex"] and e["ptr_regex"].search(ptr))):
                if verified:
                    add(e, f"reverse DNS {ptr} (forward-confirmed)")
                else:
                    add(e, f"reverse DNS {ptr} (not forward-confirmed)", weak=True)
            elif e["org"] and orgtext and e["org"].search(orgtext):
                add(e, f"registry/AS name: {orgtext[:120]}")
            elif e["tor"] and f.get("tor"):
                add(e, "Tor Project exit list")
            elif ua_hit:
                add(e, f"User-Agent only: {ua_hit[:120]}", weak=True)
        if not hits:
            return {"category": "unknown", "label": self.label("unknown"), "flags": [],
                    "reasons": [] if facts is not None else ["not looked up yet"]}
        hits.sort(key=lambda h: (h[0], h[1]))
        best = hits[0]
        flags = sorted({h[2] for h in hits}, key=lambda c: self.categories[c]["rank"])
        name = best[3] + (" (unverified)" if best[1] else "")
        return {"category": best[2], "label": name if best[2] != "spoofed_crawler" else f"fake {best[3]}",
                "flags": flags, "reasons": [f"{h[3]}: {h[4]}" for h in hits][:10]}


_CLASSIFIER: Classifier | None = None


def classifier() -> Classifier:
    global _CLASSIFIER
    if _CLASSIFIER is None:
        _CLASSIFIER = Classifier()
    return _CLASSIFIER


# --------------------------------------------------------------- result intake
def _t(v, n: int = TXT) -> str:
    if not isinstance(v, str):
        return ""
    return "".join(ch for ch in v[:n] if ch.isprintable()).strip()


def clean_result(res) -> dict | None:
    """Validated ip_enrich row from an enricher result file, or None."""
    if not isinstance(res, dict):
        return None
    try:
        ip = str(ipaddress.ip_address(str(res.get("ip", ""))[:64]))
    except ValueError:
        return None
    addr = ipaddress.ip_address(ip)
    row = {"ip": ip, "fetched": _t(res.get("fetched"), 40) or now_iso(),
           "errors": json.dumps([_t(e, 200) for e in (res.get("errors") or [])[:6] if isinstance(e, str)])}
    rd = res.get("rdap") if isinstance(res.get("rdap"), dict) else {}
    cidrs = []
    for c in (rd.get("cidrs") or [])[:16]:
        try:
            cidrs.append(ipaddress.ip_network(str(c)[:64], strict=False))
        except ValueError:
            continue
    own = [n for n in cidrs if n.version == addr.version and addr in n]
    net = (own or cidrs or [None])[0]
    for k, col, n in (("start", "net_start", 64), ("end", "net_end", 64), ("name", "net_name", TXT),
                      ("handle", "net_handle", 100), ("org", "org", TXT), ("country", "country", 8),
                      ("registry", "registry", 100)):
        row[col] = _t(rd.get(k), n)
    asn = res.get("asn") if isinstance(res.get("asn"), dict) else {}
    a = asn.get("asn")
    row["asn"] = a if isinstance(a, int) and not isinstance(a, bool) and 0 < a < 2 ** 32 else None
    row["as_name"], row["as_cc"] = _t(asn.get("as_name")), _t(asn.get("cc"), 8)
    try:
        row["as_prefix"] = str(ipaddress.ip_network(str(asn.get("prefix", ""))[:64], strict=False)) \
            if asn.get("prefix") else ""
    except ValueError:
        row["as_prefix"] = ""
    row["net_cidr"] = str(net) if net else row["as_prefix"]  # registry network, else the routed prefix
    ptr = _t(res.get("ptr"), 253).lower().rstrip(".")
    row["ptr"] = ptr if re.fullmatch(r"[a-z0-9_.\-]{1,253}", ptr or "-") and ptr else ""
    row["ptr_verified"] = 1 if row["ptr"] and res.get("ptr_verified") is True else 0
    row["tor"] = 1 if res.get("tor") is True else 0
    return row


COLS = ("ip", "fetched", "errors", "net_cidr", "net_start", "net_end", "net_name", "net_handle", "org", "country",
        "registry", "asn", "as_name", "as_prefix", "as_cc", "ptr", "ptr_verified", "tor")


def store_result(conn: sqlite3.Connection, row: dict) -> None:
    conn.execute(f"INSERT OR REPLACE INTO ip_enrich({','.join(COLS)}) VALUES({','.join('?' * len(COLS))})",
                 [row.get(c) for c in COLS])
    conn.execute("DELETE FROM ip_enrich_req WHERE ip=?", (row["ip"],))


def user_agents(conn: sqlite3.Connection, ip: str) -> list[str]:
    return [r[0] for r in conn.execute("SELECT DISTINCT ua FROM web_req WHERE ip=? AND ua!='' LIMIT 25", (ip,))]


def facts(conn: sqlite3.Connection, ip: str) -> dict | None:
    cur = conn.execute(f"SELECT {','.join(COLS)} FROM ip_enrich WHERE ip=?", (ip,))
    r = cur.fetchone()
    return dict(zip(COLS, r)) if r else None


def categorize(conn: sqlite3.Connection, ip: str, clf: Classifier | None = None) -> dict:
    res = (clf or classifier()).classify(ip, facts(conn, ip), user_agents(conn, ip))
    conn.execute("INSERT OR REPLACE INTO ip_category(ip, category, label, flags, reasons, updated) VALUES(?,?,?,?,?,?)",
                 (ip, res["category"], res["label"], ",".join(res["flags"]), json.dumps(res["reasons"]), now_iso()))
    return res


def intake(conn: sqlite3.Connection, sync_dir: str, clf: Classifier | None = None, limit: int = 500) -> int:
    rdir = os.path.join(sync_dir, "results")
    try:
        names = sorted(n for n in os.listdir(rdir) if re.fullmatch(r"\d{1,30}\.json", n))[:limit]
    except OSError:
        return 0
    n = 0
    for name in names:
        path = os.path.join(rdir, name)
        try:
            if os.path.getsize(path) <= MAX_RESULT_FILE:
                with open(path, encoding="utf-8") as fh:
                    row = clean_result(json.load(fh))
                if row:
                    with conn:
                        store_result(conn, row)
                        categorize(conn, row["ip"], clf)
                    n += 1
        except (OSError, ValueError):
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
    return n


# -------------------------------------------------------------------- queue
def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def queue(conn: sqlite3.Connection, sync_dir: str, ttl_days: int) -> int:
    """Hand the next batch of IPs that need a (re-)lookup to the enricher."""
    qpath = os.path.join(sync_dir, "queue.json")
    q, st = _read_json(qpath), _read_json(os.path.join(sync_dir, "status.json"))
    if q.get("id"):
        finished = st.get("id") == q["id"] and st.get("state") in ("done", "error")
        try:
            age = datetime.now(timezone.utc).timestamp() - os.path.getmtime(qpath)
        except OSError:
            age = 0
        if not finished and age < STALE_QUEUE:
            return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, ttl_days))).strftime("%Y-%m-%dT%H:%M:%S")
    want = [r[0] for r in conn.execute("SELECT ip FROM ip_enrich_req ORDER BY requested LIMIT ?", (BATCH,))]
    if len(want) < BATCH:
        want += [r[0] for r in conn.execute(
            """SELECT s.ip FROM ip_stats s LEFT JOIN ip_enrich e ON e.ip = s.ip
               WHERE e.ip IS NULL OR e.fetched < ? ORDER BY s.last_seen DESC LIMIT ?""", (cutoff, BATCH * 4))]
    ips, local = [], []
    for ip in dict.fromkeys(want):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        (ips if addr.is_global else local).append(ip)
    with conn:
        for ip in local:  # private / reserved (e.g. the Docker gateway): nothing to look up
            store_result(conn, {"ip": ip, "fetched": now_iso(), "errors": json.dumps(["not a public address"])})
            categorize(conn, ip)
    ips = ips[:BATCH]
    if not ips:
        return 0
    tmp = qpath + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"id": uuid.uuid4().hex, "ips": ips, "queued": now_iso()}, fh)
    os.replace(tmp, qpath)
    return len(ips)


def recategorize(conn: sqlite3.Connection, clf: Classifier | None = None, limit: int = 300) -> int:
    """(Re-)categorise IPs that are new, active since their last categorisation, or after a rules change."""
    clf = clf or classifier()
    row = conn.execute("SELECT v FROM state WHERE k='ipcat_version'").fetchone()
    if not row or row[0] != clf.version:
        with conn:
            conn.execute("UPDATE ip_category SET updated=''")
            conn.execute("INSERT OR REPLACE INTO state(k, v) VALUES('ipcat_version', ?)", (clf.version,))
    ips = [r[0] for r in conn.execute(
        """SELECT s.ip FROM ip_stats s LEFT JOIN ip_category c ON c.ip = s.ip
           WHERE c.ip IS NULL OR c.updated < s.last_seen LIMIT ?""", (limit,))]
    with conn:
        for ip in ips:
            categorize(conn, ip, clf)
    return len(ips)


def sync(conn: sqlite3.Connection, sync_dir: str, ttl_days: int, enabled: bool = True) -> None:
    """One admin-side round: read results, categorise, queue the next batch.  Called by the ingester."""
    clf = classifier()
    if os.path.isdir(sync_dir):
        intake(conn, sync_dir, clf)
        if enabled:
            queue(conn, sync_dir, ttl_days)
    recategorize(conn, clf)


def request_lookup(conn: sqlite3.Connection, ip: str) -> None:
    with conn:
        conn.execute("INSERT OR REPLACE INTO ip_enrich_req(ip, requested) VALUES(?, ?)", (ip, now_iso()))


def set_override(conn: sqlite3.Connection, ip: str, category: str, note: str, actor: str) -> None:
    with conn:
        if category:
            conn.execute("INSERT OR REPLACE INTO ip_category_override(ip, category, note, actor, updated) "
                         "VALUES(?,?,?,?,?)", (ip, category, note[:100], actor[:64], now_iso()))
        else:
            conn.execute("DELETE FROM ip_category_override WHERE ip=?", (ip,))


# ------------------------------------------------------------------ queries
def cats_for(conn: sqlite3.Connection, ips) -> dict:
    """{ip: {category, label, manual}} for the given IPs (missing = not categorised yet)."""
    ips = [i for i in dict.fromkeys(ips) if i][:1000]
    out: dict = {}
    for i in range(0, len(ips), 400):
        chunk = ips[i:i + 400]
        for r in conn.execute(f"SELECT ip, category, label, manual FROM ip_effective WHERE ip IN "
                              f"({','.join('?' * len(chunk))})", chunk):
            out[r[0]] = {"category": r[1], "label": r[2], "manual": bool(r[3])}
    return out


def category_filter(column: str, include: str, exclude: list[str]) -> tuple[list[str], list]:
    """SQL conditions on ``column`` (a source IP column) for ?cat= / ?xcat= filters."""
    where, args = [], []
    cats = classifier().categories
    if include in cats:
        if include == "unknown":
            where.append(f"{column} NOT IN (SELECT ip FROM ip_effective WHERE category != 'unknown')")
        else:
            where.append(f"{column} IN (SELECT ip FROM ip_effective WHERE category = ?)")
            args.append(include)
    ex = [c for c in exclude if c in cats]
    if ex:
        where.append(f"{column} NOT IN (SELECT ip FROM ip_effective WHERE category IN ({','.join('?' * len(ex))}))")
        args += ex
    return where, args
