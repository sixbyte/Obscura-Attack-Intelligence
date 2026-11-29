"""Manual deletion of the stored data of one source IP or one session, and VACUUM requests.

Only observed data is touched: events, web requests, detections, sessions, per-IP statistics and
IOCs.  Detection rules (rules, rule_overrides, the rules/ directory) and settings are never deleted.

Re-import: the ingestor keeps a per-log "inode:offset" position in the ``state`` table and only
reads forward from it (a rotated file is found again by inode and read from the saved offset), so
lines that were already ingested are never read a second time and deleted rows do not come back.
The raw JSONL logs (mounted read-only) and quarantined samples (sensor volume) are not changed.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timezone

SESSION_RE = re.compile(r"[0-9a-f]{1,40}")  # same format as the /sessions/{sid} route

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS deletions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, actor TEXT, remote TEXT, kind TEXT, target TEXT, counts TEXT);
"""

# ip_stats counter -> (proto list, event list) of the events that incremented it (see Ingestor._derive)
STAT_COLS = {
    "http": (("http",), ("request", "raw")), "https": (("https",), ("request", "raw")),
    "ssh_conn": (("ssh",), ("connect",)), "ssh_auth": (("ssh",), ("auth_password",)),
    "commands": (("ssh",), ("command",)), "smb": (("smb",), ("connect",)), "ldap": (("ldap",), ("connect",)),
    "winrm": (("winrm",), ("connect",)), "win_auth": (("smb", "ldap", "winrm"), ("auth",)),
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def init(conn: sqlite3.Connection) -> None:
    conn.executescript(AUDIT_SCHEMA)


def normalize(kind: str, value: str) -> str:
    """Validated target, or ValueError."""
    value = (value or "").strip()
    if kind == "ip":
        if len(value) > 64:
            raise ValueError("invalid IP address")
        return str(ipaddress.ip_address(value))
    if kind == "session":
        if not SESSION_RE.fullmatch(value):
            raise ValueError("invalid session ID")
        return value
    raise ValueError("unknown target kind")


def _one(conn, sql: str, args=()) -> int:
    return conn.execute(sql, args).fetchone()[0] or 0


def plan(conn: sqlite3.Connection, kind: str, target: str) -> dict:
    """Row counts that a deletion of this target would remove (nothing is changed)."""
    if kind == "ip":
        return {
            "events": _one(conn, "SELECT COUNT(*) FROM events WHERE src_ip=?", (target,)),
            "web_req": _one(conn, "SELECT COUNT(*) FROM web_req WHERE ip=?", (target,)),
            "detections": _one(conn, "SELECT COUNT(*) FROM detections WHERE src_ip=? OR event_id IN "
                                     "(SELECT id FROM events WHERE src_ip=?)", (target, target)),
            "sessions": _one(conn, "SELECT COUNT(*) FROM sessions WHERE src_ip=?", (target,)),
            "ip_stats": _one(conn, "SELECT COUNT(*) FROM ip_stats WHERE ip=?", (target,)),
            "iocs": _one(conn, "SELECT COUNT(*) FROM iocs WHERE (type='source_ip' AND value=?) OR "
                               "(last_src_ip=? AND count<=1)", (target, target)),
            "iocs_shared": _one(conn, "SELECT COUNT(*) FROM iocs WHERE last_src_ip=? AND count>1 AND "
                                      "NOT (type='source_ip' AND value=?)", (target, target)),
            "ip_enrich": _one(conn, "SELECT COUNT(*) FROM ip_enrich WHERE ip=?", (target,)),
            "override": _one(conn, "SELECT COUNT(*) FROM ip_category_override WHERE ip=?", (target,)),
        }
    ev = "SELECT id FROM events WHERE session=?"
    return {
        "events": _one(conn, "SELECT COUNT(*) FROM events WHERE session=?", (target,)),
        "web_req": _one(conn, f"SELECT COUNT(*) FROM web_req WHERE id IN ({ev})", (target,)),
        "detections": _one(conn, f"SELECT COUNT(*) FROM detections WHERE event_id IN ({ev})", (target,)),
        "sessions": _one(conn, "SELECT COUNT(*) FROM sessions WHERE session=?", (target,)),
    }


def delete(conn: sqlite3.Connection, kind: str, target: str, *, shared_iocs: bool = False,
           actor: str = "", remote: str = "") -> dict:
    """Delete everything stored for the target in one transaction and record it in the audit table."""
    counts: dict = {}
    with conn:  # one transaction: all or nothing
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")  # take the write lock before counting/deleting
        if kind == "ip":
            counts["detections"] = conn.execute(
                "DELETE FROM detections WHERE src_ip=? OR event_id IN (SELECT id FROM events WHERE src_ip=?)",
                (target, target)).rowcount
            counts["web_req"] = conn.execute("DELETE FROM web_req WHERE ip=?", (target,)).rowcount
            counts["events"] = conn.execute("DELETE FROM events WHERE src_ip=?", (target,)).rowcount
            counts["sessions"] = conn.execute("DELETE FROM sessions WHERE src_ip=?", (target,)).rowcount
            counts["ip_stats"] = conn.execute("DELETE FROM ip_stats WHERE ip=?", (target,)).rowcount
            cond = "last_src_ip=?" if shared_iocs else "(last_src_ip=? AND count<=1)"
            counts["iocs"] = conn.execute(f"DELETE FROM iocs WHERE (type='source_ip' AND value=?) OR {cond}",
                                          (target, target)).rowcount
            counts["ip_enrich"] = _drop_enrichment(conn, target)
        else:
            ev = "SELECT id FROM events WHERE session=?"
            ips = [r[0] for r in conn.execute("SELECT DISTINCT src_ip FROM events WHERE session=? AND src_ip!=''",
                                              (target,))]
            _decrement_stats(conn, target)
            counts["detections"] = conn.execute(f"DELETE FROM detections WHERE event_id IN ({ev})", (target,)).rowcount
            counts["web_req"] = conn.execute(f"DELETE FROM web_req WHERE id IN ({ev})", (target,)).rowcount
            counts["events"] = conn.execute("DELETE FROM events WHERE session=?", (target,)).rowcount
            counts["sessions"] = conn.execute("DELETE FROM sessions WHERE session=?", (target,)).rowcount
            # an IP with no events left loses its statistics row and source_ip IOC as well
            counts["ip_stats"] = counts["iocs"] = 0
            for ip in ips:
                if not conn.execute("SELECT 1 FROM events WHERE src_ip=? LIMIT 1", (ip,)).fetchone():
                    counts["ip_stats"] += conn.execute("DELETE FROM ip_stats WHERE ip=?", (ip,)).rowcount
                    counts["iocs"] += conn.execute("DELETE FROM iocs WHERE type='source_ip' AND value=?",
                                                   (ip,)).rowcount
                    counts["ip_enrich"] = counts.get("ip_enrich", 0) + _drop_enrichment(conn, ip)
        conn.execute("INSERT INTO deletions(ts, actor, remote, kind, target, counts) VALUES(?,?,?,?,?,?)",
                     (now_iso(), actor[:64], remote[:64], kind, target, json.dumps(counts)))
    return counts


def _drop_enrichment(conn: sqlite3.Connection, ip: str) -> int:
    """Whois / reverse DNS data and the automatic category.  A manual category (ip_category_override)
    is a decision by the operator, like a setting, and is kept so it applies again if the IP returns."""
    n = conn.execute("DELETE FROM ip_enrich WHERE ip=?", (ip,)).rowcount
    conn.execute("DELETE FROM ip_category WHERE ip=?", (ip,))
    conn.execute("DELETE FROM ip_enrich_req WHERE ip=?", (ip,))
    return n


def _decrement_stats(conn: sqlite3.Connection, session: str) -> None:
    """Undo the ip_stats increments of the session's events (counters never go below zero)."""
    rows = conn.execute("""SELECT src_ip, proto, event, COUNT(*) n,
                                  SUM(proto='ssh' AND event='auth_password' AND summary LIKE 'login OK %') ok
                           FROM events WHERE session=? AND src_ip!='' GROUP BY src_ip, proto, event""",
                        (session,)).fetchall()
    for ip, proto, event, n, ok in rows:
        for col, (protos, events) in STAT_COLS.items():
            if proto in protos and event in events:
                conn.execute(f"UPDATE ip_stats SET {col}=MAX(0, {col}-?) WHERE ip=?", (n, ip))
        if ok:
            conn.execute("UPDATE ip_stats SET ssh_login=MAX(0, ssh_login-?) WHERE ip=?", (ok, ip))


def recent(conn: sqlite3.Connection, n: int = 10) -> list[dict]:
    out = []
    for r in conn.execute("SELECT ts, actor, remote, kind, target, counts FROM deletions ORDER BY id DESC LIMIT ?",
                          (n,)).fetchall():
        try:
            counts = json.loads(r[5])
        except ValueError:
            counts = {}
        out.append({"ts": r[0], "actor": r[1], "remote": r[2], "kind": r[3], "target": r[4], "counts": counts})
    return out


def vacuum(conn: sqlite3.Connection) -> dict:
    """Rebuild the database file so freed pages go back to the filesystem (auto_vacuum is off)."""
    import os
    import time
    path = conn.execute("PRAGMA database_list").fetchone()[2]
    before = os.path.getsize(path) if path and os.path.exists(path) else 0
    t0 = time.monotonic()
    conn.execute("VACUUM")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    after = os.path.getsize(path) if path and os.path.exists(path) else 0
    return {"ran": now_iso(), "before_mb": round(before / 1048576, 1), "after_mb": round(after / 1048576, 1),
            "seconds": round(time.monotonic() - t0, 2)}
