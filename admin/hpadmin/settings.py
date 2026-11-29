"""Runtime settings stored in the admin DB, and the data-retention job."""
from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone

DEFAULTS = {"retention_days": 30, "dashboard_range": "14d", "enrich_ttl_days": 14}
MAX_ENRICH_TTL = 365
RANGES = {  # key -> (label, hours)
    "24h": ("24 hours", 24), "48h": ("48 hours", 48), "7d": ("1 week", 24 * 7), "14d": ("2 weeks", 24 * 14),
    "30d": ("1 month", 24 * 30), "90d": ("3 months", 24 * 90), "180d": ("6 months", 24 * 180),
}
MAX_RETENTION_DAYS = 3650


def get(conn: sqlite3.Connection, key: str):
    row = conn.execute("SELECT v FROM state WHERE k=?", (f"setting:{key}",)).fetchone()
    if not row:
        return DEFAULTS[key]
    try:
        return json.loads(row[0])
    except ValueError:
        return DEFAULTS[key]


def put(conn: sqlite3.Connection, key: str, value) -> None:
    with conn:
        conn.execute("INSERT INTO state(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                     (f"setting:{key}", json.dumps(value)))


def validate(form) -> tuple[dict, list[str]]:
    errs, out = [], {}
    raw = str(form.get("retention_days", "")).strip()
    try:
        days = int(raw)
        if not 0 <= days <= MAX_RETENTION_DAYS:
            raise ValueError
        out["retention_days"] = days
    except ValueError:
        errs.append(f"Retention must be a whole number of days between 0 (keep forever) and {MAX_RETENTION_DAYS}.")
    if "enrich_ttl_days" in form:
        try:
            ttl = int(str(form.get("enrich_ttl_days", "")).strip())
            if not 1 <= ttl <= MAX_ENRICH_TTL:
                raise ValueError
            out["enrich_ttl_days"] = ttl
        except ValueError:
            errs.append(f"Whois cache must be a whole number of days between 1 and {MAX_ENRICH_TTL}.")
    rng = str(form.get("dashboard_range", ""))
    if rng in RANGES:
        out["dashboard_range"] = rng
    else:
        errs.append("Unknown dashboard range.")
    return out, errs


def cutoff_iso(days: int) -> str | None:
    if days <= 0:
        return None
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


# (table, timestamp column) - everything derived from events honours the retention period
PURGE_TARGETS = [("events", "ts"), ("web_req", "ts"), ("detections", "ts"), ("sessions", "end"),
                 ("ip_stats", "last_seen"), ("iocs", "last_seen")]


def purge(conn: sqlite3.Connection, days: int | None = None, batch: int = 5000) -> dict:
    """Delete data older than the retention period in small batches (keeps the ingestor responsive)."""
    days = get(conn, "retention_days") if days is None else days
    cut = cutoff_iso(int(days))
    result = {"ran": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
              "retention_days": days, "cutoff": cut, "deleted": {}}
    if cut is None:
        put_state(conn, "last_purge", result)
        return result
    t0 = time.monotonic()
    for table, col in PURGE_TARGETS:
        total = 0
        while True:
            with conn:
                cur = conn.execute(f"DELETE FROM {table} WHERE rowid IN "
                                   f"(SELECT rowid FROM {table} WHERE {col} < ? LIMIT ?)", (cut, batch))
            total += cur.rowcount
            if cur.rowcount < batch:
                break
        result["deleted"][table] = total
    # enrichment / automatic category of IPs whose statistics were purged (manual categories are kept)
    for table in ("ip_enrich", "ip_category"):
        with conn:
            cur = conn.execute(f"DELETE FROM {table} WHERE ip NOT IN (SELECT ip FROM ip_stats)")
        result["deleted"][table] = cur.rowcount
    result["seconds"] = round(time.monotonic() - t0, 2)
    put_state(conn, "last_purge", result)
    return result


def put_state(conn: sqlite3.Connection, key: str, value) -> None:
    with conn:
        conn.execute("INSERT INTO state(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                     (key, json.dumps(value)))


def get_state(conn: sqlite3.Connection, key: str) -> dict:
    row = conn.execute("SELECT v FROM state WHERE k=?", (key,)).fetchone()
    try:
        return json.loads(row[0]) if row else {}
    except ValueError:
        return {}
