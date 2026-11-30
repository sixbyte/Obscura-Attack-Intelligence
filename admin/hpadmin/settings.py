"""Runtime settings stored in the admin DB, and the data-retention job."""
from __future__ import annotations

import json
import os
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


# ---------------------------------------------------------------- sensor control
# The admin UI hands runtime settings to the HTTP/SSH sensor through one JSON file on the
# sensor-control volume (read-only in the sensor, which re-reads it within a few seconds).
CONTROL_FILE = os.environ.get("SENSOR_CONTROL_FILE", "/control/sensor.json")
WEB_DECOYS = {  # key -> label (keep in sync with sensor/hp/decoys.py)
    "apache": "Apache default page",
    "wordpress": "WordPress site (front page, wp-login.php, xmlrpc.php, REST API)",
    "portal": "Customer portal sign-in (with password reset)",
    "admin": "Administration console login",
}
MAX_SSH_ATTEMPTS = 20


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, min(MAX_SSH_ATTEMPTS, int(os.environ.get(name, "") or default)))
    except ValueError:
        return default


def sensor_defaults() -> dict:
    decoy = os.environ.get("WEB_DECOY", "apache").strip().lower()
    lo = _env_int("SSH_MIN_ATTEMPTS", 1)
    return {"web_decoy": decoy if decoy in WEB_DECOYS else "apache", "ssh_min_attempts": lo,
            "ssh_max_attempts": max(lo, _env_int("SSH_MAX_ATTEMPTS", lo))}


def sensor_control(path: str | None = None) -> dict:
    """Current sensor settings: the control file if valid, else the .env defaults."""
    out = sensor_defaults()
    out["from_file"] = False
    try:
        with open(path or CONTROL_FILE, encoding="utf-8") as fh:
            data = json.loads(fh.read(4096))
    except (OSError, ValueError):
        return out
    if isinstance(data, dict):
        if data.get("web_decoy") in WEB_DECOYS:
            out["web_decoy"] = data["web_decoy"]
        lo, hi = data.get("ssh_min_attempts"), data.get("ssh_max_attempts")
        if isinstance(lo, int) and isinstance(hi, int) and 1 <= lo <= hi <= MAX_SSH_ATTEMPTS:
            out["ssh_min_attempts"], out["ssh_max_attempts"] = lo, hi
        out["from_file"] = True
    return out


def validate_sensor(form) -> tuple[dict, list[str]]:
    errs, out = [], {}
    decoy = str(form.get("web_decoy", ""))
    if decoy in WEB_DECOYS:
        out["web_decoy"] = decoy
    else:
        errs.append("Unknown web decoy.")
    try:
        lo = int(str(form.get("ssh_min_attempts", "")).strip())
        hi = int(str(form.get("ssh_max_attempts", "")).strip())
        if not 1 <= lo <= hi <= MAX_SSH_ATTEMPTS:
            raise ValueError
        out["ssh_min_attempts"], out["ssh_max_attempts"] = lo, hi
    except ValueError:
        errs.append(f"SSH attempts must be whole numbers with 1 <= minimum <= maximum <= {MAX_SSH_ATTEMPTS}.")
    return out, errs


def write_sensor_control(values: dict, path: str | None = None) -> None:
    """Atomically replace the control file (world-readable: the sensor runs as another user)."""
    path = path or CONTROL_FILE
    data = {k: values[k] for k in ("web_decoy", "ssh_min_attempts", "ssh_max_attempts")}
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
