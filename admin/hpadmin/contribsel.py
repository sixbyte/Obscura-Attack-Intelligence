"""Which local rules still need to be contributed upstream (Dashboard banner + selection page).

A local rule is "eligible" when it is enabled, was not created from the official rules/, was not
marked as submitted or "don't ask again" (rule_contrib), and no official rule has the same id or
the same normalised detection logic (a contributed rule that came back with ``git pull``).
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

import yaml

SCHEMA = """
CREATE TABLE IF NOT EXISTS rule_contrib(rule_id TEXT PRIMARY KEY, state TEXT, at TEXT, actor TEXT);
"""
STATES = ("submitted", "dismissed")
BANNER_KEY = "contrib_banner_hidden"


def init(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def logic_hash(text: str) -> str:
    """Hash of what a rule detects (logsource + detection), independent of id, title, tests and formatting."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return ""
    if not isinstance(doc, dict):
        return ""
    core = {"logsource": doc.get("logsource"), "detection": doc.get("detection")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()


def eligible(conn: sqlite3.Connection) -> list[dict]:
    official = {logic_hash(r[0]) for r in conn.execute("SELECT yaml FROM rules WHERE source='official'")}
    official.discard("")
    rows = conn.execute(
        """SELECT r.id, r.title, r.level, r.service, r.hits, r.last_hit, r.created, r.source, r.yaml
           FROM rules r LEFT JOIN rule_contrib c ON c.rule_id = r.id
           WHERE r.source != 'official' AND r.status = 'enabled' AND c.rule_id IS NULL
           ORDER BY r.created""").fetchall()
    out = []
    for r in rows:
        if logic_hash(r[8]) in official:
            continue  # already upstream under another id
        out.append({"id": r[0], "title": r[1], "level": r[2], "service": r[3], "hits": r[4] or 0,
                    "last_hit": r[5] or "", "created": r[6] or "", "source": r[7]})
    return out


def signature(rules: list[dict]) -> str:
    return hashlib.sha256(",".join(sorted(r["id"] for r in rules)).encode()).hexdigest()[:24]


def banner(conn: sqlite3.Connection) -> dict | None:
    """{"count"} when the banner should show: eligible rules exist and this exact set was not hidden."""
    rules = eligible(conn)
    if not rules:
        return None
    row = conn.execute("SELECT v FROM state WHERE k=?", (BANNER_KEY,)).fetchone()
    if row and row[0] == json.dumps(signature(rules)):
        return None
    return {"count": len(rules), "signature": signature(rules)}


def mark(conn: sqlite3.Connection, ids: list[str], state: str, actor: str) -> int:
    if state not in STATES:
        raise ValueError("unknown state")
    n = 0
    with conn:
        for rid in ids:
            if conn.execute("SELECT 1 FROM rules WHERE id=? AND source != 'official'", (rid,)).fetchone():
                conn.execute("INSERT OR REPLACE INTO rule_contrib(rule_id, state, at, actor) VALUES(?,?,?,?)",
                             (rid, state, now_iso(), actor[:64]))
                n += 1
    return n


def reset(conn: sqlite3.Connection, rid: str) -> None:
    with conn:
        conn.execute("DELETE FROM rule_contrib WHERE rule_id=?", (rid,))


def hide_banner(conn: sqlite3.Connection, sig: str) -> None:
    with conn:
        conn.execute("INSERT INTO state(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                     (BANNER_KEY, json.dumps(sig[:64])))


def states(conn: sqlite3.Connection) -> dict:
    return {r[0]: {"state": r[1], "at": r[2], "actor": r[3]}
            for r in conn.execute("SELECT rule_id, state, at, actor FROM rule_contrib")}
