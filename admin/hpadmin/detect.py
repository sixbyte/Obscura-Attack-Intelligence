"""Rule storage, validation (backtest / false-positive check) and detection."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone

from .rules import Rule, RuleError, dump_rule, event_fields, parse_rule

SCHEMA = """
CREATE TABLE IF NOT EXISTS rules(
  id TEXT PRIMARY KEY, title TEXT, status TEXT, level TEXT, service TEXT, cves TEXT, attack TEXT,
  author TEXT, source TEXT, yaml TEXT, rationale TEXT, created TEXT, updated TEXT,
  hits INTEGER DEFAULT 0, last_hit TEXT, validation TEXT);
CREATE INDEX IF NOT EXISTS rules_status ON rules(status);
CREATE TABLE IF NOT EXISTS detections(
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, event_id INTEGER, ts TEXT, src_ip TEXT, proto TEXT,
  event TEXT, summary TEXT, UNIQUE(rule_id, event_id));
CREATE INDEX IF NOT EXISTS det_rule ON detections(rule_id, ts);
CREATE INDEX IF NOT EXISTS det_ts ON detections(ts);
CREATE INDEX IF NOT EXISTS det_event ON detections(event_id);
CREATE TABLE IF NOT EXISTS rule_overrides(id TEXT PRIMARY KEY, status TEXT, updated TEXT);
"""
OFFICIAL_DIR = os.environ.get("OFFICIAL_RULES_DIR", "/official/active")
MAX_RULE_FILES = 2000

BACKTEST_EVENTS = int(os.environ.get("RULE_BACKTEST_EVENTS", "20000"))
NOISY_RATIO = float(os.environ.get("RULE_NOISY_RATIO", "0.2"))      # share of in-scope events
NOISY_MIN = int(os.environ.get("RULE_NOISY_MIN", "50"))
MAX_RULES = 1000


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def auto_approve() -> bool:
    return os.environ.get("RULE_AUTO_APPROVE", "false").strip().lower() in ("1", "true", "yes", "on")


def init(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(rules)")}
    if "path" not in cols:
        conn.execute("ALTER TABLE rules ADD COLUMN path TEXT")


def bump_version(conn: sqlite3.Connection) -> None:
    conn.execute("INSERT INTO state(k, v) VALUES('rules_version', '1') "
                 "ON CONFLICT(k) DO UPDATE SET v = CAST(v AS INTEGER) + 1")


def version(conn: sqlite3.Connection) -> str:
    row = conn.execute("SELECT v FROM state WHERE k='rules_version'").fetchone()
    return row[0] if row else "0"


# ----------------------------------------------------------- evaluation
def iter_events(conn: sqlite3.Connection, rule: Rule, limit: int):
    protos = {"http": ("http", "https")}.get(rule.service, (rule.service,)) if rule.service != "any" else None
    where, args = [], []
    if protos:
        where.append(f"proto IN ({','.join('?' * len(protos))})")
        args += list(protos)
    if rule.category:
        where.append("event=?")
        args.append(rule.category)
    w = ("WHERE " + " AND ".join(where)) if where else ""
    cur = conn.execute(f"SELECT id, ts, proto, event, src_ip, summary, raw FROM events {w} ORDER BY id DESC LIMIT ?",
                       (*args, limit))
    for row in cur:
        try:
            ev = json.loads(row[6])
        except ValueError:
            continue
        if isinstance(ev, dict):
            yield row, ev


def backtest(conn: sqlite3.Connection, rule: Rule, limit: int = BACKTEST_EVENTS) -> dict:
    t0 = time.monotonic()
    scanned = hits = 0
    samples, ips = [], set()
    for row, ev in iter_events(conn, rule, limit):
        scanned += 1
        if rule.match(event_fields(ev)):
            hits += 1
            ips.add(row[4])
            if len(samples) < 10:
                samples.append({"event_id": row[0], "ts": row[1], "proto": row[2], "event": row[3],
                                "src_ip": row[4], "summary": row[5][:300]})
    ratio = hits / scanned if scanned else 0.0
    noisy = hits >= NOISY_MIN and ratio > NOISY_RATIO
    return {"scanned": scanned, "hits": hits, "ratio": round(ratio, 4), "distinct_ips": len(ips), "noisy": noisy,
            "samples": samples, "ms": int((time.monotonic() - t0) * 1000)}


def validate(conn: sqlite3.Connection, text: str) -> dict:
    """Full validation: syntax/semantics + backtest. Never raises."""
    try:
        rule, doc, warnings = parse_rule(text)
    except RuleError as exc:
        return {"ok": False, "error": str(exc)}
    bt = backtest(conn, rule)
    if bt["noisy"]:
        warnings.append(f"noisy: matches {bt['hits']} of {bt['scanned']} in-scope events ({bt['ratio']:.0%})")
    if bt["hits"] == 0:
        warnings.append("no match in the recent events (rule only fires on future traffic)")
    return {"ok": True, "id": rule.id, "title": rule.title, "level": doc["level"], "service": rule.service,
            "cves": rule.cves, "attack": rule.attack, "warnings": warnings, "backtest": bt,
            "normalized_yaml": dump_rule(doc), "_rule": rule}


def save(conn: sqlite3.Connection, text: str, *, source: str, rationale: str = "", status: str | None = None,
         replace_id: str | None = None) -> dict:
    """Validate and store a rule. Returns the validation result plus the stored status."""
    res = validate(conn, text)
    if not res["ok"]:
        return res
    rule: Rule = res.pop("_rule")
    if replace_id and replace_id != rule.id:
        return {"ok": False, "error": "the rule id cannot be changed when editing"}
    exists = conn.execute("SELECT status, created, source FROM rules WHERE id=?", (rule.id,)).fetchone()
    if exists and exists[2] == "official":
        return {"ok": False, "error": "official rules are managed in the repository (rules/); "
                                      "copy it as a local rule or change it with a pull request"}
    if exists and not replace_id:
        return {"ok": False, "error": f"a rule with id {rule.id} already exists"}
    if not exists and conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0] >= MAX_RULES:
        return {"ok": False, "error": f"rule limit ({MAX_RULES}) reached"}
    if status is None:
        if source == "mcp":
            ok_auto = auto_approve() and not res["backtest"]["noisy"] and res["backtest"]["hits"] > 0
            status = "enabled" if ok_auto else "proposed"
        else:
            status = exists[0] if exists else "proposed"
    ts = now_iso()
    vjson = json.dumps({k: v for k, v in res.items() if k != "normalized_yaml"}, ensure_ascii=False)[:200000]
    author = str(rule.doc.get("author", source))[:100]
    with conn:
        conn.execute(
            """INSERT INTO rules(id,title,status,level,service,cves,attack,author,source,yaml,rationale,created,updated,validation)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET title=excluded.title, status=excluded.status, level=excluded.level,
                 service=excluded.service, cves=excluded.cves, attack=excluded.attack, author=excluded.author,
                 yaml=excluded.yaml, rationale=excluded.rationale, updated=excluded.updated,
                 validation=excluded.validation""",
            (rule.id, rule.title, status, res["level"], rule.service, ",".join(rule.cves), ",".join(rule.attack),
             author, source, res["normalized_yaml"], rationale[:4000], exists[1] if exists else ts, ts, vjson))
        if replace_id:
            conn.execute("DELETE FROM detections WHERE rule_id=?", (rule.id,))
            conn.execute("UPDATE rules SET hits=0, last_hit=NULL WHERE id=?", (rule.id,))
        bump_version(conn)
    if status == "enabled":
        backfill(conn, rule.id)
    res["status"] = status
    return res


def set_status(conn: sqlite3.Connection, rule_id: str, status: str) -> bool:
    if status not in ("proposed", "enabled", "disabled", "rejected"):
        return False
    with conn:
        cur = conn.execute("UPDATE rules SET status=?, updated=? WHERE id=?", (status, now_iso(), rule_id))
        if conn.execute("SELECT 1 FROM rules WHERE id=? AND source='official'", (rule_id,)).fetchone():
            # remember the local decision so that syncing official rules does not undo it
            conn.execute("INSERT INTO rule_overrides(id,status,updated) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE "
                         "SET status=excluded.status, updated=excluded.updated", (rule_id, status, now_iso()))
        bump_version(conn)
    if cur.rowcount and status == "enabled":
        backfill(conn, rule_id)
    return bool(cur.rowcount)


def delete(conn: sqlite3.Connection, rule_id: str) -> bool:
    if conn.execute("SELECT 1 FROM rules WHERE id=? AND source='official'", (rule_id,)).fetchone():
        return False  # official rules can only be disabled locally
    with conn:
        conn.execute("DELETE FROM detections WHERE rule_id=?", (rule_id,))
        cur = conn.execute("DELETE FROM rules WHERE id=?", (rule_id,))
        bump_version(conn)
    return bool(cur.rowcount)


def load_enabled(conn: sqlite3.Connection) -> list[Rule]:
    out = []
    for rid, text in conn.execute("SELECT id, yaml FROM rules WHERE status='enabled'"):
        try:
            out.append(parse_rule(text)[0])
        except RuleError:
            continue
    return out


def record(conn: sqlite3.Connection, rule: Rule, event_id: int, ts: str, ip: str, proto: str, event: str,
           summary: str) -> None:
    cur = conn.execute("INSERT OR IGNORE INTO detections(rule_id,event_id,ts,src_ip,proto,event,summary) "
                       "VALUES(?,?,?,?,?,?,?)", (rule.id, event_id, ts, ip, proto, event, summary[:500]))
    if cur.rowcount:
        conn.execute("UPDATE rules SET hits=hits+1, last_hit=MAX(COALESCE(last_hit,''), ?) WHERE id=?", (ts, rule.id))


def backfill(conn: sqlite3.Connection, rule_id: str, limit: int = BACKTEST_EVENTS) -> int:
    row = conn.execute("SELECT yaml FROM rules WHERE id=?", (rule_id,)).fetchone()
    if not row:
        return 0
    try:
        rule = parse_rule(row[0])[0]
    except RuleError:
        return 0
    n = 0
    with conn:
        for r, ev in iter_events(conn, rule, limit):
            if rule.match(event_fields(ev)):
                record(conn, rule, r[0], r[1], r[4], r[2], r[3], r[5])
                n += 1
    return n


class Detector:
    """Used by the ingestor: evaluates enabled rules against every new event."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.ver = None
        self.rules: list[Rule] = []

    def refresh(self) -> None:
        v = version(self.conn)
        if v != self.ver:
            self.rules = load_enabled(self.conn)
            self.ver = v

    def on_event(self, event_id: int, ev: dict, ts: str, proto: str, event: str, ip: str, summary: str) -> None:
        if not self.rules:
            return
        fields = None
        for rule in self.rules:
            if not rule.applies(proto, event):
                continue
            if fields is None:
                fields = event_fields(ev)
            try:
                if rule.match(fields):
                    record(self.conn, rule, event_id, ts, ip, proto, event, summary)
            except Exception:
                continue


# -------------------------------------------------------- official rules
def _rule_files(root: str) -> list[str]:
    out = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            if name.endswith((".yml", ".yaml")) and not name.startswith("."):
                p = os.path.join(base, name)
                if os.path.isfile(p) and not os.path.islink(p):
                    out.append(p)
            if len(out) >= MAX_RULE_FILES:
                return out
    return out


def official_signature(root: str = OFFICIAL_DIR) -> str:
    try:
        return "|".join(f"{p}:{int(os.stat(p).st_mtime)}:{os.stat(p).st_size}" for p in _rule_files(root))
    except OSError:
        return ""


def sync_official(conn: sqlite3.Connection, root: str = OFFICIAL_DIR) -> dict:
    """Load rules/ (official, shipped with the repository) into the rule table.

    New and changed rules are enabled unless the user disabled them locally
    (rule_overrides). Rules removed from the repository are removed here too.
    """
    if not os.path.isdir(root):
        return {"loaded": 0, "errors": []}
    seen, errors, changed, changed_ids = set(), [], 0, []
    overrides = dict(conn.execute("SELECT id, status FROM rule_overrides").fetchall())
    ts = now_iso()
    with conn:
        for path in _rule_files(root):
            rel = os.path.relpath(path, root)
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read(64 * 1024)
                rule, doc, _ = parse_rule(text)
            except (OSError, UnicodeDecodeError, RuleError) as exc:
                errors.append(f"{rel}: {exc}")
                continue
            if rule.id in seen:
                errors.append(f"{rel}: duplicate id {rule.id}")
                continue
            seen.add(rule.id)
            row = conn.execute("SELECT yaml, source FROM rules WHERE id=?", (rule.id,)).fetchone()
            if row and row[1] != "official":
                # a local rule was exported into rules/: the repository version takes over
                cur_status = conn.execute("SELECT status FROM rules WHERE id=?", (rule.id,)).fetchone()[0]
                overrides.setdefault(rule.id, cur_status)
                conn.execute("INSERT OR IGNORE INTO rule_overrides(id,status,updated) VALUES(?,?,?)",
                             (rule.id, cur_status, ts))
                conn.execute("UPDATE rules SET source='official' WHERE id=?", (rule.id,))
                row = None
            if row and row[0] == text:
                continue
            status = overrides.get(rule.id, "enabled")
            conn.execute(
                """INSERT INTO rules(id,title,status,level,service,cves,attack,author,source,yaml,rationale,created,updated,path)
                   VALUES(?,?,?,?,?,?,?,?,'official',?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET title=excluded.title, level=excluded.level, service=excluded.service,
                     cves=excluded.cves, attack=excluded.attack, author=excluded.author, yaml=excluded.yaml,
                     rationale=excluded.rationale, updated=excluded.updated, path=excluded.path""",
                (rule.id, rule.title, status, doc["level"], rule.service, ",".join(rule.cves), ",".join(rule.attack),
                 str(doc.get("author", "obscura"))[:100], text, str(doc.get("description", ""))[:4000], ts, ts, rel))
            conn.execute("DELETE FROM detections WHERE rule_id=?", (rule.id,))
            conn.execute("UPDATE rules SET hits=0, last_hit=NULL WHERE id=?", (rule.id,))
            changed += 1
            changed_ids.append(rule.id)
        gone = [r[0] for r in conn.execute("SELECT id FROM rules WHERE source='official'") if r[0] not in seen]
        for rid in gone:
            conn.execute("DELETE FROM detections WHERE rule_id=?", (rid,))
            conn.execute("DELETE FROM rules WHERE id=?", (rid,))
        if changed or gone:
            bump_version(conn)
    for rid in changed_ids:
        row = conn.execute("SELECT status FROM rules WHERE id=?", (rid,)).fetchone()
        if row and row[0] == "enabled":
            backfill(conn, rid)
    return {"loaded": len(seen), "changed": changed, "removed": len(gone), "errors": errors}
