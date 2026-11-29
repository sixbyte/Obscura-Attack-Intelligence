"""Tails the sensor's JSONL logs (mounted read-only) into SQLite and extracts IOCs.

The log content is attacker controlled data.  It is parsed defensively (size
limits, type checks) and only ever stored / displayed as text.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
from urllib.parse import unquote_plus, urlsplit

from . import contribsel, datadelete, detect, ipcat, settings

PURGE_INTERVAL = 3600  # seconds between automatic retention runs
ENRICH_DIR = os.environ.get("ENRICH_SYNC_DIR", "/enrich")
ENRICH_ENABLED = os.environ.get("ENRICH_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
from .webanalysis import compute_tags, header_map

MAX_LINE = 2 * 1024 * 1024
URL_RE = re.compile(r"(?i)\b(?:https?|ftp|tftp)://[^\s'\"<>`;|&)\\]{1,2048}")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, proto TEXT, event TEXT, src_ip TEXT, session TEXT, summary TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS ev_sess ON events(session);
CREATE INDEX IF NOT EXISTS ev_kind ON events(proto, event);
CREATE TABLE IF NOT EXISTS iocs(
  type TEXT, value TEXT, first_seen TEXT, last_seen TEXT, count INTEGER, last_src_ip TEXT, context TEXT,
  PRIMARY KEY(type, value));
CREATE INDEX IF NOT EXISTS ioc_last ON iocs(last_seen);
CREATE TABLE IF NOT EXISTS sessions(
  session TEXT PRIMARY KEY, src_ip TEXT, start TEXT, end TEXT, username TEXT, password TEXT,
  client_version TEXT, auth_attempts INTEGER DEFAULT 0, login INTEGER DEFAULT 0, commands INTEGER DEFAULT 0,
  files INTEGER DEFAULT 0, duration REAL);
CREATE INDEX IF NOT EXISTS sess_start ON sessions(start);
CREATE TABLE IF NOT EXISTS ip_stats(
  ip TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, http INTEGER DEFAULT 0, https INTEGER DEFAULT 0,
  ssh_conn INTEGER DEFAULT 0, ssh_auth INTEGER DEFAULT 0, ssh_login INTEGER DEFAULT 0, commands INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS web_req(
  id INTEGER PRIMARY KEY, ts TEXT, ip TEXT, proto TEXT, method TEXT, path TEXT, query TEXT, host TEXT, ua TEXT,
  ctype TEXT, body_len INTEGER, nparams INTEGER, tags TEXT);
CREATE INDEX IF NOT EXISTS wr_ip_ts ON web_req(ip, ts);
CREATE INDEX IF NOT EXISTS wr_ts ON web_req(ts);
CREATE INDEX IF NOT EXISTS wr_path ON web_req(path);
"""


def _s(v, n: int = 4096) -> str:
    if v is None:
        return ""
    if not isinstance(v, str):
        v = json.dumps(v, ensure_ascii=False) if isinstance(v, (list, dict)) else str(v)
    return v[:n]


def _int0(v) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _valid_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _b64(v) -> bytes:
    if not isinstance(v, str):
        return b""
    try:
        return base64.b64decode(v[: 512 * 1024], validate=False)
    except Exception:
        return b""


def summarize(ev: dict) -> str:
    p, e = ev.get("proto"), ev.get("event")
    if p in ("http", "https"):
        if e == "request":
            return f"{_s(ev.get('method'), 16)} {_s(ev.get('target'), 300)}"
        if e == "raw":
            return "non-HTTP data " + _s(ev.get("size"))
        return _s(e)
    if p in ("smb", "ldap", "winrm"):
        if e == "auth":
            who = f"{_s(ev.get('domain'), 64)}\\{_s(ev.get('user'), 64)}" if ev.get("domain") else _s(ev.get("user") or ev.get("dn"), 128)
            if ev.get("mechanism") == "ntlm":
                return f"NTLM {_s(ev.get('version'), 16)} {who} ws={_s(ev.get('workstation'), 40)}"
            if ev.get("mechanism") == "basic":
                return f"Basic {_s(ev.get('user'), 64)} / {_s(ev.get('password'), 64)}"
            return f"auth {_s(ev.get('mechanism'), 20)}"
        if e == "negotiate":
            return f"SMB{_s(ev.get('smb_version'))} dialects {_s(ev.get('dialects'), 200)}"
        if e == "tree_connect":
            return f"tree {_s(ev.get('path'), 200)} {'ok' if ev.get('granted') else 'denied'}"
        if e == "create":
            return f"open {_s(ev.get('share'), 40)}\\{_s(ev.get('path'), 250)} ({_s(ev.get('disposition'), 16)})"
        if e == "bind":
            if ev.get("method") == "simple":
                return f"bind {_s(ev.get('dn'), 150) or '(anonymous)'} / {_s(ev.get('password'), 64)}"
            return f"bind {_s(ev.get('method'), 30)} {_s(ev.get('sasl_mech'), 30)}"
        if e == "search":
            return f"search {_s(ev.get('base'), 120) or '(RootDSE)'} {_s(ev.get('scope'), 6)} {_s(ev.get('filter'), 250)}"
        if e in ("modify", "add", "delete", "moddn", "compare"):
            return f"{e} {_s(ev.get('dn'), 200)}"
        if e == "extended":
            return f"extended {_s(ev.get('name') or ev.get('oid'), 80)}"
        if e == "command":
            return _s(ev.get("decoded_powershell") or ev.get("command"), 300)
        if e == "shell_create":
            return f"shell {_s(ev.get('resource_uri'), 120).rsplit('/', 1)[-1]}"
        if e == "ioctl":
            return f"ioctl {_s(ev.get('ctl_name') or ev.get('ctl_code'), 60)}"
        if e == "soap":
            return f"soap {_s(ev.get('operation'), 60)} {_s(ev.get('resource_uri'), 160)}"
        return _s(e)
    if p == "ssh":
        if e == "auth_password":
            ok = "OK" if ev.get("success") else "fail"
            return f"login {ok} {_s(ev.get('username'), 64)} / {_s(ev.get('password'), 64)}"
        if e in ("command", "exec"):
            return _s(ev.get("command"), 300)
        if e == "auth_publickey":
            return f"pubkey {_s(ev.get('username'), 64)} {_s(ev.get('fingerprint'), 80)}"
        if e == "client_info":
            return _s(ev.get("client_version"), 200)
        if e.startswith("shell_"):
            for k in ("urls", "path", "user", "command", "argv"):
                if ev.get(k):
                    return f"{e[6:]}: {_s(ev.get(k), 300)}"
        return _s(e)
    return _s(e)


class Store:
    def __init__(self, db_path: str, max_events: int) -> None:
        self.db_path = db_path
        self.max_events = max_events
        conn = sqlite3.connect(db_path)
        conn.executescript(SCHEMA)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(ip_stats)")}
        for col in ("smb", "ldap", "winrm", "win_auth"):
            if col not in cols:
                conn.execute(f"ALTER TABLE ip_stats ADD COLUMN {col} INTEGER DEFAULT 0")
        detect.init(conn)
        datadelete.init(conn)
        contribsel.init(conn)
        ipcat.init(conn)
        conn.commit()
        conn.close()

    def reader(self) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn


class Ingestor(threading.Thread):
    def __init__(self, store: Store, sources: list[tuple[str, str]]) -> None:
        """sources: [(state_key, log_dir)] - each dir holds an events.jsonl written by one sensor."""
        super().__init__(daemon=True, name="ingestor")
        self.store = store
        self.sources = sources
        self.log_dir = sources[0][1]
        self.base = os.path.join(self.log_dir, "events.jsonl")
        self.key = sources[0][0]
        self.conn = sqlite3.connect(store.db_path, check_same_thread=False, timeout=30)
        self.detector = detect.Detector(self.conn)
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.inserted = 0
        self.last_error = ""
        self.last_run = 0.0
        self._seen: set = set()

    # -------------------------------------------------------- file tailing
    def _state(self) -> tuple[int, int]:
        row = self.conn.execute("SELECT v FROM state WHERE k=?", (self.key,)).fetchone()
        if not row:
            return 0, 0
        ino, off = row[0].split(":")
        return int(ino), int(off)

    def _save_state(self, ino: int, off: int) -> None:
        self.conn.execute("INSERT OR REPLACE INTO state VALUES(?, ?)", (self.key, f"{ino}:{off}"))

    def _find_by_inode(self, ino: int) -> str | None:
        try:
            for name in os.listdir(self.log_dir):
                if name.startswith("events.jsonl"):
                    p = os.path.join(self.log_dir, name)
                    if os.stat(p).st_ino == ino:
                        return p
        except OSError:
            pass
        return None

    def _read_from(self, path: str, off: int, budget: int = 20000) -> int:
        with open(path, "rb") as fh:
            fh.seek(off)
            n = 0
            while n < budget:
                line = fh.readline(MAX_LINE + 1)
                if not line:
                    break
                if not line.endswith(b"\n"):
                    if len(line) <= MAX_LINE:
                        break  # partial line still being written
                    # oversized line: skip to its end
                    while line and not line.endswith(b"\n"):
                        line = fh.readline(MAX_LINE)
                    off = fh.tell()
                    continue
                off = fh.tell()
                n += 1
                self._ingest_line(line)
        return off

    def poll(self) -> None:
        sig = detect.official_signature()
        if sig != getattr(self, "_official_sig", None):
            self._official_sig = sig
            self.official = detect.sync_official(self.conn)
        self.detector.refresh()
        for key, d in self.sources:
            self.key, self.log_dir, self.base = key, d, os.path.join(d, "events.jsonl")
            self._poll_one()
        self._prune()

    def _poll_one(self) -> None:
        try:
            st = os.stat(self.base)
        except FileNotFoundError:
            return
        ino, off = self._state()
        with self.conn:
            if ino and ino != st.st_ino:
                old = self._find_by_inode(ino)
                if old:
                    self._read_from(old, off, budget=10 ** 9)
                ino, off = st.st_ino, 0
            if not ino:
                ino = st.st_ino
            if off > st.st_size:  # truncated
                off = 0
            off = self._read_from(self.base, off)
            self._save_state(ino, off)

    def run(self) -> None:
        try:
            from . import officialset
            self.official_msg = officialset.seed_from_bundle() or ""
        except Exception as exc:
            self.official_msg = f"rule bundle: {type(exc).__name__}: {exc}"[:300]
        try:
            self.backfill_web()
        except Exception as exc:
            self.last_error = f"backfill {type(exc).__name__}: {exc}"[:300]
        last_purge = last_enrich = 0.0
        while True:
            try:
                self.poll()
                self.last_error = ""
            except Exception as exc:  # keep running no matter what
                self.last_error = f"{type(exc).__name__}: {exc}"[:300]
            try:
                requested = self.conn.execute("SELECT 1 FROM state WHERE k='purge_request'").fetchone()
                if requested or time.time() - last_purge > PURGE_INTERVAL:
                    if requested:
                        with self.conn:
                            self.conn.execute("DELETE FROM state WHERE k='purge_request'")
                    settings.purge(self.conn)
                    last_purge = time.time()
            except Exception as exc:
                self.last_error = f"retention: {type(exc).__name__}: {exc}"[:300]
            if time.time() - last_enrich > 10:
                last_enrich = time.time()
                try:
                    ipcat.sync(self.conn, ENRICH_DIR, int(settings.get(self.conn, "enrich_ttl_days")), ENRICH_ENABLED)
                except Exception as exc:  # enrichment problems never stop ingestion
                    self.last_error = f"enrich: {type(exc).__name__}: {exc}"[:300]
            try:
                if self.conn.execute("SELECT 1 FROM state WHERE k='vacuum_request'").fetchone():
                    with self.conn:
                        self.conn.execute("DELETE FROM state WHERE k='vacuum_request'")
                    settings.put_state(self.conn, "last_vacuum", datadelete.vacuum(self.conn))
            except Exception as exc:
                self.last_error = f"vacuum: {type(exc).__name__}: {exc}"[:300]
            self.last_run = time.time()
            time.sleep(2)

    def _prune(self) -> None:
        if self.store.max_events <= 0 or self.inserted < 5000:  # 0 = no event-count cap (retention days apply)
            return
        self.inserted = 0
        row = self.conn.execute("SELECT MAX(id) FROM events").fetchone()
        if row and row[0] and row[0] > self.store.max_events:
            with self.conn:
                self.conn.execute("DELETE FROM events WHERE id < ?", (row[0] - self.store.max_events,))
                self.conn.execute("DELETE FROM web_req WHERE id < ?", (row[0] - self.store.max_events,))
                self.conn.execute("DELETE FROM detections WHERE event_id < ?", (row[0] - self.store.max_events,))
            # IOC table bounded too (keep the most recently seen)
            with self.conn:
                self.conn.execute(
                    "DELETE FROM iocs WHERE rowid IN (SELECT rowid FROM iocs ORDER BY last_seen DESC LIMIT -1 OFFSET 500000)"
                )

    # ---------------------------------------------------------- ingestion
    def _ingest_line(self, line: bytes) -> None:
        try:
            ev = json.loads(line)
        except (ValueError, RecursionError):
            return
        if not isinstance(ev, dict):
            return
        ts = _s(ev.get("ts"), 40)
        proto = _s(ev.get("proto"), 16)
        event = _s(ev.get("event"), 64)
        src_ip = _s(ev.get("src_ip"), 64)
        if src_ip and not _valid_ip(src_ip):
            src_ip = ""
        sess = _s(ev.get("session") or ev.get("conn"), 40)
        raw = line.decode("utf-8", "replace")
        cur = self.conn.execute(
            "INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
            (ts, proto, event, src_ip, sess, summarize(ev), raw),
        )
        self.inserted += 1
        try:
            self.detector.on_event(cur.lastrowid, ev, ts, proto, event, src_ip, summarize(ev))
        except Exception:
            pass
        if proto in ("http", "https") and event in ("request", "raw"):
            try:
                self._web_row(cur.lastrowid, ev, ts, proto, event, src_ip)
            except Exception:
                pass
        self._seen: set = set()
        try:
            self._derive(ev, ts, proto, event, src_ip, sess)
        except Exception:
            pass

    def _web_row(self, eid: int, ev: dict, ts: str, proto: str, event: str, ip: str) -> None:
        if event == "raw":
            vals = (eid, ts, ip, proto, "(raw)", "", "", "", "", "", _int0(ev.get("size")), 0, "non_http")
        else:
            hm = header_map(ev)
            params = ev.get("params") if isinstance(ev.get("params"), list) else []
            vals = (eid, ts, ip, proto, _s(ev.get("method"), 32), _s(ev.get("path"), 2048), _s(ev.get("query"), 4096),
                    _s(hm.get("host"), 255), _s(hm.get("user-agent"), 512), _s(hm.get("content-type"), 200),
                    _int0(ev.get("body_len")), len(params), ",".join(compute_tags(ev)))
        self.conn.execute("INSERT OR REPLACE INTO web_req VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", vals)

    def backfill_web(self) -> None:
        """Index HTTP events that were ingested before the web_req table existed."""
        last = self.conn.execute("SELECT COALESCE(MAX(id),0) FROM web_req").fetchone()[0]
        while True:
            rows = self.conn.execute(
                """SELECT id, ts, proto, event, src_ip, raw FROM events WHERE id>? AND proto IN ('http','https')
                   AND event IN ('request','raw') ORDER BY id LIMIT 2000""", (last,)).fetchall()
            if not rows:
                return
            with self.conn:
                for eid, ts, proto, event, ip, raw in rows:
                    last = eid
                    try:
                        ev = json.loads(raw)
                        if isinstance(ev, dict):
                            self._web_row(eid, ev, ts, proto, event, ip)
                    except Exception:
                        continue

    def _derive_win(self, ev: dict, ts: str, proto: str, event: str, ip: str) -> None:
        if event == "connect":
            self._ipstat(ip, ts, proto)
            return
        if event == "auth":
            self._ipstat(ip, ts, "win_auth")
            if ev.get("hash"):
                self.ioc("ntlm_hash", ev["hash"], ts, ip, f"{proto} {_s(ev.get('version'), 16)}")
            user, dom = _s(ev.get("user"), 256), _s(ev.get("domain"), 128)
            if user:
                self.ioc("ntlm_user" if ev.get("mechanism") == "ntlm" else "username",
                         f"{dom}\\{user}" if dom else user, ts, ip, proto)
            if ev.get("workstation"):
                self.ioc("ntlm_workstation", ev["workstation"], ts, ip, proto)
            if ev.get("user_agent"):
                self.ioc("user_agent", ev["user_agent"], ts, ip, proto)
            if ev.get("mechanism") == "basic":
                pw = _s(ev.get("password"), 256)
                self.ioc("credential", f"{user}:{pw}", ts, ip, proto)
                self.ioc("password", pw, ts, ip, proto)
            return
        if event == "bind" and ev.get("method") == "simple" and not ev.get("anonymous"):
            dn, pw = _s(ev.get("dn"), 512), _s(ev.get("password"), 256)
            self.ioc("credential", f"{dn}:{pw}", ts, ip, "ldap bind")
            self.ioc("username", dn, ts, ip, "ldap bind")
            if pw:
                self.ioc("password", pw, ts, ip, "ldap bind")
        elif event == "negotiate":
            self.ioc("win_client", f"SMB{_s(ev.get('smb_version'))} {_s(ev.get('dialects'), 300)}", ts, ip, "smb")
        elif event == "tree_connect":
            self.ioc("smb_share", _s(ev.get("share"), 128), ts, ip, "granted" if ev.get("granted") else "denied")
        elif event == "create":
            self.ioc("smb_file", f"{_s(ev.get('share'), 40)}\\{_s(ev.get('path'), 1024)}", ts, ip,
                     _s(ev.get("disposition"), 16))
        elif event == "search":
            self.ioc("ldap_filter", _s(ev.get("filter"), 2048), ts, ip, _s(ev.get("base"), 150))
            if ev.get("base"):
                self.ioc("ldap_base", _s(ev.get("base"), 512), ts, ip)
        elif event == "command" and proto == "winrm":
            cmd = _s(ev.get("command"), 4096)
            self.ioc("winrm_command", cmd, ts, ip)
            self._text_iocs(cmd, ts, ip, "winrm command")
            if ev.get("decoded_powershell"):
                self._text_iocs(_s(ev["decoded_powershell"], 65536), ts, ip, "winrm powershell")
        elif event in ("stdin", "shell_create"):
            for x in (ev.get("psrp_strings") or [])[:100]:
                self._text_iocs(_s(x, 8192), ts, ip, f"winrm {event}")
            if ev.get("text"):
                self._text_iocs(_s(ev["text"], 8192), ts, ip, "winrm stdin")
            if ev.get("sha256"):
                self.ioc("sha256", ev["sha256"], ts, ip, "winrm stdin")
        elif event == "write" and ev.get("sha256"):
            self.ioc("sha256", ev["sha256"], ts, ip, "smb write")
        elif event == "identify":
            ua = ev.get("user_agent")
            if ua:
                self.ioc("user_agent", ua, ts, ip, "winrm")

    def ioc(self, typ: str, value, ts: str, ip: str, ctx: str = "") -> None:
        value = _s(value, 2048).strip()
        if not value or (typ, value) in self._seen:
            return
        self._seen.add((typ, value))
        self.conn.execute(
            """INSERT INTO iocs(type,value,first_seen,last_seen,count,last_src_ip,context) VALUES(?,?,?,?,1,?,?)
               ON CONFLICT(type,value) DO UPDATE SET last_seen=excluded.last_seen, count=count+1,
               last_src_ip=excluded.last_src_ip""",
            (typ, value, ts, ts, ip, _s(ctx, 200)),
        )

    def _ipstat(self, ip: str, ts: str, col: str) -> None:
        if not ip:
            return
        assert col in ("http", "https", "ssh_conn", "ssh_auth", "ssh_login", "commands", "smb", "ldap", "winrm", "win_auth")
        self.conn.execute(
            f"""INSERT INTO ip_stats(ip,first_seen,last_seen,{col}) VALUES(?,?,?,1)
                ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, {col}={col}+1""",
            (ip, ts, ts),
        )

    def _text_iocs(self, text: str, ts: str, ip: str, ctx: str) -> None:
        if not text:
            return
        text = text[:256 * 1024]
        for variant in {text, unquote_plus(text)}:
            for u in URL_RE.findall(variant)[:50]:
                self.ioc("url", u, ts, ip, ctx)
                try:
                    host = urlsplit(u).hostname
                except ValueError:
                    host = None
                if host:
                    self.ioc("ip_in_payload" if _valid_ip(host) else "domain", host, ts, ip, ctx)
            for a in IPV4_RE.findall(variant)[:50]:
                if a != ip and not a.startswith(("0.", "127.", "255.")):
                    self.ioc("ip_in_payload", a, ts, ip, ctx)

    def _sess(self, sess: str, ip: str, ts: str, **upd) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO sessions(session, src_ip, start, end) VALUES(?,?,?,?)", (sess, ip, ts, ts)
        )
        sets, vals = ["end=?"], [ts]
        for k, v in upd.items():
            if k.endswith("__inc"):
                col = k[:-5]
                sets.append(f"{col}={col}+?")
            else:
                col = k
                sets.append(f"{col}=?")
            assert col in ("username", "password", "client_version", "auth_attempts", "login", "commands", "files", "duration")
            vals.append(v)
        vals.append(sess)
        self.conn.execute(f"UPDATE sessions SET {', '.join(sets)} WHERE session=?", vals)

    def _derive(self, ev: dict, ts: str, proto: str, event: str, ip: str, sess: str) -> None:
        if ip:
            self.ioc("source_ip", ip, ts, ip, proto)
        if proto in ("http", "https"):
            if event in ("request", "raw"):
                self._ipstat(ip, ts, proto)
            if event == "request":
                ua = ev.get("user_agent")
                if ua:
                    self.ioc("user_agent", ua, ts, ip, proto)
                tls = ev.get("tls") if isinstance(ev.get("tls"), dict) else {}
                if tls.get("sni"):
                    self.ioc("tls_sni", tls["sni"], ts, ip, proto)
                self.ioc("http_path", _s(ev.get("path"), 512), ts, ip, _s(ev.get("method"), 16))
                target = _s(ev.get("target"), 8192)
                self._text_iocs(target, ts, ip, "http target")
                hdrs = ev.get("headers") if isinstance(ev.get("headers"), list) else []
                for h in hdrs[:100]:
                    if isinstance(h, list) and len(h) == 2:
                        self._text_iocs(_s(h[1], 8192), ts, ip, f"header {_s(h[0], 40)}")
                body = _b64(ev.get("body_b64"))
                if body:
                    self._text_iocs(body.decode("utf-8", "replace"), ts, ip, "http body")
                if ev.get("body_sha256"):
                    self.ioc("sha256", ev["body_sha256"], ts, ip, "http body")
        elif proto in ("smb", "ldap", "winrm"):
            self._derive_win(ev, ts, proto, event, ip)
        elif proto == "ssh":
            if event == "connect":
                self._ipstat(ip, ts, "ssh_conn")
                self._sess(sess, ip, ts)
            elif event == "client_info":
                cv = ev.get("client_version")
                if cv:
                    self.ioc("ssh_client", cv, ts, ip)
                self._sess(sess, ip, ts, client_version=_s(cv, 200))
            elif event == "auth_password":
                u, p = _s(ev.get("username"), 256), _s(ev.get("password"), 256)
                self._ipstat(ip, ts, "ssh_auth")
                self.ioc("credential", f"{u}:{p}", ts, ip)
                self.ioc("username", u, ts, ip)
                self.ioc("password", p, ts, ip)
                upd = {"auth_attempts__inc": 1, "username": u, "password": p}
                if ev.get("success"):
                    upd["login"] = 1
                    self._ipstat(ip, ts, "ssh_login")
                self._sess(sess, ip, ts, **upd)
            elif event == "auth_publickey":
                self.ioc("ssh_key", f"{_s(ev.get('key_type'), 40)} {_s(ev.get('fingerprint'), 120)}", ts, ip)
            elif event == "command":
                self._ipstat(ip, ts, "commands")
                self._sess(sess, ip, ts, commands__inc=1)
                self.ioc("ssh_command", _s(ev.get("command"), 1024), ts, ip)
                self._text_iocs(_s(ev.get("command"), 65536), ts, ip, "ssh command")
            elif event == "forward_request":
                tgt = f"{_s(ev.get('dest_host') or ev.get('listen_host'), 255)}:{_s(ev.get('dest_port') or ev.get('listen_port'), 8)}"
                self.ioc("forward_target", tgt, ts, ip, _s(ev.get("kind"), 32))
            elif event == "shell_network_attempt":
                for u in (ev.get("urls") or [])[:50]:
                    self.ioc("url", u, ts, ip, "download")
                for h in (ev.get("hosts") or [])[:50]:
                    self.ioc("ip_in_payload" if _valid_ip(_s(h)) else "domain", h, ts, ip, "download")
            elif event in ("shell_file_created", "shell_payload", "shell_exec_attempt", "shell_script",
                           "shell_decoded", "shell_persistence"):
                if ev.get("sha256"):
                    self.ioc("sha256", ev["sha256"], ts, ip, f"{event[6:]} {_s(ev.get('path'), 150)}")
                if ev.get("md5"):
                    self.ioc("md5", ev["md5"], ts, ip, f"{event[6:]} {_s(ev.get('path'), 150)}")
                if event == "shell_file_created":
                    self._sess(sess, ip, ts, files__inc=1)
                self._text_iocs(_s(ev.get("preview"), 4096), ts, ip, event[6:])
            elif event == "shell_password_change":
                self.ioc("password_set", f"{_s(ev.get('user'), 64)}:{_s(ev.get('password'), 256)}", ts, ip)
            elif event == "disconnect":
                d = ev.get("duration")
                self._sess(sess, ip, ts, duration=float(d) if isinstance(d, (int, float)) else None)
