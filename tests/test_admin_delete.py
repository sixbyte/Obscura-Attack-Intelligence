"""Manual deletion of an IP's / a session's data from the admin UI."""
import asyncio
import base64
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

from hpadmin import datadelete  # noqa: E402
from hpadmin.app import build_app, csrf_token  # noqa: E402
from hpadmin.ingest import Store  # noqa: E402

PW = "test-password-123456"
BOT, OTHER = "198.51.100.7", "203.0.113.9"
RULE_ID = "11111111-2222-3333-4444-555555555555"


def iso(minutes_ago=0):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def seed(db):
    Store(db, 0)
    c = sqlite3.connect(db)
    rows = [  # (ip, session, proto, event, summary)
        (BOT, "aaaa000000000001", "ssh", "connect", "connect"),
        (BOT, "aaaa000000000001", "ssh", "auth_password", "login OK root / root"),
        (BOT, "aaaa000000000001", "ssh", "command", 'echo -e "\\x7f" >> /tmp/amd64'),
        (BOT, "aaaa000000000001", "ssh", "command", 'echo -e "\\x45" >> /tmp/amd64'),
        (BOT, "aaaa000000000002", "ssh", "command", "uname -a"),
        (BOT, "c0ffee0000000001", "http", "request", "GET /"),
        (OTHER, "bbbb000000000001", "ssh", "connect", "connect"),
        (OTHER, "bbbb000000000001", "ssh", "command", "id"),
        (OTHER, "c0ffee0000000002", "http", "request", "GET /x"),
    ]
    for i, (ip, sess, proto, ev, summ) in enumerate(rows):
        cur = c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
                        (iso(10 - i), proto, ev, ip, sess, summ, "{}"))
        if proto == "http":
            c.execute("INSERT INTO web_req(id,ts,ip,proto,method,path) VALUES(?,?,?,?,?,?)",
                      (cur.lastrowid, iso(), ip, proto, "GET", "/"))
        if ev == "command":
            c.execute("INSERT INTO detections(rule_id,event_id,ts,src_ip,proto,event,summary) VALUES(?,?,?,?,?,?,?)",
                      (RULE_ID, cur.lastrowid, iso(), ip, proto, ev, summ))
    for sess, ip in (("aaaa000000000001", BOT), ("aaaa000000000002", BOT), ("bbbb000000000001", OTHER)):
        c.execute("INSERT INTO sessions(session,src_ip,start,end) VALUES(?,?,?,?)", (sess, ip, iso(), iso()))
    c.execute("INSERT INTO ip_stats(ip,first_seen,last_seen,ssh_conn,ssh_auth,ssh_login,commands,http) "
              "VALUES(?,?,?,1,1,1,3,1)", (BOT, iso(), iso()))
    c.execute("INSERT INTO ip_stats(ip,first_seen,last_seen,ssh_conn,commands,http) VALUES(?,?,?,1,1,1)",
              (OTHER, iso(), iso()))
    for typ, val, ip, n in (("source_ip", BOT, BOT, 6), ("source_ip", OTHER, OTHER, 3),
                            ("ssh_command", 'echo -e "\\x7f" >> /tmp/amd64', BOT, 1),
                            ("password", "root", BOT, 5), ("ssh_command", "id", OTHER, 1)):
        c.execute("INSERT INTO iocs VALUES(?,?,?,?,?,?,'')", (typ, val, iso(), iso(), n, ip))
    c.execute("INSERT INTO rules(id,title,status,level,yaml) VALUES(?,?,?,?,?)",
              (RULE_ID, "hex dropper", "enabled", "high", "title: x"))
    c.commit()
    return c


def count(c, sql, args=()):
    return c.execute(sql, args).fetchone()[0]


@pytest.fixture
def env(tmp_path, monkeypatch):
    for k, v in {"ADMIN_DATA_DIR": str(tmp_path), "SENSOR_LOG_DIR": str(tmp_path / "logs"),
                 "WIN_LOG_DIR": str(tmp_path / "nowin"), "ADMIN_PASSWORD": PW, "MCP_ENABLED": "false",
                 "OFFICIAL_RULES_DIR": str(tmp_path / "official")}.items():
        monkeypatch.setenv(k, v)
    c = seed(str(tmp_path / "admin.sqlite3"))
    yield c
    c.close()


def run(coro_fn):
    async def main():
        client = TestClient(TestServer(build_app()))
        await client.start_server()
        try:
            await coro_fn(client)
        finally:
            await client.close()
    asyncio.run(main())


AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}


def post(client, path, data, csrf=True):
    origin = f"http://127.0.0.1:{client.port}"
    form = dict(data)
    if csrf is True:
        form["csrf"] = csrf_token(PW)
    elif csrf:
        form["csrf"] = csrf
    return client.post(path, data=form, allow_redirects=False,
                       headers={**AUTH, "Origin": origin, "Sec-Fetch-Site": "same-origin", "Host": f"127.0.0.1:{client.port}"})


def test_confirm_page_shows_counts_and_deletes_nothing(env):
    async def t(client):
        r = await post(client, "/settings/delete", {"kind": "ip", "target": BOT})
        assert r.status == 200
        html = await r.text()
        assert "<th>Events</th><td>6</td>" in html and "<th>SSH sessions</th><td>2</td>" in html
        assert "<th>Detections</th><td>3</td>" in html and 'action="/settings/delete/run"' in html
        assert count(env, "SELECT COUNT(*) FROM events WHERE src_ip=?", (BOT,)) == 6
        # GET never deletes (route only accepts POST)
        g = await client.get(f"/settings/delete/run?kind=ip&target={BOT}&confirm=yes", headers=AUTH)
        assert g.status == 405
        assert count(env, "SELECT COUNT(*) FROM events") == 9
    run(t)


def test_csrf_required(env):
    async def t(client):
        for csrf in (False, "0" * 40):
            for path in ("/settings/delete", "/settings/delete/run", "/settings/vacuum"):
                r = await post(client, path, {"kind": "ip", "target": BOT, "confirm": "yes"}, csrf=csrf)
                assert r.status == 403, (path, csrf)
        assert count(env, "SELECT COUNT(*) FROM events") == 9
        assert not env.execute("SELECT 1 FROM state WHERE k='vacuum_request'").fetchone()
    run(t)


def test_invalid_targets_rejected(env):
    async def t(client):
        for kind, target in (("ip", "198.51.100.7' OR 1=1--"), ("ip", "999.1.1.1"), ("ip", ""),
                             ("session", "../etc"), ("session", "ABCDEF"), ("session", "a" * 41), ("table", "events")):
            for path in ("/settings/delete", "/settings/delete/run"):
                r = await post(client, path, {"kind": kind, "target": target, "confirm": "yes"})
                assert r.status == 400, (kind, target, path)
        r = await post(client, "/settings/delete/run", {"kind": "ip", "target": BOT})  # no confirm field
        assert r.status == 400
        assert count(env, "SELECT COUNT(*) FROM events") == 9
    run(t)


def test_delete_ip_removes_only_that_ip(env):
    async def t(client):
        r = await post(client, "/settings/delete/run", {"kind": "ip", "target": BOT, "confirm": "yes"})
        assert r.status == 303 and r.headers["Location"] == "/settings?deleted=1"
    run(t)
    c = env
    for sql in ("SELECT COUNT(*) FROM events WHERE src_ip=?", "SELECT COUNT(*) FROM web_req WHERE ip=?",
                "SELECT COUNT(*) FROM detections WHERE src_ip=?", "SELECT COUNT(*) FROM sessions WHERE src_ip=?",
                "SELECT COUNT(*) FROM ip_stats WHERE ip=?"):
        assert count(c, sql, (BOT,)) == 0, sql
        assert count(c, sql, (OTHER,)) > 0, sql
    # single-sighting IOCs from the bot and its source_ip go; the shared password IOC stays (opt-in)
    assert count(c, "SELECT COUNT(*) FROM iocs WHERE last_src_ip=?", (BOT,)) == 1
    assert count(c, "SELECT COUNT(*) FROM iocs WHERE last_src_ip=?", (OTHER,)) == 2
    assert count(c, "SELECT COUNT(*) FROM rules WHERE id=?", (RULE_ID,)) == 1
    audit = datadelete.recent(c)
    assert audit[0]["kind"] == "ip" and audit[0]["target"] == BOT and audit[0]["actor"] == "admin"
    assert audit[0]["counts"]["events"] == 6 and audit[0]["counts"]["sessions"] == 2


def test_delete_ip_with_shared_iocs(env):
    c = env
    datadelete.delete(c, "ip", datadelete.normalize("ip", " 198.51.100.7 "), shared_iocs=True)
    assert count(c, "SELECT COUNT(*) FROM iocs WHERE last_src_ip=?", (BOT,)) == 0
    assert count(c, "SELECT COUNT(*) FROM iocs") == 2


def test_delete_session(env):
    async def t(client):
        r = await post(client, "/settings/delete", {"kind": "session", "target": "aaaa000000000001"})
        html = await r.text()
        assert r.status == 200 and "<th>Events</th><td>4</td>" in html
        r = await post(client, "/settings/delete/run", {"kind": "session", "target": "aaaa000000000001",
                                                        "confirm": "yes"})
        assert r.status == 303
    run(t)
    c = env
    assert count(c, "SELECT COUNT(*) FROM events WHERE session='aaaa000000000001'") == 0
    assert count(c, "SELECT COUNT(*) FROM events WHERE src_ip=?", (BOT,)) == 2     # other sessions of the bot stay
    assert count(c, "SELECT COUNT(*) FROM sessions") == 2
    assert count(c, "SELECT COUNT(*) FROM detections") == 2
    st = c.execute("SELECT ssh_conn, ssh_auth, ssh_login, commands, http FROM ip_stats WHERE ip=?", (BOT,)).fetchone()
    assert st == (0, 0, 0, 1, 1)
    assert count(c, "SELECT COUNT(*) FROM rules") == 1


def test_session_delete_drops_ip_rows_when_nothing_left(env):
    c = env
    for sid in ("bbbb000000000001", "c0ffee0000000002"):
        datadelete.delete(c, "session", sid)
    assert count(c, "SELECT COUNT(*) FROM ip_stats WHERE ip=?", (OTHER,)) == 0
    assert count(c, "SELECT COUNT(*) FROM iocs WHERE type='source_ip' AND value=?", (OTHER,)) == 0
    assert count(c, "SELECT COUNT(*) FROM events WHERE src_ip=?", (BOT,)) == 6


def test_vacuum_request_and_run(env, tmp_path):
    async def t(client):
        r = await post(client, "/settings/vacuum", {})
        assert r.status == 303
    run(t)
    res = datadelete.vacuum(sqlite3.connect(str(tmp_path / "admin.sqlite3")))
    assert res["after_mb"] <= res["before_mb"] or res["before_mb"] == 0


def test_ingest_offset_prevents_reimport(env, tmp_path):
    """Deleted rows are not re-read from the log: the ingester resumes from its saved offset."""
    import json as _json
    from hpadmin.ingest import Ingestor
    logs = tmp_path / "logs"
    logs.mkdir()
    line = _json.dumps({"ts": iso(), "proto": "ssh", "event": "command", "src_ip": "192.0.2.50",
                        "session": "dddd000000000001", "command": "echo hi"}) + "\n"
    (logs / "events.jsonl").write_text(line)
    db = str(tmp_path / "admin.sqlite3")
    ing = Ingestor(Store(db, 0), [("pos", str(logs))])
    ing._poll_one()
    assert count(env, "SELECT COUNT(*) FROM events WHERE src_ip='192.0.2.50'") == 1
    datadelete.delete(env, "ip", "192.0.2.50")
    ing2 = Ingestor(Store(db, 0), [("pos", str(logs))])  # simulates an admin restart
    ing2._poll_one()
    assert count(env, "SELECT COUNT(*) FROM events WHERE src_ip='192.0.2.50'") == 0
