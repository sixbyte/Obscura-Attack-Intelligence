"""The admin UI must never emit attacker data as live HTML."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

import jinja2  # noqa: E402
from hpadmin.app import visible, csv_cell  # noqa: E402


def test_visible_escapes_bidi_and_controls():
    s = visible("a‮b\x1b[31mc​d")
    assert "‮" not in s and "\x1b" not in s and "​" not in s
    assert "\\u202e" in s and "\\x1b" in s


def test_autoescape():
    env = jinja2.Environment(autoescape=True)
    env.filters["vis"] = visible
    out = env.from_string("<td>{{ v|vis }}</td>").render(v='<script>alert(1)</script>"\'')
    assert "<script>" not in out and "&lt;script&gt;" in out


def test_csv_formula_injection():
    assert csv_cell("=cmd|' /C calc'!A0").startswith("'")
    assert csv_cell("+1").startswith("'")
    assert csv_cell("normal") == "normal"


# ------------------------------------------------------------ every page / navigation
NAV_ORDER = ["/", "/events", "/networks", "/web", "/sessions", "/win", "/rules", "/detections", "/cves", "/mcp-setup",
             "/attacker", "/ips", "/asns", "/iocs", "/settings"]
PAGES = {"/": "/", "/web": "/web", "/sessions": "/sessions", "/sessions/aaaa000000000001": "/sessions",
         "/win": "/win", "/rules": "/rules", "/rules/new": "/rules", "/rules/updates": "/rules",
         "/detections": "/detections", "/cves": "/cves", "/mcp-setup": "/mcp-setup", "/events": "/events",
         "/events/1": "/events", "/attacker": "/attacker", "/attacker?ip=198.51.100.7&ssh=1": "/attacker",
         "/ips": "/ips", "/iocs": "/iocs", "/settings": "/settings", "/networks": "/networks",
         "/asns": "/asns", "/networks?cidr=198.51.100.0/24": "/networks", "/asns?asn=AS64500": "/asns",
         "/events?xcat=scanner&cat=unknown": "/events", "/ips?xcat=search_engine": "/ips"}


def test_all_pages_render_with_grouped_nav(tmp_path, monkeypatch):
    import asyncio
    import base64
    import re
    import sqlite3
    from aiohttp.test_utils import TestClient, TestServer
    from hpadmin.app import build_app
    from hpadmin.ingest import Store

    pw = "test-password-123456"
    for k, v in {"ADMIN_DATA_DIR": str(tmp_path), "SENSOR_LOG_DIR": str(tmp_path / "logs"),
                 "WIN_LOG_DIR": str(tmp_path / "nowin"), "ADMIN_PASSWORD": pw, "MCP_ENABLED": "false",
                 "OFFICIAL_RULES_DIR": str(tmp_path / "official")}.items():
        monkeypatch.setenv(k, v)
    db = str(tmp_path / "admin.sqlite3")
    Store(db, 0)
    c = sqlite3.connect(db)
    c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
              ("2026-11-29T00:00:00.000Z", "ssh", "command", "198.51.100.7", "aaaa000000000001", "id",
               '{"command": "id"}'))
    c.execute("INSERT INTO sessions(session,src_ip,start,end) VALUES('aaaa000000000001','198.51.100.7','x','x')")
    c.execute("INSERT INTO ip_stats(ip,first_seen,last_seen,commands) VALUES('198.51.100.7','2026-11-29T00:00:00Z','2026-11-29T00:00:00Z',1)")
    c.execute("INSERT INTO ip_enrich(ip,fetched,errors,net_cidr,net_name,org,country,asn,as_name,ptr,ptr_verified,tor) "
              "VALUES('198.51.100.7','2026-11-29T00:00:00Z','[]','198.51.100.0/24','TEST-NET-2','<b>Org</b>','JP',64500,'EXAMPLE-AS','x.example',1,0)")
    c.commit()
    c.close()
    auth = {"Authorization": "Basic " + base64.b64encode(f"admin:{pw}".encode()).decode()}

    async def main():
        client = TestClient(TestServer(build_app()))
        await client.start_server()
        try:
            for path, active in PAGES.items():
                r = await client.get(path, headers=auth)
                assert r.status == 200, path
                html = await r.text()
                nav = html[html.index("<nav"):html.index("</nav>")]
                hrefs = re.findall(r'<a href="([^"]+)"', nav)
                assert hrefs == NAV_ORDER, path
                on = re.findall(r'<a href="([^"]+)" class="[^"]*\bon\b', nav)
                assert on == [active], (path, on)
                assert nav.count('<details class="dd"') == 3 and 'aria-label="Settings"' in nav and "<script" not in html
                groups = re.findall(r'<summary class="(on)?">([^<]+)</summary>', nav)
                assert [g[1] for g in groups] == ["Protocols", "Rules", "Analysis"], path
                want = {"/sessions": "Protocols", "/win": "Protocols", "/rules": "Rules", "/detections": "Rules",
                        "/cves": "Rules", "/mcp-setup": "Rules", "/attacker": "Analysis", "/ips": "Analysis",
                        "/asns": "Analysis", "/iocs": "Analysis"}.get(active)  # top-level pages: no group
                assert [g[1] for g in groups if g[0]] == ([want] if want else []), path
                assert nav.count('aria-current="page"') == 1, path
        finally:
            await client.close()
    asyncio.run(main())
