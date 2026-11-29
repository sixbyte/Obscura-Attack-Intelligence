"""Contributing several local rules: banner, selection page, per-rule pull requests, upstream detection."""
import asyncio
import base64
import os
import re
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

from hpadmin import contribsel, detect  # noqa: E402
from hpadmin.app import build_app, csrf_token  # noqa: E402
from hpadmin.ingest import Store  # noqa: E402

PW = "test-password-123456"
AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}
OFFICIAL = os.path.join(os.path.dirname(__file__), "..", "rules", "http", "open-proxy-probe.yml")
IDS = {"a": "11111111-1111-4111-8111-111111111111", "b": "22222222-2222-4222-8222-222222222222",
       "dup": "33333333-3333-4333-8333-333333333333", "bad": "44444444-4444-4444-8444-444444444444"}


def rule(rid, title, path_re, extra=""):
    return f"""title: {title}
id: {rid}
status: experimental
description: test rule
author: tester
date: 2026-11-29
logsource: {{product: obscura, service: http, category: request}}
detection:
  sel:
    path|re: '{path_re}'
  condition: sel
level: medium
tags: [attack.reconnaissance]
tests:
  match:
    - {{proto: http, event: request, method: GET, target: /x{extra}, path: /x{extra}}}
"""


def setup_db(tmp_path):
    db = str(tmp_path / "admin.sqlite3")
    Store(db, 0)
    c = sqlite3.connect(db)
    off = tmp_path / "official"
    off.mkdir()
    with open(OFFICIAL, encoding="utf-8") as fh:
        official_text = fh.read()
    (off / "open-proxy-probe.yml").write_text(official_text)
    detect.sync_official(c, str(off))
    for key, title, rx in (("a", "Local rule A", "^/x"), ("b", "Local rule B", "^/x")):
        assert detect.save(c, rule(IDS[key], title, rx), source="human", status="enabled")["ok"]
    # same detection logic as the official rule, different id/title -> already upstream
    dup = official_text.replace("2c759b51-35f9-4295-b3de-74135b2cbff5", IDS["dup"]).replace(
        "Open proxy probe (CONNECT or absolute-URI request)", "My proxy probe copy")
    assert detect.save(c, dup, source="human", status="enabled")["ok"]
    c.commit()
    return c, off


def test_eligible_and_upstream_detection(tmp_path):
    c, off = setup_db(tmp_path)
    assert {r["id"] for r in contribsel.eligible(c)} == {IDS["a"], IDS["b"]}
    assert contribsel.banner(c)["count"] == 2
    contribsel.mark(c, [IDS["a"]], "submitted", "admin")
    contribsel.mark(c, [IDS["b"]], "dismissed", "admin")
    assert contribsel.banner(c) is None
    contribsel.reset(c, IDS["b"])
    assert contribsel.banner(c)["count"] == 1
    # rule B comes back in the official set with the same id (contributed, then git pull)
    (off / "b.yml").write_text(rule(IDS["b"], "Local rule B", "^/x"))
    detect.sync_official(c, str(off))
    assert contribsel.eligible(c) == [] and contribsel.banner(c) is None
    # hiding the banner holds until the set changes
    assert detect.save(c, rule(IDS["bad"], "Another", "^/y", "y").replace("/xy", "/yy"), source="human",
                       status="enabled")["ok"]
    b = contribsel.banner(c)
    contribsel.hide_banner(c, b["signature"])
    assert contribsel.banner(c) is None


def run(tmp_path, monkeypatch, fn):
    for k, v in {"ADMIN_DATA_DIR": str(tmp_path), "SENSOR_LOG_DIR": str(tmp_path / "logs"),
                 "WIN_LOG_DIR": str(tmp_path / "nowin"), "ADMIN_PASSWORD": PW, "MCP_ENABLED": "false",
                 "OFFICIAL_RULES_DIR": str(tmp_path / "official"), "ENRICH_ENABLED": "false"}.items():
        monkeypatch.setenv(k, v)

    async def main():
        client = TestClient(TestServer(build_app()))
        await client.start_server()
        try:
            await fn(client)
        finally:
            await client.close()
    asyncio.run(main())


def post(client, data, csrf=True):
    form = list(data) + ([("csrf", csrf_token(PW))] if csrf else [])
    return client.post("/rules/contribute", data=form, allow_redirects=False,
                       headers={**AUTH, "Origin": f"http://127.0.0.1:{client.port}", "Sec-Fetch-Site": "same-origin",
                                "Host": f"127.0.0.1:{client.port}"})


def test_banner_selection_and_pr_page(tmp_path, monkeypatch):
    c, _ = setup_db(tmp_path)
    # a rule that cannot be shared: it matches on a public IP address
    assert detect.save(c, rule(IDS["bad"], "Leaky rule", "^/x").replace("path|re: '^/x'", "target|contains: '8.8.8.8'")
                       .replace("target: /x, path: /x", "target: /x8.8.8.8, path: /x"), source="human",
                       status="enabled")["ok"]
    c.commit()

    async def t(client):
        html = await (await client.get("/", headers=AUTH)).text()
        assert "3 local rules</b>" in html and 'href="/rules/contribute"' in html
        page = await (await client.get("/rules/contribute", headers=AUTH)).text()
        boxes = re.findall(r'<input type="checkbox" name="id" value="([^"]+)" (checked)?', page)
        assert {b[0] for b in boxes} == {IDS["a"], IDS["b"], IDS["bad"]} and all(b[1] for b in boxes)  # all checked
        assert IDS["dup"] not in page                                                                     # upstream
        assert (await post(client, [("id", IDS["a"]), ("action", "pr")], csrf=False)).status == 403
        r = await post(client, [("id", IDS["a"]), ("id", IDS["bad"]), ("action", "pr")])  # B unticked
        html = await r.text()
        assert r.status == 200 and html.count("Open PR ↗") == 1 and "Local rule B" not in html
        assert "github.com/" in html and "rules%2Fhttp%2Flocal-rule-a.yml" in html and 'target="_blank"' in html
        assert "not shareable yet" in html and "public IP address 8.8.8.8" in html
        # per-rule "mark as submitted" keeps the remaining rules on the page
        r = await post(client, [("id", IDS["a"]), ("keep", IDS["a"]), ("keep", IDS["bad"]), ("action", "submitted")])
        html = await r.text()
        assert r.status == 200 and "1 rule(s) marked as submitted" in html and "Local rule A" not in html
        r = await post(client, [("id", IDS["bad"]), ("id", IDS["b"]), ("action", "dismissed")])
        assert r.status == 303
        html = await (await client.get("/", headers=AUTH)).text()
        assert "contributed to the official rule set" not in html
        page = await (await client.get("/rules/contribute", headers=AUTH)).text()
        assert "Nothing to contribute" in page and "Offer again" in page
        assert (await post(client, [("action", "pr")])).status == 200  # nothing selected -> message, no crash
    run(tmp_path, monkeypatch, t)
