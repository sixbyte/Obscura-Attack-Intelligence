"""Source IP enrichment: classifier, RDAP / DNS parsing, cache and queue, pages and POSTs (no network)."""
import asyncio
import base64
import json
import os
import sqlite3
import struct
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

from hpadmin import datadelete, dnsclient, enricher, ipcat, settings  # noqa: E402
from hpadmin.app import build_app, csrf_token  # noqa: E402
from hpadmin.ingest import Store  # noqa: E402

GBOT_UA = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
PW = "test-password-123456"
AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}


def iso(days=0):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture(scope="module")
def clf():
    return ipcat.Classifier()


# ---------------------------------------------------------------- classifier
def test_verified_googlebot_is_search_engine(clf):
    f = {"ptr": "crawl-66-249-66-1.googlebot.com", "ptr_verified": 1, "asn": 15169, "as_name": "GOOGLE, US"}
    r = clf.classify("66.249.66.1", f, [GBOT_UA])
    assert r["category"] == "search_engine" and r["label"] == "Googlebot"
    assert "cloud" in r["flags"]  # AS15169 is also listed as Google Cloud


def test_spoofed_googlebot(clf):
    # Googlebot UA from a VPS: no / foreign PTR -> spoofed crawler, ranked above "cloud"
    r = clf.classify("203.0.113.5", {"ptr": "vps-1.example.net", "ptr_verified": 1, "asn": 14061}, [GBOT_UA])
    assert r["category"] == "spoofed_crawler" and "Googlebot" in r["label"]
    # PTR says googlebot.com but does not resolve back (anyone can set their own PTR)
    r = clf.classify("185.199.1.6", {"ptr": "crawl.googlebot.com", "ptr_verified": 0}, [GBOT_UA])
    assert r["category"] == "spoofed_crawler" and any("not forward-confirmed" in x for x in r["reasons"])
    # not looked up yet: no verdict either way
    assert clf.classify("203.0.113.7", None, [GBOT_UA])["category"] == "unknown"


def test_scanners_research_cloud_tor(clf):
    assert clf.classify("192.0.2.1", {"asn": 398324, "as_name": "CENSYS-ARIN-01"}, [])["category"] == "scanner"
    r = clf.classify("192.0.2.2", {"ptr": "scan-12.shodan.io", "ptr_verified": 1}, [])
    assert r["category"] == "scanner" and r["label"] == "Shodan"
    weak = clf.classify("192.0.2.3", {"ptr": "census1.shodan.io", "ptr_verified": 0}, [])
    assert weak["category"] == "scanner" and "unverified" in weak["label"]
    assert clf.classify("192.0.2.4", {}, ["Mozilla/5.0 zgrab/0.x"])["label"].endswith("(unverified)")
    assert clf.classify("192.0.2.5", {"ptr": "researchscan541.eecs.umich.edu", "ptr_verified": 1},
                        [])["category"] == "research"
    assert clf.classify("192.0.2.6", {"tor": 1}, [])["category"] == "tor"
    assert clf.classify("192.0.2.7", {"asn": 16509, "as_name": "AMAZON-02"}, [])["category"] == "cloud"
    assert clf.classify("192.0.2.8", {"asn": 64500, "org": "Example Corp"}, ["curl/8"])["category"] == "unknown"


def test_rules_file_is_consistent(clf):
    names = [e["name"] for e in clf.entries]
    assert len(names) == len(set(names))
    for e in clf.entries:
        if e["verify"]:
            assert e["ptr_suffix"] and e["ua"], e["name"]


# ----------------------------------------------------------------- RDAP / DNS
ARIN = {
    "objectClassName": "ip network", "handle": "NET-66-249-64-0-1", "startAddress": "66.249.64.0",
    "endAddress": "66.249.95.255", "name": "GOOGLE", "type": "DIRECT ALLOCATION", "port43": "whois.arin.net",
    "cidr0_cidrs": [{"v4prefix": "66.249.64.0", "length": 19}],
    "entities": [{"objectClassName": "entity", "roles": ["registrant"],
                  "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"]]]}],
}
RIPE = {
    "objectClassName": "ip network", "handle": "193.0.0.0 - 193.0.7.255", "startAddress": "193.0.0.0",
    "endAddress": "193.0.7.255", "name": "RIPE-NCC", "country": "NL", "port43": "whois.ripe.net",
    "remarks": [{"description": ["RIPE Network Coordination Centre"]}],
    "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse contact"]]]}],
}


def test_parse_rdap_fixtures():
    a = enricher.parse_rdap(ARIN, "https://rdap.arin.net/registry/ip/66.249.66.1")
    assert a["cidrs"] == ["66.249.64.0/19"] and a["org"] == "Google LLC" and a["name"] == "GOOGLE"
    r = enricher.parse_rdap(RIPE)
    assert r["cidrs"] == ["193.0.0.0/21"] and r["country"] == "NL" and r["org"] == "Abuse contact"
    assert enricher.parse_rdap({"objectClassName": "entity"}) == {}
    evil = dict(ARIN, name="A" * 5000, cidr0_cidrs=[{"v4prefix": "bad", "length": "x"}, "junk"])
    p = enricher.parse_rdap(evil)
    assert len(p["name"]) == enricher.S and p["cidrs"] == ["66.249.64.0/19"]  # falls back to start/end


def test_rdap_bootstrap_choice():
    boot = {"services": [[["66.0.0.0/8"], ["https://rdap.arin.net/registry/", "http://x"]],
                         [["193.0.0.0/8"], ["https://rdap.db.ripe.net/"]],
                         [["10.0.0.0/8"], ["https://evil.example/"]]]}
    assert enricher.rdap_base("66.249.66.1", boot) == "https://rdap.arin.net/registry/"
    assert enricher.rdap_base("193.0.0.1", boot) == "https://rdap.db.ripe.net/"
    assert enricher.rdap_base("10.1.1.1", boot) == enricher.FALLBACK_RDAP  # non-registry host ignored


def test_https_refuses_other_hosts():
    with pytest.raises(ValueError):
        enricher.https_get_json("https://evil.example/ip/1.1.1.1", dnsclient.Resolver(["127.0.0.1"]))
    with pytest.raises(ValueError):
        enricher.https_get_json("http://rdap.arin.net/registry/ip/1.1.1.1", dnsclient.Resolver(["127.0.0.1"]))


def _answer(qid, qname, qtype, rdatas):
    q = dnsclient.build_query(qid, qname, qtype)[12:]
    msg = struct.pack(">HHHHHH", qid, 0x8180, 1, len(rdatas), 0, 0) + q
    for rd in rdatas:
        msg += b"\xc0\x0c" + struct.pack(">HHIH", qtype, 1, 60, len(rd)) + rd
    return msg


def test_dns_parse_ptr_txt_a():
    name = dnsclient.reverse_name("66.249.66.1")
    ptr = dnsclient._encode_name("crawl-66-249-66-1.googlebot.com")
    assert dnsclient.parse_response(_answer(7, name, dnsclient.PTR, [ptr]), 7, dnsclient.PTR) == \
        (0, ["crawl-66-249-66-1.googlebot.com"])
    txt = b"\x2a" + b"15169 | 66.249.64.0/19 | US | arin | 2004-03-05"
    assert dnsclient.parse_response(_answer(8, "x.origin.asn.cymru.com", dnsclient.TXT, [txt]), 8,
                                    dnsclient.TXT)[1][0].startswith("15169 | 66.249.64.0/19")
    assert dnsclient.parse_response(_answer(9, "a.example", dnsclient.A, [bytes([66, 249, 66, 1])]), 9,
                                    dnsclient.A) == (0, ["66.249.66.1"])
    with pytest.raises(dnsclient.DNSError):
        dnsclient.parse_response(_answer(9, "a.example", dnsclient.A, []), 10, dnsclient.A)  # wrong id
    loop = struct.pack(">HHHHHH", 1, 0x8180, 0, 1, 0, 0) + b"\xc0\x0c" + b"\0" * 10
    with pytest.raises(dnsclient.DNSError):
        dnsclient.parse_response(loop, 1, dnsclient.A)


class FakeResolver:
    def __init__(self, table):
        self.table = table

    def query(self, name, qtype):
        return self.table.get((name, qtype), [])


def test_ptr_forward_confirmation_and_cymru():
    r = FakeResolver({
        ("1.66.249.66.in-addr.arpa", dnsclient.PTR): ["crawl.googlebot.com"],
        ("crawl.googlebot.com", dnsclient.A): ["66.249.66.1"],
        ("2.0.113.203.in-addr.arpa", dnsclient.PTR): ["crawl.googlebot.com"],
        ("1.66.249.66.origin.asn.cymru.com", dnsclient.TXT): ["15169 | 66.249.64.0/19 | US | arin | 2004-03-05"],
        ("AS15169.asn.cymru.com", dnsclient.TXT): ["15169 | US | arin | 2000-03-30 | GOOGLE, US"],
    })
    assert enricher.ptr_lookup("66.249.66.1", r) == ("crawl.googlebot.com", True)
    assert enricher.ptr_lookup("203.113.0.2", r) == ("crawl.googlebot.com", False)  # does not resolve back
    assert enricher.cymru_origin("66.249.66.1", r) == {"asn": 15169, "prefix": "66.249.64.0/19", "cc": "US",
                                                       "as_name": "GOOGLE, US"}


# ------------------------------------------------------------ cache / queue
@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "admin.sqlite3")
    Store(path, 0)
    c = sqlite3.connect(path)
    for ip, seen in (("66.249.66.1", iso()), ("185.199.1.6", iso()), ("172.31.250.1", iso()), ("91.92.93.94", iso(1))):
        c.execute("INSERT INTO ip_stats(ip,first_seen,last_seen,http) VALUES(?,?,?,1)", (ip, seen, seen))
        c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
                  (seen, "http", "request", ip, "", "GET /", "{}"))
    c.execute("INSERT INTO web_req(id,ts,ip,proto,method,path,ua) VALUES(1,?,?,?,?,?,?)",
              (iso(), "185.199.1.6", "http", "GET", "/", GBOT_UA))
    c.commit()
    yield c
    c.close()


def test_clean_result_validates_untrusted_fields():
    row = ipcat.clean_result({
        "ip": "66.249.66.1", "fetched": "2026-11-29T00:00:00Z", "errors": ["x" * 999, 5],
        "rdap": {"cidrs": ["10.0.0.0/8", "66.249.64.0/19", "not a net"], "name": "GOOGLE\x1b[31m", "org": "<script>"},
        "asn": {"asn": 15169, "prefix": "66.249.64.0/19", "as_name": "GOOGLE"},
        "ptr": "Crawl.GoogleBot.com.", "ptr_verified": True, "tor": "yes"})
    assert row["net_cidr"] == "66.249.64.0/19"  # the network that contains the IP
    assert row["net_name"] == "GOOGLE[31m" and row["org"] == "<script>"  # control chars dropped, HTML escaped later
    assert row["ptr"] == "crawl.googlebot.com" and row["ptr_verified"] == 1 and row["tor"] == 0
    assert len(json.loads(row["errors"])) == 1
    assert ipcat.clean_result({"ip": "nope"}) is None
    bad = ipcat.clean_result({"ip": "192.0.2.1", "ptr": "evil host<>", "ptr_verified": True, "asn": {"asn": True}})
    assert bad["ptr"] == "" and bad["ptr_verified"] == 0 and bad["asn"] is None


def test_queue_intake_and_ttl(db, tmp_path):
    sync = tmp_path / "enrich"
    (sync / "results").mkdir(parents=True)
    assert ipcat.queue(db, str(sync), 14) == 3
    q = json.loads((sync / "queue.json").read_text())
    assert set(q["ips"]) == {"66.249.66.1", "185.199.1.6", "91.92.93.94"}  # the private gateway is never sent
    assert ipcat.facts(db, "172.31.250.1")["errors"] == '["not a public address"]'
    assert ipcat.queue(db, str(sync), 14) == 0  # previous batch not finished yet
    for i, (ip, res) in enumerate((("66.249.66.1", {"ptr": "crawl.googlebot.com", "ptr_verified": True,
                                                    "asn": {"asn": 15169}}),
                                   ("185.199.1.6", {"ptr": "host.example.net", "ptr_verified": True}),
                                   ("91.92.93.94", {}))):
        (sync / "results" / f"{i}.json").write_text(json.dumps({"ip": ip, "fetched": iso(), **res}))
    (sync / "results" / "junk.txt").write_text("{}")
    assert ipcat.intake(db, str(sync)) == 3
    assert sorted(os.listdir(sync / "results")) == ["junk.txt"]
    cats = ipcat.cats_for(db, ["66.249.66.1", "185.199.1.6", "91.92.93.94"])
    assert cats["66.249.66.1"]["category"] == "search_engine"
    assert cats["185.199.1.6"]["category"] == "spoofed_crawler"
    assert cats["91.92.93.94"]["category"] == "unknown"
    (sync / "status.json").write_text(json.dumps({"id": q["id"], "state": "done"}))
    assert ipcat.queue(db, str(sync), 14) == 0  # everything fresh
    db.execute("UPDATE ip_enrich SET fetched=? WHERE ip='91.92.93.94'", (iso(20),))
    db.commit()
    assert ipcat.queue(db, str(sync), 14) == 1  # older than the TTL -> looked up again
    assert json.loads((sync / "queue.json").read_text())["ips"] == ["91.92.93.94"]


def test_manual_request_and_override(db):
    ipcat.request_lookup(db, "66.249.66.1")
    assert db.execute("SELECT COUNT(*) FROM ip_enrich_req").fetchone()[0] == 1
    ipcat.recategorize(db)
    ipcat.set_override(db, "91.92.93.94", "research", "my lab", "admin")
    assert ipcat.cats_for(db, ["91.92.93.94"])["91.92.93.94"] == {"category": "research", "label": "my lab", "manual": True}
    w, a = ipcat.category_filter("src_ip", "", ["research"])
    n = db.execute(f"SELECT COUNT(*) FROM events WHERE {' AND '.join(w)}", a).fetchone()[0]
    assert n == 3
    ipcat.set_override(db, "91.92.93.94", "", "", "admin")  # back to automatic
    assert ipcat.cats_for(db, ["91.92.93.94"])["91.92.93.94"]["manual"] is False


def test_recategorize_after_rules_change(db):
    assert ipcat.recategorize(db) == 4
    assert ipcat.recategorize(db) == 0
    db.execute("UPDATE state SET v='old' WHERE k='ipcat_version'")
    db.commit()
    assert ipcat.recategorize(db) == 4


def test_delete_and_purge_drop_enrichment(db):
    for ip in ("66.249.66.1", "91.92.93.94"):
        ipcat.store_result(db, {"ip": ip, "fetched": iso(), "errors": "[]"})
        ipcat.categorize(db, ip)
    ipcat.set_override(db, "66.249.66.1", "scanner", "", "admin")
    db.commit()
    plan = datadelete.plan(db, "ip", "66.249.66.1")
    assert plan["ip_enrich"] == 1 and plan["override"] == 1
    datadelete.delete(db, "ip", "66.249.66.1")
    assert ipcat.facts(db, "66.249.66.1") is None
    assert db.execute("SELECT COUNT(*) FROM ip_category WHERE ip='66.249.66.1'").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM ip_category_override").fetchone()[0] == 1  # manual decision kept
    db.execute("UPDATE ip_stats SET last_seen=? WHERE ip='91.92.93.94'", (iso(100),))
    db.commit()
    res = settings.purge(db)
    assert res["deleted"]["ip_enrich"] == 1 and ipcat.facts(db, "91.92.93.94") is None


# ------------------------------------------------------------------ web UI
def run(tmp_path, monkeypatch, fn):
    for k, v in {"ADMIN_DATA_DIR": str(tmp_path), "SENSOR_LOG_DIR": str(tmp_path / "logs"),
                 "WIN_LOG_DIR": str(tmp_path / "nowin"), "ADMIN_PASSWORD": PW, "MCP_ENABLED": "false",
                 "OFFICIAL_RULES_DIR": str(tmp_path / "official")}.items():
        monkeypatch.setenv(k, v)

    async def main():
        client = TestClient(TestServer(build_app()))
        await client.start_server()
        try:
            await fn(client)
        finally:
            await client.close()
    asyncio.run(main())


def post(client, path, data, csrf=True):
    form = dict(data, **({"csrf": csrf_token(PW)} if csrf else {}))
    return client.post(path, data=form, allow_redirects=False,
                       headers={**AUTH, "Origin": f"http://127.0.0.1:{client.port}", "Sec-Fetch-Site": "same-origin",
                                "Host": f"127.0.0.1:{client.port}"})


def test_pages_and_posts(db, tmp_path, monkeypatch):
    ipcat.store_result(db, ipcat.clean_result({"ip": "66.249.66.1", "fetched": iso(), "rdap": {
        "cidrs": ["66.249.64.0/19"], "name": "GOOGLE", "org": "<img src=x>"}, "asn": {"asn": 15169, "as_name": "GOOGLE"},
        "ptr": "crawl.googlebot.com", "ptr_verified": True}))
    ipcat.categorize(db, "66.249.66.1")
    db.commit()

    async def t(client):
        for path, needle in (("/networks", "66.249.64.0/19"), ("/asns", "AS15169"),
                             ("/networks?cidr=66.249.64.0/19", "66.249.66.1"), ("/asns?asn=15169", "66.249.66.1"),
                             ("/attacker?ip=66.249.66.1&ssh=1", "forward-confirmed"),
                             ("/ips", "cat-search_engine"), ("/events", "cat-search_engine")):
            r = await client.get(path, headers=AUTH)
            html = await r.text()
            assert r.status == 200 and needle in html, path
            assert "<img src=x>" not in html
        r = await client.get("/events?xcat=search_engine", headers=AUTH)
        assert "66.249.66.1</code>" not in await r.text()
        for bad in ("/networks?cidr=nope", "/asns?asn=x1"):
            assert (await client.get(bad, headers=AUTH)).status == 400
        # POSTs need the CSRF token
        for path in ("/ip/override", "/ip/relookup"):
            assert (await post(client, path, {"ip": "66.249.66.1", "category": "scanner"}, csrf=False)).status == 403
        assert (await client.get("/ip/relookup?ip=66.249.66.1", headers=AUTH)).status == 405
        assert (await post(client, "/ip/override", {"ip": "66.249.66.1", "category": "evil"})).status == 400
        assert (await post(client, "/ip/override", {"ip": "1.2.3.4' --", "category": "scanner"})).status == 400
        r = await post(client, "/ip/override", {"ip": "66.249.66.1", "category": "scanner", "note": "mine"})
        assert r.status == 303
        r = await post(client, "/ip/relookup", {"ip": "66.249.66.1"})
        assert r.status == 303
    run(tmp_path, monkeypatch, t)
    assert ipcat.cats_for(db, ["66.249.66.1"])["66.249.66.1"]["category"] == "scanner"
    assert db.execute("SELECT COUNT(*) FROM ip_enrich_req").fetchone()[0] == 1
