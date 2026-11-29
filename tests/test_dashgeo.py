"""Dashboard world map / source breakdown panels."""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

import jinja2  # noqa: E402

from hpadmin import dashgeo, ipcat  # noqa: E402
from hpadmin.app import visible  # noqa: E402
from hpadmin.ingest import Store  # noqa: E402

TS = "2026-11-29T00:00:00Z"
FAKE_MAP = {"w": 100, "h": 50, "countries": {"JP": {"name": "Japan", "d": "M1 1L2 2L1 2Z"},
                                             "US": {"name": "United States", "d": "M5 5L6 6L5 6Z"},
                                             "FR": {"name": "France", "d": "M9 9L9 8L8 9Z"}}}


def db(tmp_path):
    path = str(tmp_path / "a.sqlite3")
    Store(path, 0)
    return sqlite3.connect(path)


def add(c, ip, n, cc=None, asn=None, as_name="", cat=None):
    for _ in range(n):
        c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
                  (TS, "http", "request", ip, "", "", "{}"))
    if cc is not None:
        c.execute("INSERT INTO ip_enrich(ip,fetched,errors,country,asn,as_name) VALUES(?,?,?,?,?,?)",
                  (ip, TS, "[]", cc, asn, as_name))
    if cat:
        c.execute("INSERT INTO ip_category(ip,category,label,flags,reasons,updated) VALUES(?,?,?,?,?,?)",
                  (ip, cat, cat, cat, "[]", TS))


def render(ctx):
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(
        os.path.join(os.path.dirname(__file__), "..", "admin", "hpadmin", "templates")), autoescape=True,
        undefined=jinja2.StrictUndefined)
    env.filters["vis"] = visible
    env.globals["categories"] = ipcat.classifier().categories
    src = open(os.path.join(os.path.dirname(__file__), "..", "admin", "hpadmin", "templates", "dashboard.html")).read()
    start = src.index('<div class="cols dashsrc">')
    end = src.index('<section class="card">\n  <h3>Top source IPs')
    return env.from_string(src[start:end]).render(**ctx)


def test_empty_db(tmp_path, monkeypatch):
    monkeypatch.setattr(dashgeo, "_MAP", FAKE_MAP)
    p = dashgeo.panels(db(tmp_path), "2026-01-01", "2027-01-01")
    assert p["geo"]["top"] == [] and p["geo"]["unknown"]["ips"] == 0 and p["src"]["total_ips"] == 0
    assert all(s["level"] == 0 for s in p["geo"]["shapes"])
    html = render(p)
    assert "No looked-up IPs in this period" in html and "<script" not in html


def test_countries_and_breakdown(tmp_path, monkeypatch):
    monkeypatch.setattr(dashgeo, "_MAP", FAKE_MAP)
    c = db(tmp_path)
    add(c, "66.249.66.1", 3, "us", 15169, "GOOGLE", "search_engine")
    add(c, "167.94.138.35", 10, "US", 398324, "CENSYS-ARIN-01", "scanner")
    add(c, "198.51.100.20", 5, "", 14061, "DIGITALOCEAN-ASN", "cloud")    # no RDAP country
    add(c, "203.0.113.70", 20, "JP", 64500, "<b>EVIL</b>", "unknown")
    add(c, "198.51.100.94", 2)                                               # not looked up yet
    add(c, "10.0.0.1", 1, "ZZZ")                                           # junk country code
    c.commit()
    p = dashgeo.panels(c, "2026-01-01", "2027-01-01")
    geo, src = p["geo"], p["src"]
    assert [(x["cc"], x["ips"], x["events"]) for x in geo["top"]] == [("US", 2, 13), ("JP", 1, 20)]
    assert geo["top"][0]["name"] == "United States" and geo["top"][0]["level"] == dashgeo.LEVELS
    assert geo["unknown"] == {"ips": 3, "events": 8, "pending": 1}
    shapes = {s["cc"]: s for s in geo["shapes"]}
    assert shapes["FR"]["level"] == 0 and shapes["JP"]["level"] == 1 and "2 IPs, 13 events" in shapes["US"]["title"]
    rows = {r["cat"]: r for r in src["rows"]}
    assert rows["scanner"]["ips"] == 1 and rows["scanner"]["events"] == 10
    assert rows["unknown"]["ips"] == 3 and src["total_ips"] == 6 and src["pending"] == 1
    assert abs(sum(r["pct_ips"] for r in src["rows"]) - 100) < 1e-6
    assert src["asn_by_events"][0]["asn"] == 64500 and src["asn_by_ips"][0]["ips"] == 1
    html = render(p)
    assert 'href="/ips?cc=US"' in html and 'href="/events?cat=scanner"' in html and 'href="/asns?asn=398324"' in html
    assert "<b>EVIL</b>" not in html and 'class="lv5"' in html and "<title>Japan (JP): 1 IPs, 20 events</title>" in html


def test_period_filter(tmp_path, monkeypatch):
    monkeypatch.setattr(dashgeo, "_MAP", FAKE_MAP)
    c = db(tmp_path)
    add(c, "203.0.113.70", 4, "JP")
    c.commit()
    assert dashgeo.panels(c, "2027-01-01", "2028-01-01")["geo"]["top"] == []


def test_map_file_optional(monkeypatch):
    monkeypatch.setattr(dashgeo, "_MAP", {})
    assert dashgeo.countries([])["has_map"] is False


def test_legend_has_distinct_steps(monkeypatch):
    monkeypatch.setattr(dashgeo, "_MAP", FAKE_MAP)
    items = [{"ip": f"x{i}", "n": 1, "cc": "US", "looked_up": True, "asn": None, "as_name": "", "cat": "unknown"}
             for i in range(3)]
    leg = dashgeo.countries(items)["legend"]
    assert [x["from"] for x in leg] == sorted({x["from"] for x in leg}) and leg[0]["from"] == 1
    items += [{"ip": "y", "n": 1, "cc": "JP", "looked_up": True, "asn": None, "as_name": "", "cat": "unknown"}]
    assert len(dashgeo.countries(items * 400)["legend"]) == dashgeo.LEVELS


def test_dashboard_panel_order():
    src = open(os.path.join(os.path.dirname(__file__), "..", "admin", "hpadmin", "templates", "dashboard.html")).read()
    order = [src.index(x) for x in ('<div class="tiles">', "<h3>Activity", "<h3>Where attacks come from",
                                    "<h3>Source breakdown", "<h3>Top source IPs")]
    assert order == sorted(order)
