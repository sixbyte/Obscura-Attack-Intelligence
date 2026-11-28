"""Retention cleanup and settings validation."""
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from hpadmin import settings  # noqa: E402
from hpadmin.ingest import Store  # noqa: E402


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_purge_respects_retention(tmp_path):
    db = str(tmp_path / "a.sqlite3")
    Store(db, 0)
    c = sqlite3.connect(db)
    for d in (1, 10, 40, 400):
        c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
                  (iso(d), "http", "request", "203.0.113.1", "", "", "{}"))
        c.execute("INSERT INTO iocs VALUES(?,?,?,?,1,'','')", ("url", f"u{d}", iso(d), iso(d)))
    c.commit()
    assert settings.get(c, "retention_days") == 30 and settings.get(c, "dashboard_range") == "14d"
    res = settings.purge(c)
    assert res["deleted"]["events"] == 2 and res["deleted"]["iocs"] == 2
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 2
    settings.put(c, "retention_days", 0)            # 0 = keep forever
    c.execute("INSERT INTO events(ts,proto,event,src_ip,session,summary,raw) VALUES(?,?,?,?,?,?,?)",
              (iso(5000), "ssh", "connect", "203.0.113.1", "", "", "{}"))
    c.commit()
    assert settings.purge(c)["cutoff"] is None
    assert c.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 3


def test_validate_settings():
    ok, errs = settings.validate({"retention_days": "0", "dashboard_range": "90d"})
    assert ok == {"retention_days": 0, "dashboard_range": "90d"} and not errs
    _, errs = settings.validate({"retention_days": "-1", "dashboard_range": "1y"})
    assert len(errs) == 2
    _, errs = settings.validate({"retention_days": "1; DROP TABLE", "dashboard_range": "14d"})
    assert errs
