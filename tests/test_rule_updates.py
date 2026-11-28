"""Official rule updates: safe tarball extraction, validation gate, apply and rollback."""
import io
import os
import sys
import tarfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

GOOD = open(os.path.join(os.path.dirname(__file__), "..", "rules", "http", "phpunit-eval-stdin-rce.yml")).read()


def _tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data, kind in entries:
            ti = tarfile.TarInfo(name)
            if kind == "sym":
                ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_extract_only_rule_files(tmp_path):
    from hpadmin.updater import extract_rules
    raw = _tar([("repo-abc/rules/http/ok.yml", b"title: x", "f"),
                ("repo-abc/rules/http/link.yml", b"", "sym"),
                ("repo-abc/rules/../../etc/evil.yml", b"x", "f"),
                ("repo-abc/admin/hpadmin/app.py", b"x", "f"),
                ("repo-abc/rules/http/big.yml", b"x" * 70000, "f"),
                ("repo-abc/rules/http/deep/too/far.yml", b"x", "f")])
    dest = tmp_path / "out"
    assert extract_rules(raw, str(dest)) == 1
    assert sorted(os.listdir(dest / "http")) == ["ok.yml"]


def test_apply_validate_and_rollback(tmp_path, monkeypatch):
    from hpadmin import officialset as o
    monkeypatch.setattr(o, "ROOT", str(tmp_path / "official"))
    monkeypatch.setattr(o, "ACTIVE", str(tmp_path / "official" / "active"))
    monkeypatch.setattr(o, "BACKUPS", str(tmp_path / "official" / "backups"))
    monkeypatch.setattr(o, "META", str(tmp_path / "official" / "meta.json"))
    monkeypatch.setattr(o, "SYNC", str(tmp_path / "sync"))
    bundle = tmp_path / "bundle" / "http"
    bundle.mkdir(parents=True)
    (bundle / "phpunit-eval-stdin-rce.yml").write_text(GOOD)
    monkeypatch.setattr(o, "BUNDLE", str(tmp_path / "bundle"))
    assert "installed 1" in o.seed_from_bundle()
    assert o.seed_from_bundle() is None              # unchanged bundle -> nothing to do

    sha = "a" * 40
    staged = tmp_path / "sync" / "staged" / sha / "http"
    staged.mkdir(parents=True)
    (staged / "phpunit-eval-stdin-rce.yml").write_text(GOOD.replace("level: high", "level: critical"))
    (staged / "bad-rule.yml").write_text("title: [broken")
    rev = o.review(sha)
    assert rev["errors"] and rev["diff"]["changed"] == ["rules/http/phpunit-eval-stdin-rce.yml"]
    ok, _ = o.apply_github(sha, {})
    assert not ok and "level: high" in (tmp_path / "official/active/http/phpunit-eval-stdin-rce.yml").read_text()

    (staged / "bad-rule.yml").unlink()
    ok, _ = o.apply_github(sha, {"repo": "x/y", "branch": "main"})
    assert ok and o.read_json(o.META)["sha"] == sha
    assert "level: critical" in (tmp_path / "official/active/http/phpunit-eval-stdin-rce.yml").read_text()
    ok, _ = o.rollback(o.backups()[0]["name"])
    assert ok and "level: high" in (tmp_path / "official/active/http/phpunit-eval-stdin-rce.yml").read_text()
    assert not o.rollback("../../etc")[0]
