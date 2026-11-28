"""Rule export must never publish captured data; embedded rule tests must run."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from hpadmin.contrib import export_rule, run_tests, sensitive_findings  # noqa: E402
from hpadmin.rules import parse_rule  # noqa: E402

RULE = """title: Example probe
id: 11111111-2222-4333-8444-555555555555
logsource: {product: obscura, service: http, category: request}
detection:
  sel:
    path_decoded|contains: /probe.php
  condition: sel
level: medium
"""


def test_findings_catch_ips_credentials_hashes():
    doc = {"detection": {"a": {"src_ip": "8.8.8.8"}, "b": {"password": "x"}, "condition": "a or b"},
           "description": "seen from 1.2.3.4, admin::CORP:1122334455667788:00112233445566778899aabbccddeeff:0101",
           "references": ["mailto:bob@corp.example.jp"]}
    text = " ".join(sensitive_findings(doc))
    assert "8.8.8.8" in text and "1.2.3.4" in text and "src_ip" in text and "password" in text
    assert "NTLM" in text and "e-mail" in text
    assert sensitive_findings({"description": "from 203.0.113.5 and 10.0.0.1"}) == []


def test_export_redacts_generated_test_event():
    ev = {"proto": "http", "event": "request", "src_ip": "45.9.9.9", "path": "/x/probe.php",
          "headers": [["Host", "198.18.7.7"], ["Authorization", "Basic c2VjcmV0"]]}
    out = export_rule(RULE, ev)
    assert out["path"] == "rules/http/example-probe.yml"
    assert "45.9.9.9" not in out["yaml"] and "c2VjcmV0" not in out["yaml"]
    assert out["findings"] == [] and out["test_failures"] == []
    assert "TODO" in out["yaml"]  # author/description must be filled in by the contributor


def test_run_tests():
    import yaml
    doc = yaml.safe_load(RULE)
    doc["tests"] = {"match": [{"proto": "http", "event": "request", "path": "/probe.php"}],
                    "nomatch": [{"proto": "http", "event": "request", "path": "/index.php"}]}
    rule = parse_rule(yaml.safe_dump(doc))[0]
    assert run_tests(doc, rule) == []
    doc["tests"]["nomatch"].append({"proto": "http", "event": "request", "path": "/probe.php"})
    assert run_tests(doc, rule)


def test_pr_link_prefills_and_falls_back(monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    from hpadmin.ruleviews import contrib_pr_link
    monkeypatch.setenv("RULES_REPO", "sixbyte/Obscura-Attack-Intelligence")
    x = {"path": "rules/http/x.yml", "yaml": "title: x\n", "findings": [], "errors": []}
    link = contrib_pr_link(x)
    u = urlsplit(link["url"])
    assert link["prefilled"] and u.netloc == "github.com" and u.path == "/sixbyte/Obscura-Attack-Intelligence/new/main"
    assert parse_qs(u.query) == {"filename": ["rules/http/x.yml"], "value": ["title: x\n"]}
    big = dict(x, yaml="a: " + "x" * 9000)
    assert contrib_pr_link(big)["prefilled"] is False
    assert contrib_pr_link(dict(x, findings=["ip"]))["ok"] is False
    monkeypatch.setenv("RULES_CONTRIB_REPO", "evil.com/../x")
    assert contrib_pr_link(x)["ok"] is False
