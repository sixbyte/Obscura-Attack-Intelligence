#!/usr/bin/env python3
"""Validate the official detection rules in rules/ (used by CI and by contributors).

    python scripts/validate_rules.py            # all rules
    python scripts/validate_rules.py rules/http/my-rule.yml

Checks: YAML / Sigma-subset syntax, RE2 regexes, required metadata, file location
(rules/<service>/<name>.yml), unique ids, embedded tests (match / nomatch), and
that nothing sensitive (public IPs, credentials, hashes, e-mails) is published.
Requires: PyYAML and google-re2 (see admin/requirements.txt).
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "admin"))

import yaml  # noqa: E402

from hpadmin.contrib import run_tests, sensitive_findings  # noqa: E402
from hpadmin.rules import RuleError, parse_rule  # noqa: E402

REQUIRED = ("title", "id", "status", "description", "author", "level", "logsource", "detection", "tests")
STATUSES = ("stable", "test", "experimental")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{2,80}\.yml$")


def files(args: list[str]) -> list[str]:
    if args:
        return args
    out = []
    for base, _, names in os.walk(os.path.join(ROOT, "rules")):
        out += [os.path.join(base, n) for n in names if n.endswith((".yml", ".yaml"))]
    return sorted(out)


def check(path: str, ids: dict) -> list[str]:
    errs = []
    rel = os.path.relpath(path, ROOT)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        rule, doc, _ = parse_rule(text)
    except (OSError, UnicodeDecodeError, RuleError, yaml.YAMLError) as exc:
        return [f"{rel}: {exc}"]
    raw = yaml.safe_load(text)
    for key in REQUIRED:
        if key not in raw:
            errs.append(f"{rel}: missing '{key}'")
    if raw.get("status") not in STATUSES:
        errs.append(f"{rel}: status must be one of {STATUSES}")
    if str((raw.get("logsource") or {}).get("product", "")).lower() != "obscura":
        errs.append(f"{rel}: logsource.product must be 'obscura'")
    if "TODO" in text:
        errs.append(f"{rel}: contains TODO placeholders")
    parts = rel.replace("\\", "/").split("/")
    if len(parts) != 3 or parts[0] != "rules" or parts[1] != rule.service or not NAME_RE.match(parts[2]):
        errs.append(f"{rel}: must be rules/{rule.service}/<lowercase-name>.yml")
    if rule.id in ids:
        errs.append(f"{rel}: duplicate id {rule.id} (also in {ids[rule.id]})")
    ids[rule.id] = rel
    errs += [f"{rel}: {e}" for e in run_tests(raw, rule)]
    errs += [f"{rel}: sensitive data: {e}" for e in sensitive_findings(raw)]
    return errs


def main() -> int:
    ids: dict = {}
    paths = files(sys.argv[1:])
    errors = []
    for p in paths:
        errors += check(p, ids)
    for e in errors:
        print(f"ERROR {e}")
    print(f"{len(paths)} rule(s) checked, {len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
