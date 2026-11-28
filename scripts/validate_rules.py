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
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "admin"))

from hpadmin.contrib import check_rule_file  # noqa: E402


def files(args: list[str]) -> list[str]:
    if args:
        return args
    out = []
    for base, _, names in os.walk(os.path.join(ROOT, "rules")):
        out += [os.path.join(base, n) for n in names if n.endswith((".yml", ".yaml"))]
    return sorted(out)


def check(path: str, ids: dict) -> list[str]:
    rel = os.path.relpath(path, ROOT)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        return [f"{rel}: {exc}"]
    return check_rule_file(rel, text, ids)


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
