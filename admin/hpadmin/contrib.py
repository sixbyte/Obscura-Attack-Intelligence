"""Sharing rules: export local rules for a pull request, sensitive-data checks,
and the embedded rule tests used by CI (scripts/validate_rules.py).

A rule file in rules/ may carry a ``tests`` block (ignored by Sigma tools):

    tests:
      match:                       # events the rule MUST detect
        - {proto: http, event: request, method: GET, target: "/?q=${jndi:ldap://203.0.113.10/a}"}
      nomatch:                     # events it must NOT detect
        - {proto: http, event: request, method: GET, target: /index.html}

Test events use the same field names as real events; ``body`` may be given as
plain text and ``headers`` as a list of [name, value] pairs.
"""
from __future__ import annotations

import base64
import copy
import ipaddress
import json
import re

import yaml

from .rules import RuleError, dump_rule, event_fields, parse_rule

# documentation / example address ranges are fine to publish
_DOC_NETS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "127.0.0.0/8", "10.0.0.0/8",
    "172.16.0.0/12", "192.168.0.0/16", "0.0.0.0/8", "169.254.0.0/16")]
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
HEX_HASH = re.compile(r"\b[0-9a-fA-F]{32,}\b")
NTLM_HASH = re.compile(r"[^\s:]{1,64}::[^\s:]{0,64}:[0-9a-fA-F]{16}:[0-9a-fA-F]{16,}")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b")
SECRET_FIELDS = {"password", "hash", "token_b64", "authorization", "header.authorization", "header.cookie"}
SAFE_TAGS = re.compile(r"^(cve\.\d{4}-\d{4,7}|attack\.[a-z0-9_.]+|[a-z0-9_.\-]+)$")


def _public_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return not any(ip in n for n in _DOC_NETS)


def _walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]")
    elif obj is not None:
        yield path, str(obj)


def sensitive_findings(doc: dict) -> list[str]:
    """Things that must not be published: real IPs, credentials, hashes, e-mails."""
    found = []
    det = doc.get("detection") or {}
    for sel_name, sel in det.items():
        if sel_name == "condition":
            continue
        for m in (sel if isinstance(sel, list) else [sel]):
            if isinstance(m, dict):
                for key in m:
                    field = str(key).split("|")[0].lower()
                    if field in SECRET_FIELDS or field.endswith("password"):
                        found.append(f"detection.{sel_name}: matches on '{field}' (credential values must not be shared)")
                    if field == "src_ip":
                        found.append(f"detection.{sel_name}: matches on src_ip (attacker IPs must not be shared)")
    for path, text in _walk(doc):
        for ip in IPV4.findall(text):
            if _public_ip(ip):
                found.append(f"{path}: public IP address {ip} (use 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24)")
        if NTLM_HASH.search(text):
            found.append(f"{path}: looks like a captured NTLM hash")
        elif HEX_HASH.search(text) and not path.startswith("id"):
            found.append(f"{path}: long hex string (hash?) - make sure it is not captured secret material")
        for em in EMAIL.findall(text):
            if not em.lower().endswith(("@example.com", "@example.org", "@example.net")):
                found.append(f"{path}: e-mail address {em}")
        if re.search(r"(?i)\bpassword\b", path):
            found.append(f"{path}: password value")
    return sorted(set(found))


# ------------------------------------------------------------- test events
def test_event(spec: dict) -> dict:
    ev = dict(spec)
    if "body" in ev and "body_b64" not in ev:
        ev["body_b64"] = base64.b64encode(str(ev.pop("body")).encode()).decode()
    return ev


def run_tests(doc: dict, rule=None) -> list[str]:
    """Run the rule's embedded tests; returns a list of failures."""
    tests = doc.get("tests") or {}
    if not isinstance(tests, dict):
        return ["tests must be a mapping with 'match' and optional 'nomatch' lists"]
    rule = rule or parse_rule(yaml.safe_dump({k: v for k, v in doc.items()}))[0]
    fails = []
    for kind, want in (("match", True), ("nomatch", False)):
        for i, spec in enumerate(tests.get(kind) or []):
            if not isinstance(spec, dict) or "proto" not in spec or "event" not in spec:
                fails.append(f"tests.{kind}[{i}]: needs at least proto and event")
                continue
            ev = test_event(spec)
            got = rule.applies(str(ev["proto"]), str(ev["event"])) and rule.match(event_fields(ev))
            if got != want:
                fails.append(f"tests.{kind}[{i}]: expected {'a match' if want else 'no match'}")
    if not (tests.get("match") or []):
        fails.append("tests.match: at least one event the rule must detect is required")
    return fails


# ------------------------------------------------------------------ export
_REFERENCED = re.compile(r"^([A-Za-z0-9_.\-]+)")


def _referenced_fields(doc: dict) -> set[str]:
    out = set()
    for name, sel in (doc.get("detection") or {}).items():
        if name == "condition":
            continue
        for m in (sel if isinstance(sel, list) else [sel]):
            if isinstance(m, dict):
                out |= {_REFERENCED.match(str(k)).group(1) for k in m if _REFERENCED.match(str(k))}
    return out


def _redact(text: str) -> str:
    text = IPV4.sub(lambda m: "203.0.113.10" if _public_ip(m.group(0)) else m.group(0), text)
    text = EMAIL.sub("user@example.com", text)
    return text


def build_test_from_event(doc: dict, rule, ev: dict) -> dict | None:
    """Make a minimal, redacted positive test from a real matched event."""
    f = event_fields(ev)
    fields = _referenced_fields(doc)
    spec = {"proto": ev.get("proto"), "event": ev.get("event")}
    for name in sorted(fields):
        if name in ("proto", "event", "service"):
            continue
        if name.startswith("header."):
            spec.setdefault("headers", []).append([name[7:], _redact(str(f.get(name, "")))[:2000]])
        elif name == "headers_text":
            hdrs = [h for h in (ev.get("headers") or []) if isinstance(h, list) and len(h) == 2
                    and str(h[0]).lower() not in ("authorization", "cookie")]
            spec["headers"] = [[str(h[0]), _redact(str(h[1]))[:2000]] for h in hdrs[:20]]
        elif name in f:
            v = f[name]
            spec[name] = [_redact(str(x))[:2000] for x in v] if isinstance(v, list) else _redact(str(v))[:4000]
    if "body" in spec:
        spec["body"] = spec["body"]
    ev2 = test_event(spec)
    try:
        if rule.applies(str(spec["proto"]), str(spec["event"])) and rule.match(event_fields(ev2)):
            return spec
    except Exception:
        return None
    return None


def slug(title: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return s[:60] or "rule"


def export_rule(text: str, sample_event: dict | None = None, author: str = "", description: str = "") -> dict:
    """Return {path, yaml, findings, warnings, errors} for publishing a local rule."""
    rule, doc, warnings = parse_rule(text)
    out = copy.deepcopy(doc)
    out.pop("status", None)
    out = {"title": out.pop("title"), "id": out.pop("id"), "status": "experimental", **out}
    author, description = author.strip()[:100], description.strip()[:2000]
    if author:
        out["author"] = author
    if description:
        out["description"] = description
    if not out.get("description"):
        out["description"] = "TODO: describe what the rule detects and why"
        warnings.append("add a description")
    if str(out.get("author", "")).lower() in ("", "mcp", "human", "analyst"):
        out["author"] = "TODO: your name or GitHub handle"
        warnings.append("set the author")
    out.setdefault("logsource", {}).setdefault("product", "obscura")
    if not (out.get("tests") or {}).get("match"):
        spec = build_test_from_event(doc, rule, sample_event) if sample_event else None
        if spec:
            out["tests"] = {"match": [spec]}
            warnings.append("a positive test was generated from an observed event (redacted) - review it")
        else:
            out["tests"] = {"match": [], "nomatch": []}
            warnings.append("add at least one test event under tests.match")
    else:
        out["tests"] = doc["tests"]
    text_out = dump_rule(out)
    findings = sensitive_findings(out)
    path = f"rules/{rule.service}/{slug(rule.title)}.yml"
    return {"path": path, "yaml": text_out, "findings": findings, "warnings": warnings,
            "test_failures": [] if not out["tests"].get("match") else run_tests(out, rule),
            # the full CI check: a pull request is only offered when this list is empty
            "errors": check_rule_file(path, text_out, {}),
            "author": str(out.get("author", "")), "description": str(out.get("description", ""))}


REQUIRED = ("title", "id", "status", "description", "author", "level", "logsource", "detection", "tests")
OFFICIAL_STATUSES = ("stable", "test", "experimental")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{2,80}\.yml$")


def check_rule_file(rel: str, text: str, ids: dict) -> list[str]:
    """Full check of one official rule file. rel is 'rules/<service>/<name>.yml'."""
    errs = []
    try:
        rule, _, _ = parse_rule(text)
        raw = yaml.safe_load(text)
    except (RuleError, yaml.YAMLError) as exc:
        return [f"{rel}: {exc}"]
    for key in REQUIRED:
        if key not in raw:
            errs.append(f"{rel}: missing '{key}'")
    if raw.get("status") not in OFFICIAL_STATUSES:
        errs.append(f"{rel}: status must be one of {OFFICIAL_STATUSES}")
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


def export_json(rows: list[dict]) -> str:
    return json.dumps(rows, ensure_ascii=False)


def main() -> None:
    """Used by scripts/export-rules.sh inside the admin container: prints local rules as JSON."""
    import argparse
    import os
    import sqlite3
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", default="enabled", help="enabled | proposed | all")
    ap.add_argument("--id", default="")
    a = ap.parse_args()
    db = os.path.join(os.environ.get("ADMIN_DATA_DIR", "/data"), "admin.sqlite3")
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    where, args = ["source != 'official'"], []
    if a.id:
        where.append("id=?"); args.append(a.id)
    elif a.status != "all":
        where.append("status=?"); args.append(a.status)
    out = []
    for rid, text in conn.execute(f"SELECT id, yaml FROM rules WHERE {' AND '.join(where)}", args):
        sample = conn.execute("SELECT e.raw FROM detections d JOIN events e ON e.id=d.event_id WHERE d.rule_id=? "
                              "ORDER BY d.id DESC LIMIT 1", (rid,)).fetchone()
        try:
            ev = json.loads(sample[0]) if sample else None
            res = export_rule(text, ev if isinstance(ev, dict) else None)
        except (RuleError, ValueError) as exc:
            res = {"error": str(exc)}
        out.append({"id": rid, **res})
    print(export_json(out))


if __name__ == "__main__":
    main()
