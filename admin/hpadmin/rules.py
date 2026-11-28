"""Detection rules: a safe subset of Sigma evaluated against honeypot events.

Why Sigma: the honeypot produces structured events (not packets), Sigma is the
de-facto open format for log/event detections, it is protocol-agnostic (one
syntax for HTTP, SSH, SMB, LDAP and WinRM), carries CVE / ATT&CK tags natively
(``cve.2021-44228``, ``attack.t1190``) and is easy for both people and LLMs to
read and write.

Supported subset
  logsource:  product: obscura, service: http|ssh|smb|ldap|winrm|any, category: <event name>
  detection:  named selections (maps or lists of maps) + ``condition``
  modifiers:  contains, startswith, endswith, re, all, cidr, exists   (strings are case-insensitive)
  condition:  and / or / not / ( ) / "1 of sel*" / "all of sel*" / "1 of them" / "all of them"

Safety
  * YAML is loaded with ``safe_load`` and size limited
  * regular expressions are compiled with RE2 (linear time, no ReDoS)
  * every value, list and the condition expression are bounded
  * evaluation never executes anything; it only compares strings
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import uuid
from urllib.parse import unquote_plus

import yaml

try:
    import re2  # google-re2: guaranteed linear-time matching
except ImportError:  # pragma: no cover - the admin image always ships re2
    re2 = None

MAX_YAML = 32 * 1024
MAX_VALUES = 64
MAX_VALUE_LEN = 1024
MAX_SELECTIONS = 32
MAX_REGEX = 512
MAX_FIELD_TEXT = 64 * 1024
SERVICES = {"http": ("http", "https"), "ssh": ("ssh",), "smb": ("smb",), "ldap": ("ldap",), "winrm": ("winrm",),
            "any": None}
LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("proposed", "enabled", "disabled", "rejected")
MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cidr", "exists"}
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
TAG_RE = re.compile(r"^[a-z0-9_.\-]{1,64}$")

# documented fields (others nested in the event JSON are reachable as dotted paths)
FIELDS = {
    "common": ["proto", "event", "src_ip", "src_port", "dst_port", "sensor", "session"],
    "http": ["method", "target", "path", "path_decoded", "query", "query_decoded", "version", "host", "user_agent",
             "header.<name>", "headers_text", "body", "body_len", "params.<name>", "tls.sni", "raw"],
    "ssh": ["username", "password", "command", "client_version", "fingerprint", "urls", "hosts", "path"],
    "smb": ["user", "domain", "workstation", "share", "path", "dialects", "ctl_name", "desired_access", "mechanism"],
    "ldap": ["dn", "password", "method", "sasl_mech", "base", "scope", "filter", "attributes", "oid", "name", "changes"],
    "winrm": ["user", "password", "mechanism", "command", "decoded_powershell", "arguments", "resource_uri", "action",
              "psrp_strings", "text", "user_agent"],
}


class RuleError(ValueError):
    pass


# ------------------------------------------------------------- event view
def event_fields(ev: dict) -> dict:
    """Flatten an event into matchable string fields (all values bounded)."""
    out: dict = {}

    def put(k: str, v) -> None:
        if v is None:
            return
        if isinstance(v, (list, tuple)):
            vals = [str(x)[:MAX_FIELD_TEXT] if not isinstance(x, (dict, list)) else json.dumps(x)[:MAX_FIELD_TEXT]
                    for x in list(v)[:256]]
            out[k] = vals
        elif isinstance(v, dict):
            for kk, vv in list(v.items())[:64]:
                put(f"{k}.{kk}", vv)
        else:
            out[k] = str(v)[:MAX_FIELD_TEXT]

    for k, v in list(ev.items())[:256]:
        if k in ("headers", "body_b64", "raw_b64", "params"):
            continue
        put(str(k)[:64], v)
    hdrs = ev.get("headers") if isinstance(ev.get("headers"), list) else []
    lines = []
    for h in hdrs[:200]:
        if isinstance(h, list) and len(h) == 2:
            name, val = str(h[0])[:128].lower(), str(h[1])[:8192]
            out.setdefault(f"header.{name}", val)
            lines.append(f"{name}: {val}")
    if lines:
        out["headers_text"] = "\n".join(lines)[:MAX_FIELD_TEXT]
    params = ev.get("params") if isinstance(ev.get("params"), list) else []
    for p in params[:100]:
        if isinstance(p, list) and len(p) == 2:
            out.setdefault(f"params.{str(p[0])[:128]}", str(p[1])[:8192])
    for key in ("body_b64", "raw_b64"):
        if isinstance(ev.get(key), str):
            try:
                raw = base64.b64decode(ev[key][:400000], validate=False)
            except Exception:
                raw = b""
            out["body" if key == "body_b64" else "raw"] = raw[:MAX_FIELD_TEXT].decode("utf-8", "replace")
    if isinstance(ev.get("path"), str):
        out["path_decoded"] = unquote_plus(ev["path"])[:MAX_FIELD_TEXT]
    if isinstance(ev.get("query"), str):
        out["query_decoded"] = unquote_plus(ev["query"])[:MAX_FIELD_TEXT]
    if ev.get("proto") in ("http", "https"):
        out["service"] = "http"
    else:
        out["service"] = str(ev.get("proto", ""))
    return out


# --------------------------------------------------------------- compiling
class _Matcher:
    __slots__ = ("field", "mods", "values", "regexes", "nets")

    def __init__(self, field: str, mods: list[str], values: list) -> None:
        self.field, self.mods = field, mods
        self.values = [str(v).lower() for v in values]
        self.regexes = []
        self.nets = []
        if "re" in mods:
            if re2 is None:
                raise RuleError("regular expressions require the re2 engine")
            for v in values:
                v = str(v)
                if len(v) > MAX_REGEX:
                    raise RuleError(f"regex longer than {MAX_REGEX} characters in {field}")
                try:
                    opts = re2.Options()
                    opts.case_sensitive = False
                    opts.max_mem = 8 << 20
                    self.regexes.append(re2.compile(v, opts))
                except Exception as exc:
                    raise RuleError(f"invalid regex in {field}: {exc}") from None
        if "cidr" in mods:
            for v in values:
                try:
                    self.nets.append(ipaddress.ip_network(str(v), strict=False))
                except ValueError:
                    raise RuleError(f"invalid CIDR {v!r} in {field}") from None

    def _one(self, text: str, i: int) -> bool:
        if "re" in self.mods:
            return self.regexes[i].search(text) is not None
        if "cidr" in self.mods:
            try:
                return ipaddress.ip_address(text) in self.nets[i]
            except ValueError:
                return False
        t, v = text.lower(), self.values[i]
        if "contains" in self.mods:
            return v in t
        if "startswith" in self.mods:
            return t.startswith(v)
        if "endswith" in self.mods:
            return t.endswith(v)
        return t == v

    def match(self, fields: dict) -> bool:
        raw = fields.get(self.field)
        if "exists" in self.mods:
            want = self.values[0] in ("true", "yes", "1") if self.values else True
            return (raw is not None) == want
        if raw is None:
            return False
        texts = raw if isinstance(raw, list) else [raw]
        n = len(self.regexes) if "re" in self.mods else len(self.nets) if "cidr" in self.mods else len(self.values)
        hits = (any(self._one(t, i) for t in texts) for i in range(n))
        return all(hits) if "all" in self.mods else any(hits)


def _compile_selection(name: str, sel) -> list[list[_Matcher]]:
    """A selection is a map (AND of fields) or a list of maps (OR)."""
    maps = sel if isinstance(sel, list) else [sel]
    if not maps or len(maps) > MAX_VALUES:
        raise RuleError(f"selection {name} is empty or too large")
    alts = []
    for m in maps:
        if not isinstance(m, dict) or not m:
            raise RuleError(f"selection {name} must be a map of field: value(s)")
        group = []
        for key, val in list(m.items())[:MAX_VALUES]:
            parts = str(key).split("|")
            field, mods = parts[0].strip(), [p.strip().lower() for p in parts[1:]]
            if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,128}", field):
                raise RuleError(f"invalid field name {field!r}")
            bad = [x for x in mods if x not in MODIFIERS]
            if bad:
                raise RuleError(f"unsupported modifier(s) {bad} on {field}")
            vals = val if isinstance(val, list) else [val]
            if not vals or len(vals) > MAX_VALUES:
                raise RuleError(f"{field}: 1..{MAX_VALUES} values required")
            for v in vals:
                if isinstance(v, (dict, list)) or len(str(v)) > MAX_VALUE_LEN:
                    raise RuleError(f"{field}: values must be scalars up to {MAX_VALUE_LEN} characters")
            group.append(_Matcher(field, mods, vals))
        alts.append(group)
    return alts


# condition grammar:  expr := term (or term)* ; term := factor (and factor)* ;
#                     factor := not factor | ( expr ) | N of pattern | all of pattern | name
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokens(cond: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = TOKEN.match(cond, pos)
        if not m:
            raise RuleError(f"cannot parse condition near {cond[pos:pos + 20]!r}")
        out.append(m.group(1))
        pos = m.end()
        if len(out) > 200:
            raise RuleError("condition too long")
    return out


def _parse_condition(cond: str, names: list[str]):
    toks = _tokens(cond)
    pos = [0]

    def peek():
        return toks[pos[0]].lower() if pos[0] < len(toks) else None

    def take():
        t = toks[pos[0]]
        pos[0] += 1
        return t

    def resolve(pattern: str) -> list[str]:
        if pattern.lower() == "them":
            return list(names)
        rx = re.compile("^" + re.escape(pattern).replace("\\*", ".*") + "$")
        found = [n for n in names if rx.match(n)]
        if not found:
            raise RuleError(f"condition refers to unknown selection {pattern!r}")
        return found

    def factor(depth: int):
        if depth > 32:
            raise RuleError("condition nested too deeply")
        t = peek()
        if t is None:
            raise RuleError("unexpected end of condition")
        if t == "not":
            take()
            f = factor(depth + 1)
            return ("not", f)
        if t == "(":
            take()
            e = expr(depth + 1)
            if peek() != ")":
                raise RuleError("missing ')' in condition")
            take()
            return e
        if t in ("all", "1") or t.isdigit():
            q = take().lower()
            if peek() != "of":
                if q.isdigit():
                    raise RuleError("expected 'of' in condition")
                return ("sel", q)
            take()
            sels = resolve(take())
            return ("allof" if q == "all" else "anyof", sels)
        name = take()
        if name not in names:
            raise RuleError(f"condition refers to unknown selection {name!r}")
        return ("sel", name)

    def term(depth: int):
        node = factor(depth)
        while peek() == "and":
            take()
            node = ("and", node, factor(depth))
        return node

    def expr(depth: int):
        node = term(depth)
        while peek() == "or":
            take()
            node = ("or", node, term(depth))
        return node

    tree = expr(0)
    if pos[0] != len(toks):
        raise RuleError(f"unexpected token {toks[pos[0]]!r} in condition")
    return tree


class Rule:
    def __init__(self, doc: dict, text: str) -> None:
        self.doc, self.text = doc, text
        self.id = str(doc["id"])
        self.title = str(doc["title"])[:200]
        self.level = doc.get("level", "medium")
        ls = doc.get("logsource") or {}
        self.service = str(ls.get("service", "any")).lower()
        self.category = str(ls["category"]).lower() if ls.get("category") else None
        det = doc["detection"]
        self.names = [k for k in det if k != "condition"]
        self.selections = {n: _compile_selection(n, det[n]) for n in self.names}
        self.tree = _parse_condition(str(det["condition"]), self.names)
        tags = [str(t).lower() for t in (doc.get("tags") or [])]
        self.cves = sorted({t[4:].upper() if t.startswith("cve.") else "" for t in tags} - {""})
        self.cves = ["CVE-" + c if not c.startswith("CVE-") else c for c in self.cves]
        self.attack = sorted({t for t in tags if t.startswith("attack.")})

    def _sel(self, name: str, f: dict) -> bool:
        return any(all(m.match(f) for m in group) for group in self.selections[name])

    def _eval(self, node, f: dict) -> bool:
        op = node[0]
        if op == "sel":
            return self._sel(node[1], f)
        if op == "not":
            return not self._eval(node[1], f)
        if op == "and":
            return self._eval(node[1], f) and self._eval(node[2], f)
        if op == "or":
            return self._eval(node[1], f) or self._eval(node[2], f)
        if op == "anyof":
            return any(self._sel(n, f) for n in node[1])
        if op == "allof":
            return all(self._sel(n, f) for n in node[1])
        return False

    def applies(self, proto: str, event: str) -> bool:
        svc = SERVICES.get(self.service)
        if svc is not None and proto not in svc:
            return False
        return self.category is None or self.category == event

    def match(self, f: dict) -> bool:
        return self._eval(self.tree, f)


def parse_rule(text: str) -> tuple[Rule, dict, list[str]]:
    """Validate rule text. Returns (rule, normalised doc, warnings). Raises RuleError."""
    if not text or len(text.encode()) > MAX_YAML:
        raise RuleError(f"rule must be 1..{MAX_YAML} bytes")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"YAML error: {str(exc)[:300]}") from None
    if not isinstance(doc, dict):
        raise RuleError("rule must be a YAML mapping")
    warnings = []
    for key in ("title", "detection"):
        if key not in doc:
            raise RuleError(f"missing required key: {key}")
    if not isinstance(doc["detection"], dict) or "condition" not in doc["detection"]:
        raise RuleError("detection must be a mapping with a condition")
    if len(doc["detection"]) - 1 > MAX_SELECTIONS or len(doc["detection"]) < 2:
        raise RuleError(f"detection needs 1..{MAX_SELECTIONS} selections")
    if not doc.get("id"):
        doc["id"] = str(uuid.uuid4())
        warnings.append("id was missing - generated one")
    else:
        try:
            doc["id"] = str(uuid.UUID(str(doc["id"])))
        except ValueError:
            raise RuleError("id must be a UUID") from None
    ls = doc.get("logsource") or {}
    if not isinstance(ls, dict):
        raise RuleError("logsource must be a mapping")
    if str(ls.get("product", "obscura")).lower() != "obscura":
        warnings.append("logsource.product should be 'obscura'")
    if str(ls.get("service", "any")).lower() not in SERVICES:
        raise RuleError(f"logsource.service must be one of {sorted(SERVICES)}")
    lvl = str(doc.get("level", "medium")).lower()
    if lvl not in LEVELS:
        raise RuleError(f"level must be one of {LEVELS}")
    doc["level"] = lvl
    tags = doc.get("tags") or []
    if not isinstance(tags, list) or len(tags) > 32:
        raise RuleError("tags must be a list (max 32)")
    for t in tags:
        t = str(t).lower()
        if not TAG_RE.match(t):
            raise RuleError(f"invalid tag {t!r}")
        if t.startswith("cve.") and not CVE_RE.match("CVE-" + t[4:].upper()):
            raise RuleError(f"invalid CVE tag {t!r} (use cve.YYYY-NNNN)")
    rule = Rule(doc, text)
    if not rule.cves:
        warnings.append("no CVE tag (cve.YYYY-NNNN) - fine for generic behaviour, add one if a CVE applies")
    return rule, doc, warnings


def dump_rule(doc: dict) -> str:
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=120)


TEMPLATE = """title: Log4Shell JNDI lookup in HTTP request
id: {id}
status: experimental
description: JNDI lookup strings in the request line, headers or body (Log4j RCE probes).
author: analyst
logsource:
  product: obscura
  service: http
  category: request
detection:
  jndi:
    - target|contains: '${{jndi:'
    - headers_text|contains: '${{jndi:'
    - body|contains: '${{jndi:'
  obfuscated:
    headers_text|re: '\\$\\{{[^}}]{{0,40}}(j|\\$\\{{[^}}]*\\}})[^}}]{{0,40}}n[^}}]{{0,40}}d[^}}]{{0,40}}i'
  condition: jndi or obfuscated
falsepositives:
  - none expected on a honeypot
level: critical
tags:
  - cve.2021-44228
  - attack.initial_access
  - attack.t1190
"""
