"""Pure helpers for analysing logged HTTP requests.

Everything here works on attacker controlled data, so every loop is bounded
and nothing is ever evaluated: values are only split, decoded and measured.
The results are rendered by Jinja2 with autoescaping (see app.py).
"""
from __future__ import annotations

import base64
import json
import re
import statistics
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, unquote, unquote_plus

MAX_PARAMS = 200
MAX_JSON_NODES = 300
MAX_MULTIPART_PARTS = 50

# ----------------------------------------------------------- heuristic tags
# Very rough indicators to help triage; they are labels, not verdicts.
TAG_RULES: list[tuple[str, re.Pattern]] = [
    ("traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e|/etc/passwd|win\.ini|boot\.ini)", re.I)),
    ("sqli", re.compile(r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+\d+=\d+|'\s*or\s*'|sleep\(\d|benchmark\(|information_schema|--\s*$)", re.I)),
    ("xss", re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=|<svg|alert\()", re.I)),
    ("cmd_injection", re.compile(r"(;\s*(wget|curl|sh|bash|nc|busybox)\b|\$\(|`[^`]+`|\|\s*(sh|bash)\b|/bin/(ba)?sh)", re.I)),
    ("jndi", re.compile(r"\$\{\s*(jndi|lower|upper|env|::-)", re.I)),
    ("php_rce", re.compile(r"(allow_url_include|auto_prepend_file|php://input|eval-stdin\.php|<\?php)", re.I)),
    ("secrets_probe", re.compile(r"(/\.env\b|/\.git/|\.aws/credentials|/config\.json|/\.ssh/|id_rsa|\.htpasswd|/server-status)", re.I)),
    ("wordpress", re.compile(r"(/wp-(login|admin|content|includes|json)|xmlrpc\.php)", re.I)),
    ("admin_panel", re.compile(r"(/phpmyadmin|/admin\b|/manager/html|/actuator|/console\b|/solr/|/jenkins)", re.I)),
    ("router_iot", re.compile(r"(/cgi-bin/|/boaform|/goform/|/hnap1|/setup\.cgi|/GponForm|/shell\?)", re.I)),
]
TAG_NAMES = [t for t, _ in TAG_RULES] + ["scanner_ua", "no_ua", "post_body", "non_http"]
SCANNER_UA = re.compile(r"(zgrab|masscan|nmap|nuclei|sqlmap|nikto|censys|shodan|expanse|python-requests|go-http-client|curl/|wget/|libwww|httpclient|l9explore|odin)", re.I)


def b64(v) -> bytes:
    if not isinstance(v, str):
        return b""
    try:
        return base64.b64decode(v[: 512 * 1024], validate=False)
    except Exception:
        return b""


def header_map(ev: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    hdrs = ev.get("headers") if isinstance(ev.get("headers"), list) else []
    for h in hdrs[:200]:
        if isinstance(h, list) and len(h) == 2 and isinstance(h[0], str):
            out.setdefault(h[0].lower(), h[1] if isinstance(h[1], str) else str(h[1]))
    return out


def compute_tags(ev: dict) -> list[str]:
    hm = header_map(ev)
    body = b64(ev.get("body_b64"))[:65536].decode("utf-8", "replace")
    target = ev.get("target") if isinstance(ev.get("target"), str) else ""
    hay = "\n".join([target[:16384], unquote_plus(target[:16384]), body, unquote_plus(body),
                     "\n".join(v[:4096] for v in list(hm.values())[:50])])
    tags = [name for name, rx in TAG_RULES if rx.search(hay)]
    ua = hm.get("user-agent", "")
    if not ua:
        tags.append("no_ua")
    elif SCANNER_UA.search(ua):
        tags.append("scanner_ua")
    if ev.get("body_len"):
        tags.append("post_body")
    return tags


# ------------------------------------------------------------- parameters
def query_params(query: str) -> list[dict]:
    """Return raw + decoded name/value pairs of a query string."""
    out = []
    if not query:
        return out
    for piece in query.split("&")[:MAX_PARAMS]:
        if not piece:
            continue
        k, eq, v = piece.partition("=")
        out.append({
            "name_raw": k, "name": unquote_plus(k), "value_raw": v, "value": unquote_plus(v),
            "has_value": bool(eq), "len": len(unquote_plus(v)),
        })
    return out


def _flatten_json(obj, prefix: str, out: list, budget: list) -> None:
    if budget[0] <= 0:
        return
    budget[0] -= 1
    if isinstance(obj, dict):
        if not obj:
            out.append({"name": prefix or "(root)", "value": "{}", "type": "object"})
        for k, v in list(obj.items())[:MAX_PARAMS]:
            _flatten_json(v, f"{prefix}.{k}" if prefix else str(k), out, budget)
    elif isinstance(obj, list):
        if not obj:
            out.append({"name": prefix or "(root)", "value": "[]", "type": "array"})
        for i, v in enumerate(obj[:MAX_PARAMS]):
            _flatten_json(v, f"{prefix}[{i}]", out, budget)
    else:
        typ = "null" if obj is None else type(obj).__name__
        out.append({"name": prefix or "(root)", "value": "null" if obj is None else str(obj), "type": typ})


def _multipart(body: bytes, ctype: str) -> list[dict]:
    m = re.search(r'boundary="?([^";,]{1,200})"?', ctype, re.I)
    if not m:
        return []
    boundary = b"--" + m.group(1).encode("latin-1", "replace")
    out = []
    for part in body.split(boundary)[1:MAX_MULTIPART_PARTS + 1]:
        if part.startswith(b"--"):
            break
        part = part[2:] if part.startswith(b"\r\n") else part.lstrip(b"\n")
        head, sep, data = part.partition(b"\r\n\r\n")
        if not sep:
            head, sep, data = part.partition(b"\n\n")
        if data.endswith(b"\r\n"):
            data = data[:-2]
        hdr = head.decode("utf-8", "replace")
        name = re.search(r'name="([^"]{0,300})"', hdr)
        fname = re.search(r'filename="([^"]{0,300})"', hdr)
        pct = re.search(r"content-type:\s*([^\r\n]{0,200})", hdr, re.I)
        out.append({
            "name": name.group(1) if name else "(no name)",
            "filename": fname.group(1) if fname else None,
            "ctype": pct.group(1).strip() if pct else None,
            "size": len(data),
            "value": data[:4096].decode("utf-8", "replace"),
        })
    return out


def body_params(body: bytes, ctype: str) -> tuple[str, list[dict]]:
    """Return (format, params) for a request body."""
    if not body:
        return "", []
    ct = (ctype or "").lower()
    text = body.decode("utf-8", "replace")
    if "multipart/form-data" in ct:
        return "multipart", _multipart(body, ctype)
    if "json" in ct or text.lstrip()[:1] in ("{", "["):
        try:
            obj = json.loads(text[:262144])
        except (ValueError, RecursionError):
            obj = None
        if obj is not None:
            out: list = []
            _flatten_json(obj, "", out, [MAX_JSON_NODES])
            return "json", out
    if "x-www-form-urlencoded" in ct or re.fullmatch(r"[\w.\-\[\]%+]+=[^\s]*(&[\w.\-\[\]%+]*=?[^\s&]*)*", text[:8192] or "-"):
        return "form", query_params(text[:65536])
    if "xml" in ct or text.lstrip().startswith("<"):
        return "xml", []
    return "raw", []


def path_info(path: str) -> dict:
    once = unquote(path)
    twice = unquote(once)
    segs = [s for s in once.split("/") if s][:50]
    ext = ""
    if segs and "." in segs[-1]:
        ext = segs[-1].rsplit(".", 1)[-1][:16].lower()
    return {"raw": path, "decoded": once, "double_decoded": twice if twice != once else None,
            "segments": segs, "ext": ext, "depth": len(segs)}


# --------------------------------------------------------------- time math
def parse_ts(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def fmt_dur(sec: float | None) -> str:
    if sec is None:
        return "—"
    if sec < 1:
        return f"{sec * 1000:.0f}ms"
    if sec < 60:
        return f"{sec:.1f}s"
    if sec < 3600:
        return f"{int(sec // 60)}m{int(sec % 60):02d}s"
    if sec < 86400:
        return f"{int(sec // 3600)}h{int(sec % 3600 // 60):02d}m"
    return f"{int(sec // 86400)}d{int(sec % 86400 // 3600):02d}h"


INTERVAL_BUCKETS = [(1, "< 1 s"), (5, "1–5 s"), (30, "5–30 s"), (120, "30 s–2 min"), (600, "2–10 min"),
                    (3600, "10–60 min"), (21600, "1–6 h"), (float("inf"), "> 6 h")]


def interval_stats(deltas: list[float]) -> dict:
    if not deltas:
        return {"n": 0}
    s = sorted(deltas)
    buckets = [0] * len(INTERVAL_BUCKETS)
    for d in deltas:
        for i, (lim, _) in enumerate(INTERVAL_BUCKETS):
            if d < lim:
                buckets[i] += 1
                break
    mx = max(buckets) or 1
    return {
        "n": len(deltas), "min": s[0], "max": s[-1], "mean": statistics.fmean(s),
        "median": statistics.median(s), "p90": s[min(len(s) - 1, int(len(s) * 0.9))],
        "stdev": statistics.pstdev(s) if len(s) > 1 else 0.0,
        "hist": [{"label": lab, "count": c, "pct": 100 * c / mx} for (_, lab), c in zip(INTERVAL_BUCKETS, buckets)],
    }


def split_phases(items: list[dict], gap_sec: float) -> list[dict]:
    """Group time-ordered items into phases separated by more than gap_sec."""
    phases: list[dict] = []
    cur: dict | None = None
    for it in items:
        if cur is None or (it["delta"] is not None and it["delta"] > gap_sec):
            cur = {"no": len(phases) + 1, "start": it["dt"], "end": it["dt"], "items": []}
            phases.append(cur)
        cur["end"] = it["dt"]
        cur["items"].append(it)
        it["phase"] = cur["no"]
        it["elapsed"] = (it["dt"] - cur["start"]).total_seconds()
    for ph in phases:
        dur = (ph["end"] - ph["start"]).total_seconds()
        n = len(ph["items"])
        tags: dict[str, int] = {}
        paths: dict[str, int] = {}
        for it in ph["items"]:
            for t in it.get("tags", []):
                tags[t] = tags.get(t, 0) + 1
            if it.get("path"):
                paths[it["path"]] = paths.get(it["path"], 0) + 1
        ph.update(
            count=n, duration=dur, rate=(n / (dur / 60)) if dur > 0 else None,
            tags=sorted(tags.items(), key=lambda kv: -kv[1])[:8],
            paths=sorted(paths.items(), key=lambda kv: -kv[1])[:8], distinct_paths=len(paths),
        )
        del ph["items"]
    return phases


def timeline_svg(items: list[dict], lanes: list[str], width: int = 1100) -> dict:
    """Pre-compute coordinates for a server-side SVG dot timeline."""
    if not items:
        return {}
    t0, t1 = items[0]["dt"], items[-1]["dt"]
    span = max((t1 - t0).total_seconds(), 1.0)
    left, right, lane_h, top = 90, 20, 26, 10
    plot_w = width - left - right
    lane_idx = {ln: i for i, ln in enumerate(lanes)}
    dots = []
    for it in items:
        x = left + plot_w * (it["dt"] - t0).total_seconds() / span
        y = top + lane_h * lane_idx.get(it["lane"], len(lanes) - 1) + lane_h / 2
        dots.append({"x": round(x, 1), "y": y, "cls": it["lane_cls"], "title": it["title"], "id": it["id"]})
    ticks = []
    for i in range(6):
        frac = i / 5
        ticks.append({"x": round(left + plot_w * frac, 1), "label": t0 + timedelta(seconds=span * frac)})
    return {"w": width, "h": top + lane_h * len(lanes) + 34, "left": left, "right": width - right,
            "lanes": [{"name": ln, "y": top + lane_h * i + lane_h / 2} for i, ln in enumerate(lanes)],
            "dots": dots, "ticks": ticks, "axis_y": top + lane_h * len(lanes), "span": span}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
