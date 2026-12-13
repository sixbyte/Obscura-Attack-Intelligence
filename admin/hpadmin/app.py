"""Obscura Attack Intelligence - read-only admin web UI.

Security model
--------------
* Published by docker on 127.0.0.1 by default (ADMIN_BIND).  The Host header must
  be a loopback name, or one listed in ADMIN_ALLOWED_HOSTS when exposed (blocks
  DNS-rebinding attacks).  An optional source-IP allowlist (Settings /
  ADMIN_ALLOW_CIDRS) is checked before authentication; see access.py.
* HTTP Basic authentication (constant time compare, per-IP failure throttling).
* Only GET/HEAD, except rule management (POST /rules/...), settings / data
  deletion (POST /settings...) and IP category / re-lookup (POST /ip/...) which require a loopback Origin/Referer plus a
  CSRF token, and the MCP endpoint (POST /mcp)
  which uses a separate bearer token.
* All attacker supplied data is rendered through Jinja2 autoescaping plus a
  filter that makes control / bidi / zero-width characters visible.  No
  attacker data is ever emitted as a link, attribute URL, or script.
* Strict CSP with no script execution at all.
"""
from __future__ import annotations

import asyncio
import base64
import contextvars
import csv
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import sys
import threading
import time
import unicodedata
from collections import OrderedDict
from contextlib import closing
from datetime import datetime, timedelta, timezone

import jinja2
from aiohttp import web

from .access import LOOPBACK_HOSTS, Access
from .ingest import Ingestor, Store, _b64, _valid_ip
from . import contribsel, dashgeo, ipcat, settings
from .ipviews import IPViews, panel as ip_panel
from . import webanalysis as wa
from .mcp import MCPServer
from .ruleviews import RuleViews

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = 50
IOC_TYPES = [
    "source_ip", "credential", "username", "password", "password_set", "url", "domain", "ip_in_payload",
    "sha256", "md5", "user_agent", "ssh_client", "ssh_key", "tls_sni", "forward_target",
    "ntlm_hash", "ntlm_user", "ntlm_workstation",
]
STAT_TYPES = ["http_path", "ssh_command", "smb_share", "smb_file", "ldap_filter", "ldap_base", "winrm_command",
              "win_client"]
WIN_PROTOS = ("smb", "ldap", "winrm")
PROTO_SERIES = ["web", "ssh", "smb", "ldap", "winrm"]
WEB_PAGE = 100
TIMELINE_MAX = 5000
METHOD_LANES = ["GET", "POST", "HEAD", "PUT/DELETE/other", "non-HTTP", "SSH", "SMB", "LDAP", "WinRM"]
LANE_CLS = {"GET": "m-get", "POST": "m-post", "HEAD": "m-head", "PUT/DELETE/other": "m-other", "non-HTTP": "m-raw", "SSH": "m-ssh",
            "SMB": "m-smb", "LDAP": "m-ldap", "WinRM": "m-winrm"}
OTHER_LANES = {"ssh": "SSH", "smb": "SMB", "ldap": "LDAP", "winrm": "WinRM"}

CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")


# ------------------------------------------------------------------ helpers
def visible(value, limit: int = 0) -> str:
    """Render attacker text safely: make invisible/control characters visible."""
    if value is None:
        return ""
    s = value if isinstance(value, str) else str(value)
    if limit and len(s) > limit:
        s = s[:limit] + f"…[+{len(s) - limit}]"
    out = []
    for ch in s:
        if ch in "\n\t":
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            o = ord(ch)
            out.append(f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}")
        else:
            out.append(ch)
    return "".join(out)


def hexdump(data: bytes, limit: int = 2048) -> str:
    lines = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08x}  {hx:<47}  {asc}")
    return "\n".join(lines)


def _int(v, default=0, lo=0, hi=10 ** 9) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def csv_cell(v) -> str:
    s = "" if v is None else str(v)
    # spreadsheet formula injection guard
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return s


def _tz():
    name = os.environ.get("ADMIN_TZ", "Asia/Tokyo")
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        return timezone.utc


TZ = _tz()
TZ_LABEL = datetime.now(TZ).strftime("%Z") or "UTC"


def localtime(v, with_ms: bool = False) -> str:
    """UTC ISO string / datetime -> display string in ADMIN_TZ."""
    dt = v if isinstance(v, datetime) else wa.parse_ts(v)
    if dt is None:
        return visible(v)
    dt = dt.astimezone(TZ)
    return dt.strftime("%Y-%m-%d %H:%M:%S") + (f".{dt.microsecond // 1000:03d}" if with_ms else "")


def parse_local(v: str) -> str:
    """'YYYY-MM-DD[ HH:MM[:SS]]' (also 'T' or '/' separators) in ADMIN_TZ -> UTC ISO prefix, or ''."""
    v = (v or "").strip().replace("/", "-")
    if not v:
        return ""
    try:
        dt = datetime.fromisoformat(v[:19])
    except ValueError:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=TZ)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def parse_local_end(v: str) -> str:
    """Upper bound for a 'To' filter: a bare date means the whole day (until 23:59:59)."""
    v = (v or "").strip().replace("/", "-")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return parse_local(v + " 23:59:59")
    return parse_local(v)


def _xcat(request: web.Request) -> list[str]:
    """?xcat=scanner&xcat=search_engine -> categories to hide (unknown names are ignored)."""
    return [c for c in request.query.getall("xcat", [])[:10] if c in ipcat.classifier().categories]


def _lane(method: str) -> str:
    if method in ("GET", "POST", "HEAD"):
        return method
    if method == "(raw)":
        return "non-HTTP"
    return "PUT/DELETE/other"


# ----------------------------------------------------------- auth / headers
def load_mcp_token(data_dir: str) -> str | None:
    if os.environ.get("MCP_ENABLED", "true").strip().lower() in ("0", "false", "no", "off"):
        return None
    tok = os.environ.get("MCP_TOKEN", "").strip()
    if tok:
        if len(tok) < 24:
            print("[admin] WARNING: MCP_TOKEN shorter than 24 characters", file=sys.stderr, flush=True)
        return tok
    path = os.path.join(data_dir, "mcp_token")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    tok = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(tok + "\n")
    print(f"[admin] generated MCP token (stored in {path}); also shown on /mcp-setup", flush=True)
    return tok


def load_credentials(data_dir: str) -> tuple[str, str]:
    user = os.environ.get("ADMIN_USER", "admin")[:64] or "admin"
    pw = os.environ.get("ADMIN_PASSWORD", "")
    pw_file = os.environ.get("ADMIN_PASSWORD_FILE", "")
    if not pw and pw_file and os.path.isfile(pw_file):
        with open(pw_file, encoding="utf-8") as fh:
            pw = fh.read().strip()
    if not pw:
        path = os.path.join(data_dir, "admin_password")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                pw = fh.read().strip()
        else:
            pw = secrets.token_urlsafe(18)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(pw + "\n")
            print(f"[admin] generated admin password (stored in {path}): {pw}", flush=True)
    if len(pw) < 12:
        print("[admin] WARNING: ADMIN_PASSWORD shorter than 12 characters", file=sys.stderr, flush=True)
    return user, pw


def _host_only(value: str) -> str:
    value = value or ""
    if value.startswith("["):
        return value.split("]")[0] + "]"
    return value.rsplit(":", 1)[0]


def _origin_ok(request: web.Request, required: bool, access: Access | None = None) -> bool:
    """CSRF / DNS-rebinding guard for state-changing requests.

    The request must come from this same admin origin (any loopback host:port, e.g. an SSH tunnel on
    127.0.0.1:9000): Sec-Fetch-Site must be same-origin when the browser sends it, and Origin (or
    Referer) must name the same loopback host:port as the request. ``required`` = a source must be
    present (UI forms); the MCP endpoint (non-browser clients) passes required=False.
    """
    from urllib.parse import urlsplit
    sfs = (request.headers.get("Sec-Fetch-Site") or "").lower()
    if sfs and sfs not in ("same-origin", "none") or (required and sfs == "none"):
        return False
    origin = request.headers.get("Origin")
    src = origin if origin and origin != "null" else request.headers.get("Referer")
    if not src:
        return (not required) or sfs == "same-origin"
    try:
        u = urlsplit(src)
        host = (u.hostname or "").lower()
        netloc = u.netloc.lower()
    except ValueError:
        return False
    if not (access.host_ok(host) if access else (host in LOOPBACK_HOSTS or f"[{host}]" in LOOPBACK_HOSTS)):
        return False
    return netloc == (request.host or "").lower() if required else True


def csrf_token(pw: str) -> str:
    return hmac.new(pw.encode(), b"obscura-csrf-v1", "sha256").hexdigest()[:40]


REQUEST_INFO: contextvars.ContextVar[dict] = contextvars.ContextVar("request_info", default={})


def make_middlewares(user: str, pw: str, mcp_token: str | None, access: Access | None = None):
    access = access or Access()
    expected = base64.b64encode(f"{user}:{pw}".encode()).decode()
    csrf = csrf_token(pw)

    @web.middleware
    async def security(request: web.Request, handler):
        try:
            path = request.path
            is_mcp = path == "/mcp"
            if request.method not in ("GET", "HEAD") and not (
                    request.method == "POST" and (is_mcp or path.startswith(("/rules/", "/settings", "/ip/")))):
                raise web.HTTPMethodNotAllowed(request.method, ["GET", "HEAD"])
            host = _host_only(request.host).lower()
            if not access.host_ok(host):
                raise web.HTTPMisdirectedRequest(
                    text="host not allowed" + (" (add it to ADMIN_ALLOWED_HOSTS)" if access.exposed else ""))
            client = access.client_ip(request.remote, request.headers.get("X-Forwarded-For"))
            if not access.ip_allowed(client):
                raise web.HTTPForbidden(text="source address not allowed")
            if access.blocked(client):
                raise web.HTTPTooManyRequests(text="too many failed logins, retry later")
            proxied_https = request.headers.get("X-Forwarded-Proto", "").lower() == "https" and \
                client != (request.remote or "")
            REQUEST_INFO.set({"client_ip": client, "peer": request.remote or "", "host": host,
                              "insecure": not (host in LOOPBACK_HOSTS or f"[{host}]" in LOOPBACK_HOSTS)
                              and request.scheme != "https" and not proxied_https})
            auth = request.headers.get("Authorization", "")
            if is_mcp:
                if not mcp_token:
                    raise web.HTTPNotFound()
                if not _origin_ok(request, required=False, access=access):
                    raise web.HTTPForbidden(text="origin not allowed")
                token = auth[7:] if auth.startswith("Bearer ") else ""
                if not hmac.compare_digest(token.encode(), mcp_token.encode()):
                    if auth:
                        access.failed(client)
                    raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Bearer realm="obscura-mcp"'})
            else:
                token = auth[6:] if auth.startswith("Basic ") else ""
                if not hmac.compare_digest(token.encode(), expected.encode()):
                    if auth:
                        access.failed(client)
                    raise web.HTTPUnauthorized(headers={"WWW-Authenticate": 'Basic realm="obscura-admin", charset="UTF-8"'})
                if request.method == "POST":
                    form = await request.post()
                    if not _origin_ok(request, required=True, access=access) or not hmac.compare_digest(
                            str(form.get("csrf", "")).encode(), csrf.encode()):
                        raise web.HTTPForbidden(text="CSRF check failed")
            resp = await handler(request)
        except web.HTTPException as exc:
            resp = exc
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"  # same-origin Origin/Referer is needed for CSRF checks
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if isinstance(resp, web.HTTPException):
            raise resp
        return resp

    return [security]


# ------------------------------------------------------------------- views
class Views:
    def __init__(self, store: Store, ingestor: Ingestor) -> None:
        self.store = store
        self.ing = ingestor
        self.db = store.reader()
        self.dashboard_cache = OrderedDict()
        self.dashboard_tasks = {}
        self.dashboard_retry = {}
        self.dashboard_worker = asyncio.Lock()
        self.dashboard_stopping = threading.Event()
        self.env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(os.path.join(HERE, "templates")),
            autoescape=True,  # escape everything, including .txt etc.
            undefined=jinja2.StrictUndefined,
        )
        self.env.filters["vis"] = visible
        self.env.filters["lt"] = localtime
        self.env.filters["dur"] = wa.fmt_dur
        self.env.globals["tz_label"] = TZ_LABEL
        self.env.globals["tag_names"] = wa.TAG_NAMES
        self.env.globals["ioc_types"] = IOC_TYPES

    def q(self, sql: str, args=()) -> list:
        return self.db.execute(sql, args).fetchall()

    def render(self, name: str, **ctx) -> web.Response:
        ctx.setdefault("nav", name.split(".")[0])
        ctx["ingest_error"] = self.ing.last_error
        ctx["req"] = REQUEST_INFO.get()
        html = self.env.get_template(name).render(**ctx)
        return web.Response(text=html, content_type="text/html", charset="utf-8")

    # ---------------------------------------------------------- dashboard
    def _range(self, query) -> dict:
        """Dashboard time range from ?range= (or custom ?from=&to=), default from Settings."""
        key = query.get("range", "") or settings.get(self.db, "dashboard_range")
        now = datetime.now(timezone.utc)
        if key == "custom":
            lo = parse_local(query.get("from", "")[:20])
            hi = parse_local_end(query.get("to", "")[:20])
            if lo:
                since = datetime.fromisoformat(lo).replace(tzinfo=timezone.utc)
                until = datetime.fromisoformat(hi).replace(tzinfo=timezone.utc) if hi else now
                if until > since:
                    return {"key": "custom", "label": "custom", "since": since, "until": min(until, now + timedelta(days=1)),
                            "from": query.get("from", "")[:20], "to": query.get("to", "")[:20]}
            key = "14d"
        if key not in settings.RANGES:
            key = "14d"
        label, hours = settings.RANGES[key]
        return {"key": key, "label": label, "since": now - timedelta(hours=hours), "until": now, "from": "", "to": ""}

    def _queue_dashboard(self, key, rng: dict) -> bool:
        if key in self.dashboard_tasks:
            return True
        if (self.dashboard_stopping.is_set() or len(self.dashboard_tasks) >= 4
                or self.dashboard_retry.get(key, 0) > time.monotonic()):
            return False
        self.dashboard_tasks[key] = asyncio.create_task(self._refresh_dashboard(key, rng))
        return True

    async def _refresh_dashboard(self, key, rng: dict) -> None:
        try:
            async with self.dashboard_worker:
                if self.dashboard_stopping.is_set():
                    return
                snapshot = await asyncio.to_thread(self._dashboard_snapshot, rng)
            self.dashboard_cache[key] = (time.monotonic(), snapshot)
            self.dashboard_cache.move_to_end(key)
            if len(self.dashboard_cache) > 8:
                self.dashboard_cache.popitem(last=False)
            self.dashboard_retry.pop(key, None)
        except Exception:
            if not self.dashboard_stopping.is_set():
                logging.getLogger(__name__).exception("Dashboard aggregation failed")
                now = time.monotonic()
                self.dashboard_retry = {k: t for k, t in self.dashboard_retry.items() if t > now}
                if len(self.dashboard_retry) >= 8:
                    self.dashboard_retry.pop(next(iter(self.dashboard_retry)))
                self.dashboard_retry[key] = now + 30
        finally:
            self.dashboard_tasks.pop(key, None)

    async def dashboard_lifecycle(self, app):
        for rng in (self._range({"range": "24h"}), self._range({})):
            self._queue_dashboard(rng["key"], rng)
        yield
        self.dashboard_stopping.set()
        if self.dashboard_tasks:
            await asyncio.gather(*tuple(self.dashboard_tasks.values()))

    async def dashboard(self, request: web.Request) -> web.Response:
        rng = self._range(request.query)
        key = (rng["key"], rng["from"], rng["to"]) if rng["key"] == "custom" else rng["key"]
        cached = self.dashboard_cache.get(key)
        age = time.monotonic() - cached[0] if cached else float("inf")
        updating = age >= 60 and self._queue_dashboard(key, rng)
        if cached:
            self.dashboard_cache.move_to_end(key)
            return self.render("dashboard.html", dashboard_ready=True, dashboard_updating=updating,
                               dashboard_age=int(age), contrib_banner=contribsel.banner(self.db), **cached[1])
        response = self.render("dashboard.html", dashboard_ready=False, dashboard_updating=updating,
                               rng=rng, ranges=settings.RANGES, contrib_banner=contribsel.banner(self.db),
                               retention=settings.get(self.db, "retention_days"))
        response.headers["Refresh"] = "8"
        return response

    def _dashboard_snapshot(self, rng: dict) -> dict:
        deadline = time.monotonic() + 300
        with closing(self.store.reader()) as db:
            db.set_progress_handler(
                lambda: int(self.dashboard_stopping.is_set() or time.monotonic() > deadline), 20000)
            db.execute("BEGIN")
            return self._dashboard_data(db, rng)

    def _dashboard_data(self, db, rng: dict) -> dict:
        def query(sql, args=()):
            return db.execute(sql, args).fetchall()

        since = rng["since"].strftime("%Y-%m-%dT%H:%M:%S")
        until = rng["until"].strftime("%Y-%m-%dT%H:%M:%S") + "~"
        one = lambda sql, a=(): (query(sql, a)[0][0] or 0)  # noqa: E731
        win = "ts>=? AND ts<?"
        w = (since, until)
        totals = {
            "events": one(f"SELECT COUNT(*) FROM events WHERE {win}", w),
            "http": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto IN ('http','https') AND event IN ('request','raw')", w),
            "ssh_conn": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='ssh' AND event='connect'", w),
            "ssh_login": one("SELECT COUNT(*) FROM sessions WHERE login=1 AND start>=? AND start<?", w),
            "auth": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='ssh' AND event='auth_password'", w),
            "commands": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='ssh' AND event='command'", w),
            "ips": one(f"SELECT COUNT(DISTINCT src_ip) FROM events WHERE {win} AND src_ip!=''", w),
            "smb": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='smb' AND event='connect'", w),
            "ldap": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='ldap' AND event='connect'", w),
            "winrm": one(f"SELECT COUNT(*) FROM events WHERE {win} AND proto='winrm' AND event='connect'", w),
            "ntlm": one("SELECT COUNT(*) FROM iocs WHERE type='ntlm_hash' AND last_seen>=? AND last_seen<?", w),
            "detections": one(f"SELECT COUNT(*) FROM detections WHERE {win}", w),
            "payloads": one("SELECT COUNT(*) FROM iocs WHERE type='sha256' AND last_seen>=? AND last_seen<?", w),
        }
        chart = self._chart(query, rng, since, until)

        def top(typ: str, n: int = 10):
            rows = query("SELECT value, count, last_seen FROM iocs WHERE type=? AND last_seen>=? AND last_seen<? "
                          "ORDER BY count DESC LIMIT ?", (typ, since, until, n))
            m = max([1] + [r["count"] for r in rows])
            return [{"value": r["value"], "count": r["count"], "last": r["last_seen"], "pct": 100 * r["count"] / m} for r in rows]

        top_ips = query(
            f"""SELECT src_ip AS ip,
                      SUM(proto IN ('http','https') AND event IN ('request','raw')) AS web,
                      SUM(proto='ssh' AND event='connect') AS ssh_conn,
                      SUM(proto='ssh' AND event='auth_password') AS ssh_auth,
                      SUM(proto='ssh' AND event='command') AS commands,
                      SUM(proto='smb' AND event='connect') AS smb,
                      SUM(proto='ldap' AND event='connect') AS ldap,
                      SUM(proto='winrm' AND event='connect') AS winrm,
                      MAX(ts) AS last_seen, COUNT(*) AS total
               FROM events WHERE {win} AND src_ip!='' GROUP BY src_ip ORDER BY total DESC LIMIT 15""", w)
        recent_logins = query("SELECT * FROM sessions WHERE login=1 AND start>=? AND start<? ORDER BY start DESC LIMIT 10", w)
        return dict(
            totals=totals, chart=chart, top_ips=top_ips, rng=rng, ranges=settings.RANGES,
            top_user=top("username"), top_pass=top("password"), top_cred=top("credential"),
            top_path=top("http_path"), top_ua=top("user_agent"), top_cmd=top("ssh_command"),
            top_url=top("url"), top_client=top("ssh_client"), recent_logins=recent_logins,
            top_ntlm_user=top("ntlm_user"), top_share=top("smb_share"), top_winrm=top("winrm_command"),
            retention=settings.get(db, "retention_days"), **dashgeo.panels(db, since, until),
        )

    def _chart(self, query, rng: dict, since: str, until: str) -> dict:
        """Stacked bars per protocol; bucket size follows the range (1 h / 6 h / 1 day), in ADMIN_TZ."""
        span_h = (rng["until"] - rng["since"]).total_seconds() / 3600
        step_h = 1 if span_h <= 48 else 6 if span_h <= 24 * 14 else 24
        rows = query(
            """SELECT substr(ts,1,13) h,
                      CASE WHEN proto IN ('http','https') THEN 'web' ELSE proto END p, COUNT(*) c
               FROM events WHERE ts>=? AND ts<? AND (
                     (proto IN ('http','https') AND event IN ('request','raw'))
                  OR (proto IN ('ssh','smb','ldap','winrm') AND event='connect'))
               GROUP BY h, p""", (since, until))

        def bucket(dt_local: datetime) -> datetime:
            return dt_local.replace(minute=0, second=0, microsecond=0, hour=dt_local.hour // step_h * step_h)

        start = bucket(rng["since"].astimezone(TZ))
        end = rng["until"].astimezone(TZ)
        keys = []
        cur = start
        while cur <= end and len(keys) < 2000:
            keys.append(cur)
            cur = (cur + timedelta(hours=step_h)).astimezone(TZ)
            cur = bucket(cur)
        series = {k: {p: 0 for p in PROTO_SERIES} for k in keys}
        for h, p, c in rows:
            try:
                dt = datetime.strptime(h, "%Y-%m-%dT%H").replace(tzinfo=timezone.utc).astimezone(TZ)
            except ValueError:
                continue
            k = bucket(dt)
            if k in series and p in series[k]:
                series[k][p] += c
        mx = max([1] + [sum(v.values()) for v in series.values()])
        chart_h, width = 160, 1100
        n = max(1, len(keys))
        slot = (width - 50) / n
        bw = max(1.0, slot * 0.8)
        label_every = max(1, -(-n // 8))
        bars = []
        for i, k in enumerate(keys):
            y = chart_h + 10
            segs = []
            for p in PROTO_SERIES:
                v = series[k][p]
                hh = chart_h * v / mx
                y -= hh
                if v:
                    segs.append({"p": p, "y": round(y, 1), "h": round(hh, 1)})
            fmt = "%m-%d %H:00" if step_h < 24 else "%Y-%m-%d"
            title = f"{k.strftime(fmt)} " + " ".join(f"{p}={series[k][p]}" for p in PROTO_SERIES)
            bars.append({"x": round(45 + i * slot, 1), "segs": segs, "title": title,
                         "label": k.strftime("%m-%d %H:00" if step_h < 24 else "%m-%d"),
                         "show": i % label_every == 0})
        return {"bars": bars, "max": mx, "w": width, "h": chart_h + 30, "bw": round(bw, 1),
                "step": {1: "hourly", 6: "6-hourly", 24: "daily"}[step_h], "series": PROTO_SERIES,
                "ticks": [{"y": 10 + chart_h - chart_h * f, "v": math.floor(mx * f)} for f in (0, 0.5, 1)]}

    # ------------------------------------------------------------- events
    async def events(self, request: web.Request) -> web.Response:
        f = {k: request.query.get(k, "")[:200] for k in ("proto", "event", "ip", "q", "session")}
        page = _int(request.query.get("page"), 1, 1, 100000)
        where, args = [], []
        if f["proto"]:
            where.append("proto=?"); args.append(f["proto"])
        if f["event"]:
            where.append("event=?"); args.append(f["event"])
        if f["ip"]:
            where.append("src_ip=?"); args.append(f["ip"])
        if f["session"]:
            where.append("session=?"); args.append(f["session"])
        if f["q"]:
            where.append("summary LIKE ? ESCAPE '\\'"); args.append(_like(f["q"]))
        f["cat"], xcat = request.query.get("cat", "")[:40], _xcat(request)
        cw, ca = ipcat.category_filter("src_ip", f["cat"], xcat)
        where += cw; args += ca
        w = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.q(f"SELECT id, ts, proto, event, src_ip, session, summary FROM events {w} ORDER BY id DESC LIMIT ? OFFSET ?",
                      (*args, PAGE + 1, (page - 1) * PAGE))
        kinds = self.q("SELECT DISTINCT proto, event FROM events ORDER BY proto, event LIMIT 200")
        params = [(k, v) for k, v in f.items() if v] + [("xcat", c) for c in xcat]
        return self.render("events.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, f=f, kinds=kinds,
                           cats=ipcat.cats_for(self.db, [r["src_ip"] for r in rows[:PAGE]]), xcat=xcat, params=params)

    async def event(self, request: web.Request) -> web.Response:
        eid = _int(request.match_info["id"], -1)
        rows = self.q("SELECT * FROM events WHERE id=?", (eid,))
        if not rows:
            raise web.HTTPNotFound()
        row = rows[0]
        try:
            data = json.loads(row["raw"])
        except ValueError:
            data = {"raw": row["raw"]}
        body_text = body_hex = None
        for key in ("body_b64", "raw_b64"):
            if isinstance(data, dict) and data.get(key):
                raw = _b64(data[key])
                body_text = raw.decode("utf-8", "replace")
                body_hex = hexdump(raw)
        headers = data.get("headers") if isinstance(data, dict) and isinstance(data.get("headers"), list) else []
        pretty = json.dumps(data, indent=2, ensure_ascii=False)[:200000]
        return self.render("event.html", row=row, data=data, pretty=pretty, body_text=body_text, body_hex=body_hex,
                           headers=headers, nav="events")

    # ------------------------------------------------------------ sessions
    async def sessions(self, request: web.Request) -> web.Response:
        page = _int(request.query.get("page"), 1, 1, 100000)
        ip = request.query.get("ip", "")[:64]
        login = request.query.get("login", "")
        where, args = [], []
        if ip:
            where.append("src_ip=?"); args.append(ip)
        if login == "1":
            where.append("login=1")
        if request.query.get("cmds") == "1":
            where.append("commands>0")
        w = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.q(f"SELECT * FROM sessions {w} ORDER BY start DESC LIMIT ? OFFSET ?", (*args, PAGE + 1, (page - 1) * PAGE))
        return self.render("sessions.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page,
                           f={"ip": ip, "login": login, "cmds": request.query.get("cmds", "")})

    async def session(self, request: web.Request) -> web.Response:
        sid = request.match_info["sid"][:40]
        info = self.q("SELECT * FROM sessions WHERE session=?", (sid,))
        evs = self.q("SELECT id, ts, event, summary, raw FROM events WHERE session=? ORDER BY id LIMIT 5000", (sid,))
        transcript = []
        for e in evs:
            try:
                d = json.loads(e["raw"])
            except ValueError:
                continue
            if e["event"] == "command":
                transcript.append({"ts": e["ts"], "cmd": d.get("command", ""), "out": d.get("output", ""), "id": e["id"]})
        cat = ipcat.cats_for(self.db, [info[0]["src_ip"]]).get(info[0]["src_ip"]) if info else None
        return self.render("session.html", sid=sid, info=info[0] if info else None, evs=evs, transcript=transcript,
                           cat=cat, nav="sessions")

    # ---------------------------------------------------------------- iocs
    def _ioc_query(self, request: web.Request, limit: int, offset: int):
        typ = request.query.get("type", "")
        qtext = request.query.get("q", "")[:200]
        where, args = [], []
        if typ in IOC_TYPES or typ in STAT_TYPES:
            where.append("type=?"); args.append(typ)
        else:
            where.append(f"type IN ({','.join('?' * len(IOC_TYPES))})"); args += IOC_TYPES
        if qtext:
            where.append("value LIKE ? ESCAPE '\\'"); args.append(_like(qtext))
        sort = {"count": "count DESC", "first": "first_seen DESC"}.get(request.query.get("sort", ""), "last_seen DESC")
        rows = self.q(f"SELECT * FROM iocs WHERE {' AND '.join(where)} ORDER BY {sort} LIMIT ? OFFSET ?", (*args, limit, offset))
        return rows, typ, qtext

    async def iocs(self, request: web.Request) -> web.Response:
        page = _int(request.query.get("page"), 1, 1, 100000)
        rows, typ, qtext = self._ioc_query(request, PAGE + 1, (page - 1) * PAGE)
        counts = {r[0]: r[1] for r in self.q("SELECT type, COUNT(*) FROM iocs GROUP BY type")}
        return self.render("iocs.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, typ=typ, qtext=qtext,
                           counts=counts, sort=request.query.get("sort", ""), stat_types=STAT_TYPES)

    async def export_csv(self, request: web.Request) -> web.Response:
        rows, _, _ = self._ioc_query(request, 100000, 0)
        buf = io.StringIO()
        wr = csv.writer(buf)
        wr.writerow(["type", "value", "count", "first_seen", "last_seen", "last_src_ip", "context"])
        for r in rows:
            wr.writerow([csv_cell(r[k]) for k in ("type", "value", "count", "first_seen", "last_seen", "last_src_ip", "context")])
        return web.Response(body=buf.getvalue().encode("utf-8"), content_type="text/csv", charset="utf-8",
                            headers={"Content-Disposition": 'attachment; filename="iocs.csv"'})

    async def export_json(self, request: web.Request) -> web.Response:
        rows, _, _ = self._ioc_query(request, 100000, 0)
        body = json.dumps([dict(r) for r in rows], ensure_ascii=True, indent=1)
        return web.Response(text=body, content_type="application/json",
                            headers={"Content-Disposition": 'attachment; filename="iocs.json"'})

    # ------------------------------------------------------------------ ips
    async def ips(self, request: web.Request) -> web.Response:
        page = _int(request.query.get("page"), 1, 1, 100000)
        sort = {"last": "s.last_seen DESC", "ssh": "s.ssh_auth DESC", "web": "(s.http+s.https) DESC"}.get(
            request.query.get("sort", ""), "(s.http+s.https+s.ssh_conn+s.ssh_auth+s.commands+s.smb+s.ldap+s.winrm) DESC")
        cat, xcat = request.query.get("cat", "")[:40], _xcat(request)
        cw, ca = ipcat.category_filter("s.ip", cat, xcat)
        cc = request.query.get("cc", "").upper()[:2]
        if re.fullmatch(r"[A-Z]{2}", cc):
            cw.append("UPPER(COALESCE(NULLIF(e.country, ''), NULLIF(e.as_cc, ''), '')) = ?"); ca.append(cc)
        elif cc:
            cc = ""
        w = ("WHERE " + " AND ".join(cw)) if cw else ""
        rows = self.q(f"""SELECT s.*, e.net_cidr, e.country, e.asn, e.as_name, e.org FROM ip_stats s
                          LEFT JOIN ip_enrich e ON e.ip = s.ip {w} ORDER BY {sort} LIMIT ? OFFSET ?""",
                      (*ca, PAGE + 1, (page - 1) * PAGE))
        params = [(k, v) for k, v in (("sort", request.query.get("sort", "")), ("cat", cat), ("cc", cc)) if v] + \
            [("xcat", c) for c in xcat]
        return self.render("ips.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, sort=request.query.get("sort", ""),
                           cats=ipcat.cats_for(self.db, [r["ip"] for r in rows[:PAGE]]), cat=cat, xcat=xcat, params=params,
                           cc=cc)

    # ----------------------------------------------------------- web analysis
    def _web_filters(self, request: web.Request) -> tuple[dict, list[str], list]:
        keys = ("ip", "method", "path", "host", "ua", "tag", "q", "proto", "from", "to", "ctype")
        f = {k: request.query.get(k, "")[:300] for k in keys}
        where, args = [], []
        if f["ip"]:
            where.append("w.ip=?"); args.append(f["ip"])
        if f["method"]:
            where.append("w.method=?"); args.append(f["method"])
        if f["proto"] in ("http", "https"):
            where.append("w.proto=?"); args.append(f["proto"])
        for key, col in (("path", "w.path"), ("host", "w.host"), ("ua", "w.ua"), ("ctype", "w.ctype")):
            if f[key]:
                where.append(f"{col} LIKE ? ESCAPE '\\'"); args.append(_like(f[key]))
        if f["tag"] in wa.TAG_NAMES:
            where.append("(',' || w.tags || ',') LIKE ?"); args.append(f"%,{f['tag']},%")
        if f["q"]:
            where.append("w.id IN (SELECT id FROM events WHERE raw LIKE ? ESCAPE '\\')"); args.append(_like(f["q"]))
        lo, hi = parse_local(f["from"]), parse_local_end(f["to"])
        if lo:
            where.append("w.ts>=?"); args.append(lo)
        if hi:
            where.append("w.ts<?"); args.append(hi + "~")
        return f, where, args

    async def web_list(self, request: web.Request) -> web.Response:
        f, where, args = self._web_filters(request)
        page = _int(request.query.get("page"), 1, 1, 100000)
        w = ("WHERE " + " AND ".join(where)) if where else ""
        rows = self.q(f"SELECT * FROM web_req w {w} ORDER BY w.ts DESC, w.id DESC LIMIT ? OFFSET ?",
                      (*args, WEB_PAGE + 1, (page - 1) * WEB_PAGE))
        total = self.q(f"SELECT COUNT(*), COUNT(DISTINCT ip), MIN(ts), MAX(ts) FROM web_req w {w}", args)[0]

        def agg(col: str, n: int = 12):
            r = self.q(f"SELECT {col} v, COUNT(*) c FROM web_req w {w} GROUP BY v ORDER BY c DESC LIMIT ?", (*args, n))
            m = max([1] + [x["c"] for x in r])
            return [{"value": x["v"], "count": x["c"], "pct": 100 * x["c"] / m} for x in r]

        tag_counts = {}
        for r in self.q(f"SELECT tags FROM web_req w {w} AND w.tags!='' LIMIT 200000" if w else
                        "SELECT tags FROM web_req w WHERE w.tags!='' LIMIT 200000", args):
            for t in r["tags"].split(","):
                tag_counts[t] = tag_counts.get(t, 0) + 1
        methods = self.q("SELECT method, COUNT(*) c FROM web_req GROUP BY method ORDER BY c DESC LIMIT 30")
        params = {k: v for k, v in f.items() if v}
        return self.render("web.html", rows=rows[:WEB_PAGE], more=len(rows) > WEB_PAGE, page=page, f=f,
                           total=total, top_path=agg("w.path"), top_ip=agg("w.ip"), top_ua=agg("w.ua", 8),
                           top_method=agg("w.method", 8), tag_counts=sorted(tag_counts.items(), key=lambda kv: -kv[1]),
                           methods=methods, params=params, nav="web")

    async def web_detail(self, request: web.Request) -> web.Response:
        eid = _int(request.match_info["id"], -1)
        rows = self.q("SELECT * FROM events WHERE id=?", (eid,))
        wr = self.q("SELECT * FROM web_req WHERE id=?", (eid,))
        if not rows or not wr:
            raise web.HTTPNotFound()
        row, wr = rows[0], wr[0]
        try:
            ev = json.loads(row["raw"])
        except ValueError:
            ev = {}
        if not isinstance(ev, dict):
            ev = {}
        for k in ("method", "version", "src_port", "dst_port", "body_len", "body_truncated"):
            ev.setdefault(k, "")
        headers = [h for h in (ev.get("headers") if isinstance(ev.get("headers"), list) else [])
                   if isinstance(h, list) and len(h) == 2]
        hm = wa.header_map(ev)
        body = _b64(ev.get("body_b64") or ev.get("raw_b64"))
        body_fmt, bparams = wa.body_params(body, hm.get("content-type", "")) if ev.get("body_b64") else ("", [])
        target = ev.get("target") if isinstance(ev.get("target"), str) else ""
        query = ev.get("query") if isinstance(ev.get("query"), str) else ""
        path = wa.path_info(ev.get("path") if isinstance(ev.get("path"), str) else "")
        prev = self.q("SELECT id, ts, method, path FROM web_req WHERE ip=? AND (ts<? OR (ts=? AND id<?)) ORDER BY ts DESC, id DESC LIMIT 1",
                      (wr["ip"], wr["ts"], wr["ts"], eid))
        nxt = self.q("SELECT id, ts, method, path FROM web_req WHERE ip=? AND (ts>? OR (ts=? AND id>?)) ORDER BY ts, id LIMIT 1",
                     (wr["ip"], wr["ts"], wr["ts"], eid))
        pos = self.q("SELECT COUNT(*) FROM web_req WHERE ip=? AND (ts<? OR (ts=? AND id<=?))", (wr["ip"], wr["ts"], wr["ts"], eid))[0][0]
        cnt = self.q("SELECT COUNT(*) FROM web_req WHERE ip=?", (wr["ip"],))[0][0]
        here = wa.parse_ts(wr["ts"])

        def rel(r):
            if not r:
                return None
            d = wa.parse_ts(r[0]["ts"])
            return {"id": r[0]["id"], "ts": r[0]["ts"], "method": r[0]["method"], "path": r[0]["path"],
                    "delta": abs((here - d).total_seconds()) if here and d else None}

        same_path = self.q("SELECT COUNT(*), COUNT(DISTINCT ip) FROM web_req WHERE path=?", (wr["path"],))[0]
        return self.render(
            "web_detail.html", row=row, wr=wr, ev=ev, headers=headers, target=target, query=query, path=path,
            qparams=wa.query_params(query), body_fmt=body_fmt, bparams=bparams,
            body_text=body.decode("utf-8", "replace") if body else None, body_hex=hexdump(body) if body else None,
            tags=[t for t in (wr["tags"] or "").split(",") if t], tls=ev.get("tls") if isinstance(ev.get("tls"), dict) else None,
            prev=rel(prev), nxt=rel(nxt), pos=pos, ctype=hm.get("content-type", ""), cnt=cnt, same_path=same_path, nav="web",
        )

    async def attacker(self, request: web.Request) -> web.Response:
        ip = request.query.get("ip", "")[:64].strip()
        if not ip:
            return await self.attackers(request)
        if not _valid_ip(ip):
            raise web.HTTPBadRequest(text="invalid ip")
        gap_min = _int(request.query.get("gap"), 30, 1, 10080)
        with_ssh = request.query.get("ssh") == "1"
        f = {"ip": ip, "gap": str(gap_min), "ssh": "1" if with_ssh else "", "from": request.query.get("from", "")[:20],
             "to": request.query.get("to", "")[:20], "path": request.query.get("path", "")[:300]}
        where, args = ["ip=?"], [ip]
        lo, hi = parse_local(f["from"]), parse_local_end(f["to"])
        if lo:
            where.append("ts>=?"); args.append(lo)
        if hi:
            where.append("ts<?"); args.append(hi + "~")
        if f["path"]:
            where.append("path LIKE ? ESCAPE '\\'"); args.append(_like(f["path"]))
        reqs = self.q(f"SELECT * FROM web_req WHERE {' AND '.join(where)} ORDER BY ts, id LIMIT ?", (*args, TIMELINE_MAX + 1))
        truncated = len(reqs) > TIMELINE_MAX
        items = []
        for r in reqs[:TIMELINE_MAX]:
            dt = wa.parse_ts(r["ts"])
            if not dt:
                continue
            lane = _lane(r["method"])
            items.append({"kind": "web", "id": r["id"], "dt": dt, "ts": r["ts"], "proto": r["proto"], "method": r["method"],
                          "path": r["path"], "query": r["query"], "ua": r["ua"], "host": r["host"], "body_len": r["body_len"],
                          "nparams": r["nparams"], "tags": [t for t in (r["tags"] or "").split(",") if t],
                          "lane": lane, "lane_cls": LANE_CLS[lane]})
        if with_ssh:
            sw, sa = ["src_ip=?", """((proto='ssh' AND event IN ('connect','auth_password','auth_publickey','command','exec','disconnect'))
                       OR (proto IN ('smb','ldap','winrm') AND event NOT IN ('connect','disconnect','ntlm_negotiate')))"""], [ip]
            if lo:
                sw.append("ts>=?"); sa.append(lo)
            if hi:
                sw.append("ts<?"); sa.append(hi + "~")
            for e in self.q(f"SELECT id, ts, proto, event, summary, session FROM events WHERE {' AND '.join(sw)} ORDER BY id LIMIT ?",
                            (*sa, TIMELINE_MAX)):
                dt = wa.parse_ts(e["ts"])
                lane = OTHER_LANES.get(e["proto"], "SSH")
                if dt:
                    items.append({"kind": "other", "id": e["id"], "dt": dt, "ts": e["ts"], "proto": e["proto"], "method": e["event"],
                                  "path": e["summary"], "session": e["session"], "tags": [], "query": "", "body_len": 0,
                                  "ua": None, "host": None, "lane": "SSH", "lane_cls": "m-ssh"})
            items.sort(key=lambda it: (it["dt"], it["id"]))
        prev = None
        deltas = []
        for it in items:
            it["delta"] = (it["dt"] - prev).total_seconds() if prev else None
            if it["delta"] is not None:
                deltas.append(it["delta"])
            prev = it["dt"]
            it["title"] = f"{localtime(it['dt'], True)}  {it['method']} {it['path'] or ''}"[:300]
        phases = wa.split_phases(items, gap_min * 60)
        lanes = [ln for ln in METHOD_LANES if any(it["lane"] == ln for it in items)] or ["GET"]
        svg = wa.timeline_svg(items, lanes)
        hours = [0] * 24
        for it in items:
            hours[it["dt"].astimezone(TZ).hour] += 1
        hmax = max(hours) or 1
        web_items = [it for it in items if it["kind"] == "web"]

        def count(key, src=web_items, n=15):
            c: dict = {}
            for it in src:
                v = it.get(key)
                if v:
                    c[v] = c.get(v, 0) + 1
            top = sorted(c.items(), key=lambda kv: -kv[1])[:n]
            m = max([1] + [v for _, v in top])
            return [{"value": k, "count": v, "pct": 100 * v / m} for k, v in top], len(c)

        top_path, n_paths = count("path")
        top_ua, n_ua = count("ua")
        top_host, _ = count("host", n=8)
        top_method, _ = count("method", src=items, n=10)
        tag_c: dict = {}
        for it in web_items:
            for t in it["tags"]:
                tag_c[t] = tag_c.get(t, 0) + 1
        stats = self.q("SELECT * FROM ip_stats WHERE ip=?", (ip,))
        span = (items[-1]["dt"] - items[0]["dt"]).total_seconds() if items else 0
        summary = {
            "count": len(items), "web": len(web_items), "ssh": len(items) - len(web_items),
            "first": items[0]["dt"] if items else None, "last": items[-1]["dt"] if items else None, "span": span,
            "n_paths": n_paths, "n_ua": n_ua, "phases": len(phases),
            "avg_rate": (len(items) / (span / 60)) if span > 0 else None,
        }
        return self.render(
            "attacker.html", ip=ip, f=f, items=items, truncated=truncated, phases=phases, svg=svg, istats=wa.interval_stats(deltas),
            hours=[{"h": h, "count": c, "pct": 100 * c / hmax} for h, c in enumerate(hours)], summary=summary,
            top_path=top_path, top_ua=top_ua, top_host=top_host, top_method=top_method,
            tags=sorted(tag_c.items(), key=lambda kv: -kv[1]), stats=stats[0] if stats else None, nav="attacker",
            ipinfo=ip_panel(self.db, ip), categories=ipcat.classifier().categories,
        )

    async def win(self, request: web.Request) -> web.Response:
        proto = request.query.get("proto", "")
        proto = proto if proto in WIN_PROTOS else ""
        ip = request.query.get("ip", "")[:64]
        page = _int(request.query.get("page"), 1, 1, 100000)
        pw = "proto=?" if proto else "proto IN ('smb','ldap','winrm')"
        pa = [proto] if proto else []
        one = lambda sql, a=(): (self.q(sql, a)[0][0] or 0)  # noqa: E731
        counts = {p: {"conn": one("SELECT COUNT(*) FROM events WHERE proto=? AND event='connect'", (p,)),
                      "auth": one("SELECT COUNT(*) FROM events WHERE proto=? AND event IN ('auth','bind')", (p,)),
                      "ips": one("SELECT COUNT(DISTINCT src_ip) FROM events WHERE proto=?", (p,))} for p in WIN_PROTOS}

        def top(typ: str, n: int = 12):
            rows = self.q("SELECT value, count, last_seen, last_src_ip, context FROM iocs WHERE type=? ORDER BY count DESC LIMIT ?",
                          (typ, n))
            m = max([1] + [r["count"] for r in rows])
            return [{"value": r["value"], "count": r["count"], "last": r["last_seen"], "pct": 100 * r["count"] / m}
                    for r in rows]

        hashes = self.q("SELECT * FROM iocs WHERE type='ntlm_hash' ORDER BY last_seen DESC LIMIT 50")
        creds = self.q("""SELECT * FROM iocs WHERE type='credential' AND (context LIKE 'ldap%' OR context IN ('winrm','smb'))
                          ORDER BY last_seen DESC LIMIT 50""")
        where, args = [pw, "event NOT IN ('ntlm_negotiate')"], list(pa)
        if ip:
            where.append("src_ip=?"); args.append(ip)
        ev = request.query.get("event", "")[:40]
        if ev:
            where.append("event=?"); args.append(ev)
        rows = self.q(f"SELECT id, ts, proto, event, src_ip, session, summary FROM events WHERE {' AND '.join(where)} "
                      "ORDER BY id DESC LIMIT ? OFFSET ?", (*args, PAGE + 1, (page - 1) * PAGE))
        kinds = self.q(f"SELECT DISTINCT proto, event FROM events WHERE {pw} ORDER BY proto, event LIMIT 100", pa)
        return self.render("win.html", proto=proto, counts=counts, hashes=hashes, creds=creds, rows=rows[:PAGE],
                           more=len(rows) > PAGE, page=page, f={"proto": proto, "ip": ip, "event": ev}, kinds=kinds,
                           top_user=top("ntlm_user"), top_ws=top("ntlm_workstation"), top_share=top("smb_share"),
                           top_file=top("smb_file"), top_filter=top("ldap_filter"), top_base=top("ldap_base"),
                           top_cmd=top("winrm_command"), top_client=top("win_client", 6), nav="win")

    async def attackers(self, request: web.Request) -> web.Response:
        page = _int(request.query.get("page"), 1, 1, 100000)
        sort = {"last": "last DESC", "first": "first DESC", "paths": "paths DESC", "span": "span DESC"}.get(
            request.query.get("sort", ""), "n DESC")
        rows = self.q(
            f"""SELECT ip, COUNT(*) n, COUNT(DISTINCT path) paths, MIN(ts) first, MAX(ts) last,
                       SUM(method='POST') posts, COUNT(DISTINCT ua) uas,
                       (julianday(MAX(ts)) - julianday(MIN(ts))) * 86400 span
                FROM web_req GROUP BY ip ORDER BY {sort} LIMIT ? OFFSET ?""", (PAGE + 1, (page - 1) * PAGE))
        return self.render("attackers.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page,
                           sort=request.query.get("sort", ""), nav="attacker")


def build_app() -> web.Application:
    data_dir = os.environ.get("ADMIN_DATA_DIR", "/data")
    log_dir = os.environ.get("SENSOR_LOG_DIR", "/sensor/logs")
    max_events = _int(os.environ.get("ADMIN_MAX_EVENTS"), 0, 0, 1_000_000_000)  # 0 = no cap
    store = Store(os.path.join(data_dir, "admin.sqlite3"), max_events)
    sources = [("pos", log_dir)]
    win_dir = os.environ.get("WIN_LOG_DIR", "/sensor/winlogs")
    if os.path.isdir(win_dir):
        sources.append(("pos:win", win_dir))
    ingestor = Ingestor(store, sources)
    ingestor.start()
    user, pw = load_credentials(data_dir)
    mcp_token = load_mcp_token(data_dir)
    access = Access(store.db_path)
    for err in access.config_errors:
        print(f"[admin] WARNING: {err}", file=sys.stderr, flush=True)
    if access.exposed and not access.allowed_hosts:
        print("[admin] WARNING: ADMIN_BIND is not loopback but ADMIN_ALLOWED_HOSTS is empty - remote requests "
              "are refused until the host names / IPs used to reach the UI are listed there", file=sys.stderr, flush=True)
    app = web.Application(middlewares=make_middlewares(user, pw, mcp_token, access), client_max_size=256 * 1024)
    v = Views(store, ingestor)
    app.cleanup_ctx.append(v.dashboard_lifecycle)
    v.env.globals["csrf"] = csrf_token(pw)
    lock = threading.Lock()
    port = os.environ.get("ADMIN_PUBLIC_PORT", "8088")
    mcp_info = {"enabled": bool(mcp_token), "url": f"http://127.0.0.1:{port}/mcp", "token": mcp_token or ""}
    rv = RuleViews(v, store, lock, mcp_info)
    rv.admin_user = user
    rv.access = access
    app.add_routes(rv.routes())
    iv = IPViews(v, rv.rw, lock)
    iv.admin_user = user
    app.add_routes(iv.routes())
    v.env.globals["categories"] = ipcat.classifier().categories
    if mcp_token:
        server = MCPServer(store, lock)

        async def mcp_post(request: web.Request) -> web.Response:
            try:
                msg = json.loads(await request.text())
            except ValueError:
                return web.json_response(MCPServer._err(None, -32700, "parse error"), status=400)
            if isinstance(msg, list):
                return web.json_response(MCPServer._err(None, -32600, "batching is not supported"), status=400)
            out = server.handle(msg)
            if out is None:
                return web.Response(status=202)
            return web.json_response(out, dumps=lambda o: json.dumps(o, ensure_ascii=False))

        async def mcp_other(request: web.Request) -> web.Response:
            raise web.HTTPMethodNotAllowed(request.method, ["POST"])

        app.add_routes([web.post("/mcp", mcp_post), web.get("/mcp", mcp_other)])
    app.add_routes([
        web.get("/", v.dashboard),
        web.get("/events", v.events),
        web.get(r"/events/{id:\d+}", v.event),
        web.get("/sessions", v.sessions),
        web.get(r"/sessions/{sid:[0-9a-f]{1,40}}", v.session),
        web.get("/iocs", v.iocs),
        web.get("/ips", v.ips),
        web.get("/web", v.web_list),
        web.get(r"/web/{id:\d+}", v.web_detail),
        web.get("/attacker", v.attacker),
        web.get("/win", v.win),
        web.get("/export/iocs.csv", v.export_csv),
        web.get("/export/iocs.json", v.export_json),
        web.static("/static", os.path.join(HERE, "static"), show_index=False, follow_symlinks=False),
    ])
    return app


def main() -> None:
    if os.geteuid() == 0:
        raise SystemExit("refusing to run as root")
    port = _int(os.environ.get("ADMIN_LISTEN_PORT"), 8000, 1, 65535)
    host = os.environ.get("ADMIN_LISTEN_HOST", "0.0.0.0")
    web.run_app(build_app(), host=host, port=port, access_log=None, print=lambda *_: None)


if __name__ == "__main__":
    main()
