"""Admin UI pages for detection rules, detections, CVE coverage and MCP setup."""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from urllib.parse import urlencode

from aiohttp import web

import yaml

from . import contrib, contribsel, datadelete, detect, officialset, settings
from .rules import LEVELS, TEMPLATE, RuleError, dump_rule

PAGE = 50
UUID_RX = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class RuleViews:
    def __init__(self, views, store, lock, mcp_info: dict) -> None:
        self.v = views
        self.lock = lock
        self.rw = sqlite3.connect(store.db_path, check_same_thread=False, timeout=30)
        self.rw.row_factory = sqlite3.Row
        self.db_path = store.db_path
        self.mcp_info = mcp_info
        self.admin_user = "admin"
        self.access = None  # set by build_app

    def q(self, sql, args=()):
        return self.rw.execute(sql, args).fetchall()

    def routes(self) -> list:
        return [
            web.get("/rules", self.rules),
            web.get("/rules/new", self.new_form),
            web.get("/rules/updates", self.updates),
            web.get("/rules/contribute", self.contribute),
            web.post("/rules/contribute", self.contribute_post),
            web.post("/rules/contribute/banner", self.contribute_banner),
            web.post("/rules/updates/check", self.updates_check),
            web.post("/rules/updates/apply", self.updates_apply),
            web.post("/rules/updates/rollback", self.updates_rollback),
            web.post("/rules/new", self.new_post),
            web.get(r"/rules/{rid:" + UUID_RX + "}", self.rule),
            web.post(r"/rules/{rid:" + UUID_RX + "}/status", self.status_post),
            web.post(r"/rules/{rid:" + UUID_RX + "}/edit", self.edit_post),
            web.post(r"/rules/{rid:" + UUID_RX + "}/delete", self.delete_post),
            web.get(r"/rules/{rid:" + UUID_RX + "}/copy", self.copy_form),
            web.get(r"/rules/{rid:" + UUID_RX + "}/export", self.export_page),
            web.get(r"/rules/{rid:" + UUID_RX + "}/export.yml", self.export_file),
            web.get("/detections", self.detections),
            web.get("/cves", self.cves),
            web.get("/mcp-setup", self.mcp_setup),
            web.get("/settings", self.settings_page),
            web.post("/settings", self.settings_post),
            web.post("/settings/purge", self.settings_purge),
            web.post("/settings/vacuum", self.settings_vacuum),
            web.post("/settings/access", self.settings_access),
            web.post("/settings/sensor", self.settings_sensor),
            web.post("/settings/delete", self.delete_confirm),
            web.post("/settings/delete/run", self.delete_run),
        ]

    # ----------------------------------------------------------------- list
    async def rules(self, request: web.Request) -> web.Response:
        f = {k: request.query.get(k, "")[:100] for k in ("status", "cve", "q", "service", "source", "level")}
        where, args = [], []
        if f["status"] in ("proposed", "enabled", "disabled", "rejected"):
            where.append("status=?"); args.append(f["status"])
        if f["cve"]:
            where.append("(',' || cves || ',') LIKE ? ESCAPE '\\'"); args.append(_like("," + f["cve"].upper() + ","))
        if f["q"]:
            where.append("(title LIKE ? ESCAPE '\\' OR yaml LIKE ? ESCAPE '\\')"); args += [_like(f["q"])] * 2
        if f["service"]:
            where.append("service=?"); args.append(f["service"])
        if f["source"]:
            where.append("source=?"); args.append(f["source"])
        if f["level"] in LEVELS:
            where.append("level=?"); args.append(f["level"])
        w = ("WHERE " + " AND ".join(where)) if where else ""
        page = max(1, min(100000, int(request.query.get("page", "1")) if request.query.get("page", "1").isdigit() else 1))
        rows = self.q(f"""SELECT * FROM rules {w} ORDER BY CASE status WHEN 'proposed' THEN 0 WHEN 'enabled' THEN 1
                          WHEN 'disabled' THEN 2 ELSE 3 END, updated DESC LIMIT ? OFFSET ?""",
                      (*args, PAGE + 1, (page - 1) * PAGE))
        counts = {r["status"]: r["n"] for r in self.q("SELECT status, COUNT(*) n FROM rules GROUP BY status")}
        det24 = self.q("SELECT COUNT(*) FROM detections WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-1 day')")[0][0]
        return self.v.render("rules.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, f=f, counts=counts,
                             det24=det24, auto=detect.auto_approve(), levels=LEVELS, nav="rules",
                             params={k: v for k, v in f.items() if v})

    async def rule(self, request: web.Request, result: dict | None = None, draft: str | None = None):
        rid = request.match_info["rid"]
        rows = self.q("SELECT * FROM rules WHERE id=?", (rid,))
        if not rows:
            raise web.HTTPNotFound()
        r = rows[0]
        try:
            val = json.loads(r["validation"] or "{}")
        except ValueError:
            val = {}
        dets = self.q("SELECT * FROM detections WHERE rule_id=? ORDER BY ts DESC LIMIT 100", (rid,))
        ips = self.q("SELECT src_ip, COUNT(*) n, MAX(ts) last FROM detections WHERE rule_id=? GROUP BY src_ip "
                     "ORDER BY n DESC LIMIT 20", (rid,))
        return self.v.render("rule.html", r=r, val=val, dets=dets, ips=ips, result=result,
                             draft=draft if draft is not None else r["yaml"], nav="rules")

    # ------------------------------------------------------------- create
    async def new_form(self, request: web.Request, result: dict | None = None, draft: str | None = None):
        return self.v.render("rule_new.html", draft=draft or TEMPLATE.format(id=uuid.uuid4()), result=result,
                             nav="rules")

    async def new_post(self, request: web.Request):
        form = await request.post()
        text = str(form.get("yaml", ""))[:32768]
        with self.lock:
            if form.get("op") == "test":
                res = detect.validate(self.rw, text)
                res.pop("_rule", None)
                return await self.new_form(request, res, text)
            res = detect.save(self.rw, text, source="human", rationale=str(form.get("rationale", ""))[:4000])
        if not res.get("ok"):
            return await self.new_form(request, res, text)
        raise web.HTTPSeeOther(f"/rules/{res['id']}")

    async def edit_post(self, request: web.Request):
        rid = request.match_info["rid"]
        form = await request.post()
        text = str(form.get("yaml", ""))[:32768]
        with self.lock:
            if form.get("op") == "test":
                res = detect.validate(self.rw, text)
                res.pop("_rule", None)
                return await self.rule(request, res, text)
            res = detect.save(self.rw, text, source="human", replace_id=rid,
                              rationale=str(form.get("rationale", ""))[:4000])
        if not res.get("ok"):
            return await self.rule(request, res, text)
        raise web.HTTPSeeOther(f"/rules/{rid}")

    async def status_post(self, request: web.Request):
        rid = request.match_info["rid"]
        form = await request.post()
        with self.lock:
            detect.set_status(self.rw, rid, str(form.get("status", "")))
        back = str(form.get("back", ""))
        raise web.HTTPSeeOther("/rules" if back == "list" else f"/rules/{rid}")

    async def delete_post(self, request: web.Request):
        with self.lock:
            detect.delete(self.rw, request.match_info["rid"])
        raise web.HTTPSeeOther("/rules")

    # --------------------------------------------------------- detections
    async def detections(self, request: web.Request):
        f = {k: request.query.get(k, "")[:100] for k in ("rule", "cve", "ip", "level")}
        where, args = [], []
        if f["rule"]:
            where.append("d.rule_id=?"); args.append(f["rule"])
        if f["cve"]:
            where.append("(',' || r.cves || ',') LIKE ? ESCAPE '\\'"); args.append(_like("," + f["cve"].upper() + ","))
        if f["ip"]:
            where.append("d.src_ip=?"); args.append(f["ip"])
        if f["level"] in LEVELS:
            where.append("r.level=?"); args.append(f["level"])
        w = ("WHERE " + " AND ".join(where)) if where else ""
        page = int(request.query.get("page", "1")) if request.query.get("page", "1").isdigit() else 1
        page = max(1, min(page, 100000))
        rows = self.q(f"""SELECT d.*, r.title, r.level, r.cves FROM detections d LEFT JOIN rules r ON r.id=d.rule_id
                          {w} ORDER BY d.ts DESC LIMIT ? OFFSET ?""", (*args, PAGE + 1, (page - 1) * PAGE))
        top = self.q(f"""SELECT r.id, r.title, r.level, r.cves, COUNT(*) n, COUNT(DISTINCT d.src_ip) ips, MAX(d.ts) last
                         FROM detections d JOIN rules r ON r.id=d.rule_id {w} GROUP BY r.id ORDER BY n DESC LIMIT 20""",
                     args)
        return self.v.render("detections.html", rows=rows[:PAGE], more=len(rows) > PAGE, page=page, f=f, top=top,
                             levels=LEVELS, nav="detections", params={k: v for k, v in f.items() if v})

    async def cves(self, request: web.Request):
        cov: dict = {}
        for r in self.q("SELECT id, title, status, level, cves, hits, last_hit FROM rules WHERE cves != ''"):
            for c in r["cves"].split(","):
                e = cov.setdefault(c, {"cve": c, "rules": [], "hits": 0, "last": "", "enabled": 0})
                e["rules"].append(r)
                e["hits"] += r["hits"] or 0
                e["enabled"] += r["status"] == "enabled"
                if (r["last_hit"] or "") > e["last"]:
                    e["last"] = r["last_hit"] or ""
        rows = sorted(cov.values(), key=lambda e: (-e["hits"], e["cve"]))
        return self.v.render("cves.html", rows=rows, nav="cves")

    async def mcp_setup(self, request: web.Request):
        return self.v.render("mcp.html", info=self.mcp_info, auto=detect.auto_approve(), nav="mcp")

    # ------------------------------------------------- copy / contribute
    def _row(self, rid: str):
        rows = self.q("SELECT * FROM rules WHERE id=?", (rid,))
        if not rows:
            raise web.HTTPNotFound()
        return rows[0]

    async def copy_form(self, request: web.Request):
        r = self._row(request.match_info["rid"])
        try:
            doc = yaml.safe_load(r["yaml"])
        except yaml.YAMLError:
            doc = None
        if not isinstance(doc, dict):
            raise web.HTTPNotFound()
        doc["id"] = str(uuid.uuid4())
        doc["title"] = f"{doc.get('title', 'rule')} (local copy)"
        doc["author"] = "local"
        return await self.new_form(request, None, dump_rule(doc))

    def _export(self, rid: str, author: str = "", description: str = "") -> dict:
        r = self._row(rid)
        sample = self.q("SELECT e.raw FROM detections d JOIN events e ON e.id=d.event_id WHERE d.rule_id=? "
                        "ORDER BY d.id DESC LIMIT 1", (rid,))
        try:
            ev = json.loads(sample[0]["raw"]) if sample else None
        except ValueError:
            ev = None
        try:
            return {"row": r, **contrib.export_rule(r["yaml"], ev if isinstance(ev, dict) else None,
                                                    author=author, description=description)}
        except RuleError as exc:
            return {"row": r, "error": str(exc)}

    async def export_page(self, request: web.Request):
        q = request.query
        x = self._export(request.match_info["rid"], q.get("author", "")[:100], q.get("description", "")[:2000])
        pr = None
        if "error" not in x:
            pr = contrib_pr_link(x)
            existing = self.q("SELECT id FROM rules WHERE source='official' AND path=?", (x["path"][len("rules/"):],))
            if existing:
                x["warnings"].append(f"an official rule already uses {x['path']} - change the title to get another file name")
        return self.v.render("rule_export.html", x=x, pr=pr, nav="rules")

    async def export_file(self, request: web.Request):
        q = request.query
        x = self._export(request.match_info["rid"], q.get("author", "")[:100], q.get("description", "")[:2000])
        if "error" in x or x.get("findings"):
            raise web.HTTPConflict(text="this rule contains sensitive data or errors - see the export page")
        name = x["path"].rsplit("/", 1)[-1]
        return web.Response(body=x["yaml"].encode(), content_type="application/x-yaml", charset="utf-8",
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})

    # ------------------------------------------- contribute several local rules
    async def contribute(self, request: web.Request, flash: str = "", selected: list | None = None):
        rules = contribsel.eligible(self.rw)
        sel = set(selected) if selected is not None else {r["id"] for r in rules}
        marked = [dict(r, **contribsel.states(self.rw).get(r["id"], {})) for r in
                  map(dict, self.q("""SELECT r.id, r.title, r.level, r.service FROM rules r JOIN rule_contrib c
                                      ON c.rule_id = r.id WHERE r.source != 'official' ORDER BY c.at DESC LIMIT 100"""))]
        return self.v.render("contribute.html", rules=rules, sel=sel, marked=marked,
                             flash=flash or request.query.get("msg", "")[:200], nav="rules")

    async def contribute_post(self, request: web.Request):
        form = await request.post()
        ids = [i for i in form.getall("id", [])[:500] if isinstance(i, str) and len(i) == 36]
        action = str(form.get("action", ""))
        valid = {r["id"] for r in contribsel.eligible(self.rw)}
        if action == "reset":
            rid = str(form.get("rid", ""))[:36]
            with self.lock:
                contribsel.reset(self.rw, rid)
            raise web.HTTPSeeOther("/rules/contribute?" + urlencode({"msg": "The rule is offered for contribution again."}))
        ids = [i for i in ids if i in valid]
        if not ids:
            return await self.contribute(request, "Select at least one rule.", selected=[])
        if action in ("submitted", "dismissed"):
            with self.lock:
                n = contribsel.mark(self.rw, ids, action, self.admin_user)
            keep = [i for i in form.getall("keep", [])[:500] if i in valid and i not in ids]
            if keep:  # marked one rule on the pull-request page: show the rest again
                return await self.contribute_pr(request, keep, flash=f"{n} rule(s) marked as submitted.")
            what = "marked as already submitted" if action == "submitted" else "will not be offered again"
            raise web.HTTPSeeOther("/rules/contribute?" + urlencode({"msg": f"{n} rule(s) {what}."}))
        if action == "pr":
            return await self.contribute_pr(request, ids)
        raise web.HTTPBadRequest(text="unknown action")

    async def contribute_pr(self, request: web.Request, ids: list[str], flash: str = ""):
        """Pull request for the selected rules (one 'new file' link per rule; see contribute_pr.html)."""
        items = []
        for rid in ids:
            x = self._export(rid)
            x["pr"] = contrib_pr_link(x) if "error" not in x else None
            items.append(x)
        return self.v.render("contribute_pr.html", items=items, ids=ids, flash=flash, nav="rules")

    async def contribute_banner(self, request: web.Request):
        form = await request.post()
        with self.lock:
            contribsel.hide_banner(self.rw, str(form.get("sig", "")))
        raise web.HTTPSeeOther("/")

    # ------------------------------------------------- official rule updates
    async def updates(self, request: web.Request, flash: str = ""):
        st = {k: "" for k in ("state", "sha", "error", "message", "date", "finished", "repo", "branch")}
        st.update(officialset.status())
        rev = officialset.review(st["sha"]) if st["state"] == "done" and st["sha"] else None
        meta = {k: "" for k in ("source", "sha", "repo", "branch", "date", "message", "files", "applied")}
        meta.update(officialset.read_json(officialset.META))
        return self.v.render("rules_updates.html", st=st, rev=rev, meta=meta, backups=officialset.backups(),
                             flash=flash or request.query.get("msg", "")[:300],
                             repo=os.environ.get("RULES_REPO", ""), branch=os.environ.get("RULES_BRANCH", "main"),
                             enabled=os.environ.get("RULES_UPDATE_ENABLED", "true").lower() not in ("0", "false", "no"),
                             pending=st.get("state") in ("queued", "running"), nav="rules")

    async def updates_check(self, request: web.Request):
        officialset.request_fetch()
        raise web.HTTPSeeOther("/rules/updates")

    async def updates_apply(self, request: web.Request):
        form = await request.post()
        st = officialset.status()
        sha = str(form.get("sha", ""))
        if st.get("state") != "done" or st.get("sha") != sha:
            return await self.updates(request, "the reviewed commit is no longer the latest check - review again")
        ok, msg = officialset.apply_github(sha, st)
        raise web.HTTPSeeOther("/rules/updates?" + urlencode({"msg": msg}))

    async def updates_rollback(self, request: web.Request):
        form = await request.post()
        ok, msg = officialset.rollback(str(form.get("name", "")))
        raise web.HTTPSeeOther("/rules/updates?" + urlencode({"msg": msg}))


# ------------------------------------------------------------ pull requests
CONTRIB_URL_MAX = 7500  # stay well below browser / GitHub URL limits


def contrib_pr_link(x: dict) -> dict:
    """GitHub 'create new file' page pre-filled with the rule (no token: the user's browser does the PR).

    GitHub forks the repository for non-collaborators and offers "Propose new file" -> pull request.
    """
    import re as _re
    repo = os.environ.get("RULES_CONTRIB_REPO") or os.environ.get("RULES_REPO", "sixbyte/Obscura-Attack-Intelligence")
    branch = os.environ.get("RULES_BRANCH", "main")
    if not _re.fullmatch(r"[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}", repo) or \
            not _re.fullmatch(r"[A-Za-z0-9_.\-/]{1,100}", branch):
        return {"ok": False, "reason": "RULES_CONTRIB_REPO / RULES_BRANCH is not a valid GitHub repository/branch"}
    if x.get("findings") or x.get("errors"):
        return {"ok": False, "reason": "fix the problems listed above first", "repo": repo}
    base = f"https://github.com/{repo}/new/{branch}"
    full = base + "?" + urlencode({"filename": x["path"], "value": x["yaml"]})
    short = base + "?" + urlencode({"filename": x["path"]})
    if len(full) <= CONTRIB_URL_MAX:
        return {"ok": True, "url": full, "prefilled": True, "repo": repo}
    return {"ok": True, "url": short, "prefilled": False, "repo": repo}


# --------------------------------------------------------------- settings
def _access_info(self, request: web.Request, draft: str | None = None) -> dict:
    from .access import Access, is_loopback
    from .app import REQUEST_INFO
    acc = self.access or Access()
    info = REQUEST_INFO.get() or {}
    client, peer = info.get("client_ip", request.remote or ""), info.get("peer", request.remote or "")
    db_list = acc.db_cidrs() if acc.db_path else []
    return {"bind": acc.bind, "exposed": acc.exposed, "allowed_hosts": sorted(acc.allowed_hosts),
            "env_cidrs": acc.env_cidrs, "trusted": acc.trusted, "db_cidrs": db_list,
            "draft": draft if draft is not None else "\n".join(db_list), "client": client, "peer": peer,
            "port": os.environ.get("ADMIN_PUBLIC_PORT", "8088"),
            "via_gateway": bool(acc.gateway) and peer == acc.gateway and not is_loopback(peer),
            "insecure": bool(info.get("insecure")), "config_errors": acc.config_errors}


async def _settings_page(self, request: web.Request, errors: list | None = None, saved: bool = False,
                         access_draft: str | None = None, access_errors: list | None = None,
                         sensor_errors: list | None = None):
    one = lambda sql: self.rw.execute(sql).fetchone()[0]  # noqa: E731
    stats = {
        "events": one("SELECT COUNT(*) FROM events"), "oldest": one("SELECT MIN(ts) FROM events") or "",
        "newest": one("SELECT MAX(ts) FROM events") or "", "detections": one("SELECT COUNT(*) FROM detections"),
        "iocs": one("SELECT COUNT(*) FROM iocs"),
    }
    try:
        stats["db_mb"] = round(os.path.getsize(self.db_path) / 1048576, 1)
    except OSError:
        stats["db_mb"] = 0
    page_size = one("PRAGMA page_size")
    stats["free_mb"] = round(one("PRAGMA freelist_count") * page_size / 1048576, 1)
    from . import ingest
    try:
        with open(os.path.join(ingest.ENRICH_DIR, "status.json"), encoding="utf-8") as fh:
            est = json.load(fh)
        est = est if isinstance(est, dict) else {}
    except (OSError, ValueError):
        est = {}
    enrich = {"state": str(est.get("state", ""))[:20], "done": est.get("done", 0) if isinstance(est.get("done"), int) else 0,
              "total": est.get("total", 0) if isinstance(est.get("total"), int) else 0,
              "looked_up": one("SELECT COUNT(*) FROM ip_enrich"),
              "waiting": one("SELECT COUNT(*) FROM ip_stats s LEFT JOIN ip_enrich e ON e.ip = s.ip WHERE e.ip IS NULL"),
              "enabled": ingest.ENRICH_ENABLED}
    return self.v.render("settings.html", retention=settings.get(self.rw, "retention_days"),
                         enrich_ttl=settings.get(self.rw, "enrich_ttl_days"), enrich=enrich,
                         dash=settings.get(self.rw, "dashboard_range"), ranges=settings.RANGES,
                         last=settings.get_state(self.rw, "last_purge"), stats=stats, errors=errors or [],
                         saved=saved or request.query.get("saved") == "1",
                         purge_pending=bool(self.rw.execute("SELECT 1 FROM state WHERE k='purge_request'").fetchone()),
                         vacuum_pending=bool(self.rw.execute("SELECT 1 FROM state WHERE k='vacuum_request'").fetchone()),
                         last_vacuum=settings.get_state(self.rw, "last_vacuum"), deletions=datadelete.recent(self.rw),
                         deleted=request.query.get("deleted") == "1", acc=_access_info(self, request, access_draft),
                         access_errors=access_errors or [], access_saved=request.query.get("access") == "1",
                         max_days=settings.MAX_RETENTION_DAYS, sensor=settings.sensor_control(),
                         sensor_defaults=settings.sensor_defaults(), decoys=settings.WEB_DECOYS,
                         max_attempts=settings.MAX_SSH_ATTEMPTS, sensor_errors=sensor_errors or [],
                         sensor_saved=request.query.get("sensor") == "1", nav="settings")


async def _settings_post(self, request: web.Request):
    form = await request.post()
    values, errs = settings.validate(form)
    if errs:
        return await self.settings_page(request, errs)
    with self.lock:
        for k, v in values.items():
            settings.put(self.rw, k, v)
        settings.put_state(self.rw, "purge_request", {"by": "settings"})  # apply the new retention right away
    raise web.HTTPSeeOther("/settings?saved=1")


async def _settings_purge(self, request: web.Request):
    with self.lock:
        settings.put_state(self.rw, "purge_request", {"by": "button"})
    raise web.HTTPSeeOther("/settings")


async def _settings_vacuum(self, request: web.Request):
    with self.lock:
        settings.put_state(self.rw, "vacuum_request", {"by": "button"})
    raise web.HTTPSeeOther("/settings")


def _delete_target(form) -> tuple[str, str]:
    kind = str(form.get("kind", ""))
    try:
        return kind, datadelete.normalize(kind, str(form.get("target", ""))[:200])
    except ValueError as exc:
        raise web.HTTPBadRequest(text=str(exc))


async def _delete_confirm(self, request: web.Request):
    """Step 1 (POST + CSRF): show what would be deleted.  Nothing is changed here."""
    kind, target = _delete_target(await request.post())
    counts = datadelete.plan(self.rw, kind, target)
    return self.v.render("delete_confirm.html", kind=kind, target=target, counts=counts,
                         total=sum(v for k, v in counts.items() if k not in ("iocs_shared", "override")), nav="settings")


async def _delete_run(self, request: web.Request):
    """Step 2 (POST + CSRF + explicit confirm field): delete in one transaction and audit it."""
    form = await request.post()
    kind, target = _delete_target(form)
    if form.get("confirm") != "yes":
        raise web.HTTPBadRequest(text="deletion not confirmed")
    with self.lock:
        counts = datadelete.delete(self.rw, kind, target, shared_iocs=form.get("shared_iocs") == "1",
                                   actor=self.admin_user, remote=request.remote or "")
    print(f"[admin] deleted data of {kind} {target} by {self.admin_user}: {json.dumps(counts)}", flush=True)
    raise web.HTTPSeeOther("/settings?deleted=1")


async def _settings_access(self, request: web.Request):
    """Save the source-IP allowlist.  Refuses a list that would lock out the person saving it."""
    from .access import SETTING_KEY, is_loopback, parse_cidrs
    form = await request.post()
    text = str(form.get("allow_cidrs", ""))[:8000]
    cidrs, errs = parse_cidrs(text.replace(",", "\n").splitlines())
    acc = self.access
    info = _access_info(self, request)
    client = info["client"]
    if not errs and cidrs and acc and not is_loopback(client) and not acc.ip_allowed(client, cidrs):
        errs.append(f"Not saved: your current address {client} would not be allowed by this list. "
                    f"Add it (e.g. {client}/32) or connect from an allowed address first.")
    if errs:
        return await self.settings_page(request, access_draft=text, access_errors=errs)
    with self.lock:
        settings.put_state(self.rw, SETTING_KEY, cidrs)
    if acc:
        acc.invalidate()
    print(f"[admin] admin allowlist set to {cidrs or 'unrestricted'} by {self.admin_user} from {client}", flush=True)
    raise web.HTTPSeeOther("/settings?access=1")


async def _settings_sensor(self, request: web.Request):
    """Web decoy and SSH login attempts for the HTTP/SSH sensor (written to the control volume)."""
    values, errs = settings.validate_sensor(await request.post())
    if not errs:
        try:
            settings.write_sensor_control(values)
        except OSError as exc:
            errs.append(f"Could not write the sensor control file ({type(exc).__name__}). "
                        "Is the sensor-control volume mounted at /control (docker compose up -d)?")
    if errs:
        return await self.settings_page(request, sensor_errors=errs)
    print(f"[admin] sensor settings set to {json.dumps(values)} by {self.admin_user}", flush=True)
    raise web.HTTPSeeOther("/settings?sensor=1#sensor")


RuleViews.settings_sensor = _settings_sensor
RuleViews.settings_access = _settings_access
RuleViews.settings_vacuum = _settings_vacuum
RuleViews.delete_confirm = _delete_confirm
RuleViews.delete_run = _delete_run
RuleViews.settings_page = _settings_page
RuleViews.settings_post = _settings_post
RuleViews.settings_purge = _settings_purge
