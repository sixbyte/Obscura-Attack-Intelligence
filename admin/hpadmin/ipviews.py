"""Admin pages for source IP enrichment: Networks, ASNs, category override and re-lookup."""
from __future__ import annotations

import ipaddress
import json

from aiohttp import web

from . import ipcat

GROUP_LIMIT = 300
KINDS = {  # page -> (SQL key expression, query parameter, title)
    "networks": ("e.net_cidr", "cidr", "Networks"),
    "asns": ("e.asn", "asn", "Autonomous systems"),
}


def panel(db, ip: str) -> dict:
    """Everything the attacker page shows about one IP."""
    f = ipcat.facts(db, ip)
    if f:
        try:
            f["errors"] = json.loads(f.get("errors") or "[]")
        except ValueError:
            f["errors"] = []
    auto = db.execute("SELECT category, label, flags, reasons, updated FROM ip_category WHERE ip=?", (ip,)).fetchone()
    auto = dict(zip(("category", "label", "flags", "reasons", "updated"), auto)) if auto else None
    if auto:
        try:
            auto["reasons"] = json.loads(auto["reasons"] or "[]")
        except ValueError:
            auto["reasons"] = []
        auto["flags"] = [x for x in (auto["flags"] or "").split(",") if x]
    ov = db.execute("SELECT category, note, actor, updated FROM ip_category_override WHERE ip=?", (ip,)).fetchone()
    ov = dict(zip(("category", "note", "actor", "updated"), ov)) if ov else None
    pending = bool(db.execute("SELECT 1 FROM ip_enrich_req WHERE ip=?", (ip,)).fetchone())
    return {"facts": f, "auto": auto, "override": ov, "pending": pending, "cat": ipcat.cats_for(db, [ip]).get(ip)}


def _xcat(request) -> list[str]:
    return [c for c in request.query.getall("xcat", [])[:10] if c in ipcat.classifier().categories]


class IPViews:
    def __init__(self, views, rw, lock) -> None:
        self.v = views
        self.rw = rw
        self.lock = lock
        self.admin_user = "admin"

    def routes(self) -> list:
        return [
            web.get("/networks", self.networks),
            web.get("/asns", self.asns),
            web.post("/ip/override", self.override),
            web.post("/ip/relookup", self.relookup),
        ]

    def q(self, sql, args=()):
        return self.v.db.execute(sql, args).fetchall()

    # ------------------------------------------------------------ group pages
    async def networks(self, request: web.Request) -> web.Response:
        return await self._groups(request, "networks")

    async def asns(self, request: web.Request) -> web.Response:
        return await self._groups(request, "asns")

    async def _groups(self, request: web.Request, kind: str) -> web.Response:
        key, param, title = KINDS[kind]
        xcat = _xcat(request)
        cw, ca = ipcat.category_filter("s.ip", request.query.get("cat", ""), xcat)
        sel = request.query.get(param, "").strip()[:64]
        if sel:
            try:
                sel_val = str(ipaddress.ip_network(sel, strict=False)) if kind == "networks" else int(sel.upper().lstrip("AS"))
            except ValueError:
                raise web.HTTPBadRequest(text=f"invalid {param}")
            return self._detail(kind, sel_val, cw, ca, xcat)
        sort = {"ips": "ips DESC", "last": "last DESC", "detections": "detections DESC"}.get(
            request.query.get("sort", ""), "events DESC")
        where = " AND ".join([f"{key} IS NOT NULL", f"{key} != ''"] + cw)
        rows = self.q(f"""
            WITH ev AS (SELECT src_ip ip, COUNT(*) n FROM events WHERE src_ip != '' GROUP BY src_ip),
                 de AS (SELECT src_ip ip, COUNT(*) n FROM detections GROUP BY src_ip),
                 se AS (SELECT src_ip ip, COUNT(*) n FROM sessions GROUP BY src_ip)
            SELECT {key} AS k, MAX(e.net_name) net_name, MAX(e.org) org, MAX(e.country) country, MAX(e.asn) asn,
                   MAX(e.as_name) as_name, COUNT(*) ips, SUM(COALESCE(ev.n, 0)) events,
                   SUM(COALESCE(de.n, 0)) detections, SUM(COALESCE(se.n, 0)) sessions,
                   MIN(s.first_seen) first, MAX(s.last_seen) last
            FROM ip_stats s JOIN ip_enrich e ON e.ip = s.ip LEFT JOIN ev ON ev.ip = s.ip
                 LEFT JOIN de ON de.ip = s.ip LEFT JOIN se ON se.ip = s.ip
            WHERE {where} GROUP BY k ORDER BY {sort} LIMIT ?""", (*ca, GROUP_LIMIT))
        keys = [r["k"] for r in rows]
        cats: dict = {}
        rules: dict = {}
        if keys:
            ph = ",".join("?" * len(keys))
            for r in self.q(f"""SELECT {key} k, COALESCE(f.category, 'unknown') c, COUNT(*) n FROM ip_stats s
                                JOIN ip_enrich e ON e.ip = s.ip LEFT JOIN ip_effective f ON f.ip = s.ip
                                WHERE {key} IN ({ph}) GROUP BY k, c ORDER BY n DESC""", keys):
                cats.setdefault(r["k"], []).append((r["c"], r["n"]))
            for r in self.q(f"""SELECT {key} k, COALESCE(r.title, d.rule_id) t, COUNT(*) n FROM detections d
                                JOIN ip_enrich e ON e.ip = d.src_ip LEFT JOIN rules r ON r.id = d.rule_id
                                WHERE {key} IN ({ph}) GROUP BY k, d.rule_id ORDER BY n DESC""", keys):
                if len(rules.setdefault(r["k"], [])) < 3:
                    rules[r["k"]].append((r["t"], r["n"]))
        pending = self.q("SELECT COUNT(*) FROM ip_stats s LEFT JOIN ip_enrich e ON e.ip = s.ip WHERE e.ip IS NULL")[0][0]
        return self.v.render("netgroups.html", kind=kind, title=title, param=param, rows=rows, cats=cats, rules=rules,
                             pending=pending, sort=request.query.get("sort", ""), xcat=xcat,
                             categories=ipcat.classifier().categories, nav=kind)

    def _detail(self, kind: str, sel, cw: list, ca: list, xcat: list) -> web.Response:
        key, param, title = KINDS[kind]
        where = " AND ".join([f"{key} = ?"] + cw)
        rows = self.q(f"""
            SELECT s.*, e.net_cidr, e.net_name, e.org, e.country, e.asn, e.as_name, e.ptr, e.ptr_verified,
                   (SELECT COUNT(*) FROM events WHERE src_ip = s.ip) events,
                   (SELECT COUNT(*) FROM detections WHERE src_ip = s.ip) detections,
                   (SELECT COUNT(*) FROM sessions WHERE src_ip = s.ip) sessions
            FROM ip_stats s JOIN ip_enrich e ON e.ip = s.ip WHERE {where}
            ORDER BY s.last_seen DESC LIMIT 1000""", (sel, *ca))
        info = rows[0] if rows else None
        rules = self.q(f"""SELECT d.rule_id, COALESCE(r.title, d.rule_id) title, r.level, COUNT(*) n,
                                  COUNT(DISTINCT d.src_ip) ips
                           FROM detections d JOIN ip_enrich e ON e.ip = d.src_ip LEFT JOIN rules r ON r.id = d.rule_id
                           WHERE {key} = ? GROUP BY d.rule_id ORDER BY n DESC LIMIT 20""", (sel,))
        return self.v.render("netgroup.html", kind=kind, title=title, param=param, sel=str(sel), rows=rows, info=info,
                             rules=rules, cats=ipcat.cats_for(self.v.db, [r["ip"] for r in rows]), xcat=xcat,
                             categories=ipcat.classifier().categories, nav=kind)

    # ---------------------------------------------------------------- POSTs
    @staticmethod
    def _ip(form) -> str:
        try:
            return str(ipaddress.ip_address(str(form.get("ip", "")).strip()[:64]))
        except ValueError:
            raise web.HTTPBadRequest(text="invalid IP address")

    async def override(self, request: web.Request):
        form = await request.post()
        ip = self._ip(form)
        cat = str(form.get("category", ""))
        if cat and cat not in ipcat.classifier().categories:
            raise web.HTTPBadRequest(text="unknown category")
        with self.lock:
            ipcat.set_override(self.rw, ip, cat, str(form.get("note", "")).strip(), self.admin_user)
        print(f"[admin] category of {ip} set to {cat or 'automatic'} by {self.admin_user}", flush=True)
        raise web.HTTPSeeOther(f"/attacker?ip={ip}&ssh=1")

    async def relookup(self, request: web.Request):
        ip = self._ip(await request.post())
        with self.lock:
            ipcat.request_lookup(self.rw, ip)
        raise web.HTTPSeeOther(f"/attacker?ip={ip}&ssh=1")
