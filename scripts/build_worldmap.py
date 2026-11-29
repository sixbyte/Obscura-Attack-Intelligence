#!/usr/bin/env python3
"""Convert Natural Earth country polygons into the compact SVG paths used by the dashboard map.

    python3 scripts/build_worldmap.py ne_110m_admin_0_countries.geojson > admin/hpadmin/worldmap.json

Input: Natural Earth 1:110m "Admin 0 - Countries" as GeoJSON (public domain, naturalearthdata.com;
https://github.com/nvkelso/natural-earth-vector/blob/master/geojson/ne_110m_admin_0_countries.geojson).
Output: {"w", "h", "source", "countries": {ISO-3166 alpha-2: {"name", "d"}}} with an equirectangular
projection, Antarctica removed and points closer than ~0.6 px merged.  Only the generated JSON is kept
in the repository; the admin UI renders it server-side as inline SVG.
"""
from __future__ import annotations

import json
import re
import sys

W = 1000.0
TOP, BOTTOM = 84.0, -58.0  # latitude crop (no Antarctica)
K = W / 360.0
H = round((TOP - BOTTOM) * K, 1)
MIN_STEP = 0.6


def project(lon: float, lat: float) -> tuple[float, float]:
    lat = max(BOTTOM, min(TOP, lat))
    return round((lon + 180.0) * K, 1), round((TOP - lat) * K, 1)


def ring_path(ring: list) -> str:
    pts = []
    for lon, lat, *_ in ring:
        p = project(lon, lat)
        if not pts or abs(p[0] - pts[-1][0]) + abs(p[1] - pts[-1][1]) >= MIN_STEP:
            pts.append(p)
    if len(pts) < 3:
        return ""
    fmt = lambda v: f"{v:g}"  # noqa: E731
    return "M" + "L".join(f"{fmt(x)} {fmt(y)}" for x, y in pts) + "Z"


def iso2(props: dict) -> str:
    for key in ("ISO_A2_EH", "ISO_A2", "WB_A2"):
        v = str(props.get(key) or "").upper()
        if re.fullmatch(r"[A-Z]{2}", v):
            return v
    return ""


def main() -> None:
    with open(sys.argv[1], encoding="utf-8") as fh:
        doc = json.load(fh)
    out: dict = {}
    for f in doc.get("features", []):
        props, geom = f.get("properties") or {}, f.get("geometry") or {}
        cc = iso2(props)
        if not cc or cc == "AQ":
            continue
        polys = geom.get("coordinates") or []
        if geom.get("type") == "Polygon":
            polys = [polys]
        d = "".join(ring_path(r) for poly in polys for r in poly)
        if not d:
            continue
        entry = out.setdefault(cc, {"name": str(props.get("NAME") or props.get("ADMIN") or cc)[:60], "d": ""})
        entry["d"] += d
    json.dump({"w": W, "h": H, "source": "Natural Earth 1:110m Admin 0 - Countries (public domain)",
               "countries": dict(sorted(out.items()))}, sys.stdout, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
