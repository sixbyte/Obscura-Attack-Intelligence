"""The active official rule set: seeding from the repository bundle, staged
updates from GitHub (validated + diffed), apply and rollback.

Layout (admin-side volumes)
  /rules                 rules/ of the repository the stack was built from (read-only bind mount)
  /official/active       the rule set the detector uses (OFFICIAL_RULES_DIR)
  /official/backups/*    previous rule sets, newest 10 kept (rollback)
  /official/meta.json    where the active set came from (bundle or GitHub commit)
  /sync                  shared with the rules-updater container (request / status / staged commits)
"""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import uuid
from datetime import datetime, timezone

from .contrib import check_rule_file

BUNDLE = os.environ.get("BUNDLED_RULES_DIR", "/rules")
ROOT = os.environ.get("OFFICIAL_STATE_DIR", "/official")
ACTIVE = os.path.join(ROOT, "active")
BACKUPS = os.path.join(ROOT, "backups")
META = os.path.join(ROOT, "meta.json")
SYNC = os.environ.get("RULES_SYNC_DIR", "/sync")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
KEEP_BACKUPS = 10


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            v = json.load(fh)
        return v if isinstance(v, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def tree(root: str) -> dict[str, str]:
    """{'rules/<service>/<file>': text} for a rule directory."""
    out = {}
    if not os.path.isdir(root):
        return out
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            p = os.path.join(base, name)
            if name.endswith((".yml", ".yaml")) and os.path.isfile(p) and not os.path.islink(p):
                rel = "rules/" + os.path.relpath(p, root).replace(os.sep, "/")
                try:
                    with open(p, encoding="utf-8") as fh:
                        out[rel] = fh.read(64 * 1024)
                except (OSError, UnicodeDecodeError):
                    out[rel] = ""
            if len(out) >= 2000:
                return out
    return out


def digest(files: dict[str, str]) -> str:
    h = hashlib.sha256()
    for k in sorted(files):
        h.update(k.encode() + b"\0" + files[k].encode() + b"\0")
    return h.hexdigest()


def validate(files: dict[str, str]) -> list[str]:
    ids: dict = {}
    errs = []
    for rel, text in sorted(files.items()):
        errs += check_rule_file(rel, text, ids)
    return errs


def diff(old: dict[str, str], new: dict[str, str]) -> dict:
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    changed = sorted(k for k in set(old) & set(new) if old[k] != new[k])
    patches = {k: "".join(difflib.unified_diff(old[k].splitlines(True), new[k].splitlines(True),
                                              f"current/{k}", f"new/{k}", n=2))[:20000] for k in changed}
    return {"added": added, "removed": removed, "changed": changed, "patches": patches,
            "unchanged": len(set(old) & set(new)) - len(changed)}


def _install(files: dict[str, str], meta: dict, label: str) -> None:
    os.makedirs(BACKUPS, mode=0o750, exist_ok=True)
    if os.path.isdir(ACTIVE) and os.listdir(ACTIVE):
        cur = read_json(META)
        name = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{label}"
        dst = os.path.join(BACKUPS, name)
        shutil.copytree(ACTIVE, dst)
        write_json(os.path.join(dst, ".meta.json"), cur)
    tmp = ACTIVE + ".new"
    shutil.rmtree(tmp, ignore_errors=True)
    for rel, text in files.items():
        dest = os.path.join(tmp, rel[len("rules/"):])
        os.makedirs(os.path.dirname(dest), mode=0o750, exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            fh.write(text)
    os.makedirs(tmp, exist_ok=True)
    old = ACTIVE + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.isdir(ACTIVE):
        os.replace(ACTIVE, old)
    os.replace(tmp, ACTIVE)
    shutil.rmtree(old, ignore_errors=True)
    write_json(META, {**meta, "digest": digest(files), "files": len(files), "applied": now()})
    backups = sorted(os.listdir(BACKUPS), reverse=True)
    for b in backups[KEEP_BACKUPS:]:
        shutil.rmtree(os.path.join(BACKUPS, b), ignore_errors=True)


def seed_from_bundle() -> str | None:
    """On start: (re)install the repository's rules/ when it changed (e.g. after git pull)."""
    os.makedirs(ROOT, mode=0o750, exist_ok=True)
    bundle = tree(BUNDLE)
    if not bundle:
        return None
    meta = read_json(META)
    bh = digest(bundle)
    if meta.get("bundle_digest") == bh and os.path.isdir(ACTIVE):
        return None
    if validate(bundle):
        return "bundled rules failed validation - keeping the current rule set"
    _install(bundle, {"source": "bundle", "bundle_digest": bh}, "bundle")
    return f"installed {len(bundle)} bundled rules"


# ------------------------------------------------------------ GitHub flow
def request_fetch() -> str:
    os.makedirs(SYNC, exist_ok=True)
    rid = uuid.uuid4().hex
    write_json(os.path.join(SYNC, "request.json"), {"id": rid, "action": "fetch", "at": now()})
    return rid


def status() -> dict:
    st = read_json(os.path.join(SYNC, "status.json"))
    req = read_json(os.path.join(SYNC, "request.json"))
    if req.get("id") and req.get("id") != st.get("id"):
        return {"state": "queued", "id": req["id"], "at": req.get("at")}
    return st


def staged(sha: str) -> dict[str, str] | None:
    if not SHA_RE.match(sha or ""):
        return None
    d = os.path.join(SYNC, "staged", sha)
    return tree(d) if os.path.isdir(d) else None


def review(sha: str) -> dict | None:
    new = staged(sha)
    if new is None:
        return None
    cur = tree(ACTIVE)
    return {"sha": sha, "errors": validate(new), "diff": diff(cur, new), "count": len(new)}


def apply_github(sha: str, st: dict) -> tuple[bool, str]:
    new = staged(sha)
    if new is None:
        return False, "staged commit not found - check for updates again"
    errs = validate(new)
    if errs:
        return False, f"validation failed ({len(errs)} errors) - nothing changed"
    meta = read_json(META)
    _install(new, {"source": "github", "sha": sha, "repo": st.get("repo"), "branch": st.get("branch"),
                   "message": st.get("message"), "date": st.get("date"),
                   "bundle_digest": meta.get("bundle_digest")}, sha[:12])
    return True, f"applied {len(new)} rules from {sha[:12]}"


def backups() -> list[dict]:
    out = []
    if os.path.isdir(BACKUPS):
        for name in sorted(os.listdir(BACKUPS), reverse=True):
            d = os.path.join(BACKUPS, name)
            m = read_json(os.path.join(d, ".meta.json"))
            out.append({"name": name, "source": m.get("source") or "", "sha": m.get("sha") or "",
                        "files": len(tree(d)), "applied": m.get("applied") or ""})
    return out


def rollback(name: str) -> tuple[bool, str]:
    if not re.fullmatch(r"[0-9TZ]{16}-[a-z0-9]{1,16}", name or ""):
        return False, "invalid backup name"
    d = os.path.join(BACKUPS, name)
    files = tree(d)
    if not files:
        return False, "backup not found"
    m = read_json(os.path.join(d, ".meta.json"))
    cur = read_json(META)
    _install(files, {**m, "bundle_digest": cur.get("bundle_digest"), "rolled_back_from": cur.get("sha") or
                     cur.get("source")}, "rollback")
    return True, f"restored {len(files)} rules from {name}"
