"""rules-updater: fetches the official rule set from GitHub on request.

Runs in its own container (same image as the admin UI, non-root, read-only
root FS) on its own network, which the egress guard limits to outbound TCP 443.
It talks to the admin UI only through the shared ``/sync`` volume:

  admin writes   /sync/request.json   {"id": "...", "action": "fetch"}
  updater writes /sync/status.json    {"id", "state": "running|done|error", "sha", ...}
                 /sync/staged/<sha>/  the rules/ tree of that commit (YAML files only)

Safety
  * only https://api.github.com and https://codeload.github.com, TLS verified,
    redirects refused, response sizes capped
  * the repository and branch come from configuration, never from the request
  * the tarball is never extracted as such: only regular *.yml files under
    rules/ are copied out, with path, size and count limits
  * nothing is applied here - the admin UI validates the staged files and a
    person decides to apply them
"""
from __future__ import annotations

import gzip
import io
import json
import os
import re
import shutil
import ssl
import tarfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

SYNC = os.environ.get("RULES_SYNC_DIR", "/sync")
REPO = os.environ.get("RULES_REPO", "sixbyte/Obscura-Attack-Intelligence")
BRANCH = os.environ.get("RULES_BRANCH", "main")
ALLOWED_HOSTS = ("api.github.com", "codeload.github.com")
MAX_TARBALL = 30 * 1024 * 1024
MAX_FILE = 64 * 1024
MAX_FILES = 2000
REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}$")
BRANCH_RE = re.compile(r"^[A-Za-z0-9_.\-/]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REL_RE = re.compile(r"^rules/[a-z0-9_\-]{1,32}/[A-Za-z0-9_.\-]{1,100}\.ya?ml$")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects are not followed", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()),
                                     urllib.request.ProxyHandler({}))


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def get(url: str, accept: str, limit: int) -> bytes:
    host = urllib.request.urlparse(url).hostname
    if not url.startswith("https://") or host not in ALLOWED_HOSTS:
        raise ValueError(f"host not allowed: {host}")
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "obscura-rules-updater"})
    with OPENER.open(req, timeout=30) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response too large")
    return data


def fetch(staged_root: str) -> dict:
    if not REPO_RE.match(REPO) or not BRANCH_RE.match(BRANCH):
        raise ValueError("invalid RULES_REPO / RULES_BRANCH")
    sha = get(f"https://api.github.com/repos/{REPO}/commits/{BRANCH}", "application/vnd.github.sha", 100) \
        .decode("ascii", "replace").strip()
    if not SHA_RE.match(sha):
        raise ValueError("unexpected commit id from GitHub")
    meta = {}
    try:
        info = json.loads(get(f"https://api.github.com/repos/{REPO}/commits/{sha}", "application/vnd.github+json",
                              2 * 1024 * 1024))
        c = info.get("commit") or {}
        meta = {"message": str(c.get("message", ""))[:500],
                "date": str((c.get("committer") or {}).get("date", ""))[:40]}
    except Exception:
        pass
    blob = get(f"https://codeload.github.com/{REPO}/tar.gz/{sha}", "application/gzip", MAX_TARBALL)
    raw = gzip.GzipFile(fileobj=io.BytesIO(blob)).read(MAX_TARBALL * 4 + 1)
    if len(raw) > MAX_TARBALL * 4:
        raise ValueError("archive too large")
    out = os.path.join(staged_root, sha)
    tmp = out + ".tmp"
    count = extract_rules(raw, tmp)
    shutil.rmtree(out, ignore_errors=True)
    os.replace(tmp, out)
    # keep only the 3 most recent staged commits
    dirs = sorted((d for d in os.listdir(staged_root) if SHA_RE.match(d)),
                  key=lambda d: os.stat(os.path.join(staged_root, d)).st_mtime, reverse=True)
    for d in dirs[3:]:
        shutil.rmtree(os.path.join(staged_root, d), ignore_errors=True)
    return {"sha": sha, "files": count, "repo": REPO, "branch": BRANCH, **meta}


def extract_rules(raw_tar: bytes, dest_root: str) -> int:
    """Copy only regular rules/<service>/<name>.yml files out of an (uncompressed) tarball."""
    shutil.rmtree(dest_root, ignore_errors=True)
    os.makedirs(dest_root, mode=0o750)
    count = 0
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tar:
        for m in tar:
            if not m.isreg():
                continue  # no links, devices, directories
            parts = m.name.split("/", 1)
            if len(parts) != 2:
                continue
            rel = parts[1]
            if not REL_RE.match(rel) or ".." in rel or m.size > MAX_FILE:
                continue
            count += 1
            if count > MAX_FILES:
                raise ValueError("too many rule files")
            data = tar.extractfile(m).read(MAX_FILE + 1)
            dest = os.path.join(dest_root, rel[len("rules/"):])
            os.makedirs(os.path.dirname(dest), mode=0o750, exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data[:MAX_FILE])
    return count


def write_json(path: str, obj: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def main() -> None:
    if os.geteuid() == 0:
        raise SystemExit("refusing to run as root")
    staged = os.path.join(SYNC, "staged")
    os.makedirs(staged, mode=0o750, exist_ok=True)
    req_path, status_path = os.path.join(SYNC, "request.json"), os.path.join(SYNC, "status.json")
    print(f"[rules-updater] watching {req_path} (repo {REPO}@{BRANCH})", flush=True)
    last = None
    while True:
        time.sleep(2)
        try:
            with open(req_path, encoding="utf-8") as fh:
                req = json.load(fh)
        except (OSError, ValueError):
            continue
        rid = str(req.get("id", ""))[:64]
        if not rid or rid == last or req.get("action") != "fetch":
            continue
        last = rid
        write_json(status_path, {"id": rid, "state": "running", "started": now()})
        try:
            res = fetch(staged)
            write_json(status_path, {"id": rid, "state": "done", "finished": now(), **res})
            print(f"[rules-updater] staged {res['sha']} ({res['files']} files)", flush=True)
        except Exception as exc:
            write_json(status_path, {"id": rid, "state": "error", "finished": now(),
                                     "error": f"{type(exc).__name__}: {str(exc)[:300]}"})
            print(f"[rules-updater] error: {exc}", flush=True)


if __name__ == "__main__":
    main()
