#!/usr/bin/env bash
# Export local detection rules (created in the UI or proposed by an LLM) into rules/
# so they can be committed and contributed with a pull request.
#
#   ./scripts/export-rules.sh              # enabled local rules
#   ./scripts/export-rules.sh --status all # every local rule
#   ./scripts/export-rules.sh --id <uuid>  # one rule
#
# Rules that contain sensitive data (captured attacker IPs, credentials, hashes,
# e-mail addresses) are NOT written; fix them in the UI first. Afterwards run
# scripts/validate_rules.py, fill in the TODOs, commit on a branch and open a PR.
set -euo pipefail
cd "$(dirname "$0")/.."

json=$(docker compose exec -T admin python -B -m hpadmin.contrib "$@")
python3 - "$json" <<'PY'
import json, os, sys
rows = json.loads(sys.argv[1])
written = skipped = 0
for r in rows:
    rid = r.get("id")
    if r.get("error"):
        print(f"SKIP {rid}: {r['error']}"); skipped += 1; continue
    if r.get("findings"):
        print(f"SKIP {r['path']} - sensitive data, fix the rule in the UI first:")
        for f in r["findings"]:
            print(f"     - {f}")
        skipped += 1
        continue
    path = r["path"]
    if not path.startswith("rules/") or ".." in path:
        print(f"SKIP {rid}: unexpected path {path}"); skipped += 1; continue
    if os.path.exists(path):
        print(f"SKIP {path}: file exists (rename the rule title or edit the file)"); skipped += 1; continue
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(r["yaml"])
    written += 1
    print(f"WROTE {path}")
    for w in r.get("warnings", []):
        print(f"     ! {w}")
    for t in r.get("test_failures", []):
        print(f"     x {t}")
print(f"{written} written, {skipped} skipped. Next: python scripts/validate_rules.py")
PY
