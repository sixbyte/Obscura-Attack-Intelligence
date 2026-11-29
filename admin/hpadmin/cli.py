"""Maintenance commands, run inside the admin container:

    docker compose exec admin python -m hpadmin.cli show-allowlist
    docker compose exec admin python -m hpadmin.cli reset-allowlist   # lost access? remove the Settings allowlist
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys

from .access import SETTING_KEY


def main(argv: list[str]) -> int:
    db = os.path.join(os.environ.get("ADMIN_DATA_DIR", "/data"), "admin.sqlite3")
    cmd = argv[0] if argv else ""
    if cmd not in ("show-allowlist", "reset-allowlist"):
        print(__doc__.strip())
        return 2
    conn = sqlite3.connect(db, timeout=30)
    try:
        if cmd == "reset-allowlist":
            with conn:
                conn.execute("DELETE FROM state WHERE k=?", (SETTING_KEY,))
            print("admin allowlist removed (only ADMIN_ALLOW_CIDRS from .env still applies, if set)")
        else:
            row = conn.execute("SELECT v FROM state WHERE k=?", (SETTING_KEY,)).fetchone()
            print(json.dumps(json.loads(row[0]) if row else []))
            env = os.environ.get("ADMIN_ALLOW_CIDRS", "")
            if env:
                print(f"ADMIN_ALLOW_CIDRS={env}")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
