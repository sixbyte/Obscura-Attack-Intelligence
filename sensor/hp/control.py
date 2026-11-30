"""Runtime settings handed to the sensor by the admin UI.

The admin container writes one small JSON file to the shared ``sensor-control`` volume,
which the sensor mounts read-only.  Nothing flows back: the sensor only reads the file,
re-checks it at most every few seconds, and accepts nothing but known values (an
unknown or malformed value falls back to the environment default).

    /control/sensor.json   {"web_decoy": "wordpress", "ssh_min_attempts": 1, "ssh_max_attempts": 3}
"""
from __future__ import annotations

import json
import os
import time

CONTROL_FILE = os.environ.get("SENSOR_CONTROL_FILE", "/control/sensor.json")
MAX_FILE_BYTES = 4096
CHECK_INTERVAL = 3.0  # seconds between two stat() calls
ATTEMPTS_MAX = 20


def _attempts(value, default: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return max(1, min(ATTEMPTS_MAX, value))


class Control:
    """Cached view of the control file, validated against the allowed values."""

    def __init__(self, defaults: dict, allowed_decoys: tuple[str, ...], path: str = CONTROL_FILE) -> None:
        self.defaults = dict(defaults)
        self.allowed_decoys = allowed_decoys
        self.path = path
        self._values = dict(defaults)
        self._stamp: tuple | None = None
        self._next_check = 0.0

    def _load(self) -> dict:
        out = dict(self.defaults)
        try:
            with open(self.path, "rb") as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
            if len(raw) > MAX_FILE_BYTES:
                return out
            data = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            return out
        if not isinstance(data, dict):
            return out
        decoy = data.get("web_decoy")
        if isinstance(decoy, str) and decoy in self.allowed_decoys:
            out["web_decoy"] = decoy
        lo = _attempts(data.get("ssh_min_attempts"), out["ssh_min_attempts"])
        hi = _attempts(data.get("ssh_max_attempts"), max(lo, out["ssh_max_attempts"]))
        out["ssh_min_attempts"], out["ssh_max_attempts"] = lo, max(lo, hi)
        return out

    def values(self) -> dict:
        now = time.monotonic()
        if now >= self._next_check:
            self._next_check = now + CHECK_INTERVAL
            try:
                st = os.stat(self.path)
                stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                stamp = None
            if stamp != self._stamp:
                self._stamp = stamp
                self._values = self._load() if stamp else dict(self.defaults)
        return self._values

    def get(self, key: str):
        return self.values()[key]
