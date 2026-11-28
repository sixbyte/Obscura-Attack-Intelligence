"""Append-only JSON-lines event log with size-based rotation and field truncation.

Every value that originates from an attacker passes through ``clip`` so a single
event can never grow without bound, and the total on-disk footprint is capped at
``max_bytes * (backups + 1)``.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import threading
from typing import Any

from .config import Config


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def clip(value: Any, limit: int) -> Any:
    """Recursively truncate strings / bytes / containers."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "backslashreplace")
    if isinstance(value, str):
        if len(value) > limit:
            return value[:limit] + f"...[truncated {len(value) - limit} chars]"
        return value
    if isinstance(value, dict):
        out = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= 256:
                out["_truncated_keys"] = len(value) - 256
                break
            out[str(k)[:128]] = clip(v, limit)
        return out
    if isinstance(value, (list, tuple)):
        items = [clip(v, limit) for v in list(value)[:512]]
        if len(value) > 512:
            items.append(f"...[truncated {len(value) - 512} items]")
        return items
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return clip(str(value), limit)


def b64_preview(data: bytes, limit: int) -> str:
    return base64.b64encode(data[:limit]).decode("ascii")


class EventLog:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.dir = os.path.join(cfg.data_dir, "logs")
        os.makedirs(self.dir, mode=0o750, exist_ok=True)
        self.path = os.path.join(self.dir, "events.jsonl")
        self._lock = threading.Lock()
        self._fh = open(self.path, "a", encoding="ascii", buffering=1)
        os.chmod(self.path, 0o640)

    def _rotate(self) -> None:
        self._fh.close()
        last = f"{self.path}.{self.cfg.log_backups}"
        if os.path.exists(last):
            os.unlink(last)
        for i in range(self.cfg.log_backups - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")
        self._fh = open(self.path, "a", encoding="ascii", buffering=1)
        os.chmod(self.path, 0o640)

    def emit(self, proto: str, event: str, **fields: Any) -> None:
        rec = {
            "ts": now_iso(),
            "sensor": self.cfg.sensor_name,
            "proto": proto,
            "event": event,
        }
        rec.update(clip(fields, self.cfg.log_field_max))
        # ensure_ascii: no raw control / bidi characters ever reach the file
        line = json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                if self._fh.tell() + len(line) > self.cfg.log_max_bytes:
                    self._rotate()
                self._fh.write(line)
            except OSError:
                # disk full etc.: drop the event instead of crashing the sensor
                pass


class Quarantine:
    """Stores attacker supplied payloads by SHA-256, non-executable, size capped."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.dir = os.path.join(cfg.data_dir, "quarantine")
        os.makedirs(self.dir, mode=0o750, exist_ok=True)
        self._lock = threading.Lock()
        self._total = sum(
            e.stat().st_size for e in os.scandir(self.dir) if e.is_file(follow_symlinks=False)
        )

    def store(self, data: bytes) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        info = {
            "sha256": digest,
            "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "size": len(data),
            "stored": False,
        }
        if not self.cfg.quarantine or not data or len(data) > self.cfg.quarantine_max_file:
            return info
        # digest is hex only -> no path traversal possible
        path = os.path.join(self.dir, digest + ".bin")
        with self._lock:
            if os.path.exists(path):
                info["stored"] = True
                return info
            if self._total + len(data) > self.cfg.quarantine_max_total:
                return info
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                self._total += len(data)
                info["stored"] = True
            except OSError:
                pass
        return info


class ConnLimiter:
    """Caps concurrent connections globally and per source IP."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.total = 0
        self.per_ip: dict[str, int] = {}

    def acquire(self, ip: str) -> bool:
        if self.total >= self.cfg.max_conns_total:
            return False
        if self.per_ip.get(ip, 0) >= self.cfg.max_conns_per_ip:
            return False
        self.total += 1
        self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
        return True

    def release(self, ip: str) -> None:
        self.total = max(0, self.total - 1)
        n = self.per_ip.get(ip, 0) - 1
        if n <= 0:
            self.per_ip.pop(ip, None)
        else:
            self.per_ip[ip] = n
