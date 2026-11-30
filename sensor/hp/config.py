"""Configuration from environment variables with strict validation."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _int(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.environ.get(name, "")
    try:
        val = int(raw) if raw.strip() else default
    except ValueError:
        val = default
    return max(lo, min(hi, val))


def _str(name: str, default: str, maxlen: int = 256) -> str:
    val = os.environ.get(name, default)
    # strip control characters; config values end up in protocol banners
    val = "".join(ch for ch in val if ch.isprintable())
    return val[:maxlen] or default


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Config:
    sensor_name: str
    data_dir: str
    # listeners (ports *inside* the container; host ports are mapped by docker)
    http_port: int
    https_port: int
    ssh_port: int
    enable_http: bool
    enable_https: bool
    enable_ssh: bool
    # HTTP
    http_server_header: str
    http_max_header_bytes: int
    http_max_body_bytes: int
    http_log_body_bytes: int
    http_timeout: int
    tls_cn: str
    web_decoy: str      # apache | wordpress | portal | admin (default when the admin UI set nothing)
    web_site_name: str  # site / company name shown on the decoy pages
    # SSH
    ssh_version: str
    ssh_hostname: str
    ssh_auth_mode: str  # any | list | none
    ssh_min_attempts: int
    ssh_max_attempts: int  # each source IP succeeds after a random number of attempts in [min, max]
    ssh_attempt_window: int  # seconds an IP's attempt count is remembered across connections
    ssh_login_timeout: int
    ssh_idle_timeout: int
    ssh_max_session: int
    ssh_max_cmds: int
    # global limits
    max_conns_total: int
    max_conns_per_ip: int
    # logging
    log_max_bytes: int
    log_backups: int
    log_field_max: int
    # payload quarantine
    quarantine: bool
    quarantine_max_file: int
    quarantine_max_total: int


def load() -> Config:
    auth_mode = _str("SSH_AUTH_MODE", "any").lower()
    if auth_mode not in ("any", "list", "none"):
        auth_mode = "any"
    web_decoy = _str("WEB_DECOY", "apache", 32).lower()
    if web_decoy not in ("apache", "wordpress", "portal", "admin"):
        web_decoy = "apache"
    min_att = _int("SSH_MIN_ATTEMPTS", 1, 1, 20)
    return Config(
        sensor_name=_str("SENSOR_NAME", "sensor-1", 64),
        data_dir=_str("DATA_DIR", "/data"),
        http_port=_int("HP_HTTP_PORT", 8080, 1, 65535),
        https_port=_int("HP_HTTPS_PORT", 8443, 1, 65535),
        ssh_port=_int("HP_SSH_PORT", 2222, 1, 65535),
        enable_http=_bool("ENABLE_HTTP", True),
        enable_https=_bool("ENABLE_HTTPS", True),
        enable_ssh=_bool("ENABLE_SSH", True),
        http_server_header=_str("HTTP_SERVER_HEADER", "Apache/2.4.58 (Ubuntu)", 128),
        http_max_header_bytes=_int("HTTP_MAX_HEADER_BYTES", 32 * 1024, 1024, 256 * 1024),
        http_max_body_bytes=_int("HTTP_MAX_BODY_BYTES", 1024 * 1024, 0, 16 * 1024 * 1024),
        http_log_body_bytes=_int("HTTP_LOG_BODY_BYTES", 16 * 1024, 0, 256 * 1024),
        http_timeout=_int("HTTP_TIMEOUT", 15, 2, 120),
        tls_cn=_str("TLS_CN", "localhost", 64),
        web_decoy=web_decoy,
        web_site_name=_str("WEB_SITE_NAME", "Halcyon Systems", 64),
        ssh_version=_str("SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", 128),
        ssh_hostname=_str("SSH_HOSTNAME", "srv01", 64),
        ssh_auth_mode=auth_mode,
        ssh_min_attempts=min_att,
        ssh_max_attempts=max(min_att, _int("SSH_MAX_ATTEMPTS", min_att, 1, 20)),
        ssh_attempt_window=_int("SSH_ATTEMPT_WINDOW", 3600, 60, 86400),
        ssh_login_timeout=_int("SSH_LOGIN_TIMEOUT", 60, 5, 600),
        ssh_idle_timeout=_int("SSH_IDLE_TIMEOUT", 300, 10, 3600),
        ssh_max_session=_int("SSH_MAX_SESSION", 1800, 30, 86400),
        ssh_max_cmds=_int("SSH_MAX_CMDS", 500, 1, 10000),
        max_conns_total=_int("MAX_CONNS_TOTAL", 512, 1, 10000),
        max_conns_per_ip=_int("MAX_CONNS_PER_IP", 16, 1, 1000),
        log_max_bytes=_int("LOG_MAX_BYTES", 50 * 1024 * 1024, 1024 * 1024, 2 * 1024 ** 3),
        log_backups=_int("LOG_BACKUPS", 5, 1, 100),
        log_field_max=_int("LOG_FIELD_MAX", 8192, 256, 1024 * 1024),
        quarantine=_bool("QUARANTINE", True),
        quarantine_max_file=_int("QUARANTINE_MAX_FILE", 1024 * 1024, 1024, 64 * 1024 * 1024),
        quarantine_max_total=_int("QUARANTINE_MAX_TOTAL", 200 * 1024 * 1024, 1024 * 1024, 20 * 1024 ** 3),
    )
