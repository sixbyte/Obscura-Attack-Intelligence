"""Admin UI exposure: Host names, source-IP allowlist, lock-out protection, proxies, throttling."""
import asyncio
import base64
import json
import os
import sqlite3
import subprocess
import sys

import pytest

ADMIN = os.path.join(os.path.dirname(__file__), "..", "admin")
sys.path.insert(0, ADMIN)

from aiohttp.test_utils import TestClient, TestServer  # noqa: E402

from hpadmin import access as acc_mod  # noqa: E402
from hpadmin.access import Access, parse_cidrs  # noqa: E402
from hpadmin.app import build_app, csrf_token  # noqa: E402

PW = "test-password-123456"
AUTH = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}
ENV_KEYS = ("ADMIN_BIND", "ADMIN_ALLOWED_HOSTS", "ADMIN_ALLOW_CIDRS", "ADMIN_TRUSTED_PROXIES")


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ENV_KEYS:
        monkeypatch.delenv(k, raising=False)


# --------------------------------------------------------------------- unit
def test_parse_cidrs():
    ok, errs = parse_cidrs(["203.0.113.7", "2001:db8::/48", "10.0.0.5/8", "# comment", "", "203.0.113.7/32"])
    assert ok == ["203.0.113.7/32", "2001:db8::/48", "10.0.0.0/8"] and not errs
    assert parse_cidrs(["999.1.1.1", "evil; rm"])[1]


def test_host_check_modes(monkeypatch):
    a = Access()
    assert not a.exposed and a.host_ok("127.0.0.1") and a.host_ok("localhost") and a.host_ok("[::1]")
    assert not a.host_ok("admin.example") and not a.host_ok("203.0.113.5")
    monkeypatch.setenv("ADMIN_BIND", "0.0.0.0")
    assert not Access().host_ok("admin.example")  # exposed but not listed: still refused
    monkeypatch.setenv("ADMIN_ALLOWED_HOSTS", "Admin.Example, 203.0.113.5,2001:db8::1")
    a = Access()
    assert a.exposed and a.host_ok("admin.example") and a.host_ok("203.0.113.5") and a.host_ok("[2001:db8::1]")
    assert not a.host_ok("evil.example") and a.host_ok("localhost")


def test_client_ip_ignores_untrusted_xff(monkeypatch):
    assert Access().client_ip("198.51.100.7", "127.0.0.1") == "198.51.100.7"
    monkeypatch.setenv("ADMIN_TRUSTED_PROXIES", "172.31.251.1")
    a = Access()
    assert a.client_ip("172.31.251.1", "1.1.1.1, 203.0.113.9") == "203.0.113.9"  # right-most untrusted hop
    assert a.client_ip("172.31.251.1", "203.0.113.9, 172.31.251.1") == "203.0.113.9"
    assert a.client_ip("198.51.100.7", "203.0.113.9") == "198.51.100.7"           # peer is not a proxy
    assert a.client_ip("172.31.251.1", "garbage") == "172.31.251.1"


def test_allowlist_rules(monkeypatch):
    a = Access()
    assert a.ip_allowed("198.51.100.7", [])                          # no list = no restriction
    assert not a.ip_allowed("198.51.100.7", ["203.0.113.0/24"])
    assert a.ip_allowed("203.0.113.44", ["203.0.113.0/24"])
    assert a.ip_allowed("::ffff:203.0.113.44", ["203.0.113.0/24"])   # IPv4-mapped peer
    assert a.ip_allowed("127.0.0.1", ["203.0.113.0/24"]) and a.ip_allowed("::1", ["203.0.113.0/24"])
    monkeypatch.setenv("ADMIN_ALLOW_CIDRS", "198.51.100.7")          # recovery / always allowed
    assert Access().ip_allowed("198.51.100.7", ["203.0.113.0/24"])
    assert not Access().ip_allowed("198.51.100.8", [])               # env alone also restricts


def test_failed_login_throttle_is_per_ip():
    a = Access()
    for _ in range(10):
        a.failed("198.51.100.7")
    assert a.blocked("198.51.100.7") and not a.blocked("198.51.100.8")


def test_gateway_parsing(tmp_path, monkeypatch):
    route = tmp_path / "route"
    route.write_text("Iface\tDestination\tGateway\tFlags\n"
                     "eth0\t00000000\t01FB1FAC\t0003\neth0\t00FB1FAC\t00000000\t0001\n")
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: real_open(route if p == "/proc/net/route" else p, *a, **k))
    assert acc_mod.default_gateway() == "172.31.251.1"


# ------------------------------------------------------------- through HTTP
def run(tmp_path, monkeypatch, fn, **env):
    base = {"ADMIN_DATA_DIR": str(tmp_path), "SENSOR_LOG_DIR": str(tmp_path / "logs"),
            "WIN_LOG_DIR": str(tmp_path / "nowin"), "ADMIN_PASSWORD": PW, "MCP_ENABLED": "false",
            "OFFICIAL_RULES_DIR": str(tmp_path / "official"), "ENRICH_ENABLED": "false",
            "ADMIN_TRUSTED_PROXIES": "127.0.0.1"}  # lets the tests act as other clients via X-Forwarded-For
    for k, v in {**base, **env}.items():
        monkeypatch.setenv(k, v)

    async def main():
        client = TestClient(TestServer(build_app()))
        await client.start_server()
        try:
            await fn(client)
        finally:
            await client.close()
    asyncio.run(main())


def as_client(client, ip=None, host=None, **extra):
    h = dict(AUTH, **extra)
    h["Host"] = host or f"127.0.0.1:{client.port}"
    if ip:
        h["X-Forwarded-For"] = ip
    return h


def post_access(client, text, ip=None, csrf=True):
    host = f"127.0.0.1:{client.port}"
    data = {"allow_cidrs": text, **({"csrf": csrf_token(PW)} if csrf else {})}
    return client.post("/settings/access", data=data, allow_redirects=False,
                       headers=as_client(client, ip, Origin=f"http://{host}", **{"Sec-Fetch-Site": "same-origin"}))


def test_allowlist_enforced_and_lockout_refused(tmp_path, monkeypatch):
    async def t(client):
        me, other = "203.0.113.9", "198.51.100.66"
        r = await client.get("/settings", headers=as_client(client, me))
        assert r.status == 200 and f"<code>{me}</code>" in await r.text()          # "your address"
        assert (await post_access(client, "198.51.100.0/24", csrf=False, ip=me)).status == 403
        r = await post_access(client, "198.51.100.0/24", ip=me)                     # would lock me out
        assert r.status == 200 and "would not be allowed" in await r.text()
        assert (await client.get("/", headers=as_client(client, other))).status == 200  # nothing saved
        r = await post_access(client, "203.0.113.0/24\n2001:db8::/32", ip=me)
        assert r.status == 303
        assert (await client.get("/", headers=as_client(client, me))).status == 200
        r = await client.get("/", headers=as_client(client, other))
        assert r.status == 403 and "source address not allowed" in await r.text()
        no_auth = {"Host": f"127.0.0.1:{client.port}", "X-Forwarded-For": other}
        assert (await client.get("/", headers=no_auth)).status == 403             # checked before auth
        assert (await client.get("/", headers=as_client(client))).status == 200   # loopback always allowed
        r = await post_access(client, "", ip=me)                                   # empty = unrestricted
        assert r.status == 303
        assert (await client.get("/", headers=as_client(client, other))).status == 200
    run(tmp_path, monkeypatch, t)
    db = sqlite3.connect(str(tmp_path / "admin.sqlite3"))
    assert json.loads(db.execute("SELECT v FROM state WHERE k=?", (acc_mod.SETTING_KEY,)).fetchone()[0]) == []


def test_xff_not_trusted_without_proxy_setting(tmp_path, monkeypatch):
    async def t(client):
        r = await post_access(client, "203.0.113.0/24", ip="203.0.113.9")
        assert r.status == 303
        # 127.0.0.1 is a trusted proxy here, so its X-Forwarded-For is used
        assert (await client.get("/", headers=as_client(client, "198.51.100.66"))).status == 403
    run(tmp_path, monkeypatch, t)
    # without a trusted proxy a forged X-Forwarded-For changes nothing: the peer (loopback) counts

    async def t2(client):
        assert (await client.get("/", headers=as_client(client, "198.51.100.66"))).status == 200
        r = await client.get("/settings", headers=as_client(client, "198.51.100.66"))
        assert "via proxy" not in await r.text()
    run(tmp_path, monkeypatch, t2, ADMIN_TRUSTED_PROXIES="")


def test_host_header_in_both_modes(tmp_path, monkeypatch):
    async def local(client):
        assert (await client.get("/", headers=as_client(client, host="admin.example"))).status == 421
    run(tmp_path, monkeypatch, local)

    async def exposed(client):
        r = await client.get("/", headers=as_client(client, host=f"admin.example:{client.port}"))
        assert r.status == 200
        assert "Plain HTTP over the network" in await r.text()                     # warning banner
        assert (await client.get("/", headers=as_client(client, host="evil.example"))).status == 421
        r = await client.get("/", headers=as_client(client))
        assert "Plain HTTP over the network" not in await r.text()                 # loopback / SSH tunnel
    run(tmp_path, monkeypatch, exposed, ADMIN_BIND="0.0.0.0", ADMIN_ALLOWED_HOSTS="admin.example")


def test_env_recovery_and_cli(tmp_path, monkeypatch):
    async def lock(client):
        assert (await post_access(client, "203.0.113.0/24", ip="203.0.113.9")).status == 303
        assert (await client.get("/", headers=as_client(client, "198.51.100.66"))).status == 403
    run(tmp_path, monkeypatch, lock)

    async def recovered(client):
        assert (await client.get("/", headers=as_client(client, "198.51.100.66"))).status == 200
    run(tmp_path, monkeypatch, recovered, ADMIN_ALLOW_CIDRS="198.51.100.66")
    out = subprocess.run([sys.executable, "-m", "hpadmin.cli", "reset-allowlist"], cwd=ADMIN, capture_output=True,
                         text=True, env={**os.environ, "ADMIN_DATA_DIR": str(tmp_path)})
    assert out.returncode == 0 and "removed" in out.stdout
    db = sqlite3.connect(str(tmp_path / "admin.sqlite3"))
    assert db.execute("SELECT COUNT(*) FROM state WHERE k=?", (acc_mod.SETTING_KEY,)).fetchone()[0] == 0
