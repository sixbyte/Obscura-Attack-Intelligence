"""Web decoys, the sensor control file and the SSH attempt tracker."""
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sensor"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from hp import control as hpcontrol  # noqa: E402
from hp.decoys import DECOYS, DecoySite  # noqa: E402
from hp.ssh_server import AttemptTracker  # noqa: E402
from hpadmin import settings  # noqa: E402


def test_every_decoy_renders_and_routes():
    for name in DECOYS:
        site = DecoySite(name, "Acme <Corp>", "srv01")
        assert site.name == name
        page = site.lookup("GET", "/some/unknown/path")
        assert page.status == 200 and page.body
        assert b"<Corp>" not in page.body  # the operator-set name is HTML-escaped too
        assert site.lookup("HEAD", "/").body == site.lookup("GET", "/").body
    assert sorted(DECOYS) == sorted(settings.WEB_DECOYS)


def test_wordpress_routes():
    wp = DecoySite("wordpress", "Acme", "srv01")
    assert b"WordPress" in wp.lookup("GET", "/").body
    assert b'name="pwd"' in wp.lookup("GET", "/wp-login.php").body
    assert b"login_error" in wp.lookup("POST", "/wp-login.php").body
    assert b"login_error" not in wp.lookup("GET", "/wp-login.php").body
    r = wp.lookup("GET", "/wp-admin/options.php")
    assert r.status == 302 and dict(r.headers)["Location"].startswith("/wp-login.php")
    assert b"faultCode" in wp.lookup("POST", "/xmlrpc.php").body
    assert json.loads(wp.lookup("GET", "/wp-json/wp/v2/users").body)[0]["slug"] == "admin"
    assert wp.lookup("GET", "/wp-content/themes/x/style.css").ctype == "text/css"


def test_portal_and_admin_login_always_fail():
    portal = DecoySite("portal", "Acme", "srv01")
    assert b'name="password"' in portal.lookup("GET", "/").body
    assert b"incorrect" in portal.lookup("POST", "/login").body
    assert b"incorrect" in portal.lookup("POST", "/anything").body
    assert b"reset link" in portal.lookup("POST", "/password/reset").body
    assert portal.lookup("GET", "/api/v1/users").status == 401
    admin = DecoySite("admin", "Acme", "srv01")
    assert b"Administration" in admin.lookup("GET", "/").body
    assert b"Invalid username or password" in admin.lookup("POST", "/admin/login").body


def test_control_file_validation(tmp_path):
    path = tmp_path / "sensor.json"
    defaults = {"web_decoy": "apache", "ssh_min_attempts": 1, "ssh_max_attempts": 1}
    c = hpcontrol.Control(defaults, DECOYS, str(path))
    assert c.values() == defaults  # no file yet
    settings.write_sensor_control({"web_decoy": "portal", "ssh_min_attempts": 2, "ssh_max_attempts": 4}, str(path))
    c._next_check = 0
    assert c.values() == {"web_decoy": "portal", "ssh_min_attempts": 2, "ssh_max_attempts": 4}
    assert oct(path.stat().st_mode & 0o777) == "0o644"
    path.write_text(json.dumps({"web_decoy": "../../etc/passwd", "ssh_min_attempts": 999, "ssh_max_attempts": "x"}))
    c._next_check = 0
    v = c.values()
    assert v["web_decoy"] == "apache" and v["ssh_min_attempts"] == 20 and v["ssh_max_attempts"] == 20
    path.write_text("[not json")
    c._next_check = 0
    assert c.values() == defaults
    path.write_text("x" * 10000)
    c._next_check = 0
    assert c.values() == defaults


def test_admin_sensor_settings_validation(tmp_path):
    ok, errs = settings.validate_sensor({"web_decoy": "wordpress", "ssh_min_attempts": "1", "ssh_max_attempts": "3"})
    assert not errs and ok == {"web_decoy": "wordpress", "ssh_min_attempts": 1, "ssh_max_attempts": 3}
    for bad in ({"web_decoy": "evil", "ssh_min_attempts": "1", "ssh_max_attempts": "1"},
                {"web_decoy": "admin", "ssh_min_attempts": "4", "ssh_max_attempts": "2"},
                {"web_decoy": "admin", "ssh_min_attempts": "0", "ssh_max_attempts": "2"},
                {"web_decoy": "admin", "ssh_min_attempts": "1", "ssh_max_attempts": "99"}):
        assert settings.validate_sensor(bad)[1]
    assert settings.sensor_control(str(tmp_path / "missing.json"))["from_file"] is False


def test_attempt_tracker_random_threshold_across_connections():
    t = AttemptTracker(3600, random.Random(1))
    needs = set()
    for i in range(200):
        ip = f"198.51.100.{i}"
        results = [t.attempt(ip, ("root", f"pw{n}"), 1, 3, now=0)[0] for n in range(3)]
        first_ok = results.index(True) + 1  # success on attempt 1, 2 or 3
        needs.add(first_ok)
        assert results[:first_ok - 1] == [False] * (first_ok - 1)
    assert needs == {1, 2, 3}


def test_attempt_tracker_accepted_credential_keeps_working():
    t = AttemptTracker(3600, random.Random(2))
    ip = "203.0.113.5"
    while not t.attempt(ip, ("root", "x"), 3, 3, now=0)[0]:
        pass
    assert t.attempt(ip, ("root", "x"), 3, 3, now=10)[0]          # same credential: immediately
    assert not t.attempt(ip, ("root", "other"), 3, 3, now=11)[0]  # another one: new round
    # forgotten after the window
    assert not t.attempt(ip, ("root", "x"), 3, 3, now=10000)[0]


def test_attempt_tracker_first_try_and_list_mode():
    t = AttemptTracker(3600)
    assert t.attempt("192.0.2.1", ("a", "b"), 1, 1, now=0)[0]
    allowed = {("root", "root")}
    t2 = AttemptTracker(3600)
    assert not t2.attempt("192.0.2.2", ("root", "nope"), 1, 1, require=lambda c: c in allowed, now=0)[0]
    assert t2.attempt("192.0.2.2", ("root", "root"), 1, 1, require=lambda c: c in allowed, now=0)[0]


def test_attempt_tracker_is_bounded():
    t = AttemptTracker(3600)
    t.MAX_IPS = 50
    for i in range(500):
        t.attempt(f"10.0.{i // 256}.{i % 256}", ("u", "p"), 2, 5, now=i)
    assert len(t.ips) == 50
