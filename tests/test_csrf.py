"""CSRF / origin checks for the admin UI forms and the MCP endpoint."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

from aiohttp.test_utils import make_mocked_request  # noqa: E402

from hpadmin.app import _origin_ok  # noqa: E402


def req(**h):
    return make_mocked_request("POST", "/rules/updates/check", headers={"Host": "127.0.0.1:9000", **h})


def test_same_origin_browser_post_through_tunnel():
    assert _origin_ok(req(Origin="http://127.0.0.1:9000", **{"Sec-Fetch-Site": "same-origin"}), True)
    assert _origin_ok(req(Referer="http://127.0.0.1:9000/rules/updates"), True)
    # browsers with a strict referrer policy send "Origin: null" but still mark the request same-origin
    assert _origin_ok(req(Origin="null", **{"Sec-Fetch-Site": "same-origin"}), True)


def test_cross_site_and_rebinding_rejected():
    assert not _origin_ok(req(Origin="https://evil.example", **{"Sec-Fetch-Site": "cross-site"}), True)
    assert not _origin_ok(req(Origin="http://127.0.0.1:9000", **{"Sec-Fetch-Site": "cross-site"}), True)
    assert not _origin_ok(req(Origin="http://127.0.0.1:8088"), True)      # other local port / app
    assert not _origin_ok(req(Origin="http://evil.example:9000"), True)
    assert not _origin_ok(req(), True)                                    # no source at all
    assert not _origin_ok(req(Origin="null"), True)


def test_mcp_non_browser_clients_allowed():
    assert _origin_ok(req(), False)
    assert not _origin_ok(req(Origin="https://evil.example"), False)
