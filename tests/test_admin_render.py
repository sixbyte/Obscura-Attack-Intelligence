"""The admin UI must never emit attacker data as live HTML."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "admin"))

import jinja2  # noqa: E402
from hpadmin.app import visible, csv_cell  # noqa: E402


def test_visible_escapes_bidi_and_controls():
    s = visible("a‮b\x1b[31mc​d")
    assert "‮" not in s and "\x1b" not in s and "​" not in s
    assert "\\u202e" in s and "\\x1b" in s


def test_autoescape():
    env = jinja2.Environment(autoescape=True)
    env.filters["vis"] = visible
    out = env.from_string("<td>{{ v|vis }}</td>").render(v='<script>alert(1)</script>"\'')
    assert "<script>" not in out and "&lt;script&gt;" in out


def test_csv_formula_injection():
    assert csv_cell("=cmd|' /C calc'!A0").startswith("'")
    assert csv_cell("+1").startswith("'")
    assert csv_cell("normal") == "normal"
