"""Own appearance: accent colour, background and logo."""
import base64
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "aiverslag"))

from kern import uiterlijk  # noqa: E402

PNG = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 40).decode()


@pytest.fixture(autouse=True)
def opslag(tmp_path, monkeypatch):
    monkeypatch.setattr(uiterlijk, "OPSLAG", str(tmp_path))


def test_nothing_chosen_changes_nothing():
    assert uiterlijk.stijl().strip() == ""


@pytest.mark.parametrize("kleur", ["#000000", "#ffffff", "#1f6fd1", "#ffff00", "#0000ff"])
def test_accent_is_readable_in_both_themes(kleur):
    rgb = tuple(int(kleur[i:i + 2], 16) for i in (1, 3, 5))
    for thema, vlak in uiterlijk.VLAK.items():
        assert uiterlijk.contrast(uiterlijk.leesbaar(rgb, thema), vlak) >= uiterlijk.CONTRAST


def test_background_off_keeps_the_image():
    uiterlijk.zet({"achtergrond": PNG, "achtergrond_aan": True})
    assert "uiterlijk/achtergrond" in uiterlijk.stijl()
    d = uiterlijk.zet({"achtergrond_aan": False})
    assert d["achtergrond"] and "uiterlijk/achtergrond" not in uiterlijk.stijl()


def test_logo_and_colour_can_be_removed():
    uiterlijk.zet({"logo": PNG, "accent": "#A78BFA"})
    assert uiterlijk.info()["accent"] == "#a78bfa" and ".brand" in uiterlijk.stijl()
    uiterlijk.zet({"logo": None, "accent": None})
    assert uiterlijk.stijl().strip() == ""


@pytest.mark.parametrize("body", [{"accent": "red;}body{display:none"}, {"accent": 5}, {"dekking": 200}, {"dekking": True}, {"logo": "%%"},
                                  {"logo": base64.b64encode(b"<svg onload=alert(1)>").decode()},
                                  {"logo": base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"0" * 400_000).decode()}])
def test_bad_input_is_refused(body):
    with pytest.raises(ValueError):
        uiterlijk.zet(body)
    assert uiterlijk.stijl().strip() == ""


def test_only_known_names_are_served():
    assert uiterlijk.beeld("uiterlijk.json") is None and uiterlijk.beeld("../x") is None
