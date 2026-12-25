"""Display names (aliases) for PiVPN clients."""
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ["PIVPN_DEV"] = "1"
os.environ["PIVPN_ROOT"] = str(ROOT / "dev")

from app import create_app, routes  # noqa: E402
from app.services import aliases  # noqa: E402


@pytest.fixture(autouse=True)
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PIVPN_WEB_STATE", str(tmp_path))
    return tmp_path


@pytest.fixture()
def client():
    app = create_app()
    app.config.update(TESTING=True)
    c = app.test_client()
    c.post("/login", data={"user": "pi", "password": "x"})
    return c


# --- suggesting a short PiVPN name -------------------------------------------

@pytest.mark.parametrize("display, expected", [
    ("Max's iPhone 15 Pro", "maxs-iphone-15"),
    ("Living Room Apple TV", "living-room-app"),
    ("iPad", "ipad"),
    ("  Oma  Tablet ", "oma-tablet"),
    ("2nd Mac", "d2nd-mac"),
    ("Ünïcode Ñame", "unicode-name"),
])
def test_suggest_name_fits_pivpn_rules(display, expected):
    assert aliases.suggest_name(display, existing=set()) == expected


def test_suggest_name_is_unique():
    taken = {"ipad", "ipad-2"}
    assert aliases.suggest_name("iPad", existing=taken) == "ipad-3"
    long_taken = {"living-room-app"}
    assert aliases.suggest_name("Living Room Apple TV", existing=long_taken) == "living-room-a-2"


def test_suggest_name_never_empty():
    assert aliases.suggest_name("!!!", existing=set()) == "client"


# --- storage -------------------------------------------------------------------

def test_set_get_remove_roundtrip(state_dir):
    aliases.set_alias("ipad", "Max's iPad")
    assert aliases.get_alias("ipad") == "Max's iPad"
    assert aliases.load_aliases() == {"ipad": "Max's iPad"}
    assert (state_dir / "aliases.json").exists()
    aliases.remove_alias("ipad")
    assert aliases.get_alias("ipad") is None


def test_alias_is_trimmed_and_capped():
    aliases.set_alias("x", "   " + "A" * 100 + "  ")
    assert aliases.get_alias("x") == "A" * 64


def test_empty_alias_clears_it():
    aliases.set_alias("x", "Something")
    aliases.set_alias("x", "   ")
    assert aliases.get_alias("x") is None


def test_missing_or_broken_file_means_no_aliases(state_dir):
    assert aliases.load_aliases() == {}
    (state_dir / "aliases.json").write_text("{not json")
    assert aliases.load_aliases() == {}


def test_download_filename_from_alias():
    assert aliases.download_filename("ipad", "Max's iPad", ".conf") == "Max's iPad.conf"
    assert aliases.download_filename("ipad", 'a/b\\c:d*e?"f<g>h|', ".conf") == "abcdefgh.conf"
    assert aliases.download_filename("ipad", None, ".conf") == "ipad.conf"
    assert aliases.download_filename("ipad", "///", ".conf") == "ipad.conf"


# --- web routes ---------------------------------------------------------------

def test_new_client_with_only_a_display_name(client, monkeypatch):
    made = {}
    monkeypatch.setattr(routes, "create_client", lambda n, d, p: (made.setdefault("name", n), (True, "ok"))[1])
    r = client.post("/clients/new", data={"alias": "Living Room Apple TV", "name": ""})
    assert r.status_code == 302
    assert made["name"] == "living-room-app"
    assert aliases.get_alias("living-room-app") == "Living Room Apple TV"


def test_new_client_with_both_names(client, monkeypatch):
    monkeypatch.setattr(routes, "create_client", lambda n, d, p: (True, "ok"))
    client.post("/clients/new", data={"alias": "Oma's Tablet", "name": "oma-tab"})
    assert aliases.get_alias("oma-tab") == "Oma's Tablet"


def test_failed_create_stores_no_alias(client, monkeypatch):
    monkeypatch.setattr(routes, "create_client", lambda n, d, p: (False, "exists"))
    client.post("/clients/new", data={"alias": "Dup", "name": "dup"})
    assert aliases.get_alias("dup") is None


def test_short_name_over_15_is_refused_clearly(client, monkeypatch):
    called = []
    monkeypatch.setattr(routes, "create_client", lambda n, d, p: called.append(n) or (True, "ok"))
    r = client.post("/clients/new", data={"alias": "", "name": "a" * 16}, follow_redirects=True)
    assert called == []
    assert "15 characters" in r.get_data(as_text=True)


def test_rename_display_name(client):
    aliases.set_alias("alice-phone", "Alice")
    r = client.post("/clients/alice-phone/alias", data={"alias": "Alice's Pixel"})
    assert r.status_code == 302
    assert aliases.get_alias("alice-phone") == "Alice's Pixel"


def test_rename_rejects_bad_short_name(client):
    r = client.post("/clients/..%2Fetc/alias", data={"alias": "x"})
    assert r.status_code in (302, 404)
    assert aliases.load_aliases() == {}


def test_revoke_removes_alias(client, monkeypatch):
    aliases.set_alias("alice-phone", "Alice")
    monkeypatch.setattr(routes, "revoke_client", lambda n, p: (True, "ok"))
    client.post("/clients/alice-phone/revoke", data={"protocol": "openvpn"})
    assert aliases.get_alias("alice-phone") is None


def test_download_uses_display_name(client):
    aliases.set_alias("alice-phone", "Alice's Phone")
    r = client.get("/clients/alice-phone/download?protocol=openvpn")
    assert r.status_code == 200
    cd = r.headers["Content-Disposition"]
    assert "Alice" in cd and ".ovpn" in cd


def test_dashboard_shows_display_name_escaped(client):
    aliases.set_alias("alice-phone", "<b>Alice</b> & Co")
    html = client.get("/").get_data(as_text=True)
    assert "&lt;b&gt;Alice&lt;/b&gt; &amp; Co" in html
    assert "<b>Alice</b>" not in html
    assert "alice-phone" in html
    assert 'id="alias-popup"' in html and 'id="alias"' in html
