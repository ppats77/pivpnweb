"""JSON API with a single API key."""
import os
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ["PIVPN_DEV"] = "1"
os.environ["PIVPN_ROOT"] = str(ROOT / "dev")

from app import api, create_app  # noqa: E402
from app.services import aliases, apikey  # noqa: E402


@pytest.fixture(autouse=True)
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("PIVPN_WEB_STATE", str(tmp_path))
    return tmp_path


@pytest.fixture()
def app():
    a = create_app()
    a.config.update(TESTING=True)
    return a


@pytest.fixture()
def c(app):
    return app.test_client()


@pytest.fixture()
def key():
    return apikey.create_key()


def auth(k):
    return {"Authorization": f"Bearer {k}"}


# --- key storage --------------------------------------------------------------

def test_key_is_long_and_only_its_hash_is_stored(state_dir, key):
    assert key.startswith("pvw_") and len(key) >= 40
    f = state_dir / "api_key.json"
    assert key not in f.read_text()
    assert stat.S_IMODE(f.stat().st_mode) == 0o600
    assert apikey.check_key(key)
    assert not apikey.check_key(key + "x")
    assert not apikey.check_key("")


def test_replace_cuts_old_key_and_delete_disables(key):
    new = apikey.create_key()
    assert not apikey.check_key(key) and apikey.check_key(new)
    apikey.delete_key()
    assert not apikey.check_key(new)
    assert apikey.key_info() is None


def test_key_info_has_dates(key):
    info = apikey.key_info()
    assert info["created"] and "hash" not in info


# --- auth -----------------------------------------------------------------------

def test_no_key_configured_means_api_disabled(c):
    r = c.get("/api/v1/status", headers=auth("pvw_whatever"))
    assert r.status_code == 401
    assert r.get_json()["error"] == "API disabled"


def test_missing_or_wrong_key_is_refused(c, key):
    assert c.get("/api/v1/clients").status_code == 401
    assert c.get("/api/v1/clients", headers=auth("pvw_wrong")).status_code == 401
    assert c.get("/api/v1/clients", headers={"Authorization": key}).status_code == 401


def test_web_session_does_not_open_the_api(c, key):
    c.post("/login", data={"user": "pi", "password": "x"})
    assert c.get("/api/v1/clients").status_code == 401


# --- read -----------------------------------------------------------------------

def test_status(c, key):
    r = c.get("/api/v1/status", headers=auth(key))
    assert r.status_code == 200
    j = r.get_json()
    assert {"protocol", "version", "endpoint", "port", "clients", "connected"} <= set(j)


def test_list_clients_includes_display_names(c, key):
    aliases.set_alias("alice-phone", "Alice's Pixel")
    r = c.get("/api/v1/clients", headers=auth(key))
    assert r.status_code == 200
    rows = {x["name"]: x for x in r.get_json()["clients"]}
    assert rows["alice-phone"]["display_name"] == "Alice's Pixel"
    for field in ("protocol", "status", "enabled", "connected", "connection"):
        assert field in rows["alice-phone"]


def test_get_one_client_and_404(c, key):
    assert c.get("/api/v1/clients/alice-phone", headers=auth(key)).get_json()["name"] == "alice-phone"
    assert c.get("/api/v1/clients/nobody", headers=auth(key)).status_code == 404
    assert c.get("/api/v1/clients/bad%20name", headers=auth(key)).status_code == 400


def test_get_config(c, key):
    aliases.set_alias("alice-phone", "Alice's Pixel")
    r = c.get("/api/v1/clients/alice-phone/config", headers=auth(key))
    assert r.status_code == 200
    j = r.get_json()
    assert j["config"] and j["filename"] == "Alice's Pixel.ovpn"


# --- write ----------------------------------------------------------------------

def test_create_from_display_name(c, key, monkeypatch):
    made = []
    monkeypatch.setattr(api, "create_client", lambda n, d=1080, p="": made.append(n) or (True, "ok"))
    monkeypatch.setattr(api, "get_client_config", lambda n, p="": "[Interface]\n")
    r = c.post("/api/v1/clients", json={"display_name": "Living Room TV"}, headers=auth(key))
    assert r.status_code == 201, r.get_json()
    j = r.get_json()
    assert made == ["living-room-tv"]
    assert j["name"] == "living-room-tv" and j["display_name"] == "Living Room TV"
    assert j["config"] == "[Interface]\n"
    assert aliases.get_alias("living-room-tv") == "Living Room TV"


def test_create_validation(c, key, monkeypatch):
    monkeypatch.setattr(api, "create_client", lambda *a, **k: pytest.fail("must not run"))
    h = auth(key)
    assert c.post("/api/v1/clients", json={}, headers=h).status_code == 400
    assert c.post("/api/v1/clients", json={"name": "a" * 16}, headers=h).status_code == 400
    assert c.post("/api/v1/clients", json={"name": "x;id"}, headers=h).status_code == 400
    assert c.post("/api/v1/clients", json={"name": "alice-phone"}, headers=h).status_code == 409
    assert c.post("/api/v1/clients", data="nope", headers=h).status_code == 400


def test_create_failure_is_reported(c, key, monkeypatch):
    monkeypatch.setattr(api, "create_client", lambda *a, **k: (False, "boom"))
    r = c.post("/api/v1/clients", json={"name": "newone"}, headers=auth(key))
    assert r.status_code == 500 and "boom" in r.get_json()["error"]
    assert aliases.get_alias("newone") is None


def test_rename(c, key):
    r = c.patch("/api/v1/clients/alice-phone", json={"display_name": "Alice"}, headers=auth(key))
    assert r.status_code == 200 and r.get_json()["display_name"] == "Alice"
    assert c.patch("/api/v1/clients/nobody", json={"display_name": "x"}, headers=auth(key)).status_code == 404


def test_enable_disable_use_the_clients_protocol(c, key, monkeypatch):
    calls = []
    monkeypatch.setattr(api, "enable_client", lambda n, p="": calls.append(("on", n, p)) or (True, ""))
    monkeypatch.setattr(api, "disable_client", lambda n, p="": calls.append(("off", n, p)) or (True, ""))
    assert c.post("/api/v1/clients/alice-phone/disable", headers=auth(key)).status_code == 200
    assert c.post("/api/v1/clients/alice-phone/enable", headers=auth(key)).status_code == 200
    assert calls == [("off", "alice-phone", "openvpn"), ("on", "alice-phone", "openvpn")]


def test_delete_removes_alias(c, key, monkeypatch):
    aliases.set_alias("alice-phone", "Alice")
    monkeypatch.setattr(api, "revoke_client", lambda n, p="": (True, ""))
    assert c.delete("/api/v1/clients/alice-phone", headers=auth(key)).status_code == 200
    assert aliases.get_alias("alice-phone") is None
    assert c.delete("/api/v1/clients/nobody", headers=auth(key)).status_code == 404


# --- key management in the web UI ----------------------------------------------

def login(c):
    c.post("/login", data={"user": "pi", "password": "x"})
    return c


def test_ui_create_shows_key_once(c):
    r = login(c).post("/settings/api-key")
    html = r.get_data(as_text=True)
    assert r.status_code == 200
    info = apikey.key_info()
    assert info is not None
    import re
    shown = re.search(r'value="(pvw_[A-Za-z0-9_-]+)"', html).group(1)
    assert apikey.check_key(shown)
    again = c.get("/").get_data(as_text=True)
    assert shown not in again


def test_ui_delete_key(c, key):
    login(c).post("/settings/api-key/delete")
    assert apikey.key_info() is None


def test_ui_key_routes_need_login(c):
    assert c.post("/settings/api-key").status_code == 302
    assert apikey.key_info() is None
