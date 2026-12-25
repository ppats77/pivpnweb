"""Pins what the pages must contain, whatever they look like.

Runs the app in dev mode on the mock data in ./dev (login: pi / anything).
"""
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
os.environ["PIVPN_DEV"] = "1"
os.environ["PIVPN_ROOT"] = str(ROOT / "dev")

from app import create_app  # noqa: E402
from app.services import pivpn  # noqa: E402

DASHBOARD_IDS = [
    "show-form", "popup", "popup-overlay", "close-form", "form", "name",
    "config-popup", "config-overlay", "config-content", "config-title",
    "password-popup", "password-overlay", "show-password-form", "close-password-form",
]


@pytest.fixture()
def client():
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()


def logged_in(client):
    r = client.post("/login", data={"user": "pi", "password": "x"})
    assert r.status_code in (302, 303)
    return client


def has_id(html, element_id):
    return re.search(r'id="%s"' % re.escape(element_id), html) is not None


def test_login_page_has_the_sign_in_form(client):
    html = client.get("/login").get_data(as_text=True)
    assert 'action="/login"' in html
    assert 'name="user"' in html and 'name="password"' in html
    assert "Apple" not in html


def test_dashboard_keeps_every_hook_the_scripts_use(client):
    html = logged_in(client).get("/").get_data(as_text=True)
    missing = [i for i in DASHBOARD_IDS if not has_id(html, i)]
    assert missing == []
    assert "Apple" not in html


def test_dashboard_keeps_every_form_action(client):
    html = logged_in(client).get("/").get_data(as_text=True)
    for action in ('action="/logout"', 'action="/clients/new"', 'action="/change-password"'):
        assert action in html
    clients = pivpn.list_clients()
    assert clients, "mock data should have clients"
    for c in clients:
        if c.status == "revoked":  # revoked clients are not listed
            continue
        assert f'action="/clients/{c.name}/revoke"' in html, c.name
        if c.status != "expired":
            assert (f'action="/clients/{c.name}/enable"' in html
                    or f'action="/clients/{c.name}/disable"' in html), c.name
            assert f'href="/clients/{c.name}/download' in html, c.name


def test_empty_list_still_offers_new_client(client, monkeypatch):
    from app import routes
    monkeypatch.setattr(routes, "list_clients", lambda: [], raising=False)
    monkeypatch.setattr(pivpn, "list_clients", lambda: [])
    html = logged_in(client).get("/").get_data(as_text=True)
    assert "No clients yet." in html
    assert has_id(html, "show-form1")
