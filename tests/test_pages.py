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


def _handler_attrs(html):
    """Every onclick/onsubmit value as a browser would parse it."""
    from html.parser import HTMLParser

    found = []

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            for k, v in attrs:
                if k in ("onclick", "onsubmit") and v:
                    found.append((k, v))

    P().feed(html)
    return found


def test_inline_handlers_are_not_cut_short_by_client_names(client):
    """tojson does not escape double quotes, so it must not sit in a double-quoted attribute.
    A cut-short handler means 'View config' does nothing and Remove deletes without asking."""
    html = logged_in(client).get("/").get_data(as_text=True)
    handlers = _handler_attrs(html)
    names = [c.name for c in pivpn.list_clients() if c.status != "revoked"]
    for name in names:
        literal = '"%s"' % name
        assert any(k == "onclick" and v.startswith("viewConfig(") and literal in v
                   for k, v in handlers if "viewConfig" in v) or name in [
            c.name for c in pivpn.list_clients() if c.status == "expired"], f"view config for {name}"
        assert any(k == "onsubmit" and v.startswith("return confirm(") and literal in v and v.rstrip().endswith(")")
                   for k, v in handlers), f"remove confirmation for {name}"


def test_openvpn_new_client_form_keeps_its_extra_fields(client):
    html = logged_in(client).get("/").get_data(as_text=True)
    assert has_id(html, "days") and 'name="days"' in html
    assert 'name="protocol"' in html


def test_no_apple_name_anywhere_in_served_pages(client):
    for path in ("/login",):
        assert "apple" not in client.get(path).get_data(as_text=True).lower()
    assert "apple" not in logged_in(client).get("/").get_data(as_text=True).lower()


def test_footer_links_only_to_the_project_repo(client):
    pages = [client.get("/login").get_data(as_text=True),
             logged_in(client).get("/").get_data(as_text=True)]
    for html in pages:
        assert 'href="https://github.com/ppats77/pivpnweb"' in html
        assert "pivpn.io" not in html
        assert "g8998" not in html
