"""JSON API for PiVPN Web, protected by the single API key (Authorization: Bearer <key>)."""
from dataclasses import asdict
from functools import wraps

from flask import Blueprint, jsonify, request

from app.services import aliases, apikey
from app.services.pivpn import (
    create_client,
    detect_vpn_protocol,
    disable_client,
    enable_client,
    get_client_config,
    get_setup_vars,
    get_vpn_version,
    list_clients,
    revoke_client,
)

api = Blueprint("api", __name__, url_prefix="/api/v1")


def _error(status: int, message: str):
    return jsonify({"error": message}), status


def api_key_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not apikey.enabled():
            return _error(401, "API disabled")
        header = request.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not apikey.check_key(token.strip()):
            return _error(401, "Invalid or missing API key")
        return f(*args, **kwargs)
    return decorated


def _client_json(c, names: dict) -> dict:
    return {
        "name": c.name,
        "display_name": names.get(c.name),
        "protocol": c.protocol,
        "status": c.status,
        "enabled": c.enabled,
        "connected": c.connected is not None,
        "connection": asdict(c.connected) if c.connected else None,
        "created": c.creation_date or None,
        "expires": c.expiry_date or None,
        "public_key": c.public_key or None,
    }


def _find(name: str):
    if not aliases.valid_short_name(name):
        return None, _error(400, "Invalid client name")
    for c in list_clients():
        if c.name == name:
            return c, None
    return None, _error(404, f"No client named '{name}'")


def _ext(protocol: str) -> str:
    return ".conf" if protocol == "wireguard" else ".ovpn"


@api.get("/status")
@api_key_required
def status():
    setup = get_setup_vars()
    clients = list_clients()
    return jsonify({
        "protocol": detect_vpn_protocol(),
        "version": get_vpn_version(),
        "endpoint": setup.get("pivpnHOST"),
        "port": int(setup["pivpnPORT"]) if setup.get("pivpnPORT", "").isdigit() else None,
        "network": f"{setup['pivpnNET']}/{setup.get('subnetClass', '24')}" if setup.get("pivpnNET") else None,
        "dns": [d for d in (setup.get("pivpnDNS1"), setup.get("pivpnDNS2")) if d],
        "clients": len(clients),
        "connected": sum(1 for c in clients if c.connected),
    })


@api.get("/clients")
@api_key_required
def clients():
    names = aliases.load_aliases()
    return jsonify({"clients": [_client_json(c, names) for c in list_clients()]})


@api.get("/clients/<name>")
@api_key_required
def client(name: str):
    c, err = _find(name)
    if err:
        return err
    return jsonify(_client_json(c, aliases.load_aliases()))


@api.post("/clients")
@api_key_required
def create():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error(400, "Send a JSON object, e.g. {\"display_name\": \"Living Room TV\"}")
    display = str(body.get("display_name") or "").strip()
    name = str(body.get("name") or "").strip()
    existing = {c.name for c in list_clients()}
    if not name:
        if not display:
            return _error(400, "display_name or name is required")
        name = aliases.suggest_name(display, existing)
    if len(name) > aliases.MAX_NAME:
        return _error(400, f"name can have at most {aliases.MAX_NAME} characters; use display_name for longer")
    if not aliases.valid_short_name(name):
        return _error(400, "Invalid name: start with a letter; only letters, digits and . - @ _")
    if name in existing:
        return _error(409, f"A client named '{name}' already exists")
    ok, output = create_client(name)
    if not ok:
        return _error(500, f"Creating the client failed: {output.strip()}")
    if display:
        aliases.set_alias(name, display)
    protocol = detect_vpn_protocol()
    protocol = "wireguard" if protocol == "wireguard" else "openvpn"
    alias = aliases.get_alias(name)
    return jsonify({
        "name": name,
        "display_name": alias,
        "protocol": protocol,
        "filename": aliases.download_filename(name, alias, _ext(protocol)),
        "config": get_client_config(name, protocol),
    }), 201


@api.patch("/clients/<name>")
@api_key_required
def rename(name: str):
    c, err = _find(name)
    if err:
        return err
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or "display_name" not in body:
        return _error(400, "Send {\"display_name\": \"...\"} (empty string clears it)")
    aliases.set_alias(name, str(body.get("display_name") or ""))
    return jsonify(_client_json(c, aliases.load_aliases()))


def _toggle(name: str, fn, verb: str):
    c, err = _find(name)
    if err:
        return err
    ok, output = fn(name, c.protocol)
    if not ok:
        return _error(500, f"{verb} failed: {output.strip()}")
    c, _ = _find(name)
    return jsonify(_client_json(c, aliases.load_aliases()) if c else {"name": name})


@api.post("/clients/<name>/enable")
@api_key_required
def enable(name: str):
    return _toggle(name, enable_client, "Enabling")


@api.post("/clients/<name>/disable")
@api_key_required
def disable(name: str):
    return _toggle(name, disable_client, "Disabling")


@api.delete("/clients/<name>")
@api_key_required
def delete(name: str):
    c, err = _find(name)
    if err:
        return err
    ok, output = revoke_client(name, c.protocol)
    if not ok:
        return _error(500, f"Removing failed: {output.strip()}")
    aliases.remove_alias(name)
    return jsonify({"deleted": name})


@api.get("/clients/<name>/config")
@api_key_required
def config(name: str):
    c, err = _find(name)
    if err:
        return err
    text = get_client_config(name, c.protocol)
    if text is None:
        return _error(404, f"No config file for '{name}'")
    return jsonify({
        "name": name,
        "filename": aliases.download_filename(name, aliases.get_alias(name), _ext(c.protocol)),
        "config": text,
    })
