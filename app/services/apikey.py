"""The single API key. Only its SHA-256 is stored; the key itself is shown once."""
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from typing import Optional

from app.services.aliases import _locked, _state_dir

PREFIX = "pvw_"
_TOUCH_EVERY = 600  # seconds between last_used writes


def _file():
    return _state_dir() / "api_key.json"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _load() -> Optional[dict]:
    try:
        data = json.loads(_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and isinstance(data.get("hash"), str) else None


def _save(data: dict) -> None:
    path = _file()
    tmp = path.with_name(f".api_key.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def create_key() -> str:
    """Make a new key (replacing any old one) and return it. It cannot be read back later."""
    key = PREFIX + secrets.token_urlsafe(32)
    with _locked():
        _save({"hash": _digest(key), "created": _now(), "last_used": None})
    return key


def delete_key() -> None:
    with _locked():
        try:
            _file().unlink()
        except FileNotFoundError:
            pass


def key_info() -> Optional[dict]:
    data = _load()
    if not data:
        return None
    return {"created": data.get("created"), "last_used": data.get("last_used")}


def enabled() -> bool:
    return _load() is not None


def check_key(key: str) -> bool:
    data = _load()
    if not data or not key:
        return False
    if not hmac.compare_digest(_digest(key), data["hash"]):
        return False
    last = data.get("last_used")
    try:
        stale = last is None or (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() > _TOUCH_EVERY
    except ValueError:
        stale = True
    if stale:
        with _locked():
            current = _load()
            if current and current["hash"] == data["hash"]:
                current["last_used"] = _now()
                _save(current)
    return True
