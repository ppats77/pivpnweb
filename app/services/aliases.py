"""Display names ("aliases") for PiVPN clients.

PiVPN only accepts client names of up to 15 characters without spaces. PiVPN Web keeps a
free-text display name per client in a small JSON file of its own, outside PiVPN.
"""
import fcntl
import json
import os
import re
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Optional

MAX_ALIAS = 64
MAX_NAME = 15  # PiVPN's own limit (makeCONF.sh)

_SHORT_NAME = re.compile(r"^[a-zA-Z][a-zA-Z0-9._@-]*$")
_FILENAME_BAD = re.compile(r'[/\\:*?"<>|\x00-\x1f\x7f]')


def valid_short_name(name: str) -> bool:
    """PiVPN's own rules for a client name."""
    return bool(_SHORT_NAME.match(name or "")) and len(name) <= MAX_NAME


def _state_dir() -> Path:
    return Path(os.environ.get("PIVPN_WEB_STATE", "/var/lib/pivpn-web"))


def _alias_file() -> Path:
    return _state_dir() / "aliases.json"


@contextmanager
def _locked():
    """Serialise read-modify-write between gunicorn workers."""
    d = _state_dir()
    d.mkdir(parents=True, exist_ok=True)
    with open(d / ".aliases.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def load_aliases() -> dict:
    try:
        data = json.loads(_alias_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k): str(v) for k, v in data.items() if isinstance(v, str)}


def _save(data: dict) -> None:
    path = _alias_file()
    tmp = path.with_name(f".aliases.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def get_alias(name: str) -> Optional[str]:
    return load_aliases().get(name)


def set_alias(name: str, alias: str) -> None:
    alias = " ".join((alias or "").split())[:MAX_ALIAS].strip()
    with _locked():
        data = load_aliases()
        if alias:
            data[name] = alias
        else:
            data.pop(name, None)
        _save(data)


def remove_alias(name: str) -> None:
    with _locked():
        data = load_aliases()
        if data.pop(name, None) is not None:
            _save(data)


def suggest_name(display: str, existing: set) -> str:
    """A PiVPN-acceptable short name from a display name: lowercase letters, digits and '-',
    at most 15 characters, starting with a letter, not already in `existing`."""
    text = unicodedata.normalize("NFKD", display or "").encode("ascii", "ignore").decode()
    text = text.replace("'", "").lower()
    base = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    if not base:
        base = "client"
    if not base[0].isalpha():
        base = "d" + base
    base = base[:MAX_NAME].rstrip("-")
    if base not in existing:
        return base
    i = 2
    while True:
        suffix = f"-{i}"
        candidate = base[: MAX_NAME - len(suffix)].rstrip("-") + suffix
        if candidate not in existing:
            return candidate
        i += 1


def download_filename(name: str, alias: Optional[str], ext: str) -> str:
    """File name for a downloaded config: the display name when there is one
    (Passepartout uses the file name as the profile name)."""
    stem = _FILENAME_BAD.sub("", alias or "").strip().strip(".").strip()
    return f"{stem or name}{ext}"
