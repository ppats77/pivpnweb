# PiVPN Web

A Python/Flask web interface for managing PiVPN clients. Supports both **OpenVPN** and **WireGuard** protocols.

Rewrite of [pivpn-web](https://github.com/g8998/pivpn-web) from PHP to Python.

## Features

- Login with the user you installed PiVPN with
- Create new VPN clients (with optional password for OpenVPN)
- Enable / Disable clients (toggle on/off without revoking)
- Revoke / Delete clients permanently
- Download client configuration files (.ovpn / .conf)
- View and copy configuration files
- View connected clients with real-time stats (IP, bytes, connection time)
- Auto-detects installed VPN protocol (OpenVPN, WireGuard, or both)
- Change system password from the web interface
- Responsive mobile-friendly design
- Neumorphic UI

## Requirements

- Debian / Ubuntu / Raspbian
- PiVPN installed and configured (OpenVPN and/or WireGuard)
- Python 3.10+

## Installation

### 1. Install PiVPN

```bash
curl -L https://install.pivpn.io | bash
```

### 2. Install Python and dependencies

```bash
sudo apt-get update && sudo apt-get install python3 python3-pip python3-venv git
```

### 3. Clone and set up

```bash
cd /opt
sudo git clone https://github.com/ppats77/pivpnweb.git pivpn-web
cd pivpn-web

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 4. Configure sudo permissions

Create `/etc/sudoers.d/pivpn-web`:

```bash
YOUR_USERNAME ALL=(ALL) NOPASSWD: /bin/cat, /bin/sed, /usr/local/bin/pivpn, /usr/bin/wg, /usr/sbin/chpasswd
```

### 5. Run

**Quick test (Flask built-in server):**
```bash
python run.py
```

**Development with mock data** (localhost only, debugger on, any password accepted for user `pi`):
```bash
python run_dev.py
```

**Production (with gunicorn):**
```bash
gunicorn --bind 0.0.0.0:8080 --workers 2 run:app
```

### 6. Access

Open your browser to `http://YOUR_IP:8080` and sign in with your PiVPN user credentials.

## API

A JSON API for scripts and assistants (e.g. an MCP server). It is **off** until you create a key:
click the key button in the header → **Create key**. There is one key with full read/write access;
it is shown once (only its SHA-256 is stored, in `/var/lib/pivpn-web/api_key.json`). **Replace**
stops the old key at once, **Delete** turns the API off. The key can add VPN clients, so treat it
like a password to your network.

Send it as `Authorization: Bearer <key>`. All bodies and answers are JSON.

| Method | Path | What it does |
|---|---|---|
| GET | `/api/v1/status` | protocol, version, endpoint, port, network, DNS, client and connected counts |
| GET | `/api/v1/clients` | all clients: `name`, `display_name`, `protocol`, `status`, `enabled`, `connected`, `connection`, `created`, `expires` |
| GET | `/api/v1/clients/<name>` | one client |
| POST | `/api/v1/clients` | `{"display_name": "Living Room TV"}` (short `name` optional, made from the display name) → 201 with `filename` and `config` |
| PATCH | `/api/v1/clients/<name>` | `{"display_name": "..."}`; empty string clears it |
| POST | `/api/v1/clients/<name>/enable`, `/disable` | turn a client on or off |
| DELETE | `/api/v1/clients/<name>` | remove (revoke) a client |
| GET | `/api/v1/clients/<name>/config` | `{"filename", "config"}`: the profile to import (or render as a QR code) |

Errors: `400` bad input, `401` no/wrong key or API disabled, `404` unknown client, `409` name taken,
`500` PiVPN failed (message included). Short names follow PiVPN: at most 15 characters, starting
with a letter, only letters, digits and `. - @ _`.

```sh
curl -s -H "Authorization: Bearer $PIVPN_WEB_KEY" https://vpn.example.com/api/v1/clients
curl -s -H "Authorization: Bearer $PIVPN_WEB_KEY" -H 'Content-Type: application/json' \
     -d '{"display_name": "Living Room TV"}' https://vpn.example.com/api/v1/clients
```

## Docker

```bash
docker compose up -d
```

Note: The container needs host network mode and privileged access to interact with PiVPN.

Sessions are signed with `SECRET_KEY`. If it is unset, a random key is generated on first start; it is lost when the container is recreated, which only logs users out. To keep sessions across rebuilds, set your own key in `.env`:

```bash
echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')" > .env
```

## Systemd Service

Create `/etc/systemd/system/pivpn-web.service`:

```ini
[Unit]
Description=PiVPN Web
After=network.target

[Service]
Type=simple
User=YOUR_USERNAME
WorkingDirectory=/opt/pivpn-web
ExecStart=/opt/pivpn-web/venv/bin/gunicorn --bind 0.0.0.0:8080 --workers 2 run:app
Restart=always

[Install]
WantedBy=multi-user.target
```

Then:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now pivpn-web
```

## Project Structure

```
pivpn-web/
├── run.py                    # Entry point
├── run_dev.py                # Dev mode launcher (mock data)
├── requirements.txt          # Python dependencies
├── Dockerfile
├── docker-compose.yml
├── dev/                      # Mock data for local testing
├── app/
│   ├── __init__.py           # Flask app factory
│   ├── auth.py               # Authentication (PAM/su)
│   ├── routes.py             # Flask routes/views
│   ├── services/
│   │   └── pivpn.py          # PiVPN service layer (OpenVPN + WireGuard)
│   ├── templates/
│   │   ├── base.html         # Base template
│   │   ├── login.html        # Login page
│   │   └── dashboard.html    # Main dashboard
│   └── static/
│       ├── css/
│       │   ├── index.css     # Dashboard styles
│       │   └── login.css     # Login styles
│       ├── js/
│       │   ├── checkName.js  # Client name validation
│       │   ├── show-form.js  # Popup form handling
│       │   └── mobile.js     # Mobile detection
│       └── img/              # Logo assets
└── logs/                     # Error logs
```

## Key Improvements over Original

- **Python/Flask** instead of PHP/Apache — cleaner, more maintainable
- **WireGuard support** — original was OpenVPN-only
- **Jinja2 templates** — proper template engine instead of shell-generated HTML
- **Service layer** — clean separation between web routes and PiVPN operations
- **Flash messages** — user feedback for operations
- **Config viewer API** — fetches config via AJAX instead of inline HTML
- **No inline JavaScript generation** — cleaner frontend code
- **Dev mode** — run locally with mock data for UI development

## License

MIT
