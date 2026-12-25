# PiVPN Web: Apple-style look (short design)

Approved by the owner 2026-12-25.

## Intent
Restyle PiVPN Web's three pages (login, client list, popups) after the Apple DESIGN.md from
github.com/voltagent/awesome-design-md (MIT), now in the repo root as `DESIGN.md`. Looks only:
every route, form field, button action and script keeps working exactly as today.

## Decided
- One stylesheet built from DESIGN.md tokens: parchment page `#f5f5f7`, white cards (18px radius),
  ink `#1d1d1f`, muted `#7a7a7a`, hairlines `#e0e0e0`, Action Blue `#0066cc` (focus `#0071e3`)
  as the only interactive colour, pill buttons, no shadows on chrome, frosted translucent top bar.
- Fonts: system stack (`-apple-system, system-ui, …`) — San Francisco on Apple devices; no SF font
  files shipped (Apple's licence limits them to Apple platforms).
- Templates get new markup/classes; Jinja logic, form actions, element ids used by the JS
  (`show-form`, `show-form1`, `popup`, `popup-overlay`, `close-form`, `form`, `name`,
  `config-*`, `password-*`, `show-password-form`, `close-password-form`) stay.
- No Apple logo or name in the UI; the PiVPN logo stays, smaller.

## Builder's calls (owner may override)
- Revoke/delete is red (`#e30000`) — DESIGN.md has a single blue, but a destructive action must look it.
- Status: green dot = connected, grey dot = not connected; enabled/disabled stays a toggle switch.
- Light mode only. No new features (no QR codes, no API).

## Approaches considered
1. Restyle CSS only, keep markup — rejected: the table/neumorphic markup fights a card layout.
2. **New CSS + adjusted templates (chosen)** — small (3 templates, ~730 lines CSS), no Python change.
3. Pull in a CSS framework — rejected: adds a dependency for three pages.

## Check
Run `run_dev.py` (mock data) locally; screenshot login + client list + popups before and after,
including a phone-width view. Then commit (owner approves before any push) and redeploy to the Pi.
