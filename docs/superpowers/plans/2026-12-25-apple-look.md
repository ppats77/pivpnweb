# Apple-style Look Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Restyle PiVPN Web's login, client list and popups after `DESIGN.md` (Apple) without changing behaviour.

**Architecture:** One new stylesheet `app/static/css/apple.css` replaces `login.css` + `index.css`; the three templates get new markup but keep every form action, field name and JS-hooked id. A Flask test-client smoke test pins that contract before and after.

**Tech Stack:** Flask 3 / Jinja2, plain CSS, pytest (dev mode: `PIVPN_DEV=1`, `PIVPN_ROOT=dev`).

**Spec:** `docs/superpowers/specs/2026-12-25-apple-look-design.md`

## Global Constraints
- Colours: page `#f5f5f7`, card `#ffffff`, ink `#1d1d1f`, muted `#7a7a7a`, hairline `#e0e0e0`, action `#0066cc` (hover/focus `#0071e3`), destructive `#e30000`, connected `#34c759`, off `#c7c7cc`.
- Radii: cards 18px, inputs 11px, buttons pill (9999px). No box-shadow on chrome. Top bar `rgba(255,255,255,.72)` + `backdrop-filter: saturate(180%) blur(20px)`.
- Font stack: `-apple-system, BlinkMacSystemFont, "SF Pro Text", "Helvetica Neue", system-ui, sans-serif`; no font files added.
- No Python changes; no new dependencies at runtime (pytest is dev-only).
- No Apple logo or the word "Apple" in rendered pages.

## Review Focus
- Phone width (390px): rows must not overflow; actions wrap under the name.
- Long client names (40 chars) must ellipsize, not push buttons off-screen.
- Empty state (no clients) must still show the "+ New Client" button with id `show-form1`.
- Flash messages (success/error) must remain visible above the list.
- The config popup `<pre>` must scroll horizontally for long keys, not widen the page.

---

### Task 1: Contract smoke test (characterisation)

**Files:** Create `tests/test_pages.py`, `requirements-dev.txt` (`pytest>=8`).

- [ ] **Step 1: Write the test** — dev-mode app, log in as `pi`/`x`, GET `/login` and `/`; assert status 200 and that the dashboard HTML contains: ids `show-form`, `popup`, `popup-overlay`, `close-form`, `form`, `name`, `config-popup`, `config-overlay`, `config-content`, `config-title`, `password-popup`, `password-overlay`, `show-password-form`, `close-password-form`; form actions for `main.logout`, `main.new_client`, `main.password_change`, and per mock client `main.revoke` plus `main.enable` or `main.disable`; login HTML contains fields `user`, `password` and the `main.login` action; neither page contains "Apple".
- [ ] **Step 2: Run on current code** — `python -m pytest -q tests/` → PASS (it describes today's behaviour).
- [ ] **Step 3: Commit** — `test: pin page contract before restyle`.

### Task 2: Apple stylesheet and templates

**Files:** Create `app/static/css/apple.css`; modify `app/templates/base.html`, `login.html`, `dashboard.html`; delete `app/static/css/login.css`, `index.css`.

- [ ] **Step 1:** Take "before" screenshots (login, list, new-client popup, config popup; desktop + 390px) with `run_dev.py`.
- [ ] **Step 2:** Write `apple.css` from the Global Constraints; link it once in `base.html`.
- [ ] **Step 3:** Re-mark-up the templates: frosted `<header>` (logo 28px, "PiVPN Web", version, reload / password / logout icon buttons); `<main>` with headline "Clients" + blue pill "+ New"; one white card of rows (status dot, name + details line, toggle, icon buttons; revoke red); popups as centred white sheets with pill buttons. Keep all ids, names, actions and scripts from Task 1.
- [ ] **Step 4:** `python -m pytest -q tests/` → PASS.
- [ ] **Step 5:** "After" screenshots for the same views; check every Review Focus line by eye (add a 40-char mock client temporarily, not committed).
- [ ] **Step 6: Commit** — `style: Apple-style look from DESIGN.md`, including `DESIGN.md` and the spec/plan docs.
