# Client display names (aliases) — short design

Approved by the owner 2026-12-25 ("lets create aliases").

PiVPN limits client names to 15 characters without spaces (`makeCONF.sh`). PiVPN Web adds a
free-text display name per client, stored outside PiVPN.

- New Client form: "Display name" (any text, ≤ 64 chars) first; the short PiVPN name is suggested
  from it (lowercase, `-` for other characters, ≤ 15, starts with a letter, unique with -2, -3 …)
  and stays editable. If the short name is left empty the server makes it from the display name.
- Client list shows the display name, short name in grey; a pencil button renames the display name.
- Download file name = display name + .conf/.ovpn (Passepartout uses the file name as profile name;
  characters not allowed in file names are dropped).
- Storage: JSON file `$PIVPN_WEB_STATE/aliases.json` (default `/var/lib/pivpn-web`, systemd
  StateDirectory owned by the service user), written atomically. Removing a client removes its alias.
- Server-side: short names over 15 characters are refused with a clear message.
- Builder's calls: display names need not be unique (labels only); no Python dependency added.
