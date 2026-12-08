# STARS — Station Terminal Access & Retrieval System

A station terminal interface for Star Trek fan communities. STARS turns a
browser (or a dedicated tablet) into a living LCARS-style terminal for your
station: live fictional status, docking, crew, comms, deck plans, and
archives — all driven by a single JSON config file, so any community can
make it their own.

> STARS was a vibe coding project — built with AI assistance. The
> architecture, design decisions, and feature specifications were created by
> Sarek, with implementation assistance from Muse (Meta's AI assistant). All
> creative direction, testing, and iteration were human-led.

## Quick start

Requirements: Node.js 22.5 or newer (Node 24 LTS recommended — the
database is built into Node itself, so there is nothing extra to
install, but older Node versions do not have it).

```
npm install
npm start
```

Then open http://localhost:3000 in a browser. To stop the server, press
Ctrl+C in the terminal. On Windows, double-click `start-stars.bat` instead.

## What it does

- **Status screen** — station status, local weather (US National Weather
  Service, no key needed), countdowns to your community's dates, the
  Captain's Log (writable), and a station schematic with a clickable
  constellation.
- **Comms** — your community's message inbox, plus a live thread you can
  share with a second STARS terminal (see below).
- **Crew, Ops, Security, Deck Plans, Archive** — manifest with service
  records, department readiness, alerts, per-deck schematics, and a
  searchable archive.
- **Station Computer** — terminal record counts, database size, version, and uptime (no host-hardware stats)
  (CPU, memory, disk, uptime).
- **Computer button** — opens your AI assistant of choice (configurable).
- **Desktop app** — run it as a standalone Electron app (`npm run electron`);
  build a Windows installer with `npm run build:win`.

## Make it yours

Everything station-specific lives in `config/default.json`: station name,
motto, theme colors, crew, departments, messages, docks, and archive
records. Edit that file, then restart the server (an administrator can also
POST to `/api/config/reload`). One more template is included in `config/` —
`verity-template.json` — with its own notes; read the warnings in
`config/README.md` before using it.

The Captain's Log, countdown events, shared reminders, live messages,
accounts, and crew profiles are stored in a SQLite database in `data/`
(`waypoint.db`, created on first use), with the old JSON content files kept
beside it as a live backup/export — they always reflect the content in the
database. Records are not part of the config. Crew profiles are seeded
from the config crew only when the profile store is empty; after that,
edited profiles in the database win and config edits do not overwrite
them.

## Accounts and login

STARS-P v1.4.1 uses invite-only named accounts. There is no public signup.
The first run creates the administrator account (username, display name,
password, and a new or existing crew profile). An administrator then
invites each person from **Security → Account Administration** with a
username, display name, role (`admin` or `member`), linked crew profile,
and a one-time expiring invite link; the invitee sets their own password.
Administrators can revoke/reissue invites, disable/enable accounts, change
usernames/roles/profile assignments, issue password-reset links, revoke
sessions, delete accounts, and edit any crew profile. The last active
administrator cannot be disabled, demoted, or deleted.

Members sign in with username and password, can change their own password,
and can edit only their own profile's display name, initials, biography,
notes, service history, and awards. Rank/pips, department, official
position, duty status, username, role, and active/disabled state are
administrator-only and enforced by the server.

Passwords are stored only as scrypt hashes in `waypoint.db`; invite/reset
tokens are stored only as SHA-256 hashes. `data/auth.json` holds only the
session-signing secret after setup. Signing in lasts 30 days on that
browser. Repeated wrong passwords lock that username from that address for
5 minutes. Sign out or change your password from the Account Security
panel on the Status screen; changing it signs every other device out too.

Upgrading from v1.3.0: if the old shared-password `auth.json` exists and no
accounts exist yet, the old password may be used **once** on the claim
screen to create the administrator account. The claim rotates the session
secret and removes the old shared-password hash, so the shared password
cannot sign anyone in afterward. Existing log entries, messages, shared
reminders, and countdowns remain in place and are shown as legacy-authored
until edited by an administrator.

## Linking terminals

STARS can share reminders and messages with other STARS terminals over
HTTP. Set `STARS_PEER_URLS` to a comma-separated list of the other
terminals' addresses before starting (the older single-peer
`STARS_PEER_URL` still works as a one-item list):

```
set STARS_PEER_URLS=http://192.168.1.50:3000,http://192.168.1.51:3000 && npm start
```

Every terminal needs to reach every other one — on the same local network,
or over a private network such as Tailscale. Each terminal is identified
by its station's short name from the config, so give your station its own
name and the thread will show who sent what. With nothing set, a terminal
runs standalone: it links to nobody, and its peer endpoints refuse all
traffic. When peers are linked, the peer endpoints only accept traffic
from those listed addresses — a stranger on the internet cannot inject
reminders or messages, or wipe the thread. Browser traffic always needs a signed-in
account (see Accounts and login above). Only link terminals to each other
over a network you trust. One quirk: if a terminal is down when a shared reminder is
deleted elsewhere, it will bring that reminder back the next time it syncs.

## Customization

See `config/README.md` for the full config reference, including the theme
palette, the `computer` button settings, and the `weather` location.

## Contributing

Small contributions welcome — a typo fix, a ship name, a better default.
See `CONTRIBUTING.md`. Please be kind; see `CODE_OF_CONDUCT.md`.

## License

MIT — see `LICENSE`.
