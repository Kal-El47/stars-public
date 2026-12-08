# STARS Configuration

STARS loads all station-specific data from a JSON config file. This makes it
easy to adapt STARS to any Trek community — a STARFLEET chapter, a Discord
group, a simming crew, or anything else.

## How It Works

1. The server reads a config file on startup (default: `config/default.json`)
2. The frontend fetches the config from `GET /api/config` on page load
3. Station name, theme colors, departments, messages, docks, and archive
   records come from the config — nothing is hardcoded in the HTML anymore
4. Crew profiles are seeded from config `crew` only when the SQLite profile
   store is empty. After first run, `/api/config` serves the persisted
   profiles, so editing config crew does not overwrite edited profiles

## Switching Configs

Set the `STARS_CONFIG` environment variable before starting the server:

**Windows (Command Prompt):**
```
set STARS_CONFIG=./config/verity-template.json
npm start
```

**Windows (PowerShell):**
```
$env:STARS_CONFIG="./config/verity-template.json"
npm start
```

**Linux / Mac:**
```
STARS_CONFIG=./config/verity-template.json npm start
```

If `STARS_CONFIG` is not set, the server uses `config/default.json`.

## Reloading Config

After editing a config file, an administrator can reload it without
restarting the server:

```
curl -X POST http://localhost:3000/api/config/reload
```

That request must carry a signed-in administrator session; members cannot
reload global config. Then refresh the browser. (Or just restart the
server — either works.) Reloading config never overwrites persisted crew
profiles.

## Creating a New Community Config

1. Copy `default.json` to a new file (e.g., `mystation.json`)
2. Edit the values below
3. Start the server with `STARS_CONFIG` pointing to your new file

## Config File Format

### `station`

| Field | Description | Example |
|-------|-------------|---------|
| `name` | Full station/community name | `"Starbase Waypoint"` |
| `shortName` | Short name (shown in footer) | `"Waypoint"` |
| `motto` | Tagline (shown in footer) | `"Open to every crew."` |
| `registry` | Registry/designation | `"WP • 01"` |
| `location` | Location label (header) | `"Command Deck"` |
| `terminal` | Terminal label (header) | `"Terminal 01"` |

### `computer`

The Computer button (sidebar) opens your AI assistant of choice.

```json
{
  "enabled": true,
  "label": "Computer",
  "url": "https://muse.ai"
}
```

| Field | Description |
|-------|-------------|
| `enabled` | `false` hides the button entirely |
| `label` | Button text |
| `url` | Web address opened when the button is clicked |

### `weather`

Local weather comes from the US National Weather Service (no key needed).
Point it at your own location:

```json
{
  "lat": 34.8526,
  "lon": -82.3940,
  "station": "KGSP",
  "label": "Your City, ST"
}
```

| Field | Description |
|-------|-------------|
| `lat` / `lon` | Coordinates for the forecast lookup |
| `station` | Nearest NWS observation station code |
| `label` | Place name shown on the weather panel |

### `theme`

All colors as CSS values (hex or rgba). Every field is optional — missing
fields fall back to the default Deep Forest palette baked into the HTML.

| Field | Used for |
|-------|----------|
| `bg` | Main background |
| `bg2` | Page background (behind terminal) |
| `panel` | Card/panel background |
| `panel2` | Panel hover background |
| `panel3` | Button/control background |
| `sage` | Primary accent (buttons, highlights) |
| `sageBright` | Bright accent text |
| `sageDim` | Dimmed accent |
| `sagePale` | Pale accent text |
| `brass` | Secondary accent (gold) |
| `brassBright` | Bright gold text |
| `brassDim` | Dimmed gold |
| `ink` | Main text color |
| `muted` | Secondary text color |
| `faint` | Faint text color |
| `line` | Border color (subtle) |
| `line2` | Border color (accent) |
| `alert` | Alert/warning color |
| `ok` | Success/OK color |

### `crew`

Array of crew members used to **seed** the persisted crew profiles on first
run, only when no profiles exist yet. After seeding, profiles are edited in
the terminal (Personnel → Edit Profile, or Security → Account
Administration for administrators) and stored in `waypoint.db`. Each seed
entry:

```json
{
  "n": "Commanding Officer",
  "r": "Example Officer",
  "d": "Command",
  "s": "On Duty",
  "pips": 4,
  "init": "AR",
  "bio": "Biography text shown in the service record...",
  "service": [
    {
      "dates": "2398 — Present",
      "post": "Commanding Officer, Starbase Waypoint",
      "desc": "Station command"
    }
  ],
  "awards": ["Starfleet Medal of Commendation"],
  "notes": "Additional notes for the service record."
}
```

| Field | Description |
|-------|-------------|
| `n` | Position title (large text in manifest) |
| `r` | Name or rank (small text under position) |
| `d` | Department |
| `s` | Status (e.g., "On Duty", "On Patrol") |
| `pips` | Number of rank pips (1–4) |
| `hollow` | `1` if the last pip is hollow (Lt. JG / Lt. Cmdr) |
| `brass` | `1` if the status badge should be gold instead of green |
| `init` | Initials for the avatar circle |
| `bio` | Biography (shown in service record modal) |
| `service` | Array of service history entries |
| `awards` | Array of award names |
| `notes` | Notes (shown in service record modal) |

In the terminal, a member may edit their own display name, initials,
biography, notes, service history, and awards. Rank/pips, department,
official position, duty status, username, role, and account active state
are administrator-only.

### `departments`

```json
{
  "n": "Engineering",
  "d": "Power, docking & maintenance",
  "w": 92,
  "st": "Operational"
}
```

| Field | Description |
|-------|-------------|
| `n` | Department name |
| `d` | Description |
| `w` | Readiness percentage (0–100) |
| `st` | Status text ("Operational", "Standby") |
| `brass` | `1` for gold styling (e.g., Standby departments) |

### `messages`

Comms inbox messages:

```json
{
  "f": "Operations",
  "t": "08:12",
  "s": "Freighter arrival window confirmed",
  "p": "Full message preview text..."
}
```

| Field | Description |
|-------|-------------|
| `f` | Sender |
| `t` | Time ("08:12" or "Yesterday") |
| `s` | Subject |
| `p` | Preview/body text |

### `docks`

Docking bay data, keyed by dock number:

```json
{
  "1": {
    "name": "Dock 01 — Upper Pylon",
    "status": "OCCUPIED",
    "cls": "",
    "vessel": "Visiting vessel — docked",
    "crew": "12 aboard",
    "note": "Umbilicals connected."
  }
}
```

| Field | Description |
|-------|-------------|
| `name` | Dock display name |
| `status` | "OCCUPIED", "AVAILABLE", or "MAINTENANCE" |
| `cls` | `""` (normal), `"free"` (green), or `"warn"` (gold) |
| `vessel` | Vessel description |
| `crew` | Personnel note |
| `note` | Additional notes |

### `events`

Countdown dates (recurring yearly, `MM-DD`):

```json
{
  "md": "01-01",
  "label": "New Year's Day"
}
```

### `archive`

Archive records:

```json
{
  "c": "WP-001",
  "t": "Starbase Waypoint — Founding Charter",
  "m": "Governance • Station charter"
}
```

| Field | Description |
|-------|-------------|
| `c` | Record code |
| `t` | Title |
| `m` | Category/metadata |

## Included Configs

- **`default.json`** — Starbase Waypoint (default). Deep Forest theme.
  Placeholder crew — replace with your community's officers.
- **`verity-template.json`** — Template for Verity Station. ⚠️ **Needs Foard's
  blessing** before use — he is the CO. Roster and theme are placeholders.

Templates are starting points. Fill in real names, bios, and colors before
using them.
