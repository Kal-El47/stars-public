# Station backup & restore

Admin → Station Controls → **Download Station Backup** (or
`GET /api/admin/backup`, administrators only) downloads one ZIP:

- `waypoint.db` — consistent SQLite snapshot taken with `VACUUM INTO`
  (never a raw copy of the live file)
- `uploads/` — avatar and quarters pictures
- `uploads-manifest.json` — sizes and SHA-256 checksums
- `RESTORE.txt` — the restore procedure below

The archive contains password hashes (scrypt) and private content
(direct messages, personal logs). Store it like a credential. Never
share it or commit it to a repository.

## Restore on Render (manual by design)

There is deliberately no in-app restore endpoint — nothing in the app
can overwrite live station data.

1. In the Render dashboard, suspend/stop the web service so nothing
   writes to the database during the swap.
2. Open a shell on the service (Render Shell) or a one-off job with
   the persistent disk mounted.
3. Move the current database aside — do not delete it:
   `mv /var/data/waypoint.db /var/data/waypoint.db.pre-restore`
   (also move `waypoint.db-wal` / `waypoint.db-shm` aside if present).
4. Copy the backup `waypoint.db` to `/var/data/waypoint.db` and the
   `uploads/` folder to `/var/data/uploads/`.
5. Resume/restart the service.
6. Verify: `/api/health` responds, sign in as admin, check the
   manifest, forum, and a quarters picture.
7. Keep `waypoint.db.pre-restore` until the crew confirms the station
   is whole; only then delete it.

## Restore locally

Point `STARS_PUBLIC_DATA_DIR` at a folder containing `waypoint.db`
(and `uploads/`), then start `node server.js`.

A restore replaces **all** station data with the backup moment.
Anything written after the backup was taken is lost.

## Proof

`test-backup-restore.js` (in the workspace test set) seeds a station
with accounts, profiles, quarters, forum, log, DMs, calendar, and
badges; downloads the backup as admin; restores it into a fresh data
directory; boots a second server on it; and verifies sign-in and data
intact. It also checks anonymous (401) and member (403) refusal.
