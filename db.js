// STARS-P data layer — SQLite backend (db.js)
//
// Ported from STARS v2.18.5 (db.js). Same design: replaces the old
// plain-JSON files in ./data (log.json, events.json, shared.json,
// messages.json) with a single SQLite database file (waypoint.db) in
// the data directory. The filename differs from STARS's stars.db on
// purpose, so the two terminals can never share a database file even
// if their data directories are ever pointed at the same folder.
//
// LIBRARY: node:sqlite — built into Node.js 22.5+ (works with no flag on
// Node 24 LTS). Zero dependencies: no npm install, no native build tools,
// nothing to compile. Plain `node server.js` just works, as long as Node
// is 22.5 or newer. If Node is older, the server refuses to start with a
// clear message (see below) instead of silently running without its
// data store.
//
// DATA DIRECTORY: resolved in this order —
//   1. STARS_PUBLIC_DATA_DIR environment variable (e.g. D:\waypoint-data)
//   2. STARS_DATA_DIR environment variable (shared with STARS)
//   3. `dataDir` in the station config file
//   4. ./data beside this file (the old default — existing installs keep
//      working unchanged)
// The database file is <dataDir>/waypoint.db. The code stays where it is;
// only the data moves.
//
// STARTUP SAFETY: if the data directory cannot be created or the database
// cannot be opened for writing (e.g. the external drive is unplugged,
// the drive letter changed, the folder is read-only), the server prints a
// clear error and exits with code 1. It NEVER starts with empty data or
// silently loses records.
//
// MIGRATION: on first run, if the database is empty for a store and the
// old JSON file still exists, its contents are imported once (idempotent —
// re-running never duplicates). The JSON files are never deleted by this
// module. After migration, every database write also rewrites the matching
// JSON file beside the database, so the JSON files stay a live, current
// backup/export instead of a stale snapshot.
//
// STORAGE SHAPE: content records use one table, one row per record —
//   store_items(store, id, seq, body)
// `store` is the old JSON file's name without extension (log, journal,
// events, shared, messages); `seq` preserves the array order
// (log/shared newest-first, messages oldest-first); `body` is the record.
// This keeps the old load/save behaviour exactly: load returns the whole
// array in order, save replaces the whole array in one transaction.
// A `meta` table holds flags (e.g. whether events were ever seeded).
// Since v1.4.0 the same database also holds invite-only user accounts,
// crew profiles, and hashed invite/reset tokens (users, profiles,
// invites). Passwords are stored only as scrypt hashes by auth.js.

const fs = require('fs');
const path = require('path');

let DatabaseSync;
try {
  ({ DatabaseSync } = require('node:sqlite'));
} catch (e) {
  console.error('');
  console.error('  *** STARS-P DATA LAYER ERROR ***');
  console.error('  This STARS-P build needs Node.js 22.5 or newer (Node 24 LTS recommended).');
  console.error('  Its database (node:sqlite) is built into Node itself — no extra');
  console.error('  install — but this Node is too old to have it.');
  console.error('  Install Node 24 LTS from https://nodejs.org and try again.');
  console.error('  Server will NOT start.');
  console.error('');
  process.exit(1);
}

const DB_FILENAME = 'waypoint.db';

// Old JSON file per store. `journal` is HEARTH's name for the log store.
const LEGACY_FILES = {
  log: 'log.json',
  journal: 'journal.json',
  events: 'events.json',
  shared: 'shared.json',
  messages: 'messages.json',
};

function fatal(title, detail) {
  console.error('');
  console.error('  *** ' + title + ' ***');
  console.error(detail);
  console.error('  Server will NOT start — refusing to run without its data store.');
  console.error('');
  process.exit(1);
}

// Resolve the data directory: env var wins, then config, then ./data.
function resolveDataDir(configDataDir) {
  const env = process.env.STARS_PUBLIC_DATA_DIR || process.env.STARS_DATA_DIR;
  if (env && env.trim()) return path.resolve(env.trim());
  if (configDataDir && String(configDataDir).trim()) return path.resolve(String(configDataDir).trim());
  return path.join(__dirname, 'data');
}

// node:sqlite has no db.transaction() helper (better-sqlite3 does), so a
// unit of work is wrapped in BEGIN IMMEDIATE / COMMIT by hand. On error
// the transaction is rolled back and the error rethrown.
function withTransaction(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch (ignored) { /* already rolled back */ }
    throw e;
  }
}

// Import legacy JSON files into an empty database. Idempotent: a store
// that already has rows is skipped, so re-running never duplicates.
// The JSON files are left untouched as a backup.
function migrateLegacy(db, legacyDir, stores) {
  const countStmt = db.prepare('SELECT COUNT(*) AS n FROM store_items WHERE store = ?');
  const insertStmt = db.prepare('INSERT OR IGNORE INTO store_items (store, id, seq, body) VALUES (?, ?, ?, ?)');
  const markStmt = db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES (?, '1')");
  for (const store of stores) {
    const file = LEGACY_FILES[store];
    if (!file) continue;
    const legacyPath = path.join(legacyDir, file);
    let raw;
    try {
      raw = fs.readFileSync(legacyPath, 'utf8');
    } catch (e) {
      continue; // No legacy file for this store — nothing to migrate.
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      console.log('  Data: legacy ' + file + ' is not valid JSON — left untouched, not imported.');
      continue;
    }
    if (countStmt.get(store).n > 0) {
      markStmt.run('seeded:' + store);
      continue; // Already migrated.
    }
    try {
      withTransaction(db, () => {
        if (Array.isArray(parsed)) {
          parsed.forEach((item, i) => {
            const id = (item && typeof item.id === 'string' && item.id) ? item.id : ('idx:' + i);
            insertStmt.run(store, id, i, JSON.stringify(item));
          });
        } else if (parsed && typeof parsed === 'object') {
          insertStmt.run(store, 'state', 0, JSON.stringify(parsed));
        }
        markStmt.run('seeded:' + store);
      });
      const n = Array.isArray(parsed) ? parsed.length : 1;
      console.log('  Data: migrated ' + file + ' into the database (' + n + ' record(s)). The JSON file is kept as a backup.');
    } catch (e) {
      console.log('  Data: WARNING — migration of ' + file + ' failed (' + e.message + '). The JSON file is untouched.');
    }
  }
}

// Open (or create) the store. Exits the process with a clear message if
// the data directory or database is unavailable — never starts empty.
//   opts.dataDir       — explicit data directory (highest precedence)
//   opts.configDataDir — `dataDir` from the station config (may be null)
//   opts.legacyDir     — where the old JSON files live (default ./data)
//   opts.stores        — store names to migrate (e.g. ['log','events',...])
//   opts.mirrorJson    — keep a JSON mirror of each store beside the
//                        database (default true). The mirrors are the live
//                        backup/export: the database is the source of truth
//                        and the JSON files always reflect it.
function initStore(opts) {
  opts = opts || {};
  const dataDir = opts.dataDir
    ? path.resolve(opts.dataDir)
    : resolveDataDir(opts.configDataDir);
  const legacyDir = opts.legacyDir ? path.resolve(opts.legacyDir) : path.join(__dirname, 'data');
  const mirrorJson = opts.mirrorJson !== false;

  // 1. The data directory must exist and be reachable. On Windows, if the
  //    external drive is unplugged, mkdirSync throws (ENOENT) — loud fail.
  //    This line prints BEFORE the attempt, so if startup ever stalls here
  //    the last log line shows which directory it stopped on.
  console.log('  Data: opening data directory ' + dataDir);
  try {
    fs.mkdirSync(dataDir, { recursive: true });
  } catch (e) {
    fatal('STARS-P DATA DIRECTORY ERROR',
      '  Could not create or reach the data directory:\n' +
      '    ' + dataDir + '\n' +
      '  ' + e.message + '\n' +
      '  If this is an external drive (e.g. D:\\waypoint-data), make sure it is\n' +
      '  plugged in, the drive letter has not changed, and the folder is writable.');
  }

  // 2. Open the database and prove it is writable. A read-only location
  //    (or a drive that vanished) throws here — loud fail.
  const dbPath = path.join(dataDir, DB_FILENAME);
  let db;
  try {
    db = new DatabaseSync(dbPath);
    // Enforce declared foreign keys (Dec 15, 2026 security review):
    // integrity should not rest on handler discipline alone.
    db.exec('PRAGMA foreign_keys = ON');
    db.exec('CREATE TABLE IF NOT EXISTS store_items (store TEXT NOT NULL, id TEXT NOT NULL, seq INTEGER NOT NULL, body TEXT NOT NULL, PRIMARY KEY (store, id))');
    db.exec('CREATE INDEX IF NOT EXISTS idx_store_items_seq ON store_items (store, seq)');
    db.exec('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
    // v1.4.0 accounts/profiles. CREATE IF NOT EXISTS makes this a safe
    // in-place upgrade for a v1.3.0 waypoint.db: existing content rows are
    // untouched, and the new tables simply appear beside them.
    db.exec(`CREATE TABLE IF NOT EXISTS profiles (
      id TEXT PRIMARY KEY,
      display_name TEXT NOT NULL,
      initials TEXT NOT NULL DEFAULT '',
      bio TEXT NOT NULL DEFAULT '',
      notes TEXT NOT NULL DEFAULT '',
      service_json TEXT NOT NULL DEFAULT '[]',
      awards_json TEXT NOT NULL DEFAULT '[]',
      rank_pips INTEGER NOT NULL DEFAULT 1,
      rank_style TEXT NOT NULL DEFAULT 'standard',
      hollow INTEGER NOT NULL DEFAULT 0,
      department TEXT NOT NULL DEFAULT '',
      position TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'On Duty',
      brass INTEGER NOT NULL DEFAULT 0,
      sort_order INTEGER NOT NULL DEFAULT 0,
      clearance INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT NOT NULL COLLATE NOCASE,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
      password_salt TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      scrypt_json TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      profile_id TEXT REFERENCES profiles(id),
      session_version INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_login_at TEXT,
      last_seen_at TEXT,
      digest_seen_at TEXT,
      card_pack_date TEXT
    )`);
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users (username COLLATE NOCASE)');
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_profile ON users (profile_id) WHERE profile_id IS NOT NULL');
    db.exec(`CREATE TABLE IF NOT EXISTS invites (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      purpose TEXT NOT NULL CHECK (purpose IN ('invite', 'reset')),
      username TEXT NOT NULL COLLATE NOCASE,
      display_name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
      profile_id TEXT REFERENCES profiles(id),
      user_id TEXT REFERENCES users(id),
      expires_at TEXT NOT NULL,
      used_at TEXT,
      revoked_at TEXT,
      created_by TEXT REFERENCES users(id),
      created_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_invites_username ON invites (username COLLATE NOCASE, purpose)');
    db.exec(`CREATE TABLE IF NOT EXISTS quarters (
      id TEXT PRIMARY KEY,
      deck INTEGER NOT NULL,
      label TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'quarters',
      profile_id TEXT UNIQUE REFERENCES profiles(id),
      title TEXT NOT NULL DEFAULT '',
      description TEXT NOT NULL DEFAULT '',
      door_status TEXT NOT NULL DEFAULT 'knock' CHECK (door_status IN ('open','knock','private')),
      image_file TEXT,
      image_type TEXT,
      updated_at TEXT NOT NULL
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS forum_boards (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      sort_order INTEGER NOT NULL DEFAULT 0,
      admin_only_post INTEGER NOT NULL DEFAULT 0,
      admin_only INTEGER NOT NULL DEFAULT 0
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS forum_threads (
      id TEXT PRIMARY KEY,
      board_id TEXT NOT NULL REFERENCES forum_boards(id),
      title TEXT NOT NULL,
      author_user_id TEXT REFERENCES users(id),
      author_name TEXT NOT NULL,
      pinned INTEGER NOT NULL DEFAULT 0,
      locked INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_post_at TEXT NOT NULL
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS forum_posts (
      id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL REFERENCES forum_threads(id),
      author_user_id TEXT REFERENCES users(id),
      author_name TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_forum_threads_board ON forum_threads (board_id, pinned DESC, last_post_at DESC)');
    // Knock First (Dec 9, 2026): a crew member knocks on occupied
    // knock/private quarters; the occupant approves (24-hour view grant)
    // or declines (reveals nothing, 24-hour re-knock cooldown). Pending
    // knocks expire after 7 days. occupant_profile_id snapshots who the
    // door belonged to, so a reassignment voids old knocks/grants.
    db.exec(`CREATE TABLE IF NOT EXISTS quarters_knocks (
      id TEXT PRIMARY KEY,
      quarters_id TEXT NOT NULL REFERENCES quarters(id),
      occupant_profile_id TEXT REFERENCES profiles(id),
      knocker_user_id TEXT NOT NULL REFERENCES users(id),
      knocker_username TEXT NOT NULL DEFAULT '',
      knocker_name TEXT NOT NULL DEFAULT '',
      note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','declined','expired')),
      created_at TEXT NOT NULL,
      responded_at TEXT,
      expires_at TEXT NOT NULL,
      grant_expires_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_knocks_occupant ON quarters_knocks (occupant_profile_id, status, created_at DESC)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_knocks_knocker ON quarters_knocks (knocker_user_id, created_at DESC)');
    db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_knocks_one_pending
      ON quarters_knocks (quarters_id, knocker_user_id) WHERE status = 'pending'`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_forum_posts_thread ON forum_posts (thread_id, created_at ASC)');
    // Doorstep notes (Dec 9, 2026): a short note left at occupied
    // quarters for the occupant to find later. The occupant snapshot
    // means reassignment retires notes left for the previous occupant.
    db.exec(`CREATE TABLE IF NOT EXISTS doorstep_notes (
      id TEXT PRIMARY KEY,
      quarters_id TEXT NOT NULL REFERENCES quarters(id),
      occupant_profile_id TEXT REFERENCES profiles(id),
      author_user_id TEXT NOT NULL REFERENCES users(id),
      author_username TEXT NOT NULL DEFAULT '',
      author_name TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL,
      created_at TEXT NOT NULL,
      read_at TEXT,
      removed_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_doorstep_occupant ON doorstep_notes (occupant_profile_id, removed_at, created_at DESC)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_doorstep_author ON doorstep_notes (author_user_id, created_at DESC)');
    // Crew trading cards (Dec 9, 2026): collectible cards generated from
    // crew profiles. Daily pack (3 cards, station/UTC day), duplicates
    // trade between crew. Collection counts never go negative; trades
    // re-check duplicate counts inside a transaction before swapping.
    db.exec(`CREATE TABLE IF NOT EXISTS card_collection (
      user_id TEXT NOT NULL REFERENCES users(id),
      profile_id TEXT NOT NULL REFERENCES profiles(id),
      count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
      first_collected_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (user_id, profile_id)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS card_trades (
      id TEXT PRIMARY KEY,
      from_user_id TEXT NOT NULL REFERENCES users(id),
      to_user_id TEXT NOT NULL REFERENCES users(id),
      offer_profile_id TEXT NOT NULL REFERENCES profiles(id),
      request_profile_id TEXT NOT NULL REFERENCES profiles(id),
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','accepted','declined','cancelled','expired')),
      created_at TEXT NOT NULL,
      responded_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_card_trades_to ON card_trades (to_user_id, status, created_at DESC)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_card_trades_from ON card_trades (from_user_id, status, created_at DESC)');
    // Latinum economy (Dec 9, 2026): ledger-backed balances (balance is
    // always the sum of entries), earn caps, shop inventory, trivia
    // answers, achievements, scavenger finds. No real money, ever.
    db.exec(`CREATE TABLE IF NOT EXISTS latinum_ledger (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      amount INTEGER NOT NULL,
      kind TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      ref TEXT UNIQUE,
      created_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_latinum_user ON latinum_ledger (user_id, created_at DESC)');
    db.exec(`CREATE TABLE IF NOT EXISTS user_items (
      user_id TEXT NOT NULL REFERENCES users(id),
      item_id TEXT NOT NULL,
      count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
      first_acquired_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (user_id, item_id)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS trivia_answers (
      user_id TEXT NOT NULL REFERENCES users(id),
      station_date TEXT NOT NULL,
      question_index INTEGER NOT NULL,
      correct INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      PRIMARY KEY (user_id, station_date, question_index)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS user_achievements (
      user_id TEXT NOT NULL REFERENCES users(id),
      achievement_key TEXT NOT NULL,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (user_id, achievement_key)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS user_special_cards (
      user_id TEXT NOT NULL REFERENCES users(id),
      card_key TEXT NOT NULL,
      count INTEGER NOT NULL DEFAULT 0 CHECK (count >= 0),
      first_acquired_at TEXT NOT NULL,
      PRIMARY KEY (user_id, card_key)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS scavenger_finds (
      user_id TEXT NOT NULL REFERENCES users(id),
      week_key TEXT NOT NULL,
      profile_id TEXT REFERENCES profiles(id),
      found_at TEXT NOT NULL,
      PRIMARY KEY (user_id, week_key)
    )`);
    // v1.4.1 flag-officer pips: existing hosted databases gain rank_style
    // in place; standard pips remain the default for every existing profile.
    const profileColumns = db.prepare('PRAGMA table_info(profiles)').all().map(function (c) { return c.name; });
    if (!profileColumns.includes('rank_style')) {
      db.exec("ALTER TABLE profiles ADD COLUMN rank_style TEXT NOT NULL DEFAULT 'standard'");
    }
    // Avatar uploads (Dec 9, 2026): optional picture per crew profile;
    // initials remain the default/fallback when no avatar is set.
    if (!profileColumns.includes('avatar_file')) {
      db.exec('ALTER TABLE profiles ADD COLUMN avatar_file TEXT');
    }
    if (!profileColumns.includes('avatar_type')) {
      db.exec('ALTER TABLE profiles ADD COLUMN avatar_type TEXT');
    }
    // Clearance levels (Dec 9, 2026): admin-assigned CL0-CL20 per profile,
    // default CL1. Not tied to rank yet; manifest fields gate on it.
    if (!profileColumns.includes('clearance')) {
      db.exec('ALTER TABLE profiles ADD COLUMN clearance INTEGER NOT NULL DEFAULT 1');
    }
    const userColumns = db.prepare('PRAGMA table_info(users)').all().map(function (c) { return c.name; });
    if (!userColumns.includes('last_seen_at')) {
      db.exec('ALTER TABLE users ADD COLUMN last_seen_at TEXT');
    }
    if (!userColumns.includes('digest_seen_at')) {
      db.exec('ALTER TABLE users ADD COLUMN digest_seen_at TEXT');
    }
    if (!userColumns.includes('card_pack_date')) {
      db.exec('ALTER TABLE users ADD COLUMN card_pack_date TEXT');
    }
    if (!userColumns.includes('muted_until')) {
      db.exec('ALTER TABLE users ADD COLUMN muted_until TEXT');
    }
    if (!userColumns.includes('brig_until')) {
      db.exec('ALTER TABLE users ADD COLUMN brig_until TEXT');
    }
    // Admin-gated forum boards (Dec 11, 2026): Operations and Archive &
    // History are admin-only (not listed/readable/postable by members).
    const boardColumns = db.prepare('PRAGMA table_info(forum_boards)').all().map(function (c) { return c.name; });
    if (!boardColumns.includes('admin_only')) {
      db.exec('ALTER TABLE forum_boards ADD COLUMN admin_only INTEGER NOT NULL DEFAULT 0');
    }
    // Quarters customization (Dec 11, 2026): occupant-chosen layout,
    // accent color, font, and awards shelf. Defaults preserve the
    // existing look for every room already aboard.
    const quartersColumns = db.prepare('PRAGMA table_info(quarters)').all().map(function (c) { return c.name; });
    if (!quartersColumns.includes('layout')) {
      db.exec("ALTER TABLE quarters ADD COLUMN layout TEXT NOT NULL DEFAULT 'classic'");
    }
    if (!quartersColumns.includes('accent')) {
      db.exec("ALTER TABLE quarters ADD COLUMN accent TEXT NOT NULL DEFAULT 'brass'");
    }
    if (!quartersColumns.includes('font')) {
      db.exec("ALTER TABLE quarters ADD COLUMN font TEXT NOT NULL DEFAULT 'station'");
    }
    if (!quartersColumns.includes('shelf')) {
      db.exec("ALTER TABLE quarters ADD COLUMN shelf TEXT NOT NULL DEFAULT '[]'");
    }
    db.exec(`CREATE TABLE IF NOT EXISTS mod_actions (
      id TEXT PRIMARY KEY,
      actor_user_id TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      target_user_id TEXT NOT NULL,
      target_name TEXT NOT NULL,
      action TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      until_at TEXT,
      created_at TEXT NOT NULL
    )`);
    // Manual badges (Dec 9, 2026): identity only, never permissions.
    // Every badge is admin-assigned; nothing is automatic. Seed catalog is
    // one-time and assignments start at zero — the Captain badges people.
    db.exec(`CREATE TABLE IF NOT EXISTS badges (
      id TEXT PRIMARY KEY,
      key TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      symbol TEXT NOT NULL DEFAULT '',
      color TEXT NOT NULL DEFAULT '#c9a86a',
      style TEXT NOT NULL DEFAULT 'outline',
      kind TEXT NOT NULL DEFAULT 'community',
      sort_order INTEGER NOT NULL DEFAULT 100,
      created_at TEXT NOT NULL
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS profile_badges (
      profile_id TEXT NOT NULL REFERENCES profiles(id),
      badge_id TEXT NOT NULL REFERENCES badges(id),
      granted_by TEXT,
      granted_at TEXT NOT NULL,
      PRIMARY KEY (profile_id, badge_id)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS badge_grants (
      id TEXT PRIMARY KEY,
      profile_id TEXT NOT NULL,
      profile_name TEXT NOT NULL DEFAULT '',
      badge_id TEXT NOT NULL,
      badge_key TEXT NOT NULL DEFAULT '',
      badge_name TEXT NOT NULL DEFAULT '',
      granted_by TEXT,
      granted_at TEXT NOT NULL
    )`);
    const seedBadges = [
      ['badge-station-crew', 'station-crew', 'Station Crew', '✦', '#c9a86a', 'solid', 'core', 1],
      ['badge-staff', 'staff', 'Staff', '', '#c9a86a', 'outline', 'core', 2],
      ['badge-founding-crew', 'founding-crew', 'Founding Crew', '', '#e8c877', 'solid', 'core', 3],
      ['badge-visitor', 'visitor', 'Visitor', '', '#7fa3bd', 'outline', 'core', 4],
      ['badge-verity-station', 'verity-station', 'Verity Station', '', '#b08cc4', 'outline', 'community', 5]
    ];
    // One-time seeding (Dec 9, 2026): all badges are deletable, including
    // seeded ones, and a deleted badge must stay deleted across restarts.
    // Seed only on a fresh install (empty table, no flag); an existing
    // catalog just gets the flag so deletions are never resurrected.
    const badgesSeeded = db.prepare("SELECT value FROM meta WHERE key = 'badges_seeded'").get();
    if (!badgesSeeded) {
      const badgeCount = db.prepare('SELECT COUNT(*) AS c FROM badges').get().c;
      if (badgeCount === 0) {
        const seedBadgeStmt = db.prepare(`INSERT OR IGNORE INTO badges
          (id, key, name, symbol, color, style, kind, sort_order, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`);
        seedBadges.forEach(function (b) { seedBadgeStmt.run(b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], new Date().toISOString()); });
      }
      db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES ('badges_seeded', '1')").run();
    }
    // Crew messaging (Dec 9, 2026): async direct messages between members,
    // replacing the legacy terminal-to-terminal Comms panel on Waypoint.
    // Broadcasts (staff PM All) are one row per recipient sharing a
    // broadcast_group; replies are ordinary DMs to the sender. Blocks are
    // one-way and quiet. Admins have no API to read others' messages.
    db.exec(`CREATE TABLE IF NOT EXISTS messages_dm (
      id TEXT PRIMARY KEY,
      sender_id TEXT NOT NULL REFERENCES users(id),
      recipient_id TEXT NOT NULL REFERENCES users(id),
      body TEXT NOT NULL,
      is_broadcast INTEGER NOT NULL DEFAULT 0,
      broadcast_group TEXT,
      created_at TEXT NOT NULL,
      read_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_dm_recipient ON messages_dm (recipient_id, read_at, created_at DESC)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_dm_pair ON messages_dm (sender_id, recipient_id, created_at ASC)');
    // Calendar (Dec 9, 2026): station events under Comms, absorbing the
    // old yearly countdowns. Times are UTC ISO strings; the client shows
    // viewer-local time with Station Time (UTC) noted. RSVPs are one row
    // per member per event (going / maybe / cant).
    db.exec(`CREATE TABLE IF NOT EXISTS calendar_events (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      location TEXT NOT NULL DEFAULT '',
      starts_at TEXT NOT NULL,
      ends_at TEXT,
      created_by TEXT REFERENCES users(id),
      creator_name TEXT NOT NULL DEFAULT '',
      migrated_from TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_calendar_starts ON calendar_events (starts_at ASC)');
    db.exec(`CREATE TABLE IF NOT EXISTS event_rsvps (
      event_id TEXT NOT NULL REFERENCES calendar_events(id),
      user_id TEXT NOT NULL REFERENCES users(id),
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (event_id, user_id)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS dm_blocks (
      blocker_id TEXT NOT NULL REFERENCES users(id),
      blocked_id TEXT NOT NULL REFERENCES users(id),
      created_at TEXT NOT NULL,
      PRIMARY KEY (blocker_id, blocked_id)
    )`);
    // Front Door / Docking Control (Dec 10, 2026): staff-side welcome
    // state per crew profile. One row per profile, created lazily by the
    // docking endpoints or a quarters assignment. Staff notes and timers
    // in this table are administrator-only and never enter member
    // payloads; the member-facing fields are only the First Docking
    // dismiss/reopen stamps. CREATE IF NOT EXISTS makes this a safe
    // in-place upgrade for existing databases.
    db.exec(`CREATE TABLE IF NOT EXISTS docking_state (
      profile_id TEXT PRIMARY KEY REFERENCES profiles(id),
      welcomed_at TEXT,
      welcomed_by TEXT REFERENCES users(id),
      decisions_deferred_at TEXT,
      decisions_deferred_by TEXT REFERENCES users(id),
      decisions_note TEXT NOT NULL DEFAULT '',
      decisions_resolved_at TEXT,
      decisions_resolved_by TEXT REFERENCES users(id),
      staff_note TEXT NOT NULL DEFAULT '',
      first_thread_note TEXT NOT NULL DEFAULT '',
      first_docking_dismissed_at TEXT,
      first_docking_reopened_at TEXT,
      quarters_ready_at TEXT,
      quarters_id TEXT,
      quarters_label TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )`);
    // Ground Control mug shelf (Dec 10, 2026): a mug appears only
    // after that crew member has found the coffee shop page.
    db.exec(`CREATE TABLE IF NOT EXISTS groundcontrol_finds (
      profile_id TEXT PRIMARY KEY REFERENCES profiles(id),
      found_at TEXT NOT NULL
    )`);

    // Phase 1 Conversation (Dec 15, 2026): unread tracking, soft-delete /
    // hide / edited markers, reactions, reports, notifications (mentions),
    // and a general audit log. All idempotent, existing data preserved.
    const forumPostColumns = db.prepare('PRAGMA table_info(forum_posts)').all().map(function (c) { return c.name; });
    if (!forumPostColumns.includes('edited_at')) db.exec('ALTER TABLE forum_posts ADD COLUMN edited_at TEXT');
    if (!forumPostColumns.includes('deleted_at')) db.exec('ALTER TABLE forum_posts ADD COLUMN deleted_at TEXT');
    if (!forumPostColumns.includes('deleted_by')) db.exec('ALTER TABLE forum_posts ADD COLUMN deleted_by TEXT');
    if (!forumPostColumns.includes('hidden_at')) db.exec('ALTER TABLE forum_posts ADD COLUMN hidden_at TEXT');
    if (!forumPostColumns.includes('hidden_by')) db.exec('ALTER TABLE forum_posts ADD COLUMN hidden_by TEXT');
    const forumBoardCols2 = db.prepare('PRAGMA table_info(forum_boards)').all().map(function (c) { return c.name; });
    if (!forumBoardCols2.includes('archived')) db.exec('ALTER TABLE forum_boards ADD COLUMN archived INTEGER NOT NULL DEFAULT 0');
    const forumThreadCols = db.prepare('PRAGMA table_info(forum_threads)').all().map(function (c) { return c.name; });
    if (!forumThreadCols.includes('deleted_at')) db.exec('ALTER TABLE forum_threads ADD COLUMN deleted_at TEXT');
    db.exec(`CREATE TABLE IF NOT EXISTS forum_thread_reads (
      user_id TEXT NOT NULL REFERENCES users(id),
      thread_id TEXT NOT NULL REFERENCES forum_threads(id),
      last_read_at TEXT NOT NULL,
      PRIMARY KEY (user_id, thread_id)
    )`);
    db.exec(`CREATE TABLE IF NOT EXISTS forum_reactions (
      post_id TEXT NOT NULL REFERENCES forum_posts(id),
      user_id TEXT NOT NULL REFERENCES users(id),
      reaction TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (post_id, user_id, reaction)
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_forum_reactions_post ON forum_reactions (post_id)');
    db.exec(`CREATE TABLE IF NOT EXISTS forum_reports (
      id TEXT PRIMARY KEY,
      post_id TEXT NOT NULL REFERENCES forum_posts(id),
      reporter_user_id TEXT NOT NULL REFERENCES users(id),
      reason TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','dismissed')),
      resolved_by TEXT,
      resolved_at TEXT,
      created_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_forum_reports_status ON forum_reports (status, created_at DESC)');
    db.exec(`CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id),
      kind TEXT NOT NULL,
      actor_user_id TEXT,
      actor_name TEXT NOT NULL DEFAULT '',
      title TEXT NOT NULL DEFAULT '',
      body TEXT NOT NULL DEFAULT '',
      target_screen TEXT NOT NULL DEFAULT '',
      target_id TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      read_at TEXT
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications (user_id, read_at, created_at DESC)');
    db.exec(`CREATE TABLE IF NOT EXISTS audit_log (
      id TEXT PRIMARY KEY,
      actor_user_id TEXT,
      actor_name TEXT NOT NULL DEFAULT '',
      action TEXT NOT NULL,
      target_type TEXT NOT NULL DEFAULT '',
      target_id TEXT NOT NULL DEFAULT '',
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log (created_at DESC)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_forum_posts_author ON forum_posts (author_user_id, created_at DESC)');

    // Writability probe: a real write. Throws if the location is read-only.
    db.prepare("INSERT OR REPLACE INTO meta (key, value) VALUES ('db_version', '2')").run();
  } catch (e) {
    fatal('STARS-P DATABASE ERROR',
      '  Could not open the STARS-P database for writing:\n' +
      '    ' + dbPath + '\n' +
      '  ' + e.message + '\n' +
      '  Check the drive is connected, the folder exists, and it is writable.');
  }

  // 3. One-time import of any legacy JSON files (idempotent).
  migrateLegacy(db, legacyDir, opts.stores || []);

  console.log('  Data: SQLite store ready — ' + dbPath);

  const loadArrayStmt = db.prepare('SELECT body FROM store_items WHERE store = ? ORDER BY seq ASC');
  const deleteStmt = db.prepare('DELETE FROM store_items WHERE store = ?');
  const insertStmt = db.prepare('INSERT INTO store_items (store, id, seq, body) VALUES (?, ?, ?, ?)');
  const metaGetStmt = db.prepare('SELECT value FROM meta WHERE key = ?');
  const metaSetStmt = db.prepare("INSERT OR IGNORE INTO meta (key, value) VALUES (?, '1')");
  const metaPutStmt = db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value");

  // JSON mirror: after every successful database write, rewrite the
  // matching JSON file beside the database so the old files stay a live,
  // human-readable backup/export. A mirror failure never fails the
  // request — the database is the source of truth.
  function writeMirror(storeName, data) {
    if (!mirrorJson) return;
    const file = LEGACY_FILES[storeName];
    if (!file) return;
    try {
      fs.writeFileSync(path.join(dataDir, file), JSON.stringify(data, null, 2), 'utf8');
    } catch (e) {
      console.log('  Data: WARNING — could not write JSON backup ' + file + ' (' + e.message + '). The database copy is unaffected.');
    }
  }

  return {
    dataDir,
    dbPath,
    // Exposed for auth.js (accounts/profiles live in the same database).
    db,
    withTransaction(fn) { return withTransaction(db, fn); },
    close() { try { db.close(); } catch (e) { /* already closed */ } },

    // Whole-array load/save — identical behaviour to the old JSON files.
    loadArray(storeName) {
      const rows = loadArrayStmt.all(storeName);
      const out = [];
      for (const row of rows) {
        try { out.push(JSON.parse(row.body)); } catch (e) { /* skip a corrupt row */ }
      }
      return out;
    },
    saveArray(storeName, items) {
      withTransaction(db, () => {
        deleteStmt.run(storeName);
        items.forEach((item, i) => {
          const id = (item && typeof item.id === 'string' && item.id) ? item.id : ('idx:' + i);
          insertStmt.run(storeName, id, i, JSON.stringify(item));
        });
      });
      writeMirror(storeName, items);
    },

    // Seeding flags (events: seeded once from the config, never re-seeded).
    wasSeeded(storeName) {
      return !!metaGetStmt.get('seeded:' + storeName);
    },
    markSeeded(storeName) {
      metaSetStmt.run('seeded:' + storeName);
    },
    getMeta(key) {
      const row = metaGetStmt.get(key);
      return row ? row.value : null;
    },
    setMeta(key, value) {
      metaPutStmt.run(key, String(value));
    }
  };
}

module.exports = { initStore, resolveDataDir, migrateLegacy, LEGACY_FILES, DB_FILENAME };
