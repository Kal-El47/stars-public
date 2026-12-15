// ============================================================================
// AUTH + ACCOUNTS — invite-only named accounts for STARS-P (v1.4.0)
//
// Design:
//  - No public signup. The first run creates one administrator account.
//  - Upgrading from v1.3.0: if data/auth.json still holds the old shared
//    terminal password and no user accounts exist, that password may be
//    used ONCE to claim/create the administrator account. The claim
//    rotates the session secret and rewrites auth.json without the old
//    password hash, so the shared password can never log anyone in again.
//  - Admins invite named people with a one-time, expiring link. Only a
//    SHA-256 hash of the invite/reset token is stored; the invitee sets
//    their own password. Passwords are stored only as scrypt hashes.
//  - Roles are deliberately small for v1: admin and member.
//  - Sessions are HMAC-signed, httpOnly, SameSite=Lax cookies lasting
//    30 days. The token names the user and carries that user's
//    session_version; disabling an account, changing/resetting its
//    password, changing its role, or an explicit admin revocation bumps
//    the version and therefore revokes existing sessions.
//  - Every account links to a crew profile persisted in SQLite. Profiles
//    are seeded once from config crew when the profile table is empty and
//    are never overwritten by config on restart.
//  - Members may edit only their own profile's presentation fields.
//    Service history + awards are staff/admin-editable only (Dec 9, 2026):
//    staff = Staff badge OR clearance >= CL6 (same threshold as PM All);
//    staff may edit ONLY those two fields on another profile.
//    Username, role, rank/pips, department, official position, status,
//    clearance, badges, and active/disabled state are admin-only and
//    enforced here on the server, not merely hidden in the UI.
//  - Standalone peer behaviour is preserved: with no STARS_PEER_URLS,
//    peer endpoints refuse traffic; with peers configured, only known
//    peer addresses may use the peer-sync surface.
// ============================================================================
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const AUTH_FILE = 'auth.json';
const SESSION_DAYS = 30;
const SESSION_MS = SESSION_DAYS * 24 * 60 * 60 * 1000;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 200;
const MAX_ATTEMPTS = 5; // per IP+username
const MAX_IP_ATTEMPTS = 20; // per IP, all usernames
const MAX_ACCOUNT_ATTEMPTS = 10; // per supplied username, all IPs (M2)
const LOCKOUT_MS = 5 * 60 * 1000;
const ACCOUNT_LOCKOUT_MS = 15 * 60 * 1000;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOCKOUT_MS = 60 * 60 * 1000;
const STEP_UP_MS = 10 * 60 * 1000;
const SESSION_RENEW_AFTER_MS = 24 * 60 * 60 * 1000;
// OWASP-recommended scrypt cost for new hashes (Dec 15, 2026 review).
// Stored per-user params let old N=16384 hashes keep verifying; a
// successful login transparently rehashes up to these parameters.
const SCRYPT_OPTS = { N: 131072, r: 8, p: 1, keylen: 64 };
// Small blocklist for NEW passwords only (setup / invite-accept /
// change). Existing passwords are never re-checked against it, so
// nobody is locked out by this list; it only stops the guesses an
// online attacker tries first. Compared case-insensitively, exact
// match after trimming.
const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'password123', 'password1234', 'passw0rd',
  '12345678', '123456789', '1234567890', '12345678910', 'qwerty123',
  'qwertyuiop', 'abc12345', 'abcd1234', 'letmein123', 'welcome1',
  'welcome123', 'admin123', 'administrator', 'changeme', 'changeme123',
  'iloveyou', 'princess', 'football', 'baseball', 'sunshine', 'shadow123',
  'superman', 'batman123', 'dragon123', 'monkey123', 'master123',
  'killer123', 'hunter123', 'charlie1', 'aa123456', 'donald123',
  'freedom1', 'whatever', 'trustno1', 'starwars', 'startrek', 'starfleet',
  'enterprise', 'waypoint', 'waypoint1', 'waypoint123', 'secondstar',
  'captain1', 'captain123', 'computer', 'internet', 'michelle',
  'jennifer', 'jordan123', 'michael1', 'michael123', 'liverpool',
  'cheese123', 'pokemon1', 'naruto123', 'lol12345', 'secret123',
  'summer123', 'winter123', 'spring123', 'autumn123', 'login123'
]);
// Clearance levels (Dec 9, 2026): admin-assigned CL0-CL20 per profile,
// default CL1, not tied to rank yet (rank-derived when promotions live).
// Manifest fields layer by the VIEWER's clearance, enforced here:
//   CL0+ base identity, CL2+ position/department/rank/quarters,
//   CL6+ duty status/presence/bio/service/awards + others' clearance.
// Notes, account role, sort order, edit controls: admin (or self) only.
// Admins bypass; own profile is always full to self.
const CLEARANCE = { BASE: 0, MID: 2, SENIOR: 6, MAX: 20, DEFAULT: 1 };
const MEMBER_PROFILE_FIELDS = ['displayName', 'initials', 'bio', 'notes', 'service', 'awards'];
const ADMIN_PROFILE_FIELDS = ['rankPips', 'rankStyle', 'hollow', 'department', 'position', 'status', 'brass', 'sortOrder', 'clearance'];
const STAFF_PROFILE_FIELDS = ['service', 'awards', 'position', 'department', 'status'];
const ALL_PROFILE_FIELDS = MEMBER_PROFILE_FIELDS.concat(ADMIN_PROFILE_FIELDS);

function nowIso() { return new Date().toISOString(); }
function newId() { return crypto.randomUUID(); }
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  return Buffer.from(String(str).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}
function clientIp(req) {
  return (req.ip || (req.socket && req.socket.remoteAddress) || 'unknown');
}
function parseCookies(req) {
  const out = {};
  const header = req.headers && req.headers.cookie;
  if (!header) return out;
  header.split(';').forEach(function (part) {
    const i = part.indexOf('=');
    if (i === -1) return;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    if (k) out[k] = v;
  });
  return out;
}
function hasControlChars(value, allowNewlines) {
  for (const ch of value) {
    const code = ch.codePointAt(0);
    if (code === 127) return true;
    if (code < 32 && !(allowNewlines && (ch === '\n' || ch === '\t'))) return true;
  }
  return false;
}
function cleanText(value, max, opts) {
  opts = opts || {};
  if (typeof value !== 'string') return null;
  const text = opts.preserveWhitespace ? value.trim() : value.trim().replace(/\s+/g, ' ');
  if (!opts.allowEmpty && !text) return null;
  if (text.length > max) return null;
  if (hasControlChars(text, !!opts.allowNewlines)) return null;
  return text;
}
function validUsername(value) {
  return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/.test(value.trim());
}
function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim() : '';
}
function initialsFromName(name) {
  const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return 'WP';
  return parts.slice(0, 2).map(function (p) { return p[0].toUpperCase(); }).join('').slice(0, 4);
}
function validPassword(pw) {
  return typeof pw === 'string' && pw.length >= MIN_PASSWORD && pw.length <= MAX_PASSWORD &&
    !COMMON_PASSWORDS.has(pw.trim().toLowerCase());
}
const PASSWORD_RULE_ERROR = 'Choose a password of at least 8 characters that is not a common password.';
// Bound stored scrypt params before use: a tampered DB row must not be
// able to make verify allocate gigabytes or burn minutes of CPU.
// Returns sanitized opts or null.
function boundedScryptOpts(parsed) {
  if (!parsed || typeof parsed !== 'object') return null;
  const N = Number(parsed.N), r = Number(parsed.r), pp = Number(parsed.p), keylen = Number(parsed.keylen);
  if (!Number.isInteger(N) || N < 1024 || N > 262144 || (N & (N - 1)) !== 0) return null;
  if (!Number.isInteger(r) || r < 1 || r > 16) return null;
  if (!Number.isInteger(pp) || pp < 1 || pp > 8) return null;
  if (!Number.isInteger(keylen) || keylen < 32 || keylen > 128) return null;
  // scrypt memory is ~128*r*(N+p+2) bytes; cap it at 256 MiB.
  if (128 * r * (N + pp + 2) > 256 * 1024 * 1024) return null;
  return { N, r, p: pp, keylen, maxmem: 256 * 1024 * 1024 };
}
function scryptOptsForNewHash() {
  return Object.assign({}, SCRYPT_OPTS, { maxmem: 256 * 1024 * 1024 });
}
function hashPassword(password, saltHex, opts) {
  const use = opts ? boundedScryptOpts(opts) : scryptOptsForNewHash();
  if (!use) throw new Error('Invalid scrypt parameters.');
  return crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), use.keylen, use).toString('hex');
}
function parseScryptJson(scryptJson) {
  try {
    const parsed = typeof scryptJson === 'string' ? JSON.parse(scryptJson) : scryptJson;
    return boundedScryptOpts(parsed);
  } catch (e) { return null; }
}
function needsRehash(scryptJson) {
  const opts = parseScryptJson(scryptJson);
  if (!opts) return true;
  return opts.N < SCRYPT_OPTS.N || opts.r < SCRYPT_OPTS.r ||
    opts.p < SCRYPT_OPTS.p || opts.keylen < SCRYPT_OPTS.keylen;
}
function passwordRecord(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    salt,
    hash: hashPassword(password, salt),
    scrypt: { N: SCRYPT_OPTS.N, r: SCRYPT_OPTS.r, p: SCRYPT_OPTS.p, keylen: SCRYPT_OPTS.keylen }
  };
}
function passwordMatches(password, saltHex, expectedHex, scryptJson) {
  try {
    // No stored params (very old rows) means the pre-2026 defaults.
    const opts = scryptJson ? parseScryptJson(scryptJson)
      : boundedScryptOpts({ N: 16384, r: 8, p: 1, keylen: 64 });
    if (!opts) return false;
    if (typeof saltHex !== 'string' || !/^[0-9a-fA-F]{16,64}$/.test(saltHex) || saltHex.length % 2) return false;
    if (typeof expectedHex !== 'string' || expectedHex.length !== opts.keylen * 2 ||
        !/^[0-9a-fA-F]+$/.test(expectedHex)) return false;
    const hashed = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), opts.keylen, opts);
    const expected = Buffer.from(expectedHex, 'hex');
    return hashed.length === expected.length && crypto.timingSafeEqual(hashed, expected);
  } catch (e) {
    return false;
  }
}
function timingSafeStringEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}
let dummyPasswordRecord = null;
function burnPasswordCheck(password) {
  if (!dummyPasswordRecord) dummyPasswordRecord = passwordRecord(crypto.randomBytes(24).toString('hex'));
  passwordMatches(String(password || ''), dummyPasswordRecord.salt, dummyPasswordRecord.hash, dummyPasswordRecord.scrypt);
}
function tokenHash(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}
function parseJsonArray(value) {
  try {
    const parsed = JSON.parse(value || '[]');
    return Array.isArray(parsed) ? parsed : [];
  } catch (e) {
    return [];
  }
}
function validateService(value) {
  if (!Array.isArray(value) || value.length > 20) return null;
  const out = [];
  for (const entry of value) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return null;
    const dates = cleanText(entry.dates, 60, { allowEmpty: true });
    const post = cleanText(entry.post, 140);
    const desc = cleanText(entry.desc, 500, { allowEmpty: true, allowNewlines: true, preserveWhitespace: true });
    if (dates === null || post === null || desc === null) return null;
    out.push({ dates, post, desc });
  }
  return out;
}
function validateAwards(value) {
  if (!Array.isArray(value) || value.length > 30) return null;
  const out = [];
  for (const award of value) {
    const text = cleanText(award, 140);
    if (text === null) return null;
    out.push(text);
  }
  return out;
}
// Returns { fields } or { error, status }. Unknown fields are rejected so a
// crafted request cannot smuggle account controls through a profile update.
function validateProfileInput(input, opts) {
  opts = opts || {};
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { error: 'Profile details are required.', status: 400 };
  }
  const keys = Object.keys(input);
  for (const key of keys) {
    if (ALL_PROFILE_FIELDS.indexOf(key) === -1) {
      return { error: 'Unknown profile field: ' + key, status: 400 };
    }
    if (!opts.admin && ADMIN_PROFILE_FIELDS.indexOf(key) !== -1 &&
        !(opts.staff && STAFF_PROFILE_FIELDS.indexOf(key) !== -1)) {
      return { error: (STAFF_PROFILE_FIELDS.indexOf(key) !== -1
        ? 'Only staff or an administrator can change ' + key + '.'
        : 'Only an administrator can change ' + key + '.'), status: 403 };
    }
  }
  const fields = {};
  if ('displayName' in input) {
    fields.displayName = cleanText(input.displayName, 80);
    if (fields.displayName === null) return { error: 'Display name must be 1–80 characters.', status: 400 };
  }
  if ('initials' in input) {
    fields.initials = cleanText(input.initials, 4, { allowEmpty: true });
    if (fields.initials === null || (fields.initials && !/^[A-Za-z0-9]+$/.test(fields.initials))) {
      return { error: 'Initials must be up to 4 letters or numbers.', status: 400 };
    }
    fields.initials = fields.initials.toUpperCase();
  }
  if ('bio' in input) {
    fields.bio = cleanText(input.bio, 2000, { allowEmpty: true, allowNewlines: true, preserveWhitespace: true });
    if (fields.bio === null) return { error: 'Biography is too long or contains invalid characters.', status: 400 };
  }
  if ('notes' in input) {
    fields.notes = cleanText(input.notes, 2000, { allowEmpty: true, allowNewlines: true, preserveWhitespace: true });
    if (fields.notes === null) return { error: 'Notes are too long or contain invalid characters.', status: 400 };
  }
  if ('service' in input) {
    fields.service = validateService(input.service);
    if (fields.service === null) return { error: 'Service history must be up to 20 valid entries.', status: 400 };
  }
  if ('awards' in input) {
    fields.awards = validateAwards(input.awards);
    if (fields.awards === null) return { error: 'Awards must be up to 30 short names.', status: 400 };
  }
  if ('rankPips' in input) {
    if (!Number.isInteger(input.rankPips) || input.rankPips < 0 || input.rankPips > 5) {
      return { error: 'Rank pips must be a whole number from 0 to 5.', status: 400 };
    }
    fields.rankPips = input.rankPips;
  }
  if ('rankStyle' in input) {
    if (input.rankStyle !== 'standard' && input.rankStyle !== 'flag' && input.rankStyle !== 'cadet') {
      return { error: 'Rank style must be standard, cadet, or flag.', status: 400 };
    }
    fields.rankStyle = input.rankStyle;
  }
  if ('hollow' in input) {
    if (typeof input.hollow !== 'boolean') return { error: 'Hollow pip must be true or false.', status: 400 };
    fields.hollow = input.hollow;
  }
  if ('department' in input) {
    fields.department = cleanText(input.department, 80, { allowEmpty: true });
    if (fields.department === null) return { error: 'Department is too long.', status: 400 };
  }
  if ('position' in input) {
    fields.position = cleanText(input.position, 100, { allowEmpty: true });
    if (fields.position === null) return { error: 'Position is too long.', status: 400 };
  }
  if ('status' in input) {
    fields.status = cleanText(input.status, 60);
    if (fields.status === null) return { error: 'Status must be 1–60 characters.', status: 400 };
  }
  if ('brass' in input) {
    if (typeof input.brass !== 'boolean') return { error: 'Brass status must be true or false.', status: 400 };
    fields.brass = input.brass;
  }
  if ('clearance' in input) {
    if (!Number.isInteger(input.clearance) || input.clearance < 0 || input.clearance > CLEARANCE.MAX) {
      return { error: 'Clearance must be a whole number from CL0 to CL' + CLEARANCE.MAX + '.', status: 400 };
    }
    fields.clearance = input.clearance;
  }
  if ('sortOrder' in input) {
    if (!Number.isInteger(input.sortOrder) || input.sortOrder < -1000 || input.sortOrder > 1000) {
      return { error: 'Sort order must be a whole number.', status: 400 };
    }
    fields.sortOrder = input.sortOrder;
  }
  if (!opts.partial) {
    if (!fields.displayName) return { error: 'Display name is required.', status: 400 };
    if (fields.initials === undefined) fields.initials = initialsFromName(fields.displayName);
    if (fields.bio === undefined) fields.bio = '';
    if (fields.notes === undefined) fields.notes = '';
    if (fields.service === undefined) fields.service = [];
    if (fields.awards === undefined) fields.awards = [];
    if (fields.rankPips === undefined) fields.rankPips = 1;
    if (fields.rankStyle === undefined) fields.rankStyle = 'standard';
    if (fields.hollow === undefined) fields.hollow = false;
    if (fields.department === undefined) fields.department = '';
    if (fields.position === undefined) fields.position = '';
    if (fields.status === undefined) fields.status = 'On Duty';
    if (fields.brass === undefined) fields.brass = false;
    if (fields.sortOrder === undefined) fields.sortOrder = 0;
    if (fields.clearance === undefined) fields.clearance = CLEARANCE.DEFAULT;
  }
  return { fields };
}

function createAuth(opts) {
  opts = opts || {};
  const db = opts.db;
  if (!db) throw new Error('auth.createAuth requires the SQLite database handle.');
  const dataDir = opts.dataDir;
  const publicDir = opts.publicDir;
  const cookieName = opts.cookieName || 'waypoint_session';
  const attempts = new Map(); // ip|username -> attempt entry
  const ipAttempts = new Map(); // ip -> attempt entry
  const accountAttempts = new Map(); // supplied username (lowercased) -> entry
  const stepUpCookieName = cookieName + '_stepup';
  let peerSecretWarned = false;
  // Per-token session revocation (logout) without touching db.js:
  // auth.js owns this one table. Existing pre-jti tokens stay valid
  // until expiry/renewal (no mass re-login); new tokens carry a jti.
  let revokedTableReady = false;
  try {
    db.exec(`CREATE TABLE IF NOT EXISTS revoked_session_tokens (
      jti TEXT PRIMARY KEY,
      user_id TEXT,
      expires_at INTEGER NOT NULL,
      revoked_at TEXT NOT NULL
    )`);
    db.exec('CREATE INDEX IF NOT EXISTS idx_revoked_session_expires ON revoked_session_tokens (expires_at)');
    revokedTableReady = true;
  } catch (e) {
    console.log('  Auth: WARNING — could not create revoked_session_tokens (' + e.message +
      '); logout will clear the cookie but cannot revoke the token server-side.');
  }
  function pruneRevokedTokens() {
    if (!revokedTableReady) return;
    try { db.prepare('DELETE FROM revoked_session_tokens WHERE expires_at <= ?').run(Date.now()); } catch (e) {}
  }
  pruneRevokedTokens();

  function withTransaction(fn) {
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
  function userCount() {
    return db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  }
  function activeAdminCount() {
    return db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND active = 1").get().n;
  }
  function getUserById(id) {
    return db.prepare('SELECT * FROM users WHERE id = ?').get(id) || null;
  }
  function getUserByUsername(username) {
    return db.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE').get(username) || null;
  }
  function getProfileById(id) {
    return db.prepare('SELECT * FROM profiles WHERE id = ?').get(id) || null;
  }
  function profileLinkedUser(profileId) {
    return db.prepare('SELECT * FROM users WHERE profile_id = ?').get(profileId) || null;
  }
  function pendingInviteForProfile(profileId) {
    return db.prepare(`SELECT * FROM invites
      WHERE profile_id = ? AND purpose = 'invite' AND used_at IS NULL AND revoked_at IS NULL
        AND expires_at > ?
      ORDER BY created_at DESC LIMIT 1`).get(profileId, nowIso()) || null;
  }
  function insertProfile(fields) {
    const id = newId();
    const now = nowIso();
    db.prepare(`INSERT INTO profiles
      (id, display_name, initials, bio, notes, service_json, awards_json, rank_pips, rank_style, hollow,
       department, position, status, brass, sort_order, clearance, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, fields.displayName, fields.initials || initialsFromName(fields.displayName),
        fields.bio || '', fields.notes || '', JSON.stringify(fields.service || []),
        JSON.stringify(fields.awards || []), fields.rankPips == null ? 1 : fields.rankPips,
        ['flag','cadet'].includes(fields.rankStyle) ? fields.rankStyle : 'standard', fields.hollow ? 1 : 0, fields.department || '', fields.position || '',
        fields.status || 'On Duty', fields.brass ? 1 : 0, fields.sortOrder || 0,
        Number.isInteger(fields.clearance) ? fields.clearance : CLEARANCE.DEFAULT, now, now);
    return getProfileById(id);
  }
  function updateProfileRow(profileId, fields) {
    const columns = {
      displayName: 'display_name', initials: 'initials', bio: 'bio', notes: 'notes',
      rankPips: 'rank_pips', rankStyle: 'rank_style', hollow: 'hollow', department: 'department',
      position: 'position', status: 'status', brass: 'brass', sortOrder: 'sort_order', clearance: 'clearance'
    };
    const sets = [];
    const values = [];
    for (const key of Object.keys(fields)) {
      if (key === 'service') { sets.push('service_json = ?'); values.push(JSON.stringify(fields.service)); }
      else if (key === 'awards') { sets.push('awards_json = ?'); values.push(JSON.stringify(fields.awards)); }
      else if (columns[key]) {
        sets.push(columns[key] + ' = ?');
        values.push(typeof fields[key] === 'boolean' ? (fields[key] ? 1 : 0) : fields[key]);
      }
    }
    if (!sets.length) return getProfileById(profileId);
    sets.push('updated_at = ?');
    values.push(nowIso(), profileId);
    db.prepare('UPDATE profiles SET ' + sets.join(', ') + ' WHERE id = ?').run(...values);
    if (fields.displayName) {
      db.prepare('UPDATE users SET display_name = ?, updated_at = ? WHERE profile_id = ?')
        .run(fields.displayName, nowIso(), profileId);
    }
    return getProfileById(profileId);
  }
  function cleanupPlaceholderProfiles() {
    // v1.4.1 hosted cleanup: remove untouched demo officers seeded by
    // older default configs. A profile is removed only when it still
    // carries the placeholder note, has no linked account, and has no
    // pending invite. Edited or claimed profiles are never touched.
    const rows = db.prepare(`SELECT p.id FROM profiles p
      LEFT JOIN users u ON u.profile_id = p.id
      LEFT JOIN invites i ON i.profile_id = p.id
        AND i.purpose = 'invite' AND i.used_at IS NULL AND i.revoked_at IS NULL
        AND i.expires_at > ?
      WHERE p.notes LIKE 'Placeholder officer —%'
        AND u.id IS NULL AND i.id IS NULL`).all(nowIso());
    if (!rows.length) return;
    const del = db.prepare('DELETE FROM profiles WHERE id = ?');
    withTransaction(function () { rows.forEach(function (row) { del.run(row.id); }); });
    console.log('  Profiles: removed ' + rows.length + ' untouched placeholder profile(s).');
  }
  cleanupPlaceholderProfiles();

  function seedProfiles(seedCrew) {
    const count = db.prepare('SELECT COUNT(*) AS n FROM profiles').get().n;
    if (count > 0 || !Array.isArray(seedCrew) || !seedCrew.length) return;
    withTransaction(function () {
      seedCrew.forEach(function (crew, index) {
        const displayName = cleanText(crew && (crew.r || crew.displayName || crew.n), 80) || ('Crew Member ' + (index + 1));
        const input = {
          displayName,
          initials: cleanText(crew && crew.init, 4, { allowEmpty: true }) || initialsFromName(displayName),
          bio: typeof (crew && crew.bio) === 'string' ? crew.bio.slice(0, 2000) : '',
          notes: typeof (crew && crew.notes) === 'string' ? crew.notes.slice(0, 2000) : '',
          service: Array.isArray(crew && crew.service) ? crew.service : [],
          awards: Array.isArray(crew && crew.awards) ? crew.awards : [],
          rankPips: Number.isInteger(crew && crew.pips) ? Math.max(0, Math.min(5, crew.pips)) : 1,
          rankStyle: crew && ['flag','cadet'].includes(crew.rankStyle) ? crew.rankStyle : 'standard',
          hollow: !!(crew && crew.hollow),
          department: cleanText(crew && crew.d, 80, { allowEmpty: true }) || '',
          position: cleanText(crew && crew.n, 100, { allowEmpty: true }) || '',
          status: cleanText(crew && crew.s, 60) || 'On Duty',
          brass: !!(crew && crew.brass),
          sortOrder: index
        };
        const checked = validateProfileInput(input, { admin: true });
        if (checked.fields) insertProfile(checked.fields);
      });
    });
  }
  seedProfiles(opts.seedCrew || []);

  // --- auth.json: legacy shared password (v1) or session secret only (v2) ---
  function authPath() { return path.join(dataDir, AUTH_FILE); }
  function loadAuthFile() {
    let raw;
    try {
      raw = fs.readFileSync(authPath(), 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT') return { kind: 'none', rec: null };
      throw new Error('Could not read the authentication file.');
    }
    let rec;
    try { rec = JSON.parse(raw); } catch (e) { throw new Error('The authentication file is damaged.'); }
    const isHex = function (v, min) {
      return typeof v === 'string' && v.length >= min && v.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(v);
    };
    if (rec && rec.version === 1 && isHex(rec.salt, 16) && isHex(rec.hash, 32) && isHex(rec.secret, 32)) {
      return { kind: 'legacy', rec };
    }
    // Session secret is generated as 32 random bytes = 64 hex chars.
    if (rec && rec.version === 2 && isHex(rec.secret, 64)) {
      return { kind: 'v2', rec };
    }
    throw new Error('The authentication file is damaged.');
  }
  function saveSecret(secret) {
    fs.mkdirSync(dataDir, { recursive: true });
    const tmp = authPath() + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify({
      version: 2,
      secret,
      updatedAt: nowIso(),
      note: 'Session signing secret only. User password hashes live in waypoint.db.'
    }, null, 2), { encoding: 'utf8', mode: 0o600 });
    // writeFileSync mode only applies on create; force it in case a
    // stale .tmp from an older version is lying around. Best-effort:
    // Windows ACLs do not honour POSIX modes.
    try { fs.chmodSync(tmp, 0o600); } catch (e) {}
    fs.renameSync(tmp, authPath());
    try { fs.chmodSync(authPath(), 0o600); } catch (e) {}
  }
  function ensureSecret(rotate) {
    const loaded = loadAuthFile();
    if (!rotate && loaded.kind === 'v2') return loaded.rec.secret;
    const secret = crypto.randomBytes(32).toString('hex');
    saveSecret(secret);
    return secret;
  }
  // If accounts already exist, a leftover v1 file must never remain usable:
  // replace it with a fresh v2 secret file at startup.
  try { fs.chmodSync(authPath(), 0o600); } catch (e) { /* absent or Windows */ }
  try {
    if (userCount() > 0 && loadAuthFile().kind === 'legacy') ensureSecret(true);
    if (userCount() === 0 && !legacyRecord() && !process.env.STARS_SETUP_TOKEN) {
      console.log('  Auth: WARNING — no accounts exist and STARS_SETUP_TOKEN is not set: ' +
        'the FIRST visitor to reach this server can create the administrator account. ' +
        'Set STARS_SETUP_TOKEN before exposing a fresh instance, or complete setup immediately.');
    }
  } catch (e) {
    // The guard/status routes surface the damaged-file error; startup of
    // the content store itself should not silently discard credentials.
    console.log('  Auth: WARNING — ' + e.message);
  }
  function legacyRecord() {
    if (userCount() > 0) return null;
    const loaded = loadAuthFile();
    return loaded.kind === 'legacy' ? loaded.rec : null;
  }

  // --- sessions -------------------------------------------------------------
  // Token: v2.<userId>.<expMs>.<sessionVersion>.<iatMs>.<jti>.<sig>
  // Pre-Dec-2026 tokens (v2.<userId>.<expMs>.<sessionVersion>.<sig>, no
  // jti) still verify until they expire or are renewed, so deploying
  // this does not log the crew out. The jti lets logout revoke one
  // token server-side (revoked_session_tokens) instead of only
  // clearing the cookie; session_version remains the all-devices kill.
  function signSession(secret, user) {
    const now = Date.now();
    const payload = 'v2.' + user.id + '.' + (now + SESSION_MS) + '.' + user.session_version +
      '.' + now + '.' + crypto.randomBytes(16).toString('hex');
    const sig = crypto.createHmac('sha256', Buffer.from(secret, 'hex')).update(payload).digest();
    return payload + '.' + b64url(sig);
  }
  function verifySession(secret, token) {
    if (typeof token !== 'string' || token.length > 512) return null;
    const parts = token.split('.');
    if (parts[0] !== 'v2' || (parts.length !== 5 && parts.length !== 7)) return null;
    const expMs = Number(parts[2]);
    const version = Number(parts[3]);
    if (!parts[1] || !Number.isFinite(expMs) || expMs <= Date.now() || !Number.isInteger(version)) return null;
    let iatMs = null;
    let jti = null;
    if (parts.length === 7) {
      iatMs = Number(parts[4]);
      jti = parts[5];
      if (!Number.isFinite(iatMs) || !/^[0-9a-f]{32}$/.test(jti)) return null;
    }
    let given;
    try { given = b64urlDecode(parts[parts.length - 1]); } catch (e) { return null; }
    const payload = parts.slice(0, -1).join('.');
    const expected = crypto.createHmac('sha256', Buffer.from(secret, 'hex')).update(payload).digest();
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    return { userId: parts[1], sessionVersion: version, expMs, iatMs, jti };
  }
  function isRevokedToken(jti) {
    if (!jti || !revokedTableReady) return false;
    try {
      return !!db.prepare('SELECT jti FROM revoked_session_tokens WHERE jti = ?').get(jti);
    } catch (e) { return false; }
  }
  function revokeSessionToken(parsed) {
    if (!parsed || !parsed.jti || !revokedTableReady) return false;
    try {
      db.prepare('INSERT OR IGNORE INTO revoked_session_tokens (jti, user_id, expires_at, revoked_at) VALUES (?, ?, ?, ?)')
        .run(parsed.jti, parsed.userId, parsed.expMs, nowIso());
      pruneRevokedTokens();
      return true;
    } catch (e) { return false; }
  }
  // Secure-cookie logic (M3): Secure when the operator forced it
  // (STARS_SECURE_COOKIES / opts.secureCookies), when Express says the
  // request itself is TLS (req.secure, which honours trust proxy), or
  // when trust-proxy is ON and the proxy reports https. A spoofed
  // X-Forwarded-Proto from a direct visitor is ignored unless the
  // operator declared a proxy in front (STARS_TRUST_PROXY). So on a
  // correctly proxied HTTPS host the cookie is Secure even if
  // STARS_SECURE_COOKIES was forgotten; on plain-HTTP local/LAN it is
  // not, so local logins keep working.
  function cookieOptions(req, maxAge) {
    let secure = !!opts.secureCookies || !!(req && req.secure);
    if (!secure && opts.trustProxy && req && req.headers && req.headers['x-forwarded-proto']) {
      secure = String(req.headers['x-forwarded-proto']).split(',')[0].trim().toLowerCase() === 'https';
    }
    if (opts.secureCookies === undefined && /^(1|true|yes)$/i.test(process.env.STARS_SECURE_COOKIES || '')) {
      secure = true;
    }
    return { httpOnly: true, sameSite: 'lax', path: '/', maxAge: maxAge || SESSION_MS, secure };
  }
  function setSessionCookie(req, res, user, grantStepUp) {
    const secret = ensureSecret(false);
    res.cookie(cookieName, signSession(secret, user), cookieOptions(req));
    // Fresh password proof (setup/login/change/invite-accept) also
    // opens the 10-minute step-up window; sliding renewal must not.
    if (grantStepUp) res.cookie(stepUpCookieName, signStepUp(secret, user), cookieOptions(req, STEP_UP_MS));
  }
  function clearSessionCookie(req, res) {
    const options = cookieOptions(req);
    delete options.maxAge;
    res.clearCookie(cookieName, options);
    const stepOptions = cookieOptions(req);
    delete stepOptions.maxAge;
    res.clearCookie(stepUpCookieName, stepOptions);
  }
  function parsedSession(req) {
    let loaded;
    try { loaded = loadAuthFile(); } catch (e) { return null; }
    if (loaded.kind !== 'v2') return null;
    const token = parseCookies(req)[cookieName];
    return token ? verifySession(loaded.rec.secret, token) : null;
  }
  function currentUser(req) {
    const parsed = parsedSession(req);
    if (!parsed || isRevokedToken(parsed.jti)) return null;
    const user = getUserById(parsed.userId);
    if (!user || !user.active || user.session_version !== parsed.sessionVersion) return null;
    return user;
  }
  // Sliding renewal: an active session older than 24h gets a fresh
  // 30-day token (and a jti, upgrading legacy tokens). Absolute
  // lifetime is therefore "30 days from last active day", not 30 days
  // from login — noted deliberately; idle sessions still die at the
  // token's own expiry. The old token is NOT revoked on renewal
  // (parallel tabs/requests still holding it must not break); logout
  // and session_version remain the revocation paths.
  function maybeRenewSession(req, res, user) {
    if (!res || res.headersSent || typeof res.cookie !== 'function') return;
    const parsed = parsedSession(req);
    if (!parsed || parsed.userId !== user.id) return;
    const issuedAt = parsed.iatMs || (parsed.expMs - SESSION_MS);
    if (Date.now() - issuedAt > SESSION_RENEW_AFTER_MS) setSessionCookie(req, res, user);
  }
  // --- step-up auth (M4): short-lived proof of password re-entry ------
  // Token: su1.<userId>.<expMs>.<sessionVersion>.<sig>, 10 minutes,
  // bound to session_version so a password change/reset kills it.
  function signStepUp(secret, user) {
    const payload = 'su1.' + user.id + '.' + (Date.now() + STEP_UP_MS) + '.' + user.session_version;
    const sig = crypto.createHmac('sha256', Buffer.from(secret, 'hex')).update(payload).digest();
    return payload + '.' + b64url(sig);
  }
  function hasStepUp(req, user) {
    if (!user) return false;
    let loaded;
    try { loaded = loadAuthFile(); } catch (e) { return false; }
    if (loaded.kind !== 'v2') return false;
    const token = parseCookies(req)[stepUpCookieName];
    if (typeof token !== 'string' || token.length > 512) return false;
    const parts = token.split('.');
    if (parts.length !== 5 || parts[0] !== 'su1' || parts[1] !== user.id) return false;
    const expMs = Number(parts[2]);
    if (!Number.isFinite(expMs) || expMs <= Date.now() || Number(parts[3]) !== user.session_version) return false;
    let given;
    try { given = b64urlDecode(parts[4]); } catch (e) { return false; }
    const expected = crypto.createHmac('sha256', Buffer.from(loaded.rec.secret, 'hex'))
      .update(parts.slice(0, 4).join('.')).digest();
    return given.length === expected.length && crypto.timingSafeEqual(given, expected);
  }
  function requireStepUp(req, res, next) {
    req.user = req.user || currentUser(req);
    if (!req.user) return res.status(401).json({ error: 'Login required.' });
    if (!hasStepUp(req, req.user)) {
      return res.status(403).json({
        error: 'Please re-enter your password to confirm this action.',
        stepUpRequired: true
      });
    }
    return next();
  }
  function publicUser(user) {
    if (!user) return null;
    return {
      id: user.id,
      username: user.username,
      displayName: user.display_name,
      role: user.role,
      active: !!user.active,
      profileId: user.profile_id,
      clearance: user.role === 'admin' ? 20 : viewerClearance(user),
      isStaff: isStaffViewer(user),
      createdAt: user.created_at,
      updatedAt: user.updated_at,
      lastLoginAt: user.last_login_at
    };
  }
  function badgesForProfile(profileId) {
    try {
      return db.prepare(`SELECT b.id, b.key, b.name, b.symbol, b.color, b.style, b.kind
        FROM profile_badges pb JOIN badges b ON b.id = pb.badge_id
        WHERE pb.profile_id = ? ORDER BY b.sort_order ASC, b.name COLLATE NOCASE ASC`).all(profileId);
    } catch (e) { return []; }
  }
  function viewerClearance(viewer) {
    if (!viewer) return -1;
    if (viewer.role === 'admin') return Infinity;
    if (!viewer.profile_id) return CLEARANCE.DEFAULT;
    const row = db.prepare('SELECT clearance FROM profiles WHERE id = ?').get(viewer.profile_id);
    return row && Number.isInteger(row.clearance) ? row.clearance : CLEARANCE.DEFAULT;
  }
  function isStaffViewer(viewer) {
    if (!viewer) return false;
    if (viewer.role === 'admin') return true;
    if (viewerClearance(viewer) >= CLEARANCE.SENIOR) return true;
    return !!viewer.profile_id && badgesForProfile(viewer.profile_id).some(function (b) { return b.key === 'staff'; });
  }
  function profileToApi(row, viewer, viewerCL) {
    const isAdmin = !!viewer && viewer.role === 'admin';
    const isSelf = !!viewer && viewer.profile_id === row.id;
    const cl = viewerCL === undefined ? viewerClearance(viewer) : viewerCL;
    const full = isAdmin || isSelf;
    const canEditService = isStaffViewer(viewer);
    const canEdit = full || canEditService;
    const avatarUrl = row.avatar_file ? '/api/avatar/' + encodeURIComponent(row.id) + '?v=' + (Date.parse(row.updated_at) || 0) : '';
    // CL0+ base identity — also what forum/doorstep lookups need.
    const out = {
      id: row.id,
      displayName: row.display_name,
      initials: row.initials,
      init: row.initials,
      avatarUrl,
      badges: badgesForProfile(row.id),
      linkedUser: row.user_id ? { id: row.user_id, username: row.username } : null,
      canEdit,
      canEditService,
      canEditOfficial: canEditService,
      isSelf
    };
    // CL2+ mid layer.
    if (full || cl >= CLEARANCE.MID) {
      out.position = row.position;
      out.department = row.department;
      out.rankPips = row.rank_pips;
      out.rankStyle = ['flag','cadet'].includes(row.rank_style) ? row.rank_style : 'standard';
      out.hollow = !!row.hollow;
      out.brass = !!row.brass;
      out.quartersId = row.quarters_id || null;
      out.quartersLabel = row.quarters_label || '';
      out.n = row.position || row.display_name;
      out.r = row.display_name;
      out.d = row.department;
      out.pips = row.rank_pips;
      out.brassFlag = !!row.brass;
    }
    // Staff editors see the official fields they may edit (badge staff
    // below CL2/CL6 would otherwise edit blind and wipe values).
    if (canEditService && !full) {
      if (out.position === undefined) { out.position = row.position; out.n = row.position || row.display_name; }
      if (out.department === undefined) { out.department = row.department; out.d = row.department; }
      if (out.status === undefined) { out.status = row.status; out.s = row.status; }
      if (out.service === undefined) out.service = parseJsonArray(row.service_json);
      if (out.awards === undefined) out.awards = parseJsonArray(row.awards_json);
    }
    // CL6+ senior layer.
    if (full || cl >= CLEARANCE.SENIOR) {
      out.bio = row.bio;
      out.service = parseJsonArray(row.service_json);
      out.awards = parseJsonArray(row.awards_json);
      out.status = row.status;
      out.s = row.status;
      out.clearance = Number.isInteger(row.clearance) ? row.clearance : CLEARANCE.DEFAULT;
      if (out.linkedUser) {
        out.linkedUser.online = !!row.last_seen_at && (Date.now() - Date.parse(row.last_seen_at) < 5 * 60 * 1000);
        out.linkedUser.lastSeenAt = row.last_seen_at || null;
      }
    }
    // Admin/self only.
    if (full) {
      out.notes = row.notes;
      out.sortOrder = row.sort_order;
      out.clearance = Number.isInteger(row.clearance) ? row.clearance : CLEARANCE.DEFAULT;
      if (out.linkedUser) {
        out.linkedUser.role = row.role;
        out.linkedUser.active = !!row.user_active;
        if (out.linkedUser.online === undefined) {
          out.linkedUser.online = !!row.last_seen_at && (Date.now() - Date.parse(row.last_seen_at) < 5 * 60 * 1000);
          out.linkedUser.lastSeenAt = row.last_seen_at || null;
        }
      }
    }
    return out;
  }
  function listProfiles(viewer) {
    const rows = db.prepare(`SELECT p.*, u.id AS user_id, u.username, u.role, u.active AS user_active, u.last_seen_at,
        q.id AS quarters_id, q.label AS quarters_label
      FROM profiles p LEFT JOIN users u ON u.profile_id = p.id
      LEFT JOIN quarters q ON q.profile_id = p.id
      ORDER BY p.sort_order ASC, p.display_name COLLATE NOCASE ASC`).all();
    const cl = viewerClearance(viewer);
    return rows.map(function (row) { return profileToApi(row, viewer, cl); });
  }
  function getProfileApi(profileId, viewer) {
    const row = db.prepare(`SELECT p.*, u.id AS user_id, u.username, u.role, u.active AS user_active, u.last_seen_at,
        q.id AS quarters_id, q.label AS quarters_label
      FROM profiles p LEFT JOIN users u ON u.profile_id = p.id
      LEFT JOIN quarters q ON q.profile_id = p.id WHERE p.id = ?`).get(profileId);
    return row ? profileToApi(row, viewer) : null;
  }
  function inviteState(row) {
    if (row.used_at) return 'used';
    if (row.revoked_at) return 'revoked';
    if (Date.parse(row.expires_at) <= Date.now()) return 'expired';
    return 'pending';
  }
  function inviteToApi(row) {
    return {
      id: row.id,
      purpose: row.purpose,
      username: row.username,
      displayName: row.display_name,
      role: row.role,
      profileId: row.profile_id,
      userId: row.user_id,
      expiresAt: row.expires_at,
      usedAt: row.used_at,
      revokedAt: row.revoked_at,
      createdAt: row.created_at,
      state: inviteState(row)
    };
  }

  // --- rate limiting (M2/M8) --------------------------------------------------
  // Three counters, all keyed on the SUPPLIED username (never on
  // whether the account exists, so lockout behaviour cannot enumerate
  // accounts): per IP+username, per IP, and per username across all
  // IPs. The account-wide counter is what stops IP rotation. Lockouts
  // escalate: each repeat lockout doubles, capped at 1 hour. Trade-off
  // accepted deliberately: an attacker who knows a username can keep
  // that account locked by failing 10 tries per window — the cap and
  // the 15-minute window bound that, and the alternative (unbounded
  // distributed guessing) is worse for a 4-person invite-only station.
  // Counters are in-memory (reset on restart) as before.
  function attemptKey(username) {
    return String(username || '').trim().toLowerCase().slice(0, 64);
  }
  function pruneAttemptMaps() {
    const now = Date.now();
    [attempts, ipAttempts, accountAttempts].forEach(function (map) {
      map.forEach(function (entry, key) {
        if (entry.lockedUntil <= now && now - entry.lastSeen > 60 * 60 * 1000) map.delete(key);
      });
      // Hard bound against random-username/IP flooding of the maps.
      if (map.size > 10000) {
        const sorted = Array.from(map.entries()).sort(function (a, b) { return a[1].lastSeen - b[1].lastSeen; });
        for (const [key, entry] of sorted) {
          if (map.size <= 10000) break;
          if (entry.lockedUntil <= now) map.delete(key);
        }
      }
    });
    pruneRevokedTokens();
  }
  const pruneTimer = setInterval(pruneAttemptMaps, 10 * 60 * 1000);
  if (pruneTimer.unref) pruneTimer.unref();
  function lockState(map, key) {
    const entry = map.get(key);
    if (entry && entry.lockedUntil > Date.now()) return entry.lockedUntil;
    return 0;
  }
  function recordFailure(map, key, max, baseLockMs) {
    const now = Date.now();
    let entry = map.get(key);
    if (!entry) {
      entry = { fails: 0, lockedUntil: 0, windowStart: now, lockCount: 0, lastSeen: now };
      map.set(key, entry);
    }
    entry.lastSeen = now;
    if (entry.lockedUntil > now) return entry; // already locked; don't extend
    if (now - entry.windowStart > ATTEMPT_WINDOW_MS) {
      entry.fails = 0;
      entry.windowStart = now;
      if (now - (entry.lastLockAt || 0) > 24 * 60 * 60 * 1000) entry.lockCount = 0;
    }
    entry.fails += 1;
    if (entry.fails >= max) {
      entry.lockCount += 1;
      entry.lastLockAt = now;
      const lockMs = Math.min(baseLockMs * Math.pow(2, entry.lockCount - 1), MAX_LOCKOUT_MS);
      entry.lockedUntil = now + lockMs;
      entry.fails = 0;
      entry.windowStart = now;
    }
    if (map.size > 10000) pruneAttemptMaps();
    return entry;
  }
  function loginLock(req, username) {
    const ip = clientIp(req);
    const key = attemptKey(username);
    return Math.max(
      lockState(attempts, ip + '|' + key),
      lockState(ipAttempts, ip),
      lockState(accountAttempts, key)
    );
  }
  function recordLoginFailure(req, username) {
    const ip = clientIp(req);
    const key = attemptKey(username);
    const userEntry = recordFailure(attempts, ip + '|' + key, MAX_ATTEMPTS, LOCKOUT_MS);
    const ipEntry = recordFailure(ipAttempts, ip, MAX_IP_ATTEMPTS, LOCKOUT_MS);
    const accountEntry = recordFailure(accountAttempts, key, MAX_ACCOUNT_ATTEMPTS, ACCOUNT_LOCKOUT_MS);
    return Math.max(userEntry.lockedUntil || 0, ipEntry.lockedUntil || 0, accountEntry.lockedUntil || 0);
  }
  function clearLoginFailures(req, username) {
    const key = attemptKey(username);
    attempts.delete(clientIp(req) + '|' + key);
    accountAttempts.delete(key);
    // ipAttempts deliberately kept: one good login must not reset the
    // shared-IP counter an attacker behind the same NAT is building.
  }
  function sendLockout(res, lockedUntil) {
    const minutes = Math.max(1, Math.ceil((lockedUntil - Date.now()) / 60000));
    return res.status(423).json({
      error: 'Too many wrong tries — locked for about ' + minutes + ' minute' + (minutes === 1 ? '' : 's') +
        '. Try again after ' +
        new Date(lockedUntil).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }) + '.',
      lockedUntil
    });
  }

  // --- request guards ---------------------------------------------------------
  function originOk(req) {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return true;
    const origin = req.headers && req.headers.origin;
    if (!origin) return true;
    try {
      return new URL(origin).host === req.headers.host;
    } catch (e) {
      return false;
    }
  }
  // Peer trust (H2): address allow-list AND, when peers are
  // configured, an HMAC shared secret. Scheme (must match server.js
  // peerFetch/verifyPeerSignature exactly):
  //   headers: x-stars-peer-timestamp: unix seconds
  //            x-stars-peer-signature: hex HMAC-SHA256, key =
  //              STARS_PEER_SECRET, message = method + '\n' + path +
  //              '\n' + timestamp + '\n' + rawBody (pathname only,
  //              rawBody exact UTF-8 bytes, '' when none)
  //   timestamps >300s from local clock are rejected.
  // Peers configured but STARS_PEER_SECRET unset fails CLOSED.
  // Standalone (no peer URLs) is unchanged: closed by address check.
  function peerUrlsConfigured() {
    if (Array.isArray(opts.peerUrls)) return opts.peerUrls.length > 0;
    return !!(process.env.STARS_PEER_URLS || process.env.STARS_PEER_URL);
  }
  function peerSecret() {
    return opts.peerSecret || process.env.STARS_PEER_SECRET || '';
  }
  function signPeerRequest(method, pathName, timestamp, rawBody) {
    const secret = peerSecret();
    if (!secret) return null;
    const ts = timestamp === undefined ? String(Math.floor(Date.now() / 1000)) : String(timestamp);
    return crypto.createHmac('sha256', secret)
      .update(String(method).toUpperCase() + '\n' + String(pathName) + '\n' + ts + '\n' + (rawBody || ''), 'utf8')
      .digest('hex');
  }
  function peerSignatureOk(req) {
    if (!peerUrlsConfigured()) return true;
    const secret = peerSecret();
    if (!secret) {
      if (!peerSecretWarned) {
        peerSecretWarned = true;
        console.log('  Auth: WARNING — STARS_PEER_URLS is set but STARS_PEER_SECRET is not: ' +
          'peer-sync requests are REFUSED (fail closed) until the secret is configured on every peer.');
      }
      return false;
    }
    const timestamp = String((req.headers && req.headers['x-stars-peer-timestamp']) || '');
    const given = req.headers && req.headers['x-stars-peer-signature'];
    if (!/^\d{1,12}$/.test(timestamp)) return false;
    if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
    if (typeof given !== 'string' || !/^[0-9a-fA-F]{64}$/.test(given)) return false;
    const rawBody = req.rawBody ? req.rawBody.toString('utf8') : '';
    const expected = signPeerRequest(req.method, req.path, timestamp, rawBody);
    return crypto.timingSafeEqual(Buffer.from(given.toLowerCase(), 'hex'), Buffer.from(expected, 'hex'));
  }
  function isPeerOpen(req) {
    const p = req.path;
    if (req.method === 'GET' && (p === '/api/health' || p === '/api/crew-aboard')) return true;
    if (!opts.isPeerAddress || !opts.isPeerAddress(req)) return false;
    if (!peerSignatureOk(req)) return false;
    if (req.method !== 'GET' && req.headers && req.headers.origin) return false;
    if (req.method === 'GET' && (p === '/api/config' || p === '/api/shared' || p === '/api/messages')) return true;
    if (req.method === 'POST' && (p === '/api/shared/receive' || p === '/api/shared/receive-update' || p === '/api/messages/receive' || p === '/api/messages/receive-update' || p === '/api/messages/receive-clear')) return true;
    if (req.method === 'DELETE' && (/^\/api\/shared\/[^/]+$/.test(p) || /^\/api\/messages\/[^/]+$/.test(p))) return true;
    return false;
  }
  function isPublicAsset(req) {
    const p = req.path;
    return p === '/sw.js' || p === '/manifest.json' || p === '/emblems.js' || p.indexOf('/icons/') === 0;
  }
  function touchPresence(user) {
    if (!user) return;
    const seen = user.last_seen_at ? Date.parse(user.last_seen_at) : 0;
    if (!seen || Date.now() - seen > 60 * 1000) {
      try { db.prepare('UPDATE users SET last_seen_at = ? WHERE id = ?').run(nowIso(), user.id); } catch (e) {}
    }
  }
  function guard(req, res, next) {
    const p = req.path;
    if (!originOk(req)) return res.status(403).json({ error: 'Cross-site request refused.' });
    if (p === '/login' || p.indexOf('/api/auth/') === 0) return next();
    if (isPublicAsset(req)) return next();
    req.user = currentUser(req);
    if (isPeerOpen(req)) return next();
    if (req.user) { touchPresence(req.user); maybeRenewSession(req, res, req.user); return next(); }
    if (p.indexOf('/api/') === 0) {
      return res.status(401).json({ error: 'Login required.', setupRequired: userCount() === 0 });
    }
    return res.redirect('/login');
  }
  function requireUser(req, res, next) {
    req.user = req.user || currentUser(req);
    if (!req.user) return res.status(401).json({ error: 'Login required.' });
    touchPresence(req.user);
    maybeRenewSession(req, res, req.user);
    return next();
  }
  function requireAdmin(req, res, next) {
    req.user = req.user || currentUser(req);
    if (!req.user) return res.status(401).json({ error: 'Login required.' });
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Administrator access required.' });
    touchPresence(req.user);
    maybeRenewSession(req, res, req.user);
    return next();
  }
  function publicAuthRoute(req, res, next) {
    if (!originOk(req)) return res.status(403).json({ error: 'Cross-site request refused.' });
    return next();
  }

  function createInviteRecord(details) {
    const token = b64url(crypto.randomBytes(32));
    const id = newId();
    const now = nowIso();
    const expiresAt = new Date(Date.now() + details.expiresInHours * 60 * 60 * 1000).toISOString();
    db.prepare(`INSERT INTO invites
      (id, token_hash, purpose, username, display_name, role, profile_id, user_id,
       expires_at, used_at, revoked_at, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)`)
      .run(id, tokenHash(token), details.purpose, details.username, details.displayName,
        details.role, details.profileId || null, details.userId || null, expiresAt,
        details.createdBy || null, now);
    const row = db.prepare('SELECT * FROM invites WHERE id = ?').get(id);
    return {
      invite: inviteToApi(row),
      invitePath: '/login#' + (details.purpose === 'reset' ? 'reset=' : 'invite=') + encodeURIComponent(token)
    };
  }
  function validateExpiryHours(value) {
    if (value === undefined || value === null || value === '') return 72;
    const hours = Number(value);
    if (!Number.isFinite(hours) || hours < 1 || hours > 30 * 24) return null;
    return hours;
  }
  function revokePendingInvites(whereSql, params) {
    db.prepare(`UPDATE invites SET revoked_at = ?
      WHERE used_at IS NULL AND revoked_at IS NULL AND ${whereSql}`)
      .run(nowIso(), ...params);
  }

  function registerRoutes(app) {
    app.use(function (req, res, next) {
      if (!originOk(req)) return res.status(403).json({ error: 'Cross-site request refused.' });
      return next();
    });
    app.get('/login', function (req, res) {
      res.sendFile(path.join(publicDir, 'login.html'));
    });

    app.get('/api/auth/status', function (req, res) {
      try {
        const user = currentUser(req);
        const setupRequired = userCount() === 0;
        const legacy = setupRequired ? legacyRecord() : null;
        const lockedUntil = lockState(ipAttempts, clientIp(req));
        res.json({
          setupRequired,
          legacyClaimRequired: !!legacy,
          setupTokenRequired: setupRequired && !legacy && !!process.env.STARS_SETUP_TOKEN,
          authenticated: !!user,
          user: publicUser(user),
          locked: lockedUntil > Date.now(),
          lockedUntil: lockedUntil > Date.now() ? lockedUntil : null,
          setupProfiles: setupRequired ? listProfiles(null).map(function (p) {
            return { id: p.id, displayName: p.displayName, position: p.position, department: p.department, rankPips: p.rankPips };
          }) : []
        });
      } catch (e) {
        res.status(500).json({ error: e.message });
      }
    });

    app.get('/api/auth/me', requireUser, function (req, res) {
      res.json({ user: publicUser(req.user), profile: req.user.profile_id ? getProfileApi(req.user.profile_id, req.user) : null });
    });

    // First run / legacy claim. This is the only account-creation route
    // reachable without an invite, and it closes permanently once any
    // user exists.
    app.post('/api/auth/setup', publicAuthRoute, function (req, res) {
      try {
        if (userCount() > 0) return res.status(409).json({ error: 'Administrator setup is already complete. Sign in or use an invite.' });
        const username = normalizeUsername(req.body && req.body.username);
        const displayName = cleanText(req.body && req.body.displayName, 80);
        const password = req.body && req.body.password;
        const confirm = req.body && req.body.confirm;
        if (!validUsername(username)) return res.status(400).json({ error: 'Choose a username of 3–32 letters, numbers, dots, underscores, or hyphens.' });
        if (!displayName) return res.status(400).json({ error: 'Display name is required.' });
        if (!validPassword(password)) return res.status(400).json({ error: PASSWORD_RULE_ERROR });
        if (password !== confirm) return res.status(400).json({ error: 'The two passwords do not match.' });

        const legacy = legacyRecord();
        if (!legacy && process.env.STARS_SETUP_TOKEN) {
          // First-run setup token (H1): only pre-setup, only when the
          // operator configured one. Legacy-claim path is unchanged
          // (it already requires the old shared password). An
          // instance with accounts never reaches here (409 above).
          const setupLockedUntil = loginLock(req, '__setup__');
          if (setupLockedUntil > Date.now()) return sendLockout(res, setupLockedUntil);
          const supplied = (req.body && typeof req.body.setupToken === 'string' && req.body.setupToken) ||
            (req.headers && req.headers['x-stars-setup-token']) || '';
          if (!timingSafeStringEqual(supplied, process.env.STARS_SETUP_TOKEN)) {
            const until = recordLoginFailure(req, '__setup__');
            if (until > Date.now()) return sendLockout(res, until);
            return res.status(401).json({ error: 'A valid setup token is required to create the first administrator account.' });
          }
          clearLoginFailures(req, '__setup__');
        }
        if (legacy) {
          const lockedUntil = loginLock(req, '__legacy_claim__');
          if (lockedUntil > Date.now()) return sendLockout(res, lockedUntil);
          const legacyPassword = req.body && req.body.legacyPassword;
          if (typeof legacyPassword !== 'string' ||
              !passwordMatches(legacyPassword, legacy.salt, legacy.hash, legacy.scrypt)) {
            const until = recordLoginFailure(req, '__legacy_claim__');
            if (until > Date.now()) return sendLockout(res, until);
            return res.status(401).json({ error: 'The current terminal password is wrong.' });
          }
          clearLoginFailures(req, '__legacy_claim__');
        }

        const requestedProfileId = req.body && typeof req.body.profileId === 'string' ? req.body.profileId : '';
        const profileInput = (req.body && req.body.profile && typeof req.body.profile === 'object') ? req.body.profile : {};
        let user;
        withTransaction(function () {
          if (userCount() > 0) {
            const err = new Error('Administrator setup is already complete.');
            err.status = 409;
            throw err;
          }
          let profile;
          if (requestedProfileId) {
            profile = getProfileById(requestedProfileId);
            if (!profile) {
              const err = new Error('That crew profile was not found.');
              err.status = 404;
              throw err;
            }
            if (profileLinkedUser(profile.id)) {
              const err = new Error('That crew profile is already linked to an account.');
              err.status = 409;
              throw err;
            }
            const checkedExisting = validateProfileInput(Object.assign({}, profileInput, {
              displayName,
              initials: profileInput.initials || initialsFromName(displayName)
            }), { admin: true, partial: true });
            if (!checkedExisting.fields) {
              const err = new Error(checkedExisting.error);
              err.status = checkedExisting.status;
              throw err;
            }
            profile = updateProfileRow(profile.id, checkedExisting.fields);
          } else {
            const checked = validateProfileInput(Object.assign({}, profileInput, {
              displayName,
              initials: profileInput.initials || initialsFromName(displayName),
              position: profileInput.position || 'Commanding Officer',
              department: profileInput.department || 'Command',
              rankPips: profileInput.rankPips == null ? 4 : profileInput.rankPips
            }), { admin: true });
            if (!checked.fields) {
              const err = new Error(checked.error);
              err.status = checked.status;
              throw err;
            }
            profile = insertProfile(checked.fields);
          }
          const record = passwordRecord(password);
          const id = newId();
          const now = nowIso();
          db.prepare(`INSERT INTO users
            (id, username, display_name, role, password_salt, password_hash, scrypt_json,
             active, profile_id, session_version, created_at, updated_at, last_login_at)
            VALUES (?, ?, ?, 'admin', ?, ?, ?, 1, ?, 1, ?, ?, ?)`)
            .run(id, username, displayName, record.salt, record.hash, JSON.stringify(record.scrypt),
              profile.id, now, now, now);
          user = getUserById(id);
        });
        // Rotate/replace the secret file after the account exists. For a
        // legacy claim this removes the old shared-password hash from disk.
        ensureSecret(true);
        setSessionCookie(req, res, user, true);
        return res.status(201).json({ ok: true, user: publicUser(user) });
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not create the administrator account.' });
      }
    });

    app.post('/api/auth/login', publicAuthRoute, function (req, res) {
      const username = normalizeUsername(req.body && req.body.username);
      const password = req.body && req.body.password;
      const lockedUntil = loginLock(req, username);
      if (lockedUntil > Date.now()) return sendLockout(res, lockedUntil);
      const user = username ? getUserByUsername(username) : null;
      let ok = false;
      if (user && typeof password === 'string') {
        ok = passwordMatches(password, user.password_salt, user.password_hash, user.scrypt_json);
      } else {
        burnPasswordCheck(password);
      }
      if (!user || !ok || !user.active) {
        const until = recordLoginFailure(req, username);
        if (until > Date.now()) return sendLockout(res, until);
        return res.status(401).json({ error: 'Wrong username or password.' });
      }
      clearLoginFailures(req, username);
      if (needsRehash(user.scrypt_json)) {
        // Transparent cost upgrade; session_version untouched, so
        // other signed-in devices stay signed in.
        try {
          const upgraded = passwordRecord(password);
          db.prepare('UPDATE users SET password_salt = ?, password_hash = ?, scrypt_json = ? WHERE id = ?')
            .run(upgraded.salt, upgraded.hash, JSON.stringify(upgraded.scrypt), user.id);
        } catch (e) { /* login already proven; retry next login */ }
      }
      db.prepare('UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?')
        .run(nowIso(), nowIso(), user.id);
      const fresh = getUserById(user.id);
      setSessionCookie(req, res, fresh, true);
      return res.json({ ok: true, user: publicUser(fresh) });
    });

    app.post('/api/auth/logout', publicAuthRoute, function (req, res) {
      // Revoke this token server-side (M4). Legacy pre-jti tokens
      // cannot be singled out: bumping session_version would sign
      // out every device, so for those we only clear the cookie and
      // the copy stays valid until expiry/renewal — they age out
      // within 30 days, and renewal upgrades active ones to jti
      // tokens after 24h.
      revokeSessionToken(parsedSession(req));
      clearSessionCookie(req, res);
      res.json({ ok: true });
    });

    app.post('/api/auth/change', publicAuthRoute, requireUser, function (req, res) {
      const current = req.body && req.body.current;
      const next = req.body && req.body.next;
      const confirm = req.body && req.body.confirm;
      // Same counters/escalation as login (M8): a stolen session must
      // not get unlimited current-password guesses.
      const lockedUntil = loginLock(req, req.user.username);
      if (lockedUntil > Date.now()) return sendLockout(res, lockedUntil);
      if (typeof current !== 'string' ||
          !passwordMatches(current, req.user.password_salt, req.user.password_hash, req.user.scrypt_json)) {
        const until = recordLoginFailure(req, req.user.username);
        if (until > Date.now()) return sendLockout(res, until);
        return res.status(401).json({ error: 'The current password is wrong.' });
      }
      clearLoginFailures(req, req.user.username);
      if (!validPassword(next)) return res.status(400).json({ error: PASSWORD_RULE_ERROR.replace('a password', 'a new password') });
      if (next !== confirm) return res.status(400).json({ error: 'The two new passwords do not match.' });
      const record = passwordRecord(next);
      db.prepare(`UPDATE users SET password_salt = ?, password_hash = ?, scrypt_json = ?,
        session_version = session_version + 1, updated_at = ? WHERE id = ?`)
        .run(record.salt, record.hash, JSON.stringify(record.scrypt), nowIso(), req.user.id);
      const fresh = getUserById(req.user.id);
      setSessionCookie(req, res, fresh, true);
      return res.json({ ok: true, user: publicUser(fresh), note: 'Other signed-in devices have been signed out.' });
    });

    // Step-up: re-enter password, get a 10-minute step-up cookie.
    // Client flow on 403 {stepUpRequired:true} from a gated route:
    // prompt for password, POST it here, then retry the original
    // request once. Rate-limited with the login counters.
    app.post('/api/auth/step-up', publicAuthRoute, requireUser, function (req, res) {
      const password = req.body && req.body.password;
      const lockedUntil = loginLock(req, req.user.username);
      if (lockedUntil > Date.now()) return sendLockout(res, lockedUntil);
      if (typeof password !== 'string' ||
          !passwordMatches(password, req.user.password_salt, req.user.password_hash, req.user.scrypt_json)) {
        const until = recordLoginFailure(req, req.user.username);
        if (until > Date.now()) return sendLockout(res, until);
        return res.status(401).json({ error: 'The password is wrong.' });
      }
      clearLoginFailures(req, req.user.username);
      const secret = ensureSecret(false);
      res.cookie(stepUpCookieName, signStepUp(secret, req.user), cookieOptions(req, STEP_UP_MS));
      return res.json({ ok: true, stepUpExpiresAt: Date.now() + STEP_UP_MS });
    });

    function findInvite(token) {
      if (typeof token !== 'string' || token.length < 20 || token.length > 200) return null;
      return db.prepare('SELECT * FROM invites WHERE token_hash = ?').get(tokenHash(token)) || null;
    }
    app.post('/api/auth/invite/lookup', publicAuthRoute, function (req, res) {
      const invite = findInvite(req.body && req.body.token);
      if (!invite || inviteState(invite) !== 'pending') {
        return res.status(410).json({ error: 'This invite link is invalid, expired, revoked, or already used.' });
      }
      return res.json({
        purpose: invite.purpose,
        username: invite.username,
        displayName: invite.display_name,
        role: invite.role,
        expiresAt: invite.expires_at
      });
    });
    app.post('/api/auth/invite/accept', publicAuthRoute, function (req, res) {
      const password = req.body && req.body.password;
      const confirm = req.body && req.body.confirm;
      if (!validPassword(password)) return res.status(400).json({ error: PASSWORD_RULE_ERROR });
      if (password !== confirm) return res.status(400).json({ error: 'The two passwords do not match.' });
      try {
        let user;
        withTransaction(function () {
          const invite = findInvite(req.body && req.body.token);
          if (!invite || inviteState(invite) !== 'pending') {
            const err = new Error('This invite link is invalid, expired, revoked, or already used.');
            err.status = 410;
            throw err;
          }
          const record = passwordRecord(password);
          const now = nowIso();
          if (invite.purpose === 'reset') {
            user = getUserById(invite.user_id);
            if (!user) {
              const err = new Error('That account no longer exists.');
              err.status = 404;
              throw err;
            }
            db.prepare(`UPDATE users SET password_salt = ?, password_hash = ?, scrypt_json = ?,
              session_version = session_version + 1, updated_at = ? WHERE id = ?`)
              .run(record.salt, record.hash, JSON.stringify(record.scrypt), now, user.id);
            user = getUserById(user.id);
          } else {
            if (getUserByUsername(invite.username)) {
              const err = new Error('That username is already taken.');
              err.status = 409;
              throw err;
            }
            if (!invite.profile_id || !getProfileById(invite.profile_id)) {
              const err = new Error('The linked crew profile was not found.');
              err.status = 404;
              throw err;
            }
            if (profileLinkedUser(invite.profile_id)) {
              const err = new Error('That crew profile is already linked to an account.');
              err.status = 409;
              throw err;
            }
            updateProfileRow(invite.profile_id, {
              displayName: invite.display_name,
              initials: initialsFromName(invite.display_name)
            });
            const id = newId();
            db.prepare(`INSERT INTO users
              (id, username, display_name, role, password_salt, password_hash, scrypt_json,
               active, profile_id, session_version, created_at, updated_at, last_login_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?, ?)`)
              .run(id, invite.username, invite.display_name, invite.role, record.salt,
                record.hash, JSON.stringify(record.scrypt), invite.profile_id, now, now, now);
            user = getUserById(id);
          }
          db.prepare('UPDATE invites SET used_at = ? WHERE id = ?').run(now, invite.id);
        });
        if (user.active) setSessionCookie(req, res, user, true);
        return res.status(201).json({ ok: true, user: publicUser(user), signedIn: !!user.active });
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not accept this invite.' });
      }
    });

    // --- profiles -------------------------------------------------------------
    app.get('/api/profiles', requireUser, function (req, res) {
      // Crew Manifest is admin-gated for now (Dec 10, 2026): members
      // receive only their own profile, enough for My Profile.
      const profiles = listProfiles(req.user);
      res.json(req.user.role === 'admin' ? profiles : profiles.filter(function (profile) { return profile.isSelf; }));
    });
    app.post('/api/groundcontrol/found', requireUser, function (req, res) {
      const now = new Date().toISOString();
      db.prepare('INSERT OR IGNORE INTO groundcontrol_finds (profile_id, found_at) VALUES (?, ?)').run(req.user.profile_id, now);
      const mugs = db.prepare(`SELECT p.display_name AS displayName, p.initials, g.found_at AS foundAt
        FROM groundcontrol_finds g JOIN profiles p ON p.id = g.profile_id
        ORDER BY g.found_at ASC`).all();
      res.json({ mugs });
    });
    app.patch('/api/profiles/:id', requireUser, function (req, res) {
      const profile = getProfileById(req.params.id);
      if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
      const isAdmin = req.user.role === 'admin';
      const isSelf = req.user.profile_id === profile.id;
      const isStaff = isStaffViewer(req.user);
      if (!isAdmin && !isSelf && !isStaff) {
        return res.status(403).json({ error: 'You can edit only your own crew profile.' });
      }
      // Field-level gates (server-enforced, stripped before validation):
      //  - non-staff saving own profile: staff-tier official fields stripped.
      //  - staff saving another profile: only staff-tier fields survive;
      //    Captain's-tier fields still 403 in validateProfileInput below.
      const input = Object.assign({}, req.body || {});
      let stripped = 0;
      if (!isAdmin && isSelf && !isStaff) {
        STAFF_PROFILE_FIELDS.forEach(function (k) { if (k in input) { delete input[k]; stripped++; } });
      } else if (!isAdmin && !isSelf) {
        Object.keys(input).forEach(function (k) {
          if (STAFF_PROFILE_FIELDS.indexOf(k) === -1 && ADMIN_PROFILE_FIELDS.indexOf(k) === -1) { delete input[k]; stripped++; }
        });
      }
      const checked = validateProfileInput(input, { admin: isAdmin, staff: isStaff, partial: true });
      if (!checked.fields) return res.status(checked.status).json({ error: checked.error });
      if (!Object.keys(checked.fields).length) {
        if (stripped) {
          return res.status(403).json({ error: isSelf
            ? 'Official fields (service history, awards, position, department, duty status) are set by staff.'
            : 'Staff may edit only official fields (service history, awards, position, department, duty status) on another profile.' });
        }
        return res.status(400).json({ error: 'No profile changes were supplied.' });
      }
      updateProfileRow(profile.id, checked.fields);
      return res.json(getProfileApi(profile.id, req.user));
    });

    // --- admin account management ---------------------------------------------
    app.get('/api/admin/accounts', requireAdmin, function (req, res) {
      const users = db.prepare('SELECT * FROM users ORDER BY role ASC, display_name COLLATE NOCASE ASC').all()
        .map(publicUser);
      const invites = db.prepare('SELECT * FROM invites ORDER BY created_at DESC LIMIT 100').all()
        .map(inviteToApi);
      res.json({ users, invites, profiles: listProfiles(req.user) });
    });

    app.post('/api/admin/profiles', requireAdmin, function (req, res) {
      const checked = validateProfileInput(req.body || {}, { admin: true });
      if (!checked.fields) return res.status(checked.status).json({ error: checked.error });
      const profile = insertProfile(checked.fields);
      return res.status(201).json(getProfileApi(profile.id, req.user));
    });

    app.post('/api/admin/invites', requireAdmin, requireStepUp, function (req, res) {
      try {
        const username = normalizeUsername(req.body && req.body.username);
        const displayName = cleanText(req.body && req.body.displayName, 80);
        const role = req.body && req.body.role;
        const expiresInHours = validateExpiryHours(req.body && req.body.expiresInHours);
        if (!validUsername(username)) return res.status(400).json({ error: 'Choose a username of 3–32 letters, numbers, dots, underscores, or hyphens.' });
        if (!displayName) return res.status(400).json({ error: 'Display name is required.' });
        if (role !== 'admin' && role !== 'member') return res.status(400).json({ error: 'Role must be admin or member.' });
        if (expiresInHours === null) return res.status(400).json({ error: 'Invite expiry must be between 1 hour and 30 days.' });
        if (getUserByUsername(username)) return res.status(409).json({ error: 'That username is already taken.' });
        const pending = db.prepare(`SELECT * FROM invites
          WHERE username = ? COLLATE NOCASE AND purpose = 'invite' AND used_at IS NULL
            AND revoked_at IS NULL AND expires_at > ?`).get(username, nowIso());
        if (pending) return res.status(409).json({ error: 'A pending invite already exists for that username. Reissue or revoke it first.', inviteId: pending.id });

        let created;
        withTransaction(function () {
          let profile;
          const profileId = req.body && typeof req.body.profileId === 'string' ? req.body.profileId : '';
          if (profileId) {
            profile = getProfileById(profileId);
            if (!profile) {
              const err = new Error('That crew profile was not found.');
              err.status = 404;
              throw err;
            }
            if (profileLinkedUser(profile.id) || pendingInviteForProfile(profile.id)) {
              const err = new Error('That crew profile is already linked or reserved by a pending invite.');
              err.status = 409;
              throw err;
            }
            const profileInput = (req.body && req.body.profile && typeof req.body.profile === 'object') ? req.body.profile : {};
            if (Object.keys(profileInput).length) {
              const checkedExisting = validateProfileInput(Object.assign({}, profileInput, {
                displayName,
                initials: profileInput.initials || initialsFromName(displayName)
              }), { admin: true, partial: true });
              if (!checkedExisting.fields) {
                const err = new Error(checkedExisting.error);
                err.status = checkedExisting.status;
                throw err;
              }
              profile = updateProfileRow(profile.id, checkedExisting.fields);
            }
          } else {
            const profileInput = (req.body && req.body.profile && typeof req.body.profile === 'object') ? req.body.profile : {};
            const checked = validateProfileInput(Object.assign({}, profileInput, {
              displayName,
              initials: profileInput.initials || initialsFromName(displayName)
            }), { admin: true });
            if (!checked.fields) {
              const err = new Error(checked.error);
              err.status = checked.status;
              throw err;
            }
            profile = insertProfile(checked.fields);
          }
          created = createInviteRecord({
            purpose: 'invite', username, displayName, role,
            profileId: profile.id, createdBy: req.user.id, expiresInHours
          });
        });
        return res.status(201).json(created);
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not create the invite.' });
      }
    });

    app.post('/api/admin/invites/:id/revoke', requireAdmin, function (req, res) {
      const invite = db.prepare('SELECT * FROM invites WHERE id = ?').get(req.params.id);
      if (!invite) return res.status(404).json({ error: 'Invite not found.' });
      if (invite.used_at) return res.status(409).json({ error: 'That invite has already been used.' });
      if (!invite.revoked_at) {
        db.prepare('UPDATE invites SET revoked_at = ? WHERE id = ?').run(nowIso(), invite.id);
      }
      return res.json(inviteToApi(db.prepare('SELECT * FROM invites WHERE id = ?').get(invite.id)));
    });

    app.post('/api/admin/invites/:id/reissue', requireAdmin, requireStepUp, function (req, res) {
      try {
        const old = db.prepare('SELECT * FROM invites WHERE id = ?').get(req.params.id);
        if (!old) return res.status(404).json({ error: 'Invite not found.' });
        if (old.used_at) return res.status(409).json({ error: 'That invite has already been used.' });
        const expiresInHours = validateExpiryHours(req.body && req.body.expiresInHours);
        if (expiresInHours === null) return res.status(400).json({ error: 'Invite expiry must be between 1 hour and 30 days.' });
        let created;
        withTransaction(function () {
          if (old.purpose === 'invite') {
            if (getUserByUsername(old.username)) {
              const err = new Error('That username is already taken.');
              err.status = 409;
              throw err;
            }
            if (old.profile_id && profileLinkedUser(old.profile_id)) {
              const err = new Error('That crew profile is already linked to an account.');
              err.status = 409;
              throw err;
            }
          }
          db.prepare('UPDATE invites SET revoked_at = ? WHERE id = ? AND used_at IS NULL')
            .run(nowIso(), old.id);
          created = createInviteRecord({
            purpose: old.purpose,
            username: old.username,
            displayName: old.display_name,
            role: old.role,
            profileId: old.profile_id,
            userId: old.user_id,
            createdBy: req.user.id,
            expiresInHours
          });
        });
        return res.status(201).json(created);
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not reissue the invite.' });
      }
    });

    app.patch('/api/admin/users/:id', requireAdmin, function (req, res) {
      try {
        const target = getUserById(req.params.id);
        if (!target) return res.status(404).json({ error: 'Account not found.' });
        const body = req.body || {};
        const allowed = ['username', 'role', 'active', 'profileId', 'displayName'];
        for (const key of Object.keys(body)) {
          if (allowed.indexOf(key) === -1) return res.status(400).json({ error: 'Unknown account field: ' + key });
        }
        const nextRole = body.role === undefined ? target.role : body.role;
        const nextActive = body.active === undefined ? !!target.active : body.active;
        if (nextRole !== 'admin' && nextRole !== 'member') return res.status(400).json({ error: 'Role must be admin or member.' });
        if (typeof nextActive !== 'boolean') return res.status(400).json({ error: 'Active must be true or false.' });
        const losesAdmin = target.role === 'admin' && target.active && (nextRole !== 'admin' || !nextActive);
        if (losesAdmin && activeAdminCount() <= 1) {
          return res.status(409).json({ error: 'The last active administrator cannot be demoted or disabled.' });
        }
        let nextUsername = target.username;
        if (body.username !== undefined) {
          nextUsername = normalizeUsername(body.username);
          if (!validUsername(nextUsername)) {
            return res.status(400).json({ error: 'Choose a username of 3–32 letters, numbers, dots, underscores, or hyphens.' });
          }
          const clash = getUserByUsername(nextUsername);
          if (clash && clash.id !== target.id) {
            return res.status(409).json({ error: 'That username is already taken.' });
          }
        }
        let displayName = null;
        if (body.displayName !== undefined) {
          displayName = cleanText(body.displayName, 80);
          if (!displayName) return res.status(400).json({ error: 'Display name must be 1–80 characters.' });
        }
        let nextProfileId = target.profile_id;
        if (body.profileId !== undefined) {
          if (typeof body.profileId !== 'string' || !body.profileId) {
            return res.status(400).json({ error: 'Every account must link to a crew profile.' });
          }
          nextProfileId = body.profileId;
          const profile = getProfileById(nextProfileId);
          if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
          const linked = profileLinkedUser(nextProfileId);
          if (linked && linked.id !== target.id) {
            return res.status(409).json({ error: 'That crew profile is already linked to another account.' });
          }
          const pending = pendingInviteForProfile(nextProfileId);
          if (pending) return res.status(409).json({ error: 'That crew profile is reserved by a pending invite.' });
        }
        const usernameChanged = nextUsername.toLowerCase() !== target.username.toLowerCase() || nextUsername !== target.username;
        const securityChanged = usernameChanged || nextRole !== target.role || nextActive !== !!target.active || nextProfileId !== target.profile_id;
        withTransaction(function () {
          if (usernameChanged) {
            revokePendingInvites("(purpose = 'reset' AND user_id = ?) OR (purpose = 'invite' AND username = ? COLLATE NOCASE)",
              [target.id, target.username]);
          }
          db.prepare(`UPDATE users SET username = ?, role = ?, active = ?, profile_id = ?,
            display_name = COALESCE(?, display_name),
            session_version = session_version + ?, updated_at = ? WHERE id = ?`)
            .run(nextUsername, nextRole, nextActive ? 1 : 0, nextProfileId, displayName,
              securityChanged ? 1 : 0, nowIso(), target.id);
          if (displayName && nextProfileId) {
            updateProfileRow(nextProfileId, { displayName, initials: initialsFromName(displayName) });
          }
        });
        return res.json(publicUser(getUserById(target.id)));
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not update the account.' });
      }
    });

    app.delete('/api/admin/users/:id', requireAdmin, requireStepUp, function (req, res) {
      try {
        const target = getUserById(req.params.id);
        if (!target) return res.status(404).json({ error: 'Account not found.' });
        if (target.role === 'admin' && target.active && activeAdminCount() <= 1) {
          return res.status(409).json({ error: 'The last active administrator cannot be removed.' });
        }
        withTransaction(function () {
          revokePendingInvites("(purpose = 'reset' AND user_id = ?) OR (purpose = 'invite' AND username = ? COLLATE NOCASE)",
            [target.id, target.username]);
          db.prepare('UPDATE invites SET created_by = NULL WHERE created_by = ?').run(target.id);
          db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
        });
        return res.json({ ok: true, deletedUserId: target.id });
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not delete the account.' });
      }
    });

    app.post('/api/admin/users/:id/reset-invite', requireAdmin, requireStepUp, function (req, res) {
      try {
        const target = getUserById(req.params.id);
        if (!target) return res.status(404).json({ error: 'Account not found.' });
        const expiresInHours = validateExpiryHours(req.body && req.body.expiresInHours);
        if (expiresInHours === null) return res.status(400).json({ error: 'Reset expiry must be between 1 hour and 30 days.' });
        let created;
        withTransaction(function () {
          revokePendingInvites("purpose = 'reset' AND user_id = ?", [target.id]);
          // Force-reset semantics: existing sessions stop working now,
          // before the reset link is accepted.
          db.prepare('UPDATE users SET session_version = session_version + 1, updated_at = ? WHERE id = ?')
            .run(nowIso(), target.id);
          created = createInviteRecord({
            purpose: 'reset',
            username: target.username,
            displayName: target.display_name,
            role: target.role,
            profileId: target.profile_id,
            userId: target.id,
            createdBy: req.user.id,
            expiresInHours
          });
        });
        return res.status(201).json(created);
      } catch (e) {
        return res.status(e.status || 500).json({ error: e.message || 'Could not create the reset link.' });
      }
    });

    app.post('/api/admin/users/:id/revoke-sessions', requireAdmin, function (req, res) {
      const target = getUserById(req.params.id);
      if (!target) return res.status(404).json({ error: 'Account not found.' });
      db.prepare('UPDATE users SET session_version = session_version + 1, updated_at = ? WHERE id = ?')
        .run(nowIso(), target.id);
      return res.json({ ok: true, user: publicUser(getUserById(target.id)) });
    });
  }

  return {
    registerRoutes,
    guard,
    requireUser,
    requireAdmin,
    // Step-up for server.js sensitive routes, e.g. backup download:
    //   app.get('/api/admin/backup', auth.requireAdmin, auth.requireStepUp, handler)
    // Refusal is 403 { stepUpRequired: true }; client prompts for the
    // password, POSTs /api/auth/step-up {password}, retries once.
    requireStepUp,
    hasStepUp,
    originOk,
    // Outbound peer signing: headers x-stars-peer-timestamp +
    // x-stars-peer-signature = signPeerRequest(method, path, ts, rawBody);
    // null when no secret configured. (server.js peerFetch does this.)
    signPeerRequest,
    isPeerOpen,
    currentUser,
    publicUser,
    listProfiles,
    getProfileApi,
    CLEARANCE,
    viewerClearance,
    authorFields(user) {
      return user ? { authorId: user.id, authorName: user.display_name } : { authorId: null, authorName: 'Waypoint' };
    },
    canManageContent(user, item) {
      return !!user && (user.role === 'admin' || (!!item && item.authorId === user.id));
    },
    SESSION_DAYS,
    MIN_PASSWORD,
    MAX_ATTEMPTS,
    LOCKOUT_MS,
    _internals: {
      hashPassword, passwordMatches, passwordRecord, needsRehash,
      boundedScryptOpts, validPassword, tokenHash, validateProfileInput,
      userCount, activeAdminCount, loadAuthFile,
      signSession, verifySession, signStepUp,
      attempts, ipAttempts, accountAttempts, pruneAttemptMaps,
      loginLock, recordLoginFailure, clearLoginFailures
    }
  };
}

module.exports = { createAuth, SESSION_DAYS, MIN_PASSWORD, MAX_ATTEMPTS, LOCKOUT_MS };
