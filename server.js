// STARS Terminal Server - Station Terminal Access & Retrieval System
// Runs on your PC, serves live (fictional) station data to a terminal

const express = require('express');
const path = require('path');
const fs = require('fs');
const dns = require('dns');
const net = require('net');
const crypto = require('crypto');
const app = express();
// Security hardening (Dec 15, 2026 review): do not fingerprint the stack,
// and route case-sensitively. Every route defined here and in auth.js is
// lowercase and the client only ever calls lowercase paths, so a
// mixed-case path (e.g. POST /API/SHOP/BUY) now 404s instead of slipping
// past case-sensitive path checks such as the held-systems gate.
app.disable('x-powered-by');
app.enable('case sensitive routing');
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const STARS_VERSION = '1.5.0';
// Majel test module (Dec 18, 2026): FAQ + own-latinum-balance only.
// Off unless the operator sets STARS_MAJEL_TEST=1 — Michael approves
// the exact FAQ text in majel.js before this is enabled anywhere live.
const MAJEL_TEST_ENABLED = /^(1|true|yes)$/i.test(process.env.STARS_MAJEL_TEST || '');
const majel = require('./majel');
// Only trust X-Forwarded-* headers when the operator says this terminal is
// behind a known reverse proxy/host. This keeps client-IP lockouts and
// Secure-cookie detection honest on a public host without letting direct
// visitors spoof their address.
const TRUST_PROXY = /^(1|true|yes)$/i.test(process.env.STARS_TRUST_PROXY || '');
const SECURE_COOKIES = /^(1|true|yes)$/i.test(process.env.STARS_SECURE_COOKIES || '');
if (TRUST_PROXY) app.set('trust proxy', 1);

// ============================================================================
// CONFIGURATION
// ============================================================================
// Config file path can be set via STARS_CONFIG environment variable.
// Default: ./config/default.json
// To use a different community config:
//   Windows: set STARS_CONFIG=./config/verity-template.json && npm start
//   Linux/Mac: STARS_CONFIG=./config/verity-template.json npm start
const CONFIG_PATH = process.env.STARS_CONFIG || path.join(__dirname, 'config', 'default.json');

let stationConfig = null;

function loadConfig() {
  try {
    const configData = fs.readFileSync(CONFIG_PATH, 'utf8');
    stationConfig = JSON.parse(configData);
    console.log(`  Config loaded: ${CONFIG_PATH}`);
    console.log(`  Station: ${stationConfig.station?.name || 'Unknown'}`);
    return true;
  } catch (e) {
    console.error(`  ERROR: Could not load config from ${CONFIG_PATH}`);
    console.error(`  ${e.message}`);
    console.error('  Using fallback defaults. Check STARS_CONFIG path.');
    // Fallback minimal config so the server still starts
    stationConfig = {
      station: { name: 'Starbase Waypoint', shortName: 'Waypoint', motto: 'Open to every crew.', registry: 'WP • 01', location: 'Command Deck', terminal: 'Terminal 01' },
      theme: { bg: '#0D1B16', bg2: '#0A1511', panel: '#13251C', panel2: '#182E22', panel3: '#1E3527', sage: '#8AAB8A', sageBright: '#A9C6A4', sageDim: '#5C7A62', sagePale: '#D6E4D0', brass: '#C2A86E', brassBright: '#DEC88F', brassDim: '#8F7D4E', ink: '#EAF0E4', muted: '#9DB89E', faint: '#6E8A72', line: 'rgba(138,171,138,.28)', line2: 'rgba(194,168,110,.35)', alert: '#D08A5F', ok: '#8AAB8A' },
      crew: [], departments: [], messages: [], docks: {}, archive: []
    };
    return false;
  }
}

loadConfig();


// Data directory — resolved the same way the SQLite store resolves it
// (STARS_PUBLIC_DATA_DIR env var, STARS_DATA_DIR, config `dataDir`, or
// ./data). The database, the JSON mirrors and the password file
// (data/auth.json) all live here together, so a custom data dir never
// splits them apart.
const DATA_DIR = require('./db').resolveDataDir((stationConfig && stationConfig.dataDir) || null);

// Peer link: which other terminals this one talks to. STARS_PEER_URLS is
// a comma-separated list (the older single-peer STARS_PEER_URL still
// works as a one-item list). NO DEFAULT: with nothing set this terminal
// runs standalone — the expected shape for a public host — and the peer
// receive endpoints refuse everything. Set the variable to link
// terminals on a private network (same LAN, or Tailscale).
const PEER_URLS = (process.env.STARS_PEER_URLS || process.env.STARS_PEER_URL || '')
  .split(',').map(function(s) { return s.trim().replace(/\/$/, ''); }).filter(Boolean);

// --- peer sender check (v1.2.4 receive-clear, extended v1.3.0) -----------
// The peer-sync routes only accept traffic from a terminal this one
// actually links to: the sender's address must be one of the hosts in
// PEER_URLS. IP literals and 'localhost' (loopback) are allowed
// synchronously; other hostnames (e.g. Tailscale MagicDNS names) are
// resolved to IPs at startup. Anything else is refused by the login gate
// (or a 403 from the receive handlers) and the data is untouched. With
// no peers configured the allow-list is empty, so every peer endpoint
// refuses everything. If a peer's address changes, restart this terminal
// so the list rebuilds.
const peerAllow = new Set();
function normalizePeerIp(ip) {
  if (typeof ip !== 'string') return '';
  return ip.indexOf('::ffff:') === 0 ? ip.slice(7) : ip;
}
function allowPeerAddress(ip) {
  if (ip) peerAllow.add(normalizePeerIp(ip));
}
PEER_URLS.forEach(function (base) {
  let host = '';
  try { host = new URL(base).hostname; } catch (e) { return; }
  if (!host) return;
  if (host === 'localhost') { allowPeerAddress('127.0.0.1'); allowPeerAddress('::1'); return; }
  if (net.isIP(host)) { allowPeerAddress(host); return; }
  dns.lookup(host, { all: true }, function (err, addrs) {
    if (err || !addrs) {
      console.log('  Peer link: could not resolve ' + host + ' (' + (err ? err.message : 'no addresses') + ') — traffic from it will be refused until restart.');
      return;
    }
    addrs.forEach(function (a) { allowPeerAddress(a.address); });
  });
});
function isKnownPeerAddress(req) {
  const raw = req.socket && req.socket.remoteAddress;
  if (!raw) return false;
  return peerAllow.has(normalizePeerIp(raw));
}
// Peer shared secret (Dec 15, 2026 review, H2): a known peer address alone
// is not proof of identity (shared NAT / hosting egress / localhost would
// all match), so when peers are configured every peer-surface request must
// also carry an HMAC signature made with STARS_PEER_SECRET, the same value
// set on every linked terminal. Scheme (keep in sync with any peer-side
// implementation):
//   headers:  x-stars-peer-timestamp: unix seconds
//             x-stars-peer-signature: hex HMAC-SHA256, key = STARS_PEER_SECRET,
//               message = method + '\n' + path + '\n' + timestamp + '\n' + rawBody
//               (path is the URL pathname only, no query string; rawBody is
//               the exact request body bytes as UTF-8, '' when there is none)
//   receiver rejects timestamps more than 300 seconds from its own clock.
// If peers are configured but no secret is set, peer access fails closed:
// the peer surface refuses everything until the operator sets the secret on
// every linked terminal. Standalone (no STARS_PEER_URLS) is unaffected —
// the peer surface already refuses everything there.
const PEER_SECRET = process.env.STARS_PEER_SECRET || '';
if (PEER_URLS.length && !PEER_SECRET) {
  console.error('  WARNING: STARS_PEER_URLS is set but STARS_PEER_SECRET is not.');
  console.error('  Peer sync is DISABLED (fail closed) until the same STARS_PEER_SECRET');
  console.error('  is set on this terminal and every linked terminal, then restarted.');
} else if (PEER_URLS.length && PEER_SECRET.length < 16) {
  console.error('  WARNING: STARS_PEER_SECRET is shorter than 16 characters — use a long random value.');
}
function peerSignature(method, pathName, timestamp, rawBody) {
  return crypto.createHmac('sha256', PEER_SECRET)
    .update(method + '\n' + pathName + '\n' + timestamp + '\n' + (rawBody || ''), 'utf8')
    .digest('hex');
}
function verifyPeerSignature(req) {
  if (!PEER_SECRET) return false;
  const timestamp = String((req.headers && req.headers['x-stars-peer-timestamp']) || '');
  const signature = String((req.headers && req.headers['x-stars-peer-signature']) || '');
  if (!/^\d{1,12}$/.test(timestamp) || !/^[0-9a-f]{64}$/i.test(signature)) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
  const rawBody = req.rawBody ? req.rawBody.toString('utf8') : '';
  const expected = Buffer.from(peerSignature(req.method, req.path, timestamp, rawBody), 'utf8');
  const presented = Buffer.from(signature.toLowerCase(), 'utf8');
  return expected.length === presented.length && crypto.timingSafeEqual(expected, presented);
}
// Signed fetch to a linked terminal; every outbound peer request goes
// through here so it carries the HMAC headers above. `body` is an object
// to JSON-encode, or undefined for a bodyless request.
function peerFetch(base, method, pathName, body, timeoutMs) {
  const bodyText = body === undefined ? '' : JSON.stringify(body);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const headers = { 'Content-Type': 'application/json' };
  if (PEER_SECRET) {
    headers['x-stars-peer-timestamp'] = timestamp;
    headers['x-stars-peer-signature'] = peerSignature(method, pathName, timestamp, bodyText);
  }
  return fetch(base + pathName, {
    method,
    headers,
    body: body === undefined ? undefined : bodyText,
    signal: AbortSignal.timeout(timeoutMs || 5000)
  });
}
// A peer-machine request comes from a linked terminal's server process:
// known address, no browser Origin header, and a valid HMAC signature (see
// above). Browser fetch() sends Origin on mutating requests, so a
// signed-in member cannot borrow the peer surface (receive/clear/delete)
// as an ownership bypass.
function isPeerMachineRequest(req) {
  return isKnownPeerAddress(req) && !(req.headers && req.headers.origin) && verifyPeerSignature(req);
}
// The exact peer-sync surface (mirrors isPeerOpen in auth.js, which lets
// these reach the handlers without a session). The middleware after the
// login guard requires a valid peer signature for any of these that arrive
// without a signed-in user, so the read endpoints (config/shared/messages)
// get the same HMAC check the receive handlers already re-check.
function isPeerSurfaceRequest(req) {
  const p = req.path;
  if (req.method === 'GET' && (p === '/api/config' || p === '/api/shared' || p === '/api/messages')) return true;
  if (req.method === 'POST' && (p === '/api/shared/receive' || p === '/api/shared/receive-update' ||
      p === '/api/messages/receive' || p === '/api/messages/receive-update' ||
      p === '/api/messages/receive-clear')) return true;
  if (req.method === 'DELETE' && (/^\/api\/shared\/[^/]+$/.test(p) || /^\/api\/messages\/[^/]+$/.test(p))) return true;
  return false;
}

// Invite-only named accounts (v1.4.0). Order matters: the SQLite store
// first (accounts/profiles live beside the content), JSON parsing next
// (the auth routes read bodies), then the auth routes and the gate, THEN
// the static files — so the terminal shell itself is gated too. The gate
// leaves /api/health open and the peer-sync surface open only to a linked
// terminal (see auth.js); everything else needs a signed-in account.
const store = require('./db').initStore({
  dataDir: DATA_DIR,
  // The old JSON files live in the data directory (same place the
  // mirrors go), NOT in the app's own ./data folder — so when the data
  // dir is set elsewhere (e.g. a host volume via STARS_PUBLIC_DATA_DIR)
  // the one-time import must look there. Without this, an upgrade with
  // a custom data dir would silently skip the import and the first
  // write would then overwrite the legacy JSON with the empty database.
  legacyDir: DATA_DIR,
  stores: ['log', 'events', 'shared', 'messages']
});
app.use(function (req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  // Enforcing CSP. The shell uses inline scripts/handlers and inline
  // styles, so script/style keep 'unsafe-inline'; the policy still locks
  // framing, plugins/objects, base-uri hijacking, form targets, and where
  // scripts, styles, fonts, images, and connections may come from (self,
  // plus Google Fonts — the only third-party origin). Uploaded-image
  // responses override this with a sandbox policy (see image handlers).
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "worker-src 'self'",
    "manifest-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'"
  ].join('; '));
  // HSTS only on requests that actually arrived over HTTPS (directly, or
  // via a proxy's X-Forwarded-Proto) so local plain-HTTP use is untouched.
  // Browsers ignore this header when it arrives over HTTP, so a spoofed
  // forwarded-proto on a plain-HTTP request cannot pin anything.
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (req.secure || forwardedProto === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});
// Keep the exact request bytes so the peer HMAC can be verified against
// what was actually sent (see verifyPeerSignature).
function captureRawBody(req, res, buf) { req.rawBody = buf; }
app.use('/api/quarters', express.json({ limit: '3mb', verify: captureRawBody }));
app.use('/api/profiles', express.json({ limit: '3mb', verify: captureRawBody })); // avatar uploads
app.use(express.json({ limit: '64kb', verify: captureRawBody }));
app.use(function (err, req, res, next) {
  if (err && (err.type === 'entity.too.large' || err instanceof SyntaxError)) {
    return res.status(err.type === 'entity.too.large' ? 413 : 400)
      .json({ error: err.type === 'entity.too.large' ? 'Request is too large.' : 'Request body is not valid JSON.' });
  }
  return next(err);
});
const auth = require('./auth').createAuth({
  db: store.db,
  dataDir: DATA_DIR,
  publicDir: path.join(__dirname, 'public'),
  cookieName: 'waypoint_session',
  isPeerAddress: isKnownPeerAddress,
  seedCrew: stationConfig.crew || [],
  secureCookies: SECURE_COOKIES,
  trustProxy: TRUST_PROXY
});
auth.registerRoutes(app);
app.use(auth.guard);
// Peer HMAC gate: the login guard lets the peer-sync surface through
// without a session when the sender address is a known peer (auth.js
// isPeerOpen). Anything on that surface arriving without a signed-in user
// must additionally prove it holds STARS_PEER_SECRET; signed-in crew using
// the same paths (e.g. deleting their own shared reminder) are unaffected.
app.use(function (req, res, next) {
  if (req.user || !isPeerSurfaceRequest(req)) return next();
  if (isPeerMachineRequest(req)) return next();
  return res.status(403).json({ error: 'Peer sync requires a linked terminal with a valid shared secret.' });
});
// Armory: expired brig sentences release automatically.
app.use(function (req, res, next) {
  try {
    store.db.prepare(`UPDATE users SET active = 1, brig_until = NULL
      WHERE brig_until IS NOT NULL AND brig_until <= ?`).run(new Date().toISOString());
  } catch (e) { /* columns arrive with db migration */ }
  next();
});

// --- content attribution / ownership -------------------------------------
// New content records the author's user id + display name. Entries from
// before v1.4.0 (or from an older peer) have no authorId and are shown as
// legacy/Waypoint-authored; only an admin may edit or delete those.
function decorateContent(req, item) {
  const copy = Object.assign({}, item);
  if (!copy.authorName) {
    copy.authorName = copy.origin ? copy.origin + ' (legacy)' : 'Waypoint (legacy)';
  }
  copy.canManage = auth.canManageContent(req.user, copy);
  return copy;
}
function decorateList(req, items) {
  return items.map(function (item) { return decorateContent(req, item); });
}
function cleanPeerAuthor(body) {
  const out = {};
  if (typeof body.authorId === 'string' && body.authorId && body.authorId.length <= 100 &&
      !/[\u0000-\u001f\u007f]/.test(body.authorId)) {
    out.authorId = body.authorId;
  }
  if (typeof body.authorName === 'string' && body.authorName.trim() &&
      body.authorName.trim().length <= 80 && !/[\u0000-\u001f\u007f]/.test(body.authorName)) {
    out.authorName = body.authorName.trim();
  }
  return out;
}
function requireContentManager(req, res, item, noun) {
  if (auth.canManageContent(req.user, item)) return true;
  res.status(403).json({ error: 'You can edit or delete only your own ' + noun + '. An administrator can manage any ' + noun + '.' });
  return false;
}

// Serve static frontend files
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================================
// FICTIONAL DATA GENERATORS
// ============================================================================

// Starship names and classes for docking activity
const SHIP_PREFIXES = ['USS', 'IKS', 'IRW', 'FMS', 'CDS', 'BVS', 'VSS'];
const SHIP_NAMES = [
  'Horizon', 'Venture', 'Dauntless', 'Meridian', 'Tempest', 'Aurora', 'Peregrine',
  'Valiant', 'Intrepid', 'Endeavor', 'Discovery', 'Challenger', 'Atlantis', 'Columbia',
  'Vor\'cha', 'Negh\'Var', 'Bortas', 'Hegh\'ta', 'Drovna', 'T\'Ong',
  'D\'deridex', 'Valdore', 'Mogai', 'Talon', 'Scimitar',
  'Nagus', 'Profit', 'Latinum', 'Greed', 'Opportunity',
  'Gul Dukat', 'Vetar', 'Prakesh', 'Keldon',
  'Li Nalas', 'Erebus', 'Orinoco', 'Rio Grande',
  'T\'Plana-Hath', 'Sh\'Raan', 'Ni\'Var', 'Seleya'
];
const SHIP_CLASSES = [
  'Galaxy', 'Sovereign', 'Intrepid', 'Defiant', 'Nova', 'Akira', 'Steamrunner',
  'Bird of Prey', 'Vor\'cha', 'Negh\'Var', 'D\'deridex', 'Mogai',
  'D\'Kora', 'Groumall', 'Galor', 'Keldon', 'Danube', 'Shuttlecraft'
];

// Station happenings for the activity log
const ACTIVITY_TEMPLATES = [
  'Science lab reports anomalous readings in sector {n}',
  'Chief engineer conducting maintenance on Docking Bay {n}',
  'Quark\'s hosting a Dabo tournament tonight at 1900 hours',
  'New crew members arriving on the {time} transport from Earth',
  'Hydroponics bay reports optimal growth in crop batch {n}',
  'Holodeck {n} reserved for senior staff briefing',
  'Cargo inspection scheduled for Dock {n} at {time}',
  'Medical bay conducting routine physicals for Deck {n} personnel',
  'Stellar cartography updating star charts for sector {n}',
  'Engineering team recalibrating plasma conduits on Deck {n}',
  'Counselor\'s office hosting group session at {time}',
  'Security sweep completed on Promenade level',
  'Replicator maintenance in progress on Deck {n}',
  'Shuttlecraft {name} returning from survey mission',
  'Diplomatic reception in the Observation Lounge at {time}',
  'Tactical simulations running in Holodeck {n}',
  'Supply shipment from Vulcan expected at Dock {n}',
  'Environmental controls adjusted for Bajoran delegation',
  'Computer core running diagnostic on isolinear chips',
  'Transporter Room {n} undergoing routine calibration'
];

const ALERT_TEMPLATES = [
  'Minor plasma conduit leak in Jefferies tube {n}-{letter}',
  'Unscheduled cargo inspection at Dock {n}',
  'Holodeck {n} safety protocols engaged',
  'Slight power fluctuation in section {n}',
  'Unidentified vessel on long-range sensors',
  'Maintenance required on turbolift shaft {n}',
  'Bio-filter recalibration needed in Transporter Room {n}',
  'Minor hull micro-fracture detected, repair teams dispatched',
  'Anomalous energy signature near Dock {n}',
  'Replicator malfunction on Deck {n}, engineering notified'
];

// Current station state
let stationState = {
  power: 98.2,
  lifeSupport: 100,
  defensive: 45,
  alertLevel: 'GREEN',
  dockedShips: [],
  activityLog: [],
  alerts: [],
  lastUpdate: new Date()
};

// Initialize with some docked ships
function generateShip() {
  const prefix = SHIP_PREFIXES[Math.floor(Math.random() * SHIP_PREFIXES.length)];
  const name = SHIP_NAMES[Math.floor(Math.random() * SHIP_NAMES.length)];
  const shipClass = SHIP_CLASSES[Math.floor(Math.random() * SHIP_CLASSES.length)];
  const dock = Math.floor(Math.random() * 8) + 1;
  return {
    name: `${prefix} ${name}`,
    class: shipClass,
    dock: dock,
    status: ['Docked', 'Loading Cargo', 'Crew Transfer', 'Maintenance', 'Refueling'][Math.floor(Math.random() * 5)],
    arrival: new Date(Date.now() - Math.random() * 86400000).toISOString()
  };
}

// Initialize docked ships
for (let i = 0; i < 5; i++) {
  stationState.dockedShips.push(generateShip());
}

// Generate activity log entry
function generateActivity() {
  const template = ACTIVITY_TEMPLATES[Math.floor(Math.random() * ACTIVITY_TEMPLATES.length)];
  const entry = template
    .replace('{n}', Math.floor(Math.random() * 10) + 1)
    .replace('{time}', `${String(Math.floor(Math.random() * 12) + 1).padStart(2, '0')}00`)
    .replace('{name}', SHIP_NAMES[Math.floor(Math.random() * SHIP_NAMES.length)]);
  
  return {
    time: new Date().toISOString(),
    message: entry
  };
}

// Generate alert
function generateAlert() {
  const template = ALERT_TEMPLATES[Math.floor(Math.random() * ALERT_TEMPLATES.length)];
  const entry = template
    .replace('{n}', Math.floor(Math.random() * 10) + 1)
    .replace('{letter}', String.fromCharCode(65 + Math.floor(Math.random() * 26)));
  
  return {
    time: new Date().toISOString(),
    message: entry,
    level: ['LOW', 'MEDIUM'][Math.floor(Math.random() * 2)]
  };
}

// Initialize activity log
for (let i = 0; i < 8; i++) {
  stationState.activityLog.unshift(generateActivity());
}

// Initialize alerts
for (let i = 0; i < 3; i++) {
  stationState.alerts.unshift(generateAlert());
}

// ============================================================================
// PERIODIC UPDATES
// ============================================================================

// Update station status every 30 seconds
setInterval(() => {
  // Power fluctuates slightly (97.5% - 99.2%)
  stationState.power = Math.max(97.5, Math.min(99.2, stationState.power + (Math.random() - 0.5) * 0.4));
  
  // Life support stays near 100% (99.7% - 100%)
  stationState.lifeSupport = Math.max(99.7, Math.min(100, stationState.lifeSupport + (Math.random() - 0.5) * 0.1));
  
  // Defensive systems vary (40% - 55%)
  stationState.defensive = Math.max(40, Math.min(55, stationState.defensive + (Math.random() - 0.5) * 2));
  
  stationState.lastUpdate = new Date();
}, 30000);

// Add new activity every 45-90 seconds
setInterval(() => {
  stationState.activityLog.unshift(generateActivity());
  if (stationState.activityLog.length > 20) {
    stationState.activityLog.pop();
  }
}, 45000 + Math.random() * 45000);

// Update docking every 2-4 minutes (ship arrives or departs)
setInterval(() => {
  const action = Math.random();
  if (action < 0.5 && stationState.dockedShips.length > 2) {
    // Ship departs
    const index = Math.floor(Math.random() * stationState.dockedShips.length);
    const ship = stationState.dockedShips.splice(index, 1)[0];
    stationState.activityLog.unshift({
      time: new Date().toISOString(),
      message: `${ship.name} departed Dock ${ship.dock}`
    });
  } else if (stationState.dockedShips.length < 8) {
    // Ship arrives
    const ship = generateShip();
    stationState.dockedShips.push(ship);
    stationState.activityLog.unshift({
      time: new Date().toISOString(),
      message: `${ship.name} (${ship.class}-class) docking at Port ${ship.dock}`
    });
  }
  
  if (stationState.activityLog.length > 20) {
    stationState.activityLog = stationState.activityLog.slice(0, 20);
  }
}, 120000 + Math.random() * 120000);

// Add new alert every 3-5 minutes
setInterval(() => {
  if (Math.random() < 0.7) { // 70% chance to add alert
    stationState.alerts.unshift(generateAlert());
    if (stationState.alerts.length > 5) {
      stationState.alerts.pop();
    }
  } else {
    // Clear an alert
    if (stationState.alerts.length > 1) {
      stationState.alerts.pop();
    }
  }
}, 180000 + Math.random() * 120000);

// ============================================================================
// API ENDPOINTS
// ============================================================================

// Get full station status
app.get('/api/status', (req, res) => {
  res.json({
    power: parseFloat(stationState.power.toFixed(1)),
    lifeSupport: parseFloat(stationState.lifeSupport.toFixed(1)),
    defensive: Math.round(stationState.defensive),
    alertLevel: stationState.alertLevel,
    lastUpdate: stationState.lastUpdate,
    timestamp: new Date().toISOString()
  });
});

// Get docked ships
app.get('/api/docking', (req, res) => {
  res.json({
    ships: stationState.dockedShips,
    totalDocks: 8,
    occupied: stationState.dockedShips.length,
    available: 8 - stationState.dockedShips.length
  });
});

// Get activity log
app.get('/api/activity', (req, res) => {
  res.json({
    log: stationState.activityLog.slice(0, 10),
    total: stationState.activityLog.length
  });
});

// Get alerts
app.get('/api/alerts', (req, res) => {
  res.json({
    alerts: stationState.alerts,
    count: stationState.alerts.length
  });
});

// Get all data at once (for initial load)
app.get('/api/all', (req, res) => {
  res.json({
    status: {
      power: parseFloat(stationState.power.toFixed(1)),
      lifeSupport: parseFloat(stationState.lifeSupport.toFixed(1)),
      defensive: Math.round(stationState.defensive),
      alertLevel: stationState.alertLevel
    },
    docking: {
      ships: stationState.dockedShips,
      totalDocks: 8,
      occupied: stationState.dockedShips.length
    },
    activity: stationState.activityLog.slice(0, 10),
    alerts: stationState.alerts,
    station: stationStats(req),
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// STATION COMPUTER (hosted-safe service stats)
// The public/hosted build never reports host hardware. The Status-page box
// shows exactly four things to every signed-in member: members online
// (count only, no names), tonight's moon phase, the Klingon word of the
// day, and the Replimat special. Account/profile/message counts are
// administrator-only and ride along in the payload only for admins.
// ============================================================================

// Klingon word of the day — short dictionary words, original glosses.
// Michael: edit this list freely; rotation is by UTC epoch-day.
const KLINGON_WORDS = [
  { word: "Qapla'", pron: 'KAH-plah', meaning: 'success' },
  { word: 'batlh', pron: 'BAHTL', meaning: 'honor' },
  { word: 'nuqneH', pron: 'nook-NEKH', meaning: 'what do you want?' },
  { word: "majQa'", pron: 'mahj-KAH', meaning: 'well done' },
  { word: 'tlhIngan', pron: 'tlee-NGAHN', meaning: 'a Klingon' },
  { word: "HIja'", pron: 'khee-JAH', meaning: 'yes' },
  { word: "ghobe'", pron: 'gho-BEH', meaning: 'no' },
  { word: "tlho'", pron: 'tloh', meaning: 'thanks, gratitude' },
  { word: "SuvwI'", pron: 'SHOOV-wee', meaning: 'warrior' },
  { word: 'Duj', pron: 'dooj', meaning: 'ship' },
  { word: 'logh', pron: 'logh', meaning: 'space' },
  { word: 'Hov', pron: 'khov', meaning: 'star' },
  { word: 'maS', pron: 'mahsh', meaning: 'moon' },
  { word: 'jaj', pron: 'jahj', meaning: 'day' },
  { word: 'ram', pron: 'rahm', meaning: 'night' },
  { word: 'qul', pron: 'kool', meaning: 'fire' },
  { word: "bIQ", pron: 'bik', meaning: 'water' },
  { word: 'Sop', pron: 'shop', meaning: 'to eat' },
  { word: 'tlhutlh', pron: 'tlootl', meaning: 'to drink' },
  { word: 'Qong', pron: 'kong', meaning: 'to sleep' },
  { word: 'yIt', pron: 'yit', meaning: 'to walk' },
  { word: 'qet', pron: 'ket', meaning: 'to run' },
  { word: 'legh', pron: 'legh', meaning: 'to see' },
  { word: 'Qoy', pron: 'koy', meaning: 'to hear' },
  { word: 'jatlh', pron: 'jahtl', meaning: 'to speak' },
  { word: 'ghoj', pron: 'ghoj', meaning: 'to learn' },
  { word: 'vum', pron: 'voom', meaning: 'to work' },
  { word: 'Qap', pron: 'kahp', meaning: 'to succeed, to win' },
  { word: "lo'", pron: 'loh', meaning: 'to use' },
  { word: 'nob', pron: 'nob', meaning: 'to give' },
  { word: 'tlhap', pron: 'tlahp', meaning: 'to take' },
  { word: 'chen', pron: 'chen', meaning: 'to build, to take form' },
  { word: "Qaw'", pron: 'kow', meaning: 'to destroy' },
  { word: 'HoS', pron: 'khosh', meaning: 'strength, power' },
  { word: "tIq", pron: 'tik', meaning: 'heart' },
  { word: 'yab', pron: 'yahb', meaning: 'mind, brain' },
  { word: 'porgh', pron: 'porgh', meaning: 'body' },
  { word: "'Iw", pron: 'eev', meaning: 'blood' },
  { word: 'nach', pron: 'nahch', meaning: 'head' },
  { word: "mIn", pron: 'min', meaning: 'eye' },
  { word: 'ghop', pron: 'ghop', meaning: 'hand' },
  { word: "'uS", pron: 'oosh', meaning: 'leg' },
  { word: 'tlhuH', pron: 'tlookh', meaning: 'breath' },
  { word: "mu'", pron: 'moo', meaning: 'word' },
  { word: 'Hol', pron: 'khol', meaning: 'language' },
  { word: 'paq', pron: 'pahk', meaning: 'book' },
  { word: 'nav', pron: 'nahv', meaning: 'paper' },
  { word: "De'", pron: 'deh', meaning: 'information, data' },
  { word: 'Sov', pron: 'shov', meaning: 'knowledge' },
  { word: 'val', pron: 'vahl', meaning: 'clever, smart' },
  { word: 'quv', pron: 'koov', meaning: 'honor (the noun)' },
  { word: 'yIn', pron: 'yin', meaning: 'life' },
  { word: 'Hegh', pron: 'hegh', meaning: 'death' },
  { word: "QI'tu'", pron: 'KEE-too', meaning: 'paradise' },
  { word: 'veS', pron: 'vesh', meaning: 'war' },
  { word: 'roj', pron: 'roj', meaning: 'peace' },
  { word: 'jagh', pron: 'jahgh', meaning: 'enemy' },
  { word: 'jup', pron: 'joop', meaning: 'friend' },
  { word: "be'", pron: 'beh', meaning: 'woman' },
  { word: 'loD', pron: 'lod', meaning: 'man' },
  { word: 'puq', pron: 'pook', meaning: 'child' },
  { word: 'vav', pron: 'vahv', meaning: 'father' },
  { word: 'SoS', pron: 'shosh', meaning: 'mother' }
];

// Replimat special of the day — seeded rotation, original taglines.
// Michael: edit this list freely; rotation is by UTC epoch-day.
const REPLIMAT_SPECIALS = [
  { name: 'Banana pudding', tagline: 'Layered, chilled, and worth docking for.' },
  { name: 'Earl Grey, hot', tagline: 'The kettle on Deck 5 approves.' },
  { name: 'Hasperat', tagline: 'Spicy enough to clear the sinuses and the schedule.' },
  { name: 'Raktajino', tagline: 'Klingon coffee. Handle with respect.' },
  { name: 'Plomeek soup', tagline: 'Quiet, warm, and entirely logical.' },
  { name: 'Gagh, fresh', tagline: 'Still moving. As it should be.' },
  { name: 'Jumja sticks', tagline: 'Sweet, sticky, Promenade-approved.' },
  { name: 'Yamok sauce', tagline: 'Ferengi table staple. Pairs with almost anything.' },
  { name: 'Tube grubs', tagline: 'An acquired taste. Acquire it today.' },
  { name: 'Bloodwine (synthehol)', tagline: 'All of the ceremony, none of the morning after.' },
  { name: 'Saurian brandy (synthehol)', tagline: 'For toasts that deserve a little theatre.' },
  { name: 'Root beer', tagline: 'Bubbly, sweet, and just a little insidious.' },
  { name: 'Prune juice', tagline: "A warrior's drink." },
  { name: 'Chocolate sundae', tagline: 'Troi would approve. So do we.' },
  { name: 'Tomato soup', tagline: 'Simple, red, and ready when you are.' },
  { name: 'Grilled cheese', tagline: 'Golden on both sides. No notes.' },
  { name: 'Jambalaya', tagline: 'One pot, whole crew fed.' },
  { name: 'Gumbo', tagline: 'Dark roux, deep flavor, second helpings encouraged.' },
  { name: 'Shrimp and grits', tagline: 'Lowcountry comfort, station-sized portion.' },
  { name: 'Biscuits and gravy', tagline: 'Breakfast that means business.' },
  { name: 'Sweet tea', tagline: 'Properly sweet. This is not a debate.' },
  { name: 'Cornbread', tagline: 'Cast-iron edges, soft middle.' },
  { name: 'Pecan pie', tagline: 'Save room. You will want the slice.' },
  { name: 'Key lime pie', tagline: 'Tart, cool, and brighter than the Promenade lights.' },
  { name: 'Chicken and dumplings', tagline: 'A hug in a bowl, replicator-certified.' },
  { name: 'Fried okra', tagline: 'Crisp outside, tender inside.' },
  { name: 'Collard greens', tagline: 'Slow-cooked the fast way. Still counts.' },
  { name: 'Peach cobbler', tagline: 'Best eaten warm, standing up, talking.' },
  { name: 'Boiled peanuts', tagline: 'Salty, soft, and gone before you notice.' },
  { name: 'Cheerwine', tagline: 'Cherry soda with Carolina credentials.' }
];

// Deterministic daily pick: UTC epoch-day modulo list length, so every
// crew member sees the same word/special on the same station (UTC) day.
function dailyPick(list, now) {
  const day = Math.floor((now || Date.now()) / 86400000);
  return list[((day % list.length) + list.length) % list.length];
}

// Moon phase from synodic geometry — same moon for the whole crew,
// wherever they dock from. Reference new moon: Jan 6, 2000, 18:14 UTC.
const SYNODIC_DAYS = 29.530588853;
function moonPhase(now) {
  const ref = Date.UTC(2000, 0, 6, 18, 14);
  const age = (((now - ref) / 86400000) % SYNODIC_DAYS + SYNODIC_DAYS) % SYNODIC_DAYS;
  const illum = (1 - Math.cos((2 * Math.PI * age) / SYNODIC_DAYS)) / 2;
  const names = ['New Moon', 'Waxing Crescent', 'First Quarter', 'Waxing Gibbous',
    'Full Moon', 'Waning Gibbous', 'Last Quarter', 'Waning Crescent'];
  const icons = ['\u{1F311}', '\u{1F312}', '\u{1F313}', '\u{1F314}',
    '\u{1F315}', '\u{1F316}', '\u{1F317}', '\u{1F318}'];
  const idx = Math.floor(((age / SYNODIC_DAYS) * 8) + 0.5) % 8;
  let daysToFull = (SYNODIC_DAYS / 2) - age;
  if (daysToFull < 0) daysToFull += SYNODIC_DAYS;
  const nextFull = new Date(now + daysToFull * 86400000);
  return {
    name: names[idx],
    icon: icons[idx],
    illuminated: Math.round(illum * 100),
    ageDays: Math.round(age * 10) / 10,
    nextFullMoon: nextFull.toISOString().slice(0, 10)
  };
}

function stationStats(req) {
  const now = Date.now();
  const stats = {
    version: STARS_VERSION,
    uptime: Math.floor(process.uptime()),
    membersOnline: 0,
    moon: moonPhase(now),
    klingonWord: dailyPick(KLINGON_WORDS, now),
    replimatSpecial: dailyPick(REPLIMAT_SPECIALS, now),
    lastUpdate: new Date(now).toISOString()
  };
  try {
    const since = new Date(now - 5 * 60 * 1000).toISOString();
    stats.membersOnline = store.db.prepare(
      'SELECT COUNT(*) AS n FROM users WHERE active = 1 AND last_seen_at >= ?'
    ).get(since).n || 0;
  } catch (e) { /* presence unavailable */ }
  // Record counts are administrator-only (Dec 9, 2026): members never
  // receive account/profile/message counts in the payload.
  if (req && req.user && req.user.role === 'admin') {
    function count(sql) {
      try { return store.db.prepare(sql).get().n || 0; } catch (e) { return 0; }
    }
    let databaseBytes = 0;
    try { databaseBytes = fs.statSync(store.dbPath).size; } catch (e) { /* size unavailable */ }
    stats.accounts = count('SELECT COUNT(*) AS n FROM users WHERE active = 1');
    stats.profiles = count('SELECT COUNT(*) AS n FROM profiles');
    stats.pendingInvites = count("SELECT COUNT(*) AS n FROM invites WHERE purpose = 'invite' AND used_at IS NULL AND revoked_at IS NULL AND expires_at > datetime('now')");
    stats.messages = store.loadArray('messages').length;
    stats.logEntries = store.loadArray('log').length;
    stats.reminders = store.loadArray('shared').length;
    stats.calendarEvents = count('SELECT COUNT(*) AS n FROM calendar_events');
    stats.databaseBytes = databaseBytes;
    stats.peerMode = PEER_URLS.length ? 'linked' : 'standalone';
    stats.peerCount = PEER_URLS.length;
  }
  return stats;
}


// Station Health (Dec 15, 2026): administrator-only AGGREGATES.
// Hard rules: no per-person fields, no leaderboards, no last-seen lists,
// no drill-down. Computed only from data the station already keeps
// (users.last_seen_at/created_at, forum posts/threads, latinum ledger,
// notifications). No new tracking instrumentation.
app.get('/api/admin/station-health', auth.requireAdmin, (req, res) => {
  const db = store.db;
  const now = Date.now();
  const iso = (ms) => new Date(ms).toISOString();
  const d7 = iso(now - 7 * 86400000), d30 = iso(now - 30 * 86400000);
  const one = (sql, ...a) => { try { return db.prepare(sql).get(...a) || {}; } catch (e) { return {}; } };
  const totalCrew = one('SELECT COUNT(*) AS n FROM users WHERE active = 1').n || 0;
  const active7 = one('SELECT COUNT(*) AS n FROM users WHERE active = 1 AND last_seen_at >= ?', d7).n || 0;
  const active30 = one('SELECT COUNT(*) AS n FROM users WHERE active = 1 AND last_seen_at >= ?', d30).n || 0;
  let boards = [];
  try {
    boards = db.prepare(`
      SELECT b.name AS board,
        (SELECT COUNT(*) FROM forum_posts fp JOIN forum_threads ft ON ft.id = fp.thread_id
          WHERE ft.board_id = b.id AND fp.created_at >= ? AND fp.deleted_at IS NULL AND fp.hidden_at IS NULL) AS posts7,
        (SELECT COUNT(*) FROM forum_posts fp JOIN forum_threads ft ON ft.id = fp.thread_id
          WHERE ft.board_id = b.id AND fp.created_at >= ? AND fp.deleted_at IS NULL AND fp.hidden_at IS NULL) AS posts30,
        (SELECT COUNT(*) FROM forum_threads ft
          WHERE ft.board_id = b.id AND ft.created_at >= ? AND ft.deleted_at IS NULL) AS threads7,
        (SELECT COUNT(*) FROM forum_threads ft
          WHERE ft.board_id = b.id AND ft.created_at >= ? AND ft.deleted_at IS NULL) AS threads30
      FROM forum_boards b WHERE COALESCE(b.archived,0) = 0 ORDER BY b.sort_order, b.name`).all(d7, d30, d7, d30);
  } catch (e) { boards = []; }
  const duty = one(`SELECT COUNT(DISTINCT user_id) AS crew, COUNT(*) AS reports FROM latinum_ledger
    WHERE kind = 'duty' AND amount > 0 AND created_at >= ?`, d7);
  const earn7 = one(`SELECT COALESCE(SUM(amount),0) AS n FROM latinum_ledger
    WHERE kind IN ('duty','trivia') AND amount > 0 AND created_at >= ?`, d7).n || 0;
  const earn30 = one(`SELECT COALESCE(SUM(amount),0) AS n FROM latinum_ledger
    WHERE kind IN ('duty','trivia') AND amount > 0 AND created_at >= ?`, d30).n || 0;
  // Week-2 retention, from existing timestamps only: cohort joined
  // 14-44 days ago; retained = seen at/after day 7 of their account.
  const cohort = one(`SELECT COUNT(*) AS n,
      SUM(CASE WHEN last_seen_at IS NOT NULL AND last_seen_at >= datetime(created_at, '+7 days') THEN 1 ELSE 0 END) AS kept
    FROM users WHERE active = 1 AND created_at <= ? AND created_at >= ?`,
    iso(now - 14 * 86400000), iso(now - 44 * 86400000));
  const notif = one(`SELECT COUNT(*) AS total,
      SUM(CASE WHEN read_at IS NULL THEN 1 ELSE 0 END) AS unread
    FROM notifications WHERE created_at >= ?`, d30);
  const unreadTotal = one('SELECT COUNT(*) AS n FROM notifications WHERE read_at IS NULL').n || 0;
  const pct = (a, b) => b > 0 ? Math.round((a / b) * 1000) / 10 : null;
  res.json({
    generatedAt: iso(now),
    crew: { total: totalCrew, active7, active30, active7Pct: pct(active7, totalCrew), active30Pct: pct(active30, totalCrew) },
    boards,
    duty7: { participants: duty.crew || 0, reports: duty.reports || 0, participationPct: pct(duty.crew || 0, totalCrew) },
    latinum: {
      earned7: earn7, earned30: earn30, dailyCapPerCrew: 60,
      capAggregate7: totalCrew * 60 * 7, capAggregate30: totalCrew * 60 * 30,
      earnedVsCap7Pct: pct(earn7, totalCrew * 60 * 7), earnedVsCap30Pct: pct(earn30, totalCrew * 60 * 30)
    },
    retentionWeek2: {
      cohort: cohort.n || 0, retained: cohort.kept || 0,
      ratePct: pct(cohort.kept || 0, cohort.n || 0),
      definition: 'Crew who joined 14-44 days ago and were seen again at or after day 7.'
    },
    notifications30: {
      total: notif.total || 0, unread: notif.unread || 0, unreadAllTime: unreadTotal,
      readPct: pct((notif.total || 0) - (notif.unread || 0), notif.total || 0)
    },
    transparency: 'Aggregates only. No per-person activity, leaderboards, last-seen lists, or reading-time tracking.'
  });
});

app.get('/api/station-stats', (req, res) => {
  res.json(stationStats(req));
});

// Station alert condition is shared terminal state, persisted in SQLite.
// Every signed-in user can see it; only an administrator can change it.
const ALERT_LEVELS = ['GREEN', 'YELLOW', 'RED', 'BLUE'];
function stationAlert() {
  const level = String(store.getMeta('station_alert') || 'GREEN').toUpperCase();
  return ALERT_LEVELS.includes(level) ? level : 'GREEN';
}
function stationAlertMessage() {
  return String(store.getMeta('station_alert_message') || '').slice(0, 200);
}
app.get('/api/alert', (req, res) => {
  res.json({ alert: stationAlert(), message: stationAlertMessage(), canChange: !!(req.user && req.user.role === 'admin') });
});
app.post('/api/admin/alert', auth.requireAdmin, (req, res) => {
  const level = String((req.body && req.body.alert) || stationAlert()).toUpperCase();
  if (!ALERT_LEVELS.includes(level)) {
    return res.status(400).json({ error: 'Alert must be GREEN, YELLOW, RED, or BLUE.' });
  }
  if (req.body && Object.prototype.hasOwnProperty.call(req.body, 'message')) {
    const message = String(req.body.message == null ? '' : req.body.message).trim();
    if (message.length > 200) {
      return res.status(400).json({ error: 'Status message must be 200 characters or fewer.' });
    }
    store.setMeta('station_alert_message', message);
  }
  store.setMeta('station_alert', level);
  res.json({ ok: true, alert: level, message: stationAlertMessage(), changedBy: req.user.username });
});

// Get station configuration (theme, crew, departments, messages, etc.).
// Since v1.4.0 the crew list comes from the persisted profiles in SQLite
// (seeded once from config crew), not from the config file — editing the
// config crew after first run does not overwrite edited profiles. A known
// peer terminal fetching config for its shortName gets only the legacy
// crew shape, never account usernames/roles.
app.get('/api/config', (req, res) => {
  // Clearance-layered manifest (Dec 9, 2026): listProfiles gates fields
  // by the viewer's clearance; unauthenticated/peer fetches get no crew.
  // Allowlist (Dec 15, 2026 review): only the fields the client actually
  // reads are served. The rest of the config file — weather lat/lon,
  // dataDir, seed events, anything added later — stays server-side
  // instead of leaking to every member (and peer) by spread.
  const crew = req.user ? auth.listProfiles(req.user) : [];
  const cfg = stationConfig || {};
  function pick(source, keys) {
    const out = {};
    if (source && typeof source === 'object') {
      keys.forEach(function (key) {
        if (Object.prototype.hasOwnProperty.call(source, key)) out[key] = source[key];
      });
    }
    return out;
  }
  res.json({
    station: pick(cfg.station, ['name', 'shortName', 'motto', 'registry', 'location', 'terminal']),
    theme: pick(cfg.theme, ['bg', 'bg2', 'panel', 'panel2', 'panel3', 'sage', 'sageBright',
      'sageDim', 'sagePale', 'brass', 'brassBright', 'brassDim', 'ink', 'muted', 'faint',
      'line', 'line2', 'alert', 'ok']),
    departments: Array.isArray(cfg.departments) ? cfg.departments : [],
    docks: (cfg.docks && typeof cfg.docks === 'object') ? cfg.docks : {},
    archive: Array.isArray(cfg.archive) ? cfg.archive : [],
    messages: Array.isArray(cfg.messages) ? cfg.messages : [],
    computer: pick(cfg.computer, ['enabled', 'label', 'url']),
    crew,
    alert: stationAlert(),
    alertMessage: stationAlertMessage(),
    currentUser: auth.publicUser(req.user || null),
    // Majel test module (Dec 18, 2026): panel renders only when the
    // operator enables STARS_MAJEL_TEST; off by default.
    majelTest: MAJEL_TEST_ENABLED,
    version: STARS_VERSION
  });
});

// Reload configuration from disk (useful after editing the config file).
// Administrator-only: members must not change global terminal settings.
app.post('/api/config/reload', auth.requireAdmin, (req, res) => {
  const ok = loadConfig();
  res.json({ success: ok, station: stationConfig.station?.name || 'Unknown' });
});

// Station backup (Dec 10, 2026): administrator-only download of a
// consistent SQLite snapshot (VACUUM INTO — never a raw copy of the live
// file) plus uploads, a checksummed manifest, and restore instructions,
// as one ZIP. Contains password hashes and private content, so it is
// admin-only and never cached. Restore is a documented manual procedure
// (see RESTORE.txt in the archive); there is deliberately no in-app
// restore endpoint that could overwrite live data.
app.get('/api/admin/backup', auth.requireAdmin, auth.requireStepUp, (req, res) => {
  try {
    const { zip } = require('./backup').buildBackup({
      db: store.db, dataDir: store.dataDir, version: STARS_VERSION
    });
    const stamp = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="waypoint-backup-' + stamp + '.zip"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(zip);
  } catch (e) {
    console.error('  Backup failed: ' + e.message);
    res.status(500).json({ error: 'Backup failed. The station data was not changed.' });
  }
});

// --- Front Door / Docking Control (Dec 10, 2026) ----------------------------
// Implements the Front Door Protocol: staff track what they owe each
// arrival (greeting, quarters, official decisions), never how active the
// member has been. Welcome completion is marked by staff by hand — the
// system never reads DMs or doorstep notes to infer it. Staff notes and
// waiting timers are administrator-only and never enter member payloads.
// Member First Docking is optional and dismissible; it auto-shows only to
// non-admin members whose account is 14 days old or newer and who have
// not yet been marked welcomed, so longstanding crew are not nagged.
// Reopening from the FAQ shows it again regardless of age until dismissed.
const FIRST_DOCKING_WINDOW_DAYS = 14;
function cleanDockingText(value, max) {
  if (typeof value !== 'string') return null;
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) return null;
  return value.trim().slice(0, max);
}
function ensureDockingState(profileId) {
  const now = new Date().toISOString();
  store.db.prepare(`INSERT OR IGNORE INTO docking_state
    (profile_id, created_at, updated_at) VALUES (?, ?, ?)`).run(profileId, now, now);
  return store.db.prepare('SELECT * FROM docking_state WHERE profile_id = ?').get(profileId);
}
function dockingInviteState(invite) {
  if (!invite) return null;
  if (invite.used_at) return 'used';
  if (invite.revoked_at) return 'revoked';
  if (Date.parse(invite.expires_at) <= Date.now()) return 'expired';
  return 'pending';
}
function dockingEntries() {
  const invites = store.db.prepare(`SELECT i.*, u.display_name AS inviter_name
    FROM invites i LEFT JOIN users u ON u.id = i.created_by
    WHERE i.purpose = 'invite' AND i.profile_id IS NOT NULL
    ORDER BY i.created_at DESC`).all();
  const latestInvite = {};
  invites.forEach(function (inv) {
    if (!latestInvite[inv.profile_id]) latestInvite[inv.profile_id] = inv;
  });
  const rows = store.db.prepare(`SELECT p.id AS profile_id, p.display_name, p.position,
      p.department, p.avatar_file, p.bio,
      u.id AS user_id, u.username, u.role, u.active AS user_active,
      u.created_at AS user_created_at,
      q.id AS quarters_id, q.label AS quarters_label, q.door_status,
      d.welcomed_at, d.welcomed_by, d.decisions_deferred_at,
      d.decisions_note, d.decisions_resolved_at, d.staff_note,
      d.first_thread_note, d.quarters_ready_at,
      w.display_name AS welcomed_by_name
    FROM profiles p
    LEFT JOIN users u ON u.profile_id = p.id
    LEFT JOIN quarters q ON q.profile_id = p.id
    LEFT JOIN docking_state d ON d.profile_id = p.id
    LEFT JOIN users w ON w.id = d.welcomed_by
    ORDER BY p.display_name COLLATE NOCASE ASC`).all();
  const now = Date.now();
  const entries = [];
  rows.forEach(function (row) {
    const invite = latestInvite[row.profile_id] || null;
    const hasDocking = !!(row.welcomed_at || row.decisions_deferred_at ||
      row.decisions_resolved_at || row.staff_note || row.first_thread_note ||
      row.quarters_ready_at);
    // Uninvited placeholder profiles are reserved berths, not arrivals.
    if (!row.user_id && !invite && !hasDocking) return;
    const inviteState = dockingInviteState(invite);
    let state;
    if (!row.user_id) {
      state = inviteState === 'pending' ? 'invited' : 'closed';
    } else if (!row.quarters_id) {
      state = 'docked';
    } else if (!row.welcomed_at) {
      state = 'berthed';
    } else if (!row.decisions_deferred_at && !row.decisions_resolved_at) {
      state = 'welcomed';
    } else {
      state = 'settled';
    }
    let waitingSince = null;
    if (state === 'invited') waitingSince = invite ? invite.created_at : null;
    else if (state === 'docked' || state === 'berthed') waitingSince = row.user_created_at;
    else if (state === 'welcomed') waitingSince = row.welcomed_at;
    else if (state === 'closed') waitingSince = invite ? (invite.revoked_at || invite.expires_at) : null;
    // The staff clock runs from docking, not invitation: an unanswered
    // invite is the invitee's pace and never urgent. Amber after a day
    // owed, stronger after the protocol's 48-hour outside limit.
    let urgency = 'none';
    if ((state === 'docked' || state === 'berthed' || state === 'welcomed') && waitingSince) {
      const hours = (now - Date.parse(waitingSince)) / 3600000;
      if (hours >= 48) urgency = 'overdue';
      else if (hours >= 24) urgency = 'due';
    }
    entries.push({
      profileId: row.profile_id,
      displayName: row.display_name,
      username: row.username || (invite ? invite.username : null),
      userId: row.user_id || null,
      role: row.role || (invite ? invite.role : null),
      active: row.user_id ? !!row.user_active : null,
      position: row.position || '',
      department: row.department || '',
      state,
      waitingSince,
      urgency,
      quartersId: row.quarters_id || null,
      quartersLabel: row.quarters_label || '',
      doorStatus: row.door_status || null,
      invite: invite ? {
        id: invite.id, state: inviteState,
        invitedBy: invite.inviter_name || '',
        createdAt: invite.created_at, expiresAt: invite.expires_at,
        usedAt: invite.used_at, revokedAt: invite.revoked_at
      } : null,
      checklist: {
        inviteIssued: !!invite,
        accountCreated: !!row.user_id,
        quartersAssigned: !!row.quarters_id,
        welcomed: !!row.welcomed_at,
        decisionsSettled: !!(row.decisions_deferred_at || row.decisions_resolved_at),
        decisionsDeferred: !!row.decisions_deferred_at && !row.decisions_resolved_at,
        firstThreadSuggested: !!row.first_thread_note
      },
      welcomedAt: row.welcomed_at || null,
      welcomedByName: row.welcomed_by_name || '',
      decisionsDeferredAt: row.decisions_deferred_at || null,
      decisionsResolvedAt: row.decisions_resolved_at || null,
      decisionsNote: row.decisions_note || '',
      staffNote: row.staff_note || '',
      firstThreadNote: row.first_thread_note || ''
    });
  });
  const order = { docked: 0, berthed: 1, welcomed: 2, invited: 3, settled: 4, closed: 5 };
  entries.sort(function (a, b) {
    if (order[a.state] !== order[b.state]) return order[a.state] - order[b.state];
    return String(a.waitingSince || '').localeCompare(String(b.waitingSince || ''));
  });
  return entries;
}
app.get('/api/admin/docking', auth.requireAdmin, (req, res) => {
  res.json({ entries: dockingEntries(), generatedAt: new Date().toISOString() });
});
app.patch('/api/admin/docking/:profileId', auth.requireAdmin, (req, res) => {
  const profile = store.db.prepare('SELECT id FROM profiles WHERE id = ?').get(req.params.profileId);
  if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
  const body = req.body || {};
  const sets = [];
  const values = [];
  const now = new Date().toISOString();
  function setField(column, value) { sets.push(column + ' = ?'); values.push(value); }
  if (Object.prototype.hasOwnProperty.call(body, 'welcomed')) {
    if (typeof body.welcomed !== 'boolean') return res.status(400).json({ error: 'welcomed must be true or false.' });
    setField('welcomed_at', body.welcomed ? now : null);
    setField('welcomed_by', body.welcomed ? req.user.id : null);
  }
  if (Object.prototype.hasOwnProperty.call(body, 'decisionsDeferred')) {
    if (typeof body.decisionsDeferred !== 'boolean') return res.status(400).json({ error: 'decisionsDeferred must be true or false.' });
    setField('decisions_deferred_at', body.decisionsDeferred ? now : null);
    setField('decisions_deferred_by', body.decisionsDeferred ? req.user.id : null);
    if (body.decisionsDeferred) { setField('decisions_resolved_at', null); setField('decisions_resolved_by', null); }
  }
  if (Object.prototype.hasOwnProperty.call(body, 'decisionsResolved')) {
    if (typeof body.decisionsResolved !== 'boolean') return res.status(400).json({ error: 'decisionsResolved must be true or false.' });
    setField('decisions_resolved_at', body.decisionsResolved ? now : null);
    setField('decisions_resolved_by', body.decisionsResolved ? req.user.id : null);
    if (body.decisionsResolved) { setField('decisions_deferred_at', null); setField('decisions_deferred_by', null); }
  }
  const textFields = [
    ['decisionsNote', 'decisions_note', 500],
    ['staffNote', 'staff_note', 1000],
    ['firstThreadNote', 'first_thread_note', 500]
  ];
  for (const [key, column, max] of textFields) {
    if (Object.prototype.hasOwnProperty.call(body, key)) {
      const cleaned = cleanDockingText(body[key], max);
      if (cleaned === null) return res.status(400).json({ error: key + ' contains unsupported characters.' });
      setField(column, cleaned);
    }
  }
  if (!sets.length) return res.status(400).json({ error: 'Nothing to update.' });
  ensureDockingState(profile.id);
  sets.push('updated_at = ?'); values.push(now, profile.id);
  store.db.prepare('UPDATE docking_state SET ' + sets.join(', ') + ' WHERE profile_id = ?').run(...values);
  const entry = dockingEntries().find(function (e) { return e.profileId === profile.id; });
  res.json({ ok: true, entry: entry || null });
});
function firstDockingState(req) {
  const me = store.db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id) || req.user;
  if (!me.profile_id) return { show: false, eligible: false, reason: 'no-profile' };
  const profile = store.db.prepare('SELECT * FROM profiles WHERE id = ?').get(me.profile_id);
  const quarters = store.db.prepare('SELECT * FROM quarters WHERE profile_id = ?').get(me.profile_id) || null;
  const docking = store.db.prepare('SELECT * FROM docking_state WHERE profile_id = ?').get(me.profile_id) || null;
  const accountAgeDays = me.created_at
    ? (Date.now() - Date.parse(me.created_at)) / 86400000 : Infinity;
  const reopened = !!(docking && docking.first_docking_reopened_at &&
    (!docking.first_docking_dismissed_at ||
      docking.first_docking_reopened_at > docking.first_docking_dismissed_at));
  const dismissed = !!(docking && docking.first_docking_dismissed_at && !reopened);
  const eligible = me.role !== 'admin' && !dismissed &&
    (reopened || (!docking || !docking.welcomed_at) &&
      accountAgeDays <= FIRST_DOCKING_WINDOW_DAYS);
  return {
    show: eligible,
    eligible,
    dismissed,
    reopened,
    displayName: me.display_name,
    quarters: quarters ? {
      id: quarters.id, label: quarters.label, doorStatus: quarters.door_status,
      readyAt: docking && docking.quarters_id === quarters.id ? docking.quarters_ready_at : null
    } : null,
    checklist: {
      profileStarted: !!(profile && (profile.avatar_file || (profile.bio || '').trim())),
      quartersAssigned: !!quarters
    }
  };
}
app.get('/api/first-docking', (req, res) => {
  res.json(firstDockingState(req));
});
app.post('/api/first-docking/dismiss', (req, res) => {
  if (!req.user.profile_id) return res.status(409).json({ error: 'No crew profile is linked to your account.' });
  ensureDockingState(req.user.profile_id);
  const now = new Date().toISOString();
  store.db.prepare(`UPDATE docking_state
    SET first_docking_dismissed_at = ?, updated_at = ? WHERE profile_id = ?`)
    .run(now, now, req.user.profile_id);
  res.json(firstDockingState(req));
});
app.post('/api/first-docking/reopen', (req, res) => {
  if (!req.user.profile_id) return res.status(409).json({ error: 'No crew profile is linked to your account.' });
  ensureDockingState(req.user.profile_id);
  const now = new Date().toISOString();
  store.db.prepare(`UPDATE docking_state
    SET first_docking_reopened_at = ?, updated_at = ? WHERE profile_id = ?`)
    .run(now, now, req.user.profile_id);
  res.json(firstDockingState(req));
});

// --- Quarters assignments + personal quarters pages -----------------------
// Deck 4 senior quarters (6), Deck 5 junior quarters (8), and guest
// quarters (4, added Dec 9, 2026 for visiting officers/guests; G-01/G-02
// on Deck 5, G-03/G-04 moved to Deck 4 on Dec 14, 2026) are seeded as
// assignable rooms. Admins assign/vacate; the occupant (or an
// admin) edits
// the room page and uploads one picture. Door status controls visibility:
// open = crew can view page/picture, knock = crew see occupant + title only,
// private = occupant/admin only beyond the occupied label. Knock First
// (Dec 9, 2026): crew may knock on occupied knock/private quarters with an
// optional note; the occupant approves (24-hour view grant, enforced here
// server-side) or declines (reveals nothing; 24-hour re-knock cooldown).
// Pending knocks expire after 7 days. Reassigning/vacating quarters voids
// its pending knocks and live grants.
const QUARTERS_SEED = [];
for (let i = 1; i <= 6; i++) QUARTERS_SEED.push({ id: 'deck4-q' + i, deck: 4, label: 'Senior Quarters 4-' + String(i).padStart(2, '0'), kind: 'senior' });
for (let i = 1; i <= 8; i++) QUARTERS_SEED.push({ id: 'deck5-q' + i, deck: 5, label: 'Junior Quarters 5-' + String(i).padStart(2, '0'), kind: 'junior' });
for (let i = 1; i <= 2; i++) QUARTERS_SEED.push({ id: 'deck5-g' + i, deck: 5, label: 'Guest Quarters G-' + String(i).padStart(2, '0'), kind: 'guest' });
for (let i = 3; i <= 4; i++) QUARTERS_SEED.push({ id: 'deck4-g' + i, deck: 4, label: 'Guest Quarters G-' + String(i).padStart(2, '0'), kind: 'guest' });
// Dec 14, 2026: guest quarters G-03/G-04 move from Deck 5 to Deck 4.
// Idempotent startup migration, run before seeding so the moved rows are
// renamed in place (occupant, page, picture, knocks, doorstep notes, and
// docking references move with them) instead of fresh vacant rooms being
// seeded alongside the old ones.
store.withTransaction(function () {
  // Renaming a quarters id while knocks/notes reference it needs FK checks
  // deferred to commit, when every reference points at the new id.
  store.db.exec('PRAGMA defer_foreign_keys = ON');
  [['deck5-g3', 'deck4-g3', 'Guest Quarters G-03'],
   ['deck5-g4', 'deck4-g4', 'Guest Quarters G-04']].forEach(function (move) {
    const oldRow = store.db.prepare('SELECT id, profile_id FROM quarters WHERE id = ?').get(move[0]);
    let newRow = store.db.prepare('SELECT id, profile_id FROM quarters WHERE id = ?').get(move[1]);
    if (oldRow && newRow && oldRow.profile_id && !newRow.profile_id) {
      // A vacant Deck 4 row was seeded before this migration existed;
      // retire it so the occupied Deck 5 record can move into its place.
      store.db.prepare('DELETE FROM quarters WHERE id = ?').run(move[1]);
      newRow = null;
    } else if (oldRow && newRow) {
      return; // Both exist and neither is a vacant placeholder; leave as-is.
    }
    if (oldRow && !newRow) {
      store.db.prepare('UPDATE quarters_knocks SET quarters_id = ? WHERE quarters_id = ?').run(move[1], move[0]);
      store.db.prepare('UPDATE doorstep_notes SET quarters_id = ? WHERE quarters_id = ?').run(move[1], move[0]);
      store.db.prepare('UPDATE docking_state SET quarters_id = ?, quarters_label = ? WHERE quarters_id = ?')
        .run(move[1], move[2], move[0]);
      store.db.prepare('UPDATE quarters SET id = ?, deck = 4, label = ?, kind = ?, updated_at = ? WHERE id = ?')
        .run(move[1], move[2], 'guest', new Date().toISOString(), move[0]);
    } else if (newRow) {
      store.db.prepare('UPDATE quarters SET deck = 4, label = ?, kind = ? WHERE id = ?')
        .run(move[2], 'guest', move[1]);
    }
  });
});
QUARTERS_SEED.forEach(function (q) {
  store.db.prepare(`INSERT OR IGNORE INTO quarters
    (id, deck, label, kind, profile_id, title, description, door_status, updated_at)
    VALUES (?, ?, ?, ?, NULL, '', '', 'knock', ?)`)
    .run(q.id, q.deck, q.label, q.kind, new Date().toISOString());
});
function quartersRow(id) {
  return store.db.prepare(`SELECT q.*, p.display_name AS occupant_name, p.position AS occupant_position,
      p.department AS occupant_department, p.status AS occupant_status
    FROM quarters q LEFT JOIN profiles p ON p.id = q.profile_id WHERE q.id = ?`).get(id) || null;
}
function canEditQuarters(req, row) {
  return !!(req.user && row && (req.user.role === 'admin' || (row.profile_id && req.user.profile_id === row.profile_id)));
}
const KNOCK_PENDING_DAYS = 7;
const KNOCK_GRANT_HOURS = 24;
const KNOCK_DECLINE_COOLDOWN_HOURS = 24;
const KNOCK_DAILY_LIMIT = 10;
function expireStaleKnocks() {
  const now = new Date().toISOString();
  // Unanswered knocks expire; an approved grant that has run out closes.
  store.db.prepare(`UPDATE quarters_knocks SET status = 'expired'
    WHERE status = 'pending' AND expires_at <= ?`).run(now);
  store.db.prepare(`UPDATE quarters_knocks SET status = 'expired'
    WHERE status = 'approved' AND grant_expires_at IS NOT NULL AND grant_expires_at <= ?`).run(now);
}
// The viewer's most recent knock on this door (after lazy expiry), or null.
function myLatestKnock(req, row) {
  if (!req.user || !row) return null;
  return store.db.prepare(`SELECT * FROM quarters_knocks
    WHERE quarters_id = ? AND knocker_user_id = ?
    ORDER BY created_at DESC LIMIT 1`).get(row.id, req.user.id) || null;
}
function hasKnockGrant(req, row) {
  if (!req.user || !row || !row.profile_id) return false;
  const grant = store.db.prepare(`SELECT id FROM quarters_knocks
    WHERE quarters_id = ? AND knocker_user_id = ? AND status = 'approved'
      AND occupant_profile_id = ? AND grant_expires_at > ? LIMIT 1`)
    .get(row.id, req.user.id, row.profile_id, new Date().toISOString());
  return !!grant;
}
function knockCooldownUntil(knock) {
  if (!knock || knock.status !== 'declined' || !knock.responded_at) return null;
  const until = Date.parse(knock.responded_at) + KNOCK_DECLINE_COOLDOWN_HOURS * 60 * 60 * 1000;
  return until > Date.now() ? new Date(until).toISOString() : null;
}
function canViewQuartersPage(req, row) {
  return canEditQuarters(req, row) || (row && row.door_status === 'open') || hasKnockGrant(req, row);
}
function knockToApi(knock, quartersLabel) {
  if (!knock) return null;
  return {
    id: knock.id,
    quartersId: knock.quarters_id,
    quartersLabel: quartersLabel || '',
    knockerUsername: knock.knocker_username,
    knockerName: knock.knocker_name,
    note: knock.note,
    status: knock.status,
    createdAt: knock.created_at,
    respondedAt: knock.responded_at,
    expiresAt: knock.expires_at,
    grantExpiresAt: knock.grant_expires_at,
    cooldownUntil: knockCooldownUntil(knock)
  };
}
// Quarters customization allowlists (Dec 11, 2026). Members pick from
// curated options only — no arbitrary CSS, colors, or fonts ever reach
// the page. Shelf items are display text, separate from official awards.
const QUARTERS_LAYOUTS = ['classic', 'gallery', 'study', 'minimal'];
const QUARTERS_ACCENTS = ['brass', 'sage', 'teal', 'sky', 'rose', 'lavender'];
const QUARTERS_FONTS = ['station', 'serif', 'mono', 'rounded'];
function parseQuartersShelf(raw) {
  let items = [];
  try { items = typeof raw === 'string' ? JSON.parse(raw) : raw; } catch (e) { items = []; }
  if (!Array.isArray(items)) return [];
  return items.slice(0, 6).map(function (item) {
    return {
      name: String(item && item.name ? item.name : '').trim().slice(0, 60),
      note: String(item && item.note ? item.note : '').trim().slice(0, 80)
    };
  }).filter(function (item) { return item.name; });
}
function quartersToApi(req, row) {
  const canEdit = canEditQuarters(req, row);
  const canView = canViewQuartersPage(req, row);
  // Private doors reveal nothing beyond "occupied" to crew without access:
  // no occupant name, position, department, status, profile id, or title.
  const revealOccupant = canView || row.door_status !== 'private';
  const mine = myLatestKnock(req, row);
  const cooldownUntil = knockCooldownUntil(mine);
  // Social access is separate from admin edit rights: the CO can knock
  // on a crewmate's door like anyone else (found Dec 9 — admin could not).
  const isMine = !!(req.user && row.profile_id && req.user.profile_id === row.profile_id);
  const canKnock = !!(req.user && row.profile_id && !isMine &&
    row.door_status !== 'open' &&
    !(mine && mine.status === 'pending') && !cooldownUntil);
  let pendingKnockCount = 0;
  let unreadDoorstepCount = 0;
  if (req.user && row.profile_id && req.user.profile_id === row.profile_id) {
    pendingKnockCount = store.db.prepare(`SELECT COUNT(*) AS n FROM quarters_knocks
      WHERE quarters_id = ? AND occupant_profile_id = ? AND status = 'pending'`)
      .get(row.id, row.profile_id).n;
    unreadDoorstepCount = store.db.prepare(`SELECT COUNT(*) AS n FROM doorstep_notes
      WHERE quarters_id = ? AND occupant_profile_id = ? AND read_at IS NULL AND removed_at IS NULL`)
      .get(row.id, row.profile_id).n;
  }
  return {
    id: row.id, deck: row.deck, label: row.label, kind: row.kind,
    profileId: revealOccupant ? (row.profile_id || null) : null,
    occupantName: revealOccupant ? (row.occupant_name || '') : '',
    occupantPosition: revealOccupant ? (row.occupant_position || '') : '',
    occupantDepartment: revealOccupant ? (row.occupant_department || '') : '',
    occupantStatus: revealOccupant ? (row.occupant_status || '') : '',
    occupied: !!row.profile_id,
    doorStatus: row.door_status,
    title: canView || row.door_status === 'knock' ? row.title : '',
    description: canView ? row.description : '',
    hasImage: !!(row.image_file && canView),
    imageUrl: row.image_file && canView ? '/api/quarters/' + encodeURIComponent(row.id) + '/image' : '',
    layout: canView && QUARTERS_LAYOUTS.includes(row.layout) ? row.layout : 'classic',
    accent: canView && QUARTERS_ACCENTS.includes(row.accent) ? row.accent : 'brass',
    font: canView && QUARTERS_FONTS.includes(row.font) ? row.font : 'station',
    shelf: canView ? parseQuartersShelf(row.shelf) : [],
    canEdit, canView, canKnock, isMine,
    myKnock: knockToApi(mine, row.label),
    pendingKnockCount,
    unreadDoorstepCount,
    decor: (canView && row.profile_id) ? (function () {
      const occupantUser = store.db.prepare('SELECT id FROM users WHERE profile_id = ? AND active = 1').get(row.profile_id);
      if (!occupantUser) return [];
      const items = ownedItems(occupantUser.id);
      return Object.keys(items).filter(function (id) { return id.indexOf('decor-') === 0; })
        .map(function (id) { return itemDisplayName(id, null); });
    })() : []
  };
}
app.get('/api/quarters', (req, res) => {
  expireStaleKnocks();
  const rows = store.db.prepare(`SELECT q.*, p.display_name AS occupant_name, p.position AS occupant_position,
      p.department AS occupant_department, p.status AS occupant_status
    FROM quarters q LEFT JOIN profiles p ON p.id = q.profile_id
    ORDER BY q.deck ASC, q.id ASC`).all();
  res.json(rows.map(function (row) { return quartersToApi(req, row); }));
});

// --- The Armory (moderation) -------------------------------------------------
// Mute (no posting to shared surfaces: forum, station log, shared
// reminders, peer thread, calendar create/edit/RSVP, DMs, knocks,
// doorstep notes, gifts; personal log and own quarters stay editable),
// brig (timed suspension), ban hammer
// (disable), release, and a permanent action log. Administrators only;
// nobody can armory themselves or the last administrator.
function muteGuard(req, res) {
  const row = store.db.prepare('SELECT muted_until FROM users WHERE id = ?').get(req.user.id);
  if (row && row.muted_until && row.muted_until > new Date().toISOString()) {
    res.status(403).json({ error: 'You are muted until ' + new Date(row.muted_until).toLocaleString() + '. The brig log has the details; talk to an administrator.' });
    return true;
  }
  return false;
}
function logModAction(req, target, action, reason, untilAt) {
  store.db.prepare(`INSERT INTO mod_actions
    (id, actor_user_id, actor_name, target_user_id, target_name, action, reason, until_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(crypto.randomUUID(), req.user.id, req.user.display_name, target.id,
      target.display_name, action, reason || '', untilAt || null, new Date().toISOString());
}
app.get('/api/admin/armory', auth.requireAdmin, (req, res) => {
  const now = new Date().toISOString();
  const crew = store.db.prepare(`SELECT id, username, display_name, role, active, muted_until, brig_until
    FROM users ORDER BY display_name COLLATE NOCASE ASC`).all().map(function (u) {
    return {
      id: u.id, username: u.username, displayName: u.display_name, role: u.role,
      active: !!u.active,
      mutedUntil: u.muted_until && u.muted_until > now ? u.muted_until : null,
      brigUntil: u.brig_until && u.brig_until > now ? u.brig_until : null,
      isSelf: u.id === req.user.id
    };
  });
  const log = store.db.prepare('SELECT * FROM mod_actions ORDER BY created_at DESC LIMIT 50').all()
    .map(function (a) {
      return { id: a.id, actorName: a.actor_name, targetName: a.target_name,
        action: a.action, reason: a.reason, untilAt: a.until_at, createdAt: a.created_at };
    });
  res.json({ crew, log });
});
app.post('/api/admin/armory/:userId/:action', auth.requireAdmin, (req, res) => {
  const target = store.db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.userId);
  if (!target) return res.status(404).json({ error: 'Crew member not found.' });
  if (target.id === req.user.id) return res.status(409).json({ error: 'You cannot use the Armory on yourself, Captain.' });
  const action = req.params.action;
  const reason = String(req.body && req.body.reason || '').trim().slice(0, 300);
  const hours = Math.min(24 * 30, Math.max(1, Number(req.body && req.body.hours) || 24));
  const until = new Date(Date.now() + hours * 3600 * 1000).toISOString();
  const activeAdmins = store.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND active = 1").get().n;
  if ((action === 'brig' || action === 'ban' || action === 'phaser') && target.role === 'admin' && target.active && activeAdmins <= 1) {
    return res.status(409).json({ error: 'The last active administrator cannot be brigged or banned.' });
  }
  if (action === 'mute') {
    store.db.prepare('UPDATE users SET muted_until = ? WHERE id = ?').run(until, target.id);
    logModAction(req, target, 'mute', reason, until);
  } else if (action === 'unmute') {
    store.db.prepare('UPDATE users SET muted_until = NULL WHERE id = ?').run(target.id);
    logModAction(req, target, 'unmute', reason, null);
  } else if (action === 'brig') {
    store.db.prepare('UPDATE users SET active = 0, brig_until = ?, session_version = session_version + 1 WHERE id = ?')
      .run(until, target.id);
    logModAction(req, target, 'brig', reason, until);
  } else if (action === 'release') {
    store.db.prepare('UPDATE users SET active = 1, brig_until = NULL, muted_until = NULL WHERE id = ?').run(target.id);
    logModAction(req, target, 'release', reason, null);
  } else if (action === 'ban') {
    store.db.prepare('UPDATE users SET active = 0, brig_until = NULL, session_version = session_version + 1 WHERE id = ?')
      .run(target.id);
    logModAction(req, target, 'ban hammer', reason, null);
  } else if (action === 'phaser') {
    const setting = String(req.body && req.body.setting || 'stun');
    const weapon = String(req.body && req.body.weapon || 'type2');
    if (!['type1', 'type2', 'type3'].includes(weapon)) {
      return res.status(400).json({ error: 'Unknown phaser type.' });
    }
    if (weapon === 'type1' && setting !== 'stun') {
      return res.status(400).json({ error: 'A Type-1 cricket phaser only stuns, Captain.' });
    }
    if (weapon === 'type3' && setting !== 'vaporize') {
      return res.status(400).json({ error: 'A Type-3 phaser rifle is not a stun weapon.' });
    }
    const weaponName = { type1: 'Type-1 phaser', type2: 'Type-2 phaser', type3: 'Type-3 phaser rifle' }[weapon];
    if (setting === 'stun') {
      const stunUntil = new Date(Date.now() + 3600 * 1000).toISOString();
      store.db.prepare('UPDATE users SET muted_until = ? WHERE id = ?').run(stunUntil, target.id);
      logModAction(req, target, weaponName + ' (stun)', reason || 'Stunned. They will wake up with a headache.', stunUntil);
    } else if (setting === 'heavy') {
      const brigUntil = new Date(Date.now() + 4 * 3600 * 1000).toISOString();
      store.db.prepare('UPDATE users SET active = 0, brig_until = ?, session_version = session_version + 1 WHERE id = ?')
        .run(brigUntil, target.id);
      logModAction(req, target, weaponName + ' (heavy stun)', reason || 'Heavy stun. Brig until they wake.', brigUntil);
    } else if (setting === 'vaporize') {
      store.db.prepare('UPDATE users SET active = 0, brig_until = NULL, session_version = session_version + 1 WHERE id = ?')
        .run(target.id);
      logModAction(req, target, weaponName + ' (vaporize)', reason || 'Vaporized. Account disabled until released.', null);
    } else {
      return res.status(400).json({ error: 'Unknown phaser setting.' });
    }
  } else if (action === 'warn') {
    if (!reason) return res.status(400).json({ error: 'A warning needs a reason on the record.' });
    logModAction(req, target, 'warning', reason, null);
  } else {
    return res.status(404).json({ error: 'Unknown Armory action.' });
  }
  res.status(201).json({ ok: true, action });
});

// --- Knock First ------------------------------------------------------------
// POST /api/quarters/:id/knock  { note? }  — knock on an occupied door.
// GET  /api/knocks              — { incoming: pending at my door,
//                                   outgoing: my recent knocks }
// POST /api/knocks/:id/approve  — occupant (or admin) opens the door 24h.
// POST /api/knocks/:id/decline  — occupant (or admin) declines; no access,
//                                   24-hour cooldown before re-knocking.
// All routes sit behind the login guard; req.user is always present here.
app.post('/api/quarters/:id/knock', (req, res) => {
  if (muteGuard(req, res)) return;
  expireStaleKnocks();
  const row = quartersRow(req.params.id);
  if (!row) return res.status(404).json({ error: 'Quarters not found.' });
  if (!row.profile_id) return res.status(409).json({ error: 'These quarters are vacant — nobody to knock for.' });
  if (req.user.profile_id && req.user.profile_id === row.profile_id) {
    return res.status(409).json({ error: 'These are your own quarters.' });
  }
  if (row.door_status === 'open') {
    return res.status(409).json({ error: 'That door is already open to visitors.' });
  }
  if (canViewQuartersPage(req, row) && req.user.role !== 'admin' && hasKnockGrant(req, row)) {
    return res.status(409).json({ error: 'The door is already open for you.' });
  }
  const rawNote = req.body && typeof req.body.note === 'string' ? req.body.note : '';
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(rawNote)) {
    return res.status(400).json({ error: 'Knock note contains unsupported characters.' });
  }
  const note = rawNote.trim().slice(0, 200);
  const mine = myLatestKnock(req, row);
  if (mine && mine.status === 'pending') {
    return res.status(409).json({ error: 'You have already knocked — still waiting for an answer.', knock: knockToApi(mine, row.label) });
  }
  const cooldownUntil = knockCooldownUntil(mine);
  if (cooldownUntil) {
    return res.status(429).json({ error: 'No answer last time. You can knock again after ' +
      new Date(cooldownUntil).toLocaleString('en-US') + '.', cooldownUntil });
  }
  const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const recent = store.db.prepare(`SELECT COUNT(*) AS n FROM quarters_knocks
    WHERE knocker_user_id = ? AND created_at > ?`).get(req.user.id, dayAgo).n;
  if (recent >= KNOCK_DAILY_LIMIT) {
    return res.status(429).json({ error: 'That is enough knocking for one day. Try again tomorrow.' });
  }
  const now = new Date();
  const knock = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 10),
    quarters_id: row.id,
    occupant_profile_id: row.profile_id,
    knocker_user_id: req.user.id,
    knocker_username: req.user.username,
    knocker_name: req.user.display_name,
    note,
    status: 'pending',
    created_at: now.toISOString(),
    responded_at: null,
    expires_at: new Date(now.getTime() + KNOCK_PENDING_DAYS * 24 * 60 * 60 * 1000).toISOString(),
    grant_expires_at: null
  };
  try {
    store.db.prepare(`INSERT INTO quarters_knocks
      (id, quarters_id, occupant_profile_id, knocker_user_id, knocker_username,
       knocker_name, note, status, created_at, responded_at, expires_at, grant_expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(knock.id, knock.quarters_id, knock.occupant_profile_id, knock.knocker_user_id,
        knock.knocker_username, knock.knocker_name, knock.note, knock.status,
        knock.created_at, knock.responded_at, knock.expires_at, knock.grant_expires_at);
  } catch (e) {
    // Partial unique index: one pending knock per crew member per door.
    return res.status(409).json({ error: 'You have already knocked — still waiting for an answer.' });
  }
  res.status(201).json({ knock: knockToApi(knock, row.label), quarters: quartersToApi(req, row) });
});
app.get('/api/knocks', (req, res) => {
  expireStaleKnocks();
  const incoming = req.user.profile_id ? store.db.prepare(`SELECT k.*, q.label AS quarters_label
      FROM quarters_knocks k JOIN quarters q ON q.id = k.quarters_id
      WHERE k.occupant_profile_id = ? AND q.profile_id = k.occupant_profile_id
        AND k.status = 'pending' ORDER BY k.created_at ASC`).all(req.user.profile_id) : [];
  const outgoing = store.db.prepare(`SELECT k.*, q.label AS quarters_label
      FROM quarters_knocks k JOIN quarters q ON q.id = k.quarters_id
      WHERE k.knocker_user_id = ? ORDER BY k.created_at DESC LIMIT 20`).all(req.user.id);
  res.json({
    incoming: incoming.map(function (k) { return knockToApi(k, k.quarters_label); }),
    outgoing: outgoing.map(function (k) { return knockToApi(k, k.quarters_label); })
  });
});
function respondToKnock(req, res, decision) {
  expireStaleKnocks();
  const knock = store.db.prepare('SELECT * FROM quarters_knocks WHERE id = ?').get(req.params.id) || null;
  if (!knock) return res.status(404).json({ error: 'Knock not found.' });
  const row = quartersRow(knock.quarters_id);
  const isOccupant = !!(req.user.profile_id && row && row.profile_id === req.user.profile_id &&
    knock.occupant_profile_id === req.user.profile_id);
  if (!isOccupant && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the occupant (or an administrator) can answer this door.' });
  }
  if (!row || row.profile_id !== knock.occupant_profile_id) {
    store.db.prepare(`UPDATE quarters_knocks SET status = 'expired'
      WHERE id = ? AND status = 'pending'`).run(knock.id);
    return res.status(409).json({ error: 'These quarters have changed occupants; the knock has expired.' });
  }
  if (knock.status !== 'pending') {
    return res.status(409).json({ error: 'This knock has already been answered or has expired.', knock: knockToApi(knock, row.label) });
  }
  const now = new Date();
  if (decision === 'approved') {
    const grantExpires = new Date(now.getTime() + KNOCK_GRANT_HOURS * 60 * 60 * 1000).toISOString();
    store.db.prepare(`UPDATE quarters_knocks SET status = 'approved', responded_at = ?,
      grant_expires_at = ? WHERE id = ?`).run(now.toISOString(), grantExpires, knock.id);
  } else {
    store.db.prepare(`UPDATE quarters_knocks SET status = 'declined', responded_at = ?,
      grant_expires_at = NULL WHERE id = ?`).run(now.toISOString(), knock.id);
  }
  const fresh = store.db.prepare('SELECT * FROM quarters_knocks WHERE id = ?').get(knock.id);
  res.json({ knock: knockToApi(fresh, row.label) });
}
app.post('/api/knocks/:id/approve', (req, res) => respondToKnock(req, res, 'approved'));
app.post('/api/knocks/:id/decline', (req, res) => respondToKnock(req, res, 'declined'));

// --- Doorstep notes ----------------------------------------------------------
// Leave a short note at occupied quarters for the occupant to find later.
// Works on open, knock, and private doors: the note goes to the occupant,
// and leaving one reveals nothing about a private occupant to the author.
// Only the occupant marks notes read; only the author or occupant can remove
// one. Admins get no window into other crew members' doorstep notes — the
// list endpoint only ever returns notes addressed to, or written by, the
// signed-in user. Reassigning quarters retires the old occupant's notes.
const DOORSTEP_MAX_CHARS = 500;
const DOORSTEP_DAILY_LIMIT = 10;
function doorstepToApi(note, quartersLabel) {
  if (!note) return null;
  return {
    id: note.id,
    quartersId: note.quarters_id,
    quartersLabel: quartersLabel || '',
    authorUsername: note.author_username,
    authorName: note.author_name,
    body: note.body,
    createdAt: note.created_at,
    readAt: note.read_at
  };
}
app.post('/api/quarters/:id/doorstep', (req, res) => {
  if (muteGuard(req, res)) return;
  const row = quartersRow(req.params.id);
  if (!row) return res.status(404).json({ error: 'Quarters not found.' });
  if (!row.profile_id) return res.status(409).json({ error: 'These quarters are vacant — nobody to leave a note for.' });
  if (req.user.profile_id && req.user.profile_id === row.profile_id) {
    return res.status(409).json({ error: 'These are your own quarters.' });
  }
  const rawBody = req.body && typeof req.body.body === 'string' ? req.body.body : '';
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(rawBody)) {
    return res.status(400).json({ error: 'Doorstep note contains unsupported characters.' });
  }
  const body = rawBody.trim().slice(0, DOORSTEP_MAX_CHARS);
  if (!body) return res.status(400).json({ error: 'Write a note first.' });
  const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const recent = store.db.prepare(`SELECT COUNT(*) AS n FROM doorstep_notes
    WHERE author_user_id = ? AND created_at > ?`).get(req.user.id, dayAgo).n;
  if (recent >= DOORSTEP_DAILY_LIMIT) {
    return res.status(429).json({ error: 'That is enough doorstep notes for one day. Try again tomorrow.' });
  }
  const hourAgo = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const duplicate = store.db.prepare(`SELECT id FROM doorstep_notes
    WHERE quarters_id = ? AND author_user_id = ? AND body = ? AND created_at > ? AND removed_at IS NULL LIMIT 1`)
    .get(row.id, req.user.id, body, hourAgo);
  if (duplicate) return res.status(409).json({ error: 'That note is already on the doorstep.' });
  const note = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 10),
    quarters_id: row.id,
    occupant_profile_id: row.profile_id,
    author_user_id: req.user.id,
    author_username: req.user.username,
    author_name: req.user.display_name,
    body,
    created_at: new Date().toISOString(),
    read_at: null,
    removed_at: null
  };
  store.db.prepare(`INSERT INTO doorstep_notes
    (id, quarters_id, occupant_profile_id, author_user_id, author_username,
     author_name, body, created_at, read_at, removed_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(note.id, note.quarters_id, note.occupant_profile_id, note.author_user_id,
      note.author_username, note.author_name, note.body, note.created_at,
      note.read_at, note.removed_at);
  res.status(201).json({ note: doorstepToApi(note, row.label) });
});
app.get('/api/doorstep', (req, res) => {
  const incoming = req.user.profile_id ? store.db.prepare(`SELECT n.*, q.label AS quarters_label
      FROM doorstep_notes n JOIN quarters q ON q.id = n.quarters_id
      WHERE n.occupant_profile_id = ? AND q.profile_id = n.occupant_profile_id
        AND n.removed_at IS NULL ORDER BY n.created_at DESC LIMIT 50`).all(req.user.profile_id) : [];
  const outgoing = store.db.prepare(`SELECT n.*, q.label AS quarters_label
      FROM doorstep_notes n JOIN quarters q ON q.id = n.quarters_id
      WHERE n.author_user_id = ? AND n.removed_at IS NULL
      ORDER BY n.created_at DESC LIMIT 50`).all(req.user.id);
  res.json({
    incoming: incoming.map(function (n) { return doorstepToApi(n, n.quarters_label); }),
    outgoing: outgoing.map(function (n) { return doorstepToApi(n, n.quarters_label); }),
    unread: incoming.filter(function (n) { return !n.read_at; }).length
  });
});
function doorstepNote(id) {
  return store.db.prepare('SELECT * FROM doorstep_notes WHERE id = ? AND removed_at IS NULL').get(id) || null;
}
app.post('/api/doorstep/:id/read', (req, res) => {
  const note = doorstepNote(req.params.id);
  if (!note) return res.status(404).json({ error: 'Doorstep note not found.' });
  const row = quartersRow(note.quarters_id);
  const isOccupant = !!(req.user.profile_id && row && row.profile_id === req.user.profile_id &&
    note.occupant_profile_id === req.user.profile_id);
  if (!isOccupant) {
    return res.status(403).json({ error: 'Only the occupant can mark this note read.' });
  }
  if (!note.read_at) {
    store.db.prepare('UPDATE doorstep_notes SET read_at = ? WHERE id = ?')
      .run(new Date().toISOString(), note.id);
  }
  const fresh = doorstepNote(note.id);
  res.json({ note: doorstepToApi(fresh, row ? row.label : '') });
});
app.delete('/api/doorstep/:id', (req, res) => {
  const note = doorstepNote(req.params.id);
  if (!note) return res.status(404).json({ error: 'Doorstep note not found.' });
  const isAuthor = note.author_user_id === req.user.id;
  const isOccupant = !!(req.user.profile_id && note.occupant_profile_id === req.user.profile_id);
  if (!isAuthor && !isOccupant) {
    return res.status(403).json({ error: 'Only the author or the occupant can remove this note.' });
  }
  store.db.prepare('UPDATE doorstep_notes SET removed_at = ? WHERE id = ?')
    .run(new Date().toISOString(), note.id);
  res.json({ ok: true });
});
app.patch('/api/quarters/:id', (req, res) => {
  const row = quartersRow(req.params.id);
  if (!row) return res.status(404).json({ error: 'Quarters not found.' });
  if (!canEditQuarters(req, row)) return res.status(403).json({ error: 'Only the occupant or an administrator can edit these quarters.' });
  const title = typeof req.body.title === 'string' ? req.body.title.trim().slice(0, 100) : row.title;
  const description = typeof req.body.description === 'string' ? req.body.description.trim().slice(0, 2000) : row.description;
  const doorStatus = ['open', 'knock', 'private'].includes(req.body.doorStatus) ? req.body.doorStatus : row.door_status;
  const layout = QUARTERS_LAYOUTS.includes(req.body.layout) ? req.body.layout : (row.layout || 'classic');
  const accent = QUARTERS_ACCENTS.includes(req.body.accent) ? req.body.accent : (row.accent || 'brass');
  const font = QUARTERS_FONTS.includes(req.body.font) ? req.body.font : (row.font || 'station');
  const shelf = Array.isArray(req.body.shelf) ? JSON.stringify(parseQuartersShelf(req.body.shelf)) : (row.shelf || '[]');
  store.db.prepare('UPDATE quarters SET title = ?, description = ?, door_status = ?, layout = ?, accent = ?, font = ?, shelf = ?, updated_at = ? WHERE id = ?')
    .run(title, description, doorStatus, layout, accent, font, shelf, new Date().toISOString(), row.id);
  res.json(quartersToApi(req, quartersRow(row.id)));
});
app.post('/api/admin/quarters/:id/assign', auth.requireAdmin, (req, res) => {
  const row = quartersRow(req.params.id);
  if (!row) return res.status(404).json({ error: 'Quarters not found.' });
  const profileId = req.body && req.body.profileId ? String(req.body.profileId) : null;
  if (profileId) {
    const profile = store.db.prepare('SELECT id FROM profiles WHERE id = ?').get(profileId);
    if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
    const existing = store.db.prepare('SELECT id, label FROM quarters WHERE profile_id = ? AND id <> ?').get(profileId, row.id);
    if (existing) return res.status(409).json({ error: 'That crew member already has ' + existing.label + '. Vacate it first.' });
  }
  store.db.prepare('UPDATE quarters SET profile_id = ?, updated_at = ? WHERE id = ?')
    .run(profileId, new Date().toISOString(), row.id);
  if ((row.profile_id || null) !== profileId) {
    // A new (or no) occupant: pending knocks and live grants belonged to
    // the previous occupant's door and are void.
    store.db.prepare(`UPDATE quarters_knocks SET status = 'expired'
      WHERE quarters_id = ? AND status IN ('pending', 'approved')`).run(row.id);
    store.db.prepare(`UPDATE doorstep_notes SET removed_at = ?
      WHERE quarters_id = ? AND removed_at IS NULL`).run(new Date().toISOString(), row.id);
    // Front Door: record quarters-ready so the occupant's digest and
    // First Docking panel can carry the news. Vacating clears the old
    // occupant's ready stamp for this room.
    const assignNow = new Date().toISOString();
    if (row.profile_id) {
      ensureDockingState(row.profile_id);
      store.db.prepare(`UPDATE docking_state
        SET quarters_ready_at = NULL, quarters_id = NULL, quarters_label = '',
            updated_at = ?
        WHERE profile_id = ? AND quarters_id = ?`).run(assignNow, row.profile_id, row.id);
    }
    if (profileId) {
      ensureDockingState(profileId);
      store.db.prepare(`UPDATE docking_state
        SET quarters_ready_at = ?, quarters_id = ?, quarters_label = ?,
            updated_at = ?
        WHERE profile_id = ?`).run(assignNow, row.id, row.label, assignNow, profileId);
    }
  }
  res.json(quartersToApi(req, quartersRow(row.id)));
});
const QUARTERS_IMAGE_TYPES = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif' };
// Uploads must actually be the image type they declare (Dec 15, 2026
// review): check the decoded bytes' magic signature, not just the
// data-URL label, so a renamed non-image cannot be stored and served
// back under an image Content-Type.
function imageSignatureMatches(type, buffer) {
  if (!buffer || buffer.length < 12) return false;
  if (type === 'image/png') {
    return buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47 &&
      buffer[4] === 0x0d && buffer[5] === 0x0a && buffer[6] === 0x1a && buffer[7] === 0x0a;
  }
  if (type === 'image/jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  if (type === 'image/gif') {
    const head = buffer.toString('ascii', 0, 6);
    return head === 'GIF87a' || head === 'GIF89a';
  }
  if (type === 'image/webp') {
    return buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP';
  }
  return false;
}
// Served uploaded images get a sandbox CSP + inline disposition so that
// even a polyglot file that slipped past the signature check cannot run
// script in the station origin when opened directly.
function sendUploadedImage(res, filePath, storedType) {
  const type = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(storedType) ? storedType : null;
  if (!type) return res.status(404).json({ error: 'Image not found.' });
  res.setHeader('Content-Type', type);
  res.setHeader('Content-Disposition', 'inline');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'private, max-age=60');
  return res.sendFile(filePath);
}
app.post('/api/quarters/:id/image', (req, res) => {
  const row = quartersRow(req.params.id);
  if (!row) return res.status(404).json({ error: 'Quarters not found.' });
  if (!canEditQuarters(req, row)) return res.status(403).json({ error: 'Only the occupant or an administrator can change the quarters picture.' });
  const dataUrl = req.body && typeof req.body.dataUrl === 'string' ? req.body.dataUrl : '';
  const match = dataUrl.match(/^data:(image\/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) return res.status(400).json({ error: 'Choose a PNG, JPEG, WebP, or GIF image.' });
  const buffer = Buffer.from(match[2], 'base64');
  if (!buffer.length || buffer.length > 2 * 1024 * 1024) {
    return res.status(413).json({ error: 'Quarters picture must be 2 MB or smaller.' });
  }
  if (!imageSignatureMatches(match[1], buffer)) {
    return res.status(400).json({ error: 'That file does not look like the image type it claims to be.' });
  }
  const ext = QUARTERS_IMAGE_TYPES[match[1]];
  const dir = path.join(DATA_DIR, 'uploads', 'quarters');
  fs.mkdirSync(dir, { recursive: true });
  const file = row.id + '.' + ext;
  fs.writeFileSync(path.join(dir, file), buffer);
  if (row.image_file && row.image_file !== file) {
    try { fs.unlinkSync(path.join(dir, row.image_file)); } catch (e) {}
  }
  store.db.prepare('UPDATE quarters SET image_file = ?, image_type = ?, updated_at = ? WHERE id = ?')
    .run(file, match[1], new Date().toISOString(), row.id);
  res.json(quartersToApi(req, quartersRow(row.id)));
});
app.get('/api/quarters/:id/image', (req, res) => {
  expireStaleKnocks();
  const row = quartersRow(req.params.id);
  if (!row || !row.image_file) return res.status(404).json({ error: 'No quarters picture.' });
  if (!canViewQuartersPage(req, row)) return res.status(403).json({ error: 'These quarters are not open to visitors.' });
  const filePath = path.join(DATA_DIR, 'uploads', 'quarters', path.basename(row.image_file));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Quarters picture file is missing.' });
  return sendUploadedImage(res, filePath, row.image_type);
});

// --- Crew avatars -----------------------------------------------------------
// Optional uploaded picture per crew profile (Dec 9, 2026). Initials stay
// the default/fallback. Owner or administrator sets/removes; signed-in crew
// can view. Same image rules as quarters pictures: PNG/JPEG/WebP/GIF, 2 MB.
const AVATAR_IMAGE_TYPES = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif' };
function avatarProfileRow(id) {
  return store.db.prepare('SELECT * FROM profiles WHERE id = ?').get(id) || null;
}
function canEditAvatar(req, profile) {
  return !!(req.user && (req.user.role === 'admin' || req.user.profile_id === profile.id));
}
function avatarUrlFor(profile) {
  return profile.avatar_file
    ? '/api/avatar/' + encodeURIComponent(profile.id) + '?v=' + (Date.parse(profile.updated_at) || 0)
    : '';
}
app.post('/api/profiles/:id/avatar', (req, res) => {
  const profile = avatarProfileRow(req.params.id);
  if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
  if (!canEditAvatar(req, profile)) return res.status(403).json({ error: 'You can change only your own avatar.' });
  const dataUrl = req.body && typeof req.body.dataUrl === 'string' ? req.body.dataUrl : '';
  const match = dataUrl.match(/^data:(image\/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) return res.status(400).json({ error: 'Choose a PNG, JPEG, WebP, or GIF image.' });
  const buffer = Buffer.from(match[2], 'base64');
  if (!buffer.length || buffer.length > 2 * 1024 * 1024) {
    return res.status(413).json({ error: 'Avatar must be 2 MB or smaller.' });
  }
  if (!imageSignatureMatches(match[1], buffer)) {
    return res.status(400).json({ error: 'That file does not look like the image type it claims to be.' });
  }
  const ext = AVATAR_IMAGE_TYPES[match[1]];
  const dir = path.join(DATA_DIR, 'uploads', 'avatars');
  fs.mkdirSync(dir, { recursive: true });
  const file = profile.id + '.' + ext;
  fs.writeFileSync(path.join(dir, file), buffer);
  if (profile.avatar_file && profile.avatar_file !== file) {
    try { fs.unlinkSync(path.join(dir, path.basename(profile.avatar_file))); } catch (e) {}
  }
  store.db.prepare('UPDATE profiles SET avatar_file = ?, avatar_type = ?, updated_at = ? WHERE id = ?')
    .run(file, match[1], new Date().toISOString(), profile.id);
  res.json({ ok: true, avatarUrl: avatarUrlFor(avatarProfileRow(profile.id)) });
});
app.delete('/api/profiles/:id/avatar', (req, res) => {
  const profile = avatarProfileRow(req.params.id);
  if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
  if (!canEditAvatar(req, profile)) return res.status(403).json({ error: 'You can change only your own avatar.' });
  if (profile.avatar_file) {
    try { fs.unlinkSync(path.join(DATA_DIR, 'uploads', 'avatars', path.basename(profile.avatar_file))); } catch (e) {}
  }
  store.db.prepare('UPDATE profiles SET avatar_file = NULL, avatar_type = NULL, updated_at = ? WHERE id = ?')
    .run(new Date().toISOString(), profile.id);
  res.json({ ok: true, avatarUrl: '' });
});
app.get('/api/avatar/:profileId', (req, res) => {
  const profile = avatarProfileRow(req.params.profileId);
  if (!profile || !profile.avatar_file) return res.status(404).json({ error: 'No avatar.' });
  const filePath = path.join(DATA_DIR, 'uploads', 'avatars', path.basename(profile.avatar_file));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: 'Avatar file is missing.' });
  return sendUploadedImage(res, filePath, profile.avatar_type);
});

// --- Manual badges ----------------------------------------------------------
// Identity only, never permissions (Dec 9, 2026). Every badge is assigned
// by an administrator by hand; nothing is automatic and members cannot
// grant or remove badges. Every badge is deletable, seeded core badges
// included — a new commander may take the system a new direction — and
// deleting unassigns it everywhere. Seeding is one-time (db.js), so a
// deleted badge never resurrects on restart.
const BADGE_PALETTE = ['#c9a86a', '#e8c877', '#7fa3bd', '#b08cc4', '#8fc4a8', '#d89a7f', '#c47f8f', '#8fa8d8', '#a8c47f', '#d8c47f'];
function badgeToApi(row) {
  return { id: row.id, key: row.key, name: row.name, symbol: row.symbol || '', color: row.color, style: row.style, kind: row.kind, sortOrder: row.sort_order };
}
function badgesForProfile(profileId) {
  return store.db.prepare(`SELECT b.* FROM profile_badges pb JOIN badges b ON b.id = pb.badge_id
    WHERE pb.profile_id = ? ORDER BY b.sort_order ASC, b.name COLLATE NOCASE ASC`).all(profileId).map(badgeToApi);
}
function badgeCatalog() {
  return store.db.prepare('SELECT * FROM badges ORDER BY sort_order ASC, name COLLATE NOCASE ASC').all().map(badgeToApi);
}
app.get('/api/badges', (req, res) => {
  res.json({ badges: badgeCatalog() });
});
const BADGE_KINDS = ['core', 'community', 'honor', 'role'];
const BADGE_STYLES = ['solid', 'outline'];
app.post('/api/admin/badges', auth.requireAdmin, (req, res) => {
  const name = req.body && typeof req.body.name === 'string' ? req.body.name.trim().slice(0, 40) : '';
  const color = req.body && BADGE_PALETTE.includes(req.body.color) ? req.body.color : '#b08cc4';
  const kind = req.body && BADGE_KINDS.includes(req.body.kind) ? req.body.kind : 'community';
  const style = req.body && BADGE_STYLES.includes(req.body.style) ? req.body.style : 'outline';
  const symbol = req.body && typeof req.body.symbol === 'string' ? req.body.symbol.trim().slice(0, 2) : '';
  if (!name) return res.status(400).json({ error: 'Give the badge a name.' });
  const baseKey = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'badge';
  let key = baseKey, n = 2;
  while (store.db.prepare('SELECT id FROM badges WHERE key = ?').get(key)) { key = baseKey + '-' + n; n += 1; }
  const id = 'badge-' + key;
  const maxSort = store.db.prepare('SELECT COALESCE(MAX(sort_order), 0) AS m FROM badges').get().m;
  store.db.prepare(`INSERT INTO badges (id, key, name, symbol, color, style, kind, sort_order, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, key, name, symbol, color, style, kind, maxSort + 1, new Date().toISOString());
  res.status(201).json({ ok: true, badge: badgeToApi(store.db.prepare('SELECT * FROM badges WHERE id = ?').get(id)), badges: badgeCatalog() });
});
app.delete('/api/admin/badges/:id', auth.requireAdmin, (req, res) => {
  const badge = store.db.prepare('SELECT * FROM badges WHERE id = ?').get(req.params.id);
  if (!badge) return res.status(404).json({ error: 'Badge not found.' });
  store.db.prepare('DELETE FROM profile_badges WHERE badge_id = ?').run(badge.id);
  store.db.prepare('DELETE FROM badge_grants WHERE badge_id = ?').run(badge.id);
  store.db.prepare('DELETE FROM badges WHERE id = ?').run(badge.id);
  res.json({ ok: true, badges: badgeCatalog() });
});
app.put('/api/admin/profiles/:id/badges', auth.requireAdmin, (req, res) => {
  const profile = avatarProfileRow(req.params.id);
  if (!profile) return res.status(404).json({ error: 'Crew profile not found.' });
  const wanted = Array.isArray(req.body && req.body.badgeIds) ? [...new Set(req.body.badgeIds.filter(function (x) { return typeof x === 'string'; }))] : null;
  if (!wanted) return res.status(400).json({ error: 'Send badgeIds as a list.' });
  const catalog = {};
  badgeCatalog().forEach(function (b) { catalog[b.id] = b; });
  for (const id of wanted) {
    if (!catalog[id]) return res.status(400).json({ error: 'Unknown badge: ' + id });
  }
  const current = badgesForProfile(profile.id).map(function (b) { return b.id; });
  const now = new Date().toISOString();
  wanted.forEach(function (id) {
    if (current.includes(id)) return;
    store.db.prepare('INSERT OR IGNORE INTO profile_badges (profile_id, badge_id, granted_by, granted_at) VALUES (?, ?, ?, ?)')
      .run(profile.id, id, req.user.id, now);
    store.db.prepare(`INSERT INTO badge_grants (id, profile_id, profile_name, badge_id, badge_key, badge_name, granted_by, granted_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run('grant-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 10),
        profile.id, profile.display_name, id, catalog[id].key, catalog[id].name, req.user.id, now);
  });
  current.forEach(function (id) {
    if (!wanted.includes(id)) {
      store.db.prepare('DELETE FROM profile_badges WHERE profile_id = ? AND badge_id = ?').run(profile.id, id);
    }
  });
  res.json({ ok: true, badges: badgesForProfile(profile.id) });
});

// --- Discussion forum ------------------------------------------------------
// Async boards/threads/replies for the founding crew. Members post and edit
// their own posts; admins pin/lock/moderate and control announcement posting.
// Dec 11, 2026: General Discussion merged into Promenade; Operations and
// Archive & History are admin-gated (adminOnly: not listed, readable, or
// postable by members — enforced server-side on every forum route + digest).
const FORUM_BOARDS = [
  { id: 'announcements', name: 'Announcements', description: 'Official station notices. Administrators post; crew can reply.', sort: 1, adminOnlyPost: 1, adminOnly: 0 },
  { id: 'promenade', name: 'Promenade', description: 'Station life, introductions, open conversation, social space, events, and off-duty chatter.', sort: 2, adminOnlyPost: 0, adminOnly: 0 },
  { id: 'engineering', name: 'Engineering', description: 'Systems, maintenance, builds, and technical notes.', sort: 3, adminOnlyPost: 0, adminOnly: 0 },
  { id: 'operations', name: 'Operations', description: 'Duty, scheduling, docking, and station business.', sort: 4, adminOnlyPost: 0, adminOnly: 1 },
  { id: 'archive', name: 'Archive & History', description: 'Records, lore, charters, and station history.', sort: 5, adminOnlyPost: 0, adminOnly: 1 }
];
FORUM_BOARDS.forEach(function (b) {
  // Insert-only: admin renames/descriptions/archiving must survive restarts.
  store.db.prepare(`INSERT OR IGNORE INTO forum_boards (id, name, description, sort_order, admin_only_post, admin_only)
    VALUES (?, ?, ?, ?, ?, ?)`)
    .run(b.id, b.name, b.description, b.sort, b.adminOnlyPost, b.adminOnly);
});
// Idempotent merge migration: move any General Discussion threads into
// Promenade, then retire the general board. Safe to run on every boot.
store.db.prepare("UPDATE forum_threads SET board_id = 'promenade' WHERE board_id = 'general'").run();
store.db.prepare("DELETE FROM forum_boards WHERE id = 'general'").run();

// --- Phase 1 Conversation helpers (Dec 15, 2026) -------------------------
// Rate limits (per user, sliding window, in-memory like login throttling),
// audit log, mention notifications, reactions. Phase 2 (websockets) and
// Phase 3 (push/email) attach at notifyUser() and the post/DM write paths.
const RATE_LIMITS = {
  forum: { max: parseInt(process.env.STARS_RATE_FORUM_MAX || '20', 10), windowMs: 10 * 60 * 1000 },
  dm: { max: parseInt(process.env.STARS_RATE_DM_MAX || '30', 10), windowMs: 60 * 1000 },
  reaction: { max: 60, windowMs: 60 * 1000 },
  report: { max: 10, windowMs: 60 * 60 * 1000 }
};
const rateBuckets = new Map();
function rateGuard(req, res, kind) {
  const cfg = RATE_LIMITS[kind]; if (!cfg) return false;
  const key = kind + ':' + req.user.id;
  const now = Date.now();
  const hits = (rateBuckets.get(key) || []).filter(function (t) { return now - t < cfg.windowMs; });
  if (hits.length >= cfg.max) {
    rateBuckets.set(key, hits);
    res.status(429).json({ error: 'Easy, crew — posting too fast. Give it a moment and try again.' });
    return true;
  }
  hits.push(now); rateBuckets.set(key, hits);
  if (rateBuckets.size > 5000) { // prune stale buckets
    rateBuckets.forEach(function (v, k) { if (!v.length || now - v[v.length - 1] > 3600000) rateBuckets.delete(k); });
  }
  return false;
}
function audit(req, action, targetType, targetId, detail) {
  try {
    store.db.prepare(`INSERT INTO audit_log (id, actor_user_id, actor_name, action, target_type, target_id, detail, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(crypto.randomUUID(), req.user ? req.user.id : null, req.user ? req.user.display_name : '',
        action, targetType || '', String(targetId || ''), String(detail || '').slice(0, 500), new Date().toISOString());
  } catch (e) { /* audit must never break the action */ }
}
function notifyUser(userId, kind, actor, title, body, screen, targetId) {
  if (!userId || (actor && actor.id === userId)) return;
  try {
    store.db.prepare(`INSERT INTO notifications (id, user_id, kind, actor_user_id, actor_name, title, body, target_screen, target_id, created_at, read_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`)
      .run(crypto.randomUUID(), userId, kind, actor ? actor.id : null, actor ? actor.display_name : '',
        String(title || '').slice(0, 200), String(body || '').slice(0, 300), screen || '', String(targetId || ''),
        new Date().toISOString());
  } catch (e) { /* notifications must never break posting */ }
  // Phase 3 hook: push/email delivery attaches here.
}
// @username mentions -> in-app notification. Only active crew, never self,
// capped to keep a mention-bomb from flooding inboxes.
function processMentions(req, text, title, screen, targetId, excludeUserId) {
  const handles = new Set();
  const re = /@([A-Za-z0-9_.-]{2,40})/g; let m;
  while ((m = re.exec(String(text || ''))) && handles.size < 10) handles.add(m[1].toLowerCase());
  handles.forEach(function (h) {
    const u = store.db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE AND active = 1').get(h);
    if (u && u.id !== excludeUserId) {
      notifyUser(u.id, 'mention', req.user, title, String(text).slice(0, 200), screen, targetId);
    }
  });
}
const FORUM_REACTIONS = ['👍', '❤️', '🖖', '😄', '🎉', '🤔'];
function reactionsForPosts(req, postIds) {
  const map = {};
  if (!postIds.length) return map;
  const ph = postIds.map(function () { return '?'; }).join(',');
  store.db.prepare('SELECT post_id, reaction, user_id FROM forum_reactions WHERE post_id IN (' + ph + ')')
    .all(...postIds).forEach(function (r) {
      map[r.post_id] = map[r.post_id] || {};
      const e = map[r.post_id][r.reaction] = map[r.post_id][r.reaction] || { reaction: r.reaction, count: 0, mine: false };
      e.count++; if (r.user_id === req.user.id) e.mine = true;
    });
  Object.keys(map).forEach(function (pid) {
    map[pid] = FORUM_REACTIONS.filter(function (r) { return map[pid][r]; }).map(function (r) { return map[pid][r]; });
  });
  return map;
}
function pageParams(req, defLimit, maxLimit) {
  let limit = parseInt(req.query.limit, 10); if (!Number.isFinite(limit) || limit < 1) limit = defLimit;
  limit = Math.min(limit, maxLimit);
  let offset = parseInt(req.query.offset, 10); if (!Number.isFinite(offset) || offset < 0) offset = 0;
  return { limit, offset };
}
function likeEscape(q) { return q.replace(/[\\%_]/g, function (c) { return '\\' + c; }); }

function forumIsAdmin(req) { return !!(req.user && req.user.role === 'admin'); }
function boardVisibleTo(req, board) { return !!board && (!board.admin_only || forumIsAdmin(req)); }
function threadVisibleTo(req, thread) {
  return !!thread && boardVisibleTo(req, forumBoard(thread.board_id));
}
// Engineering thread creation (Dec 11, 2026): admin/engineering staff only;
// crew can still read and reply. "Engineering staff" uses the existing staff
// signal (dmStaffInfo: admin, Staff badge, or clearance CL6+) OR an
// Engineering department on the member's profile.
function canCreateForumThread(req, board) {
  if (!boardVisibleTo(req, board)) return false;
  if (board.admin_only_post) return forumIsAdmin(req);
  if (board.id === 'engineering') {
    if (forumIsAdmin(req)) return true;
    if (typeof dmStaffInfo === 'function' && dmStaffInfo(req.user).canBroadcast) return true;
    if (req.user.profile_id) {
      const prof = store.db.prepare('SELECT department FROM profiles WHERE id = ?').get(req.user.profile_id);
      if (prof && /engineering/i.test(String(prof.department || ''))) return true;
    }
    return false;
  }
  return true;
}
function forumId() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 10); }
function forumBoard(id) { return store.db.prepare('SELECT * FROM forum_boards WHERE id = ?').get(id) || null; }
function forumThread(id) { return store.db.prepare('SELECT * FROM forum_threads WHERE id = ?').get(id) || null; }
function forumPost(id) { return store.db.prepare('SELECT * FROM forum_posts WHERE id = ?').get(id) || null; }
function canManageForum(req, authorUserId) {
  return !!(req.user && (req.user.role === 'admin' || req.user.id === authorUserId));
}
function threadToApi(req, row) {
  const counts = store.db.prepare(`SELECT COUNT(*) AS posts,
      (SELECT body FROM forum_posts WHERE thread_id = ? AND deleted_at IS NULL AND hidden_at IS NULL ORDER BY created_at ASC LIMIT 1) AS first_body
    FROM forum_posts WHERE thread_id = ? AND deleted_at IS NULL`).get(row.id, row.id);
  const read = store.db.prepare('SELECT last_read_at FROM forum_thread_reads WHERE user_id = ? AND thread_id = ?')
    .get(req.user.id, row.id);
  const unread = store.db.prepare(`SELECT COUNT(*) AS n FROM forum_posts
    WHERE thread_id = ? AND deleted_at IS NULL AND author_user_id IS NOT ?
      AND created_at > ?`).get(row.id, req.user.id, read ? read.last_read_at : '1970-01-01T00:00:00.000Z').n;
  return {
    id: row.id, boardId: row.board_id, title: row.title,
    authorUserId: row.author_user_id, authorName: row.author_name,
    pinned: !!row.pinned, locked: !!row.locked,
    createdAt: row.created_at, updatedAt: row.updated_at, lastPostAt: row.last_post_at,
    postCount: counts.posts, replyCount: Math.max(0, counts.posts - 1),
    preview: String(counts.first_body || '').slice(0, 180),
    unreadCount: unread, hasUnread: unread > 0,
    canManage: canManageForum(req, row.author_user_id)
  };
}
function postToApi(req, row, reactionMap) {
  const deleted = !!row.deleted_at, hidden = !!row.hidden_at;
  const admin = forumIsAdmin(req);
  return {
    id: row.id, threadId: row.thread_id, authorUserId: row.author_user_id,
    authorName: row.author_name,
    body: deleted ? '' : (hidden && !admin ? '' : row.body),
    deleted, hidden,
    editedAt: row.edited_at || null,
    createdAt: row.created_at, updatedAt: row.updated_at,
    reactions: (reactionMap && reactionMap[row.id]) || [],
    canEdit: !deleted && req.user.id === row.author_user_id,
    canManage: canManageForum(req, row.author_user_id)
  };
}
app.get('/api/forum/boards', (req, res) => {
  const rows = store.db.prepare(`SELECT b.*,
      (SELECT COUNT(*) FROM forum_threads t WHERE t.board_id = b.id AND t.deleted_at IS NULL) AS thread_count,
      (SELECT COUNT(*) FROM forum_posts p JOIN forum_threads t ON t.id = p.thread_id WHERE t.board_id = b.id AND p.deleted_at IS NULL) AS post_count,
      (SELECT MAX(last_post_at) FROM forum_threads t WHERE t.board_id = b.id AND t.deleted_at IS NULL) AS last_post_at,
      (SELECT COUNT(*) FROM forum_posts p JOIN forum_threads t ON t.id = p.thread_id
        LEFT JOIN forum_thread_reads r ON r.thread_id = t.id AND r.user_id = ?
        WHERE t.board_id = b.id AND t.deleted_at IS NULL AND p.deleted_at IS NULL
          AND p.author_user_id IS NOT ? AND p.created_at > COALESCE(r.last_read_at, '1970-01-01T00:00:00.000Z')) AS unread_count
    FROM forum_boards b ORDER BY b.sort_order ASC`).all(req.user.id, req.user.id)
    .filter(function (b) { return boardVisibleTo(req, b) && (!b.archived || forumIsAdmin(req)); });
  res.json(rows.map(function (b) {
    return { id: b.id, name: b.name, description: b.description, adminOnlyPost: !!b.admin_only_post, adminOnly: !!b.admin_only,
      archived: !!b.archived,
      canCreateThread: !b.archived && canCreateForumThread(req, b),
      threadCount: b.thread_count, postCount: b.post_count, lastPostAt: b.last_post_at, unreadCount: b.unread_count };
  }));
});
// Admin board management: create / rename / archive (never hard-delete).
app.post('/api/admin/forum/boards', auth.requireAdmin, (req, res) => {
  const name = String(req.body && req.body.name || '').trim().slice(0, 80);
  if (!name) return res.status(400).json({ error: 'Board name is required.' });
  const id = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || forumId();
  if (forumBoard(id)) return res.status(409).json({ error: 'A board with that name already exists.' });
  const maxSort = store.db.prepare('SELECT COALESCE(MAX(sort_order),0) AS m FROM forum_boards').get().m;
  store.db.prepare(`INSERT INTO forum_boards (id, name, description, sort_order, admin_only_post, admin_only, archived)
    VALUES (?, ?, ?, ?, ?, ?, 0)`)
    .run(id, name, String(req.body.description || '').trim().slice(0, 300), maxSort + 1,
      req.body.adminOnlyPost ? 1 : 0, req.body.adminOnly ? 1 : 0);
  audit(req, 'forum.board.create', 'board', id, name);
  res.status(201).json({ ok: true, id, name });
});
app.patch('/api/admin/forum/boards/:id', auth.requireAdmin, (req, res) => {
  const board = forumBoard(req.params.id);
  if (!board) return res.status(404).json({ error: 'Forum board not found.' });
  const name = typeof req.body.name === 'string' && req.body.name.trim() ? req.body.name.trim().slice(0, 80) : board.name;
  const description = typeof req.body.description === 'string' ? req.body.description.trim().slice(0, 300) : board.description;
  const archived = typeof req.body.archived === 'boolean' ? (req.body.archived ? 1 : 0) : (board.archived || 0);
  const adminOnlyPost = typeof req.body.adminOnlyPost === 'boolean' ? (req.body.adminOnlyPost ? 1 : 0) : board.admin_only_post;
  const adminOnly = typeof req.body.adminOnly === 'boolean' ? (req.body.adminOnly ? 1 : 0) : board.admin_only;
  store.db.prepare(`UPDATE forum_boards SET name = ?, description = ?, archived = ?, admin_only_post = ?, admin_only = ? WHERE id = ?`)
    .run(name, description, archived, adminOnlyPost, adminOnly, board.id);
  audit(req, 'forum.board.update', 'board', board.id, name + (archived ? ' (archived)' : ''));
  res.json({ ok: true, id: board.id, name, archived: !!archived });
});
app.get('/api/forum/threads', (req, res) => {
  const boardId = String(req.query.board || '');
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 100);
  const pg = pageParams(req, 50, 100);
  let rows;
  const adminGate = forumIsAdmin(req) ? '' :
    " AND t.board_id NOT IN (SELECT id FROM forum_boards WHERE admin_only = 1 OR archived = 1)";
  if (q) {
    const like = '%' + likeEscape(q) + '%';
    rows = store.db.prepare(`SELECT DISTINCT t.* FROM forum_threads t
      LEFT JOIN forum_posts p ON p.thread_id = t.id AND p.deleted_at IS NULL AND p.hidden_at IS NULL
      WHERE t.deleted_at IS NULL AND (lower(t.title) LIKE ? ESCAPE '\\' OR lower(p.body) LIKE ? ESCAPE '\\')` + adminGate + `
      ORDER BY t.pinned DESC, t.last_post_at DESC LIMIT ? OFFSET ?`).all(like, like, pg.limit, pg.offset);
  } else if (boardId) {
    const board = forumBoard(boardId);
    if (!boardVisibleTo(req, board) || (board.archived && !forumIsAdmin(req))) {
      return res.status(404).json({ error: 'Forum board not found.' });
    }
    rows = store.db.prepare(`SELECT * FROM forum_threads WHERE board_id = ? AND deleted_at IS NULL
      ORDER BY pinned DESC, last_post_at DESC LIMIT ? OFFSET ?`).all(boardId, pg.limit, pg.offset);
  } else {
    rows = store.db.prepare(`SELECT t.* FROM forum_threads t WHERE t.deleted_at IS NULL` + adminGate + `
      ORDER BY t.pinned DESC, t.last_post_at DESC LIMIT ? OFFSET ?`).all(pg.limit, pg.offset);
  }
  res.json(rows.map(function (row) { return threadToApi(req, row); }));
});
// Basic full-text search over board posts (crew-only, visibility-gated).
app.get('/api/forum/search', (req, res) => {
  const q = String(req.query.q || '').trim().toLowerCase().slice(0, 100);
  if (q.length < 2) return res.json({ results: [] });
  const pg = pageParams(req, 30, 50);
  const like = '%' + likeEscape(q) + '%';
  const adminGate = forumIsAdmin(req) ? '' :
    " AND t.board_id NOT IN (SELECT id FROM forum_boards WHERE admin_only = 1 OR archived = 1)";
  const rows = store.db.prepare(`SELECT p.id AS post_id, p.body, p.author_name, p.created_at,
      t.id AS thread_id, t.title, t.board_id, b.name AS board_name
    FROM forum_posts p JOIN forum_threads t ON t.id = p.thread_id
    JOIN forum_boards b ON b.id = t.board_id
    WHERE p.deleted_at IS NULL AND p.hidden_at IS NULL AND t.deleted_at IS NULL
      AND (lower(p.body) LIKE ? ESCAPE '\\' OR lower(t.title) LIKE ? ESCAPE '\\')` + adminGate + `
    ORDER BY p.created_at DESC LIMIT ? OFFSET ?`).all(like, like, pg.limit, pg.offset);
  res.json({ results: rows.map(function (r) {
    return { postId: r.post_id, threadId: r.thread_id, threadTitle: r.title, boardId: r.board_id,
      boardName: r.board_name, authorName: r.author_name, createdAt: r.created_at,
      snippet: String(r.body || '').slice(0, 240) };
  }) });
});
app.post('/api/forum/threads', (req, res) => {
  if (muteGuard(req, res)) return;
  if (rateGuard(req, res, 'forum')) return;
  const board = forumBoard(String(req.body && req.body.boardId || ''));
  if (!boardVisibleTo(req, board) || (board.archived && !forumIsAdmin(req))) {
    return res.status(404).json({ error: 'Forum board not found.' });
  }
  if (board.archived) return res.status(403).json({ error: 'This board is archived.' });
  if (!canCreateForumThread(req, board)) {
    return res.status(403).json({ error: board.id === 'engineering'
      ? 'Only administrators and engineering staff can start Engineering threads. Crew can read and reply.'
      : 'Only administrators can start announcement threads.' });
  }
  const title = String(req.body.title || '').trim().slice(0, 140);
  const body = String(req.body.body || '').trim().slice(0, 8000);
  if (!title || !body) return res.status(400).json({ error: 'Thread title and first post are required.' });
  const now = new Date().toISOString();
  const threadId = forumId(); const postId = forumId();
  store.withTransaction(function () {
    store.db.prepare(`INSERT INTO forum_threads
      (id, board_id, title, author_user_id, author_name, pinned, locked, created_at, updated_at, last_post_at)
      VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`)
      .run(threadId, board.id, title, req.user.id, req.user.display_name, now, now, now);
    store.db.prepare(`INSERT INTO forum_posts (id, thread_id, author_user_id, author_name, body, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(postId, threadId, req.user.id, req.user.display_name, body, now, now);
    store.db.prepare(`INSERT OR REPLACE INTO forum_thread_reads (user_id, thread_id, last_read_at) VALUES (?, ?, ?)`)
      .run(req.user.id, threadId, now);
  });
  processMentions(req, title + ' ' + body, req.user.display_name + ' mentioned you in “' + title + '”', 'forum', threadId);
  res.status(201).json(threadToApi(req, forumThread(threadId)));
});
app.get('/api/forum/threads/:id', (req, res) => {
  const thread = forumThread(req.params.id);
  if (!thread || thread.deleted_at || !threadVisibleTo(req, thread)) return res.status(404).json({ error: 'Thread not found.' });
  const pg = pageParams(req, 100, 200);
  const total = store.db.prepare('SELECT COUNT(*) AS n FROM forum_posts WHERE thread_id = ?').get(thread.id).n;
  const posts = store.db.prepare('SELECT * FROM forum_posts WHERE thread_id = ? ORDER BY created_at ASC LIMIT ? OFFSET ?')
    .all(thread.id, pg.limit, pg.offset);
  const reactionMap = reactionsForPosts(req, posts.map(function (p) { return p.id; }));
  // Opening a thread marks it read for this crew member.
  store.db.prepare(`INSERT OR REPLACE INTO forum_thread_reads (user_id, thread_id, last_read_at) VALUES (?, ?, ?)`)
    .run(req.user.id, thread.id, new Date().toISOString());
  res.json({ thread: threadToApi(req, thread),
    posts: posts.map(function (p) { return postToApi(req, p, reactionMap); }),
    totalPosts: total, limit: pg.limit, offset: pg.offset });
});
app.post('/api/forum/threads/:id/posts', (req, res) => {
  if (muteGuard(req, res)) return;
  if (rateGuard(req, res, 'forum')) return;
  const thread = forumThread(req.params.id);
  if (!thread || thread.deleted_at || !threadVisibleTo(req, thread)) return res.status(404).json({ error: 'Thread not found.' });
  if (thread.locked && req.user.role !== 'admin') return res.status(403).json({ error: 'This thread is locked.' });
  const body = String(req.body.body || '').trim().slice(0, 8000);
  if (!body) return res.status(400).json({ error: 'Reply text is required.' });
  const now = new Date().toISOString();
  const id = forumId();
  store.withTransaction(function () {
    store.db.prepare(`INSERT INTO forum_posts (id, thread_id, author_user_id, author_name, body, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(id, thread.id, req.user.id, req.user.display_name, body, now, now);
    store.db.prepare('UPDATE forum_threads SET last_post_at = ?, updated_at = ? WHERE id = ?').run(now, now, thread.id);
    store.db.prepare(`INSERT OR REPLACE INTO forum_thread_reads (user_id, thread_id, last_read_at) VALUES (?, ?, ?)`)
      .run(req.user.id, thread.id, now);
  });
  processMentions(req, body, req.user.display_name + ' mentioned you in “' + thread.title + '”', 'forum', thread.id);
  res.status(201).json(postToApi(req, forumPost(id)));
});
app.patch('/api/forum/posts/:id', (req, res) => {
  if (muteGuard(req, res)) return;
  const post = forumPost(req.params.id);
  const thread = post ? forumThread(post.thread_id) : null;
  if (!post || post.deleted_at || !threadVisibleTo(req, thread)) return res.status(404).json({ error: 'Post not found.' });
  if (req.user.id !== post.author_user_id) return res.status(403).json({ error: 'You can edit only your own posts.' });
  if (thread.locked && req.user.role !== 'admin') return res.status(403).json({ error: 'This thread is locked.' });
  const body = String(req.body.body || '').trim().slice(0, 8000);
  if (!body) return res.status(400).json({ error: 'Post text is required.' });
  const now = new Date().toISOString();
  store.db.prepare('UPDATE forum_posts SET body = ?, updated_at = ?, edited_at = ? WHERE id = ?')
    .run(body, now, now, post.id);
  res.json(postToApi(req, forumPost(post.id)));
});
app.delete('/api/forum/posts/:id', (req, res) => {
  const post = forumPost(req.params.id);
  if (!post || post.deleted_at || !threadVisibleTo(req, forumThread(post.thread_id))) return res.status(404).json({ error: 'Post not found.' });
  const isAdmin = forumIsAdmin(req);
  if (!canManageForum(req, post.author_user_id)) return res.status(403).json({ error: 'You can delete only your own posts.' });
  const now = new Date().toISOString();
  // Soft delete: the row stays for audit/reactions integrity; body is
  // withheld from every payload. Thread survives with a tombstone post.
  store.db.prepare('UPDATE forum_posts SET deleted_at = ?, deleted_by = ?, updated_at = ? WHERE id = ?')
    .run(now, req.user.id, now, post.id);
  if (isAdmin && post.author_user_id !== req.user.id) {
    audit(req, 'forum.post.delete', 'post', post.id, 'by admin; author ' + post.author_name);
  }
  res.json({ ok: true, threadDeleted: false });
});
// Reactions: fixed set, toggle own.
app.post('/api/forum/posts/:id/react', (req, res) => {
  if (muteGuard(req, res)) return;
  if (rateGuard(req, res, 'reaction')) return;
  const post = forumPost(req.params.id);
  if (!post || post.deleted_at || post.hidden_at || !threadVisibleTo(req, forumThread(post.thread_id))) {
    return res.status(404).json({ error: 'Post not found.' });
  }
  const reaction = String(req.body && req.body.reaction || '');
  if (!FORUM_REACTIONS.includes(reaction)) return res.status(400).json({ error: 'Unknown reaction.' });
  const existing = store.db.prepare('SELECT 1 FROM forum_reactions WHERE post_id = ? AND user_id = ? AND reaction = ?')
    .get(post.id, req.user.id, reaction);
  if (existing) {
    store.db.prepare('DELETE FROM forum_reactions WHERE post_id = ? AND user_id = ? AND reaction = ?')
      .run(post.id, req.user.id, reaction);
  } else {
    store.db.prepare('INSERT INTO forum_reactions (post_id, user_id, reaction, created_at) VALUES (?, ?, ?, ?)')
      .run(post.id, req.user.id, reaction, new Date().toISOString());
  }
  const map = reactionsForPosts(req, [post.id]);
  res.json({ ok: true, reactions: map[post.id] || [] });
});
// Report a post to the admin queue.
app.post('/api/forum/posts/:id/report', (req, res) => {
  if (rateGuard(req, res, 'report')) return;
  const post = forumPost(req.params.id);
  if (!post || post.deleted_at || !threadVisibleTo(req, forumThread(post.thread_id))) {
    return res.status(404).json({ error: 'Post not found.' });
  }
  if (post.author_user_id === req.user.id) return res.status(400).json({ error: 'You cannot report your own post.' });
  const dupe = store.db.prepare(`SELECT 1 FROM forum_reports WHERE post_id = ? AND reporter_user_id = ? AND status = 'open'`)
    .get(post.id, req.user.id);
  if (dupe) return res.json({ ok: true, alreadyReported: true });
  store.db.prepare(`INSERT INTO forum_reports (id, post_id, reporter_user_id, reason, status, created_at)
    VALUES (?, ?, ?, ?, 'open', ?)`)
    .run(crypto.randomUUID(), post.id, req.user.id,
      String(req.body && req.body.reason || '').trim().slice(0, 500), new Date().toISOString());
  res.status(201).json({ ok: true });
});
app.get('/api/admin/forum/reports', auth.requireAdmin, (req, res) => {
  const rows = store.db.prepare(`SELECT r.*, p.body AS post_body, p.author_name AS post_author,
      p.thread_id, t.title AS thread_title, u.display_name AS reporter_name
    FROM forum_reports r JOIN forum_posts p ON p.id = r.post_id
    JOIN forum_threads t ON t.id = p.thread_id
    JOIN users u ON u.id = r.reporter_user_id
    ORDER BY (r.status = 'open') DESC, r.created_at DESC LIMIT 100`).all();
  res.json(rows.map(function (r) {
    return { id: r.id, postId: r.post_id, threadId: r.thread_id, threadTitle: r.thread_title,
      postAuthor: r.post_author, postBody: String(r.post_body || '').slice(0, 500),
      reporterName: r.reporter_name, reason: r.reason, status: r.status, createdAt: r.created_at };
  }));
});
app.post('/api/admin/forum/reports/:id/resolve', auth.requireAdmin, (req, res) => {
  const report = store.db.prepare('SELECT * FROM forum_reports WHERE id = ?').get(req.params.id);
  if (!report) return res.status(404).json({ error: 'Report not found.' });
  const status = req.body && req.body.action === 'dismiss' ? 'dismissed' : 'resolved';
  const now = new Date().toISOString();
  store.withTransaction(function () {
    store.db.prepare('UPDATE forum_reports SET status = ?, resolved_by = ?, resolved_at = ? WHERE id = ?')
      .run(status, req.user.id, now, report.id);
    if (req.body && req.body.action === 'hide') {
      store.db.prepare('UPDATE forum_posts SET hidden_at = ?, hidden_by = ? WHERE id = ?').run(now, req.user.id, report.post_id);
    }
    if (req.body && req.body.action === 'delete') {
      store.db.prepare('UPDATE forum_posts SET deleted_at = ?, deleted_by = ? WHERE id = ?').run(now, req.user.id, report.post_id);
    }
  });
  audit(req, 'forum.report.' + status, 'report', report.id, 'action=' + String(req.body && req.body.action || 'resolve'));
  res.json({ ok: true, status });
});
// Admin hide/unhide a post (body withheld from crew, visible to admins).
app.post('/api/admin/forum/posts/:id/hide', auth.requireAdmin, (req, res) => {
  const post = forumPost(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  const hide = !(req.body && req.body.hidden === false);
  const now = new Date().toISOString();
  store.db.prepare('UPDATE forum_posts SET hidden_at = ?, hidden_by = ? WHERE id = ?')
    .run(hide ? now : null, hide ? req.user.id : null, post.id);
  audit(req, hide ? 'forum.post.hide' : 'forum.post.unhide', 'post', post.id, 'author ' + post.author_name);
  res.json({ ok: true, hidden: hide });
});
app.patch('/api/admin/forum/threads/:id', auth.requireAdmin, (req, res) => {
  const thread = forumThread(req.params.id);
  if (!thread) return res.status(404).json({ error: 'Thread not found.' });
  const pinned = typeof req.body.pinned === 'boolean' ? (req.body.pinned ? 1 : 0) : thread.pinned;
  const locked = typeof req.body.locked === 'boolean' ? (req.body.locked ? 1 : 0) : thread.locked;
  const title = typeof req.body.title === 'string' && req.body.title.trim() ? req.body.title.trim().slice(0, 140) : thread.title;
  store.db.prepare('UPDATE forum_threads SET pinned = ?, locked = ?, title = ?, updated_at = ? WHERE id = ?')
    .run(pinned, locked, title, new Date().toISOString(), thread.id);
  audit(req, 'forum.thread.update', 'thread', thread.id,
    'pinned=' + pinned + ' locked=' + locked + (title !== thread.title ? ' retitled' : ''));
  res.json(threadToApi(req, forumThread(thread.id)));
});
app.delete('/api/admin/forum/threads/:id', auth.requireAdmin, (req, res) => {
  const thread = forumThread(req.params.id);
  if (!thread) return res.status(404).json({ error: 'Thread not found.' });
  const now = new Date().toISOString();
  store.withTransaction(function () {
    store.db.prepare('UPDATE forum_posts SET deleted_at = ?, deleted_by = ? WHERE thread_id = ? AND deleted_at IS NULL')
      .run(now, req.user.id, thread.id);
    store.db.prepare('UPDATE forum_threads SET deleted_at = ?, updated_at = ? WHERE id = ?').run(now, now, thread.id);
  });
  audit(req, 'forum.thread.delete', 'thread', thread.id, thread.title);
  res.json({ ok: true });
});
// Notifications inbox (mentions this phase; Phase 3 push/email attach here).
app.get('/api/notifications', (req, res) => {
  const pg = pageParams(req, 50, 100);
  const rows = store.db.prepare(`SELECT * FROM notifications WHERE user_id = ?
    ORDER BY created_at DESC LIMIT ? OFFSET ?`).all(req.user.id, pg.limit, pg.offset);
  const unread = store.db.prepare('SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL')
    .get(req.user.id).n;
  res.json({ unread, notifications: rows.map(function (n) {
    return { id: n.id, kind: n.kind, actorName: n.actor_name, title: n.title, body: n.body,
      screen: n.target_screen, targetId: n.target_id, createdAt: n.created_at, readAt: n.read_at };
  }) });
});
app.get('/api/notifications/unread', (req, res) => {
  res.json({ unread: store.db.prepare('SELECT COUNT(*) AS n FROM notifications WHERE user_id = ? AND read_at IS NULL')
    .get(req.user.id).n });
});
app.post('/api/notifications/:id/read', (req, res) => {
  store.db.prepare('UPDATE notifications SET read_at = ? WHERE id = ? AND user_id = ? AND read_at IS NULL')
    .run(new Date().toISOString(), req.params.id, req.user.id);
  res.json({ ok: true });
});
app.post('/api/notifications/read-all', (req, res) => {
  store.db.prepare('UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL')
    .run(new Date().toISOString(), req.user.id);
  res.json({ ok: true });
});
app.get('/api/admin/audit', auth.requireAdmin, (req, res) => {
  const pg = pageParams(req, 100, 200);
  const rows = store.db.prepare('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ? OFFSET ?')
    .all(pg.limit, pg.offset);
  res.json(rows.map(function (r) {
    return { id: r.id, actorName: r.actor_name, action: r.action, targetType: r.target_type,
      targetId: r.target_id, detail: r.detail, createdAt: r.created_at };
  }));
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'online', version: STARS_VERSION, uptime: process.uptime(), timestamp: new Date().toISOString() });
});

// Public-safe crew counts for the phone widget: aggregate numbers only,
// never names, handles, quarters, or any per-person data.
app.get('/api/crew-aboard', (req, res) => {
  const now = Date.now();
  const weekAgo = new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString();
  const fiveMinAgo = new Date(now - 5 * 60 * 1000).toISOString();
  const row = store.db.prepare(
    'SELECT COUNT(*) AS total,' +
    ' SUM(CASE WHEN last_seen_at >= ? THEN 1 ELSE 0 END) AS active7d,' +
    ' SUM(CASE WHEN last_seen_at >= ? THEN 1 ELSE 0 END) AS aboardNow' +
    ' FROM users WHERE active = 1'
  ).get(weekAgo, fiveMinAgo);
  res.json({
    totalCrew: row.total || 0,
    activeLast7Days: row.active7d || 0,
    aboardNow: row.aboardNow || 0,
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// LOCAL PERSISTENCE — Captain's Log (Slice 1)
// Entries are stored in the SQLite database (waypoint.db) — see db.js.
// The login gate (see the top of this file) sits in front of the POST
// route. All write routes live in this one section on purpose.
// ============================================================================
// The SQLite store itself is opened near the top of this file, before the
// account routes (accounts/profiles and content share waypoint.db).
const LOG_MAX_CHARS = 2000;

function loadLogEntries() {
  return store.loadArray('log');
}

function saveLogEntries(entries) {
  store.saveArray('log', entries);
}

// List log entries, newest first
app.get('/api/log', (req, res) => {
  const scope = req.query.scope === 'personal' ? 'personal' : 'station';
  const entries = loadLogEntries().filter((en) => scope === 'personal'
    ? en.visibility === 'personal' && en.authorId === req.user.id
    : en.visibility !== 'personal');
  res.json(decorateList(req, entries));
});

// Add a log entry
app.post('/api/log', (req, res) => {
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Log entry text is required.' });
  if (text.length > LOG_MAX_CHARS) return res.status(400).json({ error: 'Log entry is too long (max ' + LOG_MAX_CHARS + ' characters).' });
  const visibility = req.body && req.body.visibility === 'personal' ? 'personal' : 'station';
  // Mute covers the shared station log; the personal log is private and
  // stays writable while muted.
  if (visibility !== 'personal' && muteGuard(req, res)) return;
  const entries = loadLogEntries();
  const entry = Object.assign(
    { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7), date: new Date().toISOString(), text, visibility },
    auth.authorFields(req.user)
  );
  entries.unshift(entry);
  try {
    saveLogEntries(entries);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save log entry.' });
  }
  res.status(201).json(decorateContent(req, entry));
});

// Edit a log entry (own entry, or any entry for an admin)
app.patch('/api/log/:id', (req, res) => {
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Log entry text is required.' });
  if (text.length > LOG_MAX_CHARS) return res.status(400).json({ error: 'Log entry is too long (max ' + LOG_MAX_CHARS + ' characters).' });
  const entries = loadLogEntries();
  const entry = entries.find(function (en) { return en.id === req.params.id; });
  if (!entry || (entry.visibility === 'personal' && entry.authorId !== req.user.id)) return res.status(404).json({ error: 'Log entry not found.' });
  if (!requireContentManager(req, res, entry, 'log entries')) return;
  if (entry.visibility !== 'personal' && muteGuard(req, res)) return;
  entry.text = text;
  entry.editedAt = new Date().toISOString();
  try {
    saveLogEntries(entries);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save log entry.' });
  }
  res.json(decorateContent(req, entry));
});

// Delete a log entry (own entry, or any entry for an admin)
app.delete('/api/log/:id', (req, res) => {
  const entries = loadLogEntries();
  const idx = entries.findIndex(function (en) { return en.id === req.params.id; });
  if (idx === -1 || (entries[idx].visibility === 'personal' && entries[idx].authorId !== req.user.id)) return res.status(404).json({ error: 'Log entry not found.' });
  if (!requireContentManager(req, res, entries[idx], 'log entries')) return;
  const removed = entries.splice(idx, 1)[0];
  try {
    saveLogEntries(entries);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save log entries.' });
  }
  res.json(decorateContent(req, removed));
});

// ============================================================================
// LOCAL PERSISTENCE — Countdown Events (Slice 2)
// Events live in the SQLite database, seeded from the config file's `events`
// the first time the server runs. Editing happens through the API below, so
// the config file stays the curated station definition. Same hosting note
// as the log: the POST/DELETE routes sit behind the login gate.
// ============================================================================
function isValidMd(md) {
  if (typeof md !== 'string') return false;
  const m = md.match(/^(\d{2})-(\d{2})$/);
  if (!m) return false;
  const month = parseInt(m[1], 10), day = parseInt(m[2], 10);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const probe = new Date(2000, month - 1, day);
  return probe.getMonth() === month - 1 && probe.getDate() === day;
}

function loadEvents() {
  const events = store.loadArray('events');
  if (events.length) return events;
  if (store.wasSeeded('events')) return events;
  const seed = (stationConfig.events || []).map(function(ev) {
    return { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7), md: ev.md, label: ev.label, authorId: null, authorName: 'Waypoint (legacy)' };
  });
  try { store.saveArray('events', seed); store.markSeeded('events'); } catch (err) { /* seeded in memory only */ }
  return seed;
}

function saveEvents(events) {
  store.saveArray('events', events);
}

// Legacy countdown routes retired Dec 9, 2026: countdowns were absorbed
// into the Calendar (see CALENDAR section below). loadEvents() above is
// kept only so existing countdown entries can be migrated once.
app.all('/api/events', (req, res) => {
  res.status(410).json({ error: 'Countdowns moved to the Calendar under Comms.' });
});
app.all('/api/events/:id', (req, res) => {
  res.status(410).json({ error: 'Countdowns moved to the Calendar under Comms.' });
});

// LATINUM EARNING LIVE (Dec 14, 2026, Michael): crew may see their
// balance/ledger, receive the existing welcome grant, Report for Duty,
// and answer Daily Trivia under the existing daily earn cap.
// GIFT + DECOR SPENDING LIVE (Dec 18, 2026, Michael: "Unlock it"):
// non-admin crew may buy and send gifts and buy quarters decorations.
// Everything else stays held for non-admin crew: titles, crew cards,
// booster packs, foil/special-card buying, and scavenger card finds;
// administrators may preview the held systems. All balances,
// collections, ledger entries, inventory, and trades are preserved.
const LATINUM_EARNING_LIVE = true;
const GIFT_DECOR_SPENDING_LIVE = true;
// SPENDING_HELD now means "spending beyond gifts/decorations is held";
// the buy handler enforces it per catalog category, server-side.
const SPENDING_HELD = true;
const CREW_BUYABLE_KINDS = ['gift', 'decor'];
const CARDS_HELD = true;
// CREW CARDS HELD (Dec 11, 2026, Michael): crew profile cards held out
// while crew is small (duplicates would flood packs). Special cards
// (One Liners/Places/Objects) remain. Collections/trades preserved in DB;
// release = set CREW_CARDS_HELD false, bump shell, deploy.
const CREW_CARDS_HELD = true;
function crewCardsHeld(res){return res.status(403).json({error:'Crew cards are held for now — special cards only.',held:true,crewCardsHeld:true});}
function heldResponse(res) {
  return res.status(403).json({
    error: 'Held — gifts and quarters decorations are open, but cards, booster packs, titles, and scavenger finds are not released to crew yet.',
    held: true,
    earningLive: LATINUM_EARNING_LIVE,
    spendingHeld: SPENDING_HELD
  });
}
// Per-route held check (Dec 15, 2026 review, M1): the middleware gate
// below is no longer the sole barrier — the state-changing held handlers
// (shop buy/gift, scavenge) re-check this themselves, so no path-matching
// quirk can reach them while spending is held. Returns true when the
// request was refused and the handler must stop.
function spendingHeldGuard(req, res) {
  if (!SPENDING_HELD) return false;
  if (req.user && req.user.role === 'admin') return false;
  heldResponse(res);
  return true;
}
app.use(function (req, res, next) {
  if (req.user && req.user.role === 'admin') return next();
  // Match case-insensitively (routing itself is case-sensitive now, so a
  // mixed-case path 404s at the router; the gate must never be the thing
  // that lets one through). Earning exceptions get the same treatment so
  // the gate's answer does not depend on casing either.
  const lowerPath = req.path.toLowerCase();
  const earningPath =
    (req.method === 'GET' && lowerPath === '/api/shop') ||
    (req.method === 'POST' && lowerPath === '/api/duty/report') ||
    (req.method === 'POST' && lowerPath === '/api/trivia/answer');
  if (LATINUM_EARNING_LIVE && earningPath) return next();
  // Gift/decor spending (Dec 18, 2026): buy + gift endpoints are open to
  // crew; the buy handler itself refuses every non-gift/decor category,
  // so this exception cannot unlock cards, packs, or titles.
  const giftDecorPath =
    (req.method === 'POST' && lowerPath === '/api/shop/buy') ||
    (req.method === 'POST' && lowerPath === '/api/shop/gift');
  if (GIFT_DECOR_SPENDING_LIVE && giftDecorPath) return next();
  const heldPath = /^\/api\/(cards|shop|trivia|duty|scavenge)(\/|$)/i.test(req.path);
  if (heldPath) return heldResponse(res);
  return next();
});

// ============================================================================
// LATINUM ECONOMY — ledger, guardrails, shop, trivia, achievements
// Balance is always the sum of ledger entries; every movement is a row.
// Guardrails: daily earn cap for games/duty, server-side prices, no
// negative balances, idempotent refs for one-time grants and purchases,
// no real money anywhere. Welcome grant seeds week-one affordability.
// ============================================================================
const LATINUM_DAILY_EARN_CAP = 60;
const LATINUM_WELCOME = 50;
function latinumBalance(userId) {
  const row = store.db.prepare('SELECT COALESCE(SUM(amount),0) AS bal FROM latinum_ledger WHERE user_id = ?').get(userId);
  return row ? row.bal : 0;
}
function ledgerAdd(userId, amount, kind, reason, ref) {
  const id = Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  try {
    store.db.prepare(`INSERT INTO latinum_ledger (id, user_id, amount, kind, reason, ref, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(id, userId, amount, kind, reason || '', ref || null, new Date().toISOString());
    return { id, applied: true, balance: latinumBalance(userId) };
  } catch (e) {
    if (ref && /UNIQUE/i.test(e.message)) return { id: null, applied: false, balance: latinumBalance(userId) };
    throw e;
  }
}
function ensureWelcomeGrant(userId) {
  return ledgerAdd(userId, LATINUM_WELCOME, 'welcome', 'Welcome to Waypoint — starter latinum', 'welcome:' + userId);
}
function earnedToday(userId) {
  const today = stationDate();
  const row = store.db.prepare(`SELECT COALESCE(SUM(amount),0) AS total FROM latinum_ledger
    WHERE user_id = ? AND amount > 0 AND kind IN ('trivia','duty') AND substr(created_at,1,10) = ?`)
    .get(userId, today);
  return row ? row.total : 0;
}
// Earn with daily cap for game/duty kinds; returns amount actually paid.
function earnLatinum(userId, amount, kind, reason, ref) {
  ensureWelcomeGrant(userId);
  let pay = amount;
  if (kind === 'trivia' || kind === 'duty') {
    pay = Math.max(0, Math.min(amount, LATINUM_DAILY_EARN_CAP - earnedToday(userId)));
  }
  if (pay <= 0) return { paid: 0, capped: true, balance: latinumBalance(userId) };
  const result = ledgerAdd(userId, pay, kind, reason, ref);
  return { paid: result.applied ? pay : 0, capped: pay < amount, balance: result.balance };
}
function spendLatinum(userId, amount, kind, reason, ref) {
  ensureWelcomeGrant(userId);
  if (latinumBalance(userId) < amount) {
    const err = new Error('Not enough latinum. Balance: ' + latinumBalance(userId) + ', price: ' + amount + '.');
    err.status = 402;
    throw err;
  }
  const result = ledgerAdd(userId, -amount, kind, reason, ref);
  // applied:false means the idempotency ref already exists — the spend
  // was NOT recorded, so the caller must not hand over the goods. Throw
  // (rolling back the surrounding transaction) instead of returning a
  // success-shaped result the shop handler would ignore.
  if (!result.applied) {
    const err = new Error('That purchase was already recorded.');
    err.status = 409;
    throw err;
  }
  return result;
}
function grantAchievement(userId, key, latinum, reason) {
  const now = new Date().toISOString();
  const inserted = store.db.prepare(`INSERT OR IGNORE INTO user_achievements (user_id, achievement_key, granted_at)
    VALUES (?, ?, ?)`).run(userId, key, now);
  if (!inserted.changes) return false;
  if (latinum) ledgerAdd(userId, latinum, 'achievement', reason || key, 'achievement:' + key + ':' + userId);
  return true;
}
function addItem(userId, itemId, delta) {
  const now = new Date().toISOString();
  const existing = store.db.prepare('SELECT count FROM user_items WHERE user_id = ? AND item_id = ?').get(userId, itemId);
  if (existing) {
    const next = existing.count + delta;
    if (next < 0) throw new Error('Item count would go negative.');
    store.db.prepare('UPDATE user_items SET count = ?, updated_at = ? WHERE user_id = ? AND item_id = ?')
      .run(next, now, userId, itemId);
    return next;
  }
  if (delta < 0) throw new Error('Item not owned.');
  store.db.prepare(`INSERT INTO user_items (user_id, item_id, count, first_acquired_at, updated_at)
    VALUES (?, ?, ?, ?, ?)`).run(userId, itemId, delta, now, now);
  return delta;
}
function ownedItems(userId) {
  const map = {};
  store.db.prepare('SELECT item_id, count FROM user_items WHERE user_id = ? AND count > 0')
    .all(userId).forEach(function (row) { map[row.item_id] = row.count; });
  return map;
}
// Shop catalog — server-side prices, keepable goods.
const SHOP_CATALOG = [
  { id: 'booster-pack', name: 'Sealed Booster Pack', price: 40, kind: 'pack', blurb: 'Three more crew cards, rarity-weighted. One per day from the shop.' },
  { id: 'foil-card', name: 'Foil Edition Card', price: 75, kind: 'foil', blurb: 'A shining foil edition of a random crew card. Yours to keep.' },
  { id: 'decor-plant', name: 'Arboretum Plant', price: 30, kind: 'decor', blurb: 'A living plant for your quarters page.' },
  { id: 'decor-starchart', name: 'Star Chart', price: 45, kind: 'decor', blurb: 'A framed chart of local space for your quarters.' },
  { id: 'decor-painting', name: 'Promenade Painting', price: 60, kind: 'decor', blurb: 'Original art from a station artist. Quarters decor.' },
  { id: 'decor-statue', name: 'Ferengi Statue', price: 120, kind: 'decor', blurb: 'Solidly tacky. A conversation piece for your quarters.' },
  { id: 'title-regular', name: 'Title: Promenade Regular', price: 50, kind: 'title', blurb: 'A title to keep and display with your collection.' },
  { id: 'title-high-roller', name: 'Title: High Roller', price: 150, kind: 'title', blurb: 'For crew whose latinum has seen things.' },
  { id: 'gift-chocolates', name: 'Box of Chocolates', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-tea', name: 'Raktajino & Tea Set', price: 35, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-air', name: 'Air From My Lungs', price: 20, kind: 'gift', blurb: 'Bottled fresh, personally exhaled. A gift of truly incalculable value. Send to a crew member; lands on their doorstep.' },
  { id: 'gift-leaf', name: 'Leaf on the Wind', price: 10, kind: 'gift', blurb: 'A pressed leaf, carried far from any tree. For crew who fly by feel. Send to a crew member; lands on their doorstep.' },
  { id: 'gift-ants', name: "That's How You Get Ants", price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-scratch', name: "'Tis But a Scratch", price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-quarks', name: "Quark's", price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-ground-control', name: 'Ground Control', price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-mots', name: "Mot's", price: 8, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-ten-forward', name: 'Ten Forward', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-horgahn', name: "Horga'hn", price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-stem-bolt', name: 'Self-Sealing Stem Bolt', price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-padd', name: 'PADD', price: 5, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-make-it-so', name: 'Make It So', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-live-long-and-prosper', name: 'Live Long and Prosper', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-second-star-to-the-right', name: 'Second Star to the Right...', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-to-boldly-go', name: 'To Boldly Go', price: 20, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-kurlan-naiskos', name: 'Kurlan Naiskos', price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-lirpa', name: 'Lirpa', price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-phaser', name: 'Phaser', price: 8, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-batleth', name: "Bat'leth", price: 10, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' },
  { id: 'gift-ferengi-energy-whip', name: 'Ferengi Energy Whip', price: 8, kind: 'gift', blurb: 'Send to a crew member; lands on their doorstep.' }
];
const CARD_SINGLE_PRICES = { Common: 25, Uncommon: 40, Rare: 70, Epic: 120, Legendary: 250 };
function shopItem(id) { return SHOP_CATALOG.find(function (item) { return item.id === id; }) || null; }
function itemDisplayName(itemId, names) {
  const item = shopItem(itemId);
  if (item) return item.name;
  if (itemId.indexOf('foil:') === 0) {
    const pid = itemId.slice(5);
    return 'Foil Edition — ' + ((names && names['profile:' + pid]) || 'Crew');
  }
  return itemId;
}
// Daily trivia — 3 questions per station day from the bank, +10 each.
const TRIVIA_BANK = [
  { q: 'What does the “T” in James T. Kirk stand for?', choices: ['Tiberius', 'Thomas', 'Theodore', 'Tiber'], answer: 0 },
  { q: 'Which starship class is the USS Defiant?', choices: ['Galaxy', 'Defiant', 'Intrepid', 'Sovereign'], answer: 1 },
  { q: 'What is the Ferengi homeworld?', choices: ['Ferenginar', 'Risa', 'Bajor', 'Cardassia Prime'], answer: 0 },
  { q: 'Who was the first captain of the USS Enterprise NCC-1701?', choices: ['James Kirk', 'Christopher Pike', 'Robert April', 'Jonathan Archer'], answer: 2 },
  { q: 'What substance powers a warp core’s matter/antimatter reaction control?', choices: ['Dilithium', 'Tritanium', 'Latinum', 'Neutronium'], answer: 0 },
  { q: 'Which species’ greeting is “Live long and prosper”?', choices: ['Klingons', 'Romulans', 'Vulcans', 'Andorians'], answer: 2 },
  { q: 'What is Quark’s brother’s name?', choices: ['Nog', 'Rom', 'Brunt', 'Zek'], answer: 1 },
  { q: 'In which quadrant is Bajor located?', choices: ['Alpha', 'Beta', 'Gamma', 'Delta'], answer: 0 },
  { q: 'What does LCARS stand for?', choices: ['Library Computer Access/Retrieval System', 'Linear Computer Array Response System', 'Local Command And Routing Service', 'Lattice Computer Access Relay System'], answer: 0 },
  { q: 'Which officer famously said “Make it so”?', choices: ['Kirk', 'Picard', 'Sisko', 'Janeway'], answer: 1 },
  { q: 'What is the Klingon homeworld?', choices: ['Qo’noS', 'Khitomer', 'Boreth', 'Rura Penthe'], answer: 0 },
  { q: 'How many lights were there, according to Picard under torture?', choices: ['Three', 'Four', 'Five', 'Six'], answer: 1 },
  { q: 'What game do Ferengi play at Quark’s?', choices: ['Kal-toh', 'Dabo', 'Tongo', 'Poker'], answer: 1 },
  { q: 'Which doctor served aboard Deep Space 9?', choices: ['Beverly Crusher', 'Julian Bashir', 'Leonard McCoy', 'Katherine Pulaski'], answer: 1 },
  { q: 'What is the registry of the USS Voyager?', choices: ['NCC-74656', 'NCC-1701-D', 'NX-01', 'NCC-74205'], answer: 0 },
  { q: 'Who founded the United Federation of Planets’ charter city?', choices: ['Paris', 'San Francisco', 'New York', 'London'], answer: 1 },
  { q: 'What do Bajorans wear on their ear?', choices: ['A combadge', 'An earring', 'A rank pip', 'A universal translator'], answer: 1 },
  { q: 'Which enemy uses adaptive shielding and assimilation?', choices: ['Dominion', 'Borg', 'Species 8472', 'Hirogen'], answer: 1 },
  { q: 'What is Spock’s father’s name?', choices: ['Sarek', 'Surak', 'Sybok', 'Skrain'], answer: 0 },
  { q: 'How long is a standard Starfleet mission in Kirk’s era?', choices: ['Three years', 'Five years', 'Seven years', 'Ten years'], answer: 1 },
  { q: 'What color is command division in TNG?', choices: ['Gold', 'Blue', 'Red', 'Green'], answer: 2 },
  { q: 'Which station was originally Terok Nor?', choices: ['Deep Space 9', 'Starbase 74', 'Empok Nor', 'Regula I'], answer: 0 },
  { q: 'What drink does Quark’s serve that Klingons love?', choices: ['Romulan ale', 'Bloodwine', 'Kanar', 'Raktajino'], answer: 1 },
  { q: 'Who is the station’s motto “Open to every crew” for?', choices: ['Only officers', 'Every crew member', 'Only visitors', 'Only merchants'], answer: 1 }
];
function hashString(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}
function dailyTrivia(date) {
  const seed = hashString('waypoint-trivia:' + date);
  const picks = [];
  let state = seed;
  while (picks.length < 3) {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    const idx = state % TRIVIA_BANK.length;
    if (!picks.includes(idx)) picks.push(idx);
  }
  return picks.map(function (bankIndex, slot) {
    const item = TRIVIA_BANK[bankIndex];
    const order = item.choices.map(function (_, i) { return i; });
    let s = hashString(date + ':' + bankIndex);
    for (let i = order.length - 1; i > 0; i--) {
      s = (Math.imul(s, 1103515245) + 12345) >>> 0;
      const j = s % (i + 1);
      const tmp = order[i]; order[i] = order[j]; order[j] = tmp;
    }
    return { slot, bankIndex, question: item.q, order };
  });
}
// Weekly scavenger hunt: a card is hidden on one deck; clue rotates weekly.
const SCAVENGER_CLUES = [
  'Something glints near the docking clamps and cargo manifests.',
  'A card sleeps where the station thinks and hums.',
  'Look where shoppers browse and dabo wheels spin.',
  'It rests among senior doors and quiet corridors.',
  'Junior crew pass it every day without seeing it.',
  'Command decisions echo where it hides.',
  'Operations keeps it filed under “miscellaneous.”',
  'Science would call it an anomaly worth scanning.'
];
const SCAVENGER_DECKS = [8, 7, 6, 4, 5, 1, 2, 3];
function weekKey(date) {
  const d = new Date(date + 'T00:00:00Z');
  const day = (d.getUTCDay() + 6) % 7;
  d.setUTCDate(d.getUTCDate() - day);
  return d.toISOString().slice(0, 10);
}
function scavengerFor(date) {
  const wk = weekKey(date);
  const idx = hashString('waypoint-scavenger:' + wk) % SCAVENGER_CLUES.length;
  return { weekKey: wk, deck: SCAVENGER_DECKS[idx], clue: SCAVENGER_CLUES[idx] };
}


// ============================================================================
// CREW MESSAGING — async direct messages + staff PM All (Dec 9, 2026)
// Replaces the legacy terminal-to-terminal Comms panel on Waypoint. Any
// member can PM any member. PM All (Station Broadcast) is staff-only:
// administrators always; otherwise Staff badge OR clearance >= CL6.
// Broadcasts land in each recipient's inbox flagged as broadcasts;
// replies are ordinary DMs to the sender, never a group thread.
// Privacy: there is NO admin endpoint to read other people's messages —
// every query below is scoped to req.user as sender or recipient.
// Muted members cannot send. Blocks are one-way and quiet (generic refusal).
// ============================================================================
const DM_BROADCAST_MIN_CLEARANCE = 6;
function dmStaffInfo(user) {
  if (user.role === 'admin') return { canBroadcast: true, clearance: null, staffBadge: false, admin: true };
  let clearance = 1, staffBadge = false;
  if (user.profile_id) {
    const prof = store.db.prepare('SELECT clearance FROM profiles WHERE id = ?').get(user.profile_id);
    if (prof && Number.isInteger(prof.clearance)) clearance = prof.clearance;
    staffBadge = badgesForProfile(user.profile_id).some(function (b) { return b.key === 'staff'; });
  }
  return { canBroadcast: staffBadge || clearance >= DM_BROADCAST_MIN_CLEARANCE, clearance, staffBadge, admin: false };
}
function dmCrewList(meId) {
  const blocked = new Set(store.db.prepare('SELECT blocked_id FROM dm_blocks WHERE blocker_id = ?').all(meId).map(function (r) { return r.blocked_id; }));
  return store.db.prepare(`SELECT u.id, u.username, u.display_name, u.profile_id,
      p.initials, p.avatar_file, p.updated_at AS profile_updated_at
    FROM users u LEFT JOIN profiles p ON p.id = u.profile_id
    WHERE u.active = 1 AND u.id <> ?
    ORDER BY u.display_name COLLATE NOCASE ASC`).all(meId).map(function (u) {
    return {
      userId: u.id, username: u.username, displayName: u.display_name,
      initials: u.initials || '', profileId: u.profile_id || null,
      avatarUrl: u.avatar_file && u.profile_id ? '/api/avatar/' + encodeURIComponent(u.profile_id) + '?v=' + (Date.parse(u.profile_updated_at) || 0) : '',
      badges: u.profile_id ? badgesForProfile(u.profile_id) : [],
      blockedByMe: blocked.has(u.id)
    };
  });
}
function dmUnreadCount(meId) {
  return store.db.prepare('SELECT COUNT(*) AS n FROM messages_dm WHERE recipient_id = ? AND read_at IS NULL').get(meId).n;
}
app.get('/api/comms', (req, res) => {
  const crew = dmCrewList(req.user.id);
  const threads = crew.map(function (c) {
    const last = store.db.prepare(`SELECT * FROM messages_dm
      WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
      ORDER BY created_at DESC LIMIT 1`).get(req.user.id, c.userId, c.userId, req.user.id);
    const unread = store.db.prepare(`SELECT COUNT(*) AS n FROM messages_dm
      WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL`).get(c.userId, req.user.id).n;
    return Object.assign({}, c, {
      unread,
      lastAt: last ? last.created_at : null,
      lastPreview: last ? digestPreview(last.body, 90) : '',
      lastFromMe: last ? last.sender_id === req.user.id : false,
      lastBroadcast: last ? !!last.is_broadcast : false
    });
  }).sort(function (a, b) {
    if (a.lastAt && b.lastAt) return String(b.lastAt).localeCompare(String(a.lastAt));
    if (a.lastAt) return -1;
    if (b.lastAt) return 1;
    return a.displayName.localeCompare(b.displayName);
  });
  res.json({
    me: Object.assign({ id: req.user.id, displayName: req.user.display_name }, dmStaffInfo(req.user)),
    broadcastMinClearance: DM_BROADCAST_MIN_CLEARANCE,
    unreadTotal: dmUnreadCount(req.user.id),
    threads
  });
});
app.get('/api/comms/unread', (req, res) => {
  res.json({ unread: dmUnreadCount(req.user.id) });
});
app.get('/api/comms/thread/:userId', (req, res) => {
  const other = store.db.prepare('SELECT id, username, display_name, active FROM users WHERE id = ?').get(req.params.userId);
  if (!other || other.id === req.user.id) return res.status(404).json({ error: 'Crew member not found.' });
  const now = new Date().toISOString();
  store.db.prepare(`UPDATE messages_dm SET read_at = ?
    WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL`).run(now, other.id, req.user.id);
  const messages = store.db.prepare(`SELECT * FROM messages_dm
    WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
    ORDER BY created_at ASC LIMIT 500`).all(req.user.id, other.id, other.id, req.user.id)
    .map(function (m) {
      return { id: m.id, fromMe: m.sender_id === req.user.id, body: m.body,
        broadcast: !!m.is_broadcast, createdAt: m.created_at, readAt: m.read_at };
    });
  const blockedByMe = !!store.db.prepare('SELECT 1 FROM dm_blocks WHERE blocker_id = ? AND blocked_id = ?').get(req.user.id, other.id);
  res.json({ other: { userId: other.id, username: other.username, displayName: other.display_name, active: !!other.active },
    blockedByMe, unreadTotal: dmUnreadCount(req.user.id), messages });
});
function dmBody(req, res) {
  const body = String(req.body && req.body.body || '').trim();
  if (!body) { res.status(400).json({ error: 'Write the message first.' }); return null; }
  if (body.length > 1000) { res.status(400).json({ error: 'Messages are capped at 1,000 characters.' }); return null; }
  return body;
}
app.post('/api/comms/send', (req, res) => {
  if (muteGuard(req, res)) return;
  if (rateGuard(req, res, 'dm')) return;
  const body = dmBody(req, res); if (body === null) return;
  const toId = String(req.body && req.body.toUserId || '');
  if (toId === req.user.id) return res.status(400).json({ error: 'You cannot message yourself. The Personal Log is better for that.' });
  const target = store.db.prepare('SELECT id, display_name FROM users WHERE id = ? AND active = 1').get(toId);
  if (!target) return res.status(404).json({ error: 'Crew member not found or not active.' });
  const blocked = store.db.prepare('SELECT 1 FROM dm_blocks WHERE blocker_id = ? AND blocked_id = ?').get(target.id, req.user.id);
  if (blocked) return res.status(403).json({ error: 'That message could not be delivered.' });
  const now = new Date().toISOString();
  const id = crypto.randomUUID();
  store.db.prepare(`INSERT INTO messages_dm (id, sender_id, recipient_id, body, is_broadcast, broadcast_group, created_at, read_at)
    VALUES (?, ?, ?, ?, 0, NULL, ?, NULL)`).run(id, req.user.id, target.id, body, now);
  processMentions(req, body, req.user.display_name + ' mentioned you in a message', 'inbox', req.user.id, target.id);
  res.status(201).json({ ok: true, id, createdAt: now });
});
app.post('/api/comms/broadcast', (req, res) => {
  if (muteGuard(req, res)) return;
  if (rateGuard(req, res, 'dm')) return;
  if (!dmStaffInfo(req.user).canBroadcast) {
    return res.status(403).json({ error: 'PM All is a staff option: administrators, Staff badge holders, or clearance CL' + DM_BROADCAST_MIN_CLEARANCE + ' and above.' });
  }
  const body = dmBody(req, res); if (body === null) return;
  const recipients = store.db.prepare('SELECT id FROM users WHERE active = 1 AND id <> ?').all(req.user.id);
  const now = new Date().toISOString();
  const group = crypto.randomUUID();
  const insert = store.db.prepare(`INSERT INTO messages_dm (id, sender_id, recipient_id, body, is_broadcast, broadcast_group, created_at, read_at)
    VALUES (?, ?, ?, ?, 1, ?, ?, NULL)`);
  let delivered = 0;
  recipients.forEach(function (r) {
    // A block still holds against broadcasts: quiet skip, sender not told who.
    const blocked = store.db.prepare('SELECT 1 FROM dm_blocks WHERE blocker_id = ? AND blocked_id = ?').get(r.id, req.user.id);
    if (blocked) return;
    insert.run(crypto.randomUUID(), req.user.id, r.id, body, group, now);
    delivered++;
  });
  res.status(201).json({ ok: true, delivered, createdAt: now });
});
app.post('/api/comms/block/:userId', (req, res) => {
  const other = store.db.prepare('SELECT id FROM users WHERE id = ?').get(req.params.userId);
  if (!other || other.id === req.user.id) return res.status(404).json({ error: 'Crew member not found.' });
  const block = !!(req.body && req.body.blocked);
  if (block) {
    store.db.prepare('INSERT OR IGNORE INTO dm_blocks (blocker_id, blocked_id, created_at) VALUES (?, ?, ?)')
      .run(req.user.id, other.id, new Date().toISOString());
  } else {
    store.db.prepare('DELETE FROM dm_blocks WHERE blocker_id = ? AND blocked_id = ?').run(req.user.id, other.id);
  }
  res.json({ ok: true, blockedByMe: block });
});

// ============================================================================
// CREW TRADING CARDS
// Collectible cards generated from crew profiles linked to active accounts.
// Claim your own card free; open one pack of 3 per station (UTC) day,
// weighted by rarity; duplicates trade crew-to-crew with accept/decline.
// Rarity follows rank: flag = Legendary, 4+ pips Epic, 3 Rare, 2 Uncommon,
// otherwise Common. Private quarters labels never print on a card.
// ============================================================================
function cardRarity(profile) {
  if (profile.rank_style === 'flag') return 'Legendary';
  if (profile.rank_pips >= 4) return 'Epic';
  if (profile.rank_pips === 3) return 'Rare';
  if (profile.rank_pips === 2) return 'Uncommon';
  return 'Common';
}
const CARD_RARITY_WEIGHT = { Common: 5, Uncommon: 4, Rare: 3, Epic: 2, Legendary: 1 };
function cardProfiles() {
  return store.db.prepare(`SELECT p.*, u.id AS user_id, u.username, u.created_at AS user_created_at,
      q.label AS quarters_label, q.door_status AS quarters_door
    FROM profiles p JOIN users u ON u.profile_id = p.id AND u.active = 1
    LEFT JOIN quarters q ON q.profile_id = p.id
    ORDER BY p.sort_order ASC, p.display_name COLLATE NOCASE ASC`).all();
}
function cardToApi(req, profile, index, ownedCount) {
  const showQuarters = profile.quarters_label &&
    (profile.quarters_door !== 'private' || req.user.role === 'admin' || req.user.profile_id === profile.id);
  let service = [], awards = [];
  try { service = JSON.parse(profile.service_json || '[]'); } catch (e) {}
  try { awards = JSON.parse(profile.awards_json || '[]'); } catch (e) {}
  return {
    profileId: profile.id,
    cardNumber: index + 1,
    displayName: profile.display_name,
    username: profile.username,
    initials: profile.initials,
    avatarUrl: profile.avatar_file ? '/api/avatar/' + encodeURIComponent(profile.id) + '?v=' + (Date.parse(profile.updated_at) || 0) : '',
    badges: badgesForProfile(profile.id),
    position: profile.position,
    department: profile.department,
    status: profile.status,
    rankPips: profile.rank_pips,
    rankStyle: ['flag','cadet'].includes(profile.rank_style) ? profile.rank_style : 'standard',
    hollow: !!profile.hollow,
    brass: !!profile.brass,
    rarity: cardRarity(profile),
    quartersLabel: showQuarters ? profile.quarters_label : '',
    bio: profile.bio,
    serviceCount: Array.isArray(service) ? service.length : 0,
    awardsCount: Array.isArray(awards) ? awards.length : 0,
    service: Array.isArray(service) ? service.slice(0, 6) : [],
    awards: Array.isArray(awards) ? awards.slice(0, 6) : [],
    joinedAt: profile.user_created_at,
    owned: ownedCount || 0,
    isMine: req.user.profile_id === profile.id
  };
}
function ownedCounts(userId) {
  const map = {};
  store.db.prepare('SELECT profile_id, count FROM card_collection WHERE user_id = ?')
    .all(userId).forEach(function (row) { map[row.profile_id] = row.count; });
  return map;
}
function addCard(userId, profileId, delta) {
  const now = new Date().toISOString();
  const existing = store.db.prepare('SELECT count FROM card_collection WHERE user_id = ? AND profile_id = ?')
    .get(userId, profileId);
  if (existing) {
    const next = existing.count + delta;
    if (next < 0) throw new Error('Card count would go negative.');
    store.db.prepare('UPDATE card_collection SET count = ?, updated_at = ? WHERE user_id = ? AND profile_id = ?')
      .run(next, now, userId, profileId);
    return next;
  }
  if (delta < 0) throw new Error('Card not owned.');
  store.db.prepare(`INSERT INTO card_collection (user_id, profile_id, count, first_collected_at, updated_at)
    VALUES (?, ?, ?, ?, ?)`).run(userId, profileId, delta, now, now);
  return delta;
}
function stationDate() { return new Date().toISOString().slice(0, 10); }
function tradeToApi(trade, names) {
  return {
    id: trade.id,
    fromUserId: trade.from_user_id,
    fromName: names[trade.from_user_id] || 'Crew',
    toUserId: trade.to_user_id,
    toName: names[trade.to_user_id] || 'Crew',
    offerProfileId: trade.offer_profile_id,
    offerName: names['profile:' + trade.offer_profile_id] || 'Card',
    requestProfileId: trade.request_profile_id,
    requestName: names['profile:' + trade.request_profile_id] || 'Card',
    status: trade.status,
    createdAt: trade.created_at,
    respondedAt: trade.responded_at
  };
}
function cardNames() {
  const names = {};
  store.db.prepare('SELECT id, display_name FROM users').all()
    .forEach(function (u) { names[u.id] = u.display_name; });
  store.db.prepare('SELECT id, display_name FROM profiles').all()
    .forEach(function (p) { names['profile:' + p.id] = p.display_name; });
  return names;
}
app.get('/api/cards', (req, res) => {
  const profiles = cardProfiles();
  const owned = ownedCounts(req.user.id);
  const me = store.db.prepare('SELECT card_pack_date FROM users WHERE id = ?').get(req.user.id);
  const today = stationDate();
  const names = cardNames();
  const incoming = store.db.prepare(`SELECT * FROM card_trades
    WHERE to_user_id = ? AND status = 'pending' ORDER BY created_at ASC`).all(req.user.id);
  const outgoing = store.db.prepare(`SELECT * FROM card_trades
    WHERE from_user_id = ? ORDER BY created_at DESC LIMIT 20`).all(req.user.id);
  // Trade partners: active crew (not me) with their duplicate profile ids.
  const crew = store.db.prepare(`SELECT id, username, display_name, profile_id FROM users
    WHERE active = 1 AND id <> ? ORDER BY display_name COLLATE NOCASE ASC`).all(req.user.id)
    .map(function (u) {
      const counts = ownedCounts(u.id);
      return {
        userId: u.id, username: u.username, displayName: u.display_name, profileId: u.profile_id,
        duplicates: Object.keys(counts).filter(function (pid) { return counts[pid] > 1; })
      };
    });
  const cards = CREW_CARDS_HELD ? [] : profiles.map(function (p, i) { return cardToApi(req, p, i, owned[p.id] || 0); });
  res.json({
    crewCardsHeld: CREW_CARDS_HELD,
    cards,
    summary: {
      totalCards: cards.length,
      ownedKinds: cards.filter(function (c) { return c.owned > 0; }).length,
      totalOwned: cards.reduce(function (sum, c) { return sum + c.owned; }, 0),
      duplicates: cards.filter(function (c) { return c.owned > 1; }).length
    },
    pack: { available: !CREW_CARDS_HELD && (!me || me.card_pack_date !== today), lastClaimDate: me ? me.card_pack_date : null, stationDate: today },
    trades: CREW_CARDS_HELD ? { incoming: [], outgoing: [] } : {
      incoming: incoming.map(function (t) { return tradeToApi(t, names); }),
      outgoing: outgoing.map(function (t) { return tradeToApi(t, names); })
    },
    crew: CREW_CARDS_HELD ? [] : crew,
    special: specialCardsFor(req.user.id)
  });
});
app.post('/api/cards/claim-own', (req, res) => {
  if (CREW_CARDS_HELD) return crewCardsHeld(res);
  if (!req.user.profile_id) return res.status(409).json({ error: 'Your account has no crew profile card yet.' });
  const owned = ownedCounts(req.user.id);
  if ((owned[req.user.profile_id] || 0) > 0) {
    return res.status(409).json({ error: 'You already have your own card.' });
  }
  addCard(req.user.id, req.user.profile_id, 1);
  grantAchievement(req.user.id, 'own-card', 5, 'Achievement: claimed your own card');
  res.status(201).json({ ok: true });
});
app.post('/api/cards/pack', (req, res) => {
  if (CREW_CARDS_HELD) return crewCardsHeld(res);
  const profiles = cardProfiles();
  if (!profiles.length) return res.status(409).json({ error: 'No crew cards exist yet.' });
  const today = stationDate();
  const me = store.db.prepare('SELECT card_pack_date FROM users WHERE id = ?').get(req.user.id);
  if (me && me.card_pack_date === today) {
    return res.status(429).json({ error: 'You already opened today’s pack. Next pack tomorrow (Station Time).' });
  }
  const pool = [];
  profiles.forEach(function (p) {
    const weight = CARD_RARITY_WEIGHT[cardRarity(p)] || 1;
    for (let i = 0; i < weight; i++) pool.push(p);
  });
  const drawn = [];
  store.withTransaction(function () {
    // Re-check inside the transaction so a double-tap cannot open two packs.
    const fresh = store.db.prepare('SELECT card_pack_date FROM users WHERE id = ?').get(req.user.id);
    if (fresh && fresh.card_pack_date === today) {
      const err = new Error('You already opened today’s pack. Next pack tomorrow (Station Time).');
      err.status = 429;
      throw err;
    }
    store.db.prepare('UPDATE users SET card_pack_date = ? WHERE id = ?').run(today, req.user.id);
    for (let i = 0; i < 3; i++) {
      const pick = pool[Math.floor(Math.random() * pool.length)];
      addCard(req.user.id, pick.id, 1);
      drawn.push(pick.id);
    }
  });
  grantAchievement(req.user.id, 'first-pack', 5, 'Achievement: opened your first pack');
  const owned = ownedCounts(req.user.id);
  const byId = {};
  profiles.forEach(function (p, i) { byId[p.id] = cardToApi(req, p, i, owned[p.id] || 0); });
  res.status(201).json({ drawn: drawn.map(function (id) { return byId[id]; }) });
});
app.post('/api/cards/trades', (req, res) => {
  if (CREW_CARDS_HELD) return crewCardsHeld(res);
  const toUserId = String((req.body && req.body.toUserId) || '');
  const offerProfileId = String((req.body && req.body.offerProfileId) || '');
  const requestProfileId = String((req.body && req.body.requestProfileId) || '');
  if (toUserId === req.user.id) return res.status(400).json({ error: 'You cannot trade with yourself.' });
  const target = store.db.prepare('SELECT id, display_name FROM users WHERE id = ? AND active = 1').get(toUserId);
  if (!target) return res.status(404).json({ error: 'That crew member was not found.' });
  if (!offerProfileId || !requestProfileId || offerProfileId === requestProfileId) {
    return res.status(400).json({ error: 'Pick two different cards to trade.' });
  }
  const mine = ownedCounts(req.user.id);
  const theirs = ownedCounts(toUserId);
  if ((mine[offerProfileId] || 0) < 2) {
    return res.status(409).json({ error: 'You need a duplicate of the offered card to trade it.' });
  }
  if ((theirs[requestProfileId] || 0) < 2) {
    return res.status(409).json({ error: target.display_name + ' does not have a duplicate of that card.' });
  }
  const pending = store.db.prepare(`SELECT id FROM card_trades
    WHERE from_user_id = ? AND to_user_id = ? AND status = 'pending'`).get(req.user.id, toUserId);
  if (pending) return res.status(409).json({ error: 'You already have a pending trade with ' + target.display_name + '.' });
  const trade = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 10),
    from_user_id: req.user.id, to_user_id: toUserId,
    offer_profile_id: offerProfileId, request_profile_id: requestProfileId,
    status: 'pending', created_at: new Date().toISOString(), responded_at: null
  };
  store.db.prepare(`INSERT INTO card_trades
    (id, from_user_id, to_user_id, offer_profile_id, request_profile_id, status, created_at, responded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(trade.id, trade.from_user_id, trade.to_user_id, trade.offer_profile_id,
      trade.request_profile_id, trade.status, trade.created_at, trade.responded_at);
  res.status(201).json({ trade: tradeToApi(trade, cardNames()) });
});
function respondToTrade(req, res, decision) {
  if (CREW_CARDS_HELD) return crewCardsHeld(res);
  const trade = store.db.prepare('SELECT * FROM card_trades WHERE id = ?').get(req.params.id) || null;
  if (!trade) return res.status(404).json({ error: 'Trade not found.' });
  if (decision === 'cancelled') {
    if (trade.from_user_id !== req.user.id && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Only the crew member who proposed the trade can cancel it.' });
    }
  } else if (trade.to_user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the crew member who received the offer can answer it.' });
  }
  if (trade.status !== 'pending') {
    return res.status(409).json({ error: 'This trade has already been answered.', trade: tradeToApi(trade, cardNames()) });
  }
  const now = new Date().toISOString();
  if (decision === 'accepted') {
    try {
      store.withTransaction(function () {
        const fromCounts = ownedCounts(trade.from_user_id);
        const toCounts = ownedCounts(trade.to_user_id);
        if ((fromCounts[trade.offer_profile_id] || 0) < 2 ||
            (toCounts[trade.request_profile_id] || 0) < 2) {
          const err = new Error('One side no longer has a duplicate of the traded card.');
          err.status = 409;
          throw err;
        }
        addCard(trade.from_user_id, trade.offer_profile_id, -1);
        addCard(trade.to_user_id, trade.offer_profile_id, 1);
        addCard(trade.to_user_id, trade.request_profile_id, -1);
        addCard(trade.from_user_id, trade.request_profile_id, 1);
        store.db.prepare(`UPDATE card_trades SET status = 'accepted', responded_at = ? WHERE id = ?`)
          .run(now, trade.id);
      });
    } catch (e) {
      if (e.status === 409) {
        store.db.prepare(`UPDATE card_trades SET status = 'expired', responded_at = ? WHERE id = ? AND status = 'pending'`)
          .run(now, trade.id);
        return res.status(409).json({ error: e.message + ' The trade has expired.' });
      }
      throw e;
    }
  } else {
    store.db.prepare('UPDATE card_trades SET status = ?, responded_at = ? WHERE id = ?')
      .run(decision, now, trade.id);
  }
  if (decision === 'accepted') {
    grantAchievement(trade.from_user_id, 'first-trade', 10, 'Achievement: completed your first trade');
    grantAchievement(trade.to_user_id, 'first-trade', 10, 'Achievement: completed your first trade');
  }
  const fresh = store.db.prepare('SELECT * FROM card_trades WHERE id = ?').get(trade.id);
  res.json({ trade: tradeToApi(fresh, cardNames()) });
}
app.post('/api/cards/trades/:id/accept', (req, res) => respondToTrade(req, res, 'accepted'));
app.post('/api/cards/trades/:id/decline', (req, res) => respondToTrade(req, res, 'declined'));
app.post('/api/cards/trades/:id/cancel', (req, res) => respondToTrade(req, res, 'cancelled'));

// Special cards (non-crew): catalog + ownership. First: Air From My Lungs.
const SPECIAL_CARDS = [
  { key: 'air-from-my-lungs', name: 'Air From My Lungs', rarity: 'Legendary', set: 'One Liners',
    icon: '🫙', blurb: 'Bottled fresh, personally exhaled. A gift of truly incalculable value.',
    how: 'Buy or receive the Air From My Lungs gift in the Promenade Shop.' },
  { key: 'leaf-on-the-wind', name: 'Leaf on the Wind', rarity: 'Epic', set: 'One Liners',
    icon: '🍃', blurb: 'Pressed flat, carried far. For the pilot who flies by feel — watch how they soar.',
    how: 'Buy or receive the Leaf on the Wind gift in the Promenade Shop.' },
  { key: 'how-you-get-ants', name: "That's How You Get Ants", rarity: 'Epic', set: 'One Liners',
    icon: '🐜', blurb: '',
    how: "Buy or receive the That's How You Get Ants gift in the Promenade Shop." },
  { key: 'tis-but-a-scratch', name: "'Tis But a Scratch", rarity: 'Epic', set: 'One Liners',
    icon: '⚔️', blurb: '',
    how: "Buy or receive the 'Tis But a Scratch gift in the Promenade Shop." },
  { key: 'quarks', name: "Quark's", rarity: 'Epic', set: 'Places',
    icon: '🎲', blurb: '',
    how: "Buy or receive the Quark's gift in the Promenade Shop." },
  { key: 'ground-control', name: 'Ground Control', rarity: 'Epic', set: 'Places',
    icon: '☕', blurb: '',
    how: 'Buy or receive the Ground Control gift in the Promenade Shop.' },
  { key: 'mots', name: "Mot's", rarity: 'Rare', set: 'Places',
    icon: '✂️', blurb: '',
    how: "Buy or receive the Mot's gift in the Promenade Shop." },
  { key: 'ten-forward', name: 'Ten Forward', rarity: 'Legendary', set: 'Places',
    icon: '🥂', blurb: '',
    how: 'Buy or receive the Ten Forward gift in the Promenade Shop.' },
  { key: 'horgahn', name: "Horga'hn", rarity: 'Epic', set: 'Objects',
    icon: '🗿', blurb: '',
    how: "Buy or receive the Horga'hn gift in the Promenade Shop." },
  { key: 'self-sealing-stem-bolt', name: 'Self-Sealing Stem Bolt', rarity: 'Epic', set: 'Objects',
    icon: '🔩', blurb: '',
    how: 'Buy or receive the Self-Sealing Stem Bolt gift in the Promenade Shop.' },
  { key: 'padd', name: 'PADD', rarity: 'Common', set: 'Objects',
    icon: '📟', blurb: '',
    how: 'Buy or receive the PADD gift in the Promenade Shop.' },
  { key: 'make-it-so', name: 'Make It So', rarity: 'Legendary', set: 'One Liners',
    icon: '🚀', blurb: '',
    how: 'Buy or receive the Make It So gift in the Promenade Shop.' },
  { key: 'live-long-and-prosper', name: 'Live Long and Prosper', rarity: 'Legendary', set: 'One Liners',
    icon: '🖖', blurb: '',
    how: 'Buy or receive the Live Long and Prosper gift in the Promenade Shop.' },
  { key: 'second-star-to-the-right', name: 'Second Star to the Right...', rarity: 'Legendary', set: 'One Liners',
    icon: '🌠', blurb: '',
    how: 'Buy or receive the Second Star to the Right... gift in the Promenade Shop.' },
  { key: 'to-boldly-go', name: 'To Boldly Go', rarity: 'Legendary', set: 'One Liners',
    icon: '🌌', blurb: '',
    how: 'Buy or receive the To Boldly Go gift in the Promenade Shop.' },
  { key: 'kurlan-naiskos', name: 'Kurlan Naiskos', rarity: 'Epic', set: 'Objects',
    icon: '🏺', blurb: '',
    how: 'Buy or receive the Kurlan Naiskos gift in the Promenade Shop.' },
  { key: 'lirpa', name: 'Lirpa', rarity: 'Epic', set: 'Weapons',
    icon: '🪓', blurb: '',
    how: 'Buy or receive the Lirpa gift in the Promenade Shop.' },
  { key: 'phaser', name: 'Phaser', rarity: 'Rare', set: 'Weapons',
    icon: '🔫', blurb: '',
    how: 'Buy or receive the Phaser gift in the Promenade Shop.' },
  { key: 'batleth', name: "Bat'leth", rarity: 'Epic', set: 'Weapons',
    icon: '⚔️', blurb: '',
    how: "Buy or receive the Bat'leth gift in the Promenade Shop." },
  { key: 'ferengi-energy-whip', name: 'Ferengi Energy Whip', rarity: 'Rare', set: 'Weapons',
    icon: '⚡', blurb: '',
    how: 'Buy or receive the Ferengi Energy Whip gift in the Promenade Shop.' }
];
// Shop gift item -> special card granted on buy and on gift receipt.
const GIFT_SPECIAL_CARDS = { 'gift-air': 'air-from-my-lungs', 'gift-leaf': 'leaf-on-the-wind',
  'gift-ants': 'how-you-get-ants', 'gift-scratch': 'tis-but-a-scratch',
  'gift-quarks': 'quarks', 'gift-ground-control': 'ground-control',
  'gift-mots': 'mots', 'gift-ten-forward': 'ten-forward',
  'gift-horgahn': 'horgahn', 'gift-stem-bolt': 'self-sealing-stem-bolt',
  'gift-padd': 'padd',
  'gift-make-it-so': 'make-it-so', 'gift-live-long-and-prosper': 'live-long-and-prosper',
  'gift-second-star-to-the-right': 'second-star-to-the-right', 'gift-to-boldly-go': 'to-boldly-go',
  'gift-kurlan-naiskos': 'kurlan-naiskos',
  'gift-lirpa': 'lirpa', 'gift-phaser': 'phaser',
  'gift-batleth': 'batleth', 'gift-ferengi-energy-whip': 'ferengi-energy-whip' };
function addSpecialCard(userId, cardKey, delta) {
  const now = new Date().toISOString();
  const existing = store.db.prepare('SELECT count FROM user_special_cards WHERE user_id = ? AND card_key = ?')
    .get(userId, cardKey);
  if (existing) {
    if (existing.count + delta < 0) throw new Error('Special card count would go negative.');
    store.db.prepare('UPDATE user_special_cards SET count = count + ? WHERE user_id = ? AND card_key = ?')
      .run(delta, userId, cardKey);
  } else {
    if (delta < 0) throw new Error('Special card not owned.');
    store.db.prepare(`INSERT INTO user_special_cards (user_id, card_key, count, first_acquired_at)
      VALUES (?, ?, ?, ?)`).run(userId, cardKey, delta, now);
  }
}
function specialCardCount(userId, cardKey) {
  const row = store.db.prepare('SELECT count FROM user_special_cards WHERE user_id = ? AND card_key = ?')
    .get(userId, cardKey);
  return row ? row.count : 0;
}
function specialCardsFor(userId) {
  const owned = {};
  store.db.prepare('SELECT card_key, count FROM user_special_cards WHERE user_id = ?')
    .all(userId).forEach(function (row) { owned[row.card_key] = row.count; });
  return SPECIAL_CARDS.map(function (card) {
    return Object.assign({}, card, { owned: owned[card.key] || 0 });
  });
}

// --- Majel test module: FAQ + own latinum balance (Dec 18, 2026) ------------
// Bounded module, not an agent: rules-based matching over approved FAQ
// text in majel.js, plus the signed-in asker's OWN balance read from
// the session user id — the request body cannot name another member,
// and no other member data is read. No posting, no writes at all.
// Behind STARS_MAJEL_TEST; when off, the route answers 404 like any
// unknown API path. Auth: the global guard has already required a
// signed-in account before this handler runs.
app.post('/api/majel/ask', (req, res) => {
  if (!MAJEL_TEST_ENABLED) return res.status(404).json({ error: 'Not found.' });
  if (!req.user) return res.status(401).json({ error: 'Sign in required.' });
  const query = req.body && typeof req.body.query === 'string' ? req.body.query : '';
  if (!query.trim() || query.length > 300) {
    return res.status(400).json({ error: 'Ask a short question (300 characters or fewer).' });
  }
  ensureWelcomeGrant(req.user.id);
  const result = majel.answerQuery(query, latinumBalance(req.user.id));
  res.json({
    ok: true,
    kind: result.kind,
    id: result.id,
    question: result.question,
    answer: result.answer,
    ...(result.kind === 'balance' ? { balance: result.balance } : {}),
    suggestions: majel.suggestedQuestions()
  });
});

// --- Promenade shop + wallet -------------------------------------------------
app.get('/api/shop', (req, res) => {
  const adminPreview = req.user.role === 'admin';
  ensureWelcomeGrant(req.user.id);
  const profiles = cardProfiles();
  const owned = ownedCounts(req.user.id);
  const items = ownedItems(req.user.id);
  const names = cardNames();
  const today = stationDate();
  const trivia = dailyTrivia(today);
  const answers = {};
  store.db.prepare('SELECT question_index, correct FROM trivia_answers WHERE user_id = ? AND station_date = ?')
    .all(req.user.id, today).forEach(function (row) { answers[row.question_index] = !!row.correct; });
  const scav = scavengerFor(today);
  const found = store.db.prepare('SELECT * FROM scavenger_finds WHERE user_id = ? AND week_key = ?')
    .get(req.user.id, scav.weekKey);
  const duty = store.db.prepare(`SELECT id FROM latinum_ledger WHERE ref = ?`)
    .get('duty:' + today + ':' + req.user.id);
  res.json({
    balance: latinumBalance(req.user.id),
    earnedToday: earnedToday(req.user.id),
    earnCap: LATINUM_DAILY_EARN_CAP,
    earningLive: LATINUM_EARNING_LIVE,
    spendingHeld: SPENDING_HELD,
    giftDecorLive: GIFT_DECOR_SPENDING_LIVE,
    adminPreview,
    crewCardsHeld: CREW_CARDS_HELD,
    // The Gilded Stem Bolt: gifts + quarters decorations are buyable by
    // crew (Dec 18, 2026); titles/cards/packs stay held (buyable:false,
    // and the buy handler refuses them server-side regardless of UI).
    shopName: 'The Gilded Stem Bolt',
    browseOnly: false,
    catalog: SHOP_CATALOG.filter(function (item) { return !CREW_CARDS_HELD || (item.id !== 'booster-pack' && item.kind !== 'foil'); }).map(function (item) {
      return Object.assign({}, item, { owned: items[item.id] || 0,
        buyable: adminPreview || (GIFT_DECOR_SPENDING_LIVE && CREW_BUYABLE_KINDS.indexOf(item.kind) !== -1) });
    }),
    singles: (!adminPreview || CREW_CARDS_HELD) ? [] : profiles.map(function (p, i) {
      const card = cardToApi(req, p, i, owned[p.id] || 0);
      return Object.assign(card, { price: CARD_SINGLE_PRICES[card.rarity] });
    }),
    // Aggregate gift count for the nav label; crew also see their own
    // inventory now that gift/decor spending is live.
    giftCount: Object.keys(items).reduce(function (sum, itemId) {
      return sum + ((shopItem(itemId) || {}).kind === 'gift' ? items[itemId] : 0);
    }, 0),
    inventory: Object.keys(items).map(function (itemId) {
      return { itemId, name: itemDisplayName(itemId, names), count: items[itemId],
        kind: (shopItem(itemId) || {}).kind || (itemId.indexOf('foil:') === 0 ? 'foil' : 'item') };
    }).sort(function (a, b) { return a.name.localeCompare(b.name); }),
    ledger: store.db.prepare(`SELECT amount, kind, reason, created_at FROM latinum_ledger
      WHERE user_id = ? ORDER BY created_at DESC LIMIT 20`).all(req.user.id)
      .map(function (row) { return { amount: row.amount, kind: row.kind, reason: row.reason, at: row.created_at }; }),
    achievements: store.db.prepare('SELECT achievement_key, granted_at FROM user_achievements WHERE user_id = ? ORDER BY granted_at ASC')
      .all(req.user.id).map(function (row) { return { key: row.achievement_key, at: row.granted_at }; }),
    trivia: {
      date: today,
      questions: trivia.map(function (t) {
        const answered = Object.prototype.hasOwnProperty.call(answers, t.slot);
        return {
          slot: t.slot, question: t.question,
          choices: t.order.map(function (choiceIndex, position) {
            return { id: position, text: TRIVIA_BANK[t.bankIndex].choices[choiceIndex] };
          }),
          answered, correct: answered ? answers[t.slot] : null
        };
      })
    },
    dutyReported: !!duty,
    scavenger: adminPreview ? { clue: scav.clue, weekKey: scav.weekKey, found: !!found } : { held: true, found: false },
    crew: store.db.prepare(`SELECT id, username, display_name FROM users
      WHERE active = 1 AND id <> ? ORDER BY display_name COLLATE NOCASE ASC`).all(req.user.id)
      .map(function (u) { return { userId: u.id, username: u.username, displayName: u.display_name }; })
  });
});
app.post('/api/shop/buy', (req, res) => {
  const itemId = String((req.body && req.body.itemId) || '');
  // Category-precise held check (Dec 18, 2026): non-admin crew may buy
  // gifts and quarters decorations only. Cards/packs/foil/singles and
  // titles are refused here, server-side, whatever the UI shows.
  if (!req.user || req.user.role !== 'admin') {
    if (itemId.indexOf('single:') === 0 || itemId === 'booster-pack' || itemId === 'foil-card') return crewCardsHeld(res);
    const wanted = shopItem(itemId);
    if (!GIFT_DECOR_SPENDING_LIVE || !wanted || CREW_BUYABLE_KINDS.indexOf(wanted.kind) === -1) return heldResponse(res);
  }
  const idempotencyKey = String((req.body && req.body.idempotencyKey) || '').slice(0, 80);
  const ref = idempotencyKey ? 'purchase:' + req.user.id + ':' + idempotencyKey : null;
  if (ref) {
    const prior = store.db.prepare('SELECT id FROM latinum_ledger WHERE ref = ?').get(ref);
    if (prior) return res.json({ ok: true, duplicate: true, balance: latinumBalance(req.user.id) });
  }
  if (CREW_CARDS_HELD && (itemId.indexOf('single:') === 0 || itemId === 'booster-pack' || itemId === 'foil-card')) return crewCardsHeld(res);
  try {
    let result = {};
    store.withTransaction(function () {
      if (itemId.indexOf('single:') === 0) {
        const profileId = itemId.slice(7);
        const profiles = cardProfiles();
        const index = profiles.findIndex(function (p) { return p.id === profileId; });
        if (index < 0) { const err = new Error('That card is not for sale.'); err.status = 404; throw err; }
        const price = CARD_SINGLE_PRICES[cardRarity(profiles[index])];
        spendLatinum(req.user.id, price, 'shop', 'Bought card: ' + profiles[index].display_name, ref);
        addCard(req.user.id, profileId, 1);
        result = { bought: profiles[index].display_name + ' card', price };
        return;
      }
      const item = shopItem(itemId);
      if (!item) { const err = new Error('That item is not in the shop.'); err.status = 404; throw err; }
      if (item.id === 'booster-pack') {
        const todayRef = 'shop-pack:' + stationDate() + ':' + req.user.id;
        const already = store.db.prepare('SELECT id FROM latinum_ledger WHERE ref = ?').get(todayRef);
        if (already) { const err = new Error('One shop booster pack per day. Come back tomorrow.'); err.status = 429; throw err; }
        spendLatinum(req.user.id, item.price, 'shop', 'Bought: ' + item.name, ref);
        const packMark = ledgerAdd(req.user.id, 0, 'shop-pack', 'Shop booster pack opened', todayRef);
        if (!packMark.applied) {
          const err = new Error('One shop booster pack per day. Come back tomorrow.');
          err.status = 429;
          throw err;
        }
        const profiles = cardProfiles();
        const pool = [];
        profiles.forEach(function (p) {
          const weight = CARD_RARITY_WEIGHT[cardRarity(p)] || 1;
          for (let i = 0; i < weight; i++) pool.push(p);
        });
        const drawn = [];
        for (let i = 0; i < 3; i++) {
          const pick = pool[Math.floor(Math.random() * pool.length)];
          addCard(req.user.id, pick.id, 1);
          drawn.push(pick.display_name);
        }
        result = { bought: item.name, price: item.price, drawn };
        return;
      }
      if (item.kind === 'foil') {
        const profiles = cardProfiles();
        if (!profiles.length) { const err = new Error('No crew cards exist yet.'); err.status = 409; throw err; }
        spendLatinum(req.user.id, item.price, 'shop', 'Bought: ' + item.name, ref);
        const pick = profiles[Math.floor(Math.random() * profiles.length)];
        addItem(req.user.id, 'foil:' + pick.id, 1);
        result = { bought: 'Foil Edition — ' + pick.display_name, price: item.price };
        return;
      }
      spendLatinum(req.user.id, item.price, 'shop', 'Bought: ' + item.name, ref);
      addItem(req.user.id, item.id, 1);
      if (GIFT_SPECIAL_CARDS[item.id]) addSpecialCard(req.user.id, GIFT_SPECIAL_CARDS[item.id], 1);
      result = { bought: item.name, price: item.price };
    });
    grantAchievement(req.user.id, 'first-purchase', 5, 'Achievement: first shop purchase');
    res.status(201).json(Object.assign({ ok: true, balance: latinumBalance(req.user.id) }, result));
  } catch (e) {
    // Intentional, user-facing errors carry a status and a safe message;
    // anything else is logged server-side and answered generically so
    // internal details never reach the client.
    if (e.status) return res.status(e.status).json({ error: e.message });
    console.error('  Shop purchase failed: ' + (e.stack || e.message));
    return res.status(500).json({ error: 'Purchase failed.' });
  }
});
// Gifts land on doorsteps, so they share the doorstep daily limit
// (DOORSTEP_DAILY_LIMIT). Counted in the meta kv table per sender per
// station day — the doorstep-note count alone would miss gifts to crew
// without quarters, which leave no note.
const GIFT_DAILY_LIMIT = 10;
app.post('/api/shop/gift', (req, res) => {
  if (!GIFT_DECOR_SPENDING_LIVE && spendingHeldGuard(req, res)) return;
  if (muteGuard(req, res)) return;
  const itemId = String((req.body && req.body.itemId) || '');
  const toUserId = String((req.body && req.body.toUserId) || '');
  const item = shopItem(itemId);
  if (!item || item.kind !== 'gift') return res.status(400).json({ error: 'That is not a gift item.' });
  if (toUserId === req.user.id) return res.status(400).json({ error: 'Keep it for yourself, or pick another crew member.' });
  const target = store.db.prepare('SELECT * FROM users WHERE id = ? AND active = 1').get(toUserId);
  if (!target) return res.status(404).json({ error: 'That crew member was not found.' });
  const items = ownedItems(req.user.id);
  if (!(items[itemId] > 0)) return res.status(409).json({ error: 'You do not own that gift. Buy it first.' });
  const giftCountKey = 'gift-count:' + stationDate() + ':' + req.user.id;
  const giftsToday = parseInt(store.getMeta(giftCountKey) || '0', 10) || 0;
  if (giftsToday >= GIFT_DAILY_LIMIT) {
    return res.status(429).json({ error: 'That is enough gifts for one day. Try again tomorrow.' });
  }
  store.withTransaction(function () {
    addItem(req.user.id, itemId, -1);
    addItem(toUserId, itemId, 1);
    // The special card transfers with the gift; it is never minted by
    // gifting (Dec 15, 2026 review, M6 — bouncing one gift between two
    // members used to mint +1 card per transfer). Buying the gift is
    // what creates the card. If the sender somehow holds the item
    // without the card, no card is granted.
    const cardKey = GIFT_SPECIAL_CARDS[itemId];
    if (cardKey && specialCardCount(req.user.id, cardKey) > 0) {
      addSpecialCard(req.user.id, cardKey, -1);
      addSpecialCard(toUserId, cardKey, 1);
    }
    store.setMeta(giftCountKey, String(giftsToday + 1));
    store.db.prepare("DELETE FROM meta WHERE key LIKE 'gift-count:%' AND key NOT LIKE ?")
      .run('gift-count:' + stationDate() + ':%');
    // Land it on their doorstep if they have quarters.
    if (target.profile_id) {
      const quarters = store.db.prepare('SELECT * FROM quarters WHERE profile_id = ?').get(target.profile_id);
      if (quarters) {
        store.db.prepare(`INSERT INTO doorstep_notes
          (id, quarters_id, occupant_profile_id, author_user_id, author_username, author_name, body, created_at, read_at, removed_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)`)
          .run(Date.now().toString(36) + Math.random().toString(36).slice(2, 10), quarters.id, target.profile_id,
            req.user.id, req.user.username, req.user.display_name,
            '🎁 ' + req.user.display_name + ' sent you ' + (/^[aeiou]/i.test(item.name) ? 'an ' : 'a ') + item.name + ' from the Promenade shop.',
            new Date().toISOString());
      }
    }
  });
  res.status(201).json({ ok: true, sent: item.name, toName: target.display_name });
});
app.post('/api/duty/report', (req, res) => {
  const today = stationDate();
  const result = earnLatinum(req.user.id, 5, 'duty', 'Reported for duty', 'duty:' + today + ':' + req.user.id);
  if (!result.paid) {
    return res.status(409).json({ error: result.capped ? 'Daily earn cap reached.' : 'Already reported for duty today.', balance: result.balance });
  }
  res.status(201).json({ ok: true, paid: result.paid, balance: result.balance });
});
app.post('/api/trivia/answer', (req, res) => {
  const slot = parseInt(req.body && req.body.slot, 10);
  const choiceId = parseInt(req.body && req.body.choiceId, 10);
  const today = stationDate();
  const questions = dailyTrivia(today);
  const question = questions.find(function (t) { return t.slot === slot; });
  if (!question || !(choiceId >= 0 && choiceId < question.order.length)) {
    return res.status(400).json({ error: 'Pick an answer.' });
  }
  const existing = store.db.prepare(`SELECT correct FROM trivia_answers
    WHERE user_id = ? AND station_date = ? AND question_index = ?`).get(req.user.id, today, slot);
  if (existing) return res.status(409).json({ error: 'Already answered today.', correct: !!existing.correct });
  const chosenBankIndex = question.order[choiceId];
  const correct = chosenBankIndex === TRIVIA_BANK[question.bankIndex].answer;
  store.db.prepare(`INSERT INTO trivia_answers (user_id, station_date, question_index, correct, created_at)
    VALUES (?, ?, ?, ?, ?)`).run(req.user.id, today, slot, correct ? 1 : 0, new Date().toISOString());
  let paid = 0, balance = latinumBalance(req.user.id);
  if (correct) {
    const result = earnLatinum(req.user.id, 10, 'trivia', 'Trivia correct', 'trivia:' + today + ':' + slot + ':' + req.user.id);
    paid = result.paid; balance = result.balance;
    const totalCorrect = store.db.prepare('SELECT COUNT(*) AS n FROM trivia_answers WHERE user_id = ? AND correct = 1')
      .get(req.user.id).n;
    if (totalCorrect >= 10) grantAchievement(req.user.id, 'trivia-10', 25, 'Achievement: 10 trivia answers correct');
    balance = latinumBalance(req.user.id);
  }
  res.status(201).json({ correct, paid, balance,
    correctAnswer: TRIVIA_BANK[question.bankIndex].choices[TRIVIA_BANK[question.bankIndex].answer] });
});
// Wrong guesses are capped per member per week (Dec 15, 2026 review, M7:
// the hidden deck is 1 of 8, so uncapped guessing finds it in ≤8 tries
// and the clue means nothing). Attempts persist in the meta kv table —
// no schema change — keyed by week, pruned when a new week starts.
const SCAVENGE_MAX_WRONG_GUESSES = 3;
app.post('/api/scavenge', (req, res) => {
  if (spendingHeldGuard(req, res)) return;
  if (CREW_CARDS_HELD) return crewCardsHeld(res);
  const deck = parseInt(req.body && req.body.deck, 10);
  if (!Number.isInteger(deck) || deck < 1 || deck > 8) {
    return res.status(400).json({ error: 'Pick a deck to search.' });
  }
  const today = stationDate();
  const scav = scavengerFor(today);
  const existing = store.db.prepare('SELECT * FROM scavenger_finds WHERE user_id = ? AND week_key = ?')
    .get(req.user.id, scav.weekKey);
  if (existing) return res.json({ found: true, alreadyFound: true });
  const attemptsKey = 'scavenge-attempts:' + scav.weekKey + ':' + req.user.id;
  const wrongGuesses = parseInt(store.getMeta(attemptsKey) || '0', 10) || 0;
  if (wrongGuesses >= SCAVENGE_MAX_WRONG_GUESSES) {
    return res.status(429).json({
      found: false, locked: true, attemptsRemaining: 0,
      error: 'No more searching this week — the trail has gone cold. A new hiding place next week.'
    });
  }
  if (deck !== scav.deck) {
    store.setMeta(attemptsKey, String(wrongGuesses + 1));
    store.db.prepare("DELETE FROM meta WHERE key LIKE 'scavenge-attempts:%' AND key NOT LIKE ?")
      .run('scavenge-attempts:' + scav.weekKey + ':%');
    return res.json({
      found: false,
      attemptsRemaining: SCAVENGE_MAX_WRONG_GUESSES - (wrongGuesses + 1)
    });
  }
  const profiles = cardProfiles();
  if (!profiles.length) return res.json({ found: false });
  const pick = profiles[Math.floor(Math.random() * profiles.length)];
  store.withTransaction(function () {
    store.db.prepare(`INSERT INTO scavenger_finds (user_id, week_key, profile_id, found_at) VALUES (?, ?, ?, ?)`)
      .run(req.user.id, scav.weekKey, pick.id, new Date().toISOString());
    addCard(req.user.id, pick.id, 1);
  });
  grantAchievement(req.user.id, 'first-find', 10, 'Achievement: found a hidden card');
  res.status(201).json({ found: true, cardName: pick.display_name });
});


// ============================================================================
// CALENDAR — station events under Comms (Dec 9, 2026)
// Absorbs the old yearly countdowns: each MM-DD countdown migrates once to
// a calendar event at its next occurrence (12:00 UTC, so the date reads
// right in most crew time zones), flagged migrated_from='countdown'.
// No recurring events in v1 and no external sync. Times stored UTC ISO;
// clients display viewer-local with Station Time (UTC) noted.
// Permissions: any member creates; creator edits/deletes own; staff
// (admin, Staff badge, or CL6+ — same tier as PM All) edit/delete any.
// Muted members cannot create events.
// ============================================================================
function calendarStaff(user) { return dmStaffInfo(user).canBroadcast; }
function nextCountdownOccurrence(md) {
  const parts = String(md || '').split('-');
  const month = parseInt(parts[0], 10), day = parseInt(parts[1], 10);
  const now = new Date();
  let d = new Date(Date.UTC(now.getUTCFullYear(), month - 1, day, 12, 0, 0));
  if (d.getTime() <= now.getTime()) d = new Date(Date.UTC(now.getUTCFullYear() + 1, month - 1, day, 12, 0, 0));
  return d;
}
function ensureCalendarMigrated() {
  if (store.getMeta('calendar_countdowns_migrated')) return;
  try {
    const insert = store.db.prepare(`INSERT OR IGNORE INTO calendar_events
      (id, title, description, location, starts_at, ends_at, created_by, creator_name, migrated_from, created_at, updated_at)
      VALUES (?, ?, ?, '', ?, NULL, ?, ?, 'countdown', ?, NULL)`);
    loadEvents().forEach(function (ev) {
      if (!ev || !isValidMd(ev.md) || !ev.label) return;
      let createdBy = null;
      if (ev.authorId && store.db.prepare('SELECT id FROM users WHERE id = ?').get(ev.authorId)) createdBy = ev.authorId;
      insert.run('countdown-' + ev.id, String(ev.label).slice(0, 140),
        'Migrated from Countdowns (was a yearly ' + ev.md + ' countdown).',
        nextCountdownOccurrence(ev.md).toISOString(), createdBy,
        ev.authorName || 'Waypoint (legacy)',
        ev.createdAt || new Date().toISOString());
    });
    store.setMeta('calendar_countdowns_migrated', '1');
  } catch (e) { /* retry on next calendar read; never break the request */ }
}
function calendarEventToApi(req, row) {
  const rsvps = store.db.prepare(`SELECT r.user_id, r.status, u.display_name
    FROM event_rsvps r JOIN users u ON u.id = r.user_id
    WHERE r.event_id = ? ORDER BY u.display_name COLLATE NOCASE ASC`).all(row.id);
  const byStatus = { going: [], maybe: [], cant: [] };
  let myRsvp = null;
  rsvps.forEach(function (r) {
    if (byStatus[r.status]) byStatus[r.status].push({ userId: r.user_id, displayName: r.display_name });
    if (r.user_id === req.user.id) myRsvp = r.status;
  });
  const staff = calendarStaff(req.user);
  return {
    id: row.id, title: row.title, description: row.description, location: row.location,
    startsAt: row.starts_at, endsAt: row.ends_at,
    createdBy: row.created_by, creatorName: row.creator_name,
    migratedFrom: row.migrated_from || null,
    createdAt: row.created_at, updatedAt: row.updated_at,
    canManage: staff || row.created_by === req.user.id,
    rsvps: byStatus,
    rsvpCounts: { going: byStatus.going.length, maybe: byStatus.maybe.length, cant: byStatus.cant.length },
    myRsvp
  };
}
function calendarInput(req, res) {
  const b = req.body || {};
  const title = String(b.title || '').trim();
  const description = String(b.description || '').trim();
  const location = String(b.location || '').trim();
  const startsAt = String(b.startsAt || '').trim();
  const endsAt = b.endsAt ? String(b.endsAt).trim() : null;
  if (!title) { res.status(400).json({ error: 'Give the event a title.' }); return null; }
  if (title.length > 140) { res.status(400).json({ error: 'Title is too long (max 140 characters).' }); return null; }
  if (description.length > 2000) { res.status(400).json({ error: 'Description is too long (max 2,000 characters).' }); return null; }
  if (location.length > 140) { res.status(400).json({ error: 'Location is too long (max 140 characters).' }); return null; }
  const startMs = Date.parse(startsAt);
  if (!Number.isFinite(startMs)) { res.status(400).json({ error: 'Pick a valid start date and time.' }); return null; }
  let endIso = null;
  if (endsAt) {
    const endMs = Date.parse(endsAt);
    if (!Number.isFinite(endMs)) { res.status(400).json({ error: 'Pick a valid end date and time.' }); return null; }
    if (endMs < startMs) { res.status(400).json({ error: 'The event cannot end before it starts.' }); return null; }
    endIso = new Date(endMs).toISOString();
  }
  return { title, description, location, startsAt: new Date(startMs).toISOString(), endsAt: endIso };
}
app.get('/api/calendar', (req, res) => {
  ensureCalendarMigrated();
  const rows = store.db.prepare('SELECT * FROM calendar_events ORDER BY starts_at ASC LIMIT 500').all();
  res.json({
    me: { id: req.user.id, displayName: req.user.display_name, staff: calendarStaff(req.user) },
    events: rows.map(function (r) { return calendarEventToApi(req, r); })
  });
});
app.get('/api/calendar/next', (req, res) => {
  ensureCalendarMigrated();
  const now = new Date().toISOString();
  const row = store.db.prepare(`SELECT * FROM calendar_events
    WHERE starts_at >= ? OR (ends_at IS NOT NULL AND ends_at >= ?)
    ORDER BY starts_at ASC LIMIT 1`).get(now, now);
  if (!row) return res.json({ next: null });
  const ev = calendarEventToApi(req, row);
  ev.msRemaining = Math.max(0, Date.parse(row.starts_at) - Date.now());
  res.json({ next: ev });
});
app.post('/api/calendar', (req, res) => {
  if (muteGuard(req, res)) return;
  ensureCalendarMigrated();
  const input = calendarInput(req, res); if (!input) return;
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  store.db.prepare(`INSERT INTO calendar_events
    (id, title, description, location, starts_at, ends_at, created_by, creator_name, migrated_from, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL)`)
    .run(id, input.title, input.description, input.location, input.startsAt, input.endsAt,
      req.user.id, req.user.display_name, now);
  const row = store.db.prepare('SELECT * FROM calendar_events WHERE id = ?').get(id);
  res.status(201).json(calendarEventToApi(req, row));
});
function calendarManageable(req, res) {
  ensureCalendarMigrated();
  const row = store.db.prepare('SELECT * FROM calendar_events WHERE id = ?').get(req.params.id);
  if (!row) { res.status(404).json({ error: 'Event not found.' }); return null; }
  if (!calendarStaff(req.user) && row.created_by !== req.user.id) {
    res.status(403).json({ error: 'Only the event creator or staff can change this event.' });
    return null;
  }
  return row;
}
app.patch('/api/calendar/:id', (req, res) => {
  if (muteGuard(req, res)) return;
  const row = calendarManageable(req, res); if (!row) return;
  const input = calendarInput(req, res); if (!input) return;
  store.db.prepare(`UPDATE calendar_events SET title = ?, description = ?, location = ?,
    starts_at = ?, ends_at = ?, updated_at = ? WHERE id = ?`)
    .run(input.title, input.description, input.location, input.startsAt, input.endsAt,
      new Date().toISOString(), row.id);
  res.json(calendarEventToApi(req, store.db.prepare('SELECT * FROM calendar_events WHERE id = ?').get(row.id)));
});
app.delete('/api/calendar/:id', (req, res) => {
  const row = calendarManageable(req, res); if (!row) return;
  store.db.prepare('DELETE FROM event_rsvps WHERE event_id = ?').run(row.id);
  store.db.prepare('DELETE FROM calendar_events WHERE id = ?').run(row.id);
  res.json({ ok: true, id: row.id });
});
app.post('/api/calendar/:id/rsvp', (req, res) => {
  if (muteGuard(req, res)) return;
  ensureCalendarMigrated();
  const row = store.db.prepare('SELECT * FROM calendar_events WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Event not found.' });
  const status = String(req.body && req.body.status || '').trim();
  if (status === 'none' || status === '') {
    store.db.prepare('DELETE FROM event_rsvps WHERE event_id = ? AND user_id = ?').run(row.id, req.user.id);
  } else if (['going', 'maybe', 'cant'].includes(status)) {
    store.db.prepare(`INSERT INTO event_rsvps (event_id, user_id, status, updated_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(event_id, user_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at`)
      .run(row.id, req.user.id, status, new Date().toISOString());
  } else {
    return res.status(400).json({ error: 'RSVP must be going, maybe, or cant.' });
  }
  res.json(calendarEventToApi(req, row));
});

// ============================================================================
// SINCE YOU WERE LAST ABOARD — personal activity digest
// Synthesized from the source records (forum posts, station log, calendar,
// new accounts, knocks, doorstep notes) so deleted content disappears from
// the digest too. Personal log entries never appear. Knock and doorstep
// items are visible only to the people involved. The cursor
// (users.digest_seen_at) advances only when the member marks caught up, so
// refreshing the page never clears the digest by accident.
// ============================================================================
function digestPreview(text, max) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  return clean.length > (max || 140) ? clean.slice(0, (max || 140) - 1) + '…' : clean;
}
app.get('/api/digest', (req, res) => {
  expireStaleKnocks();
  const me = store.db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id) || req.user;
  const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  let since = me.digest_seen_at || null;
  if (!since) {
    since = (me.created_at && me.created_at > thirtyDaysAgo) ? me.created_at : thirtyDaysAgo;
  }
  const items = [];
  // Forum posts (thread starts and replies).
  store.db.prepare(`SELECT p.*, t.title AS thread_title, t.board_id, b.name AS board_name,
      (SELECT MIN(p2.created_at) FROM forum_posts p2 WHERE p2.thread_id = p.thread_id) AS first_at
    FROM forum_posts p
    JOIN forum_threads t ON t.id = p.thread_id
    JOIN forum_boards b ON b.id = t.board_id
    WHERE p.created_at > ? AND (p.author_user_id IS NULL OR p.author_user_id <> ?)
      AND p.deleted_at IS NULL AND p.hidden_at IS NULL AND t.deleted_at IS NULL
      AND (? = 1 OR (b.admin_only = 0 AND COALESCE(b.archived,0) = 0))
    ORDER BY p.created_at DESC LIMIT 50`).all(since, req.user.id, forumIsAdmin(req) ? 1 : 0).forEach(function (p) {
    const started = p.created_at === p.first_at;
    items.push({
      id: 'forum:' + p.id, kind: 'forum', at: p.created_at,
      text: p.author_name + (started ? ' started “' : ' replied in “') + p.thread_title + '” (' + p.board_name + ')',
      preview: digestPreview(p.body), screen: 'forum', targetId: p.thread_id
    });
  });
  // Station log (never personal entries).
  loadLogEntries().forEach(function (en) {
    if (en.visibility === 'personal') return;
    if (!en.date || en.date <= since) return;
    if (en.authorId && en.authorId === req.user.id) return;
    items.push({
      id: 'log:' + en.id, kind: 'log', at: en.date,
      text: (en.authorName || 'Waypoint (legacy)') + ' added a Station Log entry',
      preview: digestPreview(en.text), screen: 'log', targetId: en.id
    });
  });
  // Calendar events added since (own events excluded; migrated countdowns
  // carry their original created_at, so old ones do not re-announce).
  try {
    ensureCalendarMigrated();
    store.db.prepare(`SELECT * FROM calendar_events
      WHERE created_at > ? AND (created_by IS NULL OR created_by <> ?)
      ORDER BY created_at DESC LIMIT 20`).all(since, req.user.id).forEach(function (ev) {
      items.push({
        id: 'calendar:' + ev.id, kind: 'calendar', at: ev.created_at,
        text: (ev.creator_name || 'A crew member') + ' added a calendar event: ' + ev.title,
        preview: digestPreview(ev.description || ev.location || ''), screen: 'calendar', targetId: ev.id
      });
    });
  } catch (e) {}
  // New crew aboard.
  store.db.prepare(`SELECT id, display_name, username, created_at FROM users
    WHERE active = 1 AND created_at > ? AND id <> ? ORDER BY created_at DESC LIMIT 20`)
    .all(since, req.user.id).forEach(function (u) {
      items.push({
        id: 'joined:' + u.id, kind: 'joined', at: u.created_at,
        text: u.display_name + ' (@' + u.username + ') came aboard',
        preview: '', screen: 'crew', targetId: u.id
      });
    });
  // Knocks at my door.
  if (req.user.profile_id) {
    store.db.prepare(`SELECT k.*, q.label AS quarters_label FROM quarters_knocks k
      JOIN quarters q ON q.id = k.quarters_id
      WHERE k.occupant_profile_id = ? AND q.profile_id = k.occupant_profile_id
        AND k.created_at > ? AND k.knocker_user_id <> ?
      ORDER BY k.created_at DESC LIMIT 20`).all(req.user.profile_id, since, req.user.id)
      .forEach(function (k) {
        items.push({
          id: 'knock:' + k.id, kind: 'knock', at: k.created_at,
          text: k.knocker_name + ' knocked on ' + k.quarters_label,
          preview: digestPreview(k.note), screen: 'decks', targetId: k.quarters_id
        });
      });
    // Doorstep notes left for me.
    store.db.prepare(`SELECT n.*, q.label AS quarters_label FROM doorstep_notes n
      JOIN quarters q ON q.id = n.quarters_id
      WHERE n.occupant_profile_id = ? AND q.profile_id = n.occupant_profile_id
        AND n.removed_at IS NULL AND n.created_at > ? AND n.author_user_id <> ?
      ORDER BY n.created_at DESC LIMIT 20`).all(req.user.profile_id, since, req.user.id)
      .forEach(function (n) {
        items.push({
          id: 'doorstep:' + n.id, kind: 'doorstep', at: n.created_at,
          text: n.author_name + ' left a note at your door (' + n.quarters_label + ')',
          preview: digestPreview(n.body), screen: 'decks', targetId: n.quarters_id
        });
      });
  }
  // Answers to my knocks.
  store.db.prepare(`SELECT k.*, q.label AS quarters_label FROM quarters_knocks k
    JOIN quarters q ON q.id = k.quarters_id
    WHERE k.knocker_user_id = ? AND k.responded_at IS NOT NULL AND k.responded_at > ?
      AND k.status IN ('approved', 'declined')
    ORDER BY k.responded_at DESC LIMIT 20`).all(req.user.id, since).forEach(function (k) {
    items.push({
      id: 'knock-answer:' + k.id, kind: 'knock-answer', at: k.responded_at,
      text: k.status === 'approved'
        ? 'The door at ' + k.quarters_label + ' was opened for you'
        : 'No answer at ' + k.quarters_label + ' this time',
      preview: '', screen: 'decks', targetId: k.quarters_id
    });
  });
  // My doorstep notes being read.
  store.db.prepare(`SELECT n.*, q.label AS quarters_label FROM doorstep_notes n
    JOIN quarters q ON q.id = n.quarters_id
    WHERE n.author_user_id = ? AND n.read_at IS NOT NULL AND n.read_at > ? AND n.removed_at IS NULL
    ORDER BY n.read_at DESC LIMIT 20`).all(req.user.id, since).forEach(function (n) {
    items.push({
      id: 'doorstep-read:' + n.id, kind: 'doorstep-read', at: n.read_at,
      text: 'Your doorstep note at ' + n.quarters_label + ' was read',
      preview: digestPreview(n.body), screen: 'decks', targetId: n.quarters_id
    });
  });
  // Front Door: my quarters were assigned (recipient-only, like knocks).
  // The stamp is written by the quarters-assign endpoint; the item only
  // shows while that room is still mine.
  if (req.user.profile_id) {
    try {
      const ready = store.db.prepare(`SELECT d.quarters_ready_at, q.id AS quarters_id,
          q.label AS quarters_label, q.door_status
        FROM docking_state d JOIN quarters q ON q.id = d.quarters_id
        WHERE d.profile_id = ? AND q.profile_id = d.profile_id
          AND d.quarters_ready_at IS NOT NULL AND d.quarters_ready_at > ?`)
        .get(req.user.profile_id, since);
      if (ready) {
        const doorWords = { open: 'Open', knock: 'Knock First', private: 'Private' };
        items.push({
          id: 'quarters-ready:' + ready.quarters_id + ':' + ready.quarters_ready_at,
          kind: 'quarters', at: ready.quarters_ready_at,
          text: 'Your quarters are ready: ' + ready.quarters_label,
          preview: 'Your door is set to ' + (doorWords[ready.door_status] || ready.door_status) +
            '; change it anytime.',
          screen: 'decks', targetId: ready.quarters_id
        });
      }
    } catch (e) {}
  }
  // Card trade offers to me, and answers to my offers (suppressed while held).
  const digestNames = cardNames();
  if (!CARDS_HELD || req.user.role === 'admin') {
  store.db.prepare(`SELECT * FROM card_trades WHERE to_user_id = ? AND created_at > ?
    ORDER BY created_at DESC LIMIT 20`).all(req.user.id, since).forEach(function (t) {
    items.push({
      id: 'trade:' + t.id, kind: 'trade', at: t.created_at,
      text: (digestNames[t.from_user_id] || 'A crew member') + ' offered a card trade: their ' +
        (digestNames['profile:' + t.offer_profile_id] || 'card') + ' for your ' +
        (digestNames['profile:' + t.request_profile_id] || 'card'),
      preview: '', screen: 'cards', targetId: t.id
    });
  });
  store.db.prepare(`SELECT * FROM card_trades WHERE from_user_id = ? AND responded_at IS NOT NULL
    AND responded_at > ? AND status IN ('accepted', 'declined')
    ORDER BY responded_at DESC LIMIT 20`).all(req.user.id, since).forEach(function (t) {
    items.push({
      id: 'trade-answer:' + t.id, kind: 'trade', at: t.responded_at,
      text: (digestNames[t.to_user_id] || 'A crew member') + ' ' + t.status + ' your card trade (' +
        (digestNames['profile:' + t.offer_profile_id] || 'card') + ' for ' +
        (digestNames['profile:' + t.request_profile_id] || 'card') + ')',
      preview: '', screen: 'cards', targetId: t.id
    });
  });
  }
  // Direct messages + station broadcasts to me (recipient-only, like knocks).
  try {
    store.db.prepare(`SELECT m.*, u.display_name AS sender_name FROM messages_dm m
      JOIN users u ON u.id = m.sender_id
      WHERE m.recipient_id = ? AND m.created_at > ?
      ORDER BY m.created_at DESC LIMIT 20`).all(req.user.id, since).forEach(function (m) {
      items.push({
        id: 'dm:' + m.id, kind: m.is_broadcast ? 'broadcast' : 'dm', at: m.created_at,
        text: m.is_broadcast
          ? 'Station Broadcast from ' + m.sender_name
          : m.sender_name + ' sent you a message',
        preview: digestPreview(m.body), screen: 'comms', targetId: m.sender_id
      });
    });
  } catch (e) {}
  // Badge ceremonies: Station Crew / Founding Crew grants are station news.
  // Only while the badge is still assigned; removals stay quiet.
  try {
    store.db.prepare(`SELECT g.*, u.id AS recipient_user_id FROM badge_grants g
      JOIN profile_badges pb ON pb.profile_id = g.profile_id AND pb.badge_id = g.badge_id
      LEFT JOIN users u ON u.profile_id = g.profile_id
      WHERE g.badge_key IN ('station-crew', 'founding-crew') AND g.granted_at > ?
        AND (g.granted_by IS NULL OR g.granted_by <> ?)
      ORDER BY g.granted_at DESC LIMIT 20`).all(since, req.user.id).forEach(function (g) {
      items.push({
        id: 'badge:' + g.id, kind: 'badge', at: g.granted_at,
        text: (g.recipient_user_id === req.user.id ? 'You were' : g.profile_name + ' was') +
          ' badged ' + g.badge_name + (g.badge_key === 'station-crew' ? ' — welcome aboard, properly this time.' : '.'),
        preview: '', screen: 'crew', targetId: g.profile_id
      });
    });
  } catch (e) {}
  items.sort(function (a, b) { return String(b.at).localeCompare(String(a.at)); });
  res.json({ since, generatedAt: new Date().toISOString(), items: items.slice(0, 30), total: items.length });
});
app.post('/api/digest/seen', (req, res) => {
  const raw = req.body && typeof req.body.through === 'string' ? req.body.through : '';
  let through = raw ? Date.parse(raw) : Date.now();
  if (!Number.isFinite(through)) return res.status(400).json({ error: 'Invalid digest timestamp.' });
  if (through > Date.now() + 5 * 60 * 1000) through = Date.now();
  const throughIso = new Date(through).toISOString();
  const me = store.db.prepare('SELECT digest_seen_at FROM users WHERE id = ?').get(req.user.id);
  if (!me || !me.digest_seen_at || throughIso > me.digest_seen_at) {
    store.db.prepare('UPDATE users SET digest_seen_at = ? WHERE id = ?').run(throughIso, req.user.id);
  }
  res.json({ ok: true, seenThrough: throughIso });
});

// ============================================================================
// SHARED REMINDERS — peer link (one terminal or many)
// Reminders marked shared live in the SQLite database and are copied to
// every linked terminal over HTTP. Peer addresses come from
// STARS_PEER_URLS (see the top of this file — no default: with nothing
// set this terminal runs standalone). To link terminals on different
// machines, use each one's address (Tailscale IP/hostname, or its LAN
// address on your own network). Forwarding is fire-and-forget: the local
// save is the source of truth, and a down or unreachable peer never
// blocks it. On startup the server pulls each peer's list to catch
// anything added while it was down. Deletes go to every peer,
// best-effort — a peer that was down when something was deleted will
// bring it back on its next sync. The peer receive endpoints only accept
// traffic from a linked terminal (see isKnownPeerAddress, top of file);
// with no peers configured they refuse everything.
// ============================================================================
const SHARED_MAX_CHARS = 500;
// This terminal's name in shared threads: the station's short name from
// the config (e.g. "Waypoint"), so each linked terminal is identifiable.
function peerOrigin() {
  const st = (stationConfig && stationConfig.station) || {};
  return (typeof st.shortName === 'string' && st.shortName.trim()) ? st.shortName.trim().slice(0, 50) : 'Waypoint';
}

function loadSharedReminders() {
  return store.loadArray('shared');
}

function saveSharedReminders(items) {
  store.saveArray('shared', items);
}

function makeSharedId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
}

function isValidSharedEntry(body) {
  if (!body || typeof body !== 'object') return false;
  if (typeof body.id !== 'string' || !body.id) return false;
  if (typeof body.text !== 'string' || !body.text.trim() || body.text.trim().length > SHARED_MAX_CHARS) return false;
  if (typeof body.origin !== 'string' || body.origin.trim() === '' || body.origin.length > 50) return false;
  if (typeof body.date !== 'string' || Number.isNaN(Date.parse(body.date))) return false;
  if (body.authorId !== undefined && body.authorId !== null &&
      (typeof body.authorId !== 'string' || body.authorId.length > 100)) return false;
  if (body.authorName !== undefined && body.authorName !== null &&
      (typeof body.authorName !== 'string' || body.authorName.trim().length > 80)) return false;
  return true;
}
function sanitizeSharedEntry(body) {
  return Object.assign(
    { id: body.id, text: body.text.trim(), origin: body.origin, date: body.date },
    cleanPeerAuthor(body)
  );
}

// Fire-and-forget: send one request to every peer. Never throws.
async function forwardToPeer(method, path, body) {
  const results = await Promise.allSettled(PEER_URLS.map(async function(base) {
    try {
      const res = await peerFetch(base, method, path, body || undefined, 5000);
      if (!res.ok) console.log('  Peer ' + method + ' ' + path + ' -> ' + base + ' HTTP ' + res.status);
      return res.ok;
    } catch (e) {
      console.log('  Peer unreachable (' + method + ' ' + path + ' -> ' + base + '): ' + e.message);
      return false;
    }
  }));
  return results.some(function(r) { return r.status === 'fulfilled' && r.value; });
}

// --- direct messages (v1.2.5) ----------------------------------------------
// A message may carry an optional `to` — the recipient terminal's
// shortName (e.g. "Second Star"). No `to` means broadcast, as before. To
// send to one terminal the sender has to know which peer URL that name
// belongs to, so each peer's /api/config is fetched (its
// station.shortName) and remembered in peerNameCache. The cache is what
// lets a direct message reach a peer that is down when it is sent: the
// name was learned while the peer was up, the forward fails silently, the
// sender keeps its copy, and the recipient picks the message up in its
// startup catch-up sync. The cache is rebuilt on restart (short warm-up
// sweep below) and refreshed on every send and every /api/peer-names call.
const peerNameCache = new Map(); // lowercase shortName -> { base, name }
async function fetchPeerShortName(base) {
  try {
    const res = await peerFetch(base, 'GET', '/api/config', undefined, 3000);
    if (!res.ok) return null;
    const cfg = await res.json();
    const sn = cfg && cfg.station && typeof cfg.station.shortName === 'string' ? cfg.station.shortName.trim() : '';
    if (!sn) return null;
    peerNameCache.set(sn.toLowerCase(), { base: base, name: sn });
    return sn;
  } catch (e) {
    return null;
  }
}
function cachedShortNameFor(base) {
  for (const entry of peerNameCache.values()) {
    if (entry.base === base) return entry.name;
  }
  return null;
}
// Resolve a recipient shortName to its peer URL. Checks the cache first,
// then asks every peer whose name is not cached yet. Returns null when no
// linked terminal is known by that name.
async function findPeerUrlByShortName(name) {
  const key = String(name).trim().toLowerCase();
  if (peerNameCache.has(key)) return peerNameCache.get(key).base;
  await Promise.all(PEER_URLS.map(function (base) { return fetchPeerShortName(base); }));
  return peerNameCache.has(key) ? peerNameCache.get(key).base : null;
}
// Warm the cache shortly after startup so recipient names are known even
// before the first send. Best-effort; a peer that is down simply stays
// unknown until it is up.
function warmPeerNameCache() {
  PEER_URLS.forEach(function (base) { fetchPeerShortName(base); });
}
// Send one request to a single peer. Same shape as forwardToPeer, but for
// a direct message there is exactly one destination. Never throws.
async function forwardToOnePeer(base, method, path, body) {
  try {
    const res = await peerFetch(base, method, path, body || undefined, 5000);
    if (!res.ok) console.log('  Peer ' + method + ' ' + path + ' -> ' + base + ' HTTP ' + res.status);
    return res.ok;
  } catch (e) {
    console.log('  Peer unreachable (' + method + ' ' + path + ' -> ' + base + '): ' + e.message);
    return false;
  }
}

// List shared reminders, newest first
app.get('/api/shared', (req, res) => {
  res.json(decorateList(req, loadSharedReminders()));
});

// Add a shared reminder (created here; forwarded to the peer)
app.post('/api/shared', (req, res) => {
  if (muteGuard(req, res)) return;
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Write the reminder first.' });
  if (text.length > SHARED_MAX_CHARS) return res.status(400).json({ error: 'Reminder is too long (max ' + SHARED_MAX_CHARS + ' characters).' });
  const items = loadSharedReminders();
  const item = Object.assign(
    { id: makeSharedId(), text, origin: peerOrigin(), date: new Date().toISOString() },
    auth.authorFields(req.user)
  );
  items.unshift(item);
  try {
    saveSharedReminders(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save reminder.' });
  }
  forwardToPeer('POST', '/api/shared/receive', item);
  res.status(201).json(decorateContent(req, item));
});

// Receive a shared reminder forwarded from the peer. Idempotent: an id
// already stored is returned as-is. Never forwards onwards. The login
// gate already refuses senders that are not a linked terminal; the check
// here is a second lock on the same door (same pattern as receive-clear).
app.post('/api/shared/receive', (req, res) => {
  if (!isPeerMachineRequest(req)) {
    console.log('  Refused shared reminder from unknown address ' + (req.socket && req.socket.remoteAddress));
    return res.status(403).json({ error: 'Shared reminders are only accepted from a linked terminal.' });
  }
  if (!isValidSharedEntry(req.body)) return res.status(400).json({ error: 'Bad shared reminder.' });
  const items = loadSharedReminders();
  const existing = items.find(function(it) { return it.id === req.body.id; });
  if (existing) return res.json(decorateContent(req, existing));
  const item = sanitizeSharedEntry(req.body);
  items.unshift(item);
  try {
    saveSharedReminders(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save reminder.' });
  }
  res.status(201).json(decorateContent(req, item));
});

// Receive an edit forwarded from a linked terminal. Only the text changes;
// authorship and origin stay as first recorded.
app.post('/api/shared/receive-update', (req, res) => {
  if (!isPeerMachineRequest(req)) {
    return res.status(403).json({ error: 'Shared reminders are only accepted from a linked terminal.' });
  }
  if (!isValidSharedEntry(req.body)) return res.status(400).json({ error: 'Bad shared reminder.' });
  const items = loadSharedReminders();
  const item = items.find(function(it) { return it.id === req.body.id; });
  if (!item) return res.status(404).json({ error: 'Reminder not found.' });
  item.text = req.body.text.trim();
  item.editedAt = new Date().toISOString();
  try {
    saveSharedReminders(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save reminder.' });
  }
  res.json(decorateContent(req, item));
});

// Edit a shared reminder (own reminder, or any reminder for an admin)
app.patch('/api/shared/:id', (req, res) => {
  if (muteGuard(req, res)) return;
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Write the reminder first.' });
  if (text.length > SHARED_MAX_CHARS) return res.status(400).json({ error: 'Reminder is too long (max ' + SHARED_MAX_CHARS + ' characters).' });
  const items = loadSharedReminders();
  const item = items.find(function(it) { return it.id === req.params.id; });
  if (!item) return res.status(404).json({ error: 'Reminder not found.' });
  if (!requireContentManager(req, res, item, 'shared reminders')) return;
  item.text = text;
  item.editedAt = new Date().toISOString();
  try {
    saveSharedReminders(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save reminder.' });
  }
  forwardToPeer('POST', '/api/shared/receive-update', item);
  res.json(decorateContent(req, item));
});

// Remove a shared reminder (here and, best-effort, on the peer). A browser
// user may remove only their own reminder (admins any); a linked terminal
// forwarding a delete is accepted as before.
app.delete('/api/shared/:id', (req, res) => {
  const items = loadSharedReminders();
  const idx = items.findIndex(function(it) { return it.id === req.params.id; });
  if (idx === -1) return res.status(404).json({ error: 'Reminder not found.' });
  const peerForward = isPeerMachineRequest(req);
  if (!peerForward && !requireContentManager(req, res, items[idx], 'shared reminders')) return;
  const removed = items.splice(idx, 1)[0];
  try {
    saveSharedReminders(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save reminders.' });
  }
  if (!peerForward) forwardToPeer('DELETE', '/api/shared/' + encodeURIComponent(req.params.id));
  res.json(decorateContent(req, removed));
});

// Catch-up sync: after startup, pull the peer's list and keep any entries
// we don't have (covers reminders added while this server was down).
async function syncSharedFromPeer() {
  for (const base of PEER_URLS) {
    try {
      const res = await peerFetch(base, 'GET', '/api/shared', undefined, 5000);
      if (!res.ok) { console.log('  Shared sync: ' + base + ' returned HTTP ' + res.status); continue; }
      const peerItems = await res.json();
      if (!Array.isArray(peerItems)) continue;
      const items = loadSharedReminders();
      const have = new Set(items.map(function(it) { return it.id; }));
      let added = 0;
      peerItems.forEach(function(it) {
        if (!have.has(it.id) && isValidSharedEntry(it)) { items.unshift(sanitizeSharedEntry(it)); added++; }
      });
      if (added) {
        items.sort(function(a, b) { return new Date(b.date) - new Date(a.date); });
        saveSharedReminders(items);
        console.log('  Shared sync: pulled ' + added + ' reminder(s) from ' + base + '.');
      } else {
        console.log('  Shared sync: ' + base + ' up to date.');
      }
    } catch (e) {
      console.log('  Shared sync: ' + base + ' unreachable (' + e.message + '). Will retry on next restart.');
    }
  }
}

// ============================================================================
// MESSAGES — peer link (same peer-list pattern as shared reminders)
// A simple thread: messages live in the SQLite database and are copied
// to every linked terminal over HTTP. A clear is initiated from STARS and
// arrives here as POST /api/messages/receive-clear (v1.2.4).
// Direct messages added in v1.2.5: an optional `to` (recipient
// shortName) sends to one terminal only; no `to` means broadcast.
// The peer receive endpoints only accept traffic from a linked terminal
// (see isKnownPeerAddress, top of file); with no peers configured they
// refuse everything. The browser-facing POST/DELETE routes sit behind
// the login gate.
// ============================================================================
const MESSAGE_MAX_CHARS = 500;

function loadMessages() {
  return store.loadArray('messages');
}

function saveMessages(items) {
  store.saveArray('messages', items);
}

function isValidMessageEntry(body) {
  if (!body || typeof body !== 'object') return false;
  if (typeof body.id !== 'string' || !body.id) return false;
  if (typeof body.text !== 'string' || !body.text.trim() || body.text.trim().length > MESSAGE_MAX_CHARS) return false;
  if (typeof body.origin !== 'string' || body.origin.trim() === '' || body.origin.length > 50) return false;
  if (typeof body.date !== 'string' || Number.isNaN(Date.parse(body.date))) return false;
  // Optional direct-message recipient: the destination terminal's
  // shortName. Absent (or null) means broadcast.
  if (body.to !== undefined && body.to !== null) {
    if (typeof body.to !== 'string' || !body.to.trim() || body.to.trim().length > 50) return false;
  }
  if (body.authorId !== undefined && body.authorId !== null &&
      (typeof body.authorId !== 'string' || body.authorId.length > 100)) return false;
  if (body.authorName !== undefined && body.authorName !== null &&
      (typeof body.authorName !== 'string' || body.authorName.trim().length > 80)) return false;
  return true;
}
function sanitizeMessageEntry(body) {
  const item = Object.assign(
    { id: body.id, text: body.text.trim(), origin: body.origin, date: body.date },
    cleanPeerAuthor(body)
  );
  if (body.to) item.to = body.to.trim();
  return item;
}

// Linked terminals by name, for the Comms recipient picker. Each peer's
// shortName comes from its own /api/config; a peer that is down keeps its
// last-known name from the cache (online: false) so a direct message to
// it can still be sent — it arrives in the catch-up sync on restart.
app.get('/api/peer-names', async (req, res) => {
  const entries = await Promise.all(PEER_URLS.map(async function (base) {
    const sn = await fetchPeerShortName(base);
    if (sn) return { shortName: sn, online: true };
    return { shortName: cachedShortNameFor(base), online: false };
  }));
  res.json(entries);
});

// List messages, oldest first (chat order)
app.get('/api/messages', (req, res) => {
  res.json(decorateList(req, loadMessages()));
});

// Send a message (created here; forwarded to the peer). An optional
// `to` (recipient shortName, v1.2.5) sends to one terminal only: the
// name is resolved to its peer URL first, and a name no linked terminal
// is known by is refused with 400 before anything is saved. No `to`
// means broadcast, as before. A direct to this terminal itself is saved
// locally and forwarded nowhere — it is already here.
app.post('/api/messages', async (req, res) => {
  if (muteGuard(req, res)) return;
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Write the message first.' });
  if (text.length > MESSAGE_MAX_CHARS) return res.status(400).json({ error: 'Message is too long (max ' + MESSAGE_MAX_CHARS + ' characters).' });
  let to = null;
  if (req.body && req.body.to !== undefined && req.body.to !== null) {
    if (typeof req.body.to !== 'string' || !req.body.to.trim()) return res.status(400).json({ error: 'Choose who this message is for.' });
    to = req.body.to.trim().slice(0, 50);
  }
  let targetUrl = null;
  if (to && to.toLowerCase() !== peerOrigin().toLowerCase()) {
    try {
      targetUrl = await findPeerUrlByShortName(to);
    } catch (e) {
      targetUrl = null;
    }
    if (!targetUrl) return res.status(400).json({ error: 'No linked terminal is called "' + to + '".' });
  }
  const items = loadMessages();
  const item = Object.assign(
    { id: makeSharedId(), text, origin: peerOrigin(), date: new Date().toISOString() },
    auth.authorFields(req.user)
  );
  if (to) item.to = to;
  items.push(item);
  try {
    saveMessages(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not send message.' });
  }
  if (!to) forwardToPeer('POST', '/api/messages/receive', item);
  else if (targetUrl) forwardToOnePeer(targetUrl, 'POST', '/api/messages/receive', item);
  res.status(201).json(decorateContent(req, item));
});

// Receive a message forwarded from the peer. Idempotent; never forwards on.
// A direct message addressed to another terminal is not ours — it is
// acknowledged without storing, so it never lands in this thread. The
// login gate already refuses senders that are not a linked terminal; the
// check here is a second lock on the same door (same pattern as
// receive-clear).
app.post('/api/messages/receive', (req, res) => {
  if (!isPeerMachineRequest(req)) {
    console.log('  Refused message from unknown address ' + (req.socket && req.socket.remoteAddress));
    return res.status(403).json({ error: 'Messages are only accepted from a linked terminal.' });
  }
  if (!isValidMessageEntry(req.body)) return res.status(400).json({ error: 'Bad message.' });
  if (req.body.to && req.body.to.toLowerCase() !== peerOrigin().toLowerCase()) {
    return res.json({ dropped: true });
  }
  const items = loadMessages();
  const existing = items.find(function(it) { return it.id === req.body.id; });
  if (existing) return res.json(decorateContent(req, existing));
  const item = sanitizeMessageEntry(req.body);
  items.push(item);
  try {
    saveMessages(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save message.' });
  }
  res.status(201).json(decorateContent(req, item));
});

// Receive an edit forwarded from a linked terminal. Only the text changes.
app.post('/api/messages/receive-update', (req, res) => {
  if (!isPeerMachineRequest(req)) {
    return res.status(403).json({ error: 'Messages are only accepted from a linked terminal.' });
  }
  if (!isValidMessageEntry(req.body)) return res.status(400).json({ error: 'Bad message.' });
  if (req.body.to && req.body.to.toLowerCase() !== peerOrigin().toLowerCase()) {
    return res.json({ dropped: true });
  }
  const items = loadMessages();
  const item = items.find(function(it) { return it.id === req.body.id; });
  if (!item) return res.status(404).json({ error: 'Message not found.' });
  item.text = req.body.text.trim();
  item.editedAt = new Date().toISOString();
  try {
    saveMessages(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save message.' });
  }
  res.json(decorateContent(req, item));
});

// Edit a message (own message, or any message for an admin)
app.patch('/api/messages/:id', async (req, res) => {
  if (muteGuard(req, res)) return;
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Write the message first.' });
  if (text.length > MESSAGE_MAX_CHARS) return res.status(400).json({ error: 'Message is too long (max ' + MESSAGE_MAX_CHARS + ' characters).' });
  const items = loadMessages();
  const item = items.find(function(it) { return it.id === req.params.id; });
  if (!item) return res.status(404).json({ error: 'Message not found.' });
  if (!requireContentManager(req, res, item, 'messages')) return;
  item.text = text;
  item.editedAt = new Date().toISOString();
  try {
    saveMessages(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save message.' });
  }
  if (!item.to) forwardToPeer('POST', '/api/messages/receive-update', item);
  else if (item.to.toLowerCase() !== peerOrigin().toLowerCase()) {
    const targetUrl = await findPeerUrlByShortName(item.to).catch(function () { return null; });
    if (targetUrl) forwardToOnePeer(targetUrl, 'POST', '/api/messages/receive-update', item);
  }
  res.json(decorateContent(req, item));
});

// Delete a message. A browser user may delete only their own message
// (admins any); a linked terminal forwarding a delete is accepted.
app.delete('/api/messages/:id', async (req, res) => {
  const items = loadMessages();
  const idx = items.findIndex(function(it) { return it.id === req.params.id; });
  if (idx === -1) return res.status(404).json({ error: 'Message not found.' });
  const peerForward = isPeerMachineRequest(req);
  if (!peerForward && !requireContentManager(req, res, items[idx], 'messages')) return;
  const removed = items.splice(idx, 1)[0];
  try {
    saveMessages(items);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save messages.' });
  }
  if (!peerForward) {
    if (!removed.to) forwardToPeer('DELETE', '/api/messages/' + encodeURIComponent(req.params.id));
    else if (removed.to.toLowerCase() !== peerOrigin().toLowerCase()) {
      const targetUrl = await findPeerUrlByShortName(removed.to).catch(function () { return null; });
      if (targetUrl) forwardToOnePeer(targetUrl, 'DELETE', '/api/messages/' + encodeURIComponent(req.params.id));
    }
  }
  res.json(decorateContent(req, removed));
});

// Receive a clear forwarded from the terminal that initiated it (STARS).
// Idempotent — clearing an already empty thread is a no-op. Never
// forwards onwards. Locked down in v1.2.4 and again by the login gate in
// v1.3.0: only a linked terminal (an address in PEER_URLS) may clear the
// thread — any other sender gets a 403 and the thread is untouched.
app.post('/api/messages/receive-clear', (req, res) => {
  if (!isPeerMachineRequest(req)) {
    console.log('  Refused message clear from unknown address ' + (req.socket && req.socket.remoteAddress));
    return res.status(403).json({ error: 'Message clears are only accepted from a linked terminal.' });
  }
  try {
    saveMessages([]);
  } catch (e) {
    return res.status(500).json({ error: 'Could not clear messages.' });
  }
  res.json({ cleared: true });
});

// Catch-up sync for messages (same shape as the shared-reminders sync).
async function syncMessagesFromPeer() {
  for (const base of PEER_URLS) {
    try {
      const res = await peerFetch(base, 'GET', '/api/messages', undefined, 5000);
      if (!res.ok) { console.log('  Messages sync: ' + base + ' returned HTTP ' + res.status); continue; }
      const peerItems = await res.json();
      if (!Array.isArray(peerItems)) continue;
      const items = loadMessages();
      const have = new Set(items.map(function(it) { return it.id; }));
      let added = 0;
      peerItems.forEach(function(it) {
        // A direct message addressed to another terminal must not leak
        // onto this one through the catch-up sync. The intended
        // recipient passes this filter (it.to is its own shortName), so
        // a direct sent while it was down still arrives on restart.
        if (!have.has(it.id) && isValidMessageEntry(it) && (!it.to || it.to.toLowerCase() === peerOrigin().toLowerCase())) { items.push(sanitizeMessageEntry(it)); added++; }
      });
      if (added) {
        items.sort(function(a, b) { return new Date(a.date) - new Date(b.date); });
        saveMessages(items);
        console.log('  Messages sync: pulled ' + added + ' message(s) from ' + base + '.');
      } else {
        console.log('  Messages sync: ' + base + ' up to date.');
      }
    } catch (e) {
      console.log('  Messages sync: ' + base + ' unreachable (' + e.message + '). Will retry on next restart.');
    }
  }
}

// ============================================================================
// WEATHER — National Weather Service (api.weather.gov, no key needed)
// Disabled unless config.weather explicitly sets enabled:true with lat, lon,
// station, and label. The hosted Waypoint build ships with weather off, so
// no real-world location is shown to invited crew.
// ============================================================================

const https = require('https');

function weatherCfg(){
  const w = (stationConfig && stationConfig.weather) || {};
  const enabled = w.enabled === true &&
    typeof w.lat === 'number' && typeof w.lon === 'number' &&
    typeof w.station === 'string' && w.station.trim() &&
    typeof w.label === 'string' && w.label.trim();
  return {
    enabled,
    lat: enabled ? w.lat : null,
    lon: enabled ? w.lon : null,
    station: enabled ? w.station.trim() : '',
    label: enabled ? w.label.trim() : ''
  };
}
const WEATHER_CACHE_MS = 30 * 60 * 1000; // 30 minutes
const WEATHER_UA = 'STARS-Terminal/1.0.0';

let weatherCache = { data: null, fetchedAt: 0 };

function nwsGetJson(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': WEATHER_UA, 'Accept': 'application/geo+json' } }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          try { resolve(JSON.parse(body)); } catch (e) { reject(new Error('NWS bad JSON: ' + e.message)); }
        } else {
          reject(new Error('NWS HTTP ' + res.statusCode + ' for ' + url));
        }
      });
    });
    req.on('error', reject);
    req.setTimeout(10000, () => { req.destroy(new Error('NWS request timed out')); });
  });
}

function cToF(c) { return (c === null || c === undefined) ? null : Math.round(c * 9 / 5 + 32); }
// NWS wind speed arrives with a unitCode — km/h or m/s. Convert to mph.
function windToMph(field) {
  if (!field || field.value === null || field.value === undefined) return null;
  const unit = field.unitCode || '';
  if (unit.includes('km_h-1')) return Math.round(field.value / 1.60934);
  if (unit.includes('m_s-1')) return Math.round(field.value * 2.237);
  return Math.round(field.value); // assume mph already
}
function mToMiles(m) { return (m === null || m === undefined) ? null : Math.round(m / 1609.34 * 10) / 10; }
function paToMb(pa) { return (pa === null || pa === undefined) ? null : Math.round(pa / 100 * 10) / 10; }

function degToCompass(deg) {
  if (deg === null || deg === undefined) return null;
  const dirs = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'];
  return dirs[Math.round(deg / 22.5) % 16];
}

// Map an NWS short forecast to a simple icon key the UI can render.
function forecastIcon(shortForecast) {
  const s = (shortForecast || '').toLowerCase();
  if (s.includes('thunder') || s.includes('t-storm')) return 'storm';
  if (s.includes('snow') || s.includes('sleet') || s.includes('flurr')) return 'snow';
  if (s.includes('rain') || s.includes('shower') || s.includes('drizzle')) return 'rain';
  if (s.includes('cloudy') || s.includes('overcast')) return s.includes('partly') || s.includes('mostly') ? 'partly' : 'cloudy';
  if (s.includes('fog') || s.includes('haze')) return 'fog';
  if (s.includes('sunny') || s.includes('clear') || s.includes('fair')) return 'sunny';
  if (s.includes('wind')) return 'windy';
  return 'partly';
}

async function fetchWeather() {
  const now = Date.now();
  if (weatherCache.data && (now - weatherCache.fetchedAt) < WEATHER_CACHE_MS) {
    return { ...weatherCache.data, cached: true };
  }

  // Step 1: resolve the gridpoint (gives us the forecast URL)
  const wc = weatherCfg();
  const point = await nwsGetJson(`https://api.weather.gov/points/${wc.lat},${wc.lon}`);
  const forecastUrl = point?.properties?.forecast;
  if (!forecastUrl) throw new Error('NWS points response has no forecast URL');

  // Step 2: forecast + current observation in parallel
  const [forecast, obs] = await Promise.all([
    nwsGetJson(forecastUrl),
    nwsGetJson(`https://api.weather.gov/stations/${wc.station}/observations/latest`).catch(() => null)
  ]);

  // --- Current conditions ---
  let current = null;
  const op = obs?.properties;
  if (op) {
    const tempF = cToF(op.temperature?.value);
    current = {
      tempF,
      condition: op.textDescription || null,
      icon: forecastIcon(op.textDescription),
      humidity: op.relativeHumidity?.value != null ? Math.round(op.relativeHumidity.value) : null,
      windDir: degToCompass(op.windDirection?.value),
      windMph: windToMph(op.windSpeed),
      windGustMph: windToMph(op.windGust),
      pressureMb: paToMb(op.barometricPressure?.value),
      visibilityMi: mToMiles(op.visibility?.value),
      dewpointF: cToF(op.dewpoint?.value),
      windChillF: cToF(op.windChill?.value),
      heatIndexF: cToF(op.heatIndex?.value),
      feelsLikeF: cToF(op.windChill?.value) ?? cToF(op.heatIndex?.value) ?? tempF,
      observedAt: op.timestamp || null
    };
  }

  // --- 3-day forecast: group periods by calendar date ---
  const periods = forecast?.properties?.periods || [];
  const daysByDate = {};
  const dayOrder = [];
  for (const p of periods) {
    const date = (p.startTime || '').slice(0, 10);
    if (!date) continue;
    if (!daysByDate[date]) {
      daysByDate[date] = { date, name: p.name, highF: null, lowF: null, condition: null, icon: null, wind: null };
      dayOrder.push(date);
    }
    const day = daysByDate[date];
    if (p.isDaytime) {
      if (day.highF === null || p.temperature > day.highF) day.highF = p.temperature;
      if (!day.condition) { day.condition = p.shortForecast; day.icon = forecastIcon(p.shortForecast); day.wind = p.windSpeed; }
    } else {
      if (day.lowF === null || p.temperature < day.lowF) day.lowF = p.temperature;
      if (!day.condition) { day.condition = p.shortForecast; day.icon = forecastIcon(p.shortForecast); }
    }
  }
  const forecastDays = dayOrder.slice(0, 3).map((date) => {
    const d = daysByDate[date];
    const label = new Date(date + 'T12:00:00').toLocaleDateString('en-US', { weekday: 'short' });
    return { date, label, name: d.name, highF: d.highF, lowF: d.lowF, condition: d.condition, icon: d.icon };
  });

  const data = {
    location: wc.label,
    station: wc.station,
    current,
    forecast: forecastDays,
    updatedAt: new Date().toISOString(),
    source: 'National Weather Service'
  };
  weatherCache = { data, fetchedAt: now };
  return { ...data, cached: false };
}

app.get('/api/weather', async (req, res) => {
  if (!weatherCfg().enabled) {
    return res.json({ available: false, disabled: true, timestamp: new Date().toISOString() });
  }
  try {
    const data = await fetchWeather();
    res.json({ ...data, available: true });
  } catch (e) {
    console.log('Weather fetch failed:', e.message);
    // Serve stale cache if we have it — better than nothing
    if (weatherCache.data) {
      res.json({ ...weatherCache.data, available: true, cached: true, stale: true });
    } else {
      // Generic on purpose: the upstream error can embed the NWS request
      // URL, which contains the configured lat/lon.
      res.json({ available: false, location: weatherCfg().label, error: 'Weather service unavailable.', timestamp: new Date().toISOString() });
    }
  }
});

// ============================================================================
// 404 + GLOBAL ERROR HANDLER (Dec 15, 2026 review)
// Unknown API paths answer JSON 404 (this is also where mixed-case paths
// land now that routing is case-sensitive). Uncaught errors are logged
// server-side with their stack and answered generically — never with a
// stack trace or internal message, whatever NODE_ENV says. Intentional
// user-facing errors are returned by handlers directly with their own
// status/message and never reach here.
// ============================================================================
app.use(function (req, res, next) {
  if (/^\/api\//i.test(req.path)) {
    return res.status(404).json({ error: 'Not found.' });
  }
  return next();
});
app.use(function (err, req, res, next) {
  console.error('  Unhandled error on ' + req.method + ' ' + req.path + ': ' + (err.stack || err.message || err));
  if (res.headersSent) return next(err);
  const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
  const message = status < 500 ? 'Request could not be completed.' : 'Something went wrong on the station. Try again.';
  if (/^\/api\//i.test(req.path)) return res.status(status).json({ error: message });
  return res.status(status).type('text/plain').send(message);
});

// ============================================================================
// START SERVER
// ============================================================================

// Start the server on the given port (or PORT if not specified).
// Returns a Promise that resolves with the http.Server instance.
// Exported for use by Electron — the Electron main process requires this
// module and calls startServer() to run the Express server in-process.
function startServer(port) {
  const listenPort = port || PORT;
  return new Promise((resolve, reject) => {
    const server = app.listen(listenPort, '0.0.0.0', () => {
      console.log('=================================================');
      console.log('  STARS Terminal Server - ONLINE');
      console.log('=================================================');
      console.log(`  Local:   http://localhost:${listenPort}`);
      console.log(`  Network: http://YOUR-PC-IP:${listenPort}`);
      console.log(PEER_URLS.length
        ? `  Peer link: ${PEER_URLS.length} linked terminal(s) — ${PEER_URLS.join(', ')}` +
          (PEER_SECRET ? ' (HMAC-signed)' : ' (DISABLED: STARS_PEER_SECRET not set)')
        : '  Peer link: standalone (no STARS_PEER_URLS set — peer endpoints refuse all traffic)');
      console.log('');
      console.log('  To find your PC IP address:');
      console.log('  1. Open Command Prompt');
      console.log('  2. Type: ipconfig');
      console.log('  3. Look for IPv4 Address (usually 192.168.x.x)');
      console.log('');
      console.log('  On the tablet, open Chrome and go to:');
      console.log(`  http://YOUR-PC-IP:${listenPort}`);
      console.log('=================================================');
      setTimeout(warmPeerNameCache, 1500);
      setTimeout(syncSharedFromPeer, 2000);
      setTimeout(syncMessagesFromPeer, 2500);
      resolve(server);
    });
    server.on('error', reject);
  });
}

// Only auto-start when run directly (node server.js).
// When required as a module (e.g. by Electron), the caller starts the server.
if (require.main === module) {
  startServer().catch((err) => {
    console.error('Failed to start STARS server:', err.message);
    process.exit(1);
  });
}

module.exports = { app, startServer, PORT };
