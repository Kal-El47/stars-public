// STARS Terminal Server - Station Terminal Access & Retrieval System
// Runs on your PC, serves live (fictional) station data to a terminal

const express = require('express');
const path = require('path');
const os = require('os');
const fs = require('fs');
const dns = require('dns');
const net = require('net');
const { exec } = require('child_process');
const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const STARS_VERSION = '1.4.0';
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

// Try to load systeminformation for CPU temperature (optional)
let si = null;
try {
  si = require('systeminformation');
} catch (e) {
  console.log('systeminformation not available, CPU temperature will be unavailable');
}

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
// A peer-machine request comes from a linked terminal's server process:
// known address and no browser Origin header. Browser fetch() sends Origin
// on mutating requests, so a signed-in member cannot borrow the peer
// surface (receive/clear/delete) as an ownership bypass.
function isPeerMachineRequest(req) {
  return isKnownPeerAddress(req) && !(req.headers && req.headers.origin);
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
  next();
});
app.use(express.json({ limit: '64kb' }));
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
    time: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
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
    time: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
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
      time: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
      message: `${ship.name} departed Dock ${ship.dock}`
    });
  } else if (stationState.dockedShips.length < 8) {
    // Ship arrives
    const ship = generateShip();
    stationState.dockedShips.push(ship);
    stationState.activityLog.unshift({
      time: new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit' }),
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
    pc: pcStatsCache,
    timestamp: new Date().toISOString()
  });
});

// ============================================================================
// PC MONITORING (Real hardware stats from the host PC)
// ============================================================================

// Cache for PC stats (updated every 5 seconds)
let pcStatsCache = {
  cpu: { usage: 0, cores: os.cpus().length, model: os.cpus()[0]?.model || 'Unknown', temp: null },
  ram: { total: 0, used: 0, free: 0, percent: 0 },
  disk: { c: { total: 0, used: 0, free: 0, percent: 0 }, d: null },
  gpu: { name: null, temp: null, usage: null, vramUsed: null, vramTotal: null },
  uptime: 0,
  lastUpdate: new Date()
};

// Get CPU usage (averaged over 1 second)
function getCPUUsage() {
  return new Promise((resolve) => {
    const start = os.cpus().map(cpu => {
      const total = Object.values(cpu.times).reduce((a, b) => a + b, 0);
      return { total, idle: cpu.times.idle };
    });
    
    setTimeout(() => {
      const end = os.cpus().map(cpu => {
        const total = Object.values(cpu.times).reduce((a, b) => a + b, 0);
        return { total, idle: cpu.times.idle };
      });
      
      let totalDiff = 0;
      let idleDiff = 0;
      for (let i = 0; i < start.length; i++) {
        totalDiff += end[i].total - start[i].total;
        idleDiff += end[i].idle - start[i].idle;
      }
      
      const usage = totalDiff > 0 ? ((totalDiff - idleDiff) / totalDiff) * 100 : 0;
      resolve(Math.round(usage * 10) / 10);
    }, 1000);
  });
}

// Get GPU stats via nvidia-smi (NVIDIA only)
function getGPUStats() {
  return new Promise((resolve) => {
    exec('nvidia-smi --query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits', (error, stdout) => {
      if (error || !stdout) {
        resolve({ name: null, temp: null, usage: null, vramUsed: null, vramTotal: null });
        return;
      }
      
      try {
        const parts = stdout.trim().split(', ');
        if (parts.length >= 5) {
          resolve({
            name: parts[0],
            temp: parseInt(parts[1]) || null,
            usage: parseInt(parts[2]) || null,
            vramUsed: parseInt(parts[3]) || null,
            vramTotal: parseInt(parts[4]) || null
          });
        } else {
          resolve({ name: null, temp: null, usage: null, vramUsed: null, vramTotal: null });
        }
      } catch (e) {
        resolve({ name: null, temp: null, usage: null, vramUsed: null, vramTotal: null });
      }
    });
  });
}

// Get disk usage for a drive letter (Windows)
function getDiskUsageForDrive(letter) {
  return new Promise((resolve) => {
    exec(`wmic logicaldisk where caption="${letter}:" get size,freespace /format:value`, (error, stdout) => {
      if (error || !stdout) {
        resolve(null);
        return;
      }
      
      try {
        const sizeMatch = stdout.match(/Size=(\d+)/);
        const freeMatch = stdout.match(/FreeSpace=(\d+)/);
        if (sizeMatch && freeMatch) {
          const total = parseInt(sizeMatch[1]);
          const free = parseInt(freeMatch[1]);
          const used = total - free;
          const percent = total > 0 ? Math.round((used / total) * 100) : 0;
          resolve({
            total: Math.round(total / (1024 * 1024 * 1024)),
            used: Math.round(used / (1024 * 1024 * 1024)),
            free: Math.round(free / (1024 * 1024 * 1024)),
            percent
          });
        } else {
          resolve(null);
        }
      } catch (e) {
        resolve(null);
      }
    });
  });
}

// Get disk usage for C: and D: drives
async function getDiskUsage() {
  const c = await getDiskUsageForDrive('C');
  const d = await getDiskUsageForDrive('D');
  return {
    c: c || { total: 0, used: 0, free: 0, percent: 0 },
    d: d || null
  };
}

// Update PC stats cache every 5 seconds
async function updatePCStats() {
  try {
    // CPU usage
    const cpuUsage = await getCPUUsage();
    
    // RAM
    const totalMem = os.totalmem();
    const freeMem = os.freemem();
    const usedMem = totalMem - freeMem;
    const ramPercent = Math.round((usedMem / totalMem) * 100);
    
    // CPU temperature (if systeminformation available)
    let cpuTemp = null;
    if (si) {
      try {
        const temp = await si.cpuTemperature();
        cpuTemp = temp.main || null;
      } catch (e) {
        // Temperature not available
      }
    }
    
    // GPU stats
    const gpu = await getGPUStats();
    
    // Disk usage
    const disk = await getDiskUsage();
    
    // Uptime
    const uptime = os.uptime();
    
    pcStatsCache = {
      cpu: {
        usage: cpuUsage,
        cores: os.cpus().length,
        model: os.cpus()[0]?.model || 'Unknown',
        temp: cpuTemp
      },
      ram: {
        total: Math.round(totalMem / (1024 * 1024 * 1024) * 10) / 10,
        used: Math.round(usedMem / (1024 * 1024 * 1024) * 10) / 10,
        free: Math.round(freeMem / (1024 * 1024 * 1024) * 10) / 10,
        percent: ramPercent
      },
      disk,
      gpu,
      uptime: Math.floor(uptime),
      lastUpdate: new Date()
    };
  } catch (e) {
    console.log('Error updating PC stats:', e.message);
  }
}

// Initial update and interval
updatePCStats();
setInterval(updatePCStats, 5000);

// Get PC stats
app.get('/api/pc', (req, res) => {
  res.json(pcStatsCache);
});

// Get station configuration (theme, crew, departments, messages, etc.).
// Since v1.4.0 the crew list comes from the persisted profiles in SQLite
// (seeded once from config crew), not from the config file — editing the
// config crew after first run does not overwrite edited profiles. A known
// peer terminal fetching config for its shortName gets only the legacy
// crew shape, never account usernames/roles.
app.get('/api/config', (req, res) => {
  const profiles = auth.listProfiles(req.user || null);
  const crew = req.user ? profiles : profiles.map(function (profile) {
    return {
      n: profile.n, r: profile.r, d: profile.d, s: profile.s,
      pips: profile.pips, init: profile.init, hollow: profile.hollow,
      brass: profile.brass, bio: profile.bio, notes: profile.notes,
      service: profile.service, awards: profile.awards
    };
  });
  res.json(Object.assign({}, stationConfig, {
    crew,
    currentUser: auth.publicUser(req.user || null),
    version: STARS_VERSION
  }));
});

// Reload configuration from disk (useful after editing the config file).
// Administrator-only: members must not change global terminal settings.
app.post('/api/config/reload', auth.requireAdmin, (req, res) => {
  const ok = loadConfig();
  res.json({ success: ok, station: stationConfig.station?.name || 'Unknown' });
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'online', version: STARS_VERSION, uptime: process.uptime(), timestamp: new Date().toISOString() });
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
  res.json(decorateList(req, loadLogEntries()));
});

// Add a log entry
app.post('/api/log', (req, res) => {
  const text = (req.body && typeof req.body.text === 'string') ? req.body.text.trim() : '';
  if (!text) return res.status(400).json({ error: 'Log entry text is required.' });
  if (text.length > LOG_MAX_CHARS) return res.status(400).json({ error: 'Log entry is too long (max ' + LOG_MAX_CHARS + ' characters).' });
  const entries = loadLogEntries();
  const entry = Object.assign(
    { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7), date: new Date().toISOString(), text },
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
  if (!entry) return res.status(404).json({ error: 'Log entry not found.' });
  if (!requireContentManager(req, res, entry, 'log entries')) return;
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
  if (idx === -1) return res.status(404).json({ error: 'Log entry not found.' });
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

// List countdown events (MM-DD, recurring yearly)
app.get('/api/events', (req, res) => {
  res.json(decorateList(req, loadEvents()));
});

// Add a countdown event
app.post('/api/events', (req, res) => {
  const md = (req.body && typeof req.body.md === 'string') ? req.body.md.trim() : '';
  const label = (req.body && typeof req.body.label === 'string') ? req.body.label.trim() : '';
  if (!isValidMd(md)) return res.status(400).json({ error: 'Pick a valid date.' });
  if (!label) return res.status(400).json({ error: 'Give the event a name.' });
  if (label.length > 100) return res.status(400).json({ error: 'Event name is too long (max 100 characters).' });
  const events = loadEvents();
  const event = Object.assign(
    { id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7), md, label },
    auth.authorFields(req.user)
  );
  events.push(event);
  try {
    saveEvents(events);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save event.' });
  }
  res.status(201).json(decorateContent(req, event));
});

// Edit a countdown event (own event, or any event for an admin)
app.patch('/api/events/:id', (req, res) => {
  const md = (req.body && typeof req.body.md === 'string') ? req.body.md.trim() : '';
  const label = (req.body && typeof req.body.label === 'string') ? req.body.label.trim() : '';
  if (!isValidMd(md)) return res.status(400).json({ error: 'Pick a valid date.' });
  if (!label) return res.status(400).json({ error: 'Give the event a name.' });
  if (label.length > 100) return res.status(400).json({ error: 'Event name is too long (max 100 characters).' });
  const events = loadEvents();
  const event = events.find(function (ev) { return ev.id === req.params.id; });
  if (!event) return res.status(404).json({ error: 'Event not found.' });
  if (!requireContentManager(req, res, event, 'countdowns')) return;
  event.md = md;
  event.label = label;
  event.editedAt = new Date().toISOString();
  try {
    saveEvents(events);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save event.' });
  }
  res.json(decorateContent(req, event));
});

// Remove a countdown event
app.delete('/api/events/:id', (req, res) => {
  const events = loadEvents();
  const idx = events.findIndex(function(ev) { return ev.id === req.params.id; });
  if (idx === -1) return res.status(404).json({ error: 'Event not found.' });
  if (!requireContentManager(req, res, events[idx], 'countdowns')) return;
  const removed = events.splice(idx, 1)[0];
  try {
    saveEvents(events);
  } catch (e) {
    return res.status(500).json({ error: 'Could not save events.' });
  }
  res.json(decorateContent(req, removed));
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
      const res = await fetch(base + path, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(5000)
      });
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
    const res = await fetch(base + '/api/config', { signal: AbortSignal.timeout(3000) });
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
    const res = await fetch(base + path, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(5000)
    });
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
      const res = await fetch(base + '/api/shared', { signal: AbortSignal.timeout(5000) });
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
      const res = await fetch(base + '/api/messages', { signal: AbortSignal.timeout(5000) });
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
// Default location: Greenville, SC (34.8526° N, -82.3940° W, station KGSP)
// — override it in config.weather (lat, lon, station, label).
// ============================================================================

const https = require('https');

// Weather location comes from config.weather (lat, lon, station, label).
// Defaults below keep the template working out of the box.
function weatherCfg(){
  const w = (stationConfig && stationConfig.weather) || {};
  return {
    lat: typeof w.lat === 'number' ? w.lat : 34.8526,
    lon: typeof w.lon === 'number' ? w.lon : -82.3940,
    station: w.station || 'KGSP',
    label: w.label || 'Greenville, SC'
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
  try {
    const data = await fetchWeather();
    res.json({ ...data, available: true });
  } catch (e) {
    console.log('Weather fetch failed:', e.message);
    // Serve stale cache if we have it — better than nothing
    if (weatherCache.data) {
      res.json({ ...weatherCache.data, available: true, cached: true, stale: true });
    } else {
      res.json({ available: false, location: weatherCfg().label, error: e.message, timestamp: new Date().toISOString() });
    }
  }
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
        ? `  Peer link: ${PEER_URLS.length} linked terminal(s) — ${PEER_URLS.join(', ')}`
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
