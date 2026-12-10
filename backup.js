// Waypoint station backup (Dec 10, 2026).
//
// Admin-only export: a consistent SQLite snapshot taken with VACUUM INTO
// (never a raw copy of the live file, which could catch a half-written
// page), plus the uploads tree (avatars/quarters pictures), an uploads
// manifest with SHA-256 checksums, and restore instructions — bundled as
// one ZIP. The ZIP writer below is store-only (no compression) so the
// station keeps its zero-dependency rule; the database is small.
//
// The backup contains password hashes (scrypt) and private content
// (DMs, personal logs). It is administrator-only at the endpoint and
// must be stored like a credential.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

// --- CRC32 (ZIP) -----------------------------------------------------------
const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Minimal store-only ZIP. entries: [{ name, data: Buffer }]
function zipStore(entries) {
  const chunks = [];
  const central = [];
  let offset = 0;
  const now = new Date();
  const dosTime = ((now.getHours() & 31) << 11) | ((now.getMinutes() & 63) << 5) | ((now.getSeconds() >> 1) & 31);
  const dosDate = (((now.getFullYear() - 1980) & 127) << 9) | (((now.getMonth() + 1) & 15) << 5) | (now.getDate() & 31);
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const crc = crc32(entry.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8); // store
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(entry.data.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    chunks.push(local, nameBuf, entry.data);

    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0);
    cen.writeUInt16LE(20, 4);
    cen.writeUInt16LE(20, 6);
    cen.writeUInt16LE(0x0800, 8);
    cen.writeUInt16LE(0, 10);
    cen.writeUInt16LE(dosTime, 12);
    cen.writeUInt16LE(dosDate, 14);
    cen.writeUInt32LE(crc, 16);
    cen.writeUInt32LE(entry.data.length, 20);
    cen.writeUInt32LE(entry.data.length, 24);
    cen.writeUInt16LE(nameBuf.length, 28);
    cen.writeUInt32LE(offset, 42);
    central.push(cen, nameBuf);
    offset += local.length + nameBuf.length + entry.data.length;
  }
  const centralBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBuf.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, centralBuf, end]);
}

function walkUploads(dataDir) {
  const root = path.join(dataDir, 'uploads');
  const files = [];
  function walk(dir, rel) {
    let names;
    try { names = fs.readdirSync(dir); } catch (e) { return; }
    for (const name of names.sort()) {
      const full = path.join(dir, name);
      const relPath = rel ? rel + '/' + name : name;
      let stat;
      try { stat = fs.statSync(full); } catch (e) { continue; }
      if (stat.isDirectory()) walk(full, relPath);
      else if (stat.isFile()) files.push({ relPath, full, size: stat.size });
    }
  }
  walk(root, '');
  return files;
}

const RESTORE_TEXT = [
  'WAYPOINT STATION BACKUP — RESTORE PROCEDURE',
  '===========================================',
  '',
  'This archive contains:',
  '  waypoint.db            Consistent SQLite snapshot (VACUUM INTO).',
  '                         Accounts, profiles, forum, logs, DMs,',
  '                         calendar, badges, quarters — everything.',
  '  uploads/               Avatar and quarters pictures.',
  '  uploads-manifest.json  File list with sizes and SHA-256 checksums.',
  '  RESTORE.txt            This file.',
  '',
  'WARNING: waypoint.db contains password hashes and private content',
  '(direct messages, personal logs). Store this archive like a',
  'credential. Never share it or commit it to a repository.',
  '',
  'RESTORE ON RENDER (manual — there is no in-app restore button):',
  '  1. In the Render dashboard, suspend/stop the web service so',
  '     nothing writes to the database during the swap.',
  '  2. Open a shell on the service (Render Shell) or use a one-off',
  '     job with the persistent disk mounted.',
  '  3. Move the current database aside, do not delete it:',
  '       mv /var/data/waypoint.db /var/data/waypoint.db.pre-restore',
  '     (also move waypoint.db-wal / waypoint.db-shm aside if present).',
  '  4. Copy the backup waypoint.db to /var/data/waypoint.db and the',
  '     uploads/ folder to /var/data/uploads/ (merging/replacing).',
  '  5. Resume/restart the service.',
  '  6. Verify: /api/health responds, sign in as admin, check the',
  '     manifest, forum, and a quarters picture.',
  '  7. Keep waypoint.db.pre-restore until the crew confirms the',
  '     station is whole; only then delete it.',
  '',
  'RESTORE LOCALLY: point STARS_PUBLIC_DATA_DIR at a folder containing',
  'waypoint.db (and uploads/) and start: node server.js',
  '',
  'A restore replaces ALL station data with the backup moment.',
  'Anything written after the backup was taken is lost.',
  ''
].join('\n');

// Build the backup ZIP. db: live node:sqlite handle; dataDir: station
// data directory; version: app version string for the manifest.
function buildBackup({ db, dataDir, version }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'waypoint-backup-'));
  const snapPath = path.join(tmpDir, 'waypoint.db');
  try {
    // VACUUM INTO produces a transactionally consistent snapshot of the
    // live database without stopping the station.
    db.prepare('VACUUM INTO ?').run(snapPath);
    const dbData = fs.readFileSync(snapPath);

    const uploads = walkUploads(dataDir);
    const manifest = {
      station: 'Waypoint',
      version: version || null,
      createdAt: new Date().toISOString(),
      database: {
        file: 'waypoint.db',
        bytes: dbData.length,
        sha256: crypto.createHash('sha256').update(dbData).digest('hex')
      },
      uploads: []
    };
    const entries = [{ name: 'waypoint.db', data: dbData }];
    for (const file of uploads) {
      const data = fs.readFileSync(file.full);
      manifest.uploads.push({
        path: 'uploads/' + file.relPath,
        bytes: data.length,
        sha256: crypto.createHash('sha256').update(data).digest('hex')
      });
      entries.push({ name: 'uploads/' + file.relPath, data });
    }
    entries.push({ name: 'uploads-manifest.json', data: Buffer.from(JSON.stringify(manifest, null, 2), 'utf8') });
    entries.push({ name: 'RESTORE.txt', data: Buffer.from(RESTORE_TEXT, 'utf8') });
    return { zip: zipStore(entries), manifest };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

module.exports = { buildBackup, zipStore, crc32, RESTORE_TEXT };
