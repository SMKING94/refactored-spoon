require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const ed = require('@noble/ed25519');
const Database = require('better-sqlite3');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(cors());
app.use(express.json({ limit: '32kb' }));
app.use(express.static('.')); // admin.html serve

const PORT = process.env.PORT || 3847;
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'sm-admin-change-this';

// ========== ED25519 KEYS (generate once) ==========
let PRIVATE_KEY, PUBLIC_KEY;
if (process.env.SM_PRIVATE && process.env.SM_PUBLIC) {
  PRIVATE_KEY = Buffer.from(process.env.SM_PRIVATE, 'hex');
  PUBLIC_KEY = Buffer.from(process.env.SM_PUBLIC, 'hex');
} else {
  // first run → generate and print
  const priv = ed.utils.randomPrivateKey();
  const pub = ed.getPublicKey(priv);
  console.log('\n=== FIRST RUN — SAVE THESE ===');
  console.log('SM_PRIVATE=' + Buffer.from(priv).toString('hex'));
  console.log('SM_PUBLIC=' + Buffer.from(pub).toString('hex'));
  console.log('==============================\n');
  PRIVATE_KEY = Buffer.from(priv);
  PUBLIC_KEY = Buffer.from(pub);
}

// ========== DATABASE ==========
const db = new Database('sm_keys.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    key TEXT PRIMARY KEY,
    plan TEXT DEFAULT 'personal',
    max_devices INTEGER DEFAULT 1,
    created_at INTEGER,
    expires_at INTEGER,
    banned INTEGER DEFAULT 0,
    note TEXT DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS devices (
    fingerprint TEXT PRIMARY KEY,
    key TEXT,
    first_seen INTEGER,
    last_seen INTEGER
  );
`);

const challenges = new Map();

function makeKey() {
  const p = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `SM-${p()}${p()}-${p()}${p()}-${p()}${p()}`;
}

async function sign(msg) {
  return ed.sign(Buffer.from(msg), PRIVATE_KEY);
}

function adminAuth(req, res, next) {
  const token = req.headers['x-admin-token'] || req.query.token;
  if (token !== ADMIN_SECRET) return res.status(401).json({ error: 'unauthorized' });
  next();
}

// ========== PUBLIC API ==========
app.post('/v1/challenge', (req, res) => {
  const { fingerprint, purpose } = req.body;
  if (!fingerprint || !['activate', 'renew', 'check'].includes(purpose)) {
    return res.status(400).json({ error: 'bad request' });
  }
  const challengeId = crypto.randomBytes(16).toString('hex');
  const nonce = crypto.randomBytes(24).toString('base64url');
  const expiresAt = Math.floor(Date.now() / 1000) + 120;
  challenges.set(challengeId, { nonce, purpose, fingerprint, expiresAt });
  setTimeout(() => challenges.delete(challengeId), 130000);
  res.json({ challengeId, nonce, expiresAt });
});

app.post('/v1/activate', async (req, res) => {
  try {
    const { challengeId, key, fingerprint } = req.body;
    const ch = challenges.get(challengeId);
    if (!ch || ch.expiresAt < Math.floor(Date.now()/1000) || ch.fingerprint !== fingerprint) {
      return res.status(403).json({ error: 'challenge expired or mismatch' });
    }
    challenges.delete(challengeId);

    const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key?.toUpperCase());
    if (!row || row.banned) return res.status(403).json({ error: 'invalid key' });
    if (row.expires_at < Date.now()) return res.status(403).json({ error: 'key expired' });

    const deviceCount = db.prepare('SELECT COUNT(*) as c FROM devices WHERE key = ?').get(row.key).c;
    const existing = db.prepare('SELECT * FROM devices WHERE fingerprint = ?').get(fingerprint);
    if (!existing && deviceCount >= row.max_devices) {
      return res.status(403).json({ error: 'device limit reached' });
    }

    const now = Date.now();
    if (existing) {
      db.prepare('UPDATE devices SET last_seen = ? WHERE fingerprint = ?').run(now, fingerprint);
    } else {
      db.prepare('INSERT INTO devices (fingerprint, key, first_seen, last_seen) VALUES (?,?,?,?)')
        .run(fingerprint, row.key, now, now);
    }

    const payload = `SM1|1|${row.key}|${fingerprint}|${now}|${row.expires_at}|${row.plan}`;
    const sig = await sign(payload);
    const grant = Buffer.from(payload).toString('base64url') + '.' + Buffer.from(sig).toString('base64url');

    res.json({
      grant,
      expiresAt: Math.floor(row.expires_at / 1000),
      plan: row.plan
    });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/v1/check', async (req, res) => {
  try {
    const { grant, fingerprint } = req.body;
    const [payloadB64, sigB64] = grant.split('.');
    const payload = Buffer.from(payloadB64, 'base64url').toString();
    const sig = Buffer.from(sigB64, 'base64url');
    const ok = await ed.verify(sig, Buffer.from(payload), PUBLIC_KEY);
    if (!ok) return res.status(403).json({ error: 'bad signature' });

    const parts = payload.split('|');
    if (parts[0] !== 'SM1' || parts[3] !== fingerprint) {
      return res.status(403).json({ error: 'fingerprint mismatch' });
    }
    const end = parseInt(parts[5]);
    if (Date.now() > end) return res.status(403).json({ error: 'expired' });

    const row = db.prepare('SELECT banned FROM keys WHERE key = ?').get(parts[2]);
    if (!row || row.banned) return res.status(403).json({ error: 'revoked' });

    res.json({ status: 'ACTIVE', expiresAt: Math.floor(end / 1000), plan: parts[6] });
  } catch (e) {
    res.status(403).json({ error: 'invalid grant' });
  }
});

// ========== ADMIN API ==========
app.post('/admin/create', adminAuth, (req, res) => {
  const { days = 30, plan = 'personal', maxDevices = 1, count = 1, note = '' } = req.body;
  const keys = [];
  const now = Date.now();
  for (let i = 0; i < Math.min(count, 50); i++) {
    const key = makeKey();
    db.prepare(`INSERT INTO keys (key, plan, max_devices, created_at, expires_at, note) VALUES (?,?,?,?,?,?)`)
      .run(key, plan, maxDevices, now, now + days * 86400000, note);
    keys.push(key);
  }
  res.json({ keys });
});

app.get('/admin/list', adminAuth, (req, res) => {
  const rows = db.prepare(`
    SELECT k.*, COUNT(d.fingerprint) as devices
    FROM keys k LEFT JOIN devices d ON k.key = d.key
    GROUP BY k.key ORDER BY k.created_at DESC LIMIT 200
  `).all();
  res.json(rows);
});

app.post('/admin/ban', adminAuth, (req, res) => {
  const { key, banned = 1 } = req.body;
  db.prepare('UPDATE keys SET banned = ? WHERE key = ?').run(banned ? 1 : 0, key);
  res.json({ ok: true });
});

app.post('/admin/extend', adminAuth, (req, res) => {
  const { key, days = 30 } = req.body;
  db.prepare('UPDATE keys SET expires_at = expires_at + ? WHERE key = ?')
    .run(days * 86400000, key);
  res.json({ ok: true });
});

app.get('/admin/public-key', (req, res) => {
  res.json({ publicKey: Buffer.from(PUBLIC_KEY).toString('hex') });
});

// serve admin panel
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

app.listen(PORT, () => {
  console.log(`SM Key Server running on :${PORT}`);
  console.log(`Admin panel: http://localhost:${PORT}/admin`);
});
