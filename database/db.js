const { DatabaseSync } = require('node:sqlite');
const path = require('path');
const fs = require('fs');

// Ensure data directory exists with serverless (/tmp) fallback
let dataDir;
let db;

try {
  if (process.env.VERCEL) {
    dataDir = path.join('/tmp', 'data');
  } else {
    dataDir = path.join(__dirname, '..', 'data');
  }

  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }

  const dbPath = path.join(dataDir, 'app.db');
  db = new DatabaseSync(dbPath);
} catch (err) {
  console.warn('⚠️ Primary database path unavailable, falling back to /tmp or in-memory:', err.message);
  try {
    const tmpDir = path.join('/tmp', 'data');
    if (!fs.existsSync(tmpDir)) fs.mkdirSync(tmpDir, { recursive: true });
    db = new DatabaseSync(path.join(tmpDir, 'app.db'));
  } catch (_) {
    db = new DatabaseSync(':memory:');
  }
}

// Enable WAL mode & Foreign Keys
try {
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
} catch (_) {}

// ── Schema ──
db.exec(`
  CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    company TEXT,
    phone TEXT,
    message TEXT NOT NULL,
    source TEXT DEFAULT 'contact_form',
    status TEXT DEFAULT 'new',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS newsletter_subscribers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    subscribed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_active INTEGER DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'viewer',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS site_stats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    stat_key TEXT UNIQUE NOT NULL,
    stat_value TEXT NOT NULL,
    stat_label TEXT NOT NULL,
    display_order INTEGER DEFAULT 0,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sess TEXT NOT NULL,
    expired_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS email_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    access_token TEXT,
    refresh_token TEXT,
    token_expiry INTEGER,
    connected_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_scanned_at DATETIME,
    status TEXT DEFAULT 'connected',
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS email_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER,
    message_id TEXT UNIQUE,
    thread_id TEXT,
    sender TEXT NOT NULL,
    sender_name TEXT,
    recipient TEXT,
    subject TEXT,
    date DATETIME,
    snippet TEXT,
    body_text TEXT,
    summary TEXT,
    threat_score INTEGER DEFAULT 0,
    threat_level TEXT DEFAULT 'safe',
    is_phishing INTEGER DEFAULT 0,
    phishing_reasons TEXT,
    malicious_links TEXT,
    suspicious_attachments TEXT,
    leaked_secrets TEXT,
    auth_issues TEXT,
    classification_category TEXT DEFAULT 'legitimate',
    classification_confidence REAL DEFAULT 0,
    classification_details TEXT,
    scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (account_id) REFERENCES email_accounts(id) ON DELETE CASCADE
  );

  CREATE TRIGGER IF NOT EXISTS trg_contacts_updated_at
  AFTER UPDATE OF name, email, company, phone, message, source, status ON contacts
  FOR EACH ROW
  BEGIN
    UPDATE contacts SET updated_at = CURRENT_TIMESTAMP WHERE id = OLD.id;
  END;

  CREATE TRIGGER IF NOT EXISTS trg_site_stats_updated_at
  AFTER UPDATE OF stat_key, stat_value, stat_label, display_order ON site_stats
  FOR EACH ROW
  BEGIN
    UPDATE site_stats SET updated_at = CURRENT_TIMESTAMP WHERE id = OLD.id;
  END;

  CREATE TABLE IF NOT EXISTS scanner_daemon (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    is_enabled INTEGER DEFAULT 1,
    interval_minutes INTEGER DEFAULT 5,
    last_run_at DATETIME,
    last_status TEXT DEFAULT 'idle',
    last_items_scanned INTEGER DEFAULT 0,
    last_threats_detected INTEGER DEFAULT 0
  );

  INSERT OR IGNORE INTO scanner_daemon (id, is_enabled, interval_minutes, last_status) VALUES (1, 1, 5, 'idle');
`);

// Safe runtime migration for existing databases
try {
  db.exec("ALTER TABLE email_scans ADD COLUMN classification_category TEXT DEFAULT 'legitimate';");
} catch (_) {}

try {
  db.exec("ALTER TABLE email_scans ADD COLUMN classification_confidence REAL DEFAULT 0;");
} catch (_) {}

try {
  db.exec("ALTER TABLE email_scans ADD COLUMN classification_details TEXT;");
} catch (_) {}

// Auto-seed default site stats if empty
try {
  const statCheck = db.prepare('SELECT COUNT(*) as count FROM site_stats').get();
  if (!statCheck || statCheck.count === 0) {
    const insertStat = db.prepare('INSERT OR IGNORE INTO site_stats (stat_key, stat_value, stat_label, display_order) VALUES (?, ?, ?, ?)');
    insertStat.run('clients', '300+', 'Clients', 1);
    insertStat.run('satisfaction', '99%', 'Satisfaction', 2);
    insertStat.run('revenue', '$5M+', 'Revenue', 3);
  }
} catch (e) {
  console.warn('⚠️ Auto-seeding site_stats:', e.message);
}

// Auto-seed admin user only when ADMIN_PASSWORD is explicitly provided
try {
  const adminUsername = (process.env.ADMIN_USERNAME || 'admin').trim();
  const adminEmail = (process.env.ADMIN_EMAIL || 'admin@cybersec.local').trim();
  const adminPassword = (process.env.ADMIN_PASSWORD || '').trim();
  const existingAdmin = db.prepare('SELECT id FROM users WHERE username = ? OR role = ?').get(adminUsername, 'admin');
  if (!existingAdmin && adminPassword) {
    const bcrypt = require('bcryptjs');
    const hash = bcrypt.hashSync(adminPassword, 10);
    db.prepare('INSERT OR IGNORE INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)').run(
      adminUsername,
      adminEmail,
      hash,
      'admin'
    );
  }
} catch (e) {
  console.warn('⚠️ Auto-seeding admin:', e.message);
}

module.exports = db;

