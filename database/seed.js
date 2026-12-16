require('dotenv').config();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const db = require('./db');

const SALT_ROUNDS = 10;

async function seed() {
  console.log('🌱 Seeding database...');

  // ── Admin user (configured via ADMIN_PASSWORD or generated securely once) ──
  const adminUsername = (process.env.ADMIN_USERNAME || 'admin').trim();
  const adminEmail = (process.env.ADMIN_EMAIL || 'admin@cybersec.local').trim();
  const existingAdmin = db.prepare('SELECT id FROM users WHERE username = ? OR role = ?').get(adminUsername, 'admin');
  if (!existingAdmin) {
    const envPassword = (process.env.ADMIN_PASSWORD || '').trim();
    const rawPassword = envPassword || crypto.randomBytes(12).toString('base64url');
    const hash = await bcrypt.hash(rawPassword, SALT_ROUNDS);
    db.prepare('INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)').run(
      adminUsername,
      adminEmail,
      hash,
      'admin'
    );
    if (envPassword) {
      console.log(`  ✓ Created admin user "${adminUsername}" using ADMIN_PASSWORD from environment`);
    } else {
      console.log(`  ✓ Created admin user "${adminUsername}" with generated one-time password: ${rawPassword}`);
      console.log('    (Set ADMIN_PASSWORD in .env to specify your own, or change it after signing in.)');
    }
  } else {
    console.log('  ⏭ Admin user already exists');
  }

  // ── Default site stats ──
  const stats = [
    { key: 'clients', value: '300+', label: 'Clients', order: 1 },
    { key: 'satisfaction', value: '99%', label: 'Satisfaction', order: 2 },
    { key: 'revenue', value: '$5M+', label: 'Revenue', order: 3 },
  ];

  const insertStat = db.prepare(`
    INSERT OR IGNORE INTO site_stats (stat_key, stat_value, stat_label, display_order)
    VALUES (?, ?, ?, ?)
  `);

  for (const s of stats) {
    const result = insertStat.run(s.key, s.value, s.label, s.order);
    if (result.changes > 0) {
      console.log(`  ✓ Seeded stat: ${s.value} ${s.label}`);
    } else {
      console.log(`  ⏭ Stat "${s.key}" already exists`);
    }
  }

  console.log('✅ Seed complete.');
}

seed().catch(err => {
  console.error('Seed failed:', err);
  process.exit(1);
});
