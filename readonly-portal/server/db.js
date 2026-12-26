import pg from 'pg';
import bcrypt from 'bcryptjs';
const { Pool } = pg;

export const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

export async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(80) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','viewer')),
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS accounts (
      id SERIAL PRIMARY KEY,
      account_ref VARCHAR(32) UNIQUE NOT NULL,
      display_name VARCHAR(120) NOT NULL,
      account_type VARCHAR(60) NOT NULL,
      currency CHAR(3) NOT NULL DEFAULT 'CAD',
      balance_cents BIGINT NOT NULL DEFAULT 0,
      available_cents BIGINT NOT NULL DEFAULT 0,
      status VARCHAR(20) NOT NULL DEFAULT 'Open',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS user_accounts (
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
      PRIMARY KEY (user_id, account_id)
    );
    CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      account_id INTEGER REFERENCES accounts(id) ON DELETE CASCADE,
      posted_at TIMESTAMPTZ NOT NULL,
      description VARCHAR(200) NOT NULL,
      category VARCHAR(80) NOT NULL,
      amount_cents BIGINT NOT NULL,
      reference_code VARCHAR(40) NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
      username VARCHAR(80),
      action VARCHAR(100) NOT NULL,
      detail TEXT,
      ip_address VARCHAR(80),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  // Safe additive migration for existing installations. Existing sessions are
  // invalidated only when a password/security version is explicitly changed.
  await pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_version INTEGER NOT NULL DEFAULT 0');

  const accountCount = await pool.query('SELECT COUNT(*)::int AS count FROM accounts');
  if (accountCount.rows[0].count === 0) {
    const a = await pool.query(`INSERT INTO accounts (account_ref, display_name, account_type, currency, balance_cents, available_cents)
      VALUES ('DEMO-001-4821','Operating Account','Business Chequing','CAD',2847590,2762590) RETURNING id`);
    const accountId = a.rows[0].id;
    const demoRows = [
      ['2026-12-23T15:42:00Z','Client payment — Northwind Studio','Incoming transfer',425000,'DEMO-TRX-10021'],
      ['2026-12-22T18:10:00Z','Office supplies','Purchase',-12875,'DEMO-TRX-10020'],
      ['2026-12-20T13:05:00Z','Monthly software subscription','Subscription',-4900,'DEMO-TRX-10019'],
      ['2026-12-18T16:30:00Z','Client payment — Maple Works','Incoming transfer',187500,'DEMO-TRX-10018'],
      ['2026-12-16T11:20:00Z','Commercial insurance','Insurance',-23500,'DEMO-TRX-10017'],
      ['2026-12-12T09:15:00Z','Mobile deposit','Deposit',95000,'DEMO-TRX-10016']
    ];
    for (const row of demoRows) await pool.query('INSERT INTO transactions (account_id,posted_at,description,category,amount_cents,reference_code) VALUES ($1,$2,$3,$4,$5,$6)', [accountId,...row]);
  }

  const adminUsername = process.env.ADMIN_USERNAME;
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (adminUsername && adminPassword) {
    const exists = await pool.query('SELECT id FROM users WHERE username=$1', [adminUsername]);
    if (!exists.rowCount) {
      const hash = await bcrypt.hash(adminPassword, 12);
      await pool.query('INSERT INTO users (username,password_hash,role) VALUES ($1,$2,\'admin\')', [adminUsername,hash]);
    }
  }
}

export async function audit(req, action, detail = '') {
  if (!req.session?.user) return;
  await pool.query('INSERT INTO audit_logs (user_id,username,action,detail,ip_address) VALUES ($1,$2,$3,$4,$5)',
    [req.session.user.id, req.session.user.username, action, detail, req.ip]);
}
