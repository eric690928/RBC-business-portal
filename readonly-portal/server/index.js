import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool, initializeDatabase, audit } from './db.js';

const app = express();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const isProduction = process.env.NODE_ENV === 'production';
if (isProduction) app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
const PgSession = connectPgSimple(session);
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  name: 'portal.sid',
  secret: process.env.SESSION_SECRET || 'local-development-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: isProduction, sameSite: 'lax', maxAge: 1000 * 60 * 60 * 8 }
}));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many sign-in attempts. Try again later.' } });
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({ error: 'Authentication required.' });
const requireAdmin = (req,res,next) => req.session.user?.role === 'admin' ? next() : res.status(403).json({ error: 'Administrator access required.' });
const safeUser = u => ({ id: u.id, username: u.username, role: u.role });

app.get('/api/health', (_req,res) => res.json({ status: 'ok' }));
app.post('/api/auth/login', loginLimiter, async (req,res) => {
  const schema = z.object({ username: z.string().min(1).max(80), password: z.string().min(1).max(200) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Enter your username and password.' });
  const { username, password } = parsed.data;
  const result = await pool.query('SELECT * FROM users WHERE username=$1 AND active=TRUE', [username]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(password,user.password_hash))) {
    await pool.query('INSERT INTO audit_logs (username,action,detail,ip_address) VALUES ($1,$2,$3,$4)', [username,'login_failed','Invalid credentials',req.ip]);
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  req.session.regenerate(async err => {
    if (err) return res.status(500).json({ error: 'Unable to create session.' });
    req.session.user = safeUser(user);
    await audit(req,'login','Successful sign-in');
    res.json({ user: safeUser(user) });
  });
});
app.post('/api/auth/logout', requireAuth, async (req,res) => {
  await audit(req,'logout','User signed out');
  req.session.destroy(() => { res.clearCookie('portal.sid'); res.json({ ok: true }); });
});
app.get('/api/auth/me', (req,res) => res.json({ user: req.session.user || null }));

app.get('/api/dashboard', requireAuth, async (req,res) => {
  const accounts = await pool.query(`SELECT a.* FROM accounts a
    JOIN user_accounts ua ON ua.account_id=a.id WHERE ua.user_id=$1 ORDER BY a.id`, [req.session.user.id]);
  // Admins can inspect all seeded/demo accounts; viewers only see explicitly assigned accounts.
  const rows = req.session.user.role === 'admin'
    ? (await pool.query('SELECT * FROM accounts ORDER BY id')).rows : accounts.rows;
  const total = rows.reduce((sum,a) => sum + Number(a.balance_cents),0);
  const recent = rows.length ? (await pool.query(`SELECT t.*, a.display_name FROM transactions t JOIN accounts a ON a.id=t.account_id
    WHERE t.account_id = ANY($1::int[]) ORDER BY t.posted_at DESC LIMIT 8`, [rows.map(a=>a.id)])).rows : [];
  res.json({ accounts: rows.map(a => ({ ...a, balance_cents: Number(a.balance_cents), available_cents: Number(a.available_cents) })), total_balance_cents: total, recent });
});
app.get('/api/accounts/:id/transactions', requireAuth, async (req,res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid account.' });
  const access = req.session.user.role === 'admin' ? await pool.query('SELECT id FROM accounts WHERE id=$1',[id]) : await pool.query('SELECT a.id FROM accounts a JOIN user_accounts ua ON ua.account_id=a.id WHERE a.id=$1 AND ua.user_id=$2',[id,req.session.user.id]);
  if (!access.rowCount) return res.status(404).json({ error: 'Account not found.' });
  const result = await pool.query('SELECT id,posted_at,description,category,amount_cents,reference_code FROM transactions WHERE account_id=$1 ORDER BY posted_at DESC LIMIT 100',[id]);
  await audit(req,'view_transactions',`Account id ${id}`);
  res.json({ transactions: result.rows.map(t=>({...t,amount_cents:Number(t.amount_cents)})) });
});

app.get('/api/admin/users', requireAuth, requireAdmin, async (_req,res) => {
  const result = await pool.query('SELECT id,username,role,active,created_at FROM users ORDER BY id');
  res.json({ users: result.rows });
});
app.post('/api/admin/users', requireAuth, requireAdmin, async (req,res) => {
  const schema = z.object({ username:z.string().trim().min(3).max(80).regex(/^[a-zA-Z0-9._-]+$/), password:z.string().min(12).max(200), role:z.enum(['viewer','admin']).default('viewer') });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: 'Username must be 3–80 letters/numbers/dots/dashes. Password must be at least 12 characters.' });
  try {
    const hash = await bcrypt.hash(parsed.data.password,12);
    const result = await pool.query('INSERT INTO users (username,password_hash,role) VALUES ($1,$2,$3) RETURNING id,username,role,active,created_at',[parsed.data.username,hash,parsed.data.role]);
    await audit(req,'create_user',`Created ${parsed.data.username}`);
    res.status(201).json({ user:result.rows[0] });
  } catch (e) { if (e.code==='23505') return res.status(409).json({error:'That username already exists.'}); throw e; }
});
app.patch('/api/admin/users/:id', requireAuth, requireAdmin, async (req,res) => {
  const schema = z.object({ active:z.boolean().optional(), role:z.enum(['viewer','admin']).optional(), password:z.string().min(12).max(200).optional() }).refine(v=>Object.keys(v).length>0);
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({error:'Provide a valid active status, role, or new password (12+ characters).'});
  const targetId = Number(req.params.id);
  if (targetId === req.session.user.id && parsed.data.active === false) return res.status(400).json({error:'You cannot deactivate your own account.'});
  const fields=[]; const values=[];
  if (parsed.data.active !== undefined) { values.push(parsed.data.active); fields.push(`active=$${values.length}`); }
  if (parsed.data.role) { values.push(parsed.data.role); fields.push(`role=$${values.length}`); }
  if (parsed.data.password) { values.push(await bcrypt.hash(parsed.data.password,12)); fields.push(`password_hash=$${values.length}`); }
  values.push(targetId);
  const result=await pool.query(`UPDATE users SET ${fields.join(',')} WHERE id=$${values.length} RETURNING id,username,role,active,created_at`,values);
  if (!result.rowCount) return res.status(404).json({error:'User not found.'});
  await audit(req,'update_user',`Updated user id ${targetId}`);
  res.json({user:result.rows[0]});
});
app.get('/api/admin/audit', requireAuth, requireAdmin, async (_req,res) => {
  const result=await pool.query('SELECT id,username,action,detail,ip_address,created_at FROM audit_logs ORDER BY created_at DESC LIMIT 100');
  res.json({logs:result.rows});
});

const clientDist = path.resolve(__dirname,'../client/dist');
app.use(express.static(clientDist));
app.get('*',(req,res)=>res.sendFile(path.join(clientDist,'index.html')));

const port=process.env.PORT || 3000;
initializeDatabase().then(()=>app.listen(port,()=>console.log(`Read-only demo portal listening on ${port}`))).catch(err=>{console.error('Startup failed',err);process.exit(1);});
