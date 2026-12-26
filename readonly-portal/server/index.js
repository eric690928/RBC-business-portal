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
if (isProduction && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
  throw new Error('SESSION_SECRET must be configured with at least 32 characters in production.');
}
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

// Reject cross-origin state-changing API requests. This demo uses same-origin
// browser requests only; no cross-origin API clients are supported.
app.use((req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) || !req.path.startsWith('/api/')) return next();
  let suppliedOrigin = req.get('origin');
  if (!suppliedOrigin && req.get('referer')) {
    try { suppliedOrigin = new URL(req.get('referer')).origin; } catch { return res.status(403).json({ error: 'Request origin could not be verified.' }); }
  }
  if (!suppliedOrigin) return res.status(403).json({ error: 'Request origin could not be verified.' });
  let expectedOrigin;
  try {
    expectedOrigin = process.env.APP_ORIGIN ? new URL(process.env.APP_ORIGIN).origin : `${req.protocol}://${req.get('host')}`;
  } catch {
    return res.status(500).json({ error: 'APP_ORIGIN is not a valid URL.' });
  }
  if (suppliedOrigin !== expectedOrigin) return res.status(403).json({ error: 'Cross-origin request rejected.' });
  next();
});

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many sign-in attempts. Try again later.' } });
const requireAuth = async (req,res,next) => {
  if (!req.session.user) return res.status(401).json({ error: 'Authentication required.' });
  try {
    const current = await pool.query('SELECT id,username,role,active,auth_version FROM users WHERE id=$1',[req.session.user.id]);
    if (!current.rowCount || !current.rows[0].active) {
      return req.session.destroy(() => res.status(401).json({ error: 'Your account is inactive. Sign in again if access is restored.' }));
    }
    if (req.session.authVersion !== Number(current.rows[0].auth_version)) {
      return req.session.destroy(() => res.status(401).json({ error: 'Your password or security settings changed. Please sign in again.' }));
    }
    req.session.user = safeUser(current.rows[0]);
    next();
  } catch (error) { next(error); }
};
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
    req.session.authVersion = Number(user.auth_version || 0);
    await audit(req,'login','Successful sign-in');
    res.json({ user: safeUser(user) });
  });
});
app.post('/api/auth/logout', requireAuth, async (req,res) => {
  await audit(req,'logout','User signed out');
  req.session.destroy(() => { res.clearCookie('portal.sid'); res.json({ ok: true }); });
});
app.get('/api/auth/me', async (req,res,next) => {
  if (!req.session.user) return res.json({user:null});
  try {
    const current=await pool.query('SELECT id,username,role,active,auth_version FROM users WHERE id=$1',[req.session.user.id]);
    if (!current.rowCount || !current.rows[0].active || req.session.authVersion !== Number(current.rows[0].auth_version)) return req.session.destroy(()=>res.json({user:null}));
    req.session.user=safeUser(current.rows[0]);
    res.json({user:req.session.user});
  } catch(error) { next(error); }
});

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
  if (!Number.isInteger(targetId) || targetId < 1) return res.status(400).json({error:'Invalid user.'});
  if (targetId === req.session.user.id && (parsed.data.active === false || parsed.data.role === 'viewer')) return res.status(400).json({error:'You cannot deactivate or demote your own administrator account.'});

  const client = await pool.connect();
  let updated;
  try {
    await client.query('BEGIN');
    // Serialize all admin-role removals so two concurrent requests cannot remove the final admin.
    await client.query('SELECT pg_advisory_xact_lock($1)', [72419031]);
    const target = await client.query('SELECT id,username,role,active FROM users WHERE id=$1 FOR UPDATE', [targetId]);
    if (!target.rowCount) {
      await client.query('ROLLBACK');
      return res.status(404).json({error:'User not found.'});
    }
    const removesAdmin = target.rows[0].role === 'admin' && target.rows[0].active && (parsed.data.active === false || parsed.data.role === 'viewer');
    if (removesAdmin) {
      const count = await client.query("SELECT COUNT(*)::int AS n FROM users WHERE role='admin' AND active=TRUE");
      if (count.rows[0].n <= 1) {
        await client.query('ROLLBACK');
        return res.status(400).json({error:'At least one active administrator must remain.'});
      }
    }
    const fields=[]; const values=[];
    if (parsed.data.active !== undefined) { values.push(parsed.data.active); fields.push(`active=$${values.length}`); }
    if (parsed.data.role) { values.push(parsed.data.role); fields.push(`role=$${values.length}`); }
    if (parsed.data.password) {
      values.push(await bcrypt.hash(parsed.data.password,12)); fields.push(`password_hash=$${values.length}`);
      fields.push('auth_version=auth_version+1');
    }
    values.push(targetId);
    updated = await client.query(`UPDATE users SET ${fields.join(',')} WHERE id=$${values.length} RETURNING id,username,role,active,created_at`, values);
    await client.query('COMMIT');
  } catch (e) {
    await client.query('ROLLBACK');
    throw e;
  } finally { client.release(); }
  await audit(req,'update_user',`Updated user id ${targetId}`);
  res.json({user:updated.rows[0]});
});

// Admin-only management of synthetic demo accounts and viewer assignments.
app.get('/api/admin/accounts', requireAuth, requireAdmin, async (_req,res) => {
  const result = await pool.query(`SELECT a.id,a.account_ref,a.display_name,a.account_type,a.currency,
    a.balance_cents,a.available_cents,a.status,a.created_at,
    COALESCE(array_agg(ua.user_id) FILTER (WHERE ua.user_id IS NOT NULL), '{}') AS assigned_user_ids
    FROM accounts a LEFT JOIN user_accounts ua ON ua.account_id=a.id
    GROUP BY a.id ORDER BY a.id`);
  res.json({ accounts: result.rows.map(a => ({ ...a, balance_cents:Number(a.balance_cents), available_cents:Number(a.available_cents), assigned_user_ids:a.assigned_user_ids.map(Number) })) });
});
app.post('/api/admin/accounts', requireAuth, requireAdmin, async (req,res) => {
  const schema = z.object({
    display_name:z.string().trim().min(2).max(120),
    account_type:z.string().trim().min(2).max(60),
    currency:z.string().trim().length(3).transform(v=>v.toUpperCase()).refine(v=>/^[A-Z]{3}$/.test(v)),
    balance_cents:z.number().int().min(0).max(100000000000),
    available_cents:z.number().int().min(0).max(100000000000),
    status:z.enum(['Open','Restricted','Closed']).default('Open')
  }).refine(v=>v.available_cents<=v.balance_cents,{message:'Available balance cannot exceed current balance.'});
  const parsed=schema.safeParse(req.body);
  if(!parsed.success) return res.status(400).json({error:'Enter valid demo account details. Available balance cannot exceed current balance.'});
  const ref=`DEMO-${Date.now().toString(36).toUpperCase()}-${Math.random().toString(36).slice(2,6).toUpperCase()}`;
  const a=parsed.data;
  const result=await pool.query(`INSERT INTO accounts (account_ref,display_name,account_type,currency,balance_cents,available_cents,status)
    VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,[ref,a.display_name,a.account_type,a.currency,a.balance_cents,a.available_cents,a.status]);
  await audit(req,'create_demo_account',`Created synthetic account ${ref}`);
  res.status(201).json({account:result.rows[0]});
});
app.patch('/api/admin/accounts/:id', requireAuth, requireAdmin, async (req,res) => {
  const schema = z.object({
    display_name:z.string().trim().min(2).max(120),
    account_type:z.string().trim().min(2).max(60),
    currency:z.string().trim().length(3).transform(v=>v.toUpperCase()).refine(v=>/^[A-Z]{3}$/.test(v)),
    balance_cents:z.number().int().min(0).max(100000000000),
    available_cents:z.number().int().min(0).max(100000000000),
    status:z.enum(['Open','Restricted','Closed'])
  }).refine(v=>v.available_cents<=v.balance_cents,{message:'Available balance cannot exceed current balance.'});
  const parsed=schema.safeParse(req.body);
  if(!parsed.success) return res.status(400).json({error:'Enter valid demo account details. Available balance cannot exceed current balance.'});
  const id=Number(req.params.id);
  if(!Number.isInteger(id)||id<1) return res.status(400).json({error:'Invalid account.'});
  const a=parsed.data;
  const result=await pool.query(`UPDATE accounts SET display_name=$1,account_type=$2,currency=$3,balance_cents=$4,available_cents=$5,status=$6 WHERE id=$7 RETURNING *`,[a.display_name,a.account_type,a.currency,a.balance_cents,a.available_cents,a.status,id]);
  if(!result.rowCount) return res.status(404).json({error:'Account not found.'});
  await audit(req,'update_demo_account',`Updated synthetic account ${result.rows[0].account_ref}`);
  res.json({account:result.rows[0]});
});
app.put('/api/admin/users/:id/accounts', requireAuth, requireAdmin, async (req,res) => {
  const targetId=Number(req.params.id);
  if(!Number.isInteger(targetId)||targetId<1) return res.status(400).json({error:'Invalid user.'});
  const parsed=z.object({accountIds:z.array(z.number().int().positive()).max(500)}).safeParse(req.body);
  if(!parsed.success) return res.status(400).json({error:'Provide a valid list of account IDs.'});
  const user=await pool.query('SELECT id,username,role FROM users WHERE id=$1',[targetId]);
  if(!user.rowCount) return res.status(404).json({error:'User not found.'});
  const ids=[...new Set(parsed.data.accountIds)];
  if(ids.length){
    const found=await pool.query('SELECT id FROM accounts WHERE id=ANY($1::int[])',[ids]);
    if(found.rowCount!==ids.length) return res.status(400).json({error:'One or more selected accounts do not exist.'});
  }
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    await client.query('DELETE FROM user_accounts WHERE user_id=$1',[targetId]);
    for(const id of ids) await client.query('INSERT INTO user_accounts (user_id,account_id) VALUES ($1,$2)',[targetId,id]);
    await client.query('COMMIT');
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
  await audit(req,'assign_demo_accounts',`Updated account assignments for ${user.rows[0].username}; ${ids.length} account(s)`);
  res.json({ok:true,accountIds:ids});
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
