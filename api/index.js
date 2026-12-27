// AK Mobile Repairing, Accessories & Janseva Kendra
// Vercel Serverless + Neon Postgres (free tier). Env: DATABASE_URL, AUTH_SECRET, SETUP_CODE
// Tables are prefixed ak_ so this can share the Neon "client-sites" database safely.
// Each table stores (id, doc jsonb, created_at); business logic filters in JS (small-shop scale).
const crypto = require('crypto');
const fs = require('fs');

// Local test mode is never active in production, so its test fallbacks cannot weaken the live site.
const LOCAL = process.env.LOCAL_TEST === '1' && process.env.NODE_ENV !== 'production';
const LOCAL_FILE = process.env.LOCAL_FILE || '/tmp/ak-mobile-local.json';
const TABLES = ['ak_settings','ak_products','ak_repairs','ak_repair_updates','ak_customers','ak_invoices','ak_janseva_services','ak_applications','ak_expenses','ak_orders','ak_payments','ak_printing','ak_audit','ak_sessions','ak_rate_limits','ak_counters'];
const SHOPS = ['shop1','shop2','shop3'];
const shopOf = v => SHOPS.includes(v) ? v : 'shop2';

let _sql = null;
function db() {
  if (_sql) return _sql;
  if (!process.env.DATABASE_URL) return null;
  const { neon } = require('@neondatabase/serverless');
  _sql = neon(process.env.DATABASE_URL);
  return _sql;
}
function secret() { return process.env.AUTH_SECRET || (LOCAL ? 'local-test-secret' : ''); }

// ---------- local test store ----------
function localLoad() {
  try { return JSON.parse(fs.readFileSync(LOCAL_FILE, 'utf8')); }
  catch (e) { const s = {}; TABLES.forEach(t => s[t] = []); return s; }
}
function localSave(s) { fs.writeFileSync(LOCAL_FILE, JSON.stringify(s)); }

// ---------- data layer ----------
let schemaReady = false;
async function ensureSchema(sql) {
  if (schemaReady) return;
  for (const t of TABLES) {
    await sql.query(`CREATE TABLE IF NOT EXISTS ${t} (id TEXT PRIMARY KEY, doc JSONB NOT NULL, created_at TIMESTAMPTZ DEFAULT now())`);
  }
  // DB-level idempotency: ek hi clientTxnId se dusra bill/order/payment nahi ban sakta,
  // chahe do serverless instance ek saath try karein. Purane duplicate data par index
  // na bane to bhi site chalti rahe, isliye har index alag try/catch me hai.
  for (const t of ['ak_invoices','ak_payments','ak_orders','ak_repairs','ak_applications']) {
    try {
      await sql.query(`CREATE UNIQUE INDEX IF NOT EXISTS ${t}_client_txn_idx ON ${t} ((doc->>'clientTxnId')) WHERE COALESCE(doc->>'clientTxnId','') <> ''`);
    } catch (e) { console.error('clientTxnId index', t, e.message); }
  }
  schemaReady = true;
}
async function getAllRaw(table) {
  if (LOCAL) return localLoad()[table] || [];
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  const rows = await sql.query(`SELECT doc FROM ${table} ORDER BY created_at ASC`);
  return rows.map(r => r.doc);
}
// Soft-deleted record list/public/tracking me kabhi nahi dikhta; raw sirf
// duplicate-check aur backup ke liye hai.
async function getAll(table) {
  return (await getAllRaw(table)).filter(d => !d.deleted);
}
// Neon HTTP driver ka sql.transaction([...]) batch: saare statement ek hi
// Postgres transaction me chalte hain, koi ek fail ho to sab rollback.
// Guard statement galat haalat me cast-error dekar transaction rok deta hai,
// aur SELECT ... FOR UPDATE row lock leta hai. LOCAL_TEST me iska equivalent
// localTxn() hai (file snapshot rollback) — asal transaction sirf Postgres par hai.
async function pgTxn(statements) {
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  return sql.transaction(statements.map(([text, params]) => sql.query(text, params || [])));
}
async function localTxn(fn) {
  if (!LOCAL) return fn();
  const before = fs.existsSync(LOCAL_FILE) ? fs.readFileSync(LOCAL_FILE, 'utf8') : null;
  try { return await fn(); }
  catch (e) {
    try { if (before == null) fs.unlinkSync(LOCAL_FILE); else fs.writeFileSync(LOCAL_FILE, before); } catch (e2) {}
    throw e;
  }
}
const putStmt = (table, doc) => [`INSERT INTO ${table} (id, doc) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc`, [doc.id, JSON.stringify(doc)]];
const lockStmt = (table, id) => [`SELECT id FROM ${table} WHERE id = $1 FOR UPDATE`, [id]];
// conditionSql me $1 = id, aage ke param caller deta hai.
const guardStmt = (table, id, conditionSql, params) => [
  `SELECT (CASE WHEN EXISTS(SELECT 1 FROM ${table} WHERE id = $1 AND ${conditionSql}) THEN '1' ELSE 'guard-failed' END)::int`,
  [id].concat(params || [])];
async function put(table, doc) {
  if (LOCAL) {
    const s = localLoad(); const arr = s[table] || (s[table] = []);
    const i = arr.findIndex(d => d.id === doc.id);
    if (i >= 0) arr[i] = doc; else arr.push(doc);
    localSave(s); return doc;
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  await sql.query(
    `INSERT INTO ${table} (id, doc) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc`,
    [doc.id, JSON.stringify(doc)]);
  return doc;
}
async function remove(table, id) {
  if (LOCAL) {
    const s = localLoad(); s[table] = (s[table] || []).filter(d => d.id !== id); localSave(s); return;
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  await sql.query(`DELETE FROM ${table} WHERE id = $1`, [id]);
}

// ---------- helpers ----------
const clean = (v, n) => String(v == null ? '' : v).trim().slice(0, n || 300);
const num = v => { const n = Number(v); return isFinite(n) ? Math.round(n * 100) / 100 : 0; };
const uid = p => p + crypto.randomBytes(12).toString('hex'); // 96-bit random ID — andaza/collision mushkil (dusri audit P1)
const nowISO = () => new Date().toISOString();
function todayIST() {
  return new Date(Date.now() + 5.5 * 3600 * 1000).toISOString().slice(0, 10);
}
function hashPw(pw) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(String(pw), salt, 64).toString('hex');
}
function verifyPw(pw, stored) {
  try {
    const [salt, hash] = String(stored || '').split(':');
    if (!salt || !hash) return false;
    const test = crypto.scryptSync(String(pw), salt, 64);
    return crypto.timingSafeEqual(test, Buffer.from(hash, 'hex'));
  } catch (e) { return false; }
}
function b64url(b) { return Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
const SESSION_SECS = 12 * 3600;
async function issueSession(res) {
  const jti = crypto.randomBytes(24).toString('hex');
  const exp = Math.floor(Date.now() / 1000) + SESSION_SECS;
  await put('ak_sessions', { id: jti, role: 'admin', exp, revoked: false, createdAt: nowISO() });
  const p = b64url(JSON.stringify({ role: 'admin', jti, exp }));
  const token = p + '.' + b64url(crypto.createHmac('sha256', secret()).update(p).digest());
  res.setHeader('Set-Cookie', 'ak_admin_session=' + token + '; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=' + SESSION_SECS);
  return token;
}
function parseToken(t) {
  try {
    if (!secret()) return null;
    const [p, sig] = String(t || '').split('.');
    if (!p || !sig) return null;
    const expect = b64url(crypto.createHmac('sha256', secret()).update(p).digest());
    if (sig.length !== expect.length) return null;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return null;
    const d = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
    if (d.role !== 'admin' || !d.jti || !(d.exp > Math.floor(Date.now() / 1000))) return null;
    return d;
  } catch (e) { return null; }
}
function cookieToken(req) {
  const raw = String((req.headers && req.headers.cookie) || '');
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === 'ak_admin_session') return decodeURIComponent(part.slice(i + 1).trim());
  }
  return '';
}
async function verifySession(req) {
  const d = parseToken(cookieToken(req));
  if (!d) return false;
  const sessions = await getAll('ak_sessions');
  const s = sessions.find(x => x.id === d.jti);
  return !!(s && !s.revoked && s.exp > Math.floor(Date.now() / 1000));
}
async function revokeSession(req) {
  const d = parseToken(cookieToken(req));
  if (d) {
    const sessions = await getAll('ak_sessions');
    const s = sessions.find(x => x.id === d.jti);
    if (s) { s.revoked = true; await put('ak_sessions', s); }
  }
}
async function revokeAllSessions() {
  const sessions = await getAll('ak_sessions');
  for (const s of sessions) if (!s.revoked) { s.revoked = true; await put('ak_sessions', s); }
}
function csrfOk(req) {
  // Cookie session ke saath CSRF suraksha: custom header (cross-site form nahi bhej sakta)
  // + Origin host se match kare.
  if (req.headers['x-ak-admin'] !== '1') return false;
  const origin = req.headers.origin;
  if (origin) {
    try { if (new URL(origin).host !== req.headers.host) return false; } catch (e) { return false; }
  }
  return true;
}
// Rate limit + login lockout ab memory Map me nahi, ak_rate_limits table me hai:
// atomic upsert (INSERT ... ON CONFLICT DO UPDATE ... RETURNING) se har serverless
// instance ek hi counter dekhta hai. LOCAL_TEST me wahi logic file store par chalti hai
// (synchronous read-modify-write, is process me atomic).
const RATE_CLEAN_MS = 24 * 3600 * 1000;
function localRateDoc(key) {
  const store = localLoad();
  const arr = store.ak_rate_limits || (store.ak_rate_limits = []);
  let doc = arr.find(d => d.id === key);
  if (!doc) { doc = { id: key, n: 0, windowStart: 0, fails: 0, lockedUntil: 0, updatedAt: 0 }; arr.push(doc); }
  return { store, arr, doc };
}
function localRateSave(store, arr) {
  const now = Date.now();
  if (arr.length > 200) store.ak_rate_limits = arr.filter(d => now - (d.updatedAt || 0) < RATE_CLEAN_MS);
  localSave(store);
}
async function rateHit(key, max, windowMs) {
  const now = Date.now();
  if (LOCAL) {
    const { store, arr, doc } = localRateDoc(key);
    if (now - (doc.windowStart || 0) > windowMs) { doc.n = 0; doc.windowStart = now; }
    doc.n = (doc.n || 0) + 1; doc.updatedAt = now;
    localRateSave(store, arr);
    return doc.n > max;
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  const rows = await sql.query(
    `INSERT INTO ak_rate_limits (id, doc) VALUES ($1, jsonb_build_object('id', $1::text, 'n', 1, 'windowStart', $2::bigint, 'updatedAt', $2::bigint))
     ON CONFLICT (id) DO UPDATE SET doc = CASE
       WHEN $2::bigint - COALESCE((ak_rate_limits.doc->>'windowStart')::bigint, 0) > $3::bigint
         THEN jsonb_build_object('id', $1::text, 'n', 1, 'windowStart', $2::bigint, 'updatedAt', $2::bigint,
                'fails', COALESCE((ak_rate_limits.doc->>'fails')::int, 0),
                'lockedUntil', COALESCE((ak_rate_limits.doc->>'lockedUntil')::bigint, 0))
       ELSE jsonb_set(jsonb_set(ak_rate_limits.doc, '{n}', to_jsonb(COALESCE((ak_rate_limits.doc->>'n')::int, 0) + 1)), '{updatedAt}', to_jsonb($2::bigint))
     END
     RETURNING (doc->>'n')::int AS n`,
    [key, now, windowMs]);
  // Halki safai: kabhi-kabhi 24 ghante se purani entries hata do.
  if (Math.random() < 0.02) {
    try { await sql.query(`DELETE FROM ak_rate_limits WHERE COALESCE((doc->>'updatedAt')::bigint, 0) < $1::bigint`, [now - RATE_CLEAN_MS]); } catch (e) {}
  }
  return rows[0] && rows[0].n > max;
}
async function rateLimitedN(key, max, windowMs) { return rateHit(key, max, windowMs); }
async function rateLimited(key) { return rateHit(key, 20, 10 * 60 * 1000); }
// Time-window lockout only: 5 wrong tries lock that IP for 15 minutes, then the
// counter resets by itself. Old failures also expire, so the owner can never
// be locked out permanently. Lockout bhi ak_rate_limits me hi rehta hai.
const LOCK_WINDOW_MS = 15 * 60 * 1000;
async function loginLocked(key) {
  key = 'lock:' + key;
  if (LOCAL) {
    const doc = (localLoad().ak_rate_limits || []).find(d => d.id === key);
    return !!(doc && doc.lockedUntil > Date.now());
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  const rows = await sql.query(`SELECT COALESCE((doc->>'lockedUntil')::bigint, 0) AS until FROM ak_rate_limits WHERE id = $1`, [key]);
  return !!(rows[0] && Number(rows[0].until) > Date.now());
}
async function recordLoginFail(key) {
  key = 'lock:' + key;
  const now = Date.now();
  if (LOCAL) {
    const { store, arr, doc } = localRateDoc(key);
    if (now - (doc.windowStart || 0) > LOCK_WINDOW_MS && !(doc.lockedUntil > now)) { doc.fails = 0; doc.windowStart = now; }
    doc.fails = (doc.fails || 0) + 1;
    if (doc.fails >= 5) { doc.lockedUntil = now + LOCK_WINDOW_MS; doc.fails = 0; doc.windowStart = now; }
    doc.updatedAt = now;
    localRateSave(store, arr);
    return;
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  // fails/lockedUntil atomic update; n/windowStart (rate counter) surakshit rehta hai.
  await sql.query(
    `INSERT INTO ak_rate_limits (id, doc) VALUES ($1, jsonb_build_object('id', $1::text, 'n', 0, 'windowStart', $2::bigint, 'fails', 1, 'lockedUntil', 0, 'updatedAt', $2::bigint))
     ON CONFLICT (id) DO UPDATE SET doc =
       CASE WHEN COALESCE((ak_rate_limits.doc->>'lockedUntil')::bigint, 0) > $2::bigint THEN ak_rate_limits.doc
       ELSE jsonb_build_object('id', $1::text,
         'n', COALESCE((ak_rate_limits.doc->>'n')::int, 0),
         'windowStart', CASE WHEN $2::bigint - COALESCE((ak_rate_limits.doc->>'windowStart')::bigint, 0) > $3::bigint
                             OR COALESCE((ak_rate_limits.doc->>'fails')::int, 0) + 1 >= 5
                           THEN $2::bigint ELSE COALESCE((ak_rate_limits.doc->>'windowStart')::bigint, $2::bigint) END,
         'fails', CASE WHEN $2::bigint - COALESCE((ak_rate_limits.doc->>'windowStart')::bigint, 0) > $3::bigint THEN 1
                       WHEN COALESCE((ak_rate_limits.doc->>'fails')::int, 0) + 1 >= 5 THEN 0
                       ELSE COALESCE((ak_rate_limits.doc->>'fails')::int, 0) + 1 END,
         'lockedUntil', CASE WHEN $2::bigint - COALESCE((ak_rate_limits.doc->>'windowStart')::bigint, 0) <= $3::bigint
                              AND COALESCE((ak_rate_limits.doc->>'fails')::int, 0) + 1 >= 5
                            THEN $2::bigint + $3::bigint ELSE 0 END,
         'updatedAt', $2::bigint)
       END`,
    [key, now, LOCK_WINDOW_MS]);
}
async function clearLoginFails(key) {
  key = 'lock:' + key;
  if (LOCAL) {
    const { store, arr, doc } = localRateDoc(key);
    doc.fails = 0; doc.lockedUntil = 0; doc.updatedAt = Date.now();
    localRateSave(store, arr);
    return;
  }
  const sql = db(); if (!sql) return;
  await ensureSchema(sql);
  await sql.query(`UPDATE ak_rate_limits SET doc = jsonb_set(jsonb_set(doc, '{fails}', '0'::jsonb), '{lockedUntil}', '0'::jsonb) WHERE id = $1`, [key]);
}
function clientIp(req) {
  return clean(String((req.headers && req.headers['x-forwarded-for']) || '').split(',')[0], 60) || 'unknown';
}
// Honeypot: real customers never see or fill the hidden "website" field.
function honeypotFilled(body) { return clean(body && body.website, 200) !== ''; }
// GSTIN: 15-character pattern (2-digit state code + PAN + entity + Z + check char).
const GSTIN_RE = /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/;
function normMobile(v) {
  let d = String(v == null ? '' : v).replace(/\D/g, '');
  if (d.length === 12 && d.startsWith('91')) d = d.slice(2);
  if (d.length === 11 && d.startsWith('0')) d = d.slice(1);
  return /^[6-9]\d{9}$/.test(d) ? d : '';
}
const normGstin = v => clean(v, 30).replace(/\s+/g, '').toUpperCase();
// GSTIN mod-36 check digit: pehle 14 akshar, factor 1,2,1,2... se guna,
// har product ke quotient+remainder (base 36) jodo, check = (36 - sum%36) % 36.
function gstinChecksumOk(g) {
  const chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    const prod = chars.indexOf(g[i]) * (i % 2 === 0 ? 1 : 2);
    sum += Math.floor(prod / 36) + (prod % 36);
  }
  return chars[(36 - (sum % 36)) % 36] === g[14];
}
const GST_STATE_CODES = { 'jammu and kashmir':'01','himachal pradesh':'02','punjab':'03','chandigarh':'04','uttarakhand':'05','haryana':'06','delhi':'07','rajasthan':'08','uttar pradesh':'09','bihar':'10','sikkim':'11','arunachal pradesh':'12','nagaland':'13','manipur':'14','mizoram':'15','tripura':'16','meghalaya':'17','assam':'18','west bengal':'19','jharkhand':'20','odisha':'21','chhattisgarh':'22','madhya pradesh':'23','gujarat':'24','daman and diu':'25','dadra and nagar haveli and daman and diu':'26','maharashtra':'27','karnataka':'29','goa':'30','lakshadweep':'31','kerala':'32','tamil nadu':'33','puducherry':'34','andaman and nicobar islands':'35','telangana':'36','andhra pradesh':'37','ladakh':'38' };
Object.assign(GST_STATE_CODES, { 'up':'09','mp':'23','mh':'27','dl':'07','rj':'08','gj':'24','ka':'29','tn':'33','wb':'19','br':'10','pb':'03','hr':'06','uk':'05','hp':'02','jk':'01','kl':'32','ts':'36','ap':'37','od':'21','cg':'22','jh':'20','as':'18','ga':'30','ch':'04','py':'34' });
const GST_CODE_SET = new Set(Object.values(GST_STATE_CODES));
// Rajya naam ('Uttar Pradesh'), code ('09' / 9) dono chalein; galat ho to ''.
function stateCodeOf(v) {
  const t = clean(v, 60).toLowerCase();
  if (!t) return '';
  if (/^\d{1,2}$/.test(t)) { const c = t.padStart(2, '0'); return GST_CODE_SET.has(c) ? c : ''; }
  return GST_STATE_CODES[t] || '';
}
const isValidGstin = v => {
  const g = normGstin(v);
  return GSTIN_RE.test(g) && GST_CODE_SET.has(g.slice(0, 2)) && gstinChecksumOk(g);
};
// Payment method sirf yahi chaar; client kuch aur bheje to bill/payment rukega.
const PAY_MODES = { cash: 'Cash', upi: 'UPI', card: 'Card', bank: 'Bank' };
const normPayMode = v => PAY_MODES[clean(v, 20).toLowerCase()] || '';
// Bills are created one at a time inside this process, so a double-click /
// retry with the same clientTxnId, or two bills racing for the last stock,
// cannot both slip through the check-then-save gap.
// Ek process ke andar stock/payment/order badlav ek-ek karke chalte hain;
// Postgres par asal suraksha transaction + row lock se hai (pgTxn).
let billingChain = Promise.resolve();
function withStockLock(fn) {
  const run = billingChain.then(fn, fn);
  billingChain = run.then(() => {}, () => {});
  return run;
}
const withBillingLock = withStockLock;
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const REPAIR_STATUSES = ['Booking Received','Device Received','Under Inspection','Diagnosis Completed','Estimate Sent','Customer Approval Pending','Repair In Progress','Quality Testing','Ready for Delivery','Delivered / Closed','Cancelled'];
const LEGACY_STATUS = { 'Received':'Booking Received', 'Waiting for Parts':'Repair In Progress', 'Repair in Progress':'Repair In Progress', 'Repaired':'Quality Testing', 'Quality Check':'Quality Testing', 'Ready for Pickup':'Ready for Delivery', 'Delivered':'Delivered / Closed' };
const normStatus = v => REPAIR_STATUSES.includes(v) ? v : (LEGACY_STATUS[v] || 'Booking Received');
const DEFAULT_SETTINGS = {
  id: 'main',
  shopName: 'AK Mobile Repairing, Accessories & Janseva Kendra',
  tagline: 'एक ही जगह, हर समस्या का समाधान।',
  phone: '8173993264', whatsapp: '8173993264',
  address: 'Maindipur, Post Surajpur, Block Banikoder, Zila Barabanki, Uttar Pradesh kshetra — sahi rasta jaanne ke liye call karein',
  timing: 'Subah 10 baje – Raat 9 baje (Roz)',
  upiId: '', adminPasswordHash: '', counters: { repair: 0, invoice: 0, application: 0, order: 0, printing: 0 },
  printFormat: '80',
  offers: '',
  shops: {
    shop1: { name: 'Janseva Vibhaag', gstin: '', gstEnabled: false, state: 'Uttar Pradesh' },
    shop2: { name: 'Mobile Vibhaag', gstin: '', gstEnabled: false, state: 'Uttar Pradesh' },
    shop3: { name: 'Printing Vibhaag', gstin: '', gstEnabled: false, state: 'Uttar Pradesh' }
  }
};
async function getSettings() {
  const all = await getAll('ak_settings');
  const s = all.find(d => d.id === 'main');
  const merged = Object.assign({}, DEFAULT_SETTINGS, s || {}, { counters: Object.assign({}, DEFAULT_SETTINGS.counters, (s || {}).counters || {}) });
  if (!merged.phone) merged.phone = DEFAULT_SETTINGS.phone;
  if (!merged.whatsapp) merged.whatsapp = DEFAULT_SETTINGS.whatsapp;
  if (!merged.address) merged.address = DEFAULT_SETTINGS.address;
  merged.shops = {};
  for (const k of SHOPS) merged.shops[k] = Object.assign({}, DEFAULT_SETTINGS.shops[k], ((s || {}).shops || {})[k] || {});
  return merged;
}
async function saveSettings(s) { return put('ak_settings', s); }
// Counter atomic hai: ak_counters me INSERT ... ON CONFLICT DO UPDATE ... RETURNING,
// taaki do instance ek hi invoice/repair number na de dein. Pehli baar purani
// settings.counters value se seed hota hai, taaki number peeche na jaye.
async function nextCounter(kind) {
  const settings = await getSettings();
  const seed = parseInt((settings.counters || {})[kind]) || 0;
  if (LOCAL) {
    const store = localLoad();
    const arr = store.ak_counters || (store.ak_counters = []);
    let doc = arr.find(d => d.id === kind);
    if (!doc) { doc = { id: kind, value: seed }; arr.push(doc); }
    doc.value = Math.max(parseInt(doc.value) || 0, seed) + 1;
    localSave(store);
    return doc.value;
  }
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  const rows = await sql.query(
    `INSERT INTO ak_counters (id, doc) VALUES ($1, jsonb_build_object('id', $1::text, 'value', $2::bigint + 1))
     ON CONFLICT (id) DO UPDATE SET doc = jsonb_set(ak_counters.doc, '{value}',
       to_jsonb(GREATEST(COALESCE((ak_counters.doc->>'value')::bigint, 0), $2::bigint) + 1))
     RETURNING (doc->>'value')::bigint AS value`,
    [kind, seed]);
  return Number(rows[0].value);
}
async function nextNumber(kind, prefix) {
  const n = await nextCounter(kind);
  // Sequential number ke saath random hissa: ID guess karke tracking nahi ho sakti.
  // Purane ID (bina/4-akshar random wale) exact match se chalte rehte hain.
  const rand = Array.from(crypto.randomBytes(6)).map(b => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[b % 31]).join('');
  return prefix + '-' + new Date().getFullYear() + '-' + String(n).padStart(5, '0') + '-' + rand;
}
async function nextInvoiceNo(shop) {
  const n = await nextCounter('invoice_' + shop);
  const tag = { shop1: 'S1', shop2: 'S2', shop3: 'S3' }[shop] || 'S2';
  return 'AK-' + tag + '-' + new Date().getFullYear() + '-' + String(n).padStart(5, '0');
}
async function recordPayment(p) {
  await put('ak_payments', Object.assign({ id: uid('pay_'), createdAt: nowISO(), date: todayIST() }, p));
}
function publicSettings(s) {
  const { adminPasswordHash, counters, ...rest } = s;
  return Object.assign(rest, { setupDone: !!adminPasswordHash });
}
// Public responses use a whitelist, so cost/purchase price, margin, HSN, GST
// rate and any future internal field can never leak to visitors. The admin
// API still returns the full product record, including cost.
// available = physical stock - online order ke liye reserved.
const availableOf = p => Math.max(0, (parseInt(p.stock) || 0) - Math.max(0, parseInt(p.reserved) || 0));
function publicProduct(p) {
  const image = clean(p.image, 500);
  return { id: p.id, name: p.name, category: p.category, price: num(p.price), mrp: num(p.mrp),
    stock: availableOf(p), available: availableOf(p), condition: p.condition || '', warranty: p.warranty || '',
    description: p.description || '',
    image: /^(https?:\/\/|\/|data:image\/)/i.test(image) ? image : '',
    active: p.active !== false, demo: !!p.demo, brand: p.brand || '', variant: p.variant || '', compatibleModels: p.compatibleModels || '', sku: p.sku || '' };
}
function publicService(s) {
  return { id: s.id, name: s.name, description: s.description || '',
    govtFee: num(s.govtFee), serviceCharge: num(s.serviceCharge),
    active: s.active !== false, demo: !!s.demo, category: s.category || '', documents: s.documents || '' };
}
async function upsertCustomer(name, mobile) {
  mobile = clean(mobile, 15); name = clean(name, 80);
  if (!mobile) return null;
  const all = await getAll('ak_customers');
  let c = all.find(x => x.mobile === mobile);
  if (!c) {
    c = { id: uid('cus_'), name, mobile, address: '', note: '', createdAt: nowISO() };
    await put('ak_customers', c);
  } else if (name && !c.name) { c.name = name; await put('ak_customers', c); }
  return c;
}
async function addRepairUpdate(repairId, status, note) {
  await put('ak_repair_updates', { id: uid('upd_'), repairId, status: normStatus(status), note: clean(note, 300), at: nowISO() });
}
function auditDoc(event, detail) {
  return { id: uid('aud_'), event: clean(event, 60), detail: clean(detail, 500), at: nowISO() };
}
async function auditLog(event, detail) {
  try { await put('ak_audit', auditDoc(event, detail)); } catch (e) {}
}
const auditStmt = (event, detail) => putStmt('ak_audit', auditDoc(event, detail));
// Soft delete: record DB me rehta hai, list me nahi dikhta, audit banta hai.
async function softDelete(table, id, event, detail) {
  const all = await getAllRaw(table);
  const doc = all.find(d => d.id === id);
  if (!doc || doc.deleted) return null;
  doc.deleted = true; doc.deletedAt = nowISO();
  await put(table, doc);
  await auditLog(event, detail || (table + ' ' + id));
  return doc;
}

// ---------- seed (demo, clearly labelled) ----------
const DEMO_PRODUCTS = [
  ['Tempered Glass (Sab Model)', 'Tempered Glass', 149, 299, 40],
  ['Fast Charger 25W Type-C', 'Chargers & Cables', 499, 999, 25],
  ['Type-C Data Cable 1m', 'Chargers & Cables', 199, 399, 60],
  ['Bluetooth Neckband', 'Earphones & Headphones', 799, 1499, 18],
  ['Mobile Cover (Silicone)', 'Mobile Covers', 249, 499, 80],
  ['Power Bank 10000mAh', 'Gadgets', 999, 1799, 12],
  ['Smart Watch', 'Smart Watches', 1499, 2999, 8],
  ['Bluetooth Speaker', 'Bluetooth Speakers', 899, 1699, 10]
];
const DEMO_SERVICES = [
  ['PAN Card (Naya / Sudhar)', 'PAN sambandhit sahayata aur online aavedan', 'Pehchan Seva', 'Photo, pehchan patra aur pate ka praman dukaan par dikhayein — website par upload na karein'],
  ['Online Form / Sarkari Aavedan', 'Naukri, yojana aur pariksha ke online form', 'Sarkari Aavedan', 'Photo, hastakshar aur shiksha praman patra dukaan par layein'],
  ['Bijli Bill Bhugtan', 'Bijli bill jama karne me sahayata', 'Bill Bhugtan', 'Purana bijli bill ya upbhokta sankhya layein'],
  ['Rail / Bus Ticket Booking', 'Online ticket booking sahayata', 'Yatra', 'Yatri ka naam, umar aur yatra ki tareekh batayein'],
  ['Aadhaar Print / PVC Card', 'Aadhaar download aur PVC card print sahayata', 'Pehchan Seva', 'Dukaan par adhikrit prakriya se hoga — number website par na dein'],
  ['Photo Print / Photocopy', 'Passport photo, print aur photocopy', 'Print Seva', 'Print karne wali file/photo dukaan par layein'],
  ['Banking / Paisa Nikalna (AEPS)', 'Adhikrit seva uplabdh hone par hi', 'Banking', 'Adhikrit seva uplabdh hone par hi dukaan par prakriya hogi'],
  ['Voter ID / Ration Card Sahayata', 'Online aavedan aur sudhar sahayata', 'Pehchan Seva', 'Photo aur pate ka praman dukaan par dikhayein']
];
async function seedDemo() {
  const products = await getAll('ak_products');
  if (!products.some(p => p.demo)) {
    for (const [name, category, price, mrp, stock] of DEMO_PRODUCTS) {
      await put('ak_products', { id: uid('prd_'), name: name + ' (DEMO)', category, price, mrp, cost: 0, stock, condition: 'New', warranty: '', description: 'Demo product — admin se asli product jodein, demo hata dein.', image: '', active: true, demo: true, createdAt: nowISO() });
    }
  }
  const services = await getAll('ak_janseva_services');
  if (!services.some(s => s.demo)) {
    for (const [name, desc, category, documents] of DEMO_SERVICES) {
      await put('ak_janseva_services', { id: uid('svc_'), name, description: desc, govtFee: 0, serviceCharge: 0, category: category || '', documents: documents || '', active: true, demo: true, createdAt: nowISO() });
    }
  }
}
async function clearDemo() {
  for (const t of TABLES) {
    const all = await getAllRaw(t);
    for (const d of all) if (d.demo) await remove(t, d.id);
  }
}

// ---------- stock reservation expiry ----------
// 48 ghante se pending (New Order) reservation chhoot jati hai; order rehta hai,
// admin confirm kare to available dobara jaanch kar stock katega.
const RESERVATION_MS = 48 * 3600 * 1000;
async function releaseExpiredReservations() {
  const now = Date.now();
  const orders = await getAll('ak_orders');
  const expired = orders.filter(o => o.status === 'New Order' && o.reservationStatus === 'reserved'
    && Date.parse(o.reservationExpiresAt || o.createdAt || 0) + (o.reservationExpiresAt ? 0 : RESERVATION_MS) < now);
  for (const o of expired) {
    const items = Array.isArray(o.items) ? o.items : [];
    if (LOCAL) {
      await localTxn(async () => {
        const products = await getAll('ak_products');
        for (const line of items) {
          const pr = products.find(x => x.id === line.id);
          if (pr) { pr.reserved = Math.max(0, (parseInt(pr.reserved) || 0) - (parseInt(line.qty) || 0)); await put('ak_products', pr); }
        }
        o.reservationStatus = 'expired'; o.updatedAt = nowISO();
        await put('ak_orders', o);
        await auditLog('order-reservation-expired', o.orderId + ' 48 ghante pending, reservation chhooti');
      });
    } else {
      const stmts = [lockStmt('ak_orders', o.id),
        guardStmt('ak_orders', o.id, `COALESCE(doc->>'status','') = 'New Order' AND COALESCE(doc->>'reservationStatus','') = 'reserved' AND CASE WHEN COALESCE(doc->>'reservationExpiresAt','') = '' THEN false ELSE (doc->>'reservationExpiresAt')::timestamptz < now() END`)];
      for (const line of items) {
        stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{reserved}', to_jsonb(GREATEST(0, COALESCE((doc->>'reserved')::int, 0) - $2::int))) WHERE id = $1`,
          [line.id, parseInt(line.qty) || 0]]);
      }
      stmts.push([`UPDATE ak_orders SET doc = jsonb_set(jsonb_set(doc, '{reservationStatus}', '"expired"'::jsonb), '{updatedAt}', to_jsonb($2::text)) WHERE id = $1`, [o.id, nowISO()]]);
      stmts.push(auditStmt('order-reservation-expired', o.orderId + ' 48 ghante pending, reservation chhooti'));
      try { await pgTxn(stmts); } catch (e) { /* dusre instance ne pehle chhoda hoga */ }
    }
  }
  return expired.length;
}

// ---------- billing (POS invoice) ----------
// Billing + stock + payment ek hi Postgres transaction me (pgTxn); LOCAL_TEST me
// localTxn snapshot-rollback equivalent hai. Invoice number pehle atomic counter
// se aata hai — transaction rollback ho to woh number khaali reh sakta hai (gap),
// duplicate kabhi nahi banta.
async function handleCreateInvoice(body, send) {
  const shop = shopOf(body.shop);
  const clientTxnId = clean(body.clientTxnId, 80);
  if (clientTxnId) {
    const existing = (await getAllRaw('ak_invoices')).find(x => x.clientTxnId === clientTxnId && !x.deleted);
    if (existing) return send(200, { ok: true, invoice: existing, duplicate: true });
  }
  const items = Array.isArray(body.items) ? body.items.slice(0, 50) : [];
  if (!items.length) return send(400, { ok: false, error: 'Bill me kam se kam ek item jodein' });
  await releaseExpiredReservations();
  const settings = await getSettings();
  const shopCfg = settings.shops[shop] || {};
  const buyerGstin = normGstin(body.buyerGstin);
  if (buyerGstin && !isValidGstin(buyerGstin)) return send(400, { ok: false, error: 'खरीदार का GSTIN सही नहीं है — 15 अक्षरों का सही GSTIN (check digit सहित) डालें या खाली छोड़ें।' });
  // No valid shop GSTIN = no tax invoice: GST stays off and a plain bill is made.
  const gstOn = (body.gst !== undefined ? !!body.gst : !!shopCfg.gstEnabled) && isValidGstin(shopCfg.gstin);
  // Place of supply server par tay hota hai, client ke gstType par bharosa nahi:
  // kharidar ka rajya = buyerGstin ke pehle 2 ank, warna buyerState/placeOfSupply,
  // woh bhi na ho to dukaan ka hi rajya (local bikri = CGST+SGST).
  const shopStateCode = isValidGstin(shopCfg.gstin) ? normGstin(shopCfg.gstin).slice(0, 2) : stateCodeOf(shopCfg.state);
  let buyerStateCode = buyerGstin ? buyerGstin.slice(0, 2) : stateCodeOf(body.buyerState || body.placeOfSupply);
  if (!buyerGstin && (body.buyerState || body.placeOfSupply) && !buyerStateCode) {
    return send(400, { ok: false, error: 'खरीदार का राज्य सही चुनें — राज्य का नाम या GST राज्य कोड डालें।' });
  }
  if (!buyerStateCode) buyerStateCode = shopStateCode;
  const gstType = (gstOn && shopStateCode && buyerStateCode && buyerStateCode !== shopStateCode) ? 'inter' : 'intra';
  const priceIncludesGst = body.priceIncludesGst !== false;
  const products = await getAll('ak_products');
  // Stock check available (stock - reserved) par, kul qty per product.
  const wanted = {};
  for (const it of items) {
    if (!it.productId) continue;
    const pr = products.find(x => x.id === it.productId);
    if (!pr) return send(400, { ok: false, error: 'बिल का एक उत्पाद नहीं मिला — बिल फिर से बनाएँ।' });
    wanted[pr.id] = (wanted[pr.id] || 0) + Math.max(1, parseInt(it.qty) || 1);
  }
  for (const pid of Object.keys(wanted)) {
    const pr = products.find(x => x.id === pid);
    const avail = availableOf(pr);
    if (wanted[pid] > avail) return send(400, { ok: false, error: 'स्टॉक कम है — ' + pr.name + ' केवल ' + avail + ' उपलब्ध है, बिल में ' + wanted[pid] + ' माँगा गया है। मात्रा घटाकर फिर कोशिश करें।' });
  }
  const lines = []; let gross = 0;
  for (const it of items) {
    const qty = Math.max(1, parseInt(it.qty) || 1);
    let line;
    if (it.productId) {
      const pr = products.find(x => x.id === it.productId);
      if (!pr) continue;
      line = { productId: pr.id, name: pr.name, price: num(it.price != null ? it.price : pr.price), qty,
        imei: clean(it.imei || it.serial, 30), cost: num(pr.cost),
        hsn: clean(it.hsn != null ? it.hsn : pr.hsn, 12), gstRate: gstOn ? Math.max(0, Math.min(40, num(it.gstRate != null ? it.gstRate : pr.gstRate))) : 0 };
    } else {
      line = { productId: '', name: clean(it.name, 120), price: num(it.price), qty,
        imei: clean(it.imei || it.serial, 30), cost: Math.max(0, num(it.cost)),
        hsn: clean(it.hsn, 12), gstRate: gstOn ? Math.max(0, Math.min(40, num(it.gstRate))) : 0 };
      if (!line.name) continue;
    }
    line.amount = Math.round(line.price * qty * 100) / 100;
    gross += line.amount;
    lines.push(line);
  }
  if (!lines.length) return send(400, { ok: false, error: 'Sahi item jodein' });
  const discount = Math.min(gross, Math.max(0, num(body.discount)));
  const discRatio = gross > 0 ? (gross - discount) / gross : 1;
  let taxableTotal = 0, taxTotal = 0, cgstTotal = 0, sgstTotal = 0, igstTotal = 0;
  for (const line of lines) {
    const net = line.amount * discRatio;
    let taxable, tax;
    if (!gstOn || !line.gstRate) { taxable = net; tax = 0; }
    else if (priceIncludesGst) { taxable = net / (1 + line.gstRate / 100); tax = net - taxable; }
    else { taxable = net; tax = net * line.gstRate / 100; }
    line.taxable = Math.round(taxable * 100) / 100;
    line.tax = Math.round(tax * 100) / 100;
    line.cgst = gstType === 'intra' ? Math.round(line.tax / 2 * 100) / 100 : 0;
    line.sgst = gstType === 'intra' ? Math.round((line.tax - line.cgst) * 100) / 100 : 0;
    line.igst = gstType === 'inter' ? line.tax : 0;
    line.lineTotal = Math.round((line.taxable + line.tax) * 100) / 100;
    taxableTotal += line.taxable; taxTotal += line.tax;
    cgstTotal += line.cgst; sgstTotal += line.sgst; igstTotal += line.igst;
  }
  const r2 = v => Math.round(v * 100) / 100;
  const total = r2(taxableTotal + taxTotal);
  // split payment: payments [{mode, amount}] ya purana paid+paymentMode.
  // Method sirf Cash/UPI/Card/Bank, kul bhugtan bill se zyada nahi.
  let payments = [];
  if (Array.isArray(body.payments)) {
    for (const x of body.payments.slice(0, 6)) {
      const amount = Math.max(0, num(x.amount));
      if (!amount) continue;
      const mode = normPayMode(x.mode || 'Cash');
      if (!mode) return send(400, { ok: false, error: 'भुगतान का तरीका सही चुनें — केवल Cash, UPI, Card या Bank चलेगा।' });
      payments.push({ mode, amount });
    }
  }
  if (!payments.length && num(body.paid) > 0) {
    const mode = normPayMode(body.paymentMode || 'Cash');
    if (!mode) return send(400, { ok: false, error: 'भुगतान का तरीका सही चुनें — केवल Cash, UPI, Card या Bank चलेगा।' });
    payments = [{ mode, amount: num(body.paid) }];
  }
  const paid = r2(payments.reduce((a, x) => a + x.amount, 0));
  if (paid > total + 0.01) return send(400, { ok: false, error: 'भुगतान बिल की कुल रकम से ज़्यादा नहीं हो सकता — कुल ₹' + total + ' है, भुगतान ₹' + paid + ' डाला गया है।' });
  const invoiceNo = await nextInvoiceNo(shop);
  const inv = { id: uid('inv_'), invoiceNo, shop, shopName: shopCfg.name || '',
    name: clean(body.name, 80) || 'Walk-in Customer', mobile: clean(body.mobile, 15),
    buyerGstin, buyerState: clean(body.buyerState, 60), placeOfSupply: buyerStateCode, shopState: shopStateCode,
    items: lines, subtotal: r2(gross), discount: r2(discount),
    taxable: r2(taxableTotal), taxTotal: r2(taxTotal), cgst: r2(cgstTotal), sgst: r2(sgstTotal), igst: r2(igstTotal),
    gst: gstOn, gstType: gstOn ? gstType : '', sellerGstin: gstOn ? normGstin(shopCfg.gstin) : '',
    total, paid, due: Math.max(0, r2(total - paid)), payments,
    paymentMode: payments.length > 1 ? 'Split' : (payments[0] ? payments[0].mode : 'Due'),
    type: clean(body.type, 30) || 'Sale', note: clean(body.note, 300), status: 'Active',
    clientTxnId, offline: !!body.offline, demo: false, date: todayIST(), createdAt: nowISO() };
  const payDocs = payments.map(pay => ({ id: uid('pay_'), createdAt: nowISO(), date: todayIST(), shop,
    invoiceId: inv.id, invoiceNo: inv.invoiceNo, name: inv.name, mobile: inv.mobile,
    mode: pay.mode, amount: pay.amount, kind: 'Bill Payment', clientTxnId: '', invoiceClientTxnId: clientTxnId }));
  const auditDetail = inv.invoiceNo + ' ' + inv.name + ' total=' + total + ' paid=' + paid + ' due=' + inv.due
    + ' items=' + lines.map(l => l.name + 'x' + l.qty).join(', ');
  if (LOCAL) {
    await localTxn(async () => {
      for (const pid of Object.keys(wanted)) {
        const pr = products.find(x => x.id === pid);
        pr.stock = Math.max(0, (parseInt(pr.stock) || 0) - wanted[pid]);
        await put('ak_products', pr);
      }
      await put('ak_invoices', inv);
      for (const pd of payDocs) await put('ak_payments', pd);
      if (inv.mobile) await upsertCustomer(inv.name, inv.mobile);
      await auditLog('invoice-created', auditDetail);
    });
    return send(200, { ok: true, invoice: inv });
  }
  const stmts = [];
  for (const pid of Object.keys(wanted).sort()) {
    stmts.push(lockStmt('ak_products', pid));
    stmts.push(guardStmt('ak_products', pid,
      `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE((doc->>'stock')::int, 0) - COALESCE((doc->>'reserved')::int, 0) >= $2::int`,
      [wanted[pid]]));
  }
  for (const pid of Object.keys(wanted).sort()) {
    stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{stock}', to_jsonb(GREATEST(0, COALESCE((doc->>'stock')::int, 0) - $2::int))) WHERE id = $1`, [pid, wanted[pid]]]);
  }
  stmts.push([`INSERT INTO ak_invoices (id, doc) VALUES ($1, $2::jsonb)`, [inv.id, JSON.stringify(inv)]]);
  for (const pd of payDocs) stmts.push(putStmt('ak_payments', pd));
  if (inv.mobile) {
    const cust = (await getAll('ak_customers')).find(x => x.mobile === inv.mobile);
    if (!cust) stmts.push(putStmt('ak_customers', { id: uid('cus_'), name: inv.name, mobile: inv.mobile, address: '', note: '', createdAt: nowISO() }));
    else if (!cust.name && inv.name) { cust.name = inv.name; stmts.push(putStmt('ak_customers', cust)); }
  }
  stmts.push(auditStmt('invoice-created', auditDetail));
  try {
    await pgTxn(stmts);
  } catch (e) {
    if (clientTxnId) {
      const dup = (await getAllRaw('ak_invoices')).find(x => x.clientTxnId === clientTxnId && !x.deleted);
      if (dup) return send(200, { ok: true, invoice: dup, duplicate: true });
    }
    if (String(e.message || '').includes('guard-failed')) {
      return send(400, { ok: false, error: 'स्टॉक कम हो गया है — बिल फिर से जाँचकर बनाएँ।' });
    }
    throw e;
  }
  return send(200, { ok: true, invoice: inv });
}

// ---------- handler ----------
module.exports = async (req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  const send = (code, obj) => { res.statusCode = code; res.end(JSON.stringify(obj)); };
  try {
    if (req.method !== 'POST') {
      res.setHeader('Allow', 'POST');
      return send(405, { ok: false, error: 'केवल POST अनुरोध चलेगा।' });
    }
    let body = {};
    {
      const chunks = [];
      for await (const c of req) { chunks.push(c); if (Buffer.concat(chunks).length > 1024 * 1024) return send(413, { ok: false, error: 'Data bahut bada hai' }); }
      try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch (e) { return send(400, { ok: false, error: 'Galat data' }); }
    }
    const action = clean(body.action, 60);
    const isAdmin = await verifySession(req);
    const needAdmin = () => {
      if (!isAdmin) { send(401, { ok: false, error: 'Admin login chahiye' }); return true; }
      if (!csrfOk(req)) { send(403, { ok: false, error: 'Admin login chahiye' }); return true; }
      return false;
    };

    // ----- public -----
    if (action === 'publicData') {
      const [s, products, services] = await Promise.all([getSettings(), getAll('ak_products'), getAll('ak_janseva_services')]);
      return send(200, { ok: true, settings: publicSettings(s),
        products: products.filter(p => p.active !== false).map(publicProduct),
        services: services.filter(x => x.active !== false).map(publicService) });
    }
    if (action === 'bookRepair') {
      if (honeypotFilled(body)) return send(400, { ok: false, error: 'आपका अनुरोध जमा नहीं हो सका। कृपया दोबारा कोशिश करें।' });
      if (await rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      if (!name || !mobile) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (!(body.consent === true || body.consent === 'yes' || body.consent === 'on')) return send(400, { ok: false, error: 'Jaanch/testing ki sahmati zaroori hai' });
      if (await rateLimitedN('book:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const clientTxnId = clean(body.clientTxnId, 80);
      if (clientTxnId) {
        const dup = (await getAll('ak_repairs')).find(x => x.clientTxnId === clientTxnId);
        if (dup) return send(200, { ok: true, repairId: dup.repairId, duplicate: true, message: 'Booking ho gayi. Apna Repair ID note kar lein.' });
      }
      const repairId = await nextNumber('repair', 'REP');
      const r = { id: uid('rep_'), repairId, name, mobile, brand: clean(body.brand, 40), model: clean(body.model, 60),
        problemType: clean(body.problemType, 60), problem: clean(body.problem, 500),
        mode: body.mode === 'pickup' ? 'Home Pickup' : 'Shop par jama', preferredDate: clean(body.preferredDate, 20),
        status: 'Booking Received', clientTxnId, technician: '', estimate: 0, partsCost: 0, labour: 0, advance: 0, paid: 0,
        partsUsed: '', warrantyDays: 0, condition: clean(body.condition, 120),
        imei: clean(body.imei, 20), color: clean(body.color, 30),
        existingDamage: clean(body.existingDamage, 200), accessoriesReceived: clean(body.accessoriesReceived, 120),
        expectedDelivery: clean(body.expectedDelivery, 20), consent: true,
        estimateApproval: (body.estimateApproval === 'yes' || body.estimateApproval === 'on' || body.estimateApproval === true) ? 'pending' : 'not-needed',
        source: 'Website', demo: false, createdAt: nowISO(), updatedAt: nowISO() };
      await put('ak_repairs', r);
      await addRepairUpdate(r.id, 'Booking Received', 'Website se booking mili');
      await upsertCustomer(name, mobile);
      return send(200, { ok: true, repairId, message: 'Booking ho gayi. Apna Repair ID note kar lein.' });
    }
    if (action === 'trackRepair') {
      const repairId = clean(body.repairId, 30).toUpperCase(), mobile = clean(body.mobile, 15).replace(/\D/g, '').slice(-10);
      if (await rateLimitedN('trackip:' + clientIp(req), 30, 10 * 60 * 1000) || await rateLimited('track:' + clientIp(req) + ':' + repairId)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const repairs = await getAll('ak_repairs');
      const r = repairs.find(x => String(x.repairId).toUpperCase() === repairId && String(x.mobile).replace(/\D/g, '').slice(-10) === mobile);
      if (!r) return send(404, { ok: false, error: 'Repair ID ya mobile number galat hai' });
      const updates = (await getAll('ak_repair_updates')).filter(u => u.repairId === r.id);
      const total = num(r.partsCost) + num(r.labour) || num(r.estimate);
      return send(200, { ok: true, repair: { repairId: r.repairId, brand: r.brand, model: r.model, problemType: r.problemType,
        status: normStatus(r.status), estimate: r.estimate, estimateApproval: r.estimateApproval || '',
        imeiMasked: r.imei ? ('****' + String(r.imei).slice(-4)) : '', color: r.color || '',
        expectedDelivery: r.expectedDelivery || '', total, advance: r.advance, paid: r.paid,
        balance: Math.max(0, total - num(r.advance) - num(r.paid)), createdAt: r.createdAt }, updates: updates.map(u => ({ status: normStatus(u.status), at: u.at })), statuses: REPAIR_STATUSES });
    }
    if (action === 'jansevaEnquiry') {
      if (honeypotFilled(body)) return send(400, { ok: false, error: 'आपका अनुरोध जमा नहीं हो सका। कृपया दोबारा कोशिश करें।' });
      if (await rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      if (!name || !mobile) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (await rateLimitedN('jan:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const clientTxnId = clean(body.clientTxnId, 80);
      if (clientTxnId) {
        const dup = (await getAll('ak_applications')).find(x => x.clientTxnId === clientTxnId);
        if (dup) return send(200, { ok: true, appId: dup.appId, duplicate: true, message: 'Enquiry mil gayi. Dukaan se sampark kiya jayega.' });
      }
      const svcName = clean(body.service, 120);
      const svc = (await getAll('ak_janseva_services')).find(x => x.name === svcName && x.active !== false);
      const appId = await nextNumber('application', 'JAN');
      const a = { id: uid('app_'), appId, name, mobile, service: svcName, note: clean(body.note, 500), clientTxnId,
        status: 'Enquiry', govtFee: svc ? num(svc.govtFee) : 0, serviceCharge: svc ? num(svc.serviceCharge) : 0,
        documents: svc ? (svc.documents || '') : '', pendingDocuments: '',
        received: 0, source: 'Website', demo: false, createdAt: nowISO(), updatedAt: nowISO() };
      await put('ak_applications', a);
      await upsertCustomer(name, mobile);
      return send(200, { ok: true, appId, message: 'Enquiry mil gayi. Dukaan se sampark kiya jayega.' });
    }
    if (action === 'trackApplication') {
      const appId = clean(body.appId, 30).toUpperCase(), mobile = clean(body.mobile, 15).replace(/\D/g, '').slice(-10);
      if (await rateLimitedN('trackip:' + clientIp(req), 30, 10 * 60 * 1000) || await rateLimited('jantrack:' + clientIp(req) + ':' + appId)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const apps = await getAll('ak_applications');
      const a = apps.find(x => String(x.appId).toUpperCase() === appId && String(x.mobile).replace(/\D/g, '').slice(-10) === mobile);
      if (!a) return send(404, { ok: false, error: 'Application ID ya mobile number galat hai' });
      return send(200, { ok: true, application: { appId: a.appId, service: a.service, status: a.status,
        govtFee: num(a.govtFee), serviceCharge: num(a.serviceCharge), received: num(a.received), pendingDocuments: a.pendingDocuments || '', documents: a.documents || '', createdAt: a.createdAt } });
    }
    if (action === 'placeOrder') {
      if (honeypotFilled(body)) return send(400, { ok: false, error: 'आपका अनुरोध जमा नहीं हो सका। कृपया दोबारा कोशिश करें।' });
      if (await rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      const items = Array.isArray(body.items) ? body.items.slice(0, 30) : [];
      if (!name || !mobile || !items.length) return send(400, { ok: false, error: 'Naam, mobile aur kam se kam ek product zaroori hai' });
      if (await rateLimitedN('ord:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const clientTxnId = clean(body.clientTxnId, 80);
      // Reservation ke saath order: stock reserved badhta hai, available = stock - reserved.
      // Overselling nahi hogi; confirm par stock katega, cancel/timeout par reservation chhootegi.
      return withStockLock(async () => {
        if (clientTxnId) {
          const dup = (await getAllRaw('ak_orders')).find(x => x.clientTxnId === clientTxnId && !x.deleted);
          if (dup) return send(200, { ok: true, orderId: dup.orderId, total: dup.total, duplicate: true, message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
        }
        await releaseExpiredReservations();
        const products = await getAll('ak_products');
        const lines = []; let total = 0; const wanted = {};
        for (const it of items) {
          const pr = products.find(x => x.id === it.id && x.active !== false);
          if (!pr) continue;
          const qty = Math.max(1, parseInt(it.qty) || 1);
          wanted[pr.id] = (wanted[pr.id] || 0) + qty;
          lines.push({ id: pr.id, name: pr.name, price: num(pr.price), qty, variant: pr.variant || '' });
          total += num(pr.price) * qty;
        }
        if (!lines.length) return send(400, { ok: false, error: 'Product nahi mila' });
        for (const pid of Object.keys(wanted)) {
          const pr = products.find(x => x.id === pid);
          const avail = availableOf(pr);
          if (wanted[pid] > 20 || wanted[pid] > avail) return send(400, { ok: false, error: 'स्टॉक कम है — ' + pr.name + ' केवल ' + avail + ' उपलब्ध है। मात्रा कम करके फिर कोशिश करें।' });
        }
        const orderId = await nextNumber('order', 'ORD');
        const o = { id: uid('ord_'), orderId, name, mobile, items: lines, total, status: 'New Order',
          reservationStatus: 'reserved', reservationExpiresAt: new Date(Date.now() + RESERVATION_MS).toISOString(),
          paymentStatus: 'Payment Baki (dukaan par confirm hoga)', note: clean(body.note, 300), clientTxnId, demo: false, createdAt: nowISO(), updatedAt: nowISO() };
        const auditDetail = orderId + ' ' + name + ' total=' + total + ' items=' + lines.map(l => l.name + 'x' + l.qty).join(', ');
        if (LOCAL) {
          await localTxn(async () => {
            for (const pid of Object.keys(wanted)) {
              const pr = products.find(x => x.id === pid);
              pr.reserved = Math.max(0, parseInt(pr.reserved) || 0) + wanted[pid];
              await put('ak_products', pr);
            }
            await put('ak_orders', o);
            await upsertCustomer(name, mobile);
            await auditLog('order-created', auditDetail);
          });
          return send(200, { ok: true, orderId, total, reservationStatus: 'reserved', message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
        }
        const stmts = [];
        for (const pid of Object.keys(wanted).sort()) {
          stmts.push(lockStmt('ak_products', pid));
          stmts.push(guardStmt('ak_products', pid,
            `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE((doc->>'stock')::int, 0) - COALESCE((doc->>'reserved')::int, 0) >= $2::int`,
            [wanted[pid]]));
        }
        for (const pid of Object.keys(wanted).sort()) {
          stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{reserved}', to_jsonb(COALESCE((doc->>'reserved')::int, 0) + $2::int)) WHERE id = $1`, [pid, wanted[pid]]]);
        }
        stmts.push([`INSERT INTO ak_orders (id, doc) VALUES ($1, $2::jsonb)`, [o.id, JSON.stringify(o)]]);
        const cust = (await getAll('ak_customers')).find(x => x.mobile === mobile);
        if (!cust) stmts.push(putStmt('ak_customers', { id: uid('cus_'), name, mobile, address: '', note: '', createdAt: nowISO() }));
        else if (!cust.name && name) { cust.name = name; stmts.push(putStmt('ak_customers', cust)); }
        stmts.push(auditStmt('order-created', auditDetail));
        try {
          await pgTxn(stmts);
        } catch (e) {
          if (clientTxnId) {
            const dup = (await getAllRaw('ak_orders')).find(x => x.clientTxnId === clientTxnId && !x.deleted);
            if (dup) return send(200, { ok: true, orderId: dup.orderId, total: dup.total, duplicate: true, message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
          }
          if (String(e.message || '').includes('guard-failed')) return send(400, { ok: false, error: 'स्टॉक कम हो गया है — मात्रा कम करके फिर कोशिश करें।' });
          throw e;
        }
        return send(200, { ok: true, orderId, total, reservationStatus: 'reserved', message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
      });
    }

    // ----- auth -----
    if (action === 'setupStatus') {
      const s = await getSettings();
      return send(200, { ok: true, setupDone: !!s.adminPasswordHash });
    }
    if (action === 'setupAdmin') {
      const ip = clientIp(req);
      if (await loginLocked('setup:' + ip)) return send(429, { ok: false, error: 'Too many wrong setup codes. Please try again after 15 minutes.' });
      if (await rateLimited('setup:' + ip)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      if (!process.env.SETUP_CODE && !LOCAL) return send(503, { ok: false, error: 'Setup is disabled: SETUP_CODE is not configured on the server.' });
      if (!secret()) return send(503, { ok: false, error: 'Setup is disabled: AUTH_SECRET is not configured on the server.' });
      const code = clean(body.setupCode, 30);
      if (process.env.SETUP_CODE && !safeEqual(code, process.env.SETUP_CODE)) {
        await recordLoginFail('setup:' + ip);
        return send(401, { ok: false, error: 'Setup code galat hai' });
      }
      const s = await getSettings();
      if (s.adminPasswordHash) return send(400, { ok: false, error: 'Admin pehle se set hai. Login karein.' });
      const pw = String(body.password || '');
      if (pw.length < 8) return send(400, { ok: false, error: 'Password kam se kam 8 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(pw);
      await saveSettings(s);
      await auditLog('admin-setup', ip);
      await seedDemo();
      await issueSession(res);
      return send(200, { ok: true, message: 'Admin set ho gaya. Demo data dala hai, Settings se hata sakte hain.' });
    }
    if (action === 'login') {
      const ip = clientIp(req);
      if (await loginLocked('login:' + ip)) return send(429, { ok: false, error: '5 baar galat password — 15 minute baad try karein' });
      if (await rateLimited('login:' + ip)) return send(429, { ok: false, error: 'Bahut zyada try — 10 minute baad karein' });
      if (!secret()) return send(503, { ok: false, error: 'Admin login is disabled: AUTH_SECRET is not configured on the server.' });
      const s = await getSettings();
      if (!s.adminPasswordHash) return send(400, { ok: false, error: 'Pehle admin setup karein' });
      if (!verifyPw(String(body.password || ''), s.adminPasswordHash)) {
        await recordLoginFail('login:' + ip);
        return send(401, { ok: false, error: 'Password galat hai' });
      }
      await clearLoginFails('login:' + ip);
      await auditLog('admin-login', ip);
      await issueSession(res);
      return send(200, { ok: true });
    }

    if (action === 'logout') {
      await revokeSession(req);
      res.setHeader('Set-Cookie', 'ak_admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0');
      return send(200, { ok: true });
    }

    // ----- admin -----
    if (action === 'adminData') {
      if (needAdmin()) return;
      await withStockLock(() => releaseExpiredReservations());
      const [s, products, repairs, updates, customers, invoices, services, applications, expenses, orders, payments, printing, audit] = await Promise.all([
        getSettings(), getAll('ak_products'), getAll('ak_repairs'), getAll('ak_repair_updates'), getAll('ak_customers'),
        getAll('ak_invoices'), getAll('ak_janseva_services'), getAll('ak_applications'), getAll('ak_expenses'), getAll('ak_orders'),
        getAll('ak_payments'), getAll('ak_printing'), getAll('ak_audit')]);
      repairs.forEach(r => { r.status = normStatus(r.status); });
      return send(200, { ok: true, settings: publicSettings(s), products, repairs, updates: updates.map(u => Object.assign({}, u, { status: normStatus(u.status) })), audit: audit.slice(-100), customers, invoices, services, applications, expenses, orders, payments, printing, statuses: REPAIR_STATUSES, today: todayIST() });
    }
    if (action === 'exportBackup') {
      if (needAdmin()) return;
      // Backup download par atirikt pushti: admin password dobara (field: password).
      const ip = clientIp(req);
      if (await loginLocked('backup:' + ip)) return send(429, { ok: false, error: 'बहुत ज़्यादा गलत कोशिश — 15 मिनट बाद फिर कोशिश करें।' });
      const settings = await getSettings();
      if (!body.password || !verifyPw(String(body.password), settings.adminPasswordHash)) {
        await recordLoginFail('backup:' + ip);
        await auditLog('backup-denied', ip + ' galat/bina password');
        return send(403, { ok: false, error: 'Backup ke liye admin password dobara dalna zaroori hai' });
      }
      await clearLoginFails('backup:' + ip);
      const data = {};
      for (const t of TABLES) {
        if (t === 'ak_audit' || t === 'ak_sessions' || t === 'ak_rate_limits') continue;
        data[t] = await getAllRaw(t);
      }
      data.ak_settings = data.ak_settings.map(x => { const c = Object.assign({}, x); delete c.adminPasswordHash; return c; });
      await auditLog('backup-export', clientIp(req));
      return send(200, { ok: true, exportedAt: nowISO(), tables: data });
    }
    if (action === 'saveSettings') {
      if (needAdmin()) return;
      const s = await getSettings();
      for (const k of ['shopName','tagline','phone','whatsapp','address','timing','upiId']) {
        if (body[k] !== undefined) s[k] = clean(body[k], 300);
      }
      if (body.offers !== undefined) {
        s.offers = String(body.offers).split('\n').map(x => clean(x, 160)).filter(Boolean).slice(0, 20).join('\n');
      }
      if (['A4','A5','80','58'].includes(body.printFormat)) s.printFormat = body.printFormat;
      if (body.shops && typeof body.shops === 'object') {
        for (const k of SHOPS) {
          const sh = body.shops[k]; if (!sh) continue;
          const gstin = normGstin(sh.gstin);
          if (gstin && !isValidGstin(gstin)) return send(400, { ok: false, error: 'GSTIN सही नहीं है — 15 अक्षरों का सही GSTIN डालें या खाली छोड़ें।' });
          s.shops[k] = { name: clean(sh.name, 120) || s.shops[k].name,
            gstin, gstEnabled: !!sh.gstEnabled && isValidGstin(gstin),
            state: clean(sh.state, 60) || s.shops[k].state };
        }
      }
      await saveSettings(s);
      await auditLog('settings-changed', clientIp(req) + ' shopName=' + s.shopName + ' phone=' + s.phone
        + ' shops=' + SHOPS.map(k => k + ':' + (s.shops[k].gstEnabled ? 'GST-on' : 'GST-off') + '/' + (s.shops[k].state || '')).join(','));
      return send(200, { ok: true, settings: publicSettings(s) });
    }
    if (action === 'changePassword') {
      if (needAdmin()) return;
      const s = await getSettings();
      if (!verifyPw(String(body.oldPassword || ''), s.adminPasswordHash)) return send(401, { ok: false, error: 'Purana password galat hai' });
      if (String(body.newPassword || '').length < 8) return send(400, { ok: false, error: 'Naya password kam se kam 8 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(String(body.newPassword));
      await saveSettings(s);
      await auditLog('password-changed', clientIp(req));
      await revokeAllSessions();
      await issueSession(res);
      return send(200, { ok: true, message: 'Password badal gaya' });
    }
    if (action === 'seedDemo') { if (needAdmin()) return; await seedDemo(); return send(200, { ok: true }); }
    if (action === 'clearDemo') { if (needAdmin()) return; await clearDemo(); await auditLog('demo-cleared', clientIp(req)); return send(200, { ok: true, message: 'Demo data hata diya' }); }

    if (action === 'saveProduct') {
      if (needAdmin()) return;
      const p = body.product || {};
      const existing = p.id ? (await getAllRaw('ak_products')).find(x => x.id === clean(p.id, 60)) : null;
      const doc = { id: clean(p.id, 60) || uid('prd_'), name: clean(p.name, 120), category: clean(p.category, 60) || 'Accessories',
        price: num(p.price), mrp: num(p.mrp), cost: num(p.cost), stock: Math.max(0, parseInt(p.stock) || 0),
        // Reservation admin form se kabhi overwrite nahi hoti.
        reserved: existing ? Math.max(0, parseInt(existing.reserved) || 0) : 0,
        condition: clean(p.condition, 30) || 'New', warranty: clean(p.warranty, 80), description: clean(p.description, 600),
        deleted: existing && existing.deleted ? true : undefined, image: clean(p.image, 500), brand: clean(p.brand, 60), variant: clean(p.variant, 80), compatibleModels: clean(p.compatibleModels, 300), sku: clean(p.sku, 40), active: p.active !== false, demo: !!p.demo, shop: shopOf(p.shop), hsn: clean(p.hsn, 12), gstRate: Math.max(0, Math.min(40, num(p.gstRate))), createdAt: p.createdAt || (existing && existing.createdAt) || nowISO() };
      if (!doc.name) return send(400, { ok: false, error: 'Product ka naam zaroori hai' });
      if (doc.stock < doc.reserved) return send(400, { ok: false, error: 'स्टॉक ' + doc.reserved + ' से कम नहीं हो सकता — इतना ऑनलाइन ऑर्डर के लिए आरक्षित है।' });
      await put('ak_products', doc);
      if (existing && ((parseInt(existing.stock) || 0) !== doc.stock || num(existing.price) !== doc.price)) {
        await auditLog('stock-changed', doc.name + ' stock ' + (parseInt(existing.stock) || 0) + '->' + doc.stock + ' price ' + num(existing.price) + '->' + doc.price);
      } else if (!existing) {
        await auditLog('product-created', doc.name + ' stock=' + doc.stock + ' price=' + doc.price);
      }
      return send(200, { ok: true, product: doc });
    }
    if (action === 'deleteProduct') {
      if (needAdmin()) return;
      const id = clean(body.id, 60);
      const existing = (await getAllRaw('ak_products')).find(x => x.id === id);
      if (existing && (parseInt(existing.reserved) || 0) > 0) return send(400, { ok: false, error: 'इस उत्पाद का स्टॉक ऑनलाइन ऑर्डर के लिए आरक्षित है — पहले ऑर्डर कन्फर्म/कैंसल करें, फिर हटाएँ।' });
      await softDelete('ak_products', id, 'product-deleted', existing ? existing.name + ' stock=' + (parseInt(existing.stock) || 0) : id);
      return send(200, { ok: true });
    }
    if (action === 'adjustStock') {
      if (needAdmin()) return;
      return withStockLock(async () => {
        const products = await getAll('ak_products');
        const p = products.find(x => x.id === body.id);
        if (!p) return send(404, { ok: false, error: 'Product nahi mila' });
        const old = parseInt(p.stock) || 0;
        const next = old + (parseInt(body.delta) || 0);
        if (next < 0) return send(400, { ok: false, error: 'स्टॉक शून्य से कम नहीं हो सकता।' });
        if (next < (parseInt(p.reserved) || 0)) return send(400, { ok: false, error: 'स्टॉक आरक्षित मात्रा (' + (parseInt(p.reserved) || 0) + ') से कम नहीं हो सकता।' });
        p.stock = next;
        await put('ak_products', p);
        await auditLog('stock-changed', p.name + ' stock ' + old + '->' + next);
        return send(200, { ok: true, product: p });
      });
    }

    if (action === 'saveRepair') {
      if (needAdmin()) return;
      const r = body.repair || {};
      let doc;
      if (r.id) {
        const all = await getAll('ak_repairs');
        doc = all.find(x => x.id === r.id);
        if (!doc) return send(404, { ok: false, error: 'Repair nahi mila' });
      } else {
        doc = { id: uid('rep_'), repairId: await nextNumber('repair', 'REP'), source: 'Shop', demo: false, createdAt: nowISO() };
      }
      const oldStatus = doc.status;
      Object.assign(doc, {
        name: clean(r.name, 80), mobile: clean(r.mobile, 15), brand: clean(r.brand, 40), model: clean(r.model, 60),
        problemType: clean(r.problemType, 60), problem: clean(r.problem, 500),
        mode: clean(r.mode, 30) || doc.mode || 'Shop par jama',
        status: normStatus(r.status || doc.status),
        technician: clean(r.technician, 60), estimate: num(r.estimate), partsCost: num(r.partsCost), labour: num(r.labour),
        advance: num(r.advance), paid: num(r.paid), partsUsed: clean(r.partsUsed, 300),
        warrantyDays: Math.max(0, parseInt(r.warrantyDays) || 0), condition: clean(r.condition, 300),
        imei: clean(r.imei, 20), color: clean(r.color, 30),
        existingDamage: clean(r.existingDamage, 200), accessoriesReceived: clean(r.accessoriesReceived, 120),
        expectedDelivery: clean(r.expectedDelivery, 20),
        estimateApproval: ['pending','approved','not-needed'].includes(r.estimateApproval) ? r.estimateApproval : (doc.estimateApproval || 'pending'),
        consent: r.consent !== undefined ? !!r.consent : !!doc.consent,
        updatedAt: nowISO()
      });
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      await put('ak_repairs', doc);
      if (oldStatus !== doc.status) {
        await addRepairUpdate(doc.id, doc.status, clean(body.note, 300) || 'Status badla');
        await auditLog('repair-status', doc.repairId + ' ' + (oldStatus || 'naya') + '->' + doc.status);
      }
      await upsertCustomer(doc.name, doc.mobile);
      return send(200, { ok: true, repair: doc });
    }
    if (action === 'deleteRepair') { if (needAdmin()) return; const ex = (await getAllRaw('ak_repairs')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_repairs', clean(body.id, 60), 'repair-deleted', ex ? ex.repairId + ' ' + ex.name + ' status=' + ex.status : clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'createInvoice') {
      if (needAdmin()) return;
      return withBillingLock(() => handleCreateInvoice(body, send));
    }
    if (action === 'payInvoiceDue') {
      if (needAdmin()) return;
      return withStockLock(async () => {
        const amt = Math.round(Math.max(0, num(body.amount)) * 100) / 100;
        const mode = normPayMode(body.mode || 'Cash');
        if (!mode) return send(400, { ok: false, error: 'भुगतान का तरीका सही चुनें — केवल Cash, UPI, Card या Bank चलेगा।' });
        if (!(amt > 0)) return send(400, { ok: false, error: 'भुगतान की रकम शून्य से ज़्यादा डालें।' });
        const clientTxnId = clean(body.clientTxnId, 80);
        if (clientTxnId) {
          const dupPay = (await getAllRaw('ak_payments')).find(x => x.clientTxnId === clientTxnId);
          if (dupPay) {
            const inv0 = (await getAllRaw('ak_invoices')).find(x => x.id === dupPay.invoiceId);
            return send(200, { ok: true, invoice: inv0 || null, duplicate: true });
          }
        }
        const all = await getAll('ak_invoices');
        const inv = all.find(x => x.id === body.id);
        if (!inv) return send(404, { ok: false, error: 'Bill nahi mila' });
        if (inv.status === 'Cancelled') return send(400, { ok: false, error: 'यह बिल कैंसल हो चुका है — इस पर भुगतान नहीं हो सकता।' });
        const due = Math.max(0, Math.round((num(inv.total) - num(inv.paid)) * 100) / 100);
        if (amt > due + 0.01) return send(400, { ok: false, error: 'बकाया से ज़्यादा भुगतान नहीं हो सकता — बकाया केवल ₹' + due + ' है।' });
        const payDoc = { id: uid('pay_'), createdAt: nowISO(), date: todayIST(), shop: inv.shop || 'shop2',
          invoiceId: inv.id, invoiceNo: inv.invoiceNo, name: inv.name, mobile: inv.mobile, mode, amount: amt, kind: 'Khata Jama', clientTxnId };
        const auditDetail = inv.invoiceNo + ' ' + mode + ' ' + amt + ' due ' + due + '->' + Math.max(0, Math.round((due - amt) * 100) / 100);
        if (LOCAL) {
          await localTxn(async () => {
            inv.paid = Math.round((num(inv.paid) + amt) * 100) / 100;
            inv.due = Math.max(0, Math.round((num(inv.total) - inv.paid) * 100) / 100);
            inv.payments = (inv.payments || []).concat([{ mode, amount: amt, clientTxnId }]);
            await put('ak_invoices', inv);
            await put('ak_payments', payDoc);
            await auditLog('payment-received', auditDetail);
          });
          return send(200, { ok: true, invoice: inv });
        }
        const stmts = [lockStmt('ak_invoices', inv.id),
          guardStmt('ak_invoices', inv.id,
            `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE(doc->>'status','') <> 'Cancelled'
             AND ROUND((COALESCE((doc->>'total')::numeric, 0) - COALESCE((doc->>'paid')::numeric, 0)) * 100) >= ROUND($2::numeric * 100)`,
            [amt])];
        if (clientTxnId) {
          stmts.push([`SELECT (CASE WHEN NOT EXISTS(SELECT 1 FROM ak_payments WHERE doc->>'clientTxnId' = $1) THEN '1' ELSE 'guard-failed' END)::int`, [clientTxnId]]);
        }
        stmts.push([`UPDATE ak_invoices SET doc = jsonb_set(jsonb_set(jsonb_set(doc,
            '{paid}', to_jsonb(ROUND(COALESCE((doc->>'paid')::numeric, 0) + $2::numeric, 2))),
            '{due}', to_jsonb(GREATEST(0, ROUND(COALESCE((doc->>'total')::numeric, 0) - COALESCE((doc->>'paid')::numeric, 0) - $2::numeric, 2)))),
            '{payments}', COALESCE(doc->'payments', '[]'::jsonb) || jsonb_build_array(jsonb_build_object('mode', $3::text, 'amount', $2::numeric, 'clientTxnId', $4::text)))
          WHERE id = $1`, [inv.id, amt, mode, clientTxnId]]);
        stmts.push([`INSERT INTO ak_payments (id, doc) VALUES ($1, $2::jsonb)`, [payDoc.id, JSON.stringify(payDoc)]]);
        stmts.push(auditStmt('payment-received', auditDetail));
        try {
          await pgTxn(stmts);
        } catch (e) {
          if (clientTxnId) {
            const dupPay = (await getAllRaw('ak_payments')).find(x => x.clientTxnId === clientTxnId);
            if (dupPay) {
              const inv0 = (await getAllRaw('ak_invoices')).find(x => x.id === dupPay.invoiceId);
              return send(200, { ok: true, invoice: inv0 || null, duplicate: true });
            }
          }
          if (String(e.message || '').includes('guard-failed')) return send(400, { ok: false, error: 'बकाया बदल गया है — बिल फिर से जाँचकर भुगतान करें।' });
          throw e;
        }
        const fresh = (await getAll('ak_invoices')).find(x => x.id === inv.id);
        return send(200, { ok: true, invoice: fresh });
      });
    }
    if (action === 'savePrinting') {
      if (needAdmin()) return;
      const o = body.order || {};
      let doc;
      if (o.id) {
        const all = await getAll('ak_printing');
        doc = all.find(x => x.id === o.id);
        if (!doc) return send(404, { ok: false, error: 'Printing order nahi mila' });
      } else {
        doc = { id: uid('prn_'), orderNo: await nextNumber('printing', 'PRN'), shop: 'shop3', demo: false, createdAt: nowISO() };
      }
      Object.assign(doc, { name: clean(o.name, 80), mobile: clean(o.mobile, 15),
        itemType: clean(o.itemType, 60) || 'Custom Printing', detail: clean(o.detail, 500),
        qty: Math.max(1, parseInt(o.qty) || 1), total: num(o.total), advance: num(o.advance), paid: num(o.paid),
        status: clean(o.status, 40) || 'Order Mila', deliveryDate: clean(o.deliveryDate, 20), note: clean(o.note, 300), updatedAt: nowISO() });
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      await put('ak_printing', doc);
      await upsertCustomer(doc.name, doc.mobile);
      return send(200, { ok: true, order: doc });
    }
    if (action === 'deletePrinting') { if (needAdmin()) return; const ex = (await getAllRaw('ak_printing')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_printing', clean(body.id, 60), 'printing-deleted', ex ? ex.orderNo + ' ' + ex.name : clean(body.id, 60)); return send(200, { ok: true }); }
    if (action === 'deleteInvoice' || action === 'cancelInvoice') {
      if (needAdmin()) return;
      return withStockLock(async () => {
        const inv = (await getAllRaw('ak_invoices')).find(x => x.id === clean(body.id, 60));
        if (!inv || inv.deleted || inv.status === 'Cancelled') return send(404, { ok: false, error: 'Bill nahi mila' });
        const restock = {};
        for (const line of (inv.items || [])) {
          if (line.productId) restock[line.productId] = (restock[line.productId] || 0) + (parseInt(line.qty) || 0);
        }
        const detail = inv.invoiceNo + ' ' + inv.name + ' total=' + num(inv.total) + ' paid=' + num(inv.paid) + ' stock wapas=' + Object.keys(restock).length + ' product';
        if (LOCAL) {
          await localTxn(async () => {
            const products = await getAllRaw('ak_products');
            for (const pid of Object.keys(restock)) {
              const pr = products.find(x => x.id === pid);
              if (pr && !pr.deleted) { pr.stock = (parseInt(pr.stock) || 0) + restock[pid]; await put('ak_products', pr); }
            }
            inv.status = 'Cancelled'; inv.cancelledAt = nowISO(); delete inv.deleted; delete inv.deletedAt;
            await put('ak_invoices', inv);
            await auditLog('invoice-cancelled', detail);
          });
          return send(200, { ok: true, invoice: inv });
        }
        const stmts = [lockStmt('ak_invoices', inv.id),
          guardStmt('ak_invoices', inv.id, `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE(doc->>'status','') <> 'Cancelled'`)];
        for (const pid of Object.keys(restock).sort()) {
          stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{stock}', to_jsonb(COALESCE((doc->>'stock')::int, 0) + $2::int)) WHERE id = $1 AND COALESCE((doc->>'deleted')::boolean, false) = false`, [pid, restock[pid]]]);
        }
        stmts.push([`UPDATE ak_invoices SET doc = doc || jsonb_build_object('status', 'Cancelled', 'cancelledAt', $2::text, 'deleted', false) WHERE id = $1`, [inv.id, nowISO()]]);
        stmts.push(auditStmt('invoice-cancelled', detail));
        try { await pgTxn(stmts); }
        catch (e) {
          if (String(e.message || '').includes('guard-failed')) return send(404, { ok: false, error: 'Bill nahi mila' });
          throw e;
        }
        return send(200, { ok: true });
      });
    }

    if (action === 'saveCustomer') {
      if (needAdmin()) return;
      const c = body.customer || {};
      const doc = { id: clean(c.id, 60) || uid('cus_'), name: clean(c.name, 80), mobile: clean(c.mobile, 15),
        address: clean(c.address, 300), note: clean(c.note, 300), createdAt: c.createdAt || nowISO() };
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      const existingCust = (await getAllRaw('ak_customers')).find(x => x.id === doc.id);
      await put('ak_customers', doc);
      await auditLog(existingCust ? 'customer-changed' : 'customer-created',
        (existingCust ? existingCust.name + '/' + existingCust.mobile + ' -> ' : '') + doc.name + '/' + doc.mobile);
      return send(200, { ok: true, customer: doc });
    }
    if (action === 'deleteCustomer') { if (needAdmin()) return; const ex = (await getAllRaw('ak_customers')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_customers', clean(body.id, 60), 'customer-deleted', ex ? ex.name + '/' + ex.mobile : clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'saveService') {
      if (needAdmin()) return;
      const s = body.service || {};
      const doc = { id: clean(s.id, 60) || uid('svc_'), name: clean(s.name, 120), description: clean(s.description, 400),
        govtFee: num(s.govtFee), serviceCharge: num(s.serviceCharge), category: clean(s.category, 60), documents: clean(s.documents, 500), active: s.active !== false, demo: !!s.demo, createdAt: s.createdAt || nowISO() };
      if (!doc.name) return send(400, { ok: false, error: 'Service ka naam zaroori hai' });
      const existingSvc = (await getAllRaw('ak_janseva_services')).find(x => x.id === doc.id);
      await put('ak_janseva_services', doc);
      await auditLog(existingSvc ? 'service-changed' : 'service-created', doc.name);
      return send(200, { ok: true, service: doc });
    }
    if (action === 'deleteService') { if (needAdmin()) return; const ex = (await getAllRaw('ak_janseva_services')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_janseva_services', clean(body.id, 60), 'service-deleted', ex ? ex.name : clean(body.id, 60)); return send(200, { ok: true }); }
    if (action === 'saveApplication') {
      if (needAdmin()) return;
      const a = body.application || {};
      let doc;
      if (a.id) {
        const all = await getAll('ak_applications');
        doc = all.find(x => x.id === a.id);
        if (!doc) return send(404, { ok: false, error: 'Application nahi mila' });
      } else {
        doc = { id: uid('app_'), appId: await nextNumber('application', 'JAN'), source: 'Shop', demo: false, createdAt: nowISO() };
      }
      const oldAppStatus = doc.status;
      Object.assign(doc, { name: clean(a.name, 80), mobile: clean(a.mobile, 15), service: clean(a.service, 120),
        note: clean(a.note, 500), status: clean(a.status, 40) || 'Enquiry',
        govtFee: num(a.govtFee), serviceCharge: num(a.serviceCharge), received: num(a.received), pendingDocuments: clean(a.pendingDocuments, 500), documents: clean(a.documents, 500), updatedAt: nowISO() });
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      await put('ak_applications', doc);
      if (oldAppStatus !== doc.status) await auditLog('application-status', doc.appId + ' ' + (oldAppStatus || 'naya') + '->' + doc.status);
      await upsertCustomer(doc.name, doc.mobile);
      return send(200, { ok: true, application: doc });
    }
    if (action === 'deleteApplication') { if (needAdmin()) return; const ex = (await getAllRaw('ak_applications')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_applications', clean(body.id, 60), 'application-deleted', ex ? ex.appId + ' ' + ex.name + ' ' + ex.service : clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'saveExpense') {
      if (needAdmin()) return;
      const e = body.expense || {};
      const doc = { id: clean(e.id, 60) || uid('exp_'), title: clean(e.title, 120), category: clean(e.category, 60) || 'Other',
        amount: num(e.amount), date: clean(e.date, 10) || todayIST(), note: clean(e.note, 300), shop: shopOf(e.shop), createdAt: e.createdAt || nowISO() };
      if (!doc.title || doc.amount <= 0) return send(400, { ok: false, error: 'Kharch ka naam aur rakam zaroori hai' });
      await put('ak_expenses', doc);
      await auditLog('expense-saved', doc.title + ' ' + doc.amount + ' ' + doc.shop);
      return send(200, { ok: true, expense: doc });
    }
    if (action === 'deleteExpense') { if (needAdmin()) return; const ex = (await getAllRaw('ak_expenses')).find(x => x.id === clean(body.id, 60)); await softDelete('ak_expenses', clean(body.id, 60), 'expense-deleted', ex ? ex.title + ' ' + num(ex.amount) : clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'updateOrder') {
      if (needAdmin()) return;
      return withStockLock(async () => {
        await releaseExpiredReservations();
        const all = await getAll('ak_orders');
        const o = all.find(x => x.id === body.id);
        if (!o) return send(404, { ok: false, error: 'Order nahi mila' });
        const ORDER_STATUSES = ['New Order', 'Confirmed', 'Ready for Pickup', 'Delivered', 'Cancelled'];
        const PAY_STATUSES = ['Payment Baki (dukaan par confirm hoga)', 'Paid (Cash)', 'Paid (UPI)', 'Due'];
        const newStatus = body.status ? clean(body.status, 40) : o.status;
        const newPay = body.paymentStatus ? clean(body.paymentStatus, 80) : o.paymentStatus;
        if (!ORDER_STATUSES.includes(newStatus)) return send(400, { ok: false, error: 'ऑर्डर की स्थिति सही चुनें।' });
        if (body.paymentStatus && !PAY_STATUSES.includes(newPay)) return send(400, { ok: false, error: 'भुगतान की स्थिति सही चुनें।' });
        if (o.status === 'Delivered' && newStatus === 'Cancelled') return send(400, { ok: false, error: 'डिलीवर हो चुका ऑर्डर कैंसल नहीं हो सकता।' });
        // Stock asar reservationStatus + nayi sthiti se tay hota hai:
        // reserved -> confirm: stock ghate, reserved ghate | reserved -> cancel: reserved chhoote
        // deducted -> cancel: stock wapas | deducted -> New: stock wapas + reserved
        // none/expired/released -> confirm: available jaanch kar stock ghate
        // none/expired/released -> New (reopen): available jaanch kar reserved
        const cat = st => st === 'New Order' ? 'pending' : st === 'Cancelled' ? 'cancelled' : 'fulfilled';
        const fromCat = cat(o.status), toCat = cat(newStatus);
        const res = o.reservationStatus || 'none';
        let effect = 'none'; // deduct | deduct-reserved | release | restock | restock-reserve | reserve
        let newRes = res;
        if (fromCat !== toCat) {
          if (toCat === 'fulfilled') {
            if (res === 'reserved') { effect = 'deduct-reserved'; }
            else { effect = 'deduct'; }
            newRes = 'deducted';
          } else if (toCat === 'cancelled') {
            if (res === 'reserved') effect = 'release';
            else if (res === 'deducted') effect = 'restock';
            newRes = 'released';
          } else if (toCat === 'pending') {
            if (res === 'deducted') { effect = 'restock-reserve'; newRes = 'reserved'; }
            else if (res !== 'reserved') { effect = 'reserve'; newRes = 'reserved'; }
          }
        }
        const wanted = {};
        for (const line of (o.items || [])) wanted[line.id] = (wanted[line.id] || 0) + (parseInt(line.qty) || 0);
        const products = await getAllRaw('ak_products');
        if (effect === 'deduct' || effect === 'reserve') {
          for (const pid of Object.keys(wanted)) {
            const pr = products.find(x => x.id === pid && !x.deleted);
            if (!pr || availableOf(pr) < wanted[pid]) {
              return send(400, { ok: false, error: 'स्टॉक कम है — ' + (pr ? pr.name : 'उत्पाद') + ' केवल ' + (pr ? availableOf(pr) : 0) + ' उपलब्ध है, ऑर्डर कन्फर्म नहीं हो सकता।' });
            }
          }
        }
        if (effect === 'deduct-reserved') {
          for (const pid of Object.keys(wanted)) {
            const pr = products.find(x => x.id === pid && !x.deleted);
            if (!pr || (parseInt(pr.stock) || 0) < wanted[pid]) {
              return send(400, { ok: false, error: 'स्टॉक कम है — ऑर्डर कन्फर्म नहीं हो सकता, पहले स्टॉक जाँचें।' });
            }
          }
        }
        const newExpiry = newRes === 'reserved' && effect !== 'none'
          ? new Date(Date.now() + RESERVATION_MS).toISOString() : (o.reservationExpiresAt || '');
        const event = newStatus !== o.status
          ? (toCat === 'cancelled' ? 'order-cancelled' : toCat === 'fulfilled' ? 'order-confirmed' : 'order-status')
          : (newPay !== o.paymentStatus ? (String(newPay).startsWith('Paid') ? 'order-paid' : 'order-payment-status') : 'order-status');
        const detail = o.orderId + ' status ' + o.status + '->' + newStatus + ' payment ' + o.paymentStatus + '->' + newPay + ' reservation ' + res + '->' + newRes;
        const applyLocal = async () => {
          for (const pid of Object.keys(wanted)) {
            const pr = products.find(x => x.id === pid);
            if (!pr || pr.deleted) continue;
            const q = wanted[pid];
            if (effect === 'deduct') pr.stock = Math.max(0, (parseInt(pr.stock) || 0) - q);
            else if (effect === 'deduct-reserved') { pr.stock = Math.max(0, (parseInt(pr.stock) || 0) - q); pr.reserved = Math.max(0, (parseInt(pr.reserved) || 0) - q); }
            else if (effect === 'release') pr.reserved = Math.max(0, (parseInt(pr.reserved) || 0) - q);
            else if (effect === 'restock') pr.stock = (parseInt(pr.stock) || 0) + q;
            else if (effect === 'restock-reserve') { pr.stock = (parseInt(pr.stock) || 0) + q; pr.reserved = (parseInt(pr.reserved) || 0) + q; }
            else if (effect === 'reserve') pr.reserved = (parseInt(pr.reserved) || 0) + q;
            if (effect !== 'none') await put('ak_products', pr);
          }
          o.status = newStatus; o.paymentStatus = newPay; o.reservationStatus = newRes;
          o.reservationExpiresAt = newExpiry; o.updatedAt = nowISO();
          await put('ak_orders', o);
          await auditLog(event, detail);
        };
        if (LOCAL) {
          await localTxn(applyLocal);
          return send(200, { ok: true, order: o });
        }
        const stmts = [lockStmt('ak_orders', o.id),
          guardStmt('ak_orders', o.id, `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE(doc->>'status','') = $2::text`, [o.status])];
        for (const pid of Object.keys(wanted).sort()) {
          stmts.push(lockStmt('ak_products', pid));
          if (effect === 'deduct' || effect === 'reserve') {
            stmts.push(guardStmt('ak_products', pid,
              `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE((doc->>'stock')::int, 0) - COALESCE((doc->>'reserved')::int, 0) >= $2::int`, [wanted[pid]]));
          } else if (effect === 'deduct-reserved') {
            stmts.push(guardStmt('ak_products', pid,
              `COALESCE((doc->>'deleted')::boolean, false) = false AND COALESCE((doc->>'stock')::int, 0) >= $2::int`, [wanted[pid]]));
          }
        }
        const stockExpr = {
          'deduct': `jsonb_set(doc, '{stock}', to_jsonb(GREATEST(0, COALESCE((doc->>'stock')::int, 0) - $2::int)))`,
          'deduct-reserved': `jsonb_set(jsonb_set(doc, '{stock}', to_jsonb(GREATEST(0, COALESCE((doc->>'stock')::int, 0) - $2::int))), '{reserved}', to_jsonb(GREATEST(0, COALESCE((doc->>'reserved')::int, 0) - $2::int)))`,
          'release': `jsonb_set(doc, '{reserved}', to_jsonb(GREATEST(0, COALESCE((doc->>'reserved')::int, 0) - $2::int)))`,
          'restock': `jsonb_set(doc, '{stock}', to_jsonb(COALESCE((doc->>'stock')::int, 0) + $2::int))`,
          'restock-reserve': `jsonb_set(jsonb_set(doc, '{stock}', to_jsonb(COALESCE((doc->>'stock')::int, 0) + $2::int)), '{reserved}', to_jsonb(COALESCE((doc->>'reserved')::int, 0) + $2::int))`,
          'reserve': `jsonb_set(doc, '{reserved}', to_jsonb(COALESCE((doc->>'reserved')::int, 0) + $2::int))`
        }[effect];
        if (stockExpr) {
          for (const pid of Object.keys(wanted).sort()) {
            stmts.push([`UPDATE ak_products SET doc = ${stockExpr} WHERE id = $1`, [pid, wanted[pid]]]);
          }
        }
        stmts.push([`UPDATE ak_orders SET doc = doc || jsonb_build_object('status', $2::text, 'paymentStatus', $3::text, 'reservationStatus', $4::text, 'reservationExpiresAt', $5::text, 'updatedAt', $6::text) WHERE id = $1`,
          [o.id, newStatus, newPay, newRes, newExpiry, nowISO()]]);
        stmts.push(auditStmt(event, detail));
        try {
          await pgTxn(stmts);
        } catch (e) {
          if (String(e.message || '').includes('guard-failed')) return send(400, { ok: false, error: 'ऑर्डर/स्टॉक बदल गया है — पेज फिर से खोलकर कोशिश करें।' });
          throw e;
        }
        const fresh = (await getAll('ak_orders')).find(x => x.id === o.id);
        return send(200, { ok: true, order: fresh });
      });
    }
    if (action === 'deleteOrder') {
      if (needAdmin()) return;
      return withStockLock(async () => {
        const o = (await getAllRaw('ak_orders')).find(x => x.id === clean(body.id, 60));
        if (!o || o.deleted) return send(200, { ok: true });
        // Delete se pehle reservation/stock wapas, taaki stock atka na rahe.
        const wanted = {};
        for (const line of (o.items || [])) wanted[line.id] = (wanted[line.id] || 0) + (parseInt(line.qty) || 0);
        const res = o.reservationStatus || 'none';
        const detail = o.orderId + ' ' + o.name + ' status=' + o.status + ' reservation=' + res;
        if (LOCAL) {
          await localTxn(async () => {
            const products = await getAllRaw('ak_products');
            for (const pid of Object.keys(wanted)) {
              const pr = products.find(x => x.id === pid);
              if (!pr || pr.deleted) continue;
              if (res === 'reserved') pr.reserved = Math.max(0, (parseInt(pr.reserved) || 0) - wanted[pid]);
              else if (res === 'deducted' && o.status !== 'Delivered') pr.stock = (parseInt(pr.stock) || 0) + wanted[pid];
              else continue;
              await put('ak_products', pr);
            }
            o.deleted = true; o.deletedAt = nowISO(); o.reservationStatus = 'released';
            await put('ak_orders', o);
            await auditLog('order-deleted', detail);
          });
          return send(200, { ok: true });
        }
        const stmts = [lockStmt('ak_orders', o.id), guardStmt('ak_orders', o.id, `COALESCE((doc->>'deleted')::boolean, false) = false`)];
        for (const pid of Object.keys(wanted).sort()) {
          if (res === 'reserved') stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{reserved}', to_jsonb(GREATEST(0, COALESCE((doc->>'reserved')::int, 0) - $2::int))) WHERE id = $1`, [pid, wanted[pid]]]);
          else if (res === 'deducted' && o.status !== 'Delivered') stmts.push([`UPDATE ak_products SET doc = jsonb_set(doc, '{stock}', to_jsonb(COALESCE((doc->>'stock')::int, 0) + $2::int)) WHERE id = $1`, [pid, wanted[pid]]]);
        }
        stmts.push([`UPDATE ak_orders SET doc = doc || jsonb_build_object('deleted', true, 'deletedAt', $2::text, 'reservationStatus', 'released') WHERE id = $1`, [o.id, nowISO()]]);
        stmts.push(auditStmt('order-deleted', detail));
        try { await pgTxn(stmts); } catch (e) { if (!String(e.message || '').includes('guard-failed')) throw e; }
        return send(200, { ok: true });
      });
    }

    return send(400, { ok: false, error: 'Unknown action' });
  } catch (e) {
    console.error(e);
    return send(500, { ok: false, error: 'Server error: ' + (e.message || 'unknown') });
  }
};
