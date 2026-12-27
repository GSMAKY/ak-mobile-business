// AK Mobile Repairing, Accessories & Janseva Kendra
// Vercel Serverless + Neon Postgres (free tier). Env: DATABASE_URL, AUTH_SECRET, SETUP_CODE
// Tables are prefixed ak_ so this can share the Neon "client-sites" database safely.
// Each table stores (id, doc jsonb, created_at); business logic filters in JS (small-shop scale).
const crypto = require('crypto');
const fs = require('fs');

// Local test mode is never active in production, so its test fallbacks cannot weaken the live site.
const LOCAL = process.env.LOCAL_TEST === '1' && process.env.NODE_ENV !== 'production';
const LOCAL_FILE = process.env.LOCAL_FILE || '/tmp/ak-mobile-local.json';
const TABLES = ['ak_settings','ak_products','ak_repairs','ak_repair_updates','ak_customers','ak_invoices','ak_janseva_services','ak_applications','ak_expenses','ak_orders','ak_payments','ak_printing','ak_audit','ak_sessions'];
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
  schemaReady = true;
}
async function getAll(table) {
  if (LOCAL) return localLoad()[table] || [];
  const sql = db(); if (!sql) throw new Error('DATABASE_URL set nahi hai');
  await ensureSchema(sql);
  const rows = await sql.query(`SELECT doc FROM ${table} ORDER BY created_at ASC`);
  return rows.map(r => r.doc);
}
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
const uid = p => p + Date.now().toString(36) + crypto.randomInt(1000, 9999);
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
const attempts = new Map();
const loginFails = new Map(); // key -> {n, until, t}
// Time-window lockout only: 5 wrong tries lock that IP for 15 minutes, then the
// counter resets by itself. Old failures also expire, so the owner can never
// be locked out permanently.
function loginLocked(key) {
  const a = loginFails.get(key);
  return a && a.until > Date.now();
}
function recordLoginFail(key) {
  const now = Date.now();
  let a = loginFails.get(key);
  if (!a || now - a.t > 15 * 60 * 1000) a = { n: 0, until: 0, t: now };
  a.n++;
  if (a.n >= 5) { a.until = now + 15 * 60 * 1000; a.n = 0; a.t = now; }
  loginFails.set(key, a);
  if (loginFails.size > 5000) for (const [k, v] of loginFails) if (v.until < now && now - v.t > 15 * 60 * 1000) loginFails.delete(k);
}
function rateLimitedN(key, max, windowMs) {
  const now = Date.now();
  const a = attempts.get(key) || { n: 0, t: now };
  if (now - a.t > windowMs) { a.n = 0; a.t = now; }
  a.n++; attempts.set(key, a);
  if (attempts.size > 5000) for (const [k, v] of attempts) if (now - v.t > windowMs) attempts.delete(k);
  return a.n > max;
}
function rateLimited(key) { return rateLimitedN(key, 20, 10 * 60 * 1000); }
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
const isValidGstin = v => GSTIN_RE.test(normGstin(v));
// Bills are created one at a time inside this process, so a double-click /
// retry with the same clientTxnId, or two bills racing for the last stock,
// cannot both slip through the check-then-save gap.
let billingChain = Promise.resolve();
function withBillingLock(fn) {
  const run = billingChain.then(fn, fn);
  billingChain = run.then(() => {}, () => {});
  return run;
}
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
async function nextNumber(kind, prefix) {
  const s = await getSettings();
  s.counters[kind] = (s.counters[kind] || 0) + 1;
  await saveSettings(s);
  const rand = Array.from(crypto.randomBytes(4)).map(b => 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'[b % 31]).join('');
  return prefix + '-' + new Date().getFullYear() + '-' + String(s.counters[kind]).padStart(5, '0') + '-' + rand;
}
async function nextInvoiceNo(shop) {
  const s = await getSettings();
  const key = 'invoice_' + shop;
  s.counters[key] = (s.counters[key] || 0) + 1;
  await saveSettings(s);
  const tag = { shop1: 'S1', shop2: 'S2', shop3: 'S3' }[shop] || 'S2';
  return 'AK-' + tag + '-' + new Date().getFullYear() + '-' + String(s.counters[key]).padStart(5, '0');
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
function publicProduct(p) {
  const image = clean(p.image, 500);
  return { id: p.id, name: p.name, category: p.category, price: num(p.price), mrp: num(p.mrp),
    stock: Math.max(0, parseInt(p.stock) || 0), condition: p.condition || '', warranty: p.warranty || '',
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
async function auditLog(event, detail) {
  try { await put('ak_audit', { id: uid('aud_'), event: clean(event, 60), detail: clean(detail, 200), at: nowISO() }); } catch (e) {}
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
    const all = await getAll(t);
    for (const d of all) if (d.demo) await remove(t, d.id);
  }
}

// ---------- billing (POS invoice) ----------
async function handleCreateInvoice(body, send) {
  const shop = shopOf(body.shop);
  const clientTxnId = clean(body.clientTxnId, 80);
  if (clientTxnId) {
    const existing = (await getAll('ak_invoices')).find(x => x.clientTxnId === clientTxnId);
    if (existing) return send(200, { ok: true, invoice: existing, duplicate: true });
  }
  const items = Array.isArray(body.items) ? body.items.slice(0, 50) : [];
  if (!items.length) return send(400, { ok: false, error: 'Bill me kam se kam ek item jodein' });
  const settings = await getSettings();
  const shopCfg = settings.shops[shop] || {};
  const buyerGstin = normGstin(body.buyerGstin);
  if (buyerGstin && !isValidGstin(buyerGstin)) return send(400, { ok: false, error: 'खरीदार का GSTIN सही नहीं है — 15 अक्षरों का सही GSTIN डालें या खाली छोड़ें।' });
  // No valid shop GSTIN = no tax invoice: GST stays off and a plain bill is made.
  const gstOn = (body.gst !== undefined ? !!body.gst : !!shopCfg.gstEnabled) && isValidGstin(shopCfg.gstin);
  const gstType = body.gstType === 'inter' ? 'inter' : 'intra'; // intra = CGST+SGST, inter = IGST
  const priceIncludesGst = body.priceIncludesGst !== false;
  const products = await getAll('ak_products');
  // Stock check on the total qty per product (same product may be on
  // several lines, e.g. two phones with different IMEI numbers).
  const wanted = {};
  for (const it of items) {
    if (!it.productId) continue;
    const pr = products.find(x => x.id === it.productId);
    if (!pr) return send(400, { ok: false, error: 'बिल का एक उत्पाद नहीं मिला — बिल फिर से बनाएँ।' });
    wanted[pr.id] = (wanted[pr.id] || 0) + Math.max(1, parseInt(it.qty) || 1);
  }
  for (const pid of Object.keys(wanted)) {
    const pr = products.find(x => x.id === pid);
    const stock = Math.max(0, parseInt(pr.stock) || 0);
    if (wanted[pid] > stock) return send(400, { ok: false, error: 'स्टॉक कम है — ' + pr.name + ' केवल ' + stock + ' उपलब्ध है, बिल में ' + wanted[pid] + ' माँगा गया है। मात्रा घटाकर फिर कोशिश करें।' });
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
  // split payment: payments [{mode, amount}] ya purana paid+paymentMode
  let payments = [];
  if (Array.isArray(body.payments)) {
    payments = body.payments.slice(0, 6)
      .map(x => ({ mode: clean(x.mode, 20) || 'Cash', amount: Math.max(0, num(x.amount)) }))
      .filter(x => x.amount > 0);
  }
  if (!payments.length && num(body.paid) > 0) payments = [{ mode: clean(body.paymentMode, 20) || 'Cash', amount: num(body.paid) }];
  const paid = r2(payments.reduce((a, x) => a + x.amount, 0));
  const invoiceNo = await nextInvoiceNo(shop);
  const inv = { id: uid('inv_'), invoiceNo, shop, shopName: shopCfg.name || '',
    name: clean(body.name, 80) || 'Walk-in Customer', mobile: clean(body.mobile, 15),
    buyerGstin,
    items: lines, subtotal: r2(gross), discount: r2(discount),
    taxable: r2(taxableTotal), taxTotal: r2(taxTotal), cgst: r2(cgstTotal), sgst: r2(sgstTotal), igst: r2(igstTotal),
    gst: gstOn, gstType: gstOn ? gstType : '', sellerGstin: gstOn ? normGstin(shopCfg.gstin) : '',
    total, paid, due: Math.max(0, r2(total - paid)), payments,
    paymentMode: payments.length > 1 ? 'Split' : (payments[0] ? payments[0].mode : 'Due'),
    type: clean(body.type, 30) || 'Sale', note: clean(body.note, 300),
    clientTxnId, offline: !!body.offline, demo: false, date: todayIST(), createdAt: nowISO() };
  for (const line of lines) {
    if (!line.productId) continue;
    const pr = products.find(x => x.id === line.productId);
    pr.stock = Math.max(0, (parseInt(pr.stock) || 0) - line.qty);
    await put('ak_products', pr);
  }
  await put('ak_invoices', inv);
  for (const pay of payments) {
    await recordPayment({ shop, invoiceId: inv.id, invoiceNo: inv.invoiceNo, name: inv.name, mobile: inv.mobile, mode: pay.mode, amount: pay.amount, kind: 'Bill Payment' });
  }
  if (inv.mobile) await upsertCustomer(inv.name, inv.mobile);
  return send(200, { ok: true, invoice: inv });
}

// ---------- handler ----------
module.exports = async (req, res) => {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  const send = (code, obj) => { res.statusCode = code; res.end(JSON.stringify(obj)); };
  try {
    let body = {};
    if (req.method === 'POST') {
      const chunks = [];
      for await (const c of req) { chunks.push(c); if (Buffer.concat(chunks).length > 1024 * 1024) return send(413, { ok: false, error: 'Data bahut bada hai' }); }
      try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch (e) { return send(400, { ok: false, error: 'Galat data' }); }
    } else {
      const u = new URL(req.url, 'http://x');
      body = Object.fromEntries(u.searchParams.entries());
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
      if (rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      if (!name || !mobile) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (!(body.consent === true || body.consent === 'yes' || body.consent === 'on')) return send(400, { ok: false, error: 'Jaanch/testing ki sahmati zaroori hai' });
      if (rateLimitedN('book:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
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
      if (rateLimitedN('trackip:' + clientIp(req), 30, 10 * 60 * 1000) || rateLimited('track:' + clientIp(req) + ':' + repairId)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const repairs = await getAll('ak_repairs');
      const r = repairs.find(x => String(x.repairId).toUpperCase() === repairId && String(x.mobile).replace(/\D/g, '').slice(-10) === mobile);
      if (!r) return send(404, { ok: false, error: 'Repair ID ya mobile number galat hai' });
      const updates = (await getAll('ak_repair_updates')).filter(u => u.repairId === r.id);
      const total = num(r.partsCost) + num(r.labour) || num(r.estimate);
      return send(200, { ok: true, repair: { repairId: r.repairId, brand: r.brand, model: r.model, problemType: r.problemType,
        status: normStatus(r.status), estimate: r.estimate, estimateApproval: r.estimateApproval || '',
        imeiMasked: r.imei ? ('****' + String(r.imei).slice(-4)) : '', color: r.color || '',
        expectedDelivery: r.expectedDelivery || '', total, advance: r.advance, paid: r.paid,
        balance: Math.max(0, total - num(r.advance) - num(r.paid)), createdAt: r.createdAt }, updates: updates.map(u => Object.assign({}, u, { status: normStatus(u.status) })), statuses: REPAIR_STATUSES });
    }
    if (action === 'jansevaEnquiry') {
      if (honeypotFilled(body)) return send(400, { ok: false, error: 'आपका अनुरोध जमा नहीं हो सका। कृपया दोबारा कोशिश करें।' });
      if (rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      if (!name || !mobile) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (rateLimitedN('jan:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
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
      if (rateLimitedN('trackip:' + clientIp(req), 30, 10 * 60 * 1000) || rateLimited('jantrack:' + clientIp(req) + ':' + appId)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const apps = await getAll('ak_applications');
      const a = apps.find(x => String(x.appId).toUpperCase() === appId && String(x.mobile).replace(/\D/g, '').slice(-10) === mobile);
      if (!a) return send(404, { ok: false, error: 'Application ID ya mobile number galat hai' });
      return send(200, { ok: true, application: { appId: a.appId, service: a.service, status: a.status,
        govtFee: num(a.govtFee), serviceCharge: num(a.serviceCharge), received: num(a.received), pendingDocuments: a.pendingDocuments || '', documents: a.documents || '', createdAt: a.createdAt } });
    }
    if (action === 'placeOrder') {
      if (honeypotFilled(body)) return send(400, { ok: false, error: 'आपका अनुरोध जमा नहीं हो सका। कृपया दोबारा कोशिश करें।' });
      if (rateLimitedN('pub:' + clientIp(req), 20, 10 * 60 * 1000)) return send(429, { ok: false, error: 'बहुत ज़्यादा अनुरोध आए हैं। कृपया कुछ देर बाद कोशिश करें।' });
      const name = clean(body.name, 80), mobile = normMobile(body.mobile);
      const items = Array.isArray(body.items) ? body.items.slice(0, 30) : [];
      if (!name || !mobile || !items.length) return send(400, { ok: false, error: 'Naam, mobile aur kam se kam ek product zaroori hai' });
      if (rateLimitedN('ord:' + mobile, 5, 10 * 60 * 1000)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const clientTxnId = clean(body.clientTxnId, 80);
      if (clientTxnId) {
        const dup = (await getAll('ak_orders')).find(x => x.clientTxnId === clientTxnId);
        if (dup) return send(200, { ok: true, orderId: dup.orderId, total: dup.total, duplicate: true, message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
      }
      const products = await getAll('ak_products');
      const lines = []; let total = 0;
      for (const it of items) {
        const p = products.find(x => x.id === it.id && x.active !== false);
        if (!p) continue;
        const qty = Math.max(1, parseInt(it.qty) || 1);
        if (qty > 20 || qty > Math.max(0, parseInt(p.stock) || 0)) return send(400, { ok: false, error: 'Stock kam hai — ' + p.name + ' keval ' + Math.max(0, parseInt(p.stock) || 0) + ' uplabdh hai. Matra kam karke phir koshish karein.' });
        lines.push({ id: p.id, name: p.name, price: num(p.price), qty, variant: p.variant || '' });
        total += num(p.price) * qty;
      }
      if (!lines.length) return send(400, { ok: false, error: 'Product nahi mila' });
      const orderId = await nextNumber('order', 'ORD');
      const o = { id: uid('ord_'), orderId, name, mobile, items: lines, total, status: 'New Order',
        paymentStatus: 'Payment Baki (dukaan par confirm hoga)', note: clean(body.note, 300), clientTxnId, demo: false, createdAt: nowISO(), updatedAt: nowISO() };
      await put('ak_orders', o);
      await upsertCustomer(name, mobile);
      return send(200, { ok: true, orderId, total, message: 'Order mil gaya. Dukaan se call karke confirm kiya jayega. Payment confirm ke baad hi hoga.' });
    }

    // ----- auth -----
    if (action === 'setupStatus') {
      const s = await getSettings();
      return send(200, { ok: true, setupDone: !!s.adminPasswordHash });
    }
    if (action === 'setupAdmin') {
      const ip = clientIp(req);
      if (loginLocked('setup:' + ip)) return send(429, { ok: false, error: 'Too many wrong setup codes. Please try again after 15 minutes.' });
      if (rateLimited('setup:' + ip)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      if (!process.env.SETUP_CODE && !LOCAL) return send(503, { ok: false, error: 'Setup is disabled: SETUP_CODE is not configured on the server.' });
      if (!secret()) return send(503, { ok: false, error: 'Setup is disabled: AUTH_SECRET is not configured on the server.' });
      const code = clean(body.setupCode, 30);
      if (process.env.SETUP_CODE && !safeEqual(code, process.env.SETUP_CODE)) {
        recordLoginFail('setup:' + ip);
        return send(401, { ok: false, error: 'Setup code galat hai' });
      }
      const s = await getSettings();
      if (s.adminPasswordHash) return send(400, { ok: false, error: 'Admin pehle se set hai. Login karein.' });
      const pw = String(body.password || '');
      if (pw.length < 8) return send(400, { ok: false, error: 'Password kam se kam 8 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(pw);
      await saveSettings(s);
      await seedDemo();
      await issueSession(res);
      return send(200, { ok: true, message: 'Admin set ho gaya. Demo data dala hai, Settings se hata sakte hain.' });
    }
    if (action === 'login') {
      const ip = clientIp(req);
      if (loginLocked('login:' + ip)) return send(429, { ok: false, error: '5 baar galat password — 15 minute baad try karein' });
      if (rateLimited('login:' + ip)) return send(429, { ok: false, error: 'Bahut zyada try — 10 minute baad karein' });
      if (!secret()) return send(503, { ok: false, error: 'Admin login is disabled: AUTH_SECRET is not configured on the server.' });
      const s = await getSettings();
      if (!s.adminPasswordHash) return send(400, { ok: false, error: 'Pehle admin setup karein' });
      if (!verifyPw(String(body.password || ''), s.adminPasswordHash)) {
        recordLoginFail('login:' + ip);
        return send(401, { ok: false, error: 'Password galat hai' });
      }
      loginFails.delete('login:' + ip);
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
      const [s, products, repairs, updates, customers, invoices, services, applications, expenses, orders, payments, printing, audit] = await Promise.all([
        getSettings(), getAll('ak_products'), getAll('ak_repairs'), getAll('ak_repair_updates'), getAll('ak_customers'),
        getAll('ak_invoices'), getAll('ak_janseva_services'), getAll('ak_applications'), getAll('ak_expenses'), getAll('ak_orders'),
        getAll('ak_payments'), getAll('ak_printing'), getAll('ak_audit')]);
      repairs.forEach(r => { r.status = normStatus(r.status); });
      return send(200, { ok: true, settings: publicSettings(s), products, repairs, updates: updates.map(u => Object.assign({}, u, { status: normStatus(u.status) })), audit: audit.slice(-100), customers, invoices, services, applications, expenses, orders, payments, printing, statuses: REPAIR_STATUSES, today: todayIST() });
    }
    if (action === 'exportBackup') {
      if (needAdmin()) return;
      const data = {};
      for (const t of TABLES) {
        if (t === 'ak_audit' || t === 'ak_sessions') continue;
        data[t] = await getAll(t);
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
      return send(200, { ok: true, settings: publicSettings(s) });
    }
    if (action === 'changePassword') {
      if (needAdmin()) return;
      const s = await getSettings();
      if (!verifyPw(String(body.oldPassword || ''), s.adminPasswordHash)) return send(401, { ok: false, error: 'Purana password galat hai' });
      if (String(body.newPassword || '').length < 8) return send(400, { ok: false, error: 'Naya password kam se kam 8 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(String(body.newPassword));
      await saveSettings(s);
      await revokeAllSessions();
      await issueSession(res);
      return send(200, { ok: true, message: 'Password badal gaya' });
    }
    if (action === 'seedDemo') { if (needAdmin()) return; await seedDemo(); return send(200, { ok: true }); }
    if (action === 'clearDemo') { if (needAdmin()) return; await clearDemo(); return send(200, { ok: true, message: 'Demo data hata diya' }); }

    if (action === 'saveProduct') {
      if (needAdmin()) return;
      const p = body.product || {};
      const doc = { id: clean(p.id, 60) || uid('prd_'), name: clean(p.name, 120), category: clean(p.category, 60) || 'Accessories',
        price: num(p.price), mrp: num(p.mrp), cost: num(p.cost), stock: Math.max(0, parseInt(p.stock) || 0),
        condition: clean(p.condition, 30) || 'New', warranty: clean(p.warranty, 80), description: clean(p.description, 600),
        image: clean(p.image, 500), brand: clean(p.brand, 60), variant: clean(p.variant, 80), compatibleModels: clean(p.compatibleModels, 300), sku: clean(p.sku, 40), active: p.active !== false, demo: !!p.demo, shop: shopOf(p.shop), hsn: clean(p.hsn, 12), gstRate: Math.max(0, Math.min(40, num(p.gstRate))), createdAt: p.createdAt || nowISO() };
      if (!doc.name) return send(400, { ok: false, error: 'Product ka naam zaroori hai' });
      await put('ak_products', doc);
      return send(200, { ok: true, product: doc });
    }
    if (action === 'deleteProduct') { if (needAdmin()) return; await remove('ak_products', clean(body.id, 60)); return send(200, { ok: true }); }
    if (action === 'adjustStock') {
      if (needAdmin()) return;
      const products = await getAll('ak_products');
      const p = products.find(x => x.id === body.id);
      if (!p) return send(404, { ok: false, error: 'Product nahi mila' });
      p.stock = Math.max(0, (parseInt(p.stock) || 0) + (parseInt(body.delta) || 0));
      await put('ak_products', p);
      return send(200, { ok: true, product: p });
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
      if (oldStatus !== doc.status) await addRepairUpdate(doc.id, doc.status, clean(body.note, 300) || 'Status badla');
      await upsertCustomer(doc.name, doc.mobile);
      return send(200, { ok: true, repair: doc });
    }
    if (action === 'deleteRepair') { if (needAdmin()) return; await remove('ak_repairs', clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'createInvoice') {
      if (needAdmin()) return;
      return withBillingLock(() => handleCreateInvoice(body, send));
    }
    if (action === 'payInvoiceDue') {
      if (needAdmin()) return;
      const all = await getAll('ak_invoices');
      const inv = all.find(x => x.id === body.id);
      if (!inv) return send(404, { ok: false, error: 'Bill nahi mila' });
      const amt = Math.max(0, num(body.amount));
      const mode = clean(body.mode, 20) || 'Cash';
      inv.paid = Math.round((num(inv.paid) + amt) * 100) / 100;
      inv.due = Math.max(0, Math.round((num(inv.total) - inv.paid) * 100) / 100);
      inv.payments = (inv.payments || []).concat([{ mode, amount: amt }]);
      await put('ak_invoices', inv);
      if (amt > 0) await recordPayment({ shop: inv.shop || 'shop2', invoiceId: inv.id, invoiceNo: inv.invoiceNo, name: inv.name, mobile: inv.mobile, mode, amount: amt, kind: 'Khata Jama' });
      return send(200, { ok: true, invoice: inv });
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
    if (action === 'deletePrinting') { if (needAdmin()) return; await remove('ak_printing', clean(body.id, 60)); return send(200, { ok: true }); }
    if (action === 'deleteInvoice') { if (needAdmin()) return; await remove('ak_invoices', clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'saveCustomer') {
      if (needAdmin()) return;
      const c = body.customer || {};
      const doc = { id: clean(c.id, 60) || uid('cus_'), name: clean(c.name, 80), mobile: clean(c.mobile, 15),
        address: clean(c.address, 300), note: clean(c.note, 300), createdAt: c.createdAt || nowISO() };
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      await put('ak_customers', doc);
      return send(200, { ok: true, customer: doc });
    }
    if (action === 'deleteCustomer') { if (needAdmin()) return; await remove('ak_customers', clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'saveService') {
      if (needAdmin()) return;
      const s = body.service || {};
      const doc = { id: clean(s.id, 60) || uid('svc_'), name: clean(s.name, 120), description: clean(s.description, 400),
        govtFee: num(s.govtFee), serviceCharge: num(s.serviceCharge), category: clean(s.category, 60), documents: clean(s.documents, 500), active: s.active !== false, demo: !!s.demo, createdAt: s.createdAt || nowISO() };
      if (!doc.name) return send(400, { ok: false, error: 'Service ka naam zaroori hai' });
      await put('ak_janseva_services', doc);
      return send(200, { ok: true, service: doc });
    }
    if (action === 'deleteService') { if (needAdmin()) return; await remove('ak_janseva_services', clean(body.id, 60)); return send(200, { ok: true }); }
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
      Object.assign(doc, { name: clean(a.name, 80), mobile: clean(a.mobile, 15), service: clean(a.service, 120),
        note: clean(a.note, 500), status: clean(a.status, 40) || 'Enquiry',
        govtFee: num(a.govtFee), serviceCharge: num(a.serviceCharge), received: num(a.received), pendingDocuments: clean(a.pendingDocuments, 500), documents: clean(a.documents, 500), updatedAt: nowISO() });
      if (!doc.name || !doc.mobile) return send(400, { ok: false, error: 'Naam aur mobile zaroori hai' });
      await put('ak_applications', doc);
      await upsertCustomer(doc.name, doc.mobile);
      return send(200, { ok: true, application: doc });
    }
    if (action === 'deleteApplication') { if (needAdmin()) return; await remove('ak_applications', clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'saveExpense') {
      if (needAdmin()) return;
      const e = body.expense || {};
      const doc = { id: clean(e.id, 60) || uid('exp_'), title: clean(e.title, 120), category: clean(e.category, 60) || 'Other',
        amount: num(e.amount), date: clean(e.date, 10) || todayIST(), note: clean(e.note, 300), shop: shopOf(e.shop), createdAt: e.createdAt || nowISO() };
      if (!doc.title || doc.amount <= 0) return send(400, { ok: false, error: 'Kharch ka naam aur rakam zaroori hai' });
      await put('ak_expenses', doc);
      return send(200, { ok: true, expense: doc });
    }
    if (action === 'deleteExpense') { if (needAdmin()) return; await remove('ak_expenses', clean(body.id, 60)); return send(200, { ok: true }); }

    if (action === 'updateOrder') {
      if (needAdmin()) return;
      const all = await getAll('ak_orders');
      const o = all.find(x => x.id === body.id);
      if (!o) return send(404, { ok: false, error: 'Order nahi mila' });
      if (body.status) o.status = clean(body.status, 40);
      if (body.paymentStatus) o.paymentStatus = clean(body.paymentStatus, 80);
      o.updatedAt = nowISO();
      await put('ak_orders', o);
      return send(200, { ok: true, order: o });
    }
    if (action === 'deleteOrder') { if (needAdmin()) return; await remove('ak_orders', clean(body.id, 60)); return send(200, { ok: true }); }

    return send(400, { ok: false, error: 'Unknown action' });
  } catch (e) {
    console.error(e);
    return send(500, { ok: false, error: 'Server error: ' + (e.message || 'unknown') });
  }
};
