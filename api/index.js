// AK Mobile Repairing, Accessories & Janseva Kendra
// Vercel Serverless + Neon Postgres (free tier). Env: DATABASE_URL, AUTH_SECRET, SETUP_CODE
// Tables are prefixed ak_ so this can share the Neon "client-sites" database safely.
// Each table stores (id, doc jsonb, created_at); business logic filters in JS (small-shop scale).
const crypto = require('crypto');
const fs = require('fs');

const LOCAL = process.env.LOCAL_TEST === '1';
const LOCAL_FILE = process.env.LOCAL_FILE || '/tmp/ak-mobile-local.json';
const TABLES = ['ak_settings','ak_products','ak_repairs','ak_repair_updates','ak_customers','ak_invoices','ak_janseva_services','ak_applications','ak_expenses','ak_orders'];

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
function signToken() {
  const p = b64url(JSON.stringify({ role: 'admin', exp: Math.floor(Date.now() / 1000) + 12 * 3600 }));
  return p + '.' + b64url(crypto.createHmac('sha256', secret()).update(p).digest());
}
function verifyToken(t) {
  try {
    if (!secret()) return false;
    const [p, sig] = String(t || '').split('.');
    if (!p || !sig) return false;
    const expect = b64url(crypto.createHmac('sha256', secret()).update(p).digest());
    if (sig.length !== expect.length) return false;
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expect))) return false;
    const d = JSON.parse(Buffer.from(p.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString());
    return d.role === 'admin' && d.exp > Math.floor(Date.now() / 1000);
  } catch (e) { return false; }
}
const attempts = new Map();
function rateLimited(key) {
  const a = attempts.get(key) || { n: 0, t: Date.now() };
  if (Date.now() - a.t > 10 * 60 * 1000) { a.n = 0; a.t = Date.now(); }
  a.n++; attempts.set(key, a);
  return a.n > 20;
}

const REPAIR_STATUSES = ['Received','Under Inspection','Waiting for Parts','Repair in Progress','Repaired','Quality Check','Ready for Pickup','Delivered','Cancelled'];
const DEFAULT_SETTINGS = {
  id: 'main',
  shopName: 'AK Mobile Repairing, Accessories & Janseva Kendra',
  tagline: 'एक ही जगह, हर समस्या का समाधान।',
  phone: '', whatsapp: '', address: '', timing: 'Subah 10 baje – Raat 9 baje (Roz)',
  upiId: '', adminPasswordHash: '', counters: { repair: 0, invoice: 0, application: 0, order: 0 }
};
async function getSettings() {
  const all = await getAll('ak_settings');
  const s = all.find(d => d.id === 'main');
  return Object.assign({}, DEFAULT_SETTINGS, s || {}, { counters: Object.assign({}, DEFAULT_SETTINGS.counters, (s || {}).counters || {}) });
}
async function saveSettings(s) { return put('ak_settings', s); }
async function nextNumber(kind, prefix) {
  const s = await getSettings();
  s.counters[kind] = (s.counters[kind] || 0) + 1;
  await saveSettings(s);
  return prefix + '-' + new Date().getFullYear() + '-' + String(s.counters[kind]).padStart(5, '0');
}
function publicSettings(s) {
  const { adminPasswordHash, counters, ...rest } = s;
  return Object.assign(rest, { setupDone: !!adminPasswordHash });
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
  await put('ak_repair_updates', { id: uid('upd_'), repairId, status, note: clean(note, 300), at: nowISO() });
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
  ['PAN Card (Naya / Sudhar)', 'PAN sambandhit sahayata aur online aavedan'],
  ['Online Form / Sarkari Aavedan', 'Naukri, yojana aur pariksha ke online form'],
  ['Bijli Bill Bhugtan', 'Bijli bill jama karne me sahayata'],
  ['Rail / Bus Ticket Booking', 'Online ticket booking sahayata'],
  ['Aadhaar Print / PVC Card', 'Aadhaar download aur PVC card print sahayata'],
  ['Photo Print / Photocopy', 'Passport photo, print aur photocopy'],
  ['Banking / Paisa Nikalna (AEPS)', 'Adhikrit seva uplabdh hone par hi'],
  ['Voter ID / Ration Card Sahayata', 'Online aavedan aur sudhar sahayata']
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
    for (const [name, desc] of DEMO_SERVICES) {
      await put('ak_janseva_services', { id: uid('svc_'), name, description: desc, govtFee: 0, serviceCharge: 0, active: true, demo: true, createdAt: nowISO() });
    }
  }
}
async function clearDemo() {
  for (const t of TABLES) {
    const all = await getAll(t);
    for (const d of all) if (d.demo) await remove(t, d.id);
  }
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
    const isAdmin = verifyToken(req.headers['x-admin-token'] || body.token);
    const needAdmin = () => { if (!isAdmin) { send(401, { ok: false, error: 'Admin login chahiye' }); return true; } return false; };

    // ----- public -----
    if (action === 'publicData') {
      const [s, products, services] = await Promise.all([getSettings(), getAll('ak_products'), getAll('ak_janseva_services')]);
      return send(200, { ok: true, settings: publicSettings(s),
        products: products.filter(p => p.active !== false),
        services: services.filter(x => x.active !== false) });
    }
    if (action === 'bookRepair') {
      const name = clean(body.name, 80), mobile = clean(body.mobile, 15);
      if (!name || mobile.replace(/\D/g, '').length < 10) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (rateLimited('book:' + mobile)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const repairId = await nextNumber('repair', 'REP');
      const r = { id: uid('rep_'), repairId, name, mobile, brand: clean(body.brand, 40), model: clean(body.model, 60),
        problemType: clean(body.problemType, 60), problem: clean(body.problem, 500),
        mode: body.mode === 'pickup' ? 'Home Pickup' : 'Shop par jama', preferredDate: clean(body.preferredDate, 20),
        status: 'Received', technician: '', estimate: 0, partsCost: 0, labour: 0, advance: 0, paid: 0,
        partsUsed: '', warrantyDays: 0, condition: '', source: 'Website', demo: false, createdAt: nowISO(), updatedAt: nowISO() };
      await put('ak_repairs', r);
      await addRepairUpdate(r.id, 'Received', 'Website se booking mili');
      await upsertCustomer(name, mobile);
      return send(200, { ok: true, repairId, message: 'Booking ho gayi. Apna Repair ID note kar lein.' });
    }
    if (action === 'trackRepair') {
      const repairId = clean(body.repairId, 30).toUpperCase(), mobile = clean(body.mobile, 15).replace(/\D/g, '').slice(-10);
      if (rateLimited('track:' + repairId)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const repairs = await getAll('ak_repairs');
      const r = repairs.find(x => String(x.repairId).toUpperCase() === repairId && String(x.mobile).replace(/\D/g, '').slice(-10) === mobile);
      if (!r) return send(404, { ok: false, error: 'Repair ID ya mobile number galat hai' });
      const updates = (await getAll('ak_repair_updates')).filter(u => u.repairId === r.id);
      const total = num(r.partsCost) + num(r.labour) || num(r.estimate);
      return send(200, { ok: true, repair: { repairId: r.repairId, brand: r.brand, model: r.model, problemType: r.problemType,
        status: r.status, estimate: r.estimate, total, advance: r.advance, paid: r.paid,
        balance: Math.max(0, total - num(r.advance) - num(r.paid)), createdAt: r.createdAt }, updates, statuses: REPAIR_STATUSES });
    }
    if (action === 'jansevaEnquiry') {
      const name = clean(body.name, 80), mobile = clean(body.mobile, 15);
      if (!name || mobile.replace(/\D/g, '').length < 10) return send(400, { ok: false, error: 'Naam aur sahi mobile number zaroori hai' });
      if (rateLimited('jan:' + mobile)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const appId = await nextNumber('application', 'JAN');
      const a = { id: uid('app_'), appId, name, mobile, service: clean(body.service, 120), note: clean(body.note, 500),
        status: 'Enquiry', govtFee: 0, serviceCharge: 0, received: 0, source: 'Website', demo: false, createdAt: nowISO(), updatedAt: nowISO() };
      await put('ak_applications', a);
      await upsertCustomer(name, mobile);
      return send(200, { ok: true, appId, message: 'Enquiry mil gayi. Dukaan se sampark kiya jayega.' });
    }
    if (action === 'placeOrder') {
      const name = clean(body.name, 80), mobile = clean(body.mobile, 15);
      const items = Array.isArray(body.items) ? body.items.slice(0, 30) : [];
      if (!name || mobile.replace(/\D/g, '').length < 10 || !items.length) return send(400, { ok: false, error: 'Naam, mobile aur kam se kam ek product zaroori hai' });
      if (rateLimited('ord:' + mobile)) return send(429, { ok: false, error: 'Bahut zyada try — thodi der baad karein' });
      const products = await getAll('ak_products');
      const lines = []; let total = 0;
      for (const it of items) {
        const p = products.find(x => x.id === it.id && x.active !== false);
        if (!p) continue;
        const qty = Math.max(1, Math.min(20, parseInt(it.qty) || 1));
        lines.push({ id: p.id, name: p.name, price: num(p.price), qty });
        total += num(p.price) * qty;
      }
      if (!lines.length) return send(400, { ok: false, error: 'Product nahi mila' });
      const orderId = await nextNumber('order', 'ORD');
      const o = { id: uid('ord_'), orderId, name, mobile, items: lines, total, status: 'New Order',
        paymentStatus: 'Payment Baki (dukaan par confirm hoga)', note: clean(body.note, 300), demo: false, createdAt: nowISO(), updatedAt: nowISO() };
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
      const s = await getSettings();
      if (s.adminPasswordHash) return send(400, { ok: false, error: 'Admin pehle se set hai. Login karein.' });
      const code = clean(body.setupCode, 30);
      if (process.env.SETUP_CODE && code !== process.env.SETUP_CODE) return send(401, { ok: false, error: 'Setup code galat hai' });
      const pw = String(body.password || '');
      if (pw.length < 6) return send(400, { ok: false, error: 'Password kam se kam 6 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(pw);
      await saveSettings(s);
      await seedDemo();
      return send(200, { ok: true, token: signToken(), message: 'Admin set ho gaya. Demo data dala hai, Settings se hata sakte hain.' });
    }
    if (action === 'login') {
      if (rateLimited('login')) return send(429, { ok: false, error: 'Bahut zyada try — 10 minute baad karein' });
      const s = await getSettings();
      if (!s.adminPasswordHash) return send(400, { ok: false, error: 'Pehle admin setup karein' });
      if (!verifyPw(String(body.password || ''), s.adminPasswordHash)) return send(401, { ok: false, error: 'Password galat hai' });
      return send(200, { ok: true, token: signToken() });
    }

    // ----- admin -----
    if (action === 'adminData') {
      if (needAdmin()) return;
      const [s, products, repairs, updates, customers, invoices, services, applications, expenses, orders] = await Promise.all([
        getSettings(), getAll('ak_products'), getAll('ak_repairs'), getAll('ak_repair_updates'), getAll('ak_customers'),
        getAll('ak_invoices'), getAll('ak_janseva_services'), getAll('ak_applications'), getAll('ak_expenses'), getAll('ak_orders')]);
      return send(200, { ok: true, settings: publicSettings(s), products, repairs, updates, customers, invoices, services, applications, expenses, orders, statuses: REPAIR_STATUSES, today: todayIST() });
    }
    if (action === 'saveSettings') {
      if (needAdmin()) return;
      const s = await getSettings();
      for (const k of ['shopName','tagline','phone','whatsapp','address','timing','upiId']) {
        if (body[k] !== undefined) s[k] = clean(body[k], 300);
      }
      await saveSettings(s);
      return send(200, { ok: true, settings: publicSettings(s) });
    }
    if (action === 'changePassword') {
      if (needAdmin()) return;
      const s = await getSettings();
      if (!verifyPw(String(body.oldPassword || ''), s.adminPasswordHash)) return send(401, { ok: false, error: 'Purana password galat hai' });
      if (String(body.newPassword || '').length < 6) return send(400, { ok: false, error: 'Naya password kam se kam 6 akshar ka rakhein' });
      s.adminPasswordHash = hashPw(String(body.newPassword));
      await saveSettings(s);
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
        image: clean(p.image, 500), active: p.active !== false, demo: !!p.demo, createdAt: p.createdAt || nowISO() };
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
        status: REPAIR_STATUSES.includes(r.status) ? r.status : (doc.status || 'Received'),
        technician: clean(r.technician, 60), estimate: num(r.estimate), partsCost: num(r.partsCost), labour: num(r.labour),
        advance: num(r.advance), paid: num(r.paid), partsUsed: clean(r.partsUsed, 300),
        warrantyDays: Math.max(0, parseInt(r.warrantyDays) || 0), condition: clean(r.condition, 300),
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
      const items = Array.isArray(body.items) ? body.items.slice(0, 50) : [];
      if (!items.length) return send(400, { ok: false, error: 'Bill me kam se kam ek item jodein' });
      const products = await getAll('ak_products');
      const lines = []; let subtotal = 0;
      for (const it of items) {
        const qty = Math.max(1, parseInt(it.qty) || 1);
        let line;
        if (it.productId) {
          const p = products.find(x => x.id === it.productId);
          if (!p) continue;
          if ((parseInt(p.stock) || 0) < qty) return send(400, { ok: false, error: p.name + ' ka stock kam hai (' + p.stock + ' bacha hai)' });
          line = { productId: p.id, name: p.name, price: num(it.price != null ? it.price : p.price), qty };
        } else {
          line = { productId: '', name: clean(it.name, 120), price: num(it.price), qty };
          if (!line.name) continue;
        }
        line.amount = line.price * qty;
        subtotal += line.amount;
        lines.push(line);
      }
      if (!lines.length) return send(400, { ok: false, error: 'Sahi item jodein' });
      const discount = Math.min(subtotal, Math.max(0, num(body.discount)));
      const total = subtotal - discount;
      const paid = Math.max(0, num(body.paid));
      const invoiceNo = await nextNumber('invoice', 'INV');
      const inv = { id: uid('inv_'), invoiceNo, name: clean(body.name, 80) || 'Walk-in Customer', mobile: clean(body.mobile, 15),
        items: lines, subtotal, discount, total, paid, due: Math.max(0, total - paid),
        paymentMode: clean(body.paymentMode, 20) || 'Cash', type: clean(body.type, 30) || 'Sale',
        note: clean(body.note, 300), demo: false, date: todayIST(), createdAt: nowISO() };
      // stock ghatao (sirf product wale item)
      for (const line of lines) {
        if (!line.productId) continue;
        const p = products.find(x => x.id === line.productId);
        p.stock = Math.max(0, (parseInt(p.stock) || 0) - line.qty);
        await put('ak_products', p);
      }
      await put('ak_invoices', inv);
      if (inv.mobile) await upsertCustomer(inv.name, inv.mobile);
      return send(200, { ok: true, invoice: inv });
    }
    if (action === 'payInvoiceDue') {
      if (needAdmin()) return;
      const all = await getAll('ak_invoices');
      const inv = all.find(x => x.id === body.id);
      if (!inv) return send(404, { ok: false, error: 'Bill nahi mila' });
      inv.paid = num(inv.paid) + Math.max(0, num(body.amount));
      inv.due = Math.max(0, num(inv.total) - inv.paid);
      await put('ak_invoices', inv);
      return send(200, { ok: true, invoice: inv });
    }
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
        govtFee: num(s.govtFee), serviceCharge: num(s.serviceCharge), active: s.active !== false, demo: !!s.demo, createdAt: s.createdAt || nowISO() };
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
        govtFee: num(a.govtFee), serviceCharge: num(a.serviceCharge), received: num(a.received), updatedAt: nowISO() });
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
        amount: num(e.amount), date: clean(e.date, 10) || todayIST(), note: clean(e.note, 300), createdAt: e.createdAt || nowISO() };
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
