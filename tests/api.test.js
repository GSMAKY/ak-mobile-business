// AK Mobile API integration tests — local file store only, asal data kabhi nahi chhuta.
// Chalayein: npm test
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

process.env.LOCAL_TEST = '1';
process.env.NODE_ENV = 'test';
process.env.LOCAL_FILE = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ak-test-')), 'db.json');
delete process.env.DATABASE_URL;

const handler = require('../api/index.js');

function call(body, opts = {}) {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify(body || {});
    const headers = Object.assign(
      { 'content-type': 'application/json', 'x-ak-admin': '1', host: 'localhost', origin: 'http://localhost' },
      opts.headers || {});
    if (opts.cookie) headers.cookie = opts.cookie;
    const req = {
      method: opts.method || 'POST',
      url: opts.url || '/api',
      headers,
      socket: { remoteAddress: opts.ip || '127.0.0.1' },
      async *[Symbol.asyncIterator]() { yield Buffer.from(payload); },
    };
    const res = {
      statusCode: 0, headers: {},
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      end(s) {
        let data = null;
        try { data = JSON.parse(s); } catch (e) { /* khaali */ }
        resolve({ status: this.statusCode, headers: this.headers, data });
      },
    };
    Promise.resolve(handler(req, res)).catch(reject);
  });
}

let cookie = '';
let productId = '';
let invoiceId = '';
let repairId = '';

test('setupStatus: pehle setup nahi hua', async () => {
  const r = await call({ action: 'setupStatus' });
  assert.equal(r.status, 200);
  assert.equal(r.data.setupDone, false);
});

test('bina login adminData 401', async () => {
  const r = await call({ action: 'adminData' });
  assert.equal(r.status, 401);
});

test('admin API par GET band (405)', async () => {
  const r = await call({}, { method: 'GET', url: '/api?action=adminData' });
  assert.equal(r.status, 405);
});

test('setupAdmin: cookie HttpOnly session mile', async () => {
  const r = await call({ action: 'setupAdmin', setupCode: '', password: 'test-password-123' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const sc = String(r.headers['set-cookie'] || '');
  assert.match(sc, /ak_admin_session=/);
  assert.match(sc, /HttpOnly/);
  assert.match(sc, /SameSite=Strict/);
  cookie = sc.split(';')[0];
});

test('galat password login 401', async () => {
  const r = await call({ action: 'login', password: 'galat-password' }, { ip: '10.0.0.9' });
  assert.equal(r.status, 401);
});

test('cookie se adminData khule, bina CSRF header band', async () => {
  const ok = await call({ action: 'adminData' }, { cookie });
  assert.equal(ok.status, 200);
  const noCsrf = await call({ action: 'adminData' }, { cookie, headers: { 'x-ak-admin': '' } });
  assert.ok([401, 403].includes(noCsrf.status));
});

test('product banao aur public me cost na dikhe', async () => {
  const r = await call({ action: 'saveProduct', product: { name: 'Test Charger', price: 500, mrp: 800, cost: 300, stock: 5, shop: 'shop2' } }, { cookie });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  productId = r.data.product.id;
  const pub = await call({ action: 'publicData' });
  const p = pub.data.products.find(x => x.id === productId);
  assert.ok(p, 'product public me dikhe');
  assert.equal(p.cost, undefined, 'cost price public me nahi');
});

test('repair booking + duplicate submission ek hi ID', async () => {
  const body = { action: 'bookRepair', name: 'Test Graahak', mobile: '9876543210', problem: 'Screen', consent: true, clientTxnId: 'test-txn-1' };
  const a = await call(body);
  assert.equal(a.status, 200, JSON.stringify(a.data));
  repairId = a.data.repairId;
  const b = await call(body);
  assert.equal(b.data.repairId, repairId, 'duplicate par wahi Repair ID');
});

test('tracking sahi mobile par, galat par band, internal field nahi', async () => {
  const ok = await call({ action: 'trackRepair', repairId, mobile: '9876543210' });
  assert.equal(ok.status, 200);
  assert.equal(ok.data.repair.partsCost, undefined);
  assert.equal(ok.data.repair.technician, undefined);
  const bad = await call({ action: 'trackRepair', repairId, mobile: '9000000000' });
  assert.ok([404, 429].includes(bad.status));
});

test('online order stock se zyada band (overselling nahi)', async () => {
  const r = await call({ action: 'placeOrder', name: 'Test', mobile: '9876543210', items: [{ id: productId, qty: 99 }] });
  assert.equal(r.status, 400);
});

test('bill bane, stock ghate, duplicate bill na bane', async () => {
  const body = { action: 'createInvoice', shop: 'shop2', name: 'Test Graahak', mobile: '9876543210',
    items: [{ productId, name: 'Test Charger', price: 500, qty: 2 }],
    payments: [{ mode: 'Cash', amount: 600 }], clientTxnId: 'bill-txn-1' };
  const a = await call(body, { cookie });
  assert.equal(a.status, 200, JSON.stringify(a.data));
  invoiceId = a.data.invoice.id;
  assert.equal(a.data.invoice.due, 400);
  const b = await call(body, { cookie });
  assert.equal(b.data.invoice.id, invoiceId, 'duplicate bill nahi');
  const admin = await call({ action: 'adminData' }, { cookie });
  const p = admin.data.products.find(x => x.id === productId);
  assert.equal(p.stock, 3, 'stock 5 se 3');
});

test('payment bakaya se zyada band, sahi payment idempotent', async () => {
  const zyada = await call({ action: 'payInvoiceDue', id: invoiceId, amount: 9999, mode: 'Cash' }, { cookie });
  assert.equal(zyada.status, 400);
  const body = { action: 'payInvoiceDue', id: invoiceId, amount: 400, mode: 'UPI', clientTxnId: 'pay-txn-1' };
  const a = await call(body, { cookie });
  assert.equal(a.status, 200, JSON.stringify(a.data));
  assert.equal(a.data.invoice.due, 0);
  const b = await call(body, { cookie });
  assert.equal(b.data.invoice.due, 0, 'dobara payment nahi kata');
  assert.equal(b.data.invoice.paid, a.data.invoice.paid);
});

test('galat payment method band', async () => {
  const r = await call({ action: 'payInvoiceDue', id: invoiceId, amount: 1, mode: 'Bitcoin' }, { cookie });
  assert.equal(r.status, 400);
});

test('bill cancel: stock wapas, Cancelled sthiti dikhe, dobara cancel/payment band', async () => {
  const bill = await call({ action: 'createInvoice', shop: 'shop2', name: 'Cancel Test', mobile: '9876543210',
    items: [{ productId, name: 'Test Charger', price: 500, qty: 1 }],
    payments: [{ mode: 'Cash', amount: 200 }], clientTxnId: 'bill-cancel-1' }, { cookie });
  assert.equal(bill.status, 200, JSON.stringify(bill.data));
  const cid = bill.data.invoice.id;
  let admin = await call({ action: 'adminData' }, { cookie });
  assert.equal(admin.data.products.find(x => x.id === productId).stock, 2, 'bill par stock 3 se 2');
  const cx = await call({ action: 'cancelInvoice', id: cid }, { cookie });
  assert.equal(cx.status, 200, JSON.stringify(cx.data));
  admin = await call({ action: 'adminData' }, { cookie });
  assert.equal(admin.data.products.find(x => x.id === productId).stock, 3, 'cancel par stock wapas 3');
  const inv = admin.data.invoices.find(x => x.id === cid);
  assert.ok(inv, 'cancelled bill admin list me dikhe');
  assert.equal(inv.status, 'Cancelled');
  const again = await call({ action: 'cancelInvoice', id: cid }, { cookie });
  assert.equal(again.status, 404, 'dobara cancel band (stock do baar wapas nahi)');
  admin = await call({ action: 'adminData' }, { cookie });
  assert.equal(admin.data.products.find(x => x.id === productId).stock, 3, 'stock phir bhi 3');
  const pay = await call({ action: 'payInvoiceDue', id: cid, amount: 100, mode: 'Cash' }, { cookie });
  assert.equal(pay.status, 400, 'cancelled bill par payment band');
});

test('backup bina password band, sahi password par mile, hash na jaye', async () => {
  const no = await call({ action: 'exportBackup' }, { cookie });
  assert.ok([400, 401, 403].includes(no.status));
  const ok = await call({ action: 'exportBackup', password: 'test-password-123' }, { cookie });
  assert.equal(ok.status, 200, JSON.stringify(ok.data).slice(0, 200));
  assert.ok(!JSON.stringify(ok.data).includes('adminPasswordHash'), 'password hash backup me nahi');
});

test('logout ke baad purani cookie band', async () => {
  await call({ action: 'logout' }, { cookie });
  const r = await call({ action: 'adminData' }, { cookie });
  assert.equal(r.status, 401);
});
