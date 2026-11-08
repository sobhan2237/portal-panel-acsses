'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('os');
const path = require('path');
const fs = require('fs');

process.env.PORTAL_DB = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'portal-l-')), 'test.db');
const { createApp } = require('../src/app');
const db = require('../src/db');
const { Client } = require('./support/client');

let server, base;
test.before(async () => {
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.close(); db.close(); });

test('ورود و تغییر رمز', async (t) => {
  await t.test('صفحهٔ تغییر اجباری فیلد «رمز فعلی» ندارد', async () => {
    const c = new Client(base);
    const r = await c.login('admin', 'admin');
    assert.match(r.text, /رمز موقت/);
    assert.doesNotMatch(r.text, /name="current"/);
  });

  await t.test('تغییر اجباری حتی با «رمز فعلی» اشتباه/پرشده توسط مرورگر موفق است', async () => {
    const c = new Client(base);
    await c.login('admin', 'admin');
    // شبیه‌سازی autofill: مقدار نادرست ارسال می‌شود، ولی نباید مانع شود
    const r = await c.post('/account', { current: 'some-old-saved-pw', username: 'admin', new: 'FirstPass#2026', repeat: 'FirstPass#2026' });
    assert.match(r.text, /داشبورد مدیریت/);
    assert.equal(db.prepare("SELECT must_change m FROM users WHERE username='admin'").get().m, 0);
    assert.match((await new Client(base).login('admin', 'admin')).text, /اشتباه/);
    assert.match((await new Client(base).login('admin', 'FirstPass#2026')).text, /داشبورد مدیریت/);
  });

  await t.test('رمز جدید ضعیف یا فارسی رد می‌شود و راهنمای کیبورد می‌دهد', async () => {
    db.prepare("UPDATE users SET must_change=1 WHERE username='admin'").run();
    const c = new Client(base);
    await c.login('admin', 'FirstPass#2026');
    let r = await c.post('/account', { username: 'admin', new: 'short', repeat: 'short' });
    assert.match(r.text, /حداقل ۱۰/);
    r = await c.post('/account', { username: 'admin', new: 'رمزعبورفارسی۱۲۳۴', repeat: 'رمزعبورفارسی۱۲۳۴' });
    assert.match(r.text, /کیبورد/);
    r = await c.post('/account', { username: 'admin', new: 'Abcdefghijkl', repeat: 'Abcdefghijkl' });
    assert.match(r.text, /حرف انگلیسی و عدد|عدد/);
    r = await c.post('/account', { username: 'admin', new: 'GoodPass#2026a', repeat: 'DifferentPass1' });
    assert.match(r.text, /مطابقت/);
    r = await c.post('/account', { username: 'admin', new: 'GoodPass#2026a', repeat: 'GoodPass#2026a' });
    assert.match(r.text, /داشبورد مدیریت/);
  });

  await t.test('تغییر داوطلبانه: رمز فعلی لازم است', async () => {
    const c = new Client(base);
    await c.login('admin', 'GoodPass#2026a');
    assert.match((await c.get('/account')).text, /name="current"/);
    let r = await c.post('/account', { current: 'wrong-password', username: 'admin', new: 'Another#Pass2026', repeat: 'Another#Pass2026' });
    assert.match(r.text, /رمز فعلی اشتباه/);
    r = await c.post('/account', { current: 'کیبورد فارسی', username: 'admin', new: 'Another#Pass2026', repeat: 'Another#Pass2026' });
    assert.match(r.text, /رمز فعلی اشتباه/);
    assert.match(r.text, /کیبورد/);
    r = await c.post('/account', { current: 'GoodPass#2026a', username: 'admin', new: 'Another#Pass2026', repeat: 'Another#Pass2026' });
    assert.match(r.text, /داشبورد مدیریت/);
    assert.match((await new Client(base).login('admin', 'Another#Pass2026')).text, /داشبورد مدیریت/);
  });

  await t.test('رمز ریست‌شده توسط ادمین: کاربر بدون پرسیدن رمز فعلی رمز جدید می‌گذارد', async () => {
    const admin = new Client(base);
    await admin.login('admin', 'Another#Pass2026');
    const r = await admin.post('/admin/users', { username: 'kian', role_id: String(db.prepare("SELECT id FROM roles WHERE key='auditor'").get().id), password: 'Temp#Pass2026' }, { page: '/admin/users' });
    assert.match(r.text, /kian/);
    const k = new Client(base);
    const l = await k.login('kian', 'Temp#Pass2026');
    assert.doesNotMatch(l.text, /name="current"/);
    const s = await k.post('/account', { username: 'kian', new: 'KianNew#2026', repeat: 'KianNew#2026' });
    assert.match(s.text, /گزارش رویدادها|داشبورد/);
  });

  await t.test('ورود: راهنمای کیبورد فارسی، حساسیت به حروف رمز و عدم حساسیت نام کاربری', async () => {
    let r = await new Client(base).login('admin', 'رمزفارسی');
    assert.match(r.text, /اشتباه/);
    assert.match(r.text, /کیبورد/);
    assert.match(r.text, /value="admin"/);          // نام کاربری بعد از خطا حفظ می‌شود
    r = await new Client(base).login('ADMIN', 'Another#Pass2026');
    assert.match(r.text, /داشبورد مدیریت/);
    r = await new Client(base).login('  admin  ', 'Another#Pass2026');
    assert.match(r.text, /داشبورد مدیریت/);
    r = await new Client(base).login('admin', 'another#pass2026');
    assert.match(r.text, /اشتباه/);
  });

  await t.test('چند تب: صفحهٔ ورود دوم، فرم تب اول را خراب نمی‌کند', async () => {
    const c = new Client(base);
    const tab1 = await c.token('/login');
    const tab2 = await c.token('/login');
    assert.equal(tab1, tab2);
    const r = await c.raw('/login', { method: 'POST', form: { username: 'admin', password: 'Another#Pass2026', _lt: tab1 } });
    assert.equal(r.status, 302);
  });

  await t.test('توکن نامعتبر: پیام دوستانه به‌جای صفحهٔ خطا', async () => {
    const c = new Client(base);
    await c.get('/login');
    const r = await c.raw('/login', { method: 'POST', form: { username: 'admin', password: 'x', _lt: 'bogus' } });
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.match(text, /منقضی شده یا مرورگر کوکی/);
    assert.match(text, /name="_lt"/);
  });
});
