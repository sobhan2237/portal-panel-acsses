'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('os');
const path = require('path');
const fs = require('fs');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'portal-'));
process.env.PORTAL_DB = path.join(tmp, 'test.db');

const { createApp } = require('../src/app');
const db = require('../src/db');
const { g2j, jdate, parseCsv } = require('../src/util');

const { Client } = require('./support/client');

let server, base;
test.before(async () => {
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.close(); db.close(); });

const lvId = (n) => db.prepare('SELECT id FROM access_levels WHERE name=?').get(n).id;
const resId = (n) => db.prepare('SELECT id FROM resources WHERE name LIKE ?').get(n + '%').id;
const roleId = (k) => db.prepare('SELECT id FROM roles WHERE key=?').get(k).id;
const cred = (t) => ({ user: /<code id="cu">([^<]+)</.exec(t)[1], pw: /<code id="cp">([^<]+)</.exec(t)[1] });

test('ابزارها: تاریخ شمسی و CSV', () => {
  assert.deepEqual(g2j(2026, 11, 7), [1405, 8, 16]);
  assert.deepEqual(g2j(2025, 3, 21), [1404, 1, 1]);
  assert.equal(jdate('2026-11-07 16:28:00'), '1405/08/16 16:28');
  assert.deepEqual(parseCsv('a,b\n"x,1","y""z"\n'), [['a', 'b'], ['x,1', 'y"z']]);
});

test('جریان کامل سامانه', async (t) => {
  const admin = new Client(base);

  await t.test('بدون لاگین و بدون توکن', async () => {
    assert.equal((await admin.raw('/admin')).status, 302);
    const r = await admin.raw('/login', { method: 'POST', form: { username: 'admin', password: 'admin' } });
    assert.equal(r.status, 200);                       // پیام دوستانه، نه صفحهٔ خطا
    assert.match(await r.text(), /منقضی شده/);
    assert.equal(admin.jar.sid, undefined);            // نشستی ساخته نشده
  });

  await t.test('ادمین پیش‌فرض admin/admin و تغییر اجباری', async () => {
    assert.match((await admin.login('admin', 'wrong')).text, /اشتباه/);
    const r = await admin.login('admin', 'admin');
    assert.match(r.text, /رمز موقت/);
    const blocked = await admin.raw('/admin');
    assert.equal(blocked.status, 302);
    assert.equal(blocked.headers.get('location'), '/account');
    assert.match((await admin.post('/account', { current: 'admin', username: 'admin', new: 'short', repeat: 'short' })).text, /حداقل ۱۰/);
    assert.match((await admin.post('/account', { current: 'admin', username: 'admin', new: 'admin', repeat: 'admin' })).text, /متفاوت|حداقل/);
    // ادمین هم نام کاربری و هم رمز را عوض می‌کند
    const ok = await admin.post('/account', { current: 'admin', username: 'sobhan', new: 'NewAdmin#2026x', repeat: 'NewAdmin#2026x' });
    assert.match(ok.text, /داشبورد مدیریت/);
    assert.match((await new Client(base).login('admin', 'admin')).text, /اشتباه/);
    assert.match((await new Client(base).login('sobhan', 'NewAdmin#2026x')).text, /داشبورد مدیریت/);
  });

  let emp1, emp1Url;
  await t.test('ثبت کارمند و ساخت حساب', async () => {
    const r = await admin.post('/admin/employees/new', { personnel_code: '1001', full_name: 'علی رضایی', department: 'IT' });
    assert.match(r.text, /علی رضایی/);
    emp1 = db.prepare("SELECT id FROM employees WHERE personnel_code='1001'").get().id;
    emp1Url = `/admin/employees/${emp1}`;
    assert.match((await admin.post('/admin/employees/new', { personnel_code: '1001', full_name: 'x' })).text, /قبلاً ثبت/);
    const c = await admin.post(`${emp1Url}/account`, { action: 'create', username: 'ali' }, { page: emp1Url });
    const { pw } = cred(c.text);
    assert.ok(pw.length >= 14);
    t.aliTemp = pw;
  });

  await t.test('سطوح دسترسی جدا از نقش‌ها: سطح و منبع جدید', async () => {
    await admin.post('/admin/levels', { name: 'ویژه', rank: '6', description: 'x' });
    const vip = lvId('ویژه');
    const r = await admin.post('/admin/resources', { name: 'پایگاه داده', category: 'زیرساخت', [`lv_${vip}`]: 'on', [`lv_${lvId('مشاهده')}`]: 'on' });
    assert.match(r.text, /پایگاه داده/);
    const rid = resId('پایگاه داده');
    assert.equal(db.prepare('SELECT COUNT(*) c FROM resource_levels WHERE resource_id=?').get(rid).c, 2);
    assert.match((await admin.post('/admin/resources', { name: 'بدون سطح' })).text, /حداقل یک سطح/);
  });

  await t.test('فرم دسترسی دستی', async () => {
    const vpn = resId('VPN');
    await admin.post(`${emp1Url}/access`, { [`level_${vpn}`]: String(lvId('مدیر')) }, { page: emp1Url });
    const g = () => db.prepare('SELECT level_id FROM grants WHERE employee_id=? AND resource_id=? AND revoked_at IS NULL').get(emp1, vpn);
    assert.equal(g().level_id, lvId('مدیر'));
    // سطحی که VPN پشتیبانی نمی‌کند نادیده گرفته می‌شود
    await admin.post(`${emp1Url}/access`, { [`level_${vpn}`]: String(lvId('مشاهده')) }, { page: emp1Url });
    assert.equal(g().level_id, lvId('مدیر'));
  });

  let officer;
  await t.test('نقش کارشناس امنیت: مجوزهای جدا', async () => {
    const c = await admin.post('/admin/users', { username: 'officer', full_name: 'کارشناس', role_id: String(roleId('security')), password: 'Officer#12345' }, { page: '/admin/users' });
    assert.match(c.text, /officer/);
    officer = new Client(base);
    await officer.login('officer', 'Officer#12345');
    await officer.post('/account', { current: 'Officer#12345', username: 'officer', new: 'Officer#67890', repeat: 'Officer#67890' });
    assert.equal((await officer.get('/admin/employees')).status, 200);
    assert.equal((await officer.get('/admin/audit')).status, 200);
    for (const p of ['/admin/users', '/admin/roles', '/admin/levels', '/admin/resources', '/admin/export.csv']) {
      assert.equal((await officer.get(p)).status, 403, p);
    }
    // ارتقای دسترسی: ویرایش کاربر/نقش با توکن معتبر هم ممکن نیست
    const r = await officer.post('/admin/users/1', { username: 'officer', role_id: String(roleId('admin')), active: 'on' }, { noFollow: true });
    assert.equal(r.status, 403);
    assert.equal(db.prepare("SELECT r.key k FROM users u JOIN roles r ON r.id=u.role_id WHERE u.username='officer'").get().k, 'security');
  });

  let ali, ticketId;
  await t.test('کارمند: لاگین، تیکت و محدودیت‌ها', async () => {
    ali = new Client(base);
    await ali.login('ali', t.aliTemp);
    await ali.post('/account', { current: t.aliTemp, new: 'AliSecret2026', repeat: 'AliSecret2026' });
    assert.match((await ali.get('/me')).text, /مدیر/);
    assert.equal((await ali.get('/admin')).status, 403);
    assert.equal((await ali.get('/admin/employees')).status, 403);

    const fs_ = resId('سرور فایل'), vpn = resId('VPN');
    const nt = (resource, level, justification = 'برای پروژه جدید نیاز دارم') =>
      ali.post('/tickets/new', { resource_id: String(resource), level_id: String(level), justification }, { page: '/tickets/new' });
    assert.match((await nt(vpn, lvId('مشاهده'))).text, /معتبر نیست/);              // سطح نامعتبر برای منبع
    assert.match((await nt(vpn, lvId('کاربر'))).text, /از قبل/);                    // پایین‌تر از سطح فعلی
    assert.match((await nt(fs_, lvId('ویرایش'), 'کوتاه')).text, /حداقل در ۱۰/);
    const ok = await nt(fs_, lvId('ویرایش'));
    assert.match(ok.text, /در انتظار بررسی/);
    ticketId = db.prepare('SELECT id FROM tickets').get().id;
    assert.match((await nt(fs_, lvId('مدیر'))).text, /تیکت باز/);
    const r = await ali.post(`/admin/tickets/${ticketId}/decide`, { action: 'approve' }, { page: '/me', noFollow: true });
    assert.equal(r.status, 403);
  });

  await t.test('کارشناس امنیت تیکت را تأیید می‌کند', async () => {
    await officer.post(`/admin/tickets/${ticketId}/decide`, { action: 'approve', level_id: String(lvId('ویرایش')), comment: 'ok' }, { page: `/tickets/${ticketId}` });
    assert.equal(db.prepare('SELECT status FROM tickets WHERE id=?').get(ticketId).status, 'approved');
    const g = db.prepare('SELECT level_id FROM grants WHERE employee_id=? AND resource_id=? AND revoked_at IS NULL').get(emp1, resId('سرور فایل'));
    assert.equal(g.level_id, lvId('ویرایش'));
    assert.match((await ali.get('/me')).text, /ویرایش/);
  });

  await t.test('کارمند دیگر تیکت را نمی‌بیند', async () => {
    await admin.post('/admin/employees/new', { personnel_code: '1002', full_name: '=1+1' });
    const e2 = db.prepare("SELECT id FROM employees WHERE personnel_code='1002'").get().id;
    const c = await admin.post(`/admin/employees/${e2}/account`, { action: 'create', username: 'maryam', password: 'Maryam12345' }, { page: `/admin/employees/${e2}` });
    assert.match(c.text, /maryam/);
    const m = new Client(base);
    await m.login('maryam', 'Maryam12345');
    await m.post('/account', { current: 'Maryam12345', new: 'Maryam67890x', repeat: 'Maryam67890x' });
    assert.equal((await m.get(`/tickets/${ticketId}`)).status, 404);
  });

  await t.test('تغییر مجوز نقش فوراً اعمال می‌شود', async () => {
    const sec = roleId('security');
    const keep = ['dashboard.view', 'employees.view', 'tickets.view'];
    await admin.post(`/admin/roles/${sec}`, { name: 'کارشناس امنیت', description: '', perm: keep }, { page: `/admin/roles/${sec}` });
    assert.equal((await officer.get('/admin/employees/new')).status, 403);
    const r = await officer.post(`/admin/tickets/${ticketId}/decide`, { action: 'reject', comment: 'x' }, { page: '/account', noFollow: true });
    assert.equal(r.status, 403);
    // مجوزهای مخصوص ادمین از طریق فرم به نقش دیگری داده نمی‌شود
    await admin.post(`/admin/roles/${sec}`, { name: 'کارشناس امنیت', perm: [...keep, 'users.manage', 'roles.manage'] }, { page: `/admin/roles/${sec}` });
    assert.equal((await officer.get('/admin/users')).status, 403);
    // نقش سیستمی ویرایش‌شدنی نیست
    await admin.post(`/admin/roles/${roleId('admin')}`, { name: 'x', perm: [] }, { page: '/admin/roles' });
    assert.equal(db.prepare("SELECT name FROM roles WHERE key='admin'").get().name, 'مدیر سامانه');
  });

  await t.test('محافظ آخرین ادمین و خودمدیریتی', async () => {
    const me = db.prepare("SELECT id FROM users WHERE username='sobhan'").get().id;
    await admin.post(`/admin/users/${me}`, { username: 'sobhan', role_id: String(roleId('security')), active: 'on' }, { page: `/admin/users/${me}` });
    assert.equal(db.prepare('SELECT role_id FROM users WHERE id=?').get(me).role_id, roleId('admin'));
    await admin.post(`/admin/users/${me}`, { username: 'sobhan', role_id: String(roleId('admin')) }, { page: `/admin/users/${me}` });
    assert.equal(db.prepare('SELECT active FROM users WHERE id=?').get(me).active, 1);
    // اضافه‌کردن ادمین دوم و ریست رمز
    const c = await admin.post('/admin/users', { username: 'admin2', role_id: String(roleId('admin')) }, { page: '/admin/users' });
    assert.ok(cred(c.text).pw);
  });

  await t.test('خروجی CSV و محافظت CSV-injection', async () => {
    const e2 = db.prepare("SELECT id FROM employees WHERE personnel_code='1002'").get().id;
    await admin.post(`/admin/employees/${e2}/access`, { [`level_${resId('VPN')}`]: String(lvId('کاربر')) }, { page: `/admin/employees/${e2}` });
    const csv = (await admin.get('/admin/export.csv')).text;
    assert.match(csv, /سرور فایل/);
    assert.match(csv, /'=1\+1/);
  });

  await t.test('خروج کارمند: دسترسی‌ها لغو و نشست باطل', async () => {
    await admin.post(`${emp1Url}/status`, { action: 'offboard' }, { page: emp1Url });
    assert.equal(db.prepare('SELECT COUNT(*) c FROM grants WHERE employee_id=? AND revoked_at IS NULL').get(emp1).c, 0);
    assert.equal((await ali.raw('/me')).status, 302);
    assert.match((await new Client(base).login('ali', 'AliSecret2026')).text, /اشتباه/);
  });

  await t.test('بررسی Origin: null مجاز، بیگانه ممنوع', async () => {
    const c = new Client(base);
    const post = async (origin) => {
      const _lt = await c.token('/login');
      const r = await c.raw('/login', { method: 'POST', form: { username: 'x', password: 'y', _lt }, headers: { origin } });
      return r.status;
    };
    assert.equal(await post('null'), 200);              // مرورگر با no-referrer: Origin: null
    assert.equal(await post(base), 200);                // همان مبدأ
    assert.equal(await post('http://evil.example'), 403);
    assert.equal((await c.get('/login')).headers.get('referrer-policy'), 'same-origin');
  });

  await t.test('CSRF، قفل حساب و هدرها', async () => {
    const r = await admin.raw('/logout', { method: 'POST', form: {} });
    assert.equal(r.status, 403);
    assert.equal((await admin.get('/admin')).status, 200);
    const c = new Client(base);
    for (let i = 0; i < 5; i++) await c.login('officer', 'bad-password-1');
    assert.match((await c.login('officer', 'Officer#67890')).text, /قفل/);
    const h = (await admin.get('/admin')).headers;
    assert.match(h.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(h.get('cache-control'), 'no-store');
    assert.equal(h.get('x-powered-by'), null);
  });

  await t.test('گزارش رویدادها ثبت شده است', async () => {
    assert.ok(db.prepare('SELECT COUNT(*) c FROM audit').get().c > 15);
    assert.match((await admin.get('/admin/audit')).text, /ticket_approved/);
  });
});
