'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('os');
const path = require('path');
const fs = require('fs');

process.env.PORTAL_DB = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'portal-u-')), 'test.db');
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

const roleId = (k) => db.prepare('SELECT id FROM roles WHERE key=?').get(k).id;
const userRow = (u) => db.prepare('SELECT * FROM users WHERE username=?').get(u);
const cred = (t) => ({ user: /<code id="cu">([^<]+)</.exec(t)[1], pw: /<code id="cp">([^<]+)</.exec(t)[1] });

async function firstLogin(user, temp, newPw) {
  const c = new Client(base);
  await c.login(user, temp);
  await c.post('/account', { current: temp, username: user, new: newPw, repeat: newPw });
  return c;
}

test('مدیریت کامل کاربران، خزش صفحات و رگرسیون باگ‌ها', async (t) => {
  const admin = await firstLogin('admin', 'admin', 'NewAdmin#2026x');

  await t.test('نقش کارمند + ثبت کارمند جدید همراه حساب', async () => {
    const r = await admin.post('/admin/users', { username: 'sara', role_id: String(roleId('employee')), password: 'Sara#12345a',
      new_code: 'S1', new_name: 'سارا احمدی', new_dept: 'مالی', new_title: 'حسابدار' }, { page: '/admin/users' });
    assert.equal(cred(r.text).pw, 'Sara#12345a');
    const u = userRow('sara');
    const e = db.prepare('SELECT * FROM employees WHERE id=?').get(u.employee_id);
    assert.equal(e.personnel_code, 'S1');
    assert.equal(e.department, 'مالی');
    assert.equal(u.full_name, 'سارا احمدی');
    const sara = await firstLogin('sara', 'Sara#12345a', 'SaraNew#2026');
    assert.match((await sara.get('/me')).text, /سارا احمدی/);
    // نقش کارمند به صفحات مدیریتی دسترسی ندارد
    for (const p of ['/admin', '/admin/employees', '/admin/users', '/admin/roles', '/admin/audit', '/admin/levels', '/admin/export.csv']) {
      assert.equal((await sara.get(p)).status, 403, p);
    }
  });

  await t.test('اعتبارسنجی ساخت کاربر و حفظ مقادیر فرم', async () => {
    const emp = String(roleId('employee'));
    let r = await admin.post('/admin/users', { username: 'nobody', role_id: emp }, { page: '/admin/users' });
    assert.match(r.text, /باید یک کارمند موجود/);
    assert.equal(userRow('nobody'), undefined);
    r = await admin.post('/admin/users', { username: 'sara', role_id: emp, full_name: 'نام تستی', new_code: 'Z', new_name: 'z' }, { page: '/admin/users' });
    assert.match(r.text, /قبلاً استفاده/);
    assert.match(r.text, /نام تستی/);                         // مقادیر فرم حفظ شده
    r = await admin.post('/admin/users', { username: 'weak1', role_id: emp, password: 'abc', new_code: 'W', new_name: 'w' }, { page: '/admin/users' });
    assert.match(r.text, /حداقل ۱۰/);
    r = await admin.post('/admin/users', { username: 'bad name!', role_id: emp, new_code: 'W', new_name: 'w' }, { page: '/admin/users' });
    assert.match(r.text, /نام کاربری باید/);
    r = await admin.post('/admin/users', { username: 'dupcode', role_id: emp, new_code: 'S1', new_name: 'x' }, { page: '/admin/users' });
    assert.match(r.text, /کد پرسنلی قبلاً/);
    r = await admin.post('/admin/users', { username: 'halfnew', role_id: emp, new_code: 'H' }, { page: '/admin/users' });
    assert.match(r.text, /هر دو لازم/);
  });

  await t.test('اتصال به کارمند موجود', async () => {
    await admin.post('/admin/employees/new', { personnel_code: 'E2', full_name: 'رضا کریمی' });
    const e2 = db.prepare("SELECT id FROM employees WHERE personnel_code='E2'").get().id;
    const emp = String(roleId('employee'));
    await admin.post('/admin/users', { username: 'reza', role_id: emp, employee_id: String(e2) }, { page: '/admin/users' });
    assert.equal(userRow('reza').employee_id, e2);
    const r = await admin.post('/admin/users', { username: 'reza2', role_id: emp, employee_id: String(e2) }, { page: '/admin/users' });
    assert.match(r.text, /از قبل حساب دارد/);
  });

  let audPw;
  await t.test('کاربر مدیریتی بدون کارمند با نقش ناظر و نقش مدیر', async () => {
    const r = await admin.post('/admin/users', { username: 'aud', full_name: 'ناظر', role_id: String(roleId('auditor')) }, { page: '/admin/users' });
    audPw = cred(r.text).pw;
    assert.equal(userRow('aud').employee_id, null);
    const aud = await firstLogin('aud', audPw, 'Auditor#2026x');
    audPw = 'Auditor#2026x';
    assert.equal((await aud.get('/admin/audit')).status, 200);
    assert.equal((await aud.get('/admin/export.csv')).status, 200);
    assert.equal((await aud.get('/admin/employees/new')).status, 403);
    assert.equal((await aud.get('/admin/users')).status, 403);
    assert.equal((await aud.get('/tickets/new')).status, 403);   // بدون پروفایل کارمند

    const b = await admin.post('/admin/users', { username: 'boss', role_id: String(roleId('admin')), password: 'Boss#2026abc' }, { page: '/admin/users' });
    assert.ok(cred(b.text).pw);
    const boss = await firstLogin('boss', 'Boss#2026abc', 'Boss#2026xyz');
    assert.equal((await boss.get('/admin/users')).status, 200);
    assert.equal((await boss.get('/admin/roles')).status, 200);
  });

  await t.test('ویرایش کاربر: نقش، اتصال به کارمند، رمز موقت، قفل‌گشایی', async () => {
    const aud = userRow('aud');
    await admin.post('/admin/employees/new', { personnel_code: 'E3', full_name: 'نگار' });
    const e3 = db.prepare("SELECT id FROM employees WHERE personnel_code='E3'").get().id;
    await admin.post(`/admin/users/${aud.id}`, { username: 'aud', full_name: 'ناظر', role_id: String(roleId('security')), employee_id: String(e3), active: 'on', must_change: 'on' }, { page: `/admin/users/${aud.id}` });
    const row = userRow('aud');
    assert.equal(row.role_id, roleId('security'));
    assert.equal(row.employee_id, e3);
    assert.equal(row.must_change, 1);
    // نقش «کارمند» بدون اتصال به کارمند ممکن نیست
    const sara = userRow('sara');
    let r = await admin.post(`/admin/users/${sara.id}`, { username: 'sara', role_id: String(roleId('employee')), active: 'on' }, { page: `/admin/users/${sara.id}` });
    assert.match(r.text, /فقط برای حساب‌های متصل/);
    assert.ok(userRow('sara').employee_id);
    // قفل‌شدن و باز کردن قفل
    db.prepare('UPDATE users SET must_change=0 WHERE username=?').run('aud');
    const c = new Client(base);
    for (let i = 0; i < 5; i++) await c.login('aud', 'wrong-password-1');
    assert.match((await c.login('aud', audPw)).text, /قفل/);
    r = await admin.get(`/admin/users/${aud.id}`);
    assert.match(r.text, /باز کردن قفل/);
    await admin.post(`/admin/users/${aud.id}`, { username: 'aud', role_id: String(roleId('security')), employee_id: String(e3), active: 'on', unlock: 'on' }, { page: `/admin/users/${aud.id}` });
    assert.doesNotMatch((await new Client(base).login('aud', audPw)).text, /قفل|اشتباه/);
  });

  await t.test('ریست رمز و حذف', async () => {
    const reza = userRow('reza');
    const r = await admin.post(`/admin/users/${reza.id}/reset`, {}, { page: `/admin/users/${reza.id}` });
    const { pw } = cred(r.text);
    assert.match((await new Client(base).login('reza', pw)).text, /رمز موقت/);
    assert.match((await admin.post(`/admin/users/${reza.id}/delete`, {}, { page: `/admin/users/${reza.id}` })).text, /صفحهٔ خود کارمند/);
    await admin.post('/admin/users', { username: 'temp1', role_id: String(roleId('auditor')) }, { page: '/admin/users' });
    const tmp = userRow('temp1');
    await admin.post(`/admin/users/${tmp.id}/delete`, {}, { page: `/admin/users/${tmp.id}` });
    assert.equal(userRow('temp1'), undefined);
  });

  await t.test('خزش: همهٔ صفحات ادمین بدون خطا رندر می‌شوند', async () => {
    const ids = {
      emp: db.prepare('SELECT id FROM employees LIMIT 1').get().id,
      user: userRow('aud').id,
      role: roleId('security'),
    };
    const pages = ['/', '/me', '/account', '/admin', '/admin/employees', '/admin/employees?q=سارا&status=active', '/admin/employees/new',
      '/admin/employees/sample.csv', `/admin/employees/${ids.emp}`, '/admin/tickets', '/admin/tickets?status=all', '/admin/resources',
      '/admin/levels', '/admin/users', `/admin/users/${ids.user}`, '/admin/roles', `/admin/roles/${ids.role}`, `/admin/roles/${roleId('admin')}`,
      `/admin/roles/${roleId('employee')}`, '/admin/audit', '/admin/audit?page=2', '/admin/export.csv'];
    for (const p of pages) {
      const r = await admin.get(p);
      assert.equal(r.status, 200, p);
      assert.doesNotMatch(r.text, /خطای داخلی|ReferenceError|TypeError|undefined/, p);
    }
    for (const p of ['/admin/employees/99999', '/admin/users/99999', '/admin/roles/99999', '/tickets/99999']) {
      assert.equal((await admin.get(p)).status, 404, p);
    }
  });

  await t.test('رگرسیون: سطح غیرفعال‌شده با ذخیرهٔ فرم، دسترسی را لغو نمی‌کند', async () => {
    const eid = db.prepare("SELECT id FROM employees WHERE personnel_code='E2'").get().id;
    const lv = (n) => db.prepare('SELECT id FROM access_levels WHERE name=?').get(n);
    const fsId = db.prepare("SELECT id FROM resources WHERE name='سرور فایل'").get().id;
    await admin.post(`/admin/employees/${eid}/access`, { [`level_${fsId}`]: String(lv('ویرایش').id) }, { page: `/admin/employees/${eid}` });
    // سطح «ویرایش» را غیرفعال می‌کنیم
    const l = lv('ویرایش');
    await admin.post(`/admin/levels/${l.id}`, { name: 'ویرایش', rank: '3' }, { page: '/admin/levels' }); // active ارسال نشد = غیرفعال
    assert.equal(db.prepare('SELECT active FROM access_levels WHERE id=?').get(l.id).active, 0);
    const page = (await admin.get(`/admin/employees/${eid}`)).text;
    assert.match(page, /ویرایش \(غیرفعال\)/);
    // فرم را با همان مقادیر فعلی ذخیره می‌کنیم
    await admin.post(`/admin/employees/${eid}/access`, { [`level_${fsId}`]: String(l.id) }, { page: `/admin/employees/${eid}` });
    assert.equal(db.prepare('SELECT COUNT(*) c FROM grants WHERE employee_id=? AND resource_id=? AND revoked_at IS NULL').get(eid, fsId).c, 1);
  });

  await t.test('رگرسیون: نقش فقط-تأییدکننده می‌تواند تیکت را باز و تأیید کند', async () => {
    await admin.post('/admin/roles', { name: 'فقط تأیید', perm: ['tickets.decide'] }, { page: '/admin/roles' });
    const rid = db.prepare("SELECT id FROM roles WHERE name='فقط تأیید'").get().id;
    const c = await admin.post('/admin/users', { username: 'decider', role_id: String(rid), password: 'Decider#2026a' }, { page: '/admin/users' });
    assert.ok(cred(c.text).pw);
    const decider = await firstLogin('decider', 'Decider#2026a', 'Decider#2026b');
    // کارمند تیکت می‌زند
    const sara = new Client(base);
    await sara.login('sara', 'SaraNew#2026');
    const vpn = db.prepare("SELECT id FROM resources WHERE name LIKE 'VPN%'").get().id;
    const lvl = db.prepare("SELECT id FROM access_levels WHERE name='کاربر'").get().id;
    await sara.post('/tickets/new', { resource_id: String(vpn), level_id: String(lvl), justification: 'نیاز کاری فوری دارم' }, { page: '/tickets/new' });
    const tid = db.prepare('SELECT id FROM tickets ORDER BY id DESC').get().id;
    assert.equal((await decider.get(`/tickets/${tid}`)).status, 200);
    await decider.post(`/admin/tickets/${tid}/decide`, { action: 'approve', level_id: String(lvl) }, { page: `/tickets/${tid}` });
    assert.equal(db.prepare('SELECT status FROM tickets WHERE id=?').get(tid).status, 'approved');
  });

  await t.test('ورود گروهی CSV با جداکنندهٔ نقطه‌ویرگول (اکسل فارسی)', async () => {
    const r = await admin.post('/admin/employees/import', { csv: 'personnel_code;full_name;department\n9001;الف;IT\n9002;ب;مالی\n' }, { page: '/admin/employees' });
    assert.match(r.text, /2 کارمند اضافه شد/);
    assert.equal(db.prepare("SELECT department d FROM employees WHERE personnel_code='9002'").get().d, 'مالی');
  });
});
