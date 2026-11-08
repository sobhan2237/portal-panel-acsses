'use strict';
const express = require('express');
const db = require('../db');
const { clean, toInt, now, USERNAME_RE, passwordProblem, genPassword, parseCsv } = require('../util');
const { hashPassword } = require('../crypto');
const S = require('../security');
const A = require('../access');
const G = require('../guards');

const router = express.Router();

const empForm = (b = {}) => ({
  personnel_code: clean(b.personnel_code, 30), full_name: clean(b.full_name, 100),
  department: clean(b.department, 100), job_title: clean(b.job_title, 100),
  email: clean(b.email, 120), phone: clean(b.phone, 30), notes: clean(b.notes, 500),
});

function getEmp(req, res) {
  const e = db.prepare('SELECT * FROM employees WHERE id=?').get(toInt(req.params.id));
  if (!e) res.status(404).render('error', { code: 404, msg: 'کارمند پیدا نشد.' });
  return e;
}

router.get('/admin/employees', S.perm('employees.view'), (req, res) => {
  const q = clean(req.query.q, 60);
  const st = String(req.query.status || '');
  let sql = `SELECT e.*, u.username, u.active AS user_active,
             (SELECT COUNT(*) FROM grants g WHERE g.employee_id=e.id AND g.revoked_at IS NULL) AS grant_count
             FROM employees e LEFT JOIN users u ON u.employee_id=e.id WHERE 1=1`;
  const args = [];
  if (q) { sql += ' AND (e.full_name LIKE ? OR e.personnel_code LIKE ? OR e.department LIKE ?)'; args.push(`%${q}%`, `%${q}%`, `%${q}%`); }
  if (st === 'active' || st === 'inactive') { sql += ' AND e.status=?'; args.push(st); }
  sql += ' ORDER BY e.full_name';
  res.render('admin/employees', { rows: db.prepare(sql).all(...args), q, st });
});

router.get('/admin/employees/new', S.perm('employees.edit'), (req, res) => {
  res.render('admin/employee_new', { f: {}, error: null });
});

router.post('/admin/employees/new', S.perm('employees.edit'), (req, res) => {
  const f = empForm(req.body);
  const fail = (msg) => res.render('admin/employee_new', { f, error: msg });
  if (!f.personnel_code || !f.full_name) return fail('کد پرسنلی و نام کامل الزامی است.');
  if (db.prepare('SELECT 1 FROM employees WHERE personnel_code=?').get(f.personnel_code)) return fail('این کد پرسنلی قبلاً ثبت شده است.');
  const id = db.prepare(`INSERT INTO employees(personnel_code,full_name,department,job_title,email,phone,notes,created_at)
                         VALUES(@personnel_code,@full_name,@department,@job_title,@email,@phone,@notes,@ts)`)
    .run({ ...f, ts: now() }).lastInsertRowid;
  S.audit(req, 'employee_created', `${f.personnel_code} ${f.full_name}`);
  req.flash('ok', 'کارمند ثبت شد. اکنون می‌توانید سطح دسترسی و حساب کاربری او را تعریف کنید.');
  res.redirect(`/admin/employees/${id}`);
});

const SAMPLE_CSV = 'personnel_code,full_name,department,job_title,email,phone\n' +
  '1001,علی رضایی,فناوری اطلاعات,کارشناس شبکه,ali@example.com,09120000000\n';

router.get('/admin/employees/sample.csv', S.perm('employees.edit'), (req, res) => {
  res.set('Content-Type', 'text/csv; charset=utf-8')
     .set('Content-Disposition', 'attachment; filename=employees-sample.csv')
     .send('﻿' + SAMPLE_CSV);
});

router.post('/admin/employees/import', S.perm('employees.edit'), (req, res) => {
  const rows = parseCsv(String((req.body || {}).csv || '').slice(0, 1000000));
  const head = (rows[0] || []).map((h) => h.trim().toLowerCase());
  const idx = (n) => head.indexOf(n);
  if (rows.length < 2 || idx('personnel_code') < 0 || idx('full_name') < 0) {
    req.flash('bad', 'فایل نامعتبر است: سطر عنوان باید شامل personnel_code و full_name باشد.');
    return res.redirect('/admin/employees');
  }
  const get = (r, n) => (idx(n) >= 0 ? r[idx(n)] : '');
  let added = 0, skipped = 0;
  const ins = db.prepare(`INSERT INTO employees(personnel_code,full_name,department,job_title,email,phone,created_at)
                          VALUES(?,?,?,?,?,?,?)`);
  db.transaction(() => {
    for (const r of rows.slice(1, 2001)) {
      const code = clean(get(r, 'personnel_code'), 30), name = clean(get(r, 'full_name'), 100);
      if (!code || !name || db.prepare('SELECT 1 FROM employees WHERE personnel_code=?').get(code)) { skipped++; continue; }
      ins.run(code, name, clean(get(r, 'department'), 100), clean(get(r, 'job_title'), 100),
              clean(get(r, 'email'), 120), clean(get(r, 'phone'), 30), now());
      added++;
    }
  })();
  S.audit(req, 'employees_imported', `added=${added} skipped=${skipped}`);
  req.flash('ok', `${added} کارمند اضافه شد؛ ${skipped} ردیف (تکراری/ناقص) نادیده گرفته شد.`);
  res.redirect('/admin/employees');
});

router.get('/admin/employees/:id', S.perm('employees.view'), (req, res) => {
  const emp = getEmp(req, res);
  if (!emp) return;
  const resources = db.prepare('SELECT * FROM resources WHERE active=1 ORDER BY category, name').all();
  const cur = {};
  A.activeGrants(emp.id).forEach((g) => { cur[g.resource_id] = g.level_id; });
  const history = db.prepare(
    `SELECT gr.*, r.name AS resource_name, l.name AS level_name FROM grants gr
     JOIN resources r ON r.id=gr.resource_id JOIN access_levels l ON l.id=gr.level_id
     WHERE gr.employee_id=? ORDER BY gr.id DESC LIMIT 50`).all(emp.id);
  const account = db.prepare('SELECT u.*, r.name AS role_name FROM users u JOIN roles r ON r.id=u.role_id WHERE u.employee_id=?').get(emp.id);
  const lv = A.levelsByResource();
  const names = Object.fromEntries(db.prepare('SELECT id,name FROM access_levels').all().map((l) => [l.id, l.name]));
  const levels = {};
  for (const r of resources) {
    levels[r.id] = [...(lv[r.id] || [])];
    const c = cur[r.id];
    if (c && !levels[r.id].some((l) => l.id === c)) levels[r.id].push({ id: c, name: `${names[c]} (غیرفعال)` });
  }
  res.render('admin/employee', { emp, resources, levels, cur, history, account });
});

router.post('/admin/employees/:id/edit', S.perm('employees.edit'), (req, res) => {
  const emp = getEmp(req, res);
  if (!emp) return;
  const f = empForm(req.body);
  const back = `/admin/employees/${emp.id}`;
  if (!f.personnel_code || !f.full_name) req.flash('bad', 'کد پرسنلی و نام کامل الزامی است.');
  else if (db.prepare('SELECT 1 FROM employees WHERE personnel_code=? AND id<>?').get(f.personnel_code, emp.id)) req.flash('bad', 'این کد پرسنلی برای فرد دیگری ثبت شده است.');
  else {
    db.prepare(`UPDATE employees SET personnel_code=@personnel_code, full_name=@full_name, department=@department,
                job_title=@job_title, email=@email, phone=@phone, notes=@notes WHERE id=@id`).run({ ...f, id: emp.id });
    S.audit(req, 'employee_updated', `#${emp.id}`);
    req.flash('ok', 'اطلاعات کارمند ذخیره شد.');
  }
  res.redirect(back);
});

// فرم سطح دسترسی: برای هر منبع یک سطح (یا خالی = بدون دسترسی)
router.post('/admin/employees/:id/access', S.perm('access.edit'), (req, res) => {
  const emp = getEmp(req, res);
  if (!emp) return;
  const back = `/admin/employees/${emp.id}`;
  if (emp.status !== 'active') { req.flash('bad', 'کارمند غیرفعال است؛ ابتدا او را فعال کنید.'); return res.redirect(back); }
  const b = req.body || {};
  const cur = {};
  A.activeGrants(emp.id).forEach((g) => { cur[g.resource_id] = g.level_id; });
  const changes = [];
  db.transaction(() => {
    for (const r of db.prepare('SELECT * FROM resources WHERE active=1').all()) {
      const raw = b[`level_${r.id}`];
      const newId = raw === '' || raw == null ? null : toInt(raw);
      const oldId = cur[r.id] ?? null;
      if (newId === oldId) continue;
      if (newId === null) { A.revokeGrant(emp.id, r.id, req.user.username); changes.push(`-${r.name}`); }
      else if (A.levelAllowed(r.id, newId)) {
        A.applyGrant(emp.id, r.id, newId, req.user.username);
        changes.push(`${r.name}=${db.prepare('SELECT name FROM access_levels WHERE id=?').get(newId).name}`);
      }
    }
  })();
  if (changes.length) { S.audit(req, 'access_updated', `emp#${emp.id}: ${changes.join('، ')}`); req.flash('ok', 'فرم دسترسی ذخیره شد.'); }
  else req.flash('muted', 'تغییری اعمال نشد.');
  res.redirect(back);
});

// حساب ورود کارمند
router.post('/admin/employees/:id/account', S.perm('accounts.manage'), async (req, res) => {
  const emp = getEmp(req, res);
  if (!emp) return;
  const b = req.body || {};
  const back = `/admin/employees/${emp.id}`;
  const u = db.prepare('SELECT * FROM users WHERE employee_id=?').get(emp.id);

  if (['create', 'reset'].includes(b.action) && emp.status !== 'active') { req.flash('bad', 'کارمند غیرفعال است.'); return res.redirect(back); }
  // فقط مدیر سامانه می‌تواند حساب‌های دارای نقش بالاتر از «کارمند» را دستکاری کند
  if (u && u.role_id !== G.employeeRoleId() && !req.user.isAdmin) {
    req.flash('bad', 'این حساب نقش ویژه دارد و فقط مدیر سامانه می‌تواند آن را تغییر دهد.');
    return res.redirect(back);
  }

  if (b.action === 'create' && !u) {
    const username = clean(b.username, 32);
    const pw = String(b.password || '') || genPassword();
    if (!USERNAME_RE.test(username)) req.flash('bad', 'نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی/عدد/نقطه/خط‌تیره/زیرخط باشد.');
    else if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) req.flash('bad', 'این نام کاربری قبلاً استفاده شده است.');
    else if (passwordProblem(pw)) req.flash('bad', passwordProblem(pw));
    else {
      db.prepare('INSERT INTO users(username,password_hash,full_name,role_id,employee_id,must_change,created_at) VALUES(?,?,?,?,?,1,?)')
        .run(username, await hashPassword(pw), emp.full_name, G.employeeRoleId(), emp.id, now());
      S.audit(req, 'account_created', `${username} -> emp#${emp.id}`);
      return res.render('admin/credentials', { who: emp.full_name, username, password: pw, backUrl: back });
    }
  } else if (b.action === 'reset' && u) {
    const pw = String(b.password || '') || genPassword();
    if (passwordProblem(pw)) req.flash('bad', passwordProblem(pw));
    else {
      db.prepare('UPDATE users SET password_hash=?, must_change=1, failed_attempts=0, locked_until=NULL, active=1 WHERE id=?')
        .run(await hashPassword(pw), u.id);
      S.audit(req, 'account_password_reset', u.username);
      return res.render('admin/credentials', { who: emp.full_name, username: u.username, password: pw, backUrl: back });
    }
  } else if (b.action === 'toggle' && u) {
    if (u.id === req.user.id) req.flash('bad', 'نمی‌توانید حساب خودتان را مسدود کنید.');
    else if (G.wouldLoseLastAdmin(u, { active: u.active ? 0 : 1 })) req.flash('bad', 'این آخرین مدیر فعال سامانه است.');
    else {
      db.prepare('UPDATE users SET active=1-active WHERE id=?').run(u.id);
      S.audit(req, 'account_toggled', u.username);
      req.flash('ok', 'وضعیت حساب تغییر کرد.');
    }
  }
  res.redirect(back);
});

router.post('/admin/employees/:id/status', S.perm('employees.edit'), (req, res) => {
  const emp = getEmp(req, res);
  if (!emp) return;
  const back = `/admin/employees/${emp.id}`;
  const action = (req.body || {}).action;
  if (action === 'offboard' && emp.status === 'active') {
    const u = db.prepare('SELECT * FROM users WHERE employee_id=?').get(emp.id);
    if (u && (u.id === req.user.id || (G.isAdminUser(u) && !req.user.isAdmin) || G.wouldLoseLastAdmin(u, { active: 0 }))) {
      req.flash('bad', 'غیرفعال‌سازی این کارمند ممکن نیست (حساب خودتان، حساب مدیر یا آخرین مدیر فعال).');
      return res.redirect(back);
    }
    const t = now(), by = req.user.username;
    db.transaction(() => {
      db.prepare("UPDATE employees SET status='inactive' WHERE id=?").run(emp.id);
      db.prepare('UPDATE users SET active=0 WHERE employee_id=?').run(emp.id);
      db.prepare('UPDATE grants SET revoked_at=?, revoked_by=? WHERE employee_id=? AND revoked_at IS NULL').run(t, by, emp.id);
      db.prepare("UPDATE tickets SET status='cancelled', decided_at=?, decided_by=? WHERE employee_id=? AND status='open'").run(t, by, emp.id);
    })();
    S.audit(req, 'employee_offboarded', `#${emp.id} ${emp.full_name}`);
    req.flash('ok', 'کارمند غیرفعال شد؛ حساب مسدود و همهٔ دسترسی‌ها لغو شد.');
  } else if (action === 'reactivate' && emp.status === 'inactive') {
    db.prepare("UPDATE employees SET status='active' WHERE id=?").run(emp.id);
    S.audit(req, 'employee_reactivated', `#${emp.id}`);
    req.flash('ok', 'کارمند فعال شد. حساب کاربری و دسترسی‌ها باید دوباره تعریف شوند.');
  }
  res.redirect(back);
});

module.exports = router;
