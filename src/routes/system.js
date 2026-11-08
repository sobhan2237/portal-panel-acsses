'use strict';
const express = require('express');
const crypto = require('crypto');
const db = require('../db');
const { clean, toInt, now, USERNAME_RE, passwordProblem, genPassword, csvCell } = require('../util');
const { hashPassword } = require('../crypto');
const { ASSIGNABLE, ASSIGNABLE_KEYS } = require('../perms');
const S = require('../security');
const G = require('../guards');

const router = express.Router();

// ---------- داشبورد ----------
router.get('/admin', S.perm('dashboard.view'), (req, res) => {
  const c = (sql) => db.prepare(sql).get().c;
  const stats = {
    employees: c("SELECT COUNT(*) c FROM employees WHERE status='active'"),
    grants: c('SELECT COUNT(*) c FROM grants WHERE revoked_at IS NULL'),
    openTickets: c("SELECT COUNT(*) c FROM tickets WHERE status='open'"),
    resources: c('SELECT COUNT(*) c FROM resources WHERE active=1'),
  };
  const tickets = req.can('tickets.view') ? db.prepare(
    `SELECT t.*, r.name AS resource_name, l.name AS level_name, e.full_name FROM tickets t
     JOIN resources r ON r.id=t.resource_id JOIN access_levels l ON l.id=t.level_id
     JOIN employees e ON e.id=t.employee_id WHERE t.status='open' ORDER BY t.id LIMIT 10`).all() : [];
  res.render('admin/home', { stats, tickets });
});

// ---------- کاربران سامانه ----------
const userRows = () => db.prepare(
  `SELECT u.*, r.name AS role_name, r.key AS role_key, e.full_name AS employee_name
   FROM users u JOIN roles r ON r.id=u.role_id LEFT JOIN employees e ON e.id=u.employee_id
   ORDER BY r.key<>'admin', u.username`).all();

// کارمندان فعالی که هنوز حساب ندارند (به‌جز حساب exceptUserId)
const freeEmployees = (exceptUserId = 0) => db.prepare(
  `SELECT id, personnel_code, full_name FROM employees WHERE status='active'
   AND id NOT IN (SELECT employee_id FROM users WHERE employee_id IS NOT NULL AND id<>?) ORDER BY full_name`).all(exceptUserId);

const allRoles = () => db.prepare('SELECT * FROM roles ORDER BY id').all();

function usersPage(res, extra = {}) {
  res.render('admin/users', { rows: userRows(), roles: allRoles(), employees: freeEmployees(),
    error: null, f: {}, ...extra });
}

router.get('/admin/users', S.perm('users.manage'), (req, res) => usersPage(res));

// ساخت کاربر کامل: هر نقش، اتصال به کارمند موجود یا ثبت کارمند جدید همراه حساب
router.post('/admin/users', S.perm('users.manage'), async (req, res) => {
  const b = req.body || {};
  const again = (msg) => usersPage(res, { error: msg, f: b });
  const username = clean(b.username, 32);
  const role = db.prepare('SELECT * FROM roles WHERE id=?').get(toInt(b.role_id));
  const pw = String(b.password || '') || genPassword();
  let empId = toInt(b.employee_id) || null;
  const newCode = clean(b.new_code, 30), newName = clean(b.new_name, 100);

  if (!USERNAME_RE.test(username)) return again('نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی/عدد/نقطه/خط‌تیره/زیرخط باشد.');
  if (!role) return again('نقش انتخاب‌شده معتبر نیست.');
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) return again('این نام کاربری قبلاً استفاده شده است.');
  if (passwordProblem(pw)) return again(passwordProblem(pw));

  let emp = null;
  if (empId) {
    emp = db.prepare('SELECT * FROM employees WHERE id=?').get(empId);
    if (!emp || emp.status !== 'active') return again('کارمند انتخاب‌شده معتبر یا فعال نیست.');
    if (db.prepare('SELECT 1 FROM users WHERE employee_id=?').get(empId)) return again('این کارمند از قبل حساب دارد.');
  } else if (newCode || newName) {
    if (!newCode || !newName) return again('برای ثبت کارمند جدید، کد پرسنلی و نام کامل هر دو لازم است.');
    if (db.prepare('SELECT 1 FROM employees WHERE personnel_code=?').get(newCode)) return again('این کد پرسنلی قبلاً ثبت شده است.');
  }
  if (role.key === 'employee' && !empId && !(newCode && newName)) {
    return again('برای نقش «کارمند» باید یک کارمند موجود انتخاب کنید یا کارمند جدید ثبت کنید.');
  }

  const hash = await hashPassword(pw);
  const fullName = clean(b.full_name, 100) || (emp ? emp.full_name : newName) || '';
  db.transaction(() => {
    if (!empId && newCode) {
      empId = Number(db.prepare('INSERT INTO employees(personnel_code,full_name,department,job_title,created_at) VALUES(?,?,?,?,?)')
        .run(newCode, newName, clean(b.new_dept, 100), clean(b.new_title, 100), now()).lastInsertRowid);
      S.audit(req, 'employee_created', `${newCode} ${newName}`);
    }
    db.prepare('INSERT INTO users(username,password_hash,full_name,role_id,employee_id,must_change,created_at) VALUES(?,?,?,?,?,1,?)')
      .run(username, hash, fullName, role.id, empId, now());
  })();
  S.audit(req, 'user_created', `${username} (${role.name})${empId ? ` emp#${empId}` : ''}`);
  return res.render('admin/credentials', { who: fullName || username, username, password: pw, backUrl: '/admin/users' });
});

function getUser(req, res) {
  const u = db.prepare(
    `SELECT u.*, r.name AS role_name, r.key AS role_key, e.full_name AS employee_name
     FROM users u JOIN roles r ON r.id=u.role_id LEFT JOIN employees e ON e.id=u.employee_id WHERE u.id=?`).get(toInt(req.params.id));
  if (!u) res.status(404).render('error', { code: 404, msg: 'کاربر پیدا نشد.' });
  return u;
}

router.get('/admin/users/:id', S.perm('users.manage'), (req, res) => {
  const u = getUser(req, res);
  if (!u) return;
  res.render('admin/user', { u, roles: allRoles(), employees: freeEmployees(u.id).filter((e) => e.id !== u.employee_id),
    locked: !!(u.locked_until && u.locked_until > now()) });
});

router.post('/admin/users/:id', S.perm('users.manage'), (req, res) => {
  const u = getUser(req, res);
  if (!u) return;
  const b = req.body || {};
  const back = `/admin/users/${u.id}`;
  const username = clean(b.username, 32);
  const role = db.prepare('SELECT * FROM roles WHERE id=?').get(toInt(b.role_id));
  const active = b.active ? 1 : 0;
  const empId = toInt(b.employee_id) || null;
  const emp = empId ? db.prepare('SELECT * FROM employees WHERE id=?').get(empId) : null;

  if (!USERNAME_RE.test(username)) req.flash('bad', 'نام کاربری معتبر نیست.');
  else if (db.prepare('SELECT 1 FROM users WHERE username=? AND id<>?').get(username, u.id)) req.flash('bad', 'این نام کاربری قبلاً استفاده شده است.');
  else if (!role) req.flash('bad', 'نقش انتخاب‌شده معتبر نیست.');
  else if (empId && empId !== u.employee_id && (!emp || emp.status !== 'active' ||
           db.prepare('SELECT 1 FROM users WHERE employee_id=? AND id<>?').get(empId, u.id))) req.flash('bad', 'کارمند انتخاب‌شده معتبر نیست یا از قبل حساب دارد.');
  else if (role.key === 'employee' && !empId) req.flash('bad', 'نقش «کارمند» فقط برای حساب‌های متصل به پروفایل کارمند است.');
  else if (u.id === req.user.id && (role.id !== u.role_id || !active)) req.flash('bad', 'نمی‌توانید نقش یا وضعیت حساب خودتان را تغییر دهید.');
  else if (G.wouldLoseLastAdmin(u, { role_id: role.id, active })) req.flash('bad', 'این آخرین مدیر فعال سامانه است.');
  else {
    db.transaction(() => {
      db.prepare('UPDATE users SET username=?, full_name=?, role_id=?, employee_id=?, active=?, must_change=? WHERE id=?')
        .run(username, clean(b.full_name, 100), role.id, empId, active, b.must_change ? 1 : 0, u.id);
      if (b.unlock) db.prepare('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?').run(u.id);
    })();
    S.audit(req, 'user_updated', `${u.username} -> ${username} / ${role.name}${active ? '' : ' / مسدود'}`);
    req.flash('ok', 'کاربر ذخیره شد.');
  }
  res.redirect(back);
});

router.post('/admin/users/:id/reset', S.perm('users.manage'), async (req, res) => {
  const u = getUser(req, res);
  if (!u) return;
  const pw = String((req.body || {}).password || '') || genPassword();
  if (passwordProblem(pw)) { req.flash('bad', passwordProblem(pw)); return res.redirect(`/admin/users/${u.id}`); }
  const hash = await hashPassword(pw);
  db.prepare('UPDATE users SET password_hash=?, must_change=1, failed_attempts=0, locked_until=NULL WHERE id=?').run(hash, u.id);
  if (u.id === req.user.id) { // رمز خودش را ریست کرده؛ نشست فعلی را با رمز جدید هماهنگ می‌کنیم
    S.refreshSessionsAfterPasswordChange(req, hash);
  }
  S.audit(req, 'user_password_reset', u.username);
  res.render('admin/credentials', { who: u.full_name || u.username, username: u.username, password: pw, backUrl: `/admin/users/${u.id}` });
});

router.post('/admin/users/:id/delete', S.perm('users.manage'), (req, res) => {
  const u = getUser(req, res);
  if (!u) return;
  if (u.id === req.user.id) req.flash('bad', 'نمی‌توانید حساب خودتان را حذف کنید.');
  else if (u.employee_id) req.flash('bad', 'حساب کارمندان از صفحهٔ خود کارمند (خروج کارمند) مدیریت می‌شود.');
  else if (G.wouldLoseLastAdmin(u, { active: 0 })) req.flash('bad', 'این آخرین مدیر فعال سامانه است.');
  else {
    db.prepare('DELETE FROM users WHERE id=?').run(u.id);
    S.audit(req, 'user_deleted', u.username);
    req.flash('ok', 'کاربر حذف شد.');
    return res.redirect('/admin/users');
  }
  res.redirect(`/admin/users/${u.id}`);
});

// ---------- نقش‌ها و مجوزها ----------
const permsFromBody = (b) => [...new Set([].concat((b || {}).perm || []))].filter((k) => ASSIGNABLE_KEYS.has(k));

function parsePerms(raw) {
  try {
    const p = JSON.parse(raw || '[]');
    return Array.isArray(p) ? p : [];
  } catch (_) {
    return [];
  }
}

router.get('/admin/roles', S.perm('roles.manage'), (req, res) => {
  const rows = db.prepare(
    `SELECT r.*, (SELECT COUNT(*) FROM users u WHERE u.role_id=r.id) AS users FROM roles r ORDER BY r.id`).all()
    .map((r) => ({ ...r, perms: parsePerms(r.permissions) }));
  res.render('admin/roles', { rows, selected: [] });
});

router.post('/admin/roles', S.perm('roles.manage'), (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 60);
  if (!name) req.flash('bad', 'نام نقش الزامی است.');
  else if (db.prepare('SELECT 1 FROM roles WHERE name=?').get(name)) req.flash('bad', 'نقشی با این نام وجود دارد.');
  else {
    const id = db.prepare('INSERT INTO roles(key,name,description,permissions,is_system,created_at) VALUES(?,?,?,?,0,?)')
      .run('r_' + crypto.randomBytes(4).toString('hex'), name, clean(b.description, 200), JSON.stringify(permsFromBody(b)), now()).lastInsertRowid;
    S.audit(req, 'role_created', name);
    req.flash('ok', 'نقش ساخته شد.');
    return res.redirect(`/admin/roles/${id}`);
  }
  res.redirect('/admin/roles');
});

function getRole(req, res) {
  const r = db.prepare('SELECT * FROM roles WHERE id=?').get(toInt(req.params.id));
  if (!r) res.status(404).render('error', { code: 404, msg: 'نقش پیدا نشد.' });
  return r;
}

router.get('/admin/roles/:id', S.perm('roles.manage'), (req, res) => {
  const r = getRole(req, res);
  if (!r) return;
  const users = db.prepare('SELECT id, username FROM users WHERE role_id=? ORDER BY username').all(r.id);
  res.render('admin/role', { r, selected: parsePerms(r.permissions), users });
});

router.post('/admin/roles/:id', S.perm('roles.manage'), (req, res) => {
  const r = getRole(req, res);
  if (!r) return;
  const b = req.body || {};
  const name = clean(b.name, 60);
  if (r.is_system) req.flash('bad', 'نقش‌های سیستمی قابل ویرایش نیستند.');
  else if (!name) req.flash('bad', 'نام نقش الزامی است.');
  else if (db.prepare('SELECT 1 FROM roles WHERE name=? AND id<>?').get(name, r.id)) req.flash('bad', 'نقشی با این نام وجود دارد.');
  else {
    db.prepare('UPDATE roles SET name=?, description=?, permissions=? WHERE id=?')
      .run(name, clean(b.description, 200), JSON.stringify(permsFromBody(b)), r.id);
    S.audit(req, 'role_updated', name);
    req.flash('ok', 'نقش ذخیره شد؛ تغییر برای همهٔ کاربران این نقش فوراً اعمال می‌شود.');
  }
  res.redirect(`/admin/roles/${r.id}`);
});

router.post('/admin/roles/:id/delete', S.perm('roles.manage'), (req, res) => {
  const r = getRole(req, res);
  if (!r) return;
  if (r.is_system) req.flash('bad', 'نقش‌های سیستمی حذف نمی‌شوند.');
  else if (db.prepare('SELECT 1 FROM users WHERE role_id=?').get(r.id)) req.flash('bad', 'این نقش به کاربرانی اختصاص دارد؛ ابتدا نقش آن‌ها را عوض کنید.');
  else {
    db.prepare('DELETE FROM roles WHERE id=?').run(r.id);
    S.audit(req, 'role_deleted', r.name);
    req.flash('ok', 'نقش حذف شد.');
    return res.redirect('/admin/roles');
  }
  res.redirect(`/admin/roles/${r.id}`);
});

// ---------- گزارش و خروجی ----------
router.get('/admin/audit', S.perm('audit.view'), (req, res) => {
  const page = Math.max(toInt(req.query.page) || 1, 1);
  const rows = db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 100 OFFSET ?').all((page - 1) * 100);
  res.render('admin/audit', { rows, page });
});

router.get('/admin/export.csv', S.perm('export.run'), (req, res) => {
  const rows = db.prepare(
    `SELECT e.personnel_code, e.full_name, e.department, e.job_title, r.name AS resource, l.name AS level,
            gr.granted_by, gr.granted_at, gr.source
     FROM grants gr JOIN employees e ON e.id=gr.employee_id JOIN resources r ON r.id=gr.resource_id
     JOIN access_levels l ON l.id=gr.level_id WHERE gr.revoked_at IS NULL ORDER BY e.full_name, r.name`).all();
  const head = ['personnel_code', 'full_name', 'department', 'job_title', 'resource', 'level', 'granted_by', 'granted_at', 'source'];
  const lines = [head.join(',')].concat(rows.map((r) => head.map((h) => csvCell(r[h])).join(',')));
  S.audit(req, 'export_csv', `${rows.length} rows`);
  res.set('Content-Type', 'text/csv; charset=utf-8')
     .set('Content-Disposition', 'attachment; filename=access-matrix.csv')
     .send('﻿' + lines.join('\r\n'));
});

module.exports = router;
