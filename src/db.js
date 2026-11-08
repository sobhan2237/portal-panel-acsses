'use strict';
const { DatabaseSync } = require('node:sqlite'); // SQLite داخلی Node (بدون نیاز به کامپایل بومی)
const path = require('path');
const fs = require('fs');
const { hashPasswordSync } = require('./crypto');
const { now } = require('./util');

const DB_PATH = process.env.PORTAL_DB || path.join(__dirname, '..', 'data', 'portal.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const raw = new DatabaseSync(DB_PATH);
raw.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

// پوششی با همان API قبلی؛ تراکنش‌های تودرتو به تراکنش بیرونی می‌پیوندند
let depth = 0;
const db = {
  prepare: (sql) => raw.prepare(sql),
  exec: (sql) => raw.exec(sql),
  close: () => raw.close(),
  transaction(fn) {
    return function (...args) {
      if (depth > 0) return fn.apply(this, args);
      raw.exec('BEGIN IMMEDIATE');
      depth = 1;
      try {
        const r = fn.apply(this, args);
        raw.exec('COMMIT');
        return r;
      } catch (e) {
        try { raw.exec('ROLLBACK'); } catch (_) { /* ignore */ }
        throw e;
      } finally {
        depth = 0;
      }
    };
  },
};

db.exec(`
CREATE TABLE IF NOT EXISTS roles(
  id INTEGER PRIMARY KEY, key TEXT NOT NULL UNIQUE, name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '', permissions TEXT NOT NULL DEFAULT '[]',
  is_system INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS employees(
  id INTEGER PRIMARY KEY, personnel_code TEXT NOT NULL UNIQUE, full_name TEXT NOT NULL,
  department TEXT NOT NULL DEFAULT '', job_title TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL DEFAULT '',
  role_id INTEGER NOT NULL REFERENCES roles(id),
  employee_id INTEGER UNIQUE REFERENCES employees(id) ON DELETE CASCADE,
  active INTEGER NOT NULL DEFAULT 1, must_change INTEGER NOT NULL DEFAULT 1,
  failed_attempts INTEGER NOT NULL DEFAULT 0, locked_until TEXT, last_login TEXT, created_at TEXT NOT NULL);

-- کاتالوگ سطوح دسترسی (مستقل از منابع و از نقش‌های سامانه)
CREATE TABLE IF NOT EXISTS access_levels(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '',
  rank INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1);

CREATE TABLE IF NOT EXISTS resources(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, category TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1);

-- هر منبع کدام سطوح را پشتیبانی می‌کند
CREATE TABLE IF NOT EXISTS resource_levels(
  resource_id INTEGER NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  level_id INTEGER NOT NULL REFERENCES access_levels(id),
  PRIMARY KEY(resource_id, level_id));

CREATE TABLE IF NOT EXISTS grants(
  id INTEGER PRIMARY KEY,
  employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  resource_id INTEGER NOT NULL REFERENCES resources(id),
  level_id INTEGER NOT NULL REFERENCES access_levels(id),
  granted_by TEXT NOT NULL, granted_at TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'manual',
  ticket_id INTEGER, note TEXT NOT NULL DEFAULT '', revoked_at TEXT, revoked_by TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ux_active_grant ON grants(employee_id, resource_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS tickets(
  id INTEGER PRIMARY KEY,
  employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  resource_id INTEGER NOT NULL REFERENCES resources(id),
  level_id INTEGER NOT NULL REFERENCES access_levels(id),
  justification TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  admin_comment TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT);

CREATE TABLE IF NOT EXISTS sessions(
  id_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, pv TEXT NOT NULL, flash TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '');
`);

function seed() {
  const t = now();
  db.transaction(() => {
    if (db.prepare('SELECT COUNT(*) c FROM roles').get().c === 0) {
      const ins = db.prepare('INSERT INTO roles(key,name,description,permissions,is_system,created_at) VALUES(?,?,?,?,?,?)');
      ins.run('admin', 'مدیر سامانه', 'کنترل کامل همه بخش‌ها (غیرقابل ویرایش)', JSON.stringify(['*']), 1, t);
      ins.run('employee', 'کارمند', 'فقط مشاهده دسترسی‌های خود و ثبت تیکت (غیرقابل ویرایش)', '[]', 1, t);
      ins.run('security', 'کارشناس امنیت', 'مدیریت کارمندان، دسترسی‌ها و تیکت‌ها',
        JSON.stringify(['dashboard.view', 'employees.view', 'employees.edit', 'access.edit', 'accounts.manage',
          'tickets.view', 'tickets.decide', 'audit.view']), 0, t);
      ins.run('auditor', 'ناظر (فقط مشاهده)', 'مشاهده و گزارش‌گیری بدون هیچ تغییری',
        JSON.stringify(['dashboard.view', 'employees.view', 'tickets.view', 'audit.view', 'export.run']), 0, t);
    }
    const adminRole = db.prepare("SELECT id FROM roles WHERE key='admin'").get();
    if (!db.prepare('SELECT 1 FROM users WHERE role_id=?').get(adminRole.id)) {
      // ادمین پیش‌فرض: admin / admin  (در اولین ورود تغییر رمز اجباری است)
      db.prepare('INSERT INTO users(username,password_hash,full_name,role_id,must_change,created_at) VALUES(?,?,?,?,1,?)')
        .run('admin', hashPasswordSync('admin'), 'مدیر سامانه', adminRole.id, t);
      console.log('[portal] حساب پیش‌فرض ساخته شد: admin / admin  (در اولین ورود باید رمز را تغییر دهید)');
    }
    if (db.prepare('SELECT COUNT(*) c FROM access_levels').get().c === 0) {
      const il = db.prepare('INSERT INTO access_levels(name,description,rank) VALUES(?,?,?)');
      [['مشاهده', 'فقط‌خواندنی', 1], ['کاربر', 'استفاده عادی', 2], ['ویرایش', 'خواندن و نوشتن', 3],
       ['تأییدکننده', 'تأیید و امضای عملیات', 4], ['مدیر', 'مدیریت کامل', 5]].forEach((l) => il.run(...l));
    }
    if (db.prepare('SELECT COUNT(*) c FROM resources').get().c === 0) {
      const lv = Object.fromEntries(db.prepare('SELECT id,name FROM access_levels').all().map((l) => [l.name, l.id]));
      const ir = db.prepare('INSERT INTO resources(name,category,description) VALUES(?,?,?)');
      const link = db.prepare('INSERT INTO resource_levels(resource_id,level_id) VALUES(?,?)');
      [['VPN سازمانی', 'شبکه', 'دسترسی از راه دور به شبکه داخلی', ['کاربر', 'مدیر']],
       ['ایمیل سازمانی', 'ارتباطات', 'صندوق پستی و گروه‌های ایمیل', ['کاربر', 'مدیر']],
       ['سرور فایل', 'زیرساخت', 'پوشه‌های اشتراکی سازمان', ['مشاهده', 'ویرایش', 'مدیر']],
       ['سامانه حسابداری', 'نرم‌افزار', 'نرم‌افزار مالی و حسابداری', ['مشاهده', 'ویرایش', 'تأییدکننده', 'مدیر']],
       ['فایروال و تجهیزات شبکه', 'شبکه', 'پنل مدیریتی تجهیزات', ['مشاهده', 'ویرایش', 'مدیر']],
      ].forEach(([n, c, d, ls]) => {
        const id = ir.run(n, c, d).lastInsertRowid;
        ls.forEach((l) => link.run(id, lv[l]));
      });
    }
  })();
}
seed();

module.exports = db;
module.exports.DB_PATH = DB_PATH;
