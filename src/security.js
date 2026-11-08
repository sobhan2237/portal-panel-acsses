'use strict';
const db = require('./db');
const { now, plusMinutes, jdate, TICKET_STATUS } = require('./util');
const { sha256, token, safeEqual } = require('./crypto');
const { PERMS, groups } = require('./perms');

const SECURE = process.env.PORTAL_HTTPS === '1';
const SESSION_HOURS = 8;
const pvOf = (hash) => hash.slice(-16);

const cookieOpts = { httpOnly: true, sameSite: 'lax', secure: SECURE, path: '/', maxAge: SESSION_HOURS * 3600 * 1000 };

function createSession(res, user, ip) {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now());
  const tok = token(32);
  db.prepare('INSERT INTO sessions(id_hash,user_id,csrf,pv,created_at,expires_at,ip) VALUES(?,?,?,?,?,?,?)')
    .run(sha256(tok), user.id, token(24), pvOf(user.password_hash), now(), plusMinutes(SESSION_HOURS * 60), ip || '');
  res.cookie('sid', tok, cookieOpts);
}

function destroySession(req, res) {
  const tok = req.cookies && req.cookies.sid;
  if (tok) db.prepare('DELETE FROM sessions WHERE id_hash=?').run(sha256(tok));
  res.clearCookie('sid', { path: '/' });
}

// بعد از تغییر رمز: همهٔ نشست‌های دیگر کاربر باطل می‌شوند و نشست فعلی تازه می‌ماند
function refreshSessionsAfterPasswordChange(req, newHash) {
  db.prepare('DELETE FROM sessions WHERE user_id=? AND id_hash<>?').run(req.user.id, req.session.id_hash);
  db.prepare('UPDATE sessions SET pv=? WHERE id_hash=?').run(pvOf(newHash), req.session.id_hash);
}

function loadSession(req, res, next) {
  req.user = null;
  req.session = null;
  req.can = () => false;
  const tok = req.cookies && req.cookies.sid;
  if (tok) {
    const s = db.prepare('SELECT * FROM sessions WHERE id_hash=? AND expires_at > ?').get(sha256(tok), now());
    if (s) {
      const u = db.prepare('SELECT u.*, r.key AS role_key, r.name AS role_name, r.permissions AS role_perms ' +
                           'FROM users u JOIN roles r ON r.id=u.role_id WHERE u.id=? AND u.active=1').get(s.user_id);
      if (u && safeEqual(s.pv, pvOf(u.password_hash))) {
        let perms = [];
        try { perms = JSON.parse(u.role_perms); } catch (_) { /* نقش خراب = بدون مجوز */ }
        const isAdmin = u.role_key === 'admin';
        const set = new Set(perms);
        req.user = { ...u, isAdmin };
        req.session = s;
        req.can = (p) => isAdmin || set.has(p);
      } else {
        db.prepare('DELETE FROM sessions WHERE id_hash=?').run(s.id_hash);
        res.clearCookie('sid', { path: '/' });
      }
    }
  }
  next();
}

function flash(req, type, msg) {
  if (!req.session) return;
  const cur = JSON.parse(req.session.flash || '[]');
  cur.push([type, msg]);
  req.session.flash = JSON.stringify(cur);
  db.prepare('UPDATE sessions SET flash=? WHERE id_hash=?').run(req.session.flash, req.session.id_hash);
}

// حفاظت CSRF: توکن هر نشست + بررسی Origin
function csrfGuard(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('origin');
  // Origin: null (مثلاً با Referrer-Policy سخت‌گیرانه) قابل‌اتکا نیست؛ توکن CSRF حفاظت اصلی است.
  if (origin && origin !== 'null') {
    const fwd = req.app.get('trust proxy') && req.get('x-forwarded-host');
    const host = fwd ? fwd.split(',')[0].trim() : req.get('host');
    let ok = false;
    try { ok = new URL(origin).host === host; } catch (_) { ok = false; }
    if (!ok) return res.status(403).render('error', { code: 403, msg: 'درخواست نامعتبر (Origin).' });
  }
  if (req.path === '/login') return next(); // توکن مخصوص خودش را دارد
  const b = req.body || {};
  if (!req.session || !safeEqual(b._csrf, req.session.csrf)) {
    return res.status(403).render('error', { code: 403, msg: 'درخواست نامعتبر (CSRF). صفحه را بازآوری کنید.' });
  }
  next();
}

function locals(req, res, next) {
  res.locals.user = req.user;
  res.locals.can = req.can;
  res.locals.csrf = req.session ? req.session.csrf : '';
  res.locals.jdate = jdate;
  res.locals.TICKET_STATUS = TICKET_STATUS;
  res.locals.PERMS = PERMS;
  res.locals.permGroups = groups;
  res.locals.takeFlash = () => {
    if (!req.session || !req.session.flash) return [];
    const f = JSON.parse(req.session.flash);
    req.session.flash = null;
    db.prepare('UPDATE sessions SET flash=NULL WHERE id_hash=?').run(req.session.id_hash);
    return f;
  };
  req.flash = (t, m) => flash(req, t, m);
  next();
}

// کاربری که باید رمز را عوض کند، به جز صفحهٔ حساب و خروج جایی نمی‌رود
function mustChangeGuard(req, res, next) {
  if (req.user && req.user.must_change && !['/account', '/logout'].includes(req.path)) {
    return res.redirect('/account');
  }
  next();
}

const login = (req, res, next) => (req.user ? next() : res.redirect('/login'));
const forbidden = (res) => res.status(403).render('error', { code: 403, msg: 'شما اجازهٔ دسترسی به این بخش را ندارید.' });
const perm = (p) => (req, res, next) => {
  if (!req.user) return res.redirect('/login');
  return req.can(p) ? next() : forbidden(res);
};

// محدودیت تلاش ناموفق ورود بر اساس IP
const FAILS = new Map();
function ipBlocked(ip) {
  const t = Date.now();
  const arr = (FAILS.get(ip) || []).filter((x) => t - x < 600000);
  FAILS.set(ip, arr);
  return arr.length >= 20;
}
const ipFail = (ip) => FAILS.set(ip, [...(FAILS.get(ip) || []), Date.now()]);

function audit(req, action, detail = '', actor = null) {
  db.prepare('INSERT INTO audit(ts,actor,action,detail,ip) VALUES(?,?,?,?,?)')
    .run(now(), actor || (req.user ? req.user.username : '-'), action, detail, (req && req.ip) || '');
}

module.exports = { SECURE, createSession, destroySession, refreshSessionsAfterPasswordChange, loadSession,
  csrfGuard, locals, mustChangeGuard, login, perm, forbidden, ipBlocked, ipFail, audit, cookieOpts };
