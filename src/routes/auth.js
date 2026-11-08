'use strict';
const express = require('express');
const db = require('../db');
const { clean, USERNAME_RE, passwordProblem, now, plusMinutes } = require('../util');
const { hashPassword, verifyPassword, DUMMY_HASH, token, safeEqual } = require('../crypto');
const S = require('../security');

const router = express.Router();

const isHttps = (req) => req.secure || (req.get('x-forwarded-proto') || '').split(',')[0].trim() === 'https';

// اگر توکن قبلاً صادر شده همان استفاده می‌شود تا با چند تب باز، فرمِ تب‌های قبلی خراب نشود
function loginToken(req, res) {
  const cur = req.cookies && req.cookies.lt;
  if (cur && /^[\w-]{20,64}$/.test(cur)) return cur;
  const t = token(24);
  res.cookie('lt', t, { httpOnly: true, sameSite: 'strict', secure: S.SECURE, path: '/login' });
  return t;
}
const loginView = (req, res, error, status = 200, username = '') =>
  res.status(status).render('login', { lt: loginToken(req, res), error, username, insecure: S.SECURE && !isHttps(req) });

// اگر رمز حروف غیرانگلیسی دارد، احتمالاً کیبورد روی فارسی بوده
const layoutHint = (s) => (/[^\x20-\x7E]/.test(s) ? ' (رمز واردشده حروف غیرانگلیسی دارد؛ کیبورد را روی انگلیسی بگذارید.)' : '');

router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/');
  loginView(req, res, null);
});

router.post('/login', async (req, res) => {
  const b = req.body || {};
  const again = (msg, status = 200) => loginView(req, res, msg, status, clean(b.username, 64));

  const cookieTok = req.cookies && req.cookies.lt;
  if (!b._lt || !cookieTok || !safeEqual(b._lt, cookieTok)) {
    return again('نشست صفحهٔ ورود منقضی شده یا مرورگر کوکی را نمی‌پذیرد. دوباره تلاش کنید؛ اگر تکرار شد، مطمئن شوید آدرس با https باز شده و کوکی‌ها فعال‌اند.');
  }
  const ip = req.ip || '';
  if (S.ipBlocked(ip)) return again('تعداد تلاش‌های ناموفق زیاد است. چند دقیقه بعد دوباره تلاش کنید.', 429);

  const username = clean(b.username, 64);
  const password = String(b.password || '').slice(0, 256);
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  const locked = !!(u && u.locked_until && u.locked_until > now());
  const ok = await verifyPassword(u ? u.password_hash : DUMMY_HASH, password);

  if (u && ok && u.active && !locked) {
    S.createSession(res, u, ip);
    db.prepare('UPDATE users SET failed_attempts=0, locked_until=NULL, last_login=? WHERE id=?').run(now(), u.id);
    res.clearCookie('lt', { path: '/login' });
    S.audit(req, 'login', '', u.username);
    return res.redirect('/');
  }

  S.ipFail(ip);
  if (u && !ok) {
    const fails = u.failed_attempts + 1;
    if (fails >= 5) db.prepare('UPDATE users SET failed_attempts=0, locked_until=? WHERE id=?').run(plusMinutes(10), u.id);
    else db.prepare('UPDATE users SET failed_attempts=? WHERE id=?').run(fails, u.id);
  }
  S.audit(req, 'login_failed', username, username || '-');
  return again(locked
    ? 'حساب به‌دلیل تلاش‌های ناموفق موقتاً قفل شده است. ۱۰ دقیقه بعد تلاش کنید.'
    : 'نام کاربری یا رمز عبور اشتباه است.' + layoutHint(password));
});

router.post('/logout', (req, res) => {
  if (req.user) S.audit(req, 'logout');
  S.destroySession(req, res);
  res.redirect('/login');
});

// صفحهٔ حساب من: ویرایش نام کاربری (برای غیرکارمندان) و رمز عبور
router.get('/account', S.login, (req, res) => {
  res.render('account', { error: null, force: !!req.user.must_change });
});

router.post('/account', S.login, async (req, res) => {
  const b = req.body || {};
  const u = req.user;
  const show = (msg) => res.render('account', { error: msg, force: !!u.must_change });

  // در تغییر اجباری (رمز موقت) کاربر همین الان با همان رمز وارد شده؛ پرسیدن دوباره‌اش
  // (و خطاهای autofill مرورگر / کیبورد فارسی) فقط مانع می‌شود. در تغییر داوطلبانه همچنان لازم است.
  if (!u.must_change) {
    const cur = String(b.current || '');
    if (!(await verifyPassword(u.password_hash, cur))) return show('رمز فعلی اشتباه است.' + layoutHint(cur));
  }

  const canRename = u.role_key !== 'employee';
  const newName = canRename ? clean(b.username, 32) : u.username;
  const newPw = String(b.new || '');
  const rep = String(b.repeat || '');

  if (u.must_change && !newPw) return show('برای ادامه باید یک رمز جدید انتخاب کنید.');
  if (canRename) {
    if (!USERNAME_RE.test(newName)) return show('نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی/عدد/نقطه/خط‌تیره/زیرخط باشد.');
    if (db.prepare('SELECT 1 FROM users WHERE username=? AND id<>?').get(newName, u.id)) return show('این نام کاربری قبلاً استفاده شده است.');
  }
  let hash = u.password_hash;
  if (newPw) {
    if (newPw !== rep) return show('تکرار رمز جدید مطابقت ندارد.');
    const prob = passwordProblem(newPw);
    if (prob) return show(prob + layoutHint(newPw));
    if (await verifyPassword(u.password_hash, newPw)) return show('رمز جدید باید با رمز فعلی متفاوت باشد.');
    hash = await hashPassword(newPw);
  }
  db.prepare('UPDATE users SET username=?, password_hash=?, must_change=0 WHERE id=?').run(newName, hash, u.id);
  if (newPw) S.refreshSessionsAfterPasswordChange(req, hash);
  S.audit(req, 'account_updated', `${u.username}${newName !== u.username ? ' -> ' + newName : ''}${newPw ? ' (password)' : ''}`);
  req.flash('ok', 'اطلاعات حساب ذخیره شد.');
  res.redirect('/');
});

const PAGES = [
  ['dashboard.view', '/admin'], ['employees.view', '/admin/employees'], ['tickets.view', '/admin/tickets'],
  ['catalog.manage', '/admin/resources'], ['audit.view', '/admin/audit'], ['users.manage', '/admin/users'],
];

router.get('/', S.login, (req, res) => {
  for (const [p, url] of PAGES) if (req.can(p)) return res.redirect(url);
  if (req.user.employee_id) return res.redirect('/me');
  return res.status(403).render('error', { code: 403, msg: 'برای حساب شما هنوز نقش یا مجوزی تعریف نشده است. با مدیر سامانه تماس بگیرید.' });
});

module.exports = router;
