'use strict';
const crypto = require('crypto');

const pad = (n) => String(n).padStart(2, '0');

function now(d = new Date()) {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
         `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}
const plusMinutes = (m) => now(new Date(Date.now() + m * 60000));

// تبدیل تاریخ میلادی به شمسی
function g2j(gy, gm, gd) {
  const gdm = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
  const gy2 = gm > 2 ? gy + 1 : gy;
  let days = 355666 + 365 * gy + Math.floor((gy2 + 3) / 4) - Math.floor((gy2 + 99) / 100) +
             Math.floor((gy2 + 399) / 400) + gd + gdm[gm - 1];
  let jy = -1595 + 33 * Math.floor(days / 12053);
  days %= 12053;
  jy += 4 * Math.floor(days / 1461);
  days %= 1461;
  if (days > 365) { jy += Math.floor((days - 1) / 365); days = (days - 1) % 365; }
  let jm, jd;
  if (days < 186) { jm = 1 + Math.floor(days / 31); jd = 1 + (days % 31); }
  else { jm = 7 + Math.floor((days - 186) / 30); jd = 1 + ((days - 186) % 30); }
  return [jy, jm, jd];
}

function jdate(value, withTime = true) {
  if (!value) return '—';
  const m = /^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2})/.exec(value);
  if (!m) return value;
  const [jy, jm, jd] = g2j(+m[1], +m[2], +m[3]);
  const s = `${jy}/${pad(jm)}/${pad(jd)}`;
  return withTime ? `${s} ${m[4]}:${m[5]}` : s;
}

const clean = (s, n = 200) => String(s ?? '').trim().slice(0, n);
const toInt = (v) => { const n = parseInt(v, 10); return Number.isInteger(n) ? n : null; };

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/;

function passwordProblem(pw) {
  if (pw.length < 10) return 'رمز عبور باید حداقل ۱۰ کاراکتر باشد.';
  if (!/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return 'رمز عبور باید شامل حروف انگلیسی و عدد باشد.';
  return null;
}

function genPassword(n = 14) {
  const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  for (;;) {
    let pw = '';
    for (let i = 0; i < n; i++) pw += alphabet[crypto.randomInt(alphabet.length)];
    if (/[A-Za-z]/.test(pw) && /\d/.test(pw)) return pw;
  }
}

// جلوگیری از CSV-injection در خروجی
const csvSafe = (v) => {
  const s = v == null ? '' : String(v);
  return /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
};
const csvCell = (v) => {
  const s = csvSafe(v);
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};

// پارسر ساده CSV (RFC 4180)
function parseCsv(text) {
  const rows = [];
  let row = [], field = '', inQ = false;
  text = text.replace(/^\uFEFF/, '');
  const first = text.split(/\r?\n/, 1)[0];
  const cnt = (ch) => first.split(ch).length - 1;
  const delim = cnt(';') > cnt(',') ? ';' : (cnt('\t') > cnt(',') ? '\t' : ',');
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQ) {
      if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else inQ = false; }
      else field += c;
    } else if (c === '"') inQ = true;
    else if (c === delim) { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.some((x) => x.trim() !== '')) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((x) => x.trim() !== '')) rows.push(row);
  return rows;
}

const TICKET_STATUS = {
  open: ['در انتظار بررسی', 'warn'],
  approved: ['تأیید شده', 'ok'],
  rejected: ['رد شده', 'bad'],
  cancelled: ['لغو شده', 'muted'],
};

module.exports = { now, plusMinutes, g2j, jdate, clean, toInt, USERNAME_RE, passwordProblem,
  genPassword, csvCell, parseCsv, TICKET_STATUS };
