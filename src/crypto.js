'use strict';
const crypto = require('crypto');

const N = 16384, R = 8, P = 1, KEYLEN = 64;

function hashPasswordSync(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(pw, salt, KEYLEN, { N, r: R, p: P });
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${h.toString('base64')}`;
}

const scryptAsync = (pw, salt, n, r, p, len) =>
  new Promise((resolve, reject) =>
    crypto.scrypt(pw, salt, len, { N: n, r, p }, (e, k) => (e ? reject(e) : resolve(k))));

async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = await scryptAsync(pw, salt, N, R, P, KEYLEN);
  return `scrypt$${N}$${R}$${P}$${salt.toString('base64')}$${h.toString('base64')}`;
}

async function verifyPassword(stored, pw) {
  const [alg, n, r, p, s, h] = String(stored).split('$');
  if (alg !== 'scrypt' || !h) return false;
  const expected = Buffer.from(h, 'base64');
  const got = await scryptAsync(pw, Buffer.from(s, 'base64'), +n, +r, +p, expected.length);
  return got.length === expected.length && crypto.timingSafeEqual(got, expected);
}

// برای یکسان‌سازی زمان پاسخ وقتی کاربر وجود ندارد
const DUMMY_HASH = hashPasswordSync('dummy-timing-password');

const sha256 = (t) => crypto.createHash('sha256').update(t).digest('hex');
const token = (n = 32) => crypto.randomBytes(n).toString('base64url');
function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? '')), y = Buffer.from(String(b ?? ''));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

module.exports = { hashPassword, hashPasswordSync, verifyPassword, DUMMY_HASH, sha256, token, safeEqual };
