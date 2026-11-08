'use strict';

class Client {
  constructor(base) { this.base = base; this.jar = {}; }
  async raw(p, { method = 'GET', form, headers: extra } = {}) {
    const headers = { ...(extra || {}) };
    const c = Object.entries(this.jar).map(([k, v]) => `${k}=${v}`).join('; ');
    if (c) headers.cookie = c;
    let body;
    if (form) {
      headers['content-type'] = 'application/x-www-form-urlencoded';
      const sp = new URLSearchParams();
      for (const [k, v] of Object.entries(form)) (Array.isArray(v) ? v : [v]).forEach((x) => sp.append(k, x));
      body = sp.toString();
    }
    const r = await fetch(this.base + p, { method, headers, body, redirect: 'manual' });
    for (const sc of r.headers.getSetCookie()) {
      const kv = sc.split(';')[0];
      const i = kv.indexOf('=');
      const k = kv.slice(0, i), v = kv.slice(i + 1);
      if (v === '' || /expires=Thu, 01 Jan 1970/i.test(sc)) delete this.jar[k]; else this.jar[k] = v;
    }
    return r;
  }
  async follow(r) {
    let n = 0;
    while ([301, 302, 303].includes(r.status) && n++ < 5) r = await this.raw(r.headers.get('location'));
    return { status: r.status, text: await r.text(), headers: r.headers };
  }
  get(p) { return this.raw(p).then((r) => this.follow(r)); }
  async token(page) {
    const { text } = await this.get(page);
    const m = /name="_csrf" value="([^"]+)"/.exec(text) || /name="_lt" value="([^"]+)"/.exec(text);
    return m && m[1];
  }
  // POST با توکن CSRF خودکار؛ نتیجه با دنبال‌کردن ریدایرکت
  async post(p, form = {}, { page = '/account', noFollow = false } = {}) {
    const f = { ...form, _csrf: await this.token(page) };
    const r = await this.raw(p, { method: 'POST', form: f });
    return noFollow ? { status: r.status, text: await r.text(), headers: r.headers } : this.follow(r);
  }
  async login(u, pw) {
    const _lt = await this.token('/login');
    const r = await this.raw('/login', { method: 'POST', form: { username: u, password: pw, _lt } });
    return this.follow(r);
  }
}

module.exports = { Client };
