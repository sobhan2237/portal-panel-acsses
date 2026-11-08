'use strict';
const express = require('express');
const db = require('../db');
const { clean, toInt, now, TICKET_STATUS } = require('../util');
const S = require('../security');
const A = require('../access');

const router = express.Router();

// ---------------- بخش کارمند ----------------
router.get('/me', S.login, (req, res) => {
  if (!req.user.employee_id) return res.render('me', { emp: null, grants: [], tickets: [] });
  const emp = db.prepare('SELECT * FROM employees WHERE id=?').get(req.user.employee_id);
  const tickets = db.prepare(
    `SELECT t.*, r.name AS resource_name, l.name AS level_name FROM tickets t
     JOIN resources r ON r.id=t.resource_id JOIN access_levels l ON l.id=t.level_id
     WHERE t.user_id=? ORDER BY t.id DESC`).all(req.user.id);
  res.render('me', { emp, grants: A.activeGrants(emp.id), tickets });
});

function ticketFormData(body = {}) {
  const lv = A.levelsByResource();
  const resources = db.prepare('SELECT * FROM resources WHERE active=1 ORDER BY category, name').all()
    .map((r) => ({ ...r, levels: lv[r.id] || [] })).filter((r) => r.levels.length);
  return { resources, body };
}

router.get('/tickets/new', S.login, (req, res) => {
  if (!req.user.employee_id) return S.forbidden(res);
  res.render('ticket_new', ticketFormData());
});

router.post('/tickets/new', S.login, (req, res) => {
  if (!req.user.employee_id) return S.forbidden(res);
  const b = req.body || {};
  const resId = toInt(b.resource_id), levelId = toInt(b.level_id);
  const just = clean(b.justification, 1000);
  const empId = req.user.employee_id;
  const fail = (msg) => res.render('ticket_new', { ...ticketFormData(b), error: msg });

  const emp = db.prepare('SELECT status FROM employees WHERE id=?').get(empId);
  const resource = db.prepare('SELECT * FROM resources WHERE id=? AND active=1').get(resId);
  if (!emp || emp.status !== 'active') return fail('پروفایل شما فعال نیست.');
  if (!resource) return fail('منبع انتخاب‌شده معتبر نیست.');
  if (!A.levelAllowed(resId, levelId)) return fail('سطح دسترسی انتخاب‌شده برای این منبع معتبر نیست.');
  if (just.length < 10) return fail('دلیل درخواست را حداقل در ۱۰ کاراکتر توضیح دهید.');

  const want = db.prepare('SELECT rank FROM access_levels WHERE id=?').get(levelId);
  const cur = db.prepare(
    `SELECT l.name, l.rank FROM grants gr JOIN access_levels l ON l.id=gr.level_id
     WHERE gr.employee_id=? AND gr.resource_id=? AND gr.revoked_at IS NULL`).get(empId, resId);
  if (cur && cur.rank >= want.rank) return fail(`شما از قبل سطح «${cur.name}» (یا بالاتر) این منبع را دارید.`);
  if (db.prepare("SELECT 1 FROM tickets WHERE employee_id=? AND resource_id=? AND status='open'").get(empId, resId)) {
    return fail('برای این منبع یک تیکت باز دارید؛ تا بررسی آن منتظر بمانید.');
  }
  const id = db.prepare('INSERT INTO tickets(employee_id,user_id,resource_id,level_id,justification,created_at) VALUES(?,?,?,?,?,?)')
    .run(empId, req.user.id, resId, levelId, just, now()).lastInsertRowid;
  S.audit(req, 'ticket_created', `#${id} ${resource.name}`);
  req.flash('ok', 'درخواست شما ثبت شد و پس از بررسی نتیجه اعلام می‌شود.');
  res.redirect(`/tickets/${id}`);
});

function getTicket(req, res) {
  const t = db.prepare(
    `SELECT t.*, r.name AS resource_name, l.name AS level_name, e.full_name, e.personnel_code, e.department
     FROM tickets t JOIN resources r ON r.id=t.resource_id JOIN access_levels l ON l.id=t.level_id
     JOIN employees e ON e.id=t.employee_id WHERE t.id=?`).get(toInt(req.params.id));
  if (!t || (t.user_id !== req.user.id && !req.can('tickets.view') && !req.can('tickets.decide'))) {
    res.status(404).render('error', { code: 404, msg: 'تیکت پیدا نشد.' });
    return null;
  }
  return t;
}

router.get('/tickets/:id', S.login, (req, res) => {
  const t = getTicket(req, res);
  if (!t) return;
  const levels = A.levelsByResource()[t.resource_id] || [];
  res.render('ticket_view', { t, levels });
});

router.post('/tickets/:id/cancel', S.login, (req, res) => {
  const t = getTicket(req, res);
  if (!t) return;
  if (t.user_id !== req.user.id) {
    req.flash('bad', 'فقط صاحب تیکت می‌تواند آن را لغو کند.');
  } else if (t.status !== 'open') {
    req.flash('bad', 'این تیکت دیگر باز نیست.');
  } else {
    const r = db.prepare("UPDATE tickets SET status='cancelled', decided_at=?, decided_by=? WHERE id=? AND status='open'")
      .run(now(), req.user.username, t.id);
    if (r.changes) {
      S.audit(req, 'ticket_cancelled', `#${t.id}`);
      req.flash('ok', 'تیکت لغو شد.');
    } else {
      req.flash('bad', 'این تیکت قبلاً بررسی شده است.');
    }
  }
  res.redirect(`/tickets/${t.id}`);
});

// ---------------- بخش مدیریت ----------------
router.get('/admin/tickets', S.perm('tickets.view'), (req, res) => {
  const st = String(req.query.status || 'open');
  let sql = `SELECT t.*, r.name AS resource_name, l.name AS level_name, e.full_name, e.department FROM tickets t
             JOIN resources r ON r.id=t.resource_id JOIN access_levels l ON l.id=t.level_id
             JOIN employees e ON e.id=t.employee_id`;
  const args = [];
  if (TICKET_STATUS[st]) { sql += ' WHERE t.status=?'; args.push(st); }
  sql += ' ORDER BY t.id DESC LIMIT 300';
  res.render('admin/tickets', { rows: db.prepare(sql).all(...args), st });
});

router.post('/admin/tickets/:id/decide', S.perm('tickets.decide'), (req, res) => {
  const t = getTicket(req, res);
  if (!t) return;
  const back = `/tickets/${t.id}`;
  if (t.status !== 'open') { req.flash('bad', 'این تیکت قبلاً بررسی شده است.'); return res.redirect(back); }
  const b = req.body || {};
  const comment = clean(b.comment, 500);
  const by = req.user.username;

  if (b.action === 'approve') {
    const levelId = toInt(b.level_id) || t.level_id;
    const emp = db.prepare('SELECT status FROM employees WHERE id=?').get(t.employee_id);
    if (!emp || emp.status !== 'active') {
      req.flash('bad', 'کارمند پیدا نشد یا غیرفعال است.');
      return res.redirect(back);
    }
    if (!A.levelAllowed(t.resource_id, levelId)) {
      req.flash('bad', 'سطح دسترسی انتخاب‌شده برای این منبع معتبر نیست.');
      return res.redirect(back);
    }
    const want = db.prepare('SELECT id, name, rank FROM access_levels WHERE id=?').get(levelId);
    const cur = db.prepare(
      `SELECT l.name, l.rank FROM grants gr JOIN access_levels l ON l.id=gr.level_id
       WHERE gr.employee_id=? AND gr.resource_id=? AND gr.revoked_at IS NULL`).get(t.employee_id, t.resource_id);
    if (cur && want && cur.rank > want.rank) {
      req.flash('bad', `کارمند الان سطح «${cur.name}» دارد؛ تأیید با سطح پایین‌تر («${want.name}») دسترسی را کاهش می‌دهد. سطح بالاتر انتخاب کنید یا دسترسی را دستی تغییر دهید.`);
      return res.redirect(back);
    }
    let applied = false;
    try {
      db.transaction(() => {
        const open = db.prepare("SELECT id FROM tickets WHERE id=? AND status='open'").get(t.id);
        if (!open) throw Object.assign(new Error('closed'), { code: 'TICKET_CLOSED' });
        A.applyGrant(t.employee_id, t.resource_id, levelId, by, 'ticket', t.id, comment);
        db.prepare("UPDATE tickets SET status='approved', level_id=?, admin_comment=?, decided_at=?, decided_by=? WHERE id=? AND status='open'")
          .run(levelId, comment, now(), by, t.id);
        applied = true;
      })();
    } catch (e) {
      if (e && e.code === 'TICKET_CLOSED') {
        req.flash('bad', 'این تیکت قبلاً بررسی شده است.');
        return res.redirect(back);
      }
      throw e;
    }
    if (!applied) { req.flash('bad', 'تأیید تیکت انجام نشد.'); return res.redirect(back); }
    S.audit(req, 'ticket_approved', `#${t.id} ${t.resource_name} -> ${t.full_name}`);
    req.flash('ok', 'تیکت تأیید و دسترسی اعمال شد.');
  } else if (b.action === 'reject') {
    if (!comment) { req.flash('bad', 'برای رد درخواست، دلیل را بنویسید.'); return res.redirect(back); }
    const r = db.prepare("UPDATE tickets SET status='rejected', admin_comment=?, decided_at=?, decided_by=? WHERE id=? AND status='open'")
      .run(comment, now(), by, t.id);
    if (!r.changes) { req.flash('bad', 'این تیکت قبلاً بررسی شده است.'); return res.redirect(back); }
    S.audit(req, 'ticket_rejected', `#${t.id} ${t.resource_name}`);
    req.flash('ok', 'تیکت رد شد.');
  } else {
    req.flash('bad', 'عملیات نامعتبر است؛ تأیید یا رد را انتخاب کنید.');
    return res.redirect(back);
  }
  res.redirect(req.can('tickets.view') ? '/admin/tickets' : back);
});

module.exports = router;
