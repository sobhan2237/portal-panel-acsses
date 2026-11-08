'use strict';
const express = require('express');
const db = require('../db');
const { clean, toInt } = require('../util');
const S = require('../security');

const router = express.Router();

// ---------- سطوح دسترسی (کاتالوگ مستقل) ----------
router.get('/admin/levels', S.perm('catalog.manage'), (req, res) => {
  const rows = db.prepare(
    `SELECT l.*, (SELECT COUNT(*) FROM resource_levels rl WHERE rl.level_id=l.id) AS resources,
            (SELECT COUNT(*) FROM grants g WHERE g.level_id=l.id AND g.revoked_at IS NULL) AS grants
     FROM access_levels l ORDER BY l.active DESC, l.rank, l.name`).all();
  res.render('admin/levels', { rows });
});

function levelFields(b = {}) {
  return { name: clean(b.name, 40), description: clean(b.description, 200), rank: Math.min(Math.max(toInt(b.rank) ?? 1, 1), 99) };
}

router.post('/admin/levels', S.perm('catalog.manage'), (req, res) => {
  const f = levelFields(req.body);
  if (!f.name) req.flash('bad', 'نام سطح الزامی است.');
  else if (db.prepare('SELECT 1 FROM access_levels WHERE name=?').get(f.name)) req.flash('bad', 'سطحی با این نام وجود دارد.');
  else {
    db.prepare('INSERT INTO access_levels(name,description,rank) VALUES(@name,@description,@rank)').run(f);
    S.audit(req, 'level_created', f.name);
    req.flash('ok', 'سطح دسترسی اضافه شد.');
  }
  res.redirect('/admin/levels');
});

router.post('/admin/levels/:id', S.perm('catalog.manage'), (req, res) => {
  const id = toInt(req.params.id);
  const f = levelFields(req.body);
  if (!db.prepare('SELECT 1 FROM access_levels WHERE id=?').get(id)) return res.redirect('/admin/levels');
  if (!f.name) req.flash('bad', 'نام سطح الزامی است.');
  else if (db.prepare('SELECT 1 FROM access_levels WHERE name=? AND id<>?').get(f.name, id)) req.flash('bad', 'سطحی با این نام وجود دارد.');
  else {
    db.prepare('UPDATE access_levels SET name=@name, description=@description, rank=@rank, active=@active WHERE id=@id')
      .run({ ...f, active: (req.body || {}).active ? 1 : 0, id });
    S.audit(req, 'level_updated', f.name);
    req.flash('ok', 'سطح ذخیره شد.');
  }
  res.redirect('/admin/levels');
});

// ---------- منابع ----------
function checkedLevels(b) {
  const valid = new Set(db.prepare('SELECT id FROM access_levels').all().map((l) => l.id));
  return [...valid].filter((id) => (b || {})[`lv_${id}`]);
}

function setResourceLevels(resId, levelIds) {
  db.prepare('DELETE FROM resource_levels WHERE resource_id=?').run(resId);
  const ins = db.prepare('INSERT INTO resource_levels(resource_id,level_id) VALUES(?,?)');
  levelIds.forEach((l) => ins.run(resId, l));
}

router.get('/admin/resources', S.perm('catalog.manage'), (req, res) => {
  const levels = db.prepare('SELECT * FROM access_levels WHERE active=1 ORDER BY rank, name').all();
  const rows = db.prepare(
    `SELECT r.*, (SELECT COUNT(*) FROM grants g WHERE g.resource_id=r.id AND g.revoked_at IS NULL) AS n
     FROM resources r ORDER BY r.active DESC, r.category, r.name`).all();
  const links = {};
  db.prepare('SELECT * FROM resource_levels').all().forEach((x) => { (links[x.resource_id] ||= new Set()).add(x.level_id); });
  res.render('admin/resources', { rows, levels, links });
});

router.post('/admin/resources', S.perm('catalog.manage'), (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 80);
  const lv = checkedLevels(b);
  if (!name || !lv.length) req.flash('bad', 'نام منبع و حداقل یک سطح دسترسی لازم است.');
  else if (db.prepare('SELECT 1 FROM resources WHERE name=?').get(name)) req.flash('bad', 'منبعی با این نام وجود دارد.');
  else {
    db.transaction(() => {
      const id = db.prepare('INSERT INTO resources(name,category,description) VALUES(?,?,?)')
        .run(name, clean(b.category, 50), clean(b.description, 300)).lastInsertRowid;
      setResourceLevels(id, lv);
    })();
    S.audit(req, 'resource_created', name);
    req.flash('ok', 'منبع اضافه شد.');
  }
  res.redirect('/admin/resources');
});

router.post('/admin/resources/:id', S.perm('catalog.manage'), (req, res) => {
  const id = toInt(req.params.id);
  const b = req.body || {};
  const name = clean(b.name, 80);
  const lv = checkedLevels(b);
  if (!db.prepare('SELECT 1 FROM resources WHERE id=?').get(id)) return res.redirect('/admin/resources');
  if (!name || !lv.length) req.flash('bad', 'نام منبع و حداقل یک سطح دسترسی لازم است.');
  else if (db.prepare('SELECT 1 FROM resources WHERE name=? AND id<>?').get(name, id)) req.flash('bad', 'منبعی با این نام وجود دارد.');
  else {
    db.transaction(() => {
      db.prepare('UPDATE resources SET name=?, category=?, description=?, active=? WHERE id=?')
        .run(name, clean(b.category, 50), clean(b.description, 300), b.active ? 1 : 0, id);
      setResourceLevels(id, lv);
    })();
    S.audit(req, 'resource_updated', name);
    req.flash('ok', 'منبع ذخیره شد.');
  }
  res.redirect('/admin/resources');
});

module.exports = router;
