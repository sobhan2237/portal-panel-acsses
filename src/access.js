'use strict';
const db = require('./db');
const { now } = require('./util');

// اعطای سطح دسترسی: دسترسی فعال قبلی همان منبع بسته و دسترسی جدید ثبت می‌شود
const applyGrant = db.transaction((empId, resId, levelId, by, source = 'manual', ticketId = null, note = '') => {
  const t = now();
  db.prepare('UPDATE grants SET revoked_at=?, revoked_by=? WHERE employee_id=? AND resource_id=? AND revoked_at IS NULL')
    .run(t, by, empId, resId);
  db.prepare('INSERT INTO grants(employee_id,resource_id,level_id,granted_by,granted_at,source,ticket_id,note) VALUES(?,?,?,?,?,?,?,?)')
    .run(empId, resId, levelId, by, t, source, ticketId, note);
});

const revokeGrant = (empId, resId, by) =>
  db.prepare('UPDATE grants SET revoked_at=?, revoked_by=? WHERE employee_id=? AND resource_id=? AND revoked_at IS NULL')
    .run(now(), by, empId, resId);

const activeGrants = (empId) => db.prepare(
  `SELECT gr.*, r.name AS resource_name, r.category, l.name AS level_name, l.rank
   FROM grants gr JOIN resources r ON r.id=gr.resource_id JOIN access_levels l ON l.id=gr.level_id
   WHERE gr.employee_id=? AND gr.revoked_at IS NULL ORDER BY r.name`).all(empId);

// سطوح فعالِ مجاز برای هر منبع: { resource_id: [{id,name,rank}] }
function levelsByResource() {
  const rows = db.prepare(
    `SELECT rl.resource_id, l.id, l.name, l.rank FROM resource_levels rl
     JOIN access_levels l ON l.id=rl.level_id WHERE l.active=1 ORDER BY l.rank, l.name`).all();
  const m = {};
  for (const r of rows) (m[r.resource_id] ||= []).push({ id: r.id, name: r.name, rank: r.rank });
  return m;
}

const levelAllowed = (resId, levelId) =>
  !!db.prepare('SELECT 1 FROM resource_levels rl JOIN access_levels l ON l.id=rl.level_id ' +
               'WHERE rl.resource_id=? AND rl.level_id=? AND l.active=1').get(resId, levelId);

module.exports = { applyGrant, revokeGrant, activeGrants, levelsByResource, levelAllowed };
