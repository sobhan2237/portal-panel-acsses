'use strict';
const db = require('./db');

const adminRoleId = () => db.prepare("SELECT id FROM roles WHERE key='admin'").get().id;
const employeeRoleId = () => db.prepare("SELECT id FROM roles WHERE key='employee'").get().id;
const activeAdmins = () => db.prepare('SELECT COUNT(*) c FROM users WHERE role_id=? AND active=1').get(adminRoleId()).c;
const isAdminUser = (u) => u.role_id === adminRoleId();

// آیا این تغییر باعث می‌شود سامانه بدون هیچ مدیر فعالی بماند؟
function wouldLoseLastAdmin(target, changes = {}) {
  const roleId = changes.role_id ?? target.role_id;
  const active = changes.active ?? target.active;
  return isAdminUser(target) && target.active === 1 && activeAdmins() <= 1 &&
         (roleId !== target.role_id || !active);
}

module.exports = { adminRoleId, employeeRoleId, activeAdmins, isAdminUser, wouldLoseLastAdmin };
