'use strict';
// مجوزهای «نقش‌های سامانه» (چه کسی در خود سامانه چه کاری می‌تواند بکند).
// این‌ها کاملاً جدا از «سطوح دسترسی منابع» هستند (VPN، سرور فایل و ...).
// مجوزهای adminOnly فقط در اختیار نقش «مدیر سامانه» است و به نقش دیگری قابل اعطا نیست.
const PERMS = [
  { key: 'dashboard.view',  label: 'مشاهده داشبورد',                       group: 'عمومی' },
  { key: 'employees.view',  label: 'مشاهده فهرست و پروفایل کارمندان',       group: 'کارمندان' },
  { key: 'employees.edit',  label: 'ثبت، ویرایش، ورود گروهی و خروج کارمند', group: 'کارمندان' },
  { key: 'access.edit',     label: 'ویرایش فرم سطح دسترسی کارمندان',        group: 'دسترسی' },
  { key: 'accounts.manage', label: 'ساخت/ریست/مسدودسازی حساب کارمندان',     group: 'دسترسی' },
  { key: 'tickets.view',    label: 'مشاهده همه تیکت‌ها',                     group: 'تیکت' },
  { key: 'tickets.decide',  label: 'تأیید یا رد تیکت',                       group: 'تیکت' },
  { key: 'catalog.manage',  label: 'مدیریت منابع و سطوح دسترسی',            group: 'کاتالوگ' },
  { key: 'audit.view',      label: 'مشاهده گزارش رویدادها',                  group: 'گزارش' },
  { key: 'export.run',      label: 'دریافت خروجی CSV',                       group: 'گزارش' },
  { key: 'users.manage',    label: 'مدیریت کاربران سامانه',                  group: 'مدیریت', adminOnly: true },
  { key: 'roles.manage',    label: 'مدیریت نقش‌ها و مجوزها',                 group: 'مدیریت', adminOnly: true },
];

const ASSIGNABLE = PERMS.filter((p) => !p.adminOnly);
const ASSIGNABLE_KEYS = new Set(ASSIGNABLE.map((p) => p.key));

const groups = (list) => {
  const m = new Map();
  for (const p of list) { if (!m.has(p.group)) m.set(p.group, []); m.get(p.group).push(p); }
  return [...m.entries()];
};

module.exports = { PERMS, ASSIGNABLE, ASSIGNABLE_KEYS, groups };
