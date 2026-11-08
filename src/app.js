'use strict';
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const path = require('path');
const S = require('./security');

function createApp() {
  const app = express();
  app.set('view engine', 'ejs');
  app.set('views', path.join(__dirname, '..', 'views'));
  app.set('trust proxy', process.env.PORTAL_TRUST_PROXY === '1');
  app.disable('x-powered-by');

  app.use(helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'self'"], 'img-src': ["'self'", 'data:'], 'style-src': ["'self'"],
        'font-src': ["'self'"], 'script-src': ["'self'"], 'frame-ancestors': ["'none'"],
        'form-action': ["'self'"], 'base-uri': ["'none'"],
      },
    },
    referrerPolicy: { policy: 'same-origin' },
    hsts: S.SECURE,
  }));

  app.use('/static', express.static(path.join(__dirname, '..', 'public'), { maxAge: '1h' }));
  app.use((req, res, next) => { res.set('Cache-Control', 'no-store'); next(); });

  app.use(express.urlencoded({ extended: false, limit: '1mb' }));
  app.use(cookieParser());
  app.use((req, res, next) => { // مقادیر پیش‌فرض قالب‌ها (برای صفحات خطا)
    res.locals.user = null; res.locals.can = () => false; res.locals.csrf = '';
    res.locals.takeFlash = () => []; next();
  });
  app.use(S.loadSession);
  app.use(S.locals);
  app.use(S.csrfGuard);
  app.use(S.mustChangeGuard);

  app.use(require('./routes/auth'));
  app.use(require('./routes/tickets'));
  app.use(require('./routes/employees'));
  app.use(require('./routes/catalog'));
  app.use(require('./routes/system'));

  app.use((req, res) => res.status(404).render('error', { code: 404, msg: 'صفحه پیدا نشد.' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    console.error('[portal] error:', err);
    if (res.headersSent) return;
    res.status(500).render('error', { code: 500, msg: 'خطای داخلی سرور.' });
  });
  return app;
}

module.exports = { createApp };
