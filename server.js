'use strict';
const { createApp } = require('./src/app');

const host = process.env.PORTAL_HOST || '127.0.0.1';
const port = parseInt(process.env.PORTAL_PORT || '3000', 10);

createApp().listen(port, host, () => {
  console.log(`[portal] http://${host}:${port}`);
});
