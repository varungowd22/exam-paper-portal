'use strict';
const { createApp } = require('./src/app');
const PORT = Number(process.env.PORT) || 3000;
createApp().listen(PORT, () => {
  console.log(`Secure Paper Delivery portal running at http://localhost:${PORT}`);
  console.log('Demo logins: board.admin / Board@2026 · officer.47 / Centre@2026 · auditor.demo / Audit@2026');
});
