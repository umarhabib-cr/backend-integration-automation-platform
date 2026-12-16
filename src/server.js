require('dotenv').config();
const app = require('./app');
const { initDb, pool } = require('./db');
const mongoose = require('mongoose');
const { connection } = require('./queue');
const { bcrypt } = require('./auth');
const crypto = require('node:crypto');
const { validateProductionConfig } = require('./config');

async function start() {
  if (!process.env.JWT_SECRET || !process.env.AUTOMATION_SERVICE_TOKEN) throw new Error('JWT_SECRET and AUTOMATION_SERVICE_TOKEN must be configured');
  validateProductionConfig();
  const email = process.env.BOOTSTRAP_ADMIN_EMAIL;
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  if (password && Buffer.byteLength(password, 'utf8') > 72) throw new Error('BOOTSTRAP_ADMIN_PASSWORD must not exceed bcrypt\'s 72-byte limit');
  if (email && !/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email)) throw new Error('BOOTSTRAP_ADMIN_EMAIL must be a valid email address');
  await initDb();
  if (email && password) {
    const existing = await pool.query('SELECT id FROM users WHERE email=$1', [email.toLowerCase()]);
    if (!existing.rowCount) await pool.query('INSERT INTO users(id,email,password_hash,role) VALUES($1,$2,$3,$4)', [crypto.randomUUID(), email.toLowerCase(), await bcrypt.hash(password, 12), 'admin']);
  }
  const port = Number(process.env.PORT || 3000);
  const server = app.listen(port, () => console.log(`API listening on ${port}`));
  let shuttingDown = false;
  async function shutdown() {
    if (shuttingDown) return;
    shuttingDown = true;
    await new Promise(resolve => server.close(resolve));
    await Promise.allSettled([pool.end(), mongoose.disconnect(), connection.quit()]);
  }
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
start().catch(error => { console.error(error); process.exit(1); });
