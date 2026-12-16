require('dotenv').config();
const app = require('./app');
const { initDb, pool } = require('./db');
const { bcrypt } = require('./auth');
const crypto = require('node:crypto');

async function start() {
  if (!process.env.JWT_SECRET || !process.env.AUTOMATION_SERVICE_TOKEN) throw new Error('JWT_SECRET and AUTOMATION_SERVICE_TOKEN must be configured');
  if (process.env.NODE_ENV === 'production') {
    const secrets = [
      ['JWT_SECRET', process.env.JWT_SECRET],
      ['AUTOMATION_SERVICE_TOKEN', process.env.AUTOMATION_SERVICE_TOKEN],
      ['POSTGRES_PASSWORD', process.env.POSTGRES_PASSWORD],
      ['MONGO_ROOT_PASSWORD', process.env.MONGO_ROOT_PASSWORD],
      ['REDIS_PASSWORD', process.env.REDIS_PASSWORD]
    ];
    for (const [name, value] of secrets) {
      if (!value || value.length < 32 || /replace|change|example|placeholder/i.test(value)) {
        throw new Error(`${name} must be a unique production secret of at least 32 characters`);
      }
    }
    if (!process.env.BOOTSTRAP_ADMIN_EMAIL || !process.env.BOOTSTRAP_ADMIN_PASSWORD || process.env.BOOTSTRAP_ADMIN_PASSWORD.length < 16) {
      throw new Error('Production bootstrap admin email and a password of at least 16 characters are required');
    }
    if (!/^[a-f0-9]{64}$/i.test(process.env.CONFIG_ENCRYPTION_KEY || '')) throw new Error('CONFIG_ENCRYPTION_KEY must be a 32-byte hexadecimal key in production');
    if (!process.env.CORS_ORIGIN) throw new Error('CORS_ORIGIN must be explicitly configured in production');
  }
  await initDb();
  const email = process.env.BOOTSTRAP_ADMIN_EMAIL;
  const password = process.env.BOOTSTRAP_ADMIN_PASSWORD;
  if (email && password) {
    const existing = await pool.query('SELECT id FROM users WHERE email=$1', [email.toLowerCase()]);
    if (!existing.rowCount) await pool.query('INSERT INTO users(id,email,password_hash,role) VALUES($1,$2,$3,$4)', [crypto.randomUUID(), email.toLowerCase(), await bcrypt.hash(password, 12), 'admin']);
  }
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => console.log(`API listening on ${port}`));
}
start().catch(error => { console.error(error); process.exit(1); });
