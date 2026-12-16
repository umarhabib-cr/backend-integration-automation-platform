#!/usr/bin/env node
const crypto = require('node:crypto');
const fs = require('node:fs');

const envPath = process.argv[2] || '.env';
if (!fs.existsSync(envPath)) {
  console.error('Missing .env. Copy .env.example to .env first.');
  process.exit(1);
}

let content = fs.readFileSync(envPath, 'utf8');
const randomSecret = () => crypto.randomBytes(32).toString('hex');
const postgresPassword = randomSecret();
const mongoPassword = randomSecret();
const redisPassword = randomSecret();

const values = {
  JWT_SECRET: randomSecret(),
  POSTGRES_PASSWORD: postgresPassword,
  DATABASE_URL: `postgres://platform:${postgresPassword}@postgres:5432/integration_platform`,
  MONGO_ROOT_USERNAME: 'platform',
  MONGO_ROOT_PASSWORD: mongoPassword,
  MONGODB_URI: `mongodb://platform:${mongoPassword}@mongo:27017/integration_platform?authSource=admin`,
  REDIS_PASSWORD: redisPassword,
  REDIS_URL: `redis://:${redisPassword}@redis:6379`,
  AUTOMATION_SERVICE_TOKEN: randomSecret(),
  CONFIG_ENCRYPTION_KEY: randomSecret()
};

for (const [key, value] of Object.entries(values)) {
  const line = new RegExp(`^${key}=.*$`, 'm');
  if (line.test(content)) content = content.replace(line, `${key}=${value}`);
  else content += `${content.endsWith('\n') ? '' : '\n'}${key}=${value}\n`;
}

fs.writeFileSync(envPath, content, { mode: 0o600 });
try { fs.chmodSync(envPath, 0o600); } catch {}
console.log(`Generated unique application and database secrets in ${envPath}.`);
console.log('Set BOOTSTRAP_ADMIN_PASSWORD and CORS_ORIGIN before starting the platform.');
console.log('Do not rerun this after creating data: rotating CONFIG_ENCRYPTION_KEY makes existing integration secrets unreadable.');
