function validateProductionConfig(env = process.env) {
  if (env.NODE_ENV !== 'production') return;

  const secrets = [
    ['JWT_SECRET', env.JWT_SECRET],
    ['AUTOMATION_SERVICE_TOKEN', env.AUTOMATION_SERVICE_TOKEN],
    ['POSTGRES_PASSWORD', env.POSTGRES_PASSWORD],
    ['MONGO_ROOT_PASSWORD', env.MONGO_ROOT_PASSWORD],
    ['REDIS_PASSWORD', env.REDIS_PASSWORD]
  ];
  for (const [name, value] of secrets) {
    if (!value || value.length < 32 || /replace|change|example|placeholder/i.test(value)) {
      throw new Error(`${name} must be a unique production secret of at least 32 characters`);
    }
  }
  if (new Set([...secrets.map(([, value]) => value), env.CONFIG_ENCRYPTION_KEY]).size !== secrets.length + 1) {
    throw new Error('Production application and database secrets must all be different');
  }

  try {
    const postgresUrl = new URL(env.DATABASE_URL);
    const mongoUrl = new URL(env.MONGODB_URI);
    const redisUrl = new URL(env.REDIS_URL);
    if (postgresUrl.password !== env.POSTGRES_PASSWORD
      || mongoUrl.password !== env.MONGO_ROOT_PASSWORD
      || mongoUrl.username !== env.MONGO_ROOT_USERNAME
      || redisUrl.password !== env.REDIS_PASSWORD) {
      throw new Error('Database connection strings do not match their configured credentials');
    }
  } catch (error) {
    if (error.message === 'Database connection strings do not match their configured credentials') throw error;
    throw new Error('DATABASE_URL, MONGODB_URI and REDIS_URL must be valid production connection strings');
  }
  if (!env.BOOTSTRAP_ADMIN_EMAIL || !env.BOOTSTRAP_ADMIN_PASSWORD || env.BOOTSTRAP_ADMIN_PASSWORD.length < 16) {
    throw new Error('Production bootstrap admin email and a password of at least 16 characters are required');
  }
  if ([...secrets.map(([, value]) => value), env.CONFIG_ENCRYPTION_KEY].includes(env.BOOTSTRAP_ADMIN_PASSWORD)) {
    throw new Error('Bootstrap admin password must be different from all application, database and encryption secrets');
  }
  if (!/^[a-f0-9]{64}$/i.test(env.CONFIG_ENCRYPTION_KEY || '')) {
    throw new Error('CONFIG_ENCRYPTION_KEY must be a 32-byte hexadecimal key in production');
  }
  if (!env.CORS_ORIGIN) throw new Error('CORS_ORIGIN must be explicitly configured in production');

  const origins = env.CORS_ORIGIN.split(',').map(value => value.trim()).filter(Boolean);
  if (!origins.length || origins.includes('*')) {
    throw new Error('Production CORS_ORIGIN must contain explicit HTTPS origins, not a wildcard');
  }
  for (const origin of origins) {
    let parsed;
    try { parsed = new URL(origin); } catch {
      throw new Error('Every production CORS origin must be a valid HTTPS origin');
    }
    if (parsed.protocol !== 'https:' || parsed.origin !== origin) {
      throw new Error('Every production CORS origin must be an exact HTTPS origin without a path or trailing slash');
    }
  }
}

module.exports = { validateProductionConfig };
