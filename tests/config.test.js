const test = require('node:test');
const assert = require('node:assert/strict');
const { validateProductionConfig } = require('../src/config');

function validProductionEnv(overrides = {}) {
  return {
    NODE_ENV: 'production',
    JWT_SECRET: 'a'.repeat(64),
    AUTOMATION_SERVICE_TOKEN: 'b'.repeat(64),
    POSTGRES_PASSWORD: 'c'.repeat(64),
    MONGO_ROOT_PASSWORD: 'd'.repeat(64),
    REDIS_PASSWORD: 'e'.repeat(64),
    DATABASE_URL: 'postgres://platform:' + 'c'.repeat(64) + '@postgres:5432/integration_platform',
    MONGO_ROOT_USERNAME: 'platform',
    MONGODB_URI: 'mongodb://platform:' + 'd'.repeat(64) + '@mongo:27017/integration_platform?authSource=admin',
    REDIS_URL: 'redis://:' + 'e'.repeat(64) + '@redis:6379',
    BOOTSTRAP_ADMIN_EMAIL: 'admin@example.com',
    BOOTSTRAP_ADMIN_PASSWORD: 'Strong-Admin-Password-123!',
    CONFIG_ENCRYPTION_KEY: 'f'.repeat(64),
    CORS_ORIGIN: 'https://app.example.com,https://admin.example.com',
    ...overrides
  };
}

test('accepts distinct strong production secrets and exact HTTPS CORS origins', () => {
  assert.doesNotThrow(() => validateProductionConfig(validProductionEnv()));
});

test('rejects wildcard production CORS origins', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({ CORS_ORIGIN: '*' })), /not a wildcard/);
});

test('rejects non-HTTPS production CORS origins', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({ CORS_ORIGIN: 'http://app.example.com' })), /exact HTTPS origin/);
});

test('rejects production CORS origins containing paths', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({ CORS_ORIGIN: 'https://app.example.com/dashboard' })), /exact HTTPS origin/);
});

test('rejects mismatched database connection credentials', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({
    REDIS_URL: 'redis://:wrong-password@redis:6379'
  })), /connection strings do not match/);
});

test('rejects reused application and database secrets', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({ REDIS_PASSWORD: 'a'.repeat(64) })), /must all be different/);
});

test('rejects an encryption key reused as an application secret', () => {
  assert.throws(() => validateProductionConfig(validProductionEnv({ CONFIG_ENCRYPTION_KEY: 'a'.repeat(64) })), /must all be different/);
});

test('rejects a bootstrap password reused as the encryption key', () => {
  const password = 'f'.repeat(64);
  assert.throws(() => validateProductionConfig(validProductionEnv({
    CONFIG_ENCRYPTION_KEY: password,
    BOOTSTRAP_ADMIN_PASSWORD: password
  })), /Bootstrap admin password must be different/);
});

test('does not impose production restrictions in development', () => {
  assert.doesNotThrow(() => validateProductionConfig({ NODE_ENV: 'development' }));
});
