const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { requireScope, allow, authenticate, signToken } = require('../src/auth');
const { encryptJson, decryptJson } = require('../src/secrets');

function invoke(middleware, user) {
  const req = { user };
  let statusCode = 200;
  let body;
  let nextCalled = false;
  const res = { status(code) { statusCode = code; return this; }, json(value) { body = value; return this; } };
  middleware(req, res, () => { nextCalled = true; });
  return { statusCode, body, nextCalled };
}

test('runtime supports required platform primitives', () => {
  assert.equal(typeof fetch, 'function');
  assert.equal(typeof crypto.randomUUID, 'function');
  assert.equal(crypto.createHash('sha256').update('platform').digest('hex').length, 64);
});

test('read scope rejects API keys without read access', () => {
  const result = invoke(requireScope('read'), { authType: 'api_key', scopes: ['write'] });
  assert.equal(result.statusCode, 403);
  assert.equal(result.nextCalled, false);
});

test('read scope accepts API keys with read access', () => {
  const result = invoke(requireScope('read'), { authType: 'api_key', scopes: ['read'] });
  assert.equal(result.nextCalled, true);
});

test('write operations reject API keys without write access', () => {
  const result = invoke(allow('admin', 'operator'), { authType: 'api_key', role: 'operator', scopes: ['read'] });
  assert.equal(result.statusCode, 403);
  assert.equal(result.nextCalled, false);
});

test('JWT-authenticated operators are governed by role, not API key scopes', () => {
  const result = invoke(allow('admin', 'operator'), { authType: 'jwt', role: 'operator' });
  assert.equal(result.nextCalled, true);
});


test('Bearer JWT authentication strips the authorization scheme', async () => {
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const token = signToken({ id: '00000000-0000-4000-8000-000000000001', role: 'operator', email: 'test@example.com' });
  const req = { get: name => name === 'authorization' ? 'Bearer ' + token : undefined };
  let statusCode = 200;
  let nextCalled = false;
  const res = { status(code) { statusCode = code; return this; }, json() { return this; } };
  await authenticate(req, res, () => { nextCalled = true; });
  assert.equal(statusCode, 200);
  assert.equal(nextCalled, true);
  assert.equal(req.user.role, 'operator');
});

test('production startup rejects weak placeholder secrets before connecting to services', () => {
  const { spawnSync } = require('node:child_process');
  const result = spawnSync(process.execPath, ['src/server.js'], {
    cwd: require('node:path').resolve(__dirname, '..'),
    encoding: 'utf8',
    timeout: 5000,
    env: {
      ...process.env,
      NODE_ENV: 'production',
      JWT_SECRET: 'short',
      AUTOMATION_SERVICE_TOKEN: 'a'.repeat(40),
      POSTGRES_PASSWORD: 'b'.repeat(40),
      BOOTSTRAP_ADMIN_EMAIL: 'admin@example.com',
      BOOTSTRAP_ADMIN_PASSWORD: 'Strong-Test-Password-123!',
      CORS_ORIGIN: 'https://app.example.com'
    }
  });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /JWT_SECRET must be a unique production secret/);
});


test('integration secrets are encrypted and authenticated with AES-256-GCM', () => {
  process.env.CONFIG_ENCRYPTION_KEY = 'ab'.repeat(32);
  const config = { targetUrl: 'https://hooks.example.com', signingSecret: 'secret-value' };
  const encrypted = encryptJson(config);
  assert.equal(encrypted.includes('secret-value'), false);
  assert.deepEqual(decryptJson(encrypted), config);
  const tampered = JSON.parse(encrypted);
  tampered.data = Buffer.from('tampered').toString('base64');
  assert.throws(() => decryptJson(JSON.stringify(tampered)));
});

test('configuration encryption rejects invalid key lengths', () => {
  process.env.CONFIG_ENCRYPTION_KEY = 'too-short';
  assert.throws(() => encryptJson({ secret: true }), /exactly 64 hexadecimal characters/);
});
