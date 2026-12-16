const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { requireScope, allow, authenticate, signToken } = require('../src/auth');
const { encryptJson, decryptJson } = require('../src/secrets');
const { pool } = require('../src/db');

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

test('role authorization is independent from API key scope authorization', () => {
  const result = invoke(allow('admin', 'operator'), { authType: 'api_key', role: 'operator', scopes: ['read'] });
  assert.equal(result.nextCalled, true);
});

test('write operations reject API keys without write access', () => {
  const result = invoke(requireScope('write'), { authType: 'api_key', role: 'operator', scopes: ['read'] });
  assert.equal(result.statusCode, 403);
  assert.equal(result.nextCalled, false);
});

test('admin read operations accept read-only API keys', () => {
  const result = invoke(requireScope('read'), { authType: 'api_key', role: 'admin', scopes: ['read'] });
  assert.equal(result.nextCalled, true);
});

test('admin read operations reject write-only API keys', () => {
  const result = invoke(requireScope('read'), { authType: 'api_key', role: 'admin', scopes: ['write'] });
  assert.equal(result.statusCode, 403);
  assert.equal(result.nextCalled, false);
});

test('JWT-authenticated operators are governed by role, not API key scopes', () => {
  const result = invoke(allow('admin', 'operator'), { authType: 'jwt', role: 'operator' });
  assert.equal(result.nextCalled, true);
});


test('JWT tokens are signed with HS256 and reject other algorithms', async () => {
  const jwt = require('jsonwebtoken');
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const user = { id: '00000000-0000-4000-8000-000000000001', role: 'operator', email: 'test@example.com' };
  const valid = signToken(user);
  assert.equal(jwt.decode(valid, { complete: true }).header.alg, 'HS256');
  assert.equal(jwt.decode(valid).role, undefined);
  const invalid = jwt.sign({ sub: user.id, role: user.role, email: user.email }, process.env.JWT_SECRET, { algorithm: 'HS384' });
  const req = { get: name => name === 'authorization' ? 'Bearer ' + invalid : undefined };
  let statusCode = 200;
  let nextCalled = false;
  const res = { status(code) { statusCode = code; return this; }, json() { return this; } };
  await authenticate(req, res, () => { nextCalled = true; });
  assert.equal(statusCode, 401);
  assert.equal(nextCalled, false);
});

test('Bearer JWT authentication strips the authorization scheme and loads the current user', async () => {
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const user = { id: '00000000-0000-4000-8000-000000000001', role: 'operator', email: 'test@example.com' };
  const token = signToken(user);
  const req = { get: name => name === 'authorization' ? 'Bearer ' + token : undefined };
  let statusCode = 200;
  let nextCalled = false;
  const res = { status(code) { statusCode = code; return this; }, json() { return this; } };
  const originalQuery = pool.query;
  pool.query = async () => ({ rowCount: 1, rows: [user] });
  try {
    await authenticate(req, res, () => { nextCalled = true; });
  } finally {
    pool.query = originalQuery;
  }
  assert.equal(statusCode, 200);
  assert.equal(nextCalled, true);
  assert.equal(req.user.role, 'operator');
});

test('JWT role changes take effect immediately instead of trusting stale token claims', async () => {
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const id = '00000000-0000-4000-8000-000000000002';
  const token = signToken({ id, role: 'admin', email: 'demoted@example.com' });
  const req = { get: name => name === 'authorization' ? 'Bearer ' + token : undefined };
  const res = { status(code) { this.statusCode = code; return this; }, json(value) { this.body = value; return this; } };
  const originalQuery = pool.query;
  pool.query = async () => ({ rowCount: 1, rows: [{ id, role: 'viewer', email: 'demoted@example.com' }] });
  try {
    await authenticate(req, res, () => {});
  } finally {
    pool.query = originalQuery;
  }
  assert.equal(req.user.role, 'viewer');
  const authorization = invoke(allow('admin'), req.user);
  assert.equal(authorization.statusCode, 403);
});

test('JWT authentication rejects deleted users', async () => {
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const token = signToken({ id: '00000000-0000-4000-8000-000000000003', role: 'admin', email: 'deleted@example.com' });
  const req = { get: name => name === 'authorization' ? 'Bearer ' + token : undefined };
  const res = { status(code) { this.statusCode = code; return this; }, json(value) { this.body = value; return this; } };
  const originalQuery = pool.query;
  pool.query = async () => ({ rowCount: 0, rows: [] });
  try {
    await authenticate(req, res, () => assert.fail('deleted user must not authenticate'));
  } finally {
    pool.query = originalQuery;
  }
  assert.equal(res.statusCode, 401);
});

test('authentication forwards database failures instead of misreporting them as bad credentials', async () => {
  process.env.JWT_SECRET = 'test-only-secret-that-is-long-enough';
  const token = signToken({ id: '00000000-0000-4000-8000-000000000004', role: 'admin', email: 'db-error@example.com' });
  const req = { get: name => name === 'authorization' ? 'Bearer ' + token : undefined };
  const res = { status(code) { this.statusCode = code; return this; }, json(value) { this.body = value; return this; } };
  const failure = new Error('database unavailable');
  const originalQuery = pool.query;
  pool.query = async () => { throw failure; };
  let forwarded;
  try {
    await authenticate(req, res, error => { forwarded = error; });
  } finally {
    pool.query = originalQuery;
  }
  assert.equal(forwarded, failure);
  assert.equal(res.statusCode, undefined);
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

test('secret generator creates consistent strong application and database credentials', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { spawnSync } = require('node:child_process');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'platform-env-'));
  const envPath = path.join(directory, '.env');
  fs.writeFileSync(envPath, [
    'JWT_SECRET=replace',
    'POSTGRES_PASSWORD=replace',
    'DATABASE_URL=postgres://platform:replace@postgres:5432/integration_platform',
    'MONGO_ROOT_USERNAME=platform',
    'MONGO_ROOT_PASSWORD=replace',
    'MONGODB_URI=mongodb://platform:replace@mongo:27017/integration_platform?authSource=admin',
    'REDIS_PASSWORD=replace',
    'REDIS_URL=redis://:replace@redis:6379',
    'AUTOMATION_SERVICE_TOKEN=replace',
    'CONFIG_ENCRYPTION_KEY=replace'
  ].join('\n') + '\n');
  try {
    const result = spawnSync(process.execPath, ['scripts/generate-secrets.js', envPath], {
      cwd: path.resolve(__dirname, '..'), encoding: 'utf8'
    });
    assert.equal(result.status, 0, result.stderr);
    const values = Object.fromEntries(fs.readFileSync(envPath, 'utf8').trim().split(/\r?\n/).map(line => {
      const index = line.indexOf('=');
      return [line.slice(0, index), line.slice(index + 1)];
    }));
    for (const key of ['JWT_SECRET', 'POSTGRES_PASSWORD', 'MONGO_ROOT_PASSWORD', 'REDIS_PASSWORD', 'AUTOMATION_SERVICE_TOKEN', 'CONFIG_ENCRYPTION_KEY']) {
      assert.match(values[key], /^[a-f0-9]{64}$/);
    }
    assert.match(values.DATABASE_URL, new RegExp(values.POSTGRES_PASSWORD));
    assert.match(values.MONGODB_URI, new RegExp(values.MONGO_ROOT_PASSWORD));
    assert.match(values.REDIS_URL, new RegExp(values.REDIS_PASSWORD));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
