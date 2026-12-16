const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { requireScope, allow, authenticate, signToken } = require('../src/auth');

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
  const req = { get: name => name === 'authorization' ? \`Bearer \${token}\` : undefined };
  let statusCode = 200;
  let nextCalled = false;
  const res = { status(code) { statusCode = code; return this; }, json() { return this; } };
  await authenticate(req, res, () => { nextCalled = true; });
  assert.equal(statusCode, 200);
  assert.equal(nextCalled, true);
  assert.equal(req.user.role, 'operator');
});
