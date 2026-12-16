const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

test('runtime supports required platform primitives', () => {
  assert.equal(typeof fetch, 'function');
  assert.equal(typeof crypto.randomUUID, 'function');
  assert.equal(crypto.createHash('sha256').update('platform').digest('hex').length, 64);
});
