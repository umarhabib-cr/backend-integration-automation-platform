const test = require('node:test');
const assert = require('node:assert/strict');

test('runtime supports required platform primitives', () => {
  assert.equal(typeof fetch, 'function');
  assert.equal(typeof crypto.randomUUID, 'function');
});
