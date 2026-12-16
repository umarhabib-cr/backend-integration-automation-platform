const test = require('node:test');
const assert = require('node:assert/strict');
const { readJsonLimited } = require('../src/http');

test('reads a bounded JSON automation response', async () => {
  const response = new Response(JSON.stringify({ accepted: true }), {
    headers: { 'content-type': 'application/json' }
  });
  assert.deepEqual(await readJsonLimited(response), { accepted: true });
});

test('rejects a response that exceeds the cap while streaming', async () => {
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(4));
      controller.enqueue(new Uint8Array(3));
      controller.close();
    }
  });
  const response = new Response(body);
  await assert.rejects(readJsonLimited(response, 6), /exceeds 6 bytes/);
});

test('rejects an oversized response from its content-length header', async () => {
  let cancelled = false;
  const response = {
    headers: { get: name => name === 'content-length' ? '9' : null },
    body: { cancel: async () => { cancelled = true; } }
  };
  await assert.rejects(readJsonLimited(response, 8), /exceeds 6 bytes/);
  assert.equal(cancelled, true);
});
