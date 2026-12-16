const test = require('node:test');
const assert = require('node:assert/strict');
const { handleApiError } = require('../src/errors');

function invoke(error, headersSent = false) {
  let statusCode;
  let body;
  let forwarded;
  const res = {
    headersSent,
    status(code) { statusCode = code; return this; },
    json(value) { body = value; return this; }
  };
  handleApiError(error, {}, res, value => { forwarded = value; });
  return { statusCode, body, forwarded };
}

test('oversized JSON request receives HTTP 413', () => {
  const result = invoke({ type: 'entity.too.large', status: 413 });
  assert.equal(result.statusCode, 413);
  assert.match(result.body.error, /1 MiB/);
});

test('malformed JSON receives HTTP 400', () => {
  const error = new SyntaxError('Unexpected token');
  error.type = 'entity.parse.failed';
  const result = invoke(error);
  assert.equal(result.statusCode, 400);
  assert.match(result.body.error, /invalid JSON/);
});

test('duplicate database records receive HTTP 409', () => {
  const result = invoke({ code: '23505' });
  assert.equal(result.statusCode, 409);
});

test('malformed UUID or database identifier receives HTTP 400', () => {
  const result = invoke({ code: '22P02' });
  assert.equal(result.statusCode, 400);
  assert.equal(result.body.error, 'Invalid identifier');
});

test('unexpected errors return a generic HTTP 500', () => {
  const original = console.error;
  console.error = () => {};
  try {
    const result = invoke(new Error('private database details'));
    assert.equal(result.statusCode, 500);
    assert.equal(result.body.error, 'Internal server error');
    assert.equal(JSON.stringify(result.body).includes('private database details'), false);
  } finally {
    console.error = original;
  }
});

test('errors after response headers are sent are delegated', () => {
  const error = new Error('late failure');
  const result = invoke(error, true);
  assert.equal(result.forwarded, error);
  assert.equal(result.statusCode, undefined);
});
