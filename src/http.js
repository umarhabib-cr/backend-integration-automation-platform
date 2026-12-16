const MAX_AUTOMATION_RESPONSE_BYTES = 1024 * 1024;

async function readJsonLimited(response, maxBytes = MAX_AUTOMATION_RESPONSE_BYTES) {
  const declaredLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
    await response.body?.cancel().catch(() => {});
    throw new Error(`Automation service response exceeds ${maxBytes} bytes`);
  }
  if (!response.body) throw new Error('Automation service returned an empty response body');

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Automation service response exceeds ${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(Buffer.concat(chunks, total).toString('utf8'));
}

module.exports = { readJsonLimited, MAX_AUTOMATION_RESPONSE_BYTES };
