function handleApiError(error, req, res, next) {
  if (res.headersSent) return next(error);
  if (error.name === 'ZodError') {
    return res.status(400).json({ error: 'Validation failed', details: error.issues });
  }
  if (error.code === '22P02') {
    return res.status(400).json({ error: 'Invalid identifier' });
  }
  if (error.code === '23505') {
    return res.status(409).json({ error: 'A record with that value already exists' });
  }
  if (error.type === 'entity.too.large' || error.status === 413) {
    return res.status(413).json({ error: 'Request body exceeds the 1 MiB limit' });
  }
  if (error.type === 'entity.parse.failed' || (error instanceof SyntaxError && Object.hasOwn(error, 'body'))) {
    return res.status(400).json({ error: 'Request body contains invalid JSON' });
  }
  console.error(error);
  return res.status(500).json({ error: 'Internal server error' });
}

module.exports = { handleApiError };
