const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const routes = require('./routes');

const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN?.split(',') || false }));
app.use(express.json({ limit: '1mb' }));
app.get('/health', async (req, res) => res.json({ status: 'ok', service: 'api', timestamp: new Date().toISOString() }));
app.use('/api', routes);
app.use((err, req, res, next) => {
  if (err.name === 'ZodError') return res.status(400).json({ error: 'Validation failed', details: err.issues });
  if (err.code === '23505') return res.status(409).json({ error: 'A record with that value already exists' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});
module.exports = app;
