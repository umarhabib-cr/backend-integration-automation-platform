const express = require('express');
const { rateLimit } = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const mongoose = require('mongoose');
const { pool } = require('./db');
const { connection } = require('./queue');
const { RedisStore } = require('rate-limit-redis');
const routes = require('./routes');

const redisStore = prefix => new RedisStore({
  prefix,
  sendCommand: (...args) => connection.call(...args)
});
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false,
  store: redisStore('rate-limit:auth:'),
  message: { error: 'Too many authentication attempts. Try again later.' }
});
const webhookLimiter = rateLimit({
  windowMs: 60 * 1000, limit: 120, standardHeaders: true, legacyHeaders: false,
  store: redisStore('rate-limit:webhooks:'),
  message: { error: 'Webhook rate limit exceeded.' }
});

const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.CORS_ORIGIN?.split(',').map(value => value.trim()).filter(Boolean) || false }));
app.use(express.json({ limit: '1mb' }));
app.get('/health', async (req, res) => {
  const checks = {};
  try { await pool.query('SELECT 1'); checks.postgres = 'ok'; } catch { checks.postgres = 'error'; }
  checks.mongodb = mongoose.connection.readyState === 1 ? 'ok' : 'error';
  try { checks.redis = (await connection.ping()) === 'PONG' ? 'ok' : 'error'; } catch { checks.redis = 'error'; }
  const healthy = Object.values(checks).every(value => value === 'ok');
  res.status(healthy ? 200 : 503).json({ status: healthy ? 'ok' : 'degraded', service: 'api', checks, timestamp: new Date().toISOString() });
});
app.use('/api/auth', authLimiter);
app.use('/api/webhooks', webhookLimiter);
app.use('/api', routes);
app.use((err, req, res, next) => {
  if (err.name === 'ZodError') return res.status(400).json({ error: 'Validation failed', details: err.issues });
  if (err.code === '23505') return res.status(409).json({ error: 'A record with that value already exists' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});
module.exports = app;
