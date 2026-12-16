const express = require('express');
const crypto = require('node:crypto');
const { z } = require('zod');
const { pool, Payload } = require('./db');
const { hash, signToken, authenticate, allow, requireScope, bcrypt } = require('./auth');
const { encryptJson } = require('./secrets');

const router = express.Router();
const DUMMY_PASSWORD_HASH = bcrypt.hashSync('invalid-login-placeholder', 12);
const id = () => crypto.randomUUID();
const passwordSchema = z.string().min(10).max(72).refine(value => Buffer.byteLength(value, 'utf8') <= 72, 'Password must not exceed bcrypt\'s 72-byte limit');
const loginPasswordSchema = z.string().min(1).max(72).refine(value => Buffer.byteLength(value, 'utf8') <= 72, 'Password must not exceed bcrypt\'s 72-byte limit');
const registerSchema = z.object({ email: z.string().email(), password: passwordSchema });
const loginSchema = z.object({ email: z.string().email(), password: loginPasswordSchema });
const integrationSchema = z.object({
  name: z.string().min(2).max(100),
  kind: z.enum(['generic', 'webhook_forward']),
  webhookSecret: z.string().min(12).optional(),
  config: z.object({
    targetUrl: z.string().url().refine(value => new URL(value).protocol === 'https:', 'Outbound target must use HTTPS'),
    signingSecret: z.string().min(24).max(256)
  }).optional()
}).superRefine((value, context) => {
  if (value.kind === 'webhook_forward' && !value.config) {
    context.addIssue({ code: 'custom', path: ['config'], message: 'Webhook forwarding requires targetUrl and signingSecret' });
  }
  if (value.kind === 'generic' && value.config) {
    context.addIssue({ code: 'custom', path: ['config'], message: 'Generic integrations do not accept adapter configuration' });
  }
});
const keySchema = z.object({ name: z.string().min(1).max(80).optional(), scopes: z.array(z.enum(['read','write'])).min(1).max(2).optional() });

function requireObjectBody(req, res, next) {
  if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
    return res.status(400).json({ error: 'Request body must be a JSON object' });
  }
  next();
}

const asyncHandler = handler => (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);

router.post('/auth/register', async (req, res, next) => {
  try {
    const input = registerSchema.parse(req.body);
    const passwordHash = await bcrypt.hash(input.password, 12);
    const result = await pool.query('INSERT INTO users(id,email,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,email,role', [id(), input.email.toLowerCase(), passwordHash, 'viewer']);
    res.status(201).json({ user: result.rows[0] });
  } catch (e) { next(e); }
});

router.post('/auth/login', async (req, res, next) => {
  try {
    const input = loginSchema.parse(req.body);
    const result = await pool.query('SELECT * FROM users WHERE email=$1', [input.email.toLowerCase()]);
    const user = result.rows[0];
    const passwordHash = user?.password_hash || DUMMY_PASSWORD_HASH;
    const passwordValid = await bcrypt.compare(input.password, passwordHash);
    if (!user || !passwordValid) return res.status(401).json({ error: 'Invalid email or password' });
    res.json({ token: signToken(user), user: { id: user.id, email: user.email, role: user.role } });
  } catch (e) { next(e); }
});

router.get('/users', authenticate, allow('admin'), requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 200');
  res.json({ users: result.rows });
}));

router.patch('/users/:id/role', authenticate, allow('admin'), requireScope('write'), async (req, res, next) => {
  try {
    const input = z.object({ role: z.enum(['admin', 'operator', 'viewer']) }).strict().parse(req.body);
    if ((req.user.sub || req.user.id) === req.params.id && input.role !== 'admin') {
      return res.status(400).json({ error: 'Administrators cannot remove their own admin role' });
    }
    const result = await pool.query(
      'UPDATE users SET role=$1 WHERE id=$2 RETURNING id,email,role,created_at',
      [input.role, req.params.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: 'User not found' });
    await pool.query(
      'INSERT INTO audit_logs(user_id,action,resource) VALUES($1,$2,$3)',
      [req.user.sub || req.user.id, 'user.role_changed', result.rows[0].id]
    );
    res.json({ user: result.rows[0] });
  } catch (error) { next(error); }
});

router.get('/me', authenticate, requireScope('read'), (req, res) => res.json({ user: req.user }));

router.post('/keys', authenticate, allow('admin'), requireScope('write'), async (req, res, next) => {
  try {
    const input = keySchema.parse(req.body);
    const raw = `${process.env.API_KEY_PREFIX || 'iap_'}${crypto.randomBytes(32).toString('hex')}`;
    const result = await pool.query('INSERT INTO api_keys(id,user_id,name,key_hash,scopes) VALUES($1,$2,$3,$4,$5) RETURNING id,name,scopes,created_at', [id(), req.user.sub || req.user.id, input.name || 'API key', hash(raw), input.scopes || ['read','write']]);
    await pool.query('INSERT INTO audit_logs(user_id,action,resource) VALUES($1,$2,$3)', [req.user.sub || req.user.id, 'api_key.created', result.rows[0].id]);
    res.status(201).json({ key: raw, metadata: result.rows[0], warning: 'Copy this key now; it cannot be retrieved later.' });
  } catch (e) { next(e); }
});

router.get('/audit-logs', authenticate, allow('admin'), requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT id,action,resource,created_at FROM audit_logs WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100', [req.user.sub || req.user.id]);
  res.json({ auditLogs: result.rows });
}));

router.get('/keys', authenticate, allow('admin'), requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT id,name,scopes,created_at,revoked_at FROM api_keys WHERE user_id=$1 ORDER BY created_at DESC', [req.user.sub || req.user.id]);
  res.json({ keys: result.rows });
}));

router.delete('/keys/:id', authenticate, allow('admin'), requireScope('write'), asyncHandler(async (req, res) => {
  const result = await pool.query('UPDATE api_keys SET revoked_at=NOW() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL RETURNING id', [req.params.id, req.user.sub || req.user.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'API key not found or already revoked' });
  await pool.query('INSERT INTO audit_logs(user_id,action,resource) VALUES($1,$2,$3)', [req.user.sub || req.user.id, 'api_key.revoked', result.rows[0].id]);
  res.status(204).end();
}));

router.get('/integrations', authenticate, requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query('SELECT id,name,kind,enabled,created_at FROM integrations WHERE owner_id=$1 ORDER BY created_at DESC', [req.user.sub || req.user.id]);
  res.json({ integrations: result.rows });
}));

router.patch('/integrations/:id', authenticate, allow('admin','operator'), requireScope('write'), async (req, res, next) => {
  try {
    const input = z.object({ enabled: z.boolean() }).strict().parse(req.body);
    const result = await pool.query(
      'UPDATE integrations SET enabled=$1 WHERE id=$2 AND owner_id=$3 RETURNING id,name,kind,enabled,created_at',
      [input.enabled, req.params.id, req.user.sub || req.user.id]
    );
    if (!result.rowCount) return res.status(404).json({ error: 'Integration not found' });
    await pool.query(
      'INSERT INTO audit_logs(user_id,action,resource) VALUES($1,$2,$3)',
      [req.user.sub || req.user.id, input.enabled ? 'integration.enabled' : 'integration.disabled', result.rows[0].id]
    );
    res.json({ integration: result.rows[0] });
  } catch (error) { next(error); }
});

router.post('/integrations', authenticate, allow('admin','operator'), requireScope('write'), async (req, res, next) => {
  try {
    const input = integrationSchema.parse(req.body);
    let encryptedConfig = null;
    if (input.kind === 'webhook_forward') {
      const host = new URL(input.config.targetUrl).hostname.toLowerCase();
      const allowedHosts = (process.env.OUTBOUND_ALLOWED_HOSTS || '').split(',').map(value => value.trim().toLowerCase()).filter(Boolean);
      if (!allowedHosts.includes(host)) return res.status(400).json({ error: 'Outbound target host is not in OUTBOUND_ALLOWED_HOSTS' });
      encryptedConfig = encryptJson(input.config);
    }
    const result = await pool.query('INSERT INTO integrations(id,owner_id,name,kind,webhook_secret_hash,config_encrypted) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,name,kind,enabled,created_at', [id(), req.user.sub || req.user.id, input.name, input.kind, input.webhookSecret ? hash(input.webhookSecret) : null, encryptedConfig]);
    await pool.query('INSERT INTO audit_logs(user_id,action,resource) VALUES($1,$2,$3)', [req.user.sub || req.user.id, 'integration.created', result.rows[0].id]);
    res.status(201).json({ integration: result.rows[0] });
  } catch (e) { next(e); }
});

async function enqueue(integration, body, eventId, res) {
  const client = await pool.connect();
  const executionId = id();
  try {
    await client.query('BEGIN');
    const inserted = await client.query(
      'INSERT INTO executions(id,integration_id,event_id,status,payload) VALUES($1,$2,$3,$4,$5) ON CONFLICT (integration_id,event_id) WHERE event_id IS NOT NULL DO NOTHING RETURNING id',
      [executionId, integration.id, eventId, 'queued', JSON.stringify(body)]
    );
    if (!inserted.rowCount) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'Duplicate event', eventId });
    }
    await client.query('INSERT INTO execution_outbox(execution_id) VALUES($1)', [executionId]);
    await client.query('COMMIT');
    await Payload.updateOne(
      { integrationId: integration.id, eventId },
      { $setOnInsert: { kind: integration.kind, body } },
      { upsert: true }
    ).catch(error => console.error('MongoDB payload snapshot failed:', error.message));
    return res.status(202).json({ executionId, status: 'queued' });
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

router.post('/webhooks/:integrationId', requireObjectBody, async (req, res, next) => {
  try {
    const result = await pool.query('SELECT * FROM integrations WHERE id=$1 AND enabled=TRUE', [req.params.integrationId]);
    if (!result.rowCount) return res.status(404).json({ error: 'Integration not found' });
    const integration = result.rows[0];
    if (integration.webhook_secret_hash) {
      const supplied = req.get('x-webhook-secret') || '';
      const a = Buffer.from(hash(supplied));
      const b = Buffer.from(integration.webhook_secret_hash);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'Invalid webhook secret' });
    }
    return await enqueue(integration, req.body, req.get('x-event-id') || id(), res);
  } catch (error) { next(error); }
});

router.post('/automations/:integrationId/run', authenticate, allow('admin','operator'), requireScope('write'), requireObjectBody, async (req, res, next) => {
  try {
    const result = await pool.query('SELECT * FROM integrations WHERE id=$1 AND owner_id=$2 AND enabled=TRUE', [req.params.integrationId, req.user.sub || req.user.id]);
    if (!result.rowCount) return res.status(404).json({ error: 'Integration not found' });
    return await enqueue(result.rows[0], req.body, id(), res);
  } catch (error) { next(error); }
});

router.get('/executions', authenticate, requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query(`SELECT e.id,e.integration_id,e.event_id,e.status,e.attempts,e.error,e.created_at,e.updated_at
    FROM executions e JOIN integrations i ON i.id=e.integration_id WHERE i.owner_id=$1 ORDER BY e.created_at DESC LIMIT 100`, [req.user.sub || req.user.id]);
  res.json({ executions: result.rows });
}));

router.get('/executions/:id', authenticate, requireScope('read'), asyncHandler(async (req, res) => {
  const result = await pool.query(`SELECT e.* FROM executions e JOIN integrations i ON i.id=e.integration_id WHERE e.id=$1 AND i.owner_id=$2`, [req.params.id, req.user.sub || req.user.id]);
  if (!result.rowCount) return res.status(404).json({ error: 'Execution not found' });
  const execution = result.rows[0];
  const snapshot = await Payload.findOne({ integrationId: execution.integration_id, eventId: execution.event_id }).lean().catch(() => null);
  res.json({ execution, payload: execution.payload ?? snapshot?.body ?? null });
}));

module.exports = router;
