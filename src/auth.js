const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { pool } = require('./db');

const hash = value => crypto.createHash('sha256').update(value).digest('hex');
const signToken = user => jwt.sign({ sub: user.id, role: user.role, email: user.email }, process.env.JWT_SECRET, { expiresIn: process.env.JWT_EXPIRES_IN || '12h', algorithm: 'HS256' });

async function authenticate(req, res, next) {
  try {
    const apiKey = req.get('x-api-key');
    if (apiKey) {
      const result = await pool.query('SELECT k.user_id, u.email, u.role, k.scopes FROM api_keys k JOIN users u ON u.id=k.user_id WHERE k.key_hash=$1 AND k.revoked_at IS NULL', [hash(apiKey)]);
      if (!result.rowCount) return res.status(401).json({ error: 'Invalid API key' });
      req.user = { id: result.rows[0].user_id, email: result.rows[0].email, role: result.rows[0].role, scopes: result.rows[0].scopes, authType: 'api_key' };
      return next();
    }
    const token = (req.get('authorization') || '').replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: 'Authentication required' });
    let claims;
    try {
      claims = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    } catch {
      return res.status(401).json({ error: 'Invalid or expired credentials' });
    }
    if (!claims.sub) return res.status(401).json({ error: 'Invalid or expired credentials' });
    const result = await pool.query('SELECT id,email,role FROM users WHERE id=$1', [claims.sub]);
    if (!result.rowCount) return res.status(401).json({ error: 'Invalid or expired credentials' });
    req.user = {
      sub: result.rows[0].id,
      id: result.rows[0].id,
      email: result.rows[0].email,
      role: result.rows[0].role,
      authType: 'jwt'
    };
    next();
  } catch (error) { next(error); }
}

const requireScope = scope => (req, res, next) => {
  if (req.user?.authType === 'api_key' && !req.user.scopes?.includes(scope)) {
    return res.status(403).json({ error: 'API key is missing the ' + scope + ' scope' });
  }
  next();
};

const allow = (...roles) => (req, res, next) => {
  if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ error: 'Insufficient permissions' });
  next();
};

module.exports = { hash, signToken, authenticate, allow, requireScope, bcrypt };
