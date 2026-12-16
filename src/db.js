const { Pool } = require('pg');
const mongoose = require('mongoose');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const Payload = mongoose.model('Payload', new mongoose.Schema({
  integrationId: { type: String, index: true },
  eventId: { type: String, index: true },
  kind: String,
  body: mongoose.Schema.Types.Mixed,
  createdAt: { type: Date, default: Date.now }
}, { versionKey: false }));

async function initDb() {
  await mongoose.connect(process.env.MONGODB_URI);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin','operator','viewer')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS api_keys (
      id UUID PRIMARY KEY, user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL, key_hash TEXT UNIQUE NOT NULL, scopes TEXT[] NOT NULL DEFAULT ARRAY['read'],
      revoked_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS integrations (
      id UUID PRIMARY KEY, owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL, kind TEXT NOT NULL, webhook_secret_hash TEXT, config_encrypted TEXT,
      enabled BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE integrations ADD COLUMN IF NOT EXISTS config_encrypted TEXT;
    CREATE INDEX IF NOT EXISTS integrations_owner_created_idx ON integrations(owner_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS executions (
      id UUID PRIMARY KEY, integration_id UUID NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
      event_id TEXT, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
      error TEXT, result JSONB, payload JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE executions ADD COLUMN IF NOT EXISTS payload JSONB;
    CREATE INDEX IF NOT EXISTS executions_created_at_idx ON executions(created_at DESC);
    CREATE INDEX IF NOT EXISTS executions_integration_created_idx ON executions(integration_id,created_at DESC);
    CREATE INDEX IF NOT EXISTS executions_reconcile_idx ON executions(created_at,id) WHERE status IN ('queued','retrying','running');
    CREATE UNIQUE INDEX IF NOT EXISTS executions_integration_event_idx ON executions(integration_id,event_id) WHERE event_id IS NOT NULL;
    CREATE TABLE IF NOT EXISTS execution_outbox (
      id BIGSERIAL PRIMARY KEY, execution_id UUID NOT NULL UNIQUE REFERENCES executions(id) ON DELETE CASCADE,
      published_at TIMESTAMPTZ, attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS execution_outbox_pending_idx ON execution_outbox(id) WHERE published_at IS NULL;
    CREATE INDEX IF NOT EXISTS api_keys_user_created_idx ON api_keys(user_id,created_at DESC);
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY, user_id UUID REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL, resource TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS audit_logs_user_created_idx ON audit_logs(user_id,created_at DESC);
  `);
}

module.exports = { pool, Payload, initDb };
