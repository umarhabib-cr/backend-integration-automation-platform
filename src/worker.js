require('dotenv').config();
const { Worker } = require('bullmq');
const mongoose = require('mongoose');
const { connection, automationQueue } = require('./queue');
const { pool, initDb } = require('./db');
const { decryptJson } = require('./secrets');
const { readJsonLimited } = require('./http');

async function dispatchOutbox() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pending = await client.query(`SELECT o.id,o.execution_id,e.integration_id,i.kind,i.config_encrypted,e.payload
      FROM execution_outbox o JOIN executions e ON e.id=o.execution_id
      JOIN integrations i ON i.id=e.integration_id
      WHERE o.published_at IS NULL ORDER BY o.id LIMIT 25
      FOR UPDATE OF o SKIP LOCKED`);
    for (const row of pending.rows) {
      try {
        await automationQueue.add('execute', {
          executionId: row.execution_id, integrationId: row.integration_id,
          kind: row.kind, payload: row.payload || {}, configEncrypted: row.config_encrypted || null
        }, {
          jobId: row.execution_id, attempts: 4,
          backoff: { type: 'exponential', delay: 2000 },
          removeOnComplete: 500, removeOnFail: 1000
        });
        await client.query('UPDATE execution_outbox SET published_at=NOW(),attempts=attempts+1,last_error=NULL WHERE id=$1', [row.id]);
      } catch (error) {
        await client.query('UPDATE execution_outbox SET attempts=attempts+1,last_error=$2 WHERE id=$1', [row.id, error.message.slice(0,1000)]);
      }
    }
    await client.query('COMMIT');
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}

async function reconcileExecutions() {
  let cursor = null;
  while (true) {
    const result = cursor
      ? await pool.query(`SELECT e.id,e.integration_id,i.kind,i.config_encrypted,e.payload,e.created_at
          FROM executions e JOIN integrations i ON i.id=e.integration_id
          WHERE (e.status IN ('queued','retrying')
            OR (e.status='running' AND e.updated_at < NOW() - INTERVAL '5 minutes'))
            AND (e.created_at,e.id) > ($1::timestamptz,$2::uuid)
          ORDER BY e.created_at,e.id LIMIT 25`, cursor)
      : await pool.query(`SELECT e.id,e.integration_id,i.kind,i.config_encrypted,e.payload,e.created_at
          FROM executions e JOIN integrations i ON i.id=e.integration_id
          WHERE e.status IN ('queued','retrying')
            OR (e.status='running' AND e.updated_at < NOW() - INTERVAL '5 minutes')
          ORDER BY e.created_at,e.id LIMIT 25`);
    if (!result.rowCount) break;
    const last = result.rows[result.rows.length - 1];
    cursor = [last.created_at, last.id];

    await Promise.all(result.rows.map(async row => {
      const existingJob = await automationQueue.getJob(row.id);
      if (existingJob) {
        const state = await existingJob.getState();
        if (state === 'completed' || state === 'failed') await existingJob.remove();
        else return;
      }
      await automationQueue.add('execute', {
        executionId: row.id,
        integrationId: row.integration_id,
        kind: row.kind,
        payload: row.payload || {},
        configEncrypted: row.config_encrypted || null
      }, {
        jobId: row.id,
        attempts: 4,
        backoff: { type: 'exponential', delay: 2000 },
        removeOnComplete: 500,
        removeOnFail: 1000
      });
    }));
  }
}

let worker;
let dispatcher;
let dispatching = false;
let shuttingDown = false;

async function start() {
  await initDb();
  worker = new Worker('automation-executions', async job => {
    const { executionId, integrationId, kind, payload, configEncrypted } = job.data;
    const current = await pool.query('SELECT status FROM executions WHERE id=$1', [executionId]);
    if (!current.rowCount || current.rows[0].status === 'succeeded') return { skipped: true, reason: 'already completed or removed' };
    await pool.query("UPDATE executions SET status='running',attempts=$2,updated_at=NOW() WHERE id=$1", [executionId, job.attemptsMade + 1]);
    try {
      const response = await fetch(`${process.env.AUTOMATION_SERVICE_URL}/execute`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-service-token': process.env.AUTOMATION_SERVICE_TOKEN },
        body: JSON.stringify({ execution_id: executionId, integration_id: integrationId, kind, payload, config: configEncrypted ? decryptJson(configEncrypted) : null }),
        signal: AbortSignal.timeout(15000)
      });
      if (!response.ok) {
        await response.body?.cancel().catch(() => {});
        throw new Error(`Automation service returned HTTP ${response.status}`);
      }
      const result = await readJsonLimited(response);
      await pool.query("UPDATE executions SET status='succeeded',result=$2,error=NULL,updated_at=NOW() WHERE id=$1", [executionId, JSON.stringify(result)]);
      return result;
    } catch (error) {
      const finalAttempt = job.attemptsMade + 1 >= (job.opts.attempts || 1);
      await pool.query('UPDATE executions SET status=$2,error=$3,attempts=$4,updated_at=NOW() WHERE id=$1', [executionId, finalAttempt ? 'failed' : 'retrying', error.message.slice(0,1000), job.attemptsMade + 1]);
      throw error;
    }
  }, { connection, concurrency: 5 });

  worker.on('completed', job => console.log('Execution completed:', job.id));
  worker.on('failed', (job, err) => console.error('Execution failed:', job?.id, err.message));

  await dispatchOutbox();
  await reconcileExecutions();
  dispatcher = setInterval(async () => {
    if (dispatching || shuttingDown) return;
    dispatching = true;
    try {
      await dispatchOutbox();
      await reconcileExecutions();
    } catch (error) { console.error('Queue reconciliation failed:', error.message); }
    finally { dispatching = false; }
  }, 30000);
  console.log('Automation worker started');
}

async function shutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  if (dispatcher) clearInterval(dispatcher);
  try {
    if (worker) await worker.close();
    await automationQueue.close();
    await connection.quit();
    await pool.end();
    await mongoose.disconnect();
  } finally { process.exit(0); }
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
start().catch(error => { console.error('Worker startup failed:', error); process.exit(1); });
