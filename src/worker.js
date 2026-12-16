require('dotenv').config();
const { Worker } = require('bullmq');
const { connection, automationQueue } = require('./queue');
const { pool } = require('./db');

async function dispatchOutbox() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const pending = await client.query(`SELECT o.id,o.execution_id,e.integration_id,i.kind,e.payload
      FROM execution_outbox o JOIN executions e ON e.id=o.execution_id
      JOIN integrations i ON i.id=e.integration_id
      WHERE o.published_at IS NULL ORDER BY o.id
      FOR UPDATE OF o SKIP LOCKED LIMIT 25`);
    for (const row of pending.rows) {
      try {
        await automationQueue.add('execute', {
          executionId: row.execution_id, integrationId: row.integration_id,
          kind: row.kind, payload: row.payload || {}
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

const worker = new Worker('automation-executions', async job => {
  const { executionId, integrationId, kind, payload } = job.data;
  const current = await pool.query('SELECT status FROM executions WHERE id=$1', [executionId]);
  if (!current.rowCount || current.rows[0].status === 'succeeded') return { skipped: true, reason: 'already completed or removed' };
  await pool.query("UPDATE executions SET status='running',attempts=$2,updated_at=NOW() WHERE id=$1", [executionId, job.attemptsMade + 1]);
  try {
    const response = await fetch(`${process.env.AUTOMATION_SERVICE_URL}/execute`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-service-token': process.env.AUTOMATION_SERVICE_TOKEN },
      body: JSON.stringify({ execution_id: executionId, integration_id: integrationId, kind, payload })
    });
    if (!response.ok) throw new Error(`Automation service returned HTTP ${response.status}`);
    const result = await response.json();
    await pool.query("UPDATE executions SET status='succeeded',result=$2,error=NULL,updated_at=NOW() WHERE id=$1", [executionId, JSON.stringify(result)]);
    return result;
  } catch (error) {
    const finalAttempt = job.attemptsMade + 1 >= (job.opts.attempts || 1);
    await pool.query('UPDATE executions SET status=$2,error=$3,attempts=$4,updated_at=NOW() WHERE id=$1', [executionId, finalAttempt ? 'failed' : 'retrying', error.message.slice(0,1000), job.attemptsMade + 1]);
    throw error;
  }
}, { connection, concurrency: 5 });

let dispatching = false;
const dispatcher = setInterval(async () => {
  if (dispatching) return;
  dispatching = true;
  try { await dispatchOutbox(); }
  catch (error) { console.error('Outbox dispatch failed:', error.message); }
  finally { dispatching = false; }
}, 1000);

worker.on('completed', job => console.log('Execution completed:', job.id));
worker.on('failed', (job, err) => console.error('Execution failed:', job?.id, err.message));

async function shutdown() {
  clearInterval(dispatcher);
  await worker.close();
  await automationQueue.close();
  await connection.quit();
  await pool.end();
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
