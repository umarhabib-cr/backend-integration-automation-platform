require('dotenv').config();
const { Worker } = require('bullmq');
const { connection } = require('./queue');
const { pool } = require('./db');

const worker = new Worker('automation-executions', async job => {
  const { executionId, integrationId, kind, payload } = job.data;
  await pool.query("UPDATE executions SET status='running',attempts=$2,updated_at=NOW() WHERE id=$1", [executionId, job.attemptsMade + 1]);
  try {
    const response = await fetch(`${process.env.AUTOMATION_SERVICE_URL}/execute`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-service-token': process.env.AUTOMATION_SERVICE_TOKEN },
      body: JSON.stringify({ execution_id: executionId, integration_id: integrationId, kind, payload })
    });
    if (!response.ok) throw new Error(`Automation service returned HTTP ${response.status}`);
    const result = await response.json();
    await pool.query("UPDATE executions SET status='succeeded',result=$2,updated_at=NOW() WHERE id=$1", [executionId, JSON.stringify(result)]);
    return result;
  } catch (error) {
    const finalAttempt = job.attemptsMade + 1 >= (job.opts.attempts || 1);
    await pool.query('UPDATE executions SET status=$2,error=$3,attempts=$4,updated_at=NOW() WHERE id=$1', [executionId, finalAttempt ? 'failed' : 'retrying', error.message.slice(0,1000), job.attemptsMade + 1]);
    throw error;
  }
}, { connection, concurrency: 5 });

worker.on('completed', job => console.log('Execution completed:', job.id));
worker.on('failed', (job, err) => console.error('Execution failed:', job?.id, err.message));
