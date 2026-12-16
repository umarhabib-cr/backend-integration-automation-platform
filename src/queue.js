const { Queue } = require('bullmq');
const IORedis = require('ioredis');

const connection = new IORedis(process.env.REDIS_URL, { maxRetriesPerRequest: null });
const automationQueue = new Queue('automation-executions', { connection });
module.exports = { connection, automationQueue };
