# Integration & Automation Platform

A self-hosted backend platform for registering integrations, receiving webhooks, dispatching automation jobs, and inspecting execution history.

## Architecture

- **Node.js + Express** — REST API, authentication, API keys, RBAC, webhook intake, orchestration.
- **Python + FastAPI** — isolated automation worker service.
- **PostgreSQL** — users, API keys, integrations, webhook events, executions and audit records.
- **MongoDB** — flexible integration payload snapshots and execution output documents.
- **Redis + BullMQ** — background queue, retries and delayed jobs.
- **Docker Compose** — local/self-hosted deployment.
- **GitHub Actions** — CI validation.

## Quick start

Requirements: Docker Engine and Docker Compose v2.

```bash
cp .env.example .env
docker compose up --build -d
docker compose ps
```

Services:
- API: http://localhost:3000
- Automation service: http://localhost:8000
- API health: http://localhost:3000/health
- Automation health: http://localhost:8000/health
- OpenAPI docs: http://localhost:8000/docs

The API creates an initial administrator on startup using `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`. Change the example credentials before exposing the service.

## Authentication

- `POST /api/auth/register` creates a standard user.
- `POST /api/auth/login` returns a JWT.
- Use `Authorization: Bearer <token>` for protected endpoints.
- Admins can issue scoped API keys with `POST /api/keys`.
- API keys are sent as `X-API-Key`; only their SHA-256 hashes are stored.

Roles: `admin`, `operator`, `viewer`. Admins manage users and keys; operators can manage integrations and trigger runs; viewers can inspect records.

## Main endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Dependency health |
| POST | `/api/auth/register` | Register user |
| POST | `/api/auth/login` | Login |
| GET | `/api/me` | Current identity |
| POST | `/api/keys` | Create API key (admin) |
| GET | `/api/integrations` | List integrations |
| POST | `/api/integrations` | Register integration |
| POST | `/api/webhooks/:integrationId` | Receive webhook |
| POST | `/api/automations/:integrationId/run` | Queue automation |
| GET | `/api/executions` | Execution history |
| GET | `/api/executions/:id` | Execution details |

## Webhook and job flow

1. A webhook is validated against the integration's configured secret when one is set.
2. The raw event is stored in MongoDB and indexed metadata is stored in PostgreSQL.
3. A BullMQ job is queued in Redis.
4. The Node worker calls the FastAPI automation service.
5. Results and failures are persisted; BullMQ retries transient failures with exponential backoff.
6. Execution records expose status, attempts, timestamps and error summaries.

## Security and operations

- Passwords use bcrypt; JWT secrets and service credentials are environment variables.
- API keys are stored as one-way hashes and can be revoked.
- Role checks protect administrative and write operations.
- Helmet, CORS configuration, request size limits and basic request logging are enabled.
- Never commit production secrets. Rotate all example credentials before deployment.
- Configure TLS at a reverse proxy/load balancer for public deployments.
- Back up PostgreSQL and MongoDB separately and test restores.

## Development

```bash
npm install
npm run dev
```

The Node API expects PostgreSQL, MongoDB and Redis. The Python service can be run independently from `services/automation` using its requirements file.

## Current scope

This repository provides a working foundation for generic webhook-triggered automations. It does not include a visual workflow builder, third-party vendor-specific OAuth connectors, multi-tenant billing, or a production secrets vault. Add provider-specific adapters and operational controls before using it for critical workloads.

## License

MIT
