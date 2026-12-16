# Integration & Automation Platform

A self-hosted backend platform for registering integrations, receiving webhooks, dispatching automation jobs, and inspecting execution history.

## Architecture

- **Node.js + Express** — REST API, authentication, API keys, RBAC, webhook intake, orchestration.
- **Python + FastAPI** — isolated automation execution service with signed outbound webhook delivery.
- **PostgreSQL** — users, API keys, integrations, execution records and a durable job outbox.
- **MongoDB** — secondary payload snapshots; PostgreSQL remains the source of truth.
- **Redis + BullMQ** — background queue, retries and delayed jobs.
- **Docker Compose** — local/self-hosted deployment.
- **GitHub Actions** — CI validation.

## Quick start

Requirements: Docker Engine and Docker Compose v2.

```bash
cp .env.example .env
node scripts/generate-secrets.js
# Set BOOTSTRAP_ADMIN_PASSWORD and CORS_ORIGIN in .env before starting.
docker compose up --build -d
docker compose ps
```

On Windows PowerShell, use:

```powershell
Copy-Item .env.example .env
node scripts/generate-secrets.js
# Edit .env and set BOOTSTRAP_ADMIN_PASSWORD and CORS_ORIGIN.
docker compose up --build -d
docker compose ps
```

Services:
- API: http://localhost:3000
- Automation service: http://automation:8000 (internal Compose network only; not published to the host)
- API readiness: http://localhost:3000/health
- Automation health: http://automation:8000/health (from another Compose container)
- OpenAPI docs: http://automation:8000/docs (from another Compose container; the automation port is intentionally not public)

The API creates an initial administrator on startup using `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`. Set a unique strong password before first startup. Existing accounts are not silently promoted on later startups.

## Production HTTPS deployment

The optional production Compose profile adds Caddy as a public reverse proxy. Caddy obtains and renews HTTPS certificates automatically; the API port is bound to loopback so public traffic enters through Caddy.

1. Point the domain's DNS A/AAAA records to the server and allow inbound TCP ports 80 and 443 (plus UDP 443 for HTTP/3).
2. Copy .env.example to .env and run node scripts/generate-secrets.js **before creating production data**. Keep the generated CONFIG_ENCRYPTION_KEY backed up separately.
3. Set NODE_ENV=production, DOMAIN to the public API hostname that resolves to this server (for example, api.example.com), CORS_ORIGIN to the exact HTTPS origin of your browser frontend (for example, https://app.example.com; it may be a different hostname), set TRUST_PROXY_HOPS=1 for the single Caddy proxy hop, and set a unique bootstrap admin password of 16–72 UTF-8 bytes.
4. Start the stack with:

    docker compose --profile production up --build -d
    docker compose ps
    docker compose logs -f caddy

Caddy will not obtain a public certificate until DNS points to this server and the required ports are reachable. For local development, omit --profile production and use http://localhost:3000. The production profile is a deployment template; it does not provision a VPS, DNS records, firewall rules, or external secret storage.

## Authentication and authorization

- `POST /api/auth/register` creates a standard viewer account.
- `POST /api/auth/login` returns a JWT.
- Use `Authorization: Bearer <token>` for protected endpoints.
- Admins can issue scoped API keys with `POST /api/keys`.
- API keys are sent as `X-API-Key`; only their SHA-256 hashes are stored.
- API keys accept only `read` and/or `write` scopes. Read endpoints require `read`; write routes require an appropriate role and `write`.
- Roles: `admin`, `operator`, `viewer`.

## Main endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | PostgreSQL, MongoDB and Redis readiness |
| POST | `/api/auth/register` | Register user |
| POST | `/api/auth/login` | Login |
| GET | `/api/me` | Current identity |
| GET | `/api/users` | List users (admin) |
| PATCH | `/api/users/:id/role` | Change a user's role (admin) |
| POST | `/api/keys` | Create API key (admin) |
| GET | `/api/keys` | List API keys (admin) |
| DELETE | `/api/keys/:id` | Revoke API key (admin) |
| GET | `/api/audit-logs` | Recent administrative audit events |
| GET | `/api/integrations` | List integrations |
| POST | `/api/integrations` | Register integration |
| PATCH | `/api/integrations/:id` | Enable or disable an integration |
| POST | `/api/webhooks/:integrationId` | Receive webhook |
| POST | `/api/automations/:integrationId/run` | Queue automation |
| GET | `/api/executions` | Execution history |
| GET | `/api/executions/:id` | Execution details |

## Create an outbound webhook integration

The `generic` kind acknowledges and records an event. The `webhook_forward` kind sends the payload to an HTTPS endpoint that you explicitly allowlisted in `OUTBOUND_ALLOWED_HOSTS`.

Create one as an administrator or operator:

```bash
curl -X POST http://localhost:3000/api/integrations \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "CRM event forwarder",
    "kind": "webhook_forward",
    "webhookSecret": "incoming-webhook-secret",
    "config": {
      "targetUrl": "https://hooks.example.com/events",
      "signingSecret": "replace-with-a-long-per-integration-secret"
    }
  }'
```

The returned integration ID is the webhook URL suffix. Incoming events require the configured `X-Webhook-Secret` and should include a stable `X-Event-ID`. Outbound deliveries include an `Idempotency-Key`, `X-Platform-Event-ID`, and `X-Platform-Signature: sha256=...` HMAC over canonical JSON (UTF-8, sorted keys, compact separators). The receiver should verify the signature and deduplicate by idempotency key. Delivery is at-least-once: the platform retries failures, and a worker crash after the receiver accepts a request but before the platform records success can cause a repeat. Exactly-once side effects require the receiver to persist and honor the idempotency key.

## Durable webhook and job flow

1. Webhooks are validated against an integration secret when configured.
2. PostgreSQL stores the execution and its payload together with an outbox record in one transaction. Duplicate event IDs are rejected. MongoDB receives a secondary payload snapshot after commit; PostgreSQL remains the source of truth.
3. A worker dispatches pending outbox records to BullMQ. A stable job ID prevents duplicate queue entries if a dispatcher crashes between queue publication and marking the outbox row. A periodic reconciliation pass requeues queued/retrying jobs and executions stuck in `running` for more than five minutes, helping recover from Redis data loss or worker crashes.
4. The worker calls the authenticated FastAPI service and persists success, retry and failure state.
5. Execution detail endpoints read the durable payload from PostgreSQL.

This outbox pattern prevents accepted webhook events from being lost merely because Redis is temporarily unavailable. The dispatcher retries unpublished records on its next polling cycle.

## Security and operations

- Passwords use bcrypt with a 72-byte UTF-8 maximum (enforced at registration, login, and bootstrap); JWTs use HS256, and each authenticated request reloads the current user role so demotions and deleted accounts take effect immediately.
- API keys are stored as one-way hashes, can be listed/revoked by an admin, and are checked against explicit read/write scopes.
- Authentication and webhook rate limits use Redis, so limits are shared across API replicas.
- Role checks and explicit API key scopes protect read and write operations.
- Helmet, allowlisted CORS, 1 MiB API and automation request limits, Redis-backed rate limits (applied before JSON parsing), and dependency-aware readiness checks are enabled.
- API, worker, and automation containers run as non-root users with unnecessary Linux capabilities dropped. Docker build contexts exclude `.env` files and generated backups.
- PostgreSQL, MongoDB, and Redis require credentials from `.env`; use long random hexadecimal passwords so connection strings do not need URL escaping.
- The API and automation service reject request bodies larger than 1 MiB. Worker-to-service calls have a 15-second timeout and stream responses with a 1 MiB cap before JSON parsing. The automation service is exposed only inside the Compose network. Outbound webhook targets must use HTTPS and an exact hostname in `OUTBOUND_ALLOWED_HOSTS`; redirects and IP-literal targets are rejected. The service resolves the allowlisted host, rejects any non-public result, then pins the HTTP connector to the vetted IP set while retaining TLS hostname verification. Response excerpts are capped at 500 characters.
- Integration signing secrets are encrypted in PostgreSQL with AES-256-GCM. Set `CONFIG_ENCRYPTION_KEY` to a unique 32-byte hexadecimal key (`openssl rand -hex 32`) and keep it backed up separately; losing it makes stored integration secrets unrecoverable.
- In `NODE_ENV=production`, startup rejects placeholder/short or reused JWT, service-token, database and encryption secrets, requires a strong bootstrap admin password, and requires exact HTTPS CORS origins (wildcards, paths and plain HTTP origins are rejected).
- Never commit production secrets. Rotate all example credentials before deployment.
- Configure TLS at a reverse proxy/load balancer for public deployments.
- Back up PostgreSQL and MongoDB separately and test restores.
- If the API is behind a reverse proxy, set `TRUST_PROXY_HOPS` to the exact number of trusted proxy hops; do not enable broad proxy trust. Rate limits are shared through Redis across API replicas.
- For multi-replica deployments, use centralized structured logging, metrics, and external secret management.

## Backups and restore

Run a backup while the Compose services are healthy:

```bash
bash scripts/backup.sh
```

Restore a backup (this replaces the current PostgreSQL and MongoDB data and asks for explicit confirmation; if restore fails after services are stopped, the API and worker remain stopped so they cannot serve partially restored data):

```bash
bash scripts/restore.sh backups/<backup-timestamp>
```

The backup directory is restricted to the current OS user (mode `700`), and its database archives/checksum file are mode `600`. The backup includes PostgreSQL's authoritative execution/outbox data and MongoDB payload snapshots. Redis queue state is reconstructed from pending/stale PostgreSQL executions by the worker. Keep the matching `CONFIG_ENCRYPTION_KEY` in a separate secure store; encrypted integration settings cannot be recovered without it.

## Development

```bash
npm install
npm run dev
npm test
npm run worker
```

The API expects PostgreSQL, MongoDB and Redis. The worker must run as a separate process/container. The Python service can be run independently from `services/automation` using its requirements file.

## Current scope and production checklist

This repository provides a self-hosted backend for generic webhook-triggered automations, including an outbound webhook-forwarding adapter. It does not yet include a visual workflow builder, vendor-specific OAuth connectors (such as Shopify/Slack), multi-tenant billing, or a managed production secrets vault.

Outbound webhook receivers should honor the supplied `Idempotency-Key` and verify `X-Platform-Signature` using the integration signing secret. Before critical public workloads, add additional provider-specific OAuth adapters, metrics/alerts, TLS and external secret management, backup/restore rehearsals, and full staging end-to-end tests. A passing CI run is not a substitute for deployment validation.

## License

MIT
