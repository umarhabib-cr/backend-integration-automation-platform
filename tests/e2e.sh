#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3000}"
ADMIN_EMAIL="${BOOTSTRAP_ADMIN_EMAIL:-admin@example.com}"
ADMIN_PASSWORD="${BOOTSTRAP_ADMIN_PASSWORD:-ChangeMe-Immediately-123!}"

login_payload=$(jq -n --arg email "$ADMIN_EMAIL" --arg password "$ADMIN_PASSWORD" '{email:$email,password:$password}')
login_status=$(curl -sS -o /tmp/login-response.json -w '%{http_code}' -H 'content-type: application/json' -d "$login_payload" "$BASE_URL/api/auth/login")
login_body=$(cat /tmp/login-response.json)
if [ "$login_status" != "200" ]; then
  echo "Bootstrap admin login failed (HTTP $login_status): $login_body" >&2
  exit 1
fi
token=$(jq -r '.token // empty' <<<"$login_body")
test -n "$token"

key_payload=$(jq -n '{name:"CI read-only key",scopes:["read"]}')
key_response=$(curl -fsS -H "authorization: Bearer $token" -H 'content-type: application/json' -d "$key_payload" "$BASE_URL/api/keys")
api_key=$(jq -r '.key // empty' <<<"$key_response")
key_id=$(jq -r '.metadata.id // empty' <<<"$key_response")
test -n "$api_key"
test -n "$key_id"

read_status=$(curl -sS -o /dev/null -w '%{http_code}' -H "x-api-key: $api_key" "$BASE_URL/api/integrations")
test "$read_status" = "200"
write_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/integrations" -H "x-api-key: $api_key" -H 'content-type: application/json' -d '{"name":"Forbidden write","kind":"generic"}')
test "$write_status" = "403"
revoke_status=$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE "$BASE_URL/api/keys/$key_id" -H "authorization: Bearer $token")
test "$revoke_status" = "204"
revoked_status=$(curl -sS -o /dev/null -w '%{http_code}' -H "x-api-key: $api_key" "$BASE_URL/api/integrations")
test "$revoked_status" = "401"

integration_payload=$(jq -n '{name:"CI webhook integration",kind:"generic",webhookSecret:"ci-webhook-secret-123"}')
integration_response=$(curl -fsS -H "authorization: Bearer $token" -H 'content-type: application/json' -d "$integration_payload" "$BASE_URL/api/integrations")
integration_id=$(jq -r '.integration.id // empty' <<<"$integration_response")
test -n "$integration_id"

wrong_secret_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/webhooks/$integration_id" -H 'content-type: application/json' -H 'x-webhook-secret: incorrect-secret' -H 'x-event-id: ci-event-wrong-secret' -d '{"source":"ci"}')
test "$wrong_secret_status" = "401"

webhook_status=$(curl -sS -o /tmp/webhook-response.json -w '%{http_code}' -X POST "$BASE_URL/api/webhooks/$integration_id" -H 'content-type: application/json' -H 'x-webhook-secret: ci-webhook-secret-123' -H 'x-event-id: ci-event-unique-001' -d '{"source":"github-actions","event":"smoke-test"}')
test "$webhook_status" = "202"
execution_id=$(jq -r '.executionId // empty' /tmp/webhook-response.json)
test -n "$execution_id"

duplicate_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/webhooks/$integration_id" -H 'content-type: application/json' -H 'x-webhook-secret: ci-webhook-secret-123' -H 'x-event-id: ci-event-unique-001' -d '{"source":"github-actions","event":"smoke-test"}')
test "$duplicate_status" = "409"

for attempt in $(seq 1 45); do
  execution=$(curl -fsS -H "authorization: Bearer $token" "$BASE_URL/api/executions/$execution_id")
  status=$(jq -r '.execution.status // empty' <<<"$execution")
  if [ "$status" = "succeeded" ]; then
    audit_logs=$(curl -fsS -H "authorization: Bearer $token" "$BASE_URL/api/audit-logs")
    jq -e '([.auditLogs[].action] | index("api_key.created") != null and index("api_key.revoked") != null and index("integration.created") != null)' <<<"$audit_logs" >/dev/null
    echo "End-to-end webhook execution and administrative audit trail succeeded: $execution_id"
    exit 0
  fi
  if [ "$status" = "failed" ]; then
    echo "Execution failed: $execution" >&2
    exit 1
  fi
  sleep 2
done

echo "Timed out waiting for execution $execution_id" >&2
exit 1
