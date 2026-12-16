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

malformed_json_status=$(curl -sS -o /tmp/malformed-response.json -w '%{http_code}' -X POST "$BASE_URL/api/auth/login" -H 'content-type: application/json' --data-binary '{"email":')
test "$malformed_json_status" = "400"
{ printf '{"padding":"'; head -c 1048576 /dev/zero | tr '\\0' 'a'; printf '"}'; } > /tmp/oversized-request.json
oversized_json_status=$(curl -sS -o /tmp/oversized-response.json -w '%{http_code}' -X POST "$BASE_URL/api/auth/login" -H 'content-type: application/json' --data-binary @/tmp/oversized-request.json)
test "$oversized_json_status" = "413"

operator_payload=$(jq -n '{email:"operator-ci@example.com",password:"Strong-Operator-Password-123!"}')
register_response=$(curl -fsS -H 'content-type: application/json' -d "$operator_payload" "$BASE_URL/api/auth/register")
operator_id=$(jq -r '.user.id // empty' <<<"$register_response")
test -n "$operator_id"
viewer_login=$(curl -fsS -H 'content-type: application/json' -d "$operator_payload" "$BASE_URL/api/auth/login")
viewer_token=$(jq -r '.token // empty' <<<"$viewer_login")
test -n "$viewer_token"
viewer_write_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/integrations" -H "authorization: Bearer $viewer_token" -H 'content-type: application/json' -d '{"name":"Viewer forbidden","kind":"generic"}')
test "$viewer_write_status" = "403"
role_status=$(curl -sS -o /tmp/role-response.json -w '%{http_code}' -X PATCH "$BASE_URL/api/users/$operator_id/role" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"role":"operator"}')
test "$role_status" = "200"
users_response=$(curl -fsS -H "authorization: Bearer $token" "$BASE_URL/api/users")
jq -e --arg id "$operator_id" 'any(.users[]; .id == $id and .role == "operator")' <<<"$users_response" >/dev/null
operator_login=$(curl -fsS -H 'content-type: application/json' -d "$operator_payload" "$BASE_URL/api/auth/login")
operator_token=$(jq -r '.token // empty' <<<"$operator_login")
test -n "$operator_token"
operator_write_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/integrations" -H "authorization: Bearer $operator_token" -H 'content-type: application/json' -d '{"name":"Operator integration","kind":"generic"}')
test "$operator_write_status" = "201"
demote_operator_status=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$BASE_URL/api/users/$operator_id/role" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"role":"viewer"}')
test "$demote_operator_status" = "200"
stale_operator_write_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/integrations" -H "authorization: Bearer $operator_token" -H 'content-type: application/json' -d '{"name":"Stale token forbidden","kind":"generic"}')
test "$stale_operator_write_status" = "403"
restore_operator_status=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$BASE_URL/api/users/$operator_id/role" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"role":"operator"}')
test "$restore_operator_status" = "200"
admin_id=$(jq -r '.user.id' <<<"$login_body")
self_demotion_status=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$BASE_URL/api/users/$admin_id/role" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"role":"viewer"}')
test "$self_demotion_status" = "400"

key_payload=$(jq -n '{name:"CI read-only key",scopes:["read"]}')
key_response=$(curl -fsS -H "authorization: Bearer $token" -H 'content-type: application/json' -d "$key_payload" "$BASE_URL/api/keys")
api_key=$(jq -r '.key // empty' <<<"$key_response")
key_id=$(jq -r '.metadata.id // empty' <<<"$key_response")
test -n "$api_key"
test -n "$key_id"

admin_read_status=$(curl -sS -o /dev/null -w '%{http_code}' -H "x-api-key: $api_key" "$BASE_URL/api/keys")
test "$admin_read_status" = "200"
admin_write_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/keys" -H "x-api-key: $api_key" -H 'content-type: application/json' -d '{"name":"Forbidden key","scopes":["read"]}')
test "$admin_write_status" = "403"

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

array_webhook_status=$(curl -sS -o /tmp/array-webhook-response.json -w '%{http_code}' -X POST "$BASE_URL/api/webhooks/$integration_id" -H 'content-type: application/json' -H 'x-webhook-secret: ci-webhook-secret-123' -H 'x-event-id: ci-array-event' -d '[]')
test "$array_webhook_status" = "400"
disable_status=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$BASE_URL/api/integrations/$integration_id" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"enabled":false}')
test "$disable_status" = "200"
disabled_webhook_status=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/api/webhooks/$integration_id" -H 'content-type: application/json' -H 'x-webhook-secret: ci-webhook-secret-123' -H 'x-event-id: ci-disabled-event' -d '{"source":"ci"}')
test "$disabled_webhook_status" = "404"
enable_status=$(curl -sS -o /dev/null -w '%{http_code}' -X PATCH "$BASE_URL/api/integrations/$integration_id" -H "authorization: Bearer $token" -H 'content-type: application/json' -d '{"enabled":true}')
test "$enable_status" = "200"

forward_payload=$(jq -n '{name:"CI outbound webhook",kind:"webhook_forward",webhookSecret:"ci-forward-secret-123",config:{targetUrl:"https://hooks.example.com/ci",signingSecret:"ci-outbound-signing-secret-123456"}}')
forward_response=$(curl -fsS -H "authorization: Bearer $token" -H 'content-type: application/json' -d "$forward_payload" "$BASE_URL/api/integrations")
forward_id=$(jq -r '.integration.id // empty' <<<"$forward_response")
test -n "$forward_id"
if jq -e '.integration | has("config_encrypted") or has("config")' <<<"$forward_response" >/dev/null; then
  echo "Integration response leaked private adapter configuration" >&2
  exit 1
fi
stored_config=$(docker compose exec -T postgres psql -At -U platform -d integration_platform -c "SELECT config_encrypted FROM integrations WHERE id='$forward_id'")
test -n "$stored_config"
if grep -q 'ci-outbound-signing-secret-123456' <<<"$stored_config"; then
  echo "Integration signing secret was stored in plaintext" >&2
  exit 1
fi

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
    audit_actions=$(jq -r '.auditLogs[].action' <<<"$audit_logs")
    for expected_action in api_key.created api_key.revoked integration.created integration.disabled integration.enabled user.role_changed; do
      grep -qx "$expected_action" <<<"$audit_actions"
    done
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
