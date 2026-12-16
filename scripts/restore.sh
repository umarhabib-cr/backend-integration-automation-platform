#!/usr/bin/env bash
set -euo pipefail

backup_dir="${1:-}"
if [[ -z "$backup_dir" || ! -f "$backup_dir/postgres.dump" || ! -f "$backup_dir/mongo.archive.gz" || ! -f "$backup_dir/SHA256SUMS" ]]; then
  echo "Usage: bash scripts/restore.sh <backup-directory>" >&2
  exit 1
fi

(
  cd "$backup_dir"
  sha256sum --check SHA256SUMS
)

read -r -p "This replaces the current platform databases. Type RESTORE to continue: " confirmation
if [[ "$confirmation" != "RESTORE" ]]; then
  echo "Restore cancelled."
  exit 1
fi

docker compose up -d postgres mongo
database_ready=false
for attempt in $(seq 1 30); do
  if docker compose exec -T postgres pg_isready -U platform -d integration_platform >/dev/null 2>&1 &&
     docker compose exec -T mongo sh -c "mongosh --quiet --username \"\$MONGO_INITDB_ROOT_USERNAME\" --password \"\$MONGO_INITDB_ROOT_PASSWORD\" --authenticationDatabase admin --eval 'db.adminCommand({ping:1}).ok'" >/dev/null 2>&1; then
    database_ready=true
    break
  fi
  sleep 2
done
if [[ "$database_ready" != "true" ]]; then
  echo "PostgreSQL and MongoDB did not become ready; restore aborted." >&2
  exit 1
fi

docker compose stop api worker
restart_services() {
  local exit_code=$?
  if [[ "$exit_code" -eq 0 ]]; then
    docker compose start api worker >/dev/null 2>&1 || {
      echo "Restore completed, but API/worker restart failed. Inspect docker compose logs." >&2
      return 1
    }
  else
    echo "Restore failed. API and worker are intentionally left stopped to avoid serving partially restored data." >&2
    return "$exit_code"
  fi
}
trap restart_services EXIT

echo "Restoring PostgreSQL..."
docker compose exec -T postgres pg_restore --clean --if-exists --no-owner --exit-on-error -U platform -d integration_platform < "$backup_dir/postgres.dump"

echo "Restoring MongoDB snapshots..."
docker compose exec -T mongo sh -c 'mongorestore --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --drop --gzip --archive' < "$backup_dir/mongo.archive.gz"

echo "Database restore completed. API and worker will be restarted."
