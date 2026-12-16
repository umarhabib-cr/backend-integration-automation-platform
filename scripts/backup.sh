#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ ! -f .env ]]; then
  echo "Missing .env. Copy .env.example and configure the installation first." >&2
  exit 1
fi

timestamp=$(date -u +"%Y%m%dT%H%M%SZ")
backup_dir="${1:-backups/$timestamp}"
mkdir -p "$backup_dir"
chmod 700 "$backup_dir"

echo "Backing up PostgreSQL..."
docker compose exec -T postgres pg_dump -U platform -d integration_platform -Fc > "$backup_dir/postgres.dump"

echo "Backing up MongoDB payload snapshots..."
docker compose exec -T mongo sh -c 'mongodump --username "$MONGO_INITDB_ROOT_USERNAME" --password "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --db integration_platform --archive --gzip' > "$backup_dir/mongo.archive.gz"
chmod 600 "$backup_dir/postgres.dump" "$backup_dir/mongo.archive.gz"

(
  cd "$backup_dir"
  sha256sum postgres.dump mongo.archive.gz > SHA256SUMS
  chmod 600 SHA256SUMS
)

echo "Backup completed: $backup_dir"
echo "Keep the matching CONFIG_ENCRYPTION_KEY in a separate secure secret store."
