#!/bin/sh
# Dump the database, check that the dump reads back, encrypt it to an age
# public key, and upload it to S3-compatible storage (AWS S3, Cloudflare R2,
# Backblaze B2). The plaintext dump never leaves the container.
#
# Required env:
#   DATABASE_URL           Postgres connection string to back up
#   BACKUP_AGE_RECIPIENT   age public key (age1...) the dump is encrypted to
#   BACKUP_S3_BUCKET       destination bucket
#   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_DEFAULT_REGION
# Optional env:
#   BACKUP_S3_ENDPOINT     endpoint URL for non-AWS providers (R2, B2)
#   BACKUP_S3_PREFIX       key prefix, one per database (default: latch-api)
#   BACKUP_HEARTBEAT_URL   pinged on success, e.g. a healthchecks.io check, so
#                          a job that stops running at all raises an alert
set -eu

: "${DATABASE_URL:?DATABASE_URL is required}"
: "${BACKUP_AGE_RECIPIENT:?BACKUP_AGE_RECIPIENT is required}"
: "${BACKUP_S3_BUCKET:?BACKUP_S3_BUCKET is required}"

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) db-backup: $*"; }

prefix=${BACKUP_S3_PREFIX:-latch-api}
stamp=$(date -u +%Y-%m-%dT%H%M%SZ)
# The first of the month goes under monthly/ so a bucket lifecycle rule can
# keep it longer than the dailies.
if [ "$(date -u +%d)" = "01" ]; then tier=monthly; else tier=daily; fi
key="$prefix/$tier/$stamp.dump.age"

workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT

log "dump started (prefix=$prefix tier=$tier)"
pg_dump --format=custom --no-owner --no-acl --dbname="$DATABASE_URL" --file="$workdir/db.dump"

# A truncated or corrupt archive fails here instead of at restore time.
tables=$(pg_restore --list "$workdir/db.dump" | grep -c ' TABLE DATA ' || true)
if [ "$tables" -eq 0 ]; then
  log "dump has no table data, refusing to upload"
  exit 1
fi

age --encrypt --recipient "$BACKUP_AGE_RECIPIENT" --output "$workdir/db.dump.age" "$workdir/db.dump"
rm -f "$workdir/db.dump"
size=$(wc -c < "$workdir/db.dump.age" | tr -d ' ')

if [ -n "${BACKUP_S3_ENDPOINT:-}" ]; then
  aws s3 cp --only-show-errors --endpoint-url "$BACKUP_S3_ENDPOINT" "$workdir/db.dump.age" "s3://$BACKUP_S3_BUCKET/$key"
else
  aws s3 cp --only-show-errors "$workdir/db.dump.age" "s3://$BACKUP_S3_BUCKET/$key"
fi
log "uploaded s3://$BACKUP_S3_BUCKET/$key (bytes=$size tables=$tables)"

if [ -n "${BACKUP_HEARTBEAT_URL:-}" ]; then
  curl -fsS -m 10 --retry 3 "$BACKUP_HEARTBEAT_URL" > /dev/null || log "heartbeat ping failed"
fi
