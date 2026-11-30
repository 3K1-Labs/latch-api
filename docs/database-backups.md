# Database Backups and Restore Runbook

latch-api's Postgres is protected by two independent layers:

| Layer | What it is | Covers | Does not cover |
|---|---|---|---|
| 1. Provider point-in-time restore (PITR) | Built into paid Render Postgres and Neon Launch | Bad migration, accidental `DELETE`/`UPDATE`, anything inside the retention window (a few days to a week) | Losing the provider account or the instance itself, problems noticed after the window |
| 2. Nightly encrypted dump | `deploy/db-backup/`, a Render Cron Job that uploads an encrypted `pg_dump` to S3-compatible storage outside Render | Everything layer 1 doesn't: account loss, a deleted instance, a billing lapse, long retention | Writes made since the last nightly run |

Use layer 1 first when it can reach the moment you need. It loses almost no data. Layer 2 is the fallback.

Free-tier Render Postgres has **no backups** and is deleted after 30 days. Never run a mainnet database on it.

Redis needs no backup. It holds only OTPs, rate-limit counters and caches, all of which rebuild themselves.

---

## Why the dump is encrypted

In Phase 1 encryption (see [`encryption.md`](encryption.md)), the per-user AES keys in `user_encryption_keys` live in the same database as the ciphertext in `credential_backups`. A plain dump holds both, so anyone holding it could decrypt every backup. So:

- Each dump is encrypted with [age](https://age-encryption.org) to a **public key** before upload. The cron job never sees the private key.
- The **private key is kept offline**, separately from the bucket credentials. Store two copies, for example in a password manager and on an offline medium. **Without it, no dump can be restored.**
- The bucket credentials given to the cron job can **write only**. They cannot read, list or delete objects.

---

## One-time setup

### 1. Generate the age key pair

On a trusted machine:

```bash
brew install age          # or: apk add age / apt install age
age-keygen -o latch-backup.key
# prints: Public key: age1...
```

The `age1...` public key becomes `BACKUP_AGE_RECIPIENT`. Move `latch-backup.key` into the password manager and offline storage, then delete it from the machine.

### 2. Create the bucket

Any S3-compatible store works. Cloudflare R2 has no egress fees, which keeps restores free. Backblaze B2 and AWS S3 are also fine.

1. Create a bucket, for example `latch-db-backups`, in a different provider from Render.
2. **Enable versioning, or object lock if available**, so a leaked credential can't overwrite or delete the history.
3. Add lifecycle rules:
   - prefix `<db>/daily/`: delete after **35 days**
   - prefix `<db>/monthly/`: delete after **365 days**
4. Create an API token scoped to this bucket with **PutObject only** (on R2: *Object Write*). Keep a separate read token for restores, stored with the age private key rather than in Render.

### 3. Create the Render Cron Job

Render dashboard → **New → Cron Job** → connect this repo:

| Setting | Value |
|---|---|
| Runtime | Docker |
| Dockerfile path | `deploy/db-backup/Dockerfile` |
| Docker build context | `deploy/db-backup` |
| Schedule | `0 3 * * *` (03:00 UTC daily) |
| Region | Same as the database, so the internal URL can be used |

Environment variables:

| Variable | Value |
|---|---|
| `DATABASE_URL` | The database's **internal** connection string |
| `PG_MAJOR` | The database server's Postgres major version, e.g. `16` or `17` (Dashboard → database → Info). Render passes it to the Docker build, which installs the matching `pg_dump` |
| `BACKUP_AGE_RECIPIENT` | `age1...` from step 1 |
| `BACKUP_S3_BUCKET` | `latch-db-backups` |
| `BACKUP_S3_PREFIX` | One per database: `latch-api-mainnet`, `latch-api-testnet`, `latch-relayer-mainnet` |
| `BACKUP_S3_ENDPOINT` | R2: `https://<account-id>.r2.cloudflarestorage.com`. B2: the bucket's S3 endpoint. AWS: leave unset |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | The write-only token from step 2 |
| `AWS_DEFAULT_REGION` | R2: `auto`. Otherwise the bucket's region |
| `BACKUP_HEARTBEAT_URL` | Optional, recommended: a [healthchecks.io](https://healthchecks.io) check with a daily period. It alerts if the job **stops running**, which a failure notification can't catch |

The job works the same against Neon or any other Postgres. Only `DATABASE_URL` changes.

**Back up every database that matters.** The mainnet `latch-relayer` database needs its own cron job with its own prefix, because its memo-ID allocations are what match deposits to users.

### 4. Turn on failure alerts

Enable failure notifications for the cron job in Render's notification settings. Then click **Trigger Run** and confirm the log shows:

```
... db-backup: dump started (prefix=latch-api-mainnet tier=daily)
... db-backup: uploaded s3://latch-db-backups/latch-api-mainnet/daily/2026-12-01T030000Z.dump.age (bytes=... tables=...)
```

Then run a restore drill (below) against that first dump. A backup that has never been restored doesn't count.

---

## What the job does

`deploy/db-backup/backup.sh` does the following:

1. `pg_dump --format=custom --no-owner --no-acl`, which covers every schema, including `webapp` and the golang-migrate `schema_migrations` table.
2. `pg_restore --list` on the result, refusing to upload a dump with no table data. This catches a truncated archive at backup time instead of at restore time.
3. Encrypts the dump with age, deletes the plaintext, and uploads it to `<prefix>/<daily|monthly>/<UTC timestamp>.dump.age`. The 1st of each month goes to `monthly/`.
4. Pings the heartbeat URL if one is set.

Any failure exits non-zero, so Render marks the run failed. The connection string and credentials are never logged.

The `pg_dump` version must match the server's major version, which `PG_MAJOR` controls (default `16`). An older `pg_dump` refuses to dump a newer server. A newer one writes dumps that a newer `pg_restore` then can't load into the older server: for example, 17 emits `SET transaction_timeout`, which Postgres 16 rejects. **When upgrading the database's major version, change `PG_MAJOR` and redeploy the cron job in the same change.**

---

## Restoring

### Decide which path

```
Is the moment you need within the provider's PITR window?
├── yes → Path A (PITR), which loses minutes of data at most
└── no, or the instance/account is gone → Path B (nightly dump), which loses up to ~24h
```

Both paths restore into a **new** database and then repoint the app. Never restore over the live database: keep it untouched until the restored copy has been checked.

### Path A: point-in-time restore on Render

1. Dashboard → the Postgres instance → **Recovery** → pick the timestamp just **before** the incident. Render creates a new instance from it.
2. Run the [verification checks](#verify-the-restored-database) against the new instance.
3. Put the app into a safe state: scale the web service down, or suspend it, so nothing writes to the old database during the cutover.
4. Update `DATABASE_URL` on the latch-api service (and on the backup cron job) to the new instance's internal URL, then redeploy.
5. Keep the old instance until you're sure nothing else needs to be recovered from it, then delete it.

On Neon, the equivalent is creating a branch from a point in time and pointing `DATABASE_URL` at it.

### Path B: restore from a nightly dump

Do this on a trusted machine that holds the age private key and the bucket's **read** token. It needs `age`, `pg_restore` and `psql` (`brew install age postgresql@16`, or whichever version matches `PG_MAJOR`).

**Restore into a server and with a `pg_restore` of the same major version as `PG_MAJOR`.** A mismatch fails partway through, for example 17 tools against a 16 server.

```bash
# 1. Find and download the dump
export AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_DEFAULT_REGION=auto
EP=--endpoint-url=https://<account-id>.r2.cloudflarestorage.com   # omit on AWS
aws s3 ls $EP s3://latch-db-backups/latch-api-mainnet/daily/ | tail -5
aws s3 cp $EP s3://latch-db-backups/latch-api-mainnet/daily/<stamp>.dump.age .

# 2. Decrypt
age --decrypt --identity /path/to/latch-backup.key --output latch.dump <stamp>.dump.age

# 3. Restore into a NEW, empty database on the same Postgres major version
#    (Render: create a new Postgres instance and use its External URL)
pg_restore --no-owner --no-acl --exit-on-error --dbname="$TARGET_DATABASE_URL" latch.dump

# 4. Remove the plaintext as soon as you're done
rm -f latch.dump <stamp>.dump.age
```

Then follow Path A steps 2 to 5: verify, pause writes, repoint `DATABASE_URL`, and redeploy.

Notes:

- The dump includes `schema_migrations`, so the server's startup migration step is a no-op on the restored database. If the dump predates a migration that has since shipped, the server applies it at startup as usual.
- Everything written after the dump was taken is lost. For latch-api, that means a user who stored or replaced a credential backup that day must back up again from the app. Refresh tokens issued since then are gone, so those users sign in again. On-chain state (wallets, balances) is unaffected, because it lives on Stellar and not in this database.
- For the **relayer** database, check with the relayer runbook before bringing a restored copy live. Intents minted after the dump won't exist, so deposits against them won't match until they're reconciled.

### Verify the restored database

```bash
psql "$TARGET_DATABASE_URL" <<'SQL'
SELECT version, dirty FROM schema_migrations;   -- dirty must be false
SELECT count(*) AS users FROM users;
SELECT count(*) AS backups FROM credential_backups;
SELECT count(*) AS keys FROM user_encryption_keys;  -- Phase 1: must not be lower than backups
SELECT max(created_at) AS newest_audit FROM audit_log;  -- how far the data reaches
SQL
```

Compare the counts with the live database, or with the last drill's numbers, and confirm that `newest_audit` matches the restore point you meant to pick. Then start the app against it and check that `GET /health` returns 200.

---

## Restore drill (quarterly)

A drill runs Path B end to end without touching production:

1. Pick last night's dump and restore it, following Path B, into a scratch database. A local `docker run -d -e POSTGRES_PASSWORD=pw -p 5433:5432 postgres:16-alpine` is enough, with the image tag matching `PG_MAJOR`.
2. Run the verification queries.
3. Start latch-api locally against it (`DATABASE_URL=... make run`) and hit `/health`.
4. Delete the scratch database and the plaintext dump.
5. Record the date, the dump used, the row counts and the time taken. Next quarter's drill compares against these numbers.

Also confirm, once a quarter, that both copies of the age private key can still be found and opened.
