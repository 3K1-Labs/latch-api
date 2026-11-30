# Nightly encrypted Postgres backup, run as a Render Cron Job.
# See docs/database-backups.md for setup and restore.
FROM alpine:3.21

# Must equal the database server's major version. A newer pg_dump writes an
# archive that only restores cleanly into a server at least as new as itself,
# and an older one refuses to dump a newer server. On Render, set PG_MAJOR as
# an environment variable on the cron job: Render passes those to the build.
ARG PG_MAJOR=16

RUN apk --no-cache add "postgresql${PG_MAJOR}-client" age aws-cli ca-certificates curl \
    && adduser -D -u 10001 backup

COPY --chmod=0755 backup.sh /usr/local/bin/backup.sh

USER backup
WORKDIR /home/backup

ENTRYPOINT ["/usr/local/bin/backup.sh"]
