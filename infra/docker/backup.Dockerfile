# Backup / restore tool (infra/backup/dnb-backup.sh). Its own client is for the bundled PostgreSQL 16; managed databases may be
# newer, so the clients of 17 and 18 are there too, and the tool takes the one of the server's version.
FROM postgres:16-alpine@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585
# Alpine security fixes released after the base image was built; age encrypts, rclone uploads to S3.
# gosu only serves the base image's server entrypoint (dropping root): this image never runs the server,
# already runs as postgres, and gosu's bundled Go runtime carries known CVEs, so it is removed.
RUN apk upgrade --no-cache && apk add --no-cache age rclone postgresql17-client postgresql18-client \
 && rm -f /usr/local/bin/gosu \
 && mkdir -p /backups && chown postgres:postgres /backups
COPY --chmod=0755 infra/backup/dnb-backup.sh /usr/local/bin/dnb-backup
LABEL org.opencontainers.image.title="dnb-backup" org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Do Not Believe (DNB), backups: encrypted PostgreSQL backups to a folder or S3 storage, and the restore. It can write backups but not read them."
USER postgres
WORKDIR /tmp
STOPSIGNAL SIGTERM
ENTRYPOINT ["dnb-backup"]
CMD ["run"]
