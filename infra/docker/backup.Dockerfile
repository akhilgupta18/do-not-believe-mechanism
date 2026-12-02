# Backup / restore tool (infra/backup/dnb-backup.sh). Same PostgreSQL major version as the database.
FROM postgres:19-alpine
# Alpine security fixes released after the base image was built; age encrypts, rclone uploads to S3.
# gosu only serves the base image's server entrypoint (dropping root): this image never runs the server,
# already runs as postgres, and gosu's bundled Go runtime carries known CVEs, so it is removed.
RUN apk upgrade --no-cache && apk add --no-cache age rclone \
 && rm -f /usr/local/bin/gosu \
 && mkdir -p /backups && chown postgres:postgres /backups
COPY --chmod=0755 infra/backup/dnb-backup.sh /usr/local/bin/dnb-backup
USER postgres
WORKDIR /tmp
STOPSIGNAL SIGTERM
ENTRYPOINT ["dnb-backup"]
CMD ["run"]
