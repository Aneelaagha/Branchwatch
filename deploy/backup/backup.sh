#!/bin/sh
# Nightly logical backup for the Linux deployment. Run as a user that can connect to the database.
set -eu
dir="${BACKUP_DIR:-/var/backups/branchwatch}"
mkdir -p "$dir"
file="$dir/branchwatch-$(date -u +%Y%m%dT%H%M%SZ).dump"
pg_dump --format=custom --dbname="${BRANCHWATCH_DSN:?set BRANCHWATCH_DSN}" --file="$file"
pg_restore --list "$file" > /dev/null          # a dump that cannot be read back is not a backup
find "$dir" -name 'branchwatch-*.dump' -mtime +14 -delete
echo "wrote $file"
