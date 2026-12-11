#!/bin/sh
# Restore a dump over the live database, then prove the audit chain survived.
#   usage: restore.sh /var/backups/branchwatch/branchwatch-<stamp>.dump
set -eu
dump="${1:?usage: restore.sh DUMPFILE}"
: "${BRANCHWATCH_DSN:?set BRANCHWATCH_DSN}"
pg_restore --list "$dump" > /dev/null
printf 'This REPLACES all data in the target database. Type RESTORE to continue: '
read -r answer
[ "$answer" = "RESTORE" ] || { echo aborted; exit 1; }
systemctl stop branchwatch 2>/dev/null || true
pg_restore --clean --if-exists --no-owner --dbname="$BRANCHWATCH_DSN" "$dump"
/opt/branchwatch/bin/branchwatch migrate up          # bring an older dump up to the current schema
/opt/branchwatch/bin/branchwatch verify-audit        # non-zero exit if the audit chain is broken
systemctl start branchwatch 2>/dev/null || true
echo "restore complete"
