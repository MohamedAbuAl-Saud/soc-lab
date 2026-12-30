#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-http://127.0.0.1:8088}"
PATHS="/admin /phpmyadmin /.env /wp-login.php /../../etc/passwd /server-status /actuator/env /.git/config /backup.zip /shell.php /cgi-bin/test.cgi /console"
for path in $PATHS; do
  curl -s -o /dev/null -A "Nikto/2.5.0" -w "%{http_code} ${path}\n" "$TARGET${path}" || true
done
curl -s -o /dev/null -A "Nikto/2.5.0" --path-as-is -w "%{http_code} traversal\n" "$TARGET/../../etc/passwd" || true
curl -s -o /dev/null -A "Nikto/2.5.0" --path-as-is -w "%{http_code} traversal\n" "$TARGET/static/../../../../etc/shadow" || true
