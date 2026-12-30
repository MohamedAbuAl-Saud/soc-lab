#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-http://127.0.0.1:8088}"
head -c 4194304 /dev/urandom > /tmp/lab-exfil.bin
for attempt in 1 2 3; do
  curl -s -o /dev/null -w "%{http_code} %{size_upload}\n" -X POST "$TARGET/upload" --data-binary @/tmp/lab-exfil.bin
done
rm -f /tmp/lab-exfil.bin
