#!/usr/bin/env bash
set -euo pipefail
TARGET="${TARGET:-http://127.0.0.1:8088}"
for command in "sudo -l" "find / -perm -4000 -type f 2>/dev/null" "cat /etc/shadow" "crontab -l" "ls -la /root"; do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "$TARGET/shell" --data "$command"
done
