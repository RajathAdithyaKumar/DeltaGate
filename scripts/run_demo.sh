#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
set +e
deltagate analyze --baseline examples/baseline.json \
  --plan examples/plan-escalating.json --config examples/config.json \
  --report report.json --comment-file comment.md --history deltagate.db
code=$?
set -e
if [ "$code" -ne 1 ]; then
  echo "Expected blocked escalation (exit 1), got $code" >&2
  exit 2
fi
deltagate analyze --baseline examples/baseline.json \
  --plan examples/plan-safe.json --config examples/config.json --report safe-report.json
