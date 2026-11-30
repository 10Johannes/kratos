#!/usr/bin/env bash
# Generate coverage.md from playbook frontmatter tags.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# Probe for a working interpreter: on Git Bash `python3` can be the Microsoft Store stub, which
# is on PATH but exits non-zero instead of running anything.
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -n "$PY" ]]; then
  "$PY" scripts/coverage-report.py
else
  echo "FAIL  python not found"
  exit 1
fi
