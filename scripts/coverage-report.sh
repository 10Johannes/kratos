#!/usr/bin/env bash
# Generate coverage.md from playbook frontmatter tags.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if command -v python3 >/dev/null 2>&1; then
  python3 scripts/coverage-report.py
elif command -v python >/dev/null 2>&1; then
  python scripts/coverage-report.py
else
  echo "FAIL  python not found"
  exit 1
fi
