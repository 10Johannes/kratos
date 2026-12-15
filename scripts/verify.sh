#!/usr/bin/env bash
# Kratos verification harness (Linux/macOS) - thin wrapper over the shared check list.
#   ./scripts/verify.sh            # SKIPs allowed
#   ./scripts/verify.sh --strict   # SKIPs also fail
# The list is scripts/verify/checks.json; scripts/verify/runner.py executes it. verify.ps1 runs the
# same list via the same runner, so a check added once is enforced on both shells.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -z "$PY" ]]; then
  echo "SKIP  shared checks (python missing)"
  echo
  echo "0 passed, 0 failed, 1 skipped"
  echo "VERIFY INCOMPLETE (python is required for the shared check list)"
  exit 1
fi

exec "$PY" "$ROOT/scripts/verify/runner.py" --shell sh "$@"
