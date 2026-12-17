#!/usr/bin/env bash
# Android lab networking helper for Termux runtime (mobile-android dynamic checks).
#
# Uses network adb only: an engagement-owned emulator/device reachable on the LAN or
# loopback via `adb connect <host>:<port>`. Every adb command routes through kx, so the
# target host must be in the engagement's approved scope.txt (strict in Termux mode: no
# implicit trust for private/localhost IPs). USB/OTG passthrough is root-kernel/device
# dependent and is not managed by this helper.
#
# Usage:
#   bash scripts/termux/adb-lab.sh connect <host:port> [--dry-run]
#   bash scripts/termux/adb-lab.sh disconnect [<host:port>] [--dry-run]
#   bash scripts/termux/adb-lab.sh devices [--dry-run]
#   KRATOS_ENGAGEMENT=<slug> is required (or exactly one engagement directory).
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DRY=0
ARGS=()
for a in "$@"; do
  if [[ "$a" == "--dry-run" ]]; then DRY=1; else ARGS+=("$a"); fi
done

usage() {
  sed -n '2,17p' "$0"
  exit 1
}

[[ ${#ARGS[@]} -ge 1 ]] || usage
ACTION="${ARGS[0]}"
TARGET="${ARGS[1]:-}"

valid_target() {
  local t="$1"
  [[ "$t" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{1,5}$ ]] || {
    echo "REFUSED: invalid adb target '$t' (expected host:port, e.g. 192.0.2.10:5555)" >&2
    return 1
  }
  local port="${t##*:}"
  (( port >= 1 && port <= 65535 )) || { echo "REFUSED: invalid port in '$t'" >&2; return 1; }
  return 0
}

run_kx() { # command string; validates with dry-run first, then executes unless --dry-run
  local cmd="$1" out rc
  if [[ "$DRY" == "1" ]]; then
    KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "$cmd"
    exit $?
  fi
  out="$(KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "$cmd" 2>&1)"; rc=$?
  if [[ $rc -ne 0 ]]; then
    printf '%s\n' "$out" >&2
    echo "REFUSED: kx scope/guard gate rejected adb command (target must be in approved scope.txt)." >&2
    exit $rc
  fi
  bash "$ROOT/scripts/kx.sh" "$cmd"
  exit $?
}

case "$ACTION" in
  connect)
    [[ -n "$TARGET" ]] || usage
    valid_target "$TARGET" || exit 2
    run_kx "adb connect $TARGET"
    ;;
  disconnect)
    if [[ -n "$TARGET" ]]; then
      valid_target "$TARGET" || exit 2
      run_kx "adb disconnect $TARGET"
    else
      run_kx "adb disconnect"
    fi
    ;;
  devices)
    run_kx "adb devices"
    ;;
  *)
    usage
    ;;
esac
