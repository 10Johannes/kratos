#!/usr/bin/env bash
# Termux runtime doctor (invoked by scripts/doctor.sh / kratos.sh doctor in termux mode).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT/scripts/termux/runtime.sh"
termux_doctor
