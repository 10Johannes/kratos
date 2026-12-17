#!/usr/bin/env bash
# Kratos Termux docker compatibility shim (installed as $PREFIX/bin/docker only when
# no real docker exists). Playbooks contain literal
#     docker exec kratos-tools bash -lc '...'
# lines; in Termux there is no Docker daemon, but the command still has to be validated
# by kx (scope/guard/ledger/pacing) because Termux mode is wrapper-only. This shim maps
# only `docker exec kratos-tools bash -lc <cmd>` (and -c) to `kx <cmd>`, preserving argv
# exactly and avoiding any shell re-evaluation.
#
# Every other docker subcommand (including `docker info`, compose, image, interactive
# `docker exec -it kratos-tools bash`) fails clearly. `docker info` failing makes the
# shared verification runner mark Docker-dependent checks SKIP.
set -uo pipefail

ROOT="${KRATOS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
die() { echo "docker(termux shim): $*" >&2; exit 1; }

case "${1:-}" in
  exec) ;;
  info|version|ps|images|image|inspect|compose|run|start|stop|restart|logs|pull|build|rm|rmi|volume|network|system|login|push)
    die "Docker is not available in Termux runtime (use kx / the configured backend; see docs/termux.md)."
    ;;
  ""|-h|--help)
    echo "Kratos Termux docker shim: only 'docker exec kratos-tools bash -lc <command>' is supported and routes through kx."
    exit 0
    ;;
  *)
    die "unsupported Docker subcommand '$1' in Termux runtime."
    ;;
esac
shift

interactive=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --) shift; break ;;
    -i|--interactive|-t|--tty|-it|-ti) interactive=1; shift ;;
    -*) die "unsupported docker exec option '$1'." ;;
    *) break ;;
  esac
done

container="${1:-}"
shift || true
[[ -n "$container" ]] || die "missing container name (only kratos-tools is supported)."
[[ "$container" == "kratos-tools" ]] || die "unknown container '$container' (only kratos-tools is supported)."

[[ $# -gt 0 ]] || die "missing command for kratos-tools."
if [[ "$1" == "bash" || "$1" == "/bin/bash" || "$1" == "sh" || "$1" == "/bin/sh" ]]; then
  shift
fi
if [[ $# -eq 0 ]]; then
  die "interactive shells are not available in wrapper-only Termux runtime; run commands through kx instead."
fi
case "$1" in
  -lc|-c) shift ;;
  -*lc) shift ;;
  *)
    die "only 'bash -lc <command>' is supported in wrapper-only Termux runtime; use kx '<command>' instead."
    ;;
esac
[[ $# -eq 1 ]] || die "expected exactly one command argument after bash -lc."
cmd="$1"
if [[ "$interactive" == "1" ]]; then
  die "interactive flags (-i/-t) are not supported in wrapper-only Termux runtime; use bash scripts/kx.sh '<command>'."
fi

# Route the inner command through kx: scope validation, guard, pacing, budgets, ledger
# and the backend selection all happen there (no bypass by playbook docker-exec lines).
export KRATOS_ROOT="$ROOT"
exec bash "$ROOT/scripts/kx.sh" "$cmd"
