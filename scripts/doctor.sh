#!/usr/bin/env bash
# Kratos doctor (Linux/macOS) - pre-flight environment and repo checks.
# Exit: 0 = ready (warnings allowed), 1 = at least one failure.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "$ROOT/scripts/termux/runtime.sh" ]]; then
  # shellcheck disable=SC1091
  . "$ROOT/scripts/termux/runtime.sh"
  if termux_runtime_selected; then
    termux_doctor
    exit $?
  fi
fi
fail=0; warn=0
pass() { echo "PASS  $1"; }
warn() { echo "WARN  $1"; warn=$((warn+1)); }
bad()  { echo "FAIL  $1"; fail=$((fail+1)); }

echo "Kratos doctor - $ROOT"
echo

# docker
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then pass "docker daemon running"; else bad "docker daemon not running"; fi
else
  bad "docker CLI not found"
fi

# images
for img in kratos-tools:core-v1 kratos-tools:full-v1 kratos-vpn-gateway:v1; do
  if docker image inspect "$img" >/dev/null 2>&1; then pass "image present: $img"
  elif [[ "$img" == kratos-tools:core-v1 || "$img" == kratos-vpn-gateway:v1 ]]; then bad "image missing: $img - run scripts/build-image.sh"
  fi
done

# egress config
if [[ -s "$ROOT/docker/secrets/wg0.conf" ]]; then
  pass "WireGuard config present"
  if [[ -f "$ROOT/scripts/check-wg-conf.sh" ]]; then
    while IFS= read -r l; do
      case "$l" in
        "PASS  "*) pass "${l:6}" ;;
        "WARN  "*) warn "${l:6}" ;;
        "FAIL  "*) bad "${l:6}" ;;
      esac
    done < <("$ROOT/scripts/check-wg-conf.sh" --rotation-only "$ROOT/docker/secrets/wg0.conf" 2>/dev/null || true)
  fi
elif [[ -f "$ROOT/docker/secrets/wg0.conf" ]]; then bad "WireGuard config is empty"
else warn "no WireGuard config (docker/secrets/wg0.conf) - gateway fails closed"; fi

# repo integrity
count=$(find "$ROOT/playbooks" -name SKILL.md 2>/dev/null | wc -l)
[[ "$count" -gt 0 ]] && pass "playbooks found: $count" || bad "no playbooks found"

# Probe for a working interpreter: on Git Bash `python3` can be the Microsoft Store stub, which
# is on PATH but exits non-zero instead of running anything.
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -n "$PY" ]] && [[ -f "$ROOT/scripts/lint-playbooks.py" ]]; then
  if "$PY" "$ROOT/scripts/lint-playbooks.py" >/dev/null 2>&1; then pass "playbook lint clean"; else bad "playbook lint reported errors"; fi
else
  warn "python not found - cannot run playbook lint"
fi

for f in scripts/kx.sh docker/compose.egress.yml docker/tools.yml docker/Dockerfile; do
  [[ -e "$ROOT/$f" ]] && pass "file present: $f" || bad "file missing: $f"
done

# archive / plaintext engagement tree (W6.1)
if [[ -n "$PY" && -f "$ROOT/scripts/kratos-archive.py" ]]; then
  while IFS= read -r l; do
    case "$l" in
      "OK    "*) pass "${l:6}" ;;
      "WARN  "*) warn "${l:6}" ;;
      "FAIL  "*) bad "${l:6}" ;;
    esac
  done < <("$PY" "$ROOT/scripts/kratos-archive.py" check --root "$ROOT" 2>/dev/null || true)
fi

# egress runtime health
if docker inspect -f '{{.State.Running}}' kratos-vpn-gateway 2>/dev/null | grep -q true; then
  if "$ROOT/scripts/egress-check.sh" >/dev/null 2>&1; then pass "egress tunnel healthy"; else warn "egress tunnel unhealthy - run scripts/egress-check.sh"; fi
else
  warn "egress stack not running - docker compose -f docker/compose.egress.yml up -d"
fi

# harness detection
[[ -d "${XDG_CONFIG_HOME:-$HOME/.config}/opencode" ]] && pass "OpenCode config dir found" || warn "OpenCode not detected (adapter install is scripts/install.sh)"
[[ -d "$ROOT/.cline" || -d "$ROOT/.clinerules" || -d "$HOME/.cline" ]] && pass "Cline detected" || warn "Cline not detected (adapter: scripts/sync-playbooks.sh)"
command -v freebuff >/dev/null 2>&1 && pass "Freebuff CLI found" || warn "Freebuff not detected (adapter: scripts/sync-playbooks.sh)"

echo
echo "$fail failure(s), $warn warning(s)"
if [[ $fail -gt 0 ]]; then echo "NOT READY"; exit 1; fi
echo "READY"
