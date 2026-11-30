#!/usr/bin/env bash
# Kratos verification harness (Linux/macOS) - the "tests after" rule.
#   ./scripts/verify.sh            # SKIPs allowed
#   ./scripts/verify.sh --strict   # SKIPs also fail
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STRICT=0; [[ "${1:-}" == "--strict" ]] && STRICT=1
pass=0; fail=0; skip=0
p() { echo "PASS  $1"; pass=$((pass+1)); }
f() { echo "FAIL  $1"; fail=$((fail+1)); }
s() { echo "SKIP  $1"; skip=$((skip+1)); }

echo "Kratos verify - $ROOT"
echo

# structure
missing=0
for x in README.md AGENTS.md CONTRIBUTING.md LICENSE .gitignore pentest.example.json kratos \
         scripts/kratos.sh scripts/kx.sh scripts/lint-playbooks.py scripts/doctor.sh \
         scripts/egress-check.sh scripts/check-wg-conf.sh scripts/install.sh scripts/build-image.sh \
         docker/Dockerfile docker/tools.yml docker/compose.egress.yml docker/services.txt \
         docker/gateway/Dockerfile docker/gateway/entrypoint.sh docker/gateway/scope-sync.sh \
         adapters/opencode/package.json adapters/opencode/src/index.ts templates/playbook-template.md; do
  [[ -e "$ROOT/$x" ]] || { echo "  missing: $x"; missing=$((missing+1)); }
done
[[ $missing -eq 0 ]] && p "repo structure" || f "repo structure ($missing missing)"

# lint -- probe candidates for a *working* interpreter: on Git Bash `python3` can be the
# Microsoft Store stub, which is on PATH but exits non-zero instead of running anything.
PY=""
for c in python3 python py; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -n "$PY" ]]; then
  if "$PY" "$ROOT/scripts/lint-playbooks.py" >/dev/null 2>&1; then p "playbook lint"; else f "playbook lint"; fi
else s "playbook lint (python missing)"; fi

# bash syntax (self + siblings)
bad=0
while IFS= read -r sf; do bash -n "$sf" 2>/dev/null || bad=$((bad+1)); done < <(find "$ROOT" -type f \( -name "*.sh" -o -name "kratos" \) -not -path "*/node_modules/*")
[[ $bad -eq 0 ]] && p "bash syntax" || f "bash syntax ($bad files)"

# docker
if command -v timeout >/dev/null 2>&1; then TO="timeout 10"; else TO=""; fi
if $TO docker info >/dev/null 2>&1; then
  p "docker daemon"
  if $TO docker image inspect kratos-tools:core-v1 >/dev/null 2>&1 || $TO docker image inspect kratos-tools:full-v1 >/dev/null 2>&1; then p "tools image"; else s "tools image (not built yet)"; fi
  $TO docker image inspect kratos-vpn-gateway:v1 >/dev/null 2>&1 && p "gateway image" || s "gateway image (not built)"
else
  s "docker daemon (not running)"; s "images"; s "egress health"
fi

# compose profile interpolation (daemon-independent)
COMPOSE_OUT="$(KRATOS_TOOLS_IMAGE="kratos-tools:full-v1" docker compose -f "$ROOT/docker/compose.egress.yml" config 2>/dev/null || true)"
[[ "$COMPOSE_OUT" == *"kratos-tools:full-v1"* ]] && p "compose profile interpolation (full)" || s "compose profile interpolation (docker compose unavailable)"

# kx.sh scope matrix
slug="_verify-$RANDOM"
eng="$ROOT/.pentest/engagement/$slug"
mkdir -p "$eng"
printf "host:example.com\ncidr:203.0.113.0/24\nip:198.51.100.7\n" > "$eng/scope.txt"
bad=0
check_kx() { KRATOS_ENGAGEMENT="$slug" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "$1" >/dev/null 2>&1; local got=$?; [[ $got -eq $2 ]] || { echo "  case failed: $1 (got $got want $2)"; bad=$((bad+1)); }; }
check_kx "nmap -Pn example.com" 0
check_kx "nmap -Pn 203.0.113.55" 0
check_kx "nmap -Pn 8.8.8.8" 2
check_kx "curl https://evil.example/x" 2
[[ $bad -eq 0 ]] && p "kx.sh scope matrix (4 cases)" || f "kx.sh scope matrix"

# aggression guard clamp
GUARD_OUT="$(KRATOS_ENGAGEMENT="$slug" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "ffuf -u https://example.com -w x -rate 500" 2>&1)"
[[ "$GUARD_OUT" == *"-rate 40"* ]] && p "aggression guard (clamp)" || f "aggression guard (clamp)"

# gateway scope pair
if $TO docker info >/dev/null 2>&1 && [[ "$($TO docker inspect -f '{{.State.Running}}' kratos-vpn-gateway 2>/dev/null || echo false)" == "true" ]]; then
  $TO docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/config/engagement/$slug/scope.txt" >/dev/null 2>&1
  in_code="$(timeout 30 docker exec kratos-vpn-gateway curl -s -o /dev/null -w '%{http_code}' --max-time 12 https://example.com 2>/dev/null)"
  out_code="$(timeout 20 docker exec kratos-vpn-gateway curl -s -o /dev/null -w '%{http_code}' --max-time 6 https://example.net 2>/dev/null)"
  [[ "$in_code" == "200" ]] && p "gateway: in-scope fetch (200)" || f "gateway: in-scope fetch ('$in_code')"
  [[ "$out_code" != "200" ]] && p "gateway: out-of-scope blocked ('$out_code')" || f "gateway: out-of-scope NOT blocked"
  printf "# verification complete\n" > "$eng/scope.txt"
  $TO docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/config/engagement/$slug/scope.txt" >/dev/null 2>&1
else
  s "gateway scope enforcement (gateway not running)"
fi

rm -rf "$eng"

echo
echo "$pass passed, $fail failed, $skip skipped"
if [[ $fail -gt 0 ]]; then echo "VERIFY FAILED"; exit 1; fi
if [[ $STRICT -eq 1 && $skip -gt 0 ]]; then echo "VERIFY INCOMPLETE (strict)"; exit 1; fi
echo "VERIFY OK"
