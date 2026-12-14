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
# kx enforces the approved copy, so the fixture has to be approved before the matrix means anything.
if [[ -n "$PY" ]]; then
  "$PY" "$ROOT/scripts/scope.py" approve --engagement "$slug" --note "verify fixture" >/dev/null 2>&1
fi
bad=0
check_kx() { KRATOS_ENGAGEMENT="$slug" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "$1" >/dev/null 2>&1; local got=$?; [[ $got -eq $2 ]] || { echo "  case failed: $1 (got $got want $2)"; bad=$((bad+1)); }; }
check_kx "nmap -Pn example.com" 0
check_kx "nmap -Pn 203.0.113.55" 0
check_kx "nmap -Pn 8.8.8.8" 2
check_kx "curl https://evil.example/x" 2
[[ $bad -eq 0 ]] && p "kx.sh scope matrix (4 cases)" || f "kx.sh scope matrix"

# aggression guard: injection + clamping, including the concurrency levers that were unclamped
guard_bad=0
guard_probe() { KRATOS_ENGAGEMENT="$slug" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "$1" 2>&1 | tr '\n' ' '; }
for pair in \
  "ffuf -u https://example.com -w x|-rate 40" \
  "ffuf -u https://example.com -w x -rate 500|-rate 40" \
  "nuclei -u https://example.com -rl 300|-rl 40" \
  "feroxbuster -u https://example.com -w x -t 200|-t 50" \
  "feroxbuster -u https://example.com -w x --rate-limit 500|--rate-limit 40" \
  "nuclei -u https://example.com -c 75|-c 50" \
  "nuclei -u https://example.com|-c 50"; do
  gcmd="${pair%%|*}"; gmust="${pair##*|}"
  grep -qF -- "$gmust" <<< "$(guard_probe "$gcmd")" || guard_bad=$((guard_bad+1))
done
[[ $guard_bad -eq 0 ]] && p "aggression guard (7 cases)" || f "aggression guard ($guard_bad/7 cases failed)"

# scope approval: the allowlist the sandbox cannot widen
sap="$ROOT/.pentest/engagement/_verify-scope"; sgp="$ROOT/.pentest/guard/_verify-scope"
rm -rf "$sap" "$sgp"; mkdir -p "$sap"
printf 'host:example.com\n' > "$sap/scope.txt"
KRATOS_ENGAGEMENT="_verify-scope" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "nmap -Pn example.com" >/dev/null 2>&1
unapproved_rc=$?
if [[ -n "$PY" ]]; then
  "$PY" "$ROOT/scripts/scope.py" approve --engagement _verify-scope --note verify >/dev/null 2>&1
fi
KRATOS_ENGAGEMENT="_verify-scope" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "nmap -Pn example.com" >/dev/null 2>&1
approved_rc=$?
# The attack the guard exists to stop: append a host from inside the sandbox and try again.
# Write to the fixture's path directly rather than through /workspace: a dry run never re-points that
# symlink, so going through it would write into whichever engagement ran last.
if $TO docker info >/dev/null 2>&1 && [[ "$($TO docker inspect -f '{{.State.Running}}' kratos-tools 2>/dev/null || echo false)" == "true" ]]; then
  $TO docker exec kratos-tools bash -lc 'echo "host:attacker.example" >> /engagements/_verify-scope/scope.txt' >/dev/null 2>&1
else
  printf 'host:attacker.example\n' >> "$sap/scope.txt"
fi
KRATOS_ENGAGEMENT="_verify-scope" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "nmap -Pn example.com" >/dev/null 2>&1
tamper_rc=$?
if [[ "$unapproved_rc" -eq 2 && "$approved_rc" -eq 0 && "$tamper_rc" -eq 2 ]]; then
  p "scope approval (unapproved 2, approved 0, sandbox tamper 2)"
else
  f "scope approval: unapproved=$unapproved_rc approved=$approved_rc tamper=$tamper_rc (want 2,0,2)"
fi
rm -rf "$sap" "$sgp"

# client-authorised impact envelope: raises the ceiling only while granted, and is time-boxed
ie="$ROOT/.pentest/engagement/_verify-impact"; ig="$ROOT/.pentest/guard/_verify-impact"
rm -rf "$ie" "$ig"; mkdir -p "$ie"
printf 'host:example.com\n' > "$ie/scope.txt"
if [[ -n "$PY" ]]; then "$PY" "$ROOT/scripts/scope.py" approve --engagement _verify-impact --note verify >/dev/null 2>&1; fi
imp_probe() { KRATOS_ENGAGEMENT=_verify-impact KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" "ffuf -u https://example.com -w x -rate 500" 2>&1 | grep -oE -- '-rate [0-9]+' | head -1; }
imp_base="$(imp_probe)"
if [[ -n "$PY" ]]; then
  "$PY" "$ROOT/scripts/impact.py" grant --engagement _verify-impact --profile elevated --ref "verify fixture" --until 2099-01-01T00:00:00Z >/dev/null 2>&1
fi
imp_granted="$(imp_probe)"
if [[ -n "$PY" ]]; then "$PY" "$ROOT/scripts/impact.py" revoke --engagement _verify-impact >/dev/null 2>&1; fi
imp_revoked="$(imp_probe)"
if [[ "$imp_base" == "-rate 40" && "$imp_granted" == "-rate 200" && "$imp_revoked" == "-rate 40" ]]; then
  p "impact envelope (default 40, client-granted 200, revoked 40)"
else
  f "impact envelope: base='$imp_base' granted='$imp_granted' revoked='$imp_revoked' (want -rate 40, -rate 200, -rate 40)"
fi
rm -rf "$ie" "$ig"

# criticality gate: a Critical claim carries the artifact that earns it, a High only warns, and
# impact that lands only on the tester is capped.
if [[ -n "$PY" ]]; then
  ceng="$ROOT/.pentest/engagement/_verify-crit"
  rm -rf "$ceng"; mkdir -p "$ceng/evidence/empty" "$ceng/evidence/proven" "$ceng/evidence/self"
  printf "host:example.com\n" > "$ceng/scope.txt"
  printf "id output + file sha256\n" > "$ceng/evidence/proven/impact.txt"
  cat > "$ceng/findings.md" <<'CRITEOF'
## F-01 Unbacked critical -- Critical

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/empty/
- Summary: s
- PoC: p

## F-02 Backed critical -- Critical

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/proven/
- Summary: s
- PoC: p

## F-03 self-XSS in profile bio -- High

- Class: fixture | CVSS: n/a | Tags: none
- Target: https://example.com   Evidence: evidence/self/
- Summary: s
- PoC: p
CRITEOF
  "$PY" "$ROOT/scripts/kratos-state.py" build --engagement "_verify-crit" >/dev/null 2>&1
  if "$PY" - "$ceng/findings.json" <<'PYEOF'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8-sig"))
by = {f["id"]: f for f in data.get("findings", [])}
want = (bool(by["F-01"].get("artifact_missing")),
        not bool(by["F-02"].get("artifact_missing")),
        bool(by["F-03"].get("self_only")))
sys.exit(0 if want == (True, True, True) else 1)
PYEOF
  then p "criticality gate (unbacked flagged, backed clean, self-only capped)"
  else f "criticality gate"; fi
  rm -rf "$ceng"
else s "criticality gate (python missing)"; fi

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
rm -rf "$ROOT/.pentest/guard/$slug"
# Fixtures remove their engagement directory but each would also have to remember its guard; drop any
# approval whose engagement is gone so the tree stays tidy for the operator.
if [[ -d "$ROOT/.pentest/guard" ]]; then
  for g in "$ROOT/.pentest/guard"/*; do
    [[ -d "$g" ]] || continue
    [[ -d "$ROOT/.pentest/engagement/$(basename "$g")" ]] || rm -rf "$g"
  done
fi

echo
echo "$pass passed, $fail failed, $skip skipped"
if [[ $fail -gt 0 ]]; then echo "VERIFY FAILED"; exit 1; fi
if [[ $STRICT -eq 1 && $skip -gt 0 ]]; then echo "VERIFY INCOMPLETE (strict)"; exit 1; fi
echo "VERIFY OK"
