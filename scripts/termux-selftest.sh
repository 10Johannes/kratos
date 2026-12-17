#!/usr/bin/env bash
# On-device Termux runtime selftest. Run inside Termux:
#   bash scripts/termux-selftest.sh [--no-verify] [--quick]
# Uses an isolated fixture engagement, generates no target traffic (echo/pwd/dry-run
# only), cleans its fixture on exit, and reports capability/backend + shared checks.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT/scripts/termux/runtime.sh"
DO_VERIFY=1
for a in "$@"; do
  case "$a" in
    --no-verify) DO_VERIFY=0 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "unknown option: $a" >&2; exit 1 ;;
  esac
done

PASS_N=0; FAIL_N=0
ok()   { echo "PASS  $1"; PASS_N=$((PASS_N+1)); }
bad()  { echo "FAIL  $1"; FAIL_N=$((FAIL_N+1)); }

find_python() {
  local c
  for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then echo "$c"; return 0; fi
  done
  return 1
}
PY="$(find_python)" || { echo "FAIL  python3 not found" >&2; exit 1; }

echo "Kratos Termux selftest - $ROOT"
termux_status
BACKEND="$(termux_backend_detect 2>/dev/null || echo none)"
if [[ "$BACKEND" == "none" ]]; then
  bad "no Termux backend available (run bash scripts/termux/setup.sh or set KRATOS_NETHUNTER_ROOT)"
  echo "0 passed, 1 failed"; exit 1
fi
ok "backend selected: $BACKEND"

SLUG="_termux-selftest-$$"
ENG="$ROOT/.pentest/engagement/$SLUG"
GUARD="$ROOT/.pentest/guard/$SLUG"
cleanup() {
  rm -rf "$ENG" "$GUARD"
}
trap cleanup EXIT

mkdir -p "$ENG/logs" "$ENG/evidence"
printf 'host:example.com\nip:127.0.0.1\n' > "$ENG/scope.txt"
printf '# Findings - termux selftest\n' > "$ENG/findings.md"
printf '{"engagement_id":"TERMUX-SELFTEST","target":"example.com","scope":[],"intensity":"balanced","egress":{"profile":"unmanaged","verified_ip":null}}\n' > "$ENG/metadata.json"
if "$PY" "$ROOT/scripts/scope.py" approve --engagement "$SLUG" --note "termux selftest" >/dev/null 2>&1; then
  ok "fixture scope approved"
else
  bad "fixture scope approval failed"; echo "$PASS_N passed, $FAIL_N failed"; exit 1
fi
export KRATOS_ENGAGEMENT="$SLUG" KRATOS_RUNTIME=termux KRATOS_TERMUX_QUIET=1

expect_rc() { # <name> <want> <cmd...>
  local name="$1" want="$2"; shift 2
  local out rc
  out="$("$@" 2>&1)"; rc=$?
  if [[ "$rc" -eq "$want" ]]; then
    ok "$name (exit $rc)"
  else
    bad "$name: exit=$rc want=$want out=$(printf '%s' "$out" | tail -2 | tr '\n' ' ' | cut -c1-180)"
  fi
}

# kx dry-run scope behavior
out="$(KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" 'nmap -Pn example.com' 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"termux backend"* ]]; then ok "kx dry-run in-scope"; else bad "kx dry-run in-scope rc=$rc out=${out:0:120}"; fi
out="$(KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" 'nmap -Pn 192.168.1.50' 2>&1)"; rc=$?
if [[ $rc -eq 2 ]]; then ok "kx Termux strict scope refuses out-of-scope private IP (exit 2)"; else bad "kx strict private IP: rc=$rc want=2"; fi
out="$(KRATOS_DRY_RUN=1 bash "$ROOT/scripts/kx.sh" 'adb -s 192.168.1.50:5555 shell id' 2>&1)"; rc=$?
if [[ $rc -eq 2 ]]; then ok "kx Termux refuses unscoped adb serial host (exit 2)"; else bad "kx adb serial scope: rc=$rc want=2"; fi

# real backend execution (benign, no network)
out="$(bash "$ROOT/scripts/kx.sh" 'echo kratos-termux-selftest-ok' 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"kratos-termux-selftest-ok"* ]]; then
  ok "kx executes command in backend ($BACKEND) and returns output"
else
  bad "kx backend execution rc=$rc out=$(printf '%s' "$out" | tail -3 | tr '\n' ' ' | cut -c1-200)"
fi
if [[ -f "$ENG/ledger.jsonl" ]]; then
  line="$(tail -n 1 "$ENG/ledger.jsonl")"
  if [[ "$line" == *'"runtime":"termux"'* && "$line" == *'"enforcement":"wrapper-only"'* ]]; then
    ok "ledger records runtime=termux enforcement=wrapper-only"
  else
    bad "ledger missing runtime/enforcement fields: ${line:0:180}"
  fi
else
  bad "ledger.jsonl not written by kx"
fi
out="$(bash "$ROOT/scripts/kx.sh" 'pwd' 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"/workspace"* ]]; then ok "/workspace bound to fixture engagement"; else bad "/workspace mapping rc=$rc out=$(printf '%s' "$out" | tail -2 | tr '\n' ' ')"; fi

# docker compatibility shim (repo copy) routes through kx dry-run
out="$(KRATOS_ROOT="$ROOT" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/termux/docker-shim.sh" exec kratos-tools bash -lc 'nmap -Pn example.com' 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"DRY RUN"* ]]; then ok "docker shim maps exec -> kx (in-scope dry-run)"; else bad "docker shim in-scope rc=$rc out=${out:0:120}"; fi
out="$(KRATOS_ROOT="$ROOT" KRATOS_DRY_RUN=1 bash "$ROOT/scripts/termux/docker-shim.sh" exec kratos-tools bash -lc 'nmap -Pn 8.8.8.8' 2>&1)"; rc=$?
if [[ $rc -eq 2 ]]; then ok "docker shim routes scope refusal (exit 2)"; else bad "docker shim out-of-scope rc=$rc want=2"; fi
out="$(KRATOS_ROOT="$ROOT" bash "$ROOT/scripts/termux/docker-shim.sh" info 2>&1)"; rc=$?
if [[ $rc -ne 0 ]]; then ok "docker shim rejects info (verify runner will SKIP Docker checks)"; else bad "docker shim info unexpectedly succeeded"; fi
out="$(KRATOS_ROOT="$ROOT" bash "$ROOT/scripts/termux/docker-shim.sh" exec -it kratos-tools bash 2>&1)"; rc=$?
if [[ $rc -ne 0 ]]; then ok "docker shim refuses interactive shell in wrapper-only mode"; else bad "docker shim interactive shell allowed"; fi

# adb-lab helper validation (dry-run, no device contact)
out="$(KRATOS_DRY_RUN=1 KRATOS_RUNTIME=termux bash "$ROOT/scripts/termux/adb-lab.sh" connect 127.0.0.1:5555 --dry-run 2>&1)"; rc=$?
if [[ $rc -eq 0 ]]; then ok "adb-lab in-scope connect dry-run"; else bad "adb-lab in-scope rc=$rc out=${out:0:120}"; fi
out="$(KRATOS_DRY_RUN=1 KRATOS_RUNTIME=termux bash "$ROOT/scripts/termux/adb-lab.sh" connect 192.168.1.50:5555 --dry-run 2>&1)"; rc=$?
if [[ $rc -eq 2 ]]; then ok "adb-lab refuses out-of-scope target (exit 2)"; else bad "adb-lab out-of-scope rc=$rc want=2"; fi

# MCP server initialize
if printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}' \
  | "$PY" "$ROOT/adapters/mcp/kratos_mcp.py" 2>/dev/null | grep -q '"serverInfo"'; then
  ok "MCP server initializes"
else
  bad "MCP server initialize failed"
fi

# freshness + wrappers + tool matrix
if "$PY" "$ROOT/scripts/check-freshness.py" >/dev/null 2>&1; then ok "generated artifacts fresh"; else bad "check-freshness stale (run setup sync)"; fi
for p in kx kratos; do
  if [[ -x "${PREFIX:-}/bin/$p" ]]; then ok "wrapper installed: ${PREFIX}/bin/$p"; else bad "wrapper missing: ${PREFIX:-}/bin/$p"; fi
done
if [[ -x "${PREFIX:-}/bin/docker" ]] && grep -q KRATOS_TERMUX_SHIM "${PREFIX:-}/bin/docker" 2>/dev/null; then
  ok "docker shim installed at ${PREFIX}/bin/docker"
else
  bad "docker shim not installed (playbook docker exec lines will not work until setup runs)"
fi
if [[ -f "$ROOT/.opencode/opencode.json" || -f "$ROOT/.opencode/opencode.jsonc" ]]; then
  ok "OpenCode project config present"
else
  bad "OpenCode project config missing (.opencode; run setup / install.sh --project)"
fi
if [[ -f "$ROOT/.agents/mcp.json" && "$(find "$ROOT/.agents/skills" -name SKILL.md 2>/dev/null | wc -l | tr -d ' ')" -ge 79 ]]; then
  ok "Freebuff skills + MCP config present"
else
  bad "Freebuff skills/MCP config missing/incomplete (run sync-playbooks.sh . freebuff)"
fi
if [[ -f "$ROOT/.pentest/termux/tool-matrix.tsv" ]]; then
  ok_n="$(awk -F '\t' 'NR>1 && $4=="ok"{n++} END{print n+0}' "$ROOT/.pentest/termux/tool-matrix.tsv")"
  all_n="$(awk -F '\t' 'NR>1{n++} END{print n+0}' "$ROOT/.pentest/termux/tool-matrix.tsv")"
  ok "tool matrix: $ok_n/$all_n checks passed (see .pentest/termux/tool-matrix.tsv)"
else
  bad "tool matrix missing (run setup without --no-tools)"
fi

if [[ "$DO_VERIFY" == "1" ]]; then
  echo "--- shared verification (--shell sh; Docker-dependent checks should SKIP)"
  vout="$("$PY" "$ROOT/scripts/verify/runner.py" --shell sh 2>&1)"; vrc=$?
  echo "$vout" | tail -8
  if [[ $vrc -eq 0 ]]; then ok "shared verification passed"; else bad "shared verification failed (see output above)"; fi
fi

echo
echo "$PASS_N passed, $FAIL_N failed"
[[ $FAIL_N -eq 0 ]] || exit 1
exit 0
