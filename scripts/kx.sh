#!/usr/bin/env bash
# Kratos host wrapper (kx) --- sanctioned entry point for target-touching commands.
# Validates scope, adapts SOCKS flags, syncs the gateway allowlist, runs in sandbox.
# Refuses when the engagement's command budget (pentest.json budgets.max_commands) is spent.
#
# Exit: 1 usage/engagement, 2 out of scope, 3 egress down, 4 state-changing without blast radius,
#       5 C2 session open, 6 command budget exhausted, 7 irreversible without disposition authority,
#       8 paused by the operator or outside the engagement's agreed testing window,
#       9 policy deny, 10 operator handoff pending (CAPTCHA/2FA/operator step)
#       Exclusions in scope.txt (!host: / !ip: / !cidr:) override includes: deny wins.
#
# Usage: ./scripts/kx.sh 'nmap -Pn -sV in-scope-host'
# Env:   KRATOS_ENGAGEMENT    slug override
#        KRATOS_DRY_RUN=1     validate only
#        KRATOS_INTENSITY     overrides pentest.json .intensity
#        KRATOS_BLAST_RADIUS / KRATOS_ROLLBACK / KRATOS_AUTH_REF  recorded preconditions
#        KRATOS_LAB_MODE=1    required for any pre-check bypass (never for client work)
#        KRATOS_EGRESS_OFFLINE=1  skip the egress health check (needs KRATOS_LAB_MODE=1)
#        KRATOS_AUTH=<profile>    load this engagement's stored auth headers into the sandbox
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVICE_ALLOWLIST="crt.sh github.com raw.githubusercontent.com api.github.com objects.githubusercontent.com ifconfig.me ipinfo.io ip-api.com"

CMD="${1:-}"
if [[ -z "$CMD" ]]; then echo 'usage: kx "<command>"' >&2; exit 1; fi

# ------ config (jq when present, sed fallback for top-level scalars) -------------------------------------------------------------------------
conf_scalar() { # key -> value (top-level scalar only)
  local f="$ROOT/pentest.json" k="$1"
  [[ -f "$f" ]] || return 1
  if command -v jq >/dev/null 2>&1; then
    jq -r ".$k // empty" "$f" 2>/dev/null
  else
    sed -n "s/.*\"$k\"[[:space:]]*:[[:space:]]*\"\{0,1\}\([^\",}]*\)\"\{0,1\}.*/\1/p" "$f" | head -1 | tr -d '[:space:]'
  fi
}

SCOPE_ENFORCEMENT="$(conf_scalar scope_enforcement)"; SCOPE_ENFORCEMENT="${SCOPE_ENFORCEMENT:-strict}"
EGRESS_PROFILE="wireguard"
if [[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1; then
  EGRESS_PROFILE="$(jq -r '.egress.profile // "wireguard"' "$ROOT/pentest.json")"
fi

# Runtime profile: docker (default) or termux (wrapper-only; NetHunter chroot / proot Kali).
RUNTIME="${KRATOS_RUNTIME:-$(conf_scalar runtime 2>/dev/null || true)}"
RUNTIME="${RUNTIME:-docker}"
case "$RUNTIME" in
  docker) ENFORCEMENT="sandbox" ;;
  termux) ENFORCEMENT="wrapper-only" ;;
  *) echo "REFUSED: unknown runtime '$RUNTIME' (use docker|termux)" >&2; exit 1 ;;
esac
if [[ "$RUNTIME" == "termux" ]]; then
  if [[ ! -f "$ROOT/scripts/termux/runtime.sh" ]]; then
    echo "REFUSED: Termux runtime helper missing (scripts/termux/runtime.sh)." >&2
    exit 1
  fi
  . "$ROOT/scripts/termux/runtime.sh"
  if [[ "${KRATOS_TERMUX_QUIET:-0}" != "1" ]]; then
    echo "WARNING: Termux runtime is wrapper-only - no Docker isolation, no nftables scope allowlist, no verified fail-closed egress (Android VPN is unmanaged)." >&2
  fi
fi

# ------ engagement ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
SLUG="${KRATOS_ENGAGEMENT:-}"
if [[ -z "$SLUG" ]]; then
  mapfile -t dirs < <(find "$ROOT/.pentest/engagement" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)
  if [[ ${#dirs[@]} -eq 1 ]]; then SLUG="$(basename "${dirs[0]}")"
  elif [[ ${#dirs[@]} -gt 1 ]]; then echo "Multiple engagements --- set KRATOS_ENGAGEMENT" >&2; exit 1
  else echo "No engagement found --- run engagement-start first" >&2; exit 1; fi
fi
# The allowlist the wrappers enforce is the operator's approved copy, not the file the sandbox can
# write. `scope.txt` stays the editable declaration; `.pentest/guard/<slug>/` is the authority, and
# it is not mounted into kratos-tools at all.
DECLARED_SCOPE="$ROOT/.pentest/engagement/$SLUG/scope.txt"
GUARD_DIR="$ROOT/.pentest/guard/$SLUG"
APPROVED_SCOPE="$GUARD_DIR/scope.approved.txt"
APPROVAL_JSON="$GUARD_DIR/approval.json"
SCOPE_FILE="$APPROVED_SCOPE"

# ------ stop conditions (operator pause, agreed testing window) ------------------------------------
# Doctrine: a client complaint is an immediate stop, and the engagement's window is a contract term.
# Both are enforced here rather than remembered; either one means exit 8.
require_python() {
  local c
  for c in python3 python py; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then printf '%s' "$c"; return 0; fi
  done
  return 1
}

PAUSE_FILE="$ROOT/.pentest/pause.json"
if [[ -f "$PAUSE_FILE" ]] && grep -q '"paused"[[:space:]]*:[[:space:]]*true' "$PAUSE_FILE" 2>/dev/null; then
  reason="$(sed -n 's/.*"reason"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$PAUSE_FILE" 2>/dev/null | head -1)"
  echo "PAUSED: the operator stopped work on this engagement${reason:+ - $reason}" >&2
  echo "  resume: ./kratos.sh unpause   (or .\\kratos.ps1 unpause)" >&2
  exit 8
fi

# ------ scope approval (the allowlist the agent cannot widen) ---------------------------------------
# The sandbox can write the whole engagement directory, so scope.txt is a declaration, not the
# authority: an agent that appends one line there would otherwise widen both this validation and the
# gateway's nftables set. The authority is the guard directory, mounted read-only into the gateway and
# not mounted into kratos-tools at all. Any difference between the declaration and the bytes the
# operator approved is drift, and drift is refused (exit 2).
if [[ "${SCOPE_ENFORCEMENT:-strict}" == "strict" ]]; then
  if [[ ! -s "$APPROVED_SCOPE" || ! -f "$APPROVAL_JSON" ]]; then
    echo "REFUSED: scope for '$SLUG' has no operator approval." >&2
    echo "  approve it: ./kratos.sh scope approve   (or .\\kratos.ps1 scope approve)" >&2
    echo "  the approved allowlist lives outside the sandbox's reach (.pentest/guard/)" >&2
    exit 2
  fi
  if ! cmp -s "$DECLARED_SCOPE" "$GUARD_DIR/scope.declared.txt" 2>/dev/null; then
    echo "REFUSED: scope.txt changed since it was approved." >&2
    echo "  any edit needs the operator: ./kratos.sh scope approve --note 'why'" >&2
    echo "  current state: ./kratos.sh scope show" >&2
    exit 2
  fi
fi

META_FILE="$ROOT/.pentest/engagement/$SLUG/metadata.json"
# The agreed testing window is a contract term: the approved record wins and metadata.json is only the
# fallback for an engagement that predates the guard, so rewriting metadata.json cannot widen it.
W_START=""; W_END=""
if [[ -f "$APPROVAL_JSON" ]]; then
  W_START="$(sed -n 's/.*"start"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$APPROVAL_JSON" 2>/dev/null | head -1)"
  W_END="$(sed -n 's/.*"end"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$APPROVAL_JSON" 2>/dev/null | head -1)"
fi
if [[ -z "${W_START:-}${W_END:-}" && -f "$META_FILE" ]]; then
  if command -v jq >/dev/null 2>&1; then
    W_START="$(jq -r '.window.start // empty' "$META_FILE" 2>/dev/null)"
    W_END="$(jq -r '.window.end // empty' "$META_FILE" 2>/dev/null)"
  else
    W_START="$(sed -n 's/.*"start"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$META_FILE" 2>/dev/null | head -1)"
    W_END="$(sed -n 's/.*"end"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$META_FILE" 2>/dev/null | head -1)"
  fi
fi
if [[ -n "${W_START:-}${W_END:-}" ]]; then
  s_ep=""; e_ep=""
  [[ -n "${W_START:-}" ]] && s_ep="$(date -u -d "$W_START" +%s 2>/dev/null || true)"
  [[ -n "${W_END:-}" ]] && e_ep="$(date -u -d "$W_END" +%s 2>/dev/null || true)"
  if { [[ -n "${W_START:-}" && -z "$s_ep" ]]; } || { [[ -n "${W_END:-}" && -z "$e_ep" ]]; }; then
    echo "REFUSED: the testing window in the approval is not a parseable ISO-8601 time." >&2
    echo "  fix window.start / window.end (e.g. 2026-12-01T09:00:00Z) or remove the window" >&2
    exit 1
  fi
  now_ep="$(date -u +%s)"
  if { [[ -n "$s_ep" ]] && (( now_ep < s_ep )); } || { [[ -n "$e_ep" ]] && (( now_ep > e_ep )); }; then
    echo "OUTSIDE WINDOW: the agreement does not cover now." >&2
    echo "  window: ${W_START:-(open)} .. ${W_END:-(open)} (UTC)" >&2
    echo "  kx refuses traffic outside it --- metadata.json changes only when the client agrees" >&2
    exit 8
  fi
fi

# ------ operator handoff (W5.7) ---------------------------------------------------------------------
# When a CAPTCHA/2FA/operator step is with the operator, acting tools stay out of the way: exit 10
# until the operator completes the handoff or it expires. Never an automated CAPTCHA/OTP attempt.
HANDOFF_FILE="$GUARD_DIR/handoff.json"
if [[ -f "$HANDOFF_FILE" ]]; then
  HANDOFF_PY="$(require_python 2>/dev/null || true)"
  if [[ -n "$HANDOFF_PY" && -f "$ROOT/scripts/kratos-operator.py" ]]; then
    if ! (cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$HANDOFF_PY" scripts/kratos-operator.py check --engagement "$SLUG"); then
      exit 10
    fi
  elif grep -q '"status"[[:space:]]*:[[:space:]]*"pending"' "$HANDOFF_FILE" 2>/dev/null; then
    echo "REFUSED: operator handoff is pending (python missing for expiry check; fail-closed)." >&2
    exit 10
  fi
fi

# ------ exclusions (deny wins) ----------------------------------------------------------------------
# A RoE exclusion (!host: / !ip: / !cidr:) is subtracted before validation: it beats any include and
# any `service:` entry. An exclusion form this wrapper cannot evaluate fails closed rather than being
# skipped, which is how every '!' line used to be treated.
EX_HOSTS=(); EX_IPS=(); EX_CIDRS=()
if [[ -f "$SCOPE_FILE" ]]; then
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="${raw%%#*}"; line="$(echo "$line" | xargs)"
    [[ "$line" == "!"* ]] || continue
    body="$(echo "${line#!}" | xargs)"
    t="${body%%:*}"; v="${body#*:}"
    if [[ -z "$body" || "$body" != *:* || -z "$v" ]]; then
      echo "REFUSED: unreadable exclusion in scope.txt: '$line' (use !host:, !ip: or !cidr:)" >&2
      exit 1
    fi
    case "$t" in
      host) EX_HOSTS+=("${v,,}") ;;
      ip)   EX_IPS+=("$v") ;;
      cidr) EX_CIDRS+=("$v") ;;
      *) echo "REFUSED: unreadable exclusion in scope.txt: '$line' (use !host:, !ip: or !cidr:)" >&2; exit 1 ;;
    esac
  done < "$SCOPE_FILE"
fi

is_excluded() { # host --- an exclusion wins over any include or service entry
  local h="${1,,}" e
  for e in ${EX_HOSTS[@]+"${EX_HOSTS[@]}"}; do [[ "$h" == "$e" || "$h" == *".$e" ]] && return 0; done
  for e in ${EX_IPS[@]+"${EX_IPS[@]}"}; do [[ "$h" == "$e" ]] && return 0; done
  for e in ${EX_CIDRS[@]+"${EX_CIDRS[@]}"}; do in_cidr "$h" "$e" && return 0; done
  return 1
}

# ------ ledger + lab mode -------------------------------------------------------------------------------------------------------------------
json_escape() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
ledger() { # append one JSON object to the engagement ledger
  local lf="$ROOT/.pentest/engagement/$SLUG/ledger.jsonl"
  mkdir -p "$(dirname "$lf")" 2>/dev/null || true
  printf '%s\n' "$1" >> "$lf" 2>/dev/null || true
}
now_iso() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# Command budget (a turn budget), counted from the ledger: 0 or absent means unlimited. Set
# budgets.max_commands in pentest.json to cap how many target-touching commands an engagement
# may spend. Not a token budget -- the wrapper cannot see model usage.
MAX_COMMANDS=0
if [[ -f "$ROOT/pentest.json" ]]; then
  if command -v jq >/dev/null 2>&1; then
    MAX_COMMANDS="$(jq -r '.budgets.max_commands // 0' "$ROOT/pentest.json" 2>/dev/null || echo 0)"
  else
    MAX_COMMANDS="$(sed -n 's/.*"max_commands"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$ROOT/pentest.json" | head -1)"
  fi
fi
MAX_COMMANDS="${MAX_COMMANDS:-0}"
# A dry run executes nothing and spends nothing, so it is not refused at the ceiling.
if [[ "$MAX_COMMANDS" =~ ^[0-9]+$ ]] && (( MAX_COMMANDS > 0 )) && [[ "${KRATOS_DRY_RUN:-0}" != "1" ]]; then
  EXEC_USED=0
  LEDGER_FILE="$ROOT/.pentest/engagement/$SLUG/ledger.jsonl"
  if [[ -f "$LEDGER_FILE" ]]; then
    EXEC_USED="$(grep -c '"event":"exec"' "$LEDGER_FILE" 2>/dev/null)" || EXEC_USED=0
  fi
  if (( EXEC_USED >= MAX_COMMANDS )); then
    echo "REFUSED: command budget exhausted for '$SLUG' ($EXEC_USED/$MAX_COMMANDS)." >&2
    echo "  raise budgets.max_commands in pentest.json, or start a new engagement" >&2
    exit 6
  fi
fi
# 3.7 task budget (KRATOS_TASK names the task): max_task_commands caps one task; once used reaches
# cap - reserve_commands the wrapper emits WRAP-UP on stderr for forced wrap-up. Token spend is not
# visible to this layer and is documented as such.
MAX_TASK_COMMANDS=0
RESERVE_COMMANDS=1
if [[ -f "$ROOT/pentest.json" ]]; then
  if command -v jq >/dev/null 2>&1; then
    MAX_TASK_COMMANDS="$(jq -r '.budgets.max_task_commands // 0' "$ROOT/pentest.json" 2>/dev/null || echo 0)"
    RESERVE_COMMANDS="$(jq -r '.budgets.reserve_commands // 1' "$ROOT/pentest.json" 2>/dev/null || echo 1)"
  else
    MAX_TASK_COMMANDS="$(sed -n 's/.*"max_task_commands"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$ROOT/pentest.json" | head -1)"
    RESERVE_COMMANDS="$(sed -n 's/.*"reserve_commands"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$ROOT/pentest.json" | head -1)"
  fi
fi
MAX_TASK_COMMANDS="${MAX_TASK_COMMANDS:-0}"; RESERVE_COMMANDS="${RESERVE_COMMANDS:-1}"
if [[ -n "${KRATOS_TASK:-}" && "$MAX_TASK_COMMANDS" =~ ^[0-9]+$ ]] && (( MAX_TASK_COMMANDS > 0 )) && [[ "${KRATOS_DRY_RUN:-0}" != "1" ]]; then
  tledger="$ROOT/.pentest/engagement/$SLUG/ledger.jsonl"
  task_used=0
  [[ -f "$tledger" ]] && task_used="$(grep -c "\"task\":\"$KRATOS_TASK\"" "$tledger" 2>/dev/null)" || true
  task_used="${task_used:-0}"
  if (( task_used >= MAX_TASK_COMMANDS )); then
    echo "REFUSED: task budget exhausted for task '$KRATOS_TASK' ($task_used/$MAX_TASK_COMMANDS)." >&2
    exit 6
  fi
  if (( task_used >= MAX_TASK_COMMANDS - RESERVE_COMMANDS )); then
    echo "WRAP-UP: task '$KRATOS_TASK' has $((MAX_TASK_COMMANDS - task_used)) command(s) left - wrap up now." >&2
  fi
fi
if [[ "$MAX_COMMANDS" =~ ^[0-9]+$ ]] && (( MAX_COMMANDS > 0 )) && [[ "${KRATOS_DRY_RUN:-0}" != "1" ]] && [[ -n "${EXEC_USED:-}" ]]; then
  if (( EXEC_USED >= MAX_COMMANDS - RESERVE_COMMANDS && EXEC_USED < MAX_COMMANDS )); then
    echo "WRAP-UP: engagement has $((MAX_COMMANDS - EXEC_USED)) command(s) left - wrap up now." >&2
  fi
fi

# Commands that change state on the target require a recorded precondition:
# a blast-radius note and (where reversible) a rollback plan.
DESTRUCTIVE_RE='(--dump\b|--file-write|--os-shell|--os-cmd|--sql-shell|(^|[[:space:]])rm[[:space:]]+-|(^|[[:space:]])dd[[:space:]]|mkfs|shred|truncate|DROP[[:space:]]+TABLE|DELETE[[:space:]]+FROM|UPDATE[[:space:]]+[^[:space:]]+[[:space:]]+SET|wmiexec|smbexec|atexec|psexec|evil-winrm|secretsdump|ntdsutil|vssadmin|crontab[[:space:]]+-|schtasks|reg[[:space:]]+add|systemctl[[:space:]]+enable|(-X|--request)[[:space:]]*(PUT|DELETE|PATCH))'
IRREVERSIBLE_RE='(mkfs|mke2fs|wipefs|sgdisk|blkdiscard|(^|[[:space:]])shred[[:space:]]|dd[[:space:]]+.*of=/dev/|format-volume|Clear-Disk|vssadmin[[:space:]]+delete[[:space:]]+shadows|DROP[[:space:]]+DATABASE|terraform[[:space:]]+destroy|Remove-ADOrganizationalUnit|--destroy)'
classify() {
  # argv-aware classifier first (scripts/cmdclass.py): tokenises into simple commands and looks
  # inside wrappers and substitutions, so /bin/rm, rm${IFS}, $(echo rm), find -delete and
  # git clean -fdx are caught where the raw regex missed them. The regex stays as the fallback for
  # a host without python.
  local py cls
  py="$(require_python 2>/dev/null || true)"
  if [[ -n "$py" && -f "$ROOT/scripts/cmdclass.py" ]]; then
    # MSYS path conversion rewrites a command starting with `/bin/rm ...` into a Windows path before
    # python sees it; opt this call out the way the docker calls do. The script is passed relative
    # because the same opt-out would otherwise stop python resolving an `/c/...` script path too.
    cls="$(cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$py" scripts/cmdclass.py "$1" 2>/dev/null || true)"
    if [[ -n "$cls" ]]; then printf '%s\n' "$cls"; return; fi
  fi
  if grep -qiE "$IRREVERSIBLE_RE" <<< "$1"; then echo irreversible
  elif grep -qiE "$DESTRUCTIVE_RE" <<< "$1"; then echo destructive
  else echo exploit; fi
}

# `class` answers the blast-radius question and gates execution, so it stays coarse on purpose.
# `intent` is recorded beside it purely so accounting can separate recon from an upload -- with
# only `class`, every benign request and every payload logged as the same word.
intent_of() {
  local c="$1"
  if grep -qiE '(-F[[:space:]]|--form|--data-binary|--upload-file|multipart)' <<< "$c"; then echo upload
  elif grep -qiE '(login\.php|password=|signin=)' <<< "$c"; then echo auth
  elif grep -qiE '(^|[[:space:]])(nmap|masscan|subfinder|amass|dig|host|whois|dnsx|ffuf|gobuster|feroxbuster|nikto|nuclei|whatweb|wpscan|enum4linux)([[:space:]]|$)' <<< "$c"; then echo recon
  else echo fetch; fi
}

BLAST_RADIUS="${KRATOS_BLAST_RADIUS:-}"
ROLLBACK="${KRATOS_ROLLBACK:-}"
AUTH_REF="${KRATOS_AUTH_REF:-}"
CMD_CLASS="$(classify "$CMD")"
# ------ engagement interception policy (guard.json, operator-owned, not writable by the agent) -----
POLICY_RULE=""; POLICY_DECISION=""
POLICY_EXPIRES=""; DECIDED_BY="policy-default"
POLICY_FILE="$GUARD_DIR/guard.json"
if [[ -f "$POLICY_FILE" ]]; then
  ppy="$(require_python 2>/dev/null || true)"
  if [[ -z "$ppy" ]]; then
    echo "REFUSED: guard.json present but python is missing - policy cannot be evaluated." >&2
    exit 1
  fi
  pol="$(cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$ppy" scripts/guard.py eval --engagement "$SLUG" --command "$CMD" 2>/dev/null || true)"
  POLICY_CLASS=""; POLICY_AUTH_REF=""; POLICY_NOTE=""; POLICY_EXPIRES=""
  IFS='|' read -r POLICY_DECISION POLICY_RULE POLICY_CLASS POLICY_AUTH_REF POLICY_NOTE POLICY_EXPIRES <<< "$pol"
  if [[ "$POLICY_DECISION" == "deny" ]]; then
    echo "REFUSED by engagement policy (rule $POLICY_RULE): $POLICY_NOTE" >&2
    exit 9
  fi
  if [[ -n "${POLICY_CLASS:-}" ]]; then CMD_CLASS="$POLICY_CLASS"; fi
  if [[ "$POLICY_DECISION" == "allow" ]]; then
    DECIDED_BY="rule"
    [[ -z "$BLAST_RADIUS" ]] && BLAST_RADIUS="policy rule $POLICY_RULE: ${POLICY_NOTE:-allowed by engagement policy}"
    [[ -z "$AUTH_REF" && -n "${POLICY_AUTH_REF:-}" ]] && AUTH_REF="$POLICY_AUTH_REF"
  fi
  if [[ "$POLICY_DECISION" == "ask" && -z "$BLAST_RADIUS" ]]; then
    echo "REFUSED: engagement policy rule $POLICY_RULE requires an explicit per-call approval." >&2
    echo "  $POLICY_NOTE" >&2
    echo "  re-run with KRATOS_BLAST_RADIUS='...' if this is intended" >&2
    exit 4
  fi
fi
# Turbo: auto-accept destructive-but-reversible approvals only. Irreversible never auto-accepts and
# a deny rule has already exited above, so deny still outranks turbo.
if [[ "$CMD_CLASS" == "destructive" && -z "$BLAST_RADIUS" && -f "$GUARD_DIR/turbo" && "$DECIDED_BY" != "rule" ]]; then
  BLAST_RADIUS="turbo: auto-accepted (destructive-but-reversible)"
  DECIDED_BY="turbo"
fi
REQUIRE_AUTH_REF=1
if [[ -f "$ROOT/pentest.json" ]]; then
  if command -v jq >/dev/null 2>&1; then
    REQUIRE_AUTH_REF="$(jq -r 'if (.destructive.irreversible_requires_auth_ref // true) then 1 else 0 end' "$ROOT/pentest.json" 2>/dev/null || echo 1)"
  elif grep -q '"irreversible_requires_auth_ref"[[:space:]]*:[[:space:]]*false' "$ROOT/pentest.json"; then
    REQUIRE_AUTH_REF=0
  fi
fi
if [[ "$CMD_CLASS" != "exploit" && -z "$BLAST_RADIUS" ]]; then
  echo "REFUSED: state-changing command requires a blast-radius note." >&2
  echo "  re-run with KRATOS_BLAST_RADIUS='what changes, what it affects'" >&2
  echo "  and KRATOS_ROLLBACK='how to restore it' or KRATOS_AUTH_REF='disposition authority'" >&2
  exit 4
fi
if [[ "$CMD_CLASS" == "irreversible" && "$REQUIRE_AUTH_REF" == "1" && -z "$AUTH_REF" ]]; then
  echo "REFUSED: irreversible action requires a client disposition authorization reference." >&2
  echo "  re-run with KRATOS_AUTH_REF='engagement authorization reference'" >&2
  echo "  or set destructive.irreversible_requires_auth_ref=false in pentest.json (lab only)" >&2
  exit 7
fi
# Provenance: an approval the operator typed beats the bare default; a rule/turbo decided above wins.
if [[ "$DECIDED_BY" == "policy-default" && ( -n "$BLAST_RADIUS" || -n "$AUTH_REF" ) ]]; then
  DECIDED_BY="operator"
fi

# C2 gate (decision: hard gate). A live session with no teardown record blocks new C2
# actions: the classic failure is that work continues and nobody notices the implant.
C2_RE='(sliver|msfconsole|msfvenom|meterpreter|gophish|evilginx|(^|[[:space:]])(nc|ncat)[[:space:]].*(-l|--listen))'
TEARDOWN_RE='(kill|close|stop|teardown|remove|--clean)'
if grep -qiE "$C2_RE" <<< "$CMD" && ! grep -qiE "$TEARDOWN_RE" <<< "$CMD"; then
  SESSIONS_FILE="$ROOT/.pentest/engagement/$SLUG/sessions.json"
  if [[ -f "$SESSIONS_FILE" ]] && grep -qE '"status"[[:space:]]*:[[:space:]]*"open"' "$SESSIONS_FILE"; then
    echo "REFUSED: an open C2 session has no teardown record." >&2
    echo "  list : python scripts/c2-session.py list" >&2
    echo "  close: python scripts/c2-session.py close <id> --killed --removed --verified" >&2
    exit 5
  fi
fi

LAB_MODE="${KRATOS_LAB_MODE:-0}"
EGRESS_BYPASS=0
SCOPE_BYPASS=0

if [[ "${KRATOS_EGRESS_OFFLINE:-0}" == "1" ]]; then
  if [[ "$LAB_MODE" != "1" ]]; then
    echo "REFUSED: KRATOS_EGRESS_OFFLINE=1 requires KRATOS_LAB_MODE=1 (lab use only)." >&2
    exit 1
  fi
  EGRESS_BYPASS=1
  echo "WARNING: egress health check bypassed (KRATOS_LAB_MODE=1)." >&2
fi

# ------ helpers ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
is_service() { # host: global allowlist + engagement-scoped `service:` lines (decision 31)
  local h="${1,,}" s line raw
  for s in $SERVICE_ALLOWLIST; do
    [[ "$h" == "$s" || "$h" == *".$s" ]] && return 0
  done
  if [[ -f "$SCOPE_FILE" ]]; then
    while IFS= read -r raw || [[ -n "$raw" ]]; do
      line="${raw%%#*}"; line="$(echo "$line" | xargs)"
      [[ "$line" == service:* ]] || continue
      s="${line#service:}"; s="${s,,}"
      [[ -z "$s" ]] && continue
      [[ "$h" == "$s" || "$h" == *".$s" ]] && return 0
    done < "$SCOPE_FILE"
  fi
  return 1
}

in_cidr() { # ip cidr
  local ip="$1" cidr="$2"
  [[ "$cidr" != */* ]] && { [[ "$ip" == "$cidr" ]]; return; }
  local net="${cidr%/*}" bits="${cidr#*/}"
  awk -v ip="$ip" -v net="$net" -v bits="$bits" 'BEGIN{
    split(ip,a,"."); split(net,b,".");
    if (bits>32 || bits<0 || length(a)!=4 || length(b)!=4) exit 1;
    for(i=1;i<=4;i++){ if(a[i]<0||a[i]>255||b[i]<0||b[i]>255) exit 1 }
    v=(a[1]*16777216)+(a[2]*65536)+(a[3]*256)+a[4];
    n=(b[1]*16777216)+(b[2]*65536)+(b[3]*256)+b[4];
    div=2^(32-bits);
    exit !(int(v/div)==int(n/div));
  }'
}

in_scope() { # host
  local h="$1" t v
  [[ -f "$SCOPE_FILE" ]] || return 1
  while IFS= read -r raw || [[ -n "$raw" ]]; do
    line="${raw%%#*}"; line="$(echo "$line" | xargs)"
    [[ -z "$line" || "$line" == "!"* ]] && continue
    t="${line%%:*}"; v="${line#*:}"
    case "$t" in
      host) [[ "${h,,}" == "${v,,}" || "${h,,}" == *".${v,,}" ]] && return 0 ;;
      ip)   [[ "$h" == "$v" ]] && return 0 ;;
      cidr) in_cidr "$h" "$v" && return 0 ;;
    esac
  done < "$SCOPE_FILE"
  return 1
}

is_private() { [[ "$1" =~ ^(127\.|10\.|192\.168\.|169\.254\.|0\.) ]] || [[ "$1" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]]; }

# ------ adaptation ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
if [[ "$EGRESS_PROFILE" == "proxychains" ]]; then
  if [[ "$CMD" =~ (^|[[:space:]\;\&\|])masscan([[:space:]]|$) ]]; then
    echo "masscan cannot traverse SOCKS (raw sockets) --- use nmap -sT or wireguard egress." >&2
    exit 1
  fi
  CMD="${CMD// -sS/ -sT -Pn}"
  CMD="proxychains4 -q $CMD"
fi

# Targets supplied by file (-iL/--wordlist) are invisible to the command-string scan.
# Flags are tool-specific: curl's -w is write-out, ffuf's -w is a wordlist. Dispatch on
# the tool, then validate anything readable from the engagement directory.
scan_file_targets() {
  local prev="" arg f cand t tool
  tool="$(echo "${CMD%% *}" | xargs basename 2>/dev/null)"
  tool="${tool%% *}"
  case "$tool" in
    nmap)        FLAGS="-iL --target-list" ;;
    masscan)     FLAGS="-iL --includefile" ;;
    ffuf|dalfox) FLAGS="-w" ;;
    feroxbuster|gobuster|dirsearch) FLAGS="-w --wordlist" ;;
    nuclei|httpx) FLAGS="-l --list" ;;
    katana)      FLAGS="-list" ;;
    *)           return 0 ;;
  esac
  for arg in $CMD; do
    case " $FLAGS " in
      *" $prev "*)
        f="$arg"
        cand="$ROOT/.pentest/engagement/$SLUG/$f"
        [[ -f "$f" ]] && cand="$f"
        if [[ -f "$cand" ]]; then
          while IFS= read -r t || [[ -n "$t" ]]; do
            t="${t%%#*}"; t="$(echo "$t" | xargs)"
            [[ -z "$t" ]] && continue
            # A target list may hold URLs (httpx lists do). Strip the scheme and path before taking
            # the host, otherwise the scheme's colon made every URL read as host 'https' and a
            # legitimate in-scope list was refused with 'BLOCKED (out of scope): https'.
            if [[ "$t" == *"://"* ]]; then t="${t#*://}"; fi
            t="${t%%/*}"
            t="${t%%:*}"
            if is_excluded "$t"; then echo "BLOCKED (excluded by scope.txt, from $f): $t" >&2; return 1; fi
            in_scope "$t" && continue
            is_private "$t" && continue
            is_service "$t" && continue
            echo "BLOCKED (out of scope, from $f): $t" >&2
            return 1
          done < "$cand"
        else
          echo "WARNING: target list '$f' is not readable from the engagement directory - targets are not pre-checked; the network allowlist governs." >&2
        fi
        ;;
    esac
    prev="$arg"
  done
  return 0
}

# ------ scope validation -------------------------------------------------------------------------------------------------------------------------------
# Target gate (0.7): the wrapper's declared-target pre-check, on by default. An operator can flip it
# off (kratos guard target-gate off), which is recorded in the ledger; the nftables allowlist still
# governs what the gateway will route to.
TARGET_GATE_ON=1
[[ -f "$GUARD_DIR/target_gate_off" ]] && TARGET_GATE_ON=0
[[ "$TARGET_GATE_ON" == "0" ]] && SCOPE_BYPASS=1
if [[ "$SCOPE_ENFORCEMENT" == "strict" && "$TARGET_GATE_ON" == "1" ]]; then
  if [[ ! -s "$SCOPE_FILE" ]]; then
    echo "REFUSED: the approved scope is missing or empty for engagement '$SLUG'." >&2
    echo "  approve $DECLARED_SCOPE: ./kratos.sh scope approve" >&2
    exit 2
  fi
  blocked=0
  # Header values are payload, not fetch targets: strip -H/--header arguments first so a CORS probe
  # (`-H 'Origin: https://attacker'`) is judged by the URL it actually fetches.
  CMD_TARGETS="$(sed -E "s/(-H|--header)([[:space:]]+|=)('[^']*'|\"[^\"]*\"|[^[:space:]]+)/ /g" <<< "$CMD")"
  # Values that carry payload rather than a target: SNI/vhost/origin overrides, resolvers, wordlists
  # and output paths.
  CMD_TARGETS="$(sed -E "s/(--sni|--sni-name|--vhost|--origin|--referer|--dns-servers|--resolver|--wordlist|--dump-header|--cookie-jar|-w|-D|-c|-o[A-Za-z]?)([[:space:]]+|=)('[^']*'|\"[^\"]*\"|[^[:space:]]+)/ /g" <<< "$CMD_TARGETS")"
  while read -r host; do
    [[ -z "$host" ]] && continue
    if is_excluded "$host"; then echo "BLOCKED (excluded by scope.txt): $host" >&2; blocked=1; continue; fi
    in_scope "$host" && continue
    is_service "$host" && continue
    [[ "$RUNTIME" != "termux" && ( "$host" == "localhost" || "$host" == "127.0.0.1" ) ]] && continue
    echo "BLOCKED (out of scope): $host" >&2
    blocked=1
  done < <(grep -oE 'https?://[^/[:space:]"'"'"'<>]+' <<< "$CMD_TARGETS" | sed -E 's#https?://##; s#:[0-9]+$##' | sort -u)

  while read -r ip; do
    [[ -z "$ip" ]] && continue
    if is_excluded "$ip"; then echo "BLOCKED (excluded by scope.txt): $ip" >&2; blocked=1; continue; fi
    is_private "$ip" && [[ "$RUNTIME" != "termux" ]] && continue
    in_scope "$ip" && continue
    echo "BLOCKED (out-of-scope IP): $ip" >&2
    blocked=1
  done < <(grep -oE '\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b' <<< "$CMD_TARGETS" | sort -u)

  # Bare host tokens: a hostname the scope never authorised is refused, not warned about, so
  # `nmap -Pn host` cannot pass the pre-check on a target scope.txt does not carry. URL hosts are
  # judged above, so they are stripped here; payload carriers were stripped before tokenising.
  while read -r d; do
    [[ -z "$d" ]] && continue
    if is_excluded "$d"; then echo "BLOCKED (excluded by scope.txt): $d" >&2; blocked=1; continue; fi
    in_scope "$d" && continue
    is_service "$d" && continue
    echo "BLOCKED (bare host not in scope): $d" >&2
    blocked=1
  done < <(sed -E "s#https?://[^/[:space:]\"'<>]+# #g" <<< "$CMD_TARGETS" \
            | grep -oE '\b[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}\b' \
            | grep -viE '\.(txt|conf|json|log|js|php|html?|xml|yml|yaml|md|py|sh|ps1|go|exe|dll|so|bin|zip|tar|gz|jpg|png|svg|css|sql|bak|out|raw|body|har|hdr|header|cookies?)$' \
            | sort -u)

  # Termux wrapper-only adb guard: `adb -s <serial>` can name a device without a host:port
  # target token. Allow only serials that carry an in-scope host:port, or an explicit local
  # emulator override; remote lab devices should be connected with adb-lab.sh connect.
  if [[ "$RUNTIME" == "termux" && "$CMD" =~ (^|[[:space:]])adb([[:space:]]|$) ]]; then
    if [[ "$CMD" =~ [[:space:]]-s[[:space:]]+([^[:space:]]+) ]]; then
      adb_serial="${BASH_REMATCH[1]}"
      if [[ "$adb_serial" == *:* ]]; then
        adb_host="${adb_serial%:*}"
        if ! in_scope "$adb_host" && ! is_service "$adb_host" && [[ "$adb_host" != "localhost" && "$adb_host" != "127.0.0.1" ]]; then
          echo "BLOCKED (adb serial host not in scope): $adb_serial" >&2; blocked=1
        elif { [[ "$adb_host" == "localhost" || "$adb_host" == "127.0.0.1" ]] && ! in_scope "$adb_host"; }; then
          echo "BLOCKED (adb serial host not in approved scope): $adb_serial" >&2; blocked=1
        fi
      elif [[ "${KRATOS_ADB_ALLOW_UNSCOPED_SERIAL:-0}" != "1" ]]; then
        echo "BLOCKED (unscoped adb serial '$adb_serial'): connect a scoped host:port via adb-lab.sh, or set KRATOS_ADB_ALLOW_UNSCOPED_SERIAL=1 for a local emulator" >&2
        blocked=1
      fi
    fi
  fi

  scan_file_targets || exit 2

  [[ $blocked -eq 1 ]] && exit 2
elif [[ "$SCOPE_ENFORCEMENT" == "off" ]]; then
  if [[ "$LAB_MODE" != "1" ]]; then
    echo "REFUSED: scope_enforcement 'off' requires KRATOS_LAB_MODE=1 (lab use only)." >&2
    exit 1
  fi
  SCOPE_BYPASS=1
  echo "WARNING: scope pre-check bypassed (KRATOS_LAB_MODE=1); the network allowlist still applies." >&2
fi

if [[ $EGRESS_BYPASS -eq 1 || $SCOPE_BYPASS -eq 1 ]]; then
  ledger "{\"ts\":\"$(now_iso)\",\"event\":\"bypass\",\"scope_check\":\"$([[ $SCOPE_BYPASS -eq 1 ]] && echo skipped || echo enforced)\",\"egress_bypass\":$([[ $EGRESS_BYPASS -eq 1 ]] && echo true || echo false),\"cmd\":\"$(printf '%s' "$CMD" | sed 's/\\/\\\\/g; s/"/\\"/g')\"}"
fi

# aggression guard: inject/clamp rate + concurrency flags per intensity
INTENSITY="${KRATOS_INTENSITY:-}"
if [[ -z "$INTENSITY" ]]; then
  INTENSITY="$(conf_scalar intensity)"
  INTENSITY="${INTENSITY:-balanced}"
fi
case "$INTENSITY" in
  stealth)    MAX_RATE=1;   MASS_MAX=0;    THREAD_MAX=2;  HYDRA_MAX=1; NUCLEI_MAX=1 ;;
  aggressive) MAX_RATE=20;  MASS_MAX=2000; THREAD_MAX=10; HYDRA_MAX=8; NUCLEI_MAX=4 ;;
  *)          MAX_RATE=5;   MASS_MAX=500;  THREAD_MAX=4;  HYDRA_MAX=4; NUCLEI_MAX=2 ;;
esac
# 3.3 Profile caps are data: intel/scanner-flags.json (the case above is the no-python fallback).
FLAGS_JSON="$ROOT/intel/scanner-flags.json"
FLAGS_PY="$(require_python 2>/dev/null || true)"
NMAP_T=3; NMAP_MAX_RATE=$MAX_RATE; CACHE_TTL_S=30
if [[ -n "$FLAGS_PY" && -f "$FLAGS_JSON" ]]; then
  fl="$(cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$FLAGS_PY" scripts/kratos-flags.py shell "$INTENSITY" 2>/dev/null || true)"
  [[ -n "$fl" ]] && eval "$fl"
fi

# ------ client-authorised impact envelope (guard, not writable by the agent) ---------------------
# `intensity` is the operator's throttle. When a client asks to see how devastating an attack could
# be, that answer is an authorisation they issue: recorded in .pentest/guard/<slug>/impact.json with
# a ceiling, a named authority and an end time. It can only raise the caps to its own numbers, it
# expires, and it can be revoked in one call. Nothing here lifts the Refusals.
IMPACT_PROFILE=""; IMPACT_REF=""
IM_MAX_RATE=""; IM_THREAD_MAX=""; IM_MASS_MAX=""; IM_HYDRA_MAX=""
ABSOLUTE_MAX_RATE=400; ABSOLUTE_THREAD_MAX=800; ABSOLUTE_MASS_MAX=50000; ABSOLUTE_HYDRA_MAX=256
IMPACT_FILE="$GUARD_DIR/impact.json"
if [[ -f "$IMPACT_FILE" ]] && ! grep -q '"revoked_at"[[:space:]]*:[[:space:]]*"[^"]' "$IMPACT_FILE" 2>/dev/null; then
  ia_end="$(sed -n 's/.*"not_after"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$IMPACT_FILE" | head -1)"
  ia_end_ep="$(date -u -d "$ia_end" +%s 2>/dev/null || true)"
  now_ep="$(date -u +%s)"
  if [[ -n "$ia_end_ep" ]] && (( now_ep <= ia_end_ep )); then
    IMPACT_PROFILE="$(sed -n 's/.*"profile"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$IMPACT_FILE" | head -1)"
    IMPACT_REF="$(sed -n 's/.*"client_authority_ref"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$IMPACT_FILE" | head -1)"
    IM_MAX_RATE="$(sed -n 's/.*"max_rate"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$IMPACT_FILE" | head -1)"
    IM_THREAD_MAX="$(sed -n 's/.*"thread_max"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$IMPACT_FILE" | head -1)"
    IM_MASS_MAX="$(sed -n 's/.*"mass_max"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$IMPACT_FILE" | head -1)"
    IM_HYDRA_MAX="$(sed -n 's/.*"hydra_max"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "$IMPACT_FILE" | head -1)"
    [[ -n "${IM_MAX_RATE:-}" && "$IM_MAX_RATE" -gt "$MAX_RATE" ]] && MAX_RATE="$IM_MAX_RATE"
    [[ -n "${IM_THREAD_MAX:-}" && "$IM_THREAD_MAX" -gt "$THREAD_MAX" ]] && THREAD_MAX="$IM_THREAD_MAX"
    [[ -n "${IM_MASS_MAX:-}" && "$IM_MASS_MAX" -gt "$MASS_MAX" ]] && MASS_MAX="$IM_MASS_MAX"
    [[ -n "${IM_HYDRA_MAX:-}" && "$IM_HYDRA_MAX" -gt "$HYDRA_MAX" ]] && HYDRA_MAX="$IM_HYDRA_MAX"
    # the authorised profile's full caps from the flag table (includes nuclei/nmap/cache)
    if [[ -n "$FLAGS_PY" && -f "$FLAGS_JSON" ]]; then
      fl2="$(cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$FLAGS_PY" scripts/kratos-flags.py shell "$IMPACT_PROFILE" 2>/dev/null || true)"
      [[ -n "$fl2" ]] && eval "$fl2"
    fi
  fi
fi
# The absolute maximum is compiled in: a typo or a hand-edited grant cannot make the wrapper
# unbounded.
(( MAX_RATE  > ABSOLUTE_MAX_RATE  )) && MAX_RATE="$ABSOLUTE_MAX_RATE"
(( THREAD_MAX > ABSOLUTE_THREAD_MAX )) && THREAD_MAX="$ABSOLUTE_THREAD_MAX"
(( MASS_MAX  > ABSOLUTE_MASS_MAX  )) && MASS_MAX="$ABSOLUTE_MASS_MAX"
(( HYDRA_MAX > ABSOLUTE_HYDRA_MAX )) && HYDRA_MAX="$ABSOLUTE_HYDRA_MAX"

if command -v jq >/dev/null 2>&1 && [[ -f "$ROOT/pentest.json" ]]; then
  G_ENABLED="$(jq -r '.aggression_guard.enabled // true' "$ROOT/pentest.json")"
  G_MAX="$(jq -r '.aggression_guard.max_rate // empty' "$ROOT/pentest.json")"
  [[ "$G_ENABLED" == "false" ]] && MAX_RATE=0
  [[ -n "$G_MAX" ]] && MAX_RATE="$G_MAX"
fi
if [[ "$MAX_RATE" -gt 0 ]]; then
  case "$CMD" in
    nmap\ *|proxychains4\ -q\ nmap\ *)
      # nmap timing is a profile lever too: clamp -T to the profile cap and bound --max-rate.
      T_CAP="${NMAP_T:-3}"
      if grep -qE -- '-T[0-5]' <<< "$CMD"; then
        cur=$(grep -oE -- '-T[0-5]' <<< "$CMD" | head -1 | tr -d 'T-')
        [[ "$cur" -gt "$T_CAP" ]] && CMD=$(sed -E "s/-T[0-5]/-T$T_CAP/" <<< "$CMD")
      else
        CMD="$CMD -T$T_CAP"
      fi
      if grep -qE -- '--max-rate[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '--max-rate[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "${NMAP_MAX_RATE:-$MAX_RATE}" ]] && CMD=$(sed -E "s/(--max-rate[[:space:]]+)[0-9]+/\1${NMAP_MAX_RATE:-$MAX_RATE}/" <<< "$CMD")
      else CMD="$CMD --max-rate ${NMAP_MAX_RATE:-$MAX_RATE}"; fi
      ;;
    ffuf\ *|proxychains4\ -q\ ffuf\ *)
      if grep -qE -- '-rate[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '-rate[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$MAX_RATE" ]] && CMD=$(sed -E "s/(-rate[[:space:]]+)[0-9]+/\1$MAX_RATE/" <<< "$CMD")
      else CMD="$CMD -rate $MAX_RATE"; fi
      if grep -qE -- '(^|[[:space:]])-t[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '-t[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$THREAD_MAX" ]] && CMD=$(sed -E "s/(-t[[:space:]]+)[0-9]+/\1$THREAD_MAX/" <<< "$CMD")
      else CMD="$CMD -t $THREAD_MAX"; fi
      ;;
    feroxbuster\ *|proxychains4\ -q\ feroxbuster\ *)
      # --rate-limit is clamped when present and appended when absent: it used to be only appended,
      # so `--rate-limit 500` sailed through untouched.
      if grep -qE -- '--rate-limit[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '--rate-limit[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$MAX_RATE" ]] && CMD=$(sed -E "s/(--rate-limit[[:space:]]+)[0-9]+/\1$MAX_RATE/" <<< "$CMD")
      else CMD="$CMD --rate-limit $MAX_RATE"; fi
      # concurrency: -t / --threads, the lever the playbooks push to 200
      if grep -qE -- '(^|[[:space:]])(-t|--threads)[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '(-t|--threads)[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$THREAD_MAX" ]] && CMD=$(sed -E "s/((-t|--threads)[[:space:]]+)[0-9]+/\1$THREAD_MAX/" <<< "$CMD")
      else CMD="$CMD -t $THREAD_MAX"; fi
      ;;
    nuclei\ *|proxychains4\ -q\ nuclei\ *)
      # -rl / -rate-limit: clamp when present, append when absent
      if grep -qE -- '(-rl|-rate-limit)[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '(-rl|-rate-limit)[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$MAX_RATE" ]] && CMD=$(sed -E "s/((-rl|-rate-limit)[[:space:]]+)[0-9]+/\1$MAX_RATE/" <<< "$CMD")
      else CMD="$CMD -rl $MAX_RATE"; fi
      # concurrency: -c / -concurrency, previously not clamped at all
      if grep -qE -- '(^|[[:space:]])(-c|-concurrency)[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '(-c|-concurrency)[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$NUCLEI_MAX" ]] && CMD=$(sed -E "s/((-c|-concurrency)[[:space:]]+)[0-9]+/\1$NUCLEI_MAX/" <<< "$CMD")
      else CMD="$CMD -c $NUCLEI_MAX"; fi
      ;;
    masscan\ *)
      if [[ "${MASS_MAX:-0}" -le 0 ]]; then
        echo "REFUSED: masscan is refused at stealth intensity - use nmap -sT, or raise intensity." >&2
        exit 1
      fi
      if grep -qE -- '--rate[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '--rate[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$MASS_MAX" ]] && CMD=$(sed -E "s/(--rate[[:space:]]+)[0-9]+/\1$MASS_MAX/" <<< "$CMD")
      else CMD="$CMD --rate $MASS_MAX"; fi
      ;;
    hydra\ *)
      if grep -qE -- '(^|[[:space:]])-t[[:space:]]+[0-9]+' <<< "$CMD"; then
        cur=$(grep -oE -- '-t[[:space:]]+[0-9]+' <<< "$CMD" | grep -oE '[0-9]+' | head -1)
        [[ "$cur" -gt "$HYDRA_MAX" ]] && CMD=$(sed -E "s/(-t[[:space:]]+)[0-9]+/\1$HYDRA_MAX/" <<< "$CMD")
      else CMD="$CMD -t $HYDRA_MAX"; fi
      ;;
  esac
fi

# request pacing: a floor between target-touching runs. The rate flags above are scanner-only, so a
# curl burst carries nothing to clamp -- this is the guard that applies to it. Per engagement, and
# skipped for dry runs, which execute nothing.
if [[ "${KRATOS_DRY_RUN:-0}" != "1" ]] && [[ -n "${SLUG:-}" ]]; then
  PACING="${KRATOS_PACING:-}"
  if [[ -z "$PACING" ]]; then
    case "$INTENSITY" in
      stealth)    PACING=3 ;;
      aggressive) PACING=0 ;;
      *)          PACING=1 ;;
    esac
  fi
  if [[ "$PACING" =~ ^[0-9]+$ ]] && (( PACING > 0 )); then
    case "$CMD" in
      *curl\ *|*wget\ *)
        stamp="$ROOT/.pentest/engagement/$SLUG/.kx-last"
        now_s=$(date +%s)
        prev_s=0
        [[ -f "$stamp" ]] && prev_s=$(cat "$stamp" 2>/dev/null || echo 0)
        [[ "$prev_s" =~ ^[0-9]+$ ]] || prev_s=0
        wait_s=$(( PACING - (now_s - prev_s) ))
        if (( wait_s > 0 )); then
          echo "pacing: ${wait_s}s since the previous request" >&2
          sleep "$wait_s"
        fi
        printf '%s\n' "$(date +%s)" > "$stamp" 2>/dev/null || true
        ;;
    esac
  fi
fi

# auth profile: headers live in a 600 env file inside the engagement and are sourced by the sandbox
# shell, so no cookie or token appears on a command line, in the ledger, or in this argv.
AUTH_PROFILE="${KRATOS_AUTH:-}"
AUTH_ENV_REL=""
if [[ -n "$AUTH_PROFILE" ]]; then
  PY_FOR_AUTH="$(require_python || true)"
  if [[ -z "${PY_FOR_AUTH:-}" ]]; then
    echo "REFUSED: KRATOS_AUTH=$AUTH_PROFILE needs python 3 to load the profile." >&2
    exit 1
  fi
  if AUTH_ENV_REL="$("$PY_FOR_AUTH" "$ROOT/scripts/kratos-auth.py" env "$AUTH_PROFILE" --quiet 2>/dev/null)" && [[ -n "$AUTH_ENV_REL" ]]; then
    echo "auth: profile '$AUTH_PROFILE' loaded inside the sandbox (headers as \$KRATOS_H_* variables)" >&2
  else
    echo "REFUSED: auth profile '$AUTH_PROFILE' could not be loaded." >&2
    echo "  create it: python scripts/kratos-auth.py set $AUTH_PROFILE --cookie '<value>'" >&2
    exit 1
  fi
fi

if [[ "${KRATOS_DRY_RUN:-0}" == "1" ]]; then
  if [[ "$RUNTIME" == "termux" ]]; then
    echo "DRY RUN - would run inside termux backend (wrapper-only): cd /workspace && $CMD"
  else
    echo "DRY RUN - would run inside kratos-tools: cd /workspace && $CMD"
  fi
  exit 0
fi

if [[ "$RUNTIME" == "docker" ]]; then
# egress health gate (fail closed): a dead tunnel must never fall back to the bare IP
EGRESS_ENFORCE="true"
if [[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1; then
  EGRESS_ENFORCE="$(jq -r '.egress.enforce // true' "$ROOT/pentest.json")"
fi
if [[ "$EGRESS_ENFORCE" != "false" && ( "$EGRESS_PROFILE" == "wireguard" || "$EGRESS_PROFILE" == "protonvpn" ) && $EGRESS_BYPASS -eq 0 ]]; then
  running="$(docker inspect -f '{{.State.Running}}' kratos-vpn-gateway 2>/dev/null || echo false)"
  if [[ "$running" != "true" ]]; then
    echo "EGRESS DOWN: kratos-vpn-gateway is not running." >&2
    echo "  start: docker compose -f docker/compose.egress.yml up -d" >&2
    echo "  check: ./scripts/egress-check.sh" >&2
    exit 3
  fi
  hs="$(docker exec kratos-vpn-gateway wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2}' | sort -n | tail -1)"
  now="$(date +%s)"
  if [[ -z "${hs:-}" || "$hs" -eq 0 || $((now - hs)) -gt 300 ]]; then
    echo "EGRESS UNHEALTHY: no recent WireGuard handshake." >&2
    echo "  likely causes: subscription expired, key revoked, account changed, endpoint blocked." >&2
    echo "  diagnose: ./scripts/egress-check.sh" >&2
    echo "  lab override (NOT for client work): KRATOS_EGRESS_OFFLINE=1" >&2
    exit 3
  fi
fi

# MSYS mangles the /config/... argument into a Windows path, which made every scope sync fail
# under Git Bash (the allowlist stayed empty, so egress was dark while only a warning printed).
if ! MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 docker exec kratos-vpn-gateway /usr/local/bin/scope-sync.sh "/guard/$SLUG/scope.approved.txt" >/dev/null 2>&1; then
  echo "WARNING: gateway scope sync failed --- the nftables allowlist (exclusions included) may be stale." >&2
fi
# /workspace is container-local (created at build), so pointing it at the engagement keeps the
# shared host mount clean: writing a symlink into the bind-mounted engagement root produced a
# reparse point Windows cannot follow and broke directory enumeration on the host.
# MSYS (Git Bash) rewrites a bare /path argument into a Windows path before docker sees it,
# which left /workspace unset and made every 'cd /workspace' fail. Opt that one call out.
MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 docker exec kratos-tools ln -sfn "/engagements/$SLUG" /workspace >/dev/null 2>&1 || true
else
  # Termux runtime: no Docker gateway, no nftables scope-sync, no persistent /workspace
  # symlink. Scope is wrapper-only; egress is unmanaged (Android VPN / NetHunter is external).
  : "${EGRESS_BYPASS:=0}"
fi

# ------ per-host governor + identical-GET cache (state in the guard store) ----------------------
PACE_HOST=""
PACE_ACQUIRED=0
CACHE_HIT=0
PACE_CACHABLE=0
CACHE_FILE=""
PACE_PY="$(require_python 2>/dev/null || true)"
if [[ -n "$PACE_PY" && -f "$ROOT/scripts/kratos-pace.py" ]]; then
  PACE_HOST="$( { grep -oE 'https?://[^/[:space:]"<>]+' <<< "$CMD" | sed -E 's#https?://##; s#:[0-9]+$##'; grep -oE '\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b' <<< "$CMD"; } 2>/dev/null | head -1 )"
fi
PACE_PROFILE="${IMPACT_PROFILE:-${INTENSITY:-balanced}}"
# 3.6 Identical-GET cache: curl/wget with no state-changing flag, keyed by the exact command,
# TTL by profile (60/30/10 s). A fresh hit skips both the network and the pacing slot.
if [[ -n "$PACE_HOST" && "${CACHE_TTL_S:-0}" -gt 0 ]]; then
  case "$CMD" in
    curl\ *|wget\ *)
      if ! grep -qE -- '(^|[[:space:]])(-X|--request|-d|--data|--data-[a-z-]+|-F|--form|-T|--upload-file|--post-data|--post-file)([[:space:]]|=|$)' <<< "$CMD"; then
        PACE_CACHABLE=1
      fi ;;
  esac
fi
if [[ "$PACE_CACHABLE" == "1" ]]; then
  ckey="$(printf '%s' "$CMD" | sha256sum 2>/dev/null | cut -c1-24)"
  [[ -n "$ckey" ]] && CACHE_FILE="$GUARD_DIR/cache/$ckey"
  if [[ -n "$CACHE_FILE" && -f "$CACHE_FILE" ]]; then
    cage=$(( $(date +%s) - $(stat -c %Y "$CACHE_FILE" 2>/dev/null || echo 0) ))
    [[ "$cage" -ge 0 && "$cage" -le "${CACHE_TTL_S:-30}" ]] && CACHE_HIT=1
  fi
fi
if [[ -n "$PACE_HOST" && "$CACHE_HIT" != "1" ]]; then
  if ! (cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$PACE_PY" scripts/kratos-pace.py wait --engagement "$SLUG" --host "$PACE_HOST" --profile "$PACE_PROFILE"); then
    echo "REFUSED: per-host pacing timeout for '$PACE_HOST' (busy or backed off)." >&2
    exit 1
  fi
  PACE_ACQUIRED=1
fi
if [[ "$CACHE_HIT" == "1" && -n "$PACE_PY" ]]; then
  (cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$PACE_PY" scripts/kratos-pace.py dupe --engagement "$SLUG" --host "$PACE_HOST" --profile "$PACE_PROFILE") >/dev/null 2>&1 || true
fi

# ------ untrusted-output boundary (0.5) -------------------------------------------------------------
# Command output is framed with a per-call nonce so target-controlled text cannot forge the boundary.
# KRATOS_RAW=1 opts out for a parser that needs bare bytes; the opt-out is recorded in the ledger.
FRAMED="true"
NONCE=""
if [[ "${KRATOS_RAW:-0}" == "1" ]]; then
  FRAMED="false"
else
  NONCE="$( { date +%s; echo "$$"; echo "${RANDOM:-0}"; } | sha256sum 2>/dev/null | cut -c1-16 )"
  [[ -z "$NONCE" ]] && NONCE="$(date +%s)$$"
  printf '<<UNTRUSTED nonce=%s>>\n' "$NONCE"
fi

START_EPOCH=$(date +%s)
if [[ "$CACHE_HIT" == "1" ]]; then
  cat "$CACHE_FILE"
  RC=0
else
  if [[ -n "$AUTH_ENV_REL" ]]; then
    RUN_CMD=". /engagements/$SLUG/$AUTH_ENV_REL && cd /workspace && $CMD"
  else
    RUN_CMD="cd /workspace && $CMD"
  fi
  if [[ "$RUNTIME" == "termux" ]]; then
    if [[ "$PACE_CACHABLE" == "1" && -n "$CACHE_FILE" ]]; then
      mkdir -p "$(dirname "$CACHE_FILE")" 2>/dev/null || true
      termux_run_exec "$SLUG" "$RUN_CMD" | tee "$CACHE_FILE.tmp"
      RC=${PIPESTATUS[0]}
      if [[ "$RC" -eq 0 ]]; then mv "$CACHE_FILE.tmp" "$CACHE_FILE" 2>/dev/null || true
      else rm -f "$CACHE_FILE.tmp" 2>/dev/null || true; fi
    else
      termux_run_exec "$SLUG" "$RUN_CMD"
      RC=$?
    fi
  elif [[ "$PACE_CACHABLE" == "1" && -n "$CACHE_FILE" ]]; then
    mkdir -p "$(dirname "$CACHE_FILE")" 2>/dev/null || true
    docker exec kratos-tools bash -lc "$RUN_CMD" | tee "$CACHE_FILE.tmp"
    RC=${PIPESTATUS[0]}
    if [[ "$RC" -eq 0 ]]; then mv "$CACHE_FILE.tmp" "$CACHE_FILE" 2>/dev/null || true
    else rm -f "$CACHE_FILE.tmp" 2>/dev/null || true; fi
  else
    docker exec kratos-tools bash -lc "$RUN_CMD"
    RC=$?
  fi
fi
if [[ "$FRAMED" == "true" ]]; then printf '\n<<END nonce=%s>>\n' "$NONCE"; fi
END_EPOCH=$(date +%s)
if [[ "${PACE_ACQUIRED:-0}" == "1" ]]; then
  (cd "$ROOT" && MSYS2_ARG_CONV_EXCL='*' MSYS2_NO_PATHCONV=1 "$PACE_PY" scripts/kratos-pace.py release --engagement "$SLUG" --host "$PACE_HOST") >/dev/null 2>&1 || true
fi

# Ledger targets: same header-stripping as the scope check, so a CORS probe records the URL it
# fetched rather than the origin it sent.
CMD_TARGETS="$(sed -E "s/(-H|--header)([[:space:]]+|=)('[^']*'|\"[^\"]*\"|[^[:space:]]+)/ /g" <<< "$CMD")"
TARGETS="$( { grep -oE 'https?://[^/[:space:]"'"'"'<>]+' <<< "$CMD_TARGETS" | sed -E 's#https?://##; s#:[0-9]+$##'
               grep -oE '\b[0-9]{1,3}(\.[0-9]{1,3}){3}\b' <<< "$CMD_TARGETS"; } | sort -u | paste -sd, - )"

# Egress IP comes from the engagement record, not a per-command docker exec:
# a second container round-trip on every invocation is not worth the latency.
EGRESS_IP=""
META_FILE="$ROOT/.pentest/engagement/$SLUG/metadata.json"
if [[ -f "$META_FILE" ]]; then
  if command -v jq >/dev/null 2>&1; then
    EGRESS_IP="$(jq -r '.egress.verified_ip // empty' "$META_FILE" 2>/dev/null)"
  else
    EGRESS_IP="$(sed -n 's/.*"verified_ip"[[:space:]]*:[[:space:]]*"\{0,1\}\([^",}]*\)"\{0,1\}.*/\1/p' "$META_FILE" | head -1)"
  fi
  [[ "$EGRESS_IP" == "null" ]] && EGRESS_IP=""
fi

CMD_INTENT="$(intent_of "$CMD")"
ledger "{\"ts\":\"$(now_iso)\",\"event\":\"exec\",\"cmd\":\"$(json_escape "$CMD")\",\"class\":\"$CMD_CLASS\",\"intent\":\"$CMD_INTENT\",\"targets\":\"$(json_escape "$TARGETS")\",\"scope_check\":\"$([[ $SCOPE_BYPASS -eq 1 ]] && echo skipped || echo enforced)\",\"egress_bypass\":$([[ $EGRESS_BYPASS -eq 1 ]] && echo true || echo false),\"egress_ip\":\"$(json_escape "$EGRESS_IP")\",\"runtime\":\"$RUNTIME\",\"enforcement\":\"$ENFORCEMENT\",\"auth\":\"$(json_escape "$AUTH_PROFILE")\",\"blast_radius\":\"$(json_escape "$BLAST_RADIUS")\",\"rollback\":\"$(json_escape "$ROLLBACK")\",\"auth_ref\":\"$(json_escape "$AUTH_REF")\",\"impact\":\"$IMPACT_PROFILE\",\"impact_ref\":\"$(json_escape "$IMPACT_REF")\",\"task\":\"$(json_escape "${KRATOS_TASK:-}")\",\"decided_by\":\"$DECIDED_BY\",\"policy_rule\":\"$(json_escape "$POLICY_RULE")\",\"policy_expires\":\"$(json_escape "${POLICY_EXPIRES:-}")\",\"framed\":$([[ "$FRAMED" == "true" ]] && echo true || echo false),\"exit\":$RC,\"duration_s\":$((END_EPOCH - START_EPOCH))}"

exit $RC
