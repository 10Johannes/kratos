#!/usr/bin/env bash
# Kratos control CLI - one command from zero to a working sandbox.
#   ./kratos.sh                  same as "up"
#   ./kratos.sh up|down|status|doctor|build|install|engagement <t>|shell|logs|help
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE="$ROOT/docker/compose.egress.yml"
CMD="${1:-up}"
ARG="${2:-}"
PROFILE="${PROFILE:-}"
if [[ -z "$PROFILE" ]] && [[ -f "$ROOT/pentest.json" ]] && command -v jq >/dev/null 2>&1; then
  PROFILE="$(jq -r '.image_profile // "core"' "$ROOT/pentest.json" 2>/dev/null || echo core)"
fi
PROFILE="${PROFILE:-core}"
export KRATOS_TOOLS_IMAGE="kratos-tools:${PROFILE}-v1"

# Runtime: docker (default) or termux (wrapper-only; NetHunter chroot / proot Kali).
RUNTIME="${KRATOS_RUNTIME:-}"
if [[ -z "$RUNTIME" && -f "$ROOT/pentest.json" ]]; then
  if command -v jq >/dev/null 2>&1; then
    RUNTIME="$(jq -r '.runtime // empty' "$ROOT/pentest.json" 2>/dev/null || true)"
  else
    RUNTIME="$(sed -n 's/.*"runtime"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$ROOT/pentest.json" 2>/dev/null | head -1)"
  fi
fi
RUNTIME="${RUNTIME:-docker}"
if [[ "$RUNTIME" == "termux" ]]; then
  # shellcheck disable=SC1091
  . "$ROOT/scripts/termux/runtime.sh"
fi

ok()   { echo "  ok    $1"; }
info() { echo "  ..    $1"; }
warn() { echo "  warn  $1"; }
bad()  { echo "  fail  $1"; }

test_docker() { docker info >/dev/null 2>&1; }
test_image()  { docker image inspect "$1" >/dev/null 2>&1; }
test_container() { [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]; }

do_up() {
  echo; echo "Kratos up"
  test_docker || { bad "docker daemon not running - start Docker and retry"; return 1; }
  ok "docker daemon running"

  [[ -f "$ROOT/pentest.json" ]] || { cp "$ROOT/pentest.example.json" "$ROOT/pentest.json"; ok "pentest.json created from example"; }
  [[ -f "$ROOT/pentest.json" ]] && ok "pentest.json present"

  if [[ ! -f "$ROOT/docker/wordlists/common.txt" ]]; then
    info "fetching curated wordlists..."
    "$ROOT/scripts/fetch-wordlists.sh" || warn "wordlists incomplete - some playbooks need /opt/wordlists/common.txt"
  else
    ok "wordlists present"
  fi

  if ! test_image "kratos-tools:${PROFILE}-v1" || ! test_image "kratos-vpn-gateway:v1"; then
    warn "images missing - building now (first run: 30-60+ min, multi-GB download)"
    "$ROOT/scripts/build-image.sh" "$PROFILE" || { bad "image build failed"; return 1; }
  else
    ok "images present"
  fi

  if [[ -f "$ROOT/docker/secrets/wg0.conf" ]]; then ok "WireGuard config present"
  else warn "no WireGuard config - gateway fails CLOSED (no egress)"; fi

  info "starting the sandbox stack..."
  docker compose -f "$COMPOSE" up -d || { bad "docker compose failed"; return 1; }

  for i in $(seq 1 30); do test_container kratos-vpn-gateway && break; sleep 2; done
  test_container kratos-vpn-gateway && ok "kratos-vpn-gateway running" || warn "kratos-vpn-gateway not running"
  for i in $(seq 1 30); do test_container kratos-tools && break; sleep 2; done
  test_container kratos-tools && ok "kratos-tools running" || warn "kratos-tools not running"

  info "installing the OpenCode plugin..."
  "$ROOT/scripts/install.sh" || warn "plugin install needs a manual step (see above)"

  echo; echo "Health check"
  if "$ROOT/scripts/egress-check.sh"; then
    echo; echo "READY. Open OpenCode in any project and run /pentest-scan"
    echo "       or scaffold directly:  ./kratos.sh engagement <target>"
  else
    echo; echo "STARTED (fail-closed). Add docker/secrets/wg0.conf, then:"
    echo "       docker compose -f docker/compose.egress.yml up -d --force-recreate"
    echo "       ./scripts/egress-check.sh"
  fi
}

set_profile() {
  local p="$1"
  [[ -f "$ROOT/pentest.json" ]] || cp "$ROOT/pentest.example.json" "$ROOT/pentest.json"
  if command -v jq >/dev/null 2>&1; then
    local tmp; tmp=$(mktemp)
    jq --arg p "$p" '.image_profile = $p' "$ROOT/pentest.json" > "$tmp" && mv "$tmp" "$ROOT/pentest.json"
  else
    sed -i -E "s/(\"image_profile\"[[:space:]]*:[[:space:]]*)\"[a-z]+\"/\1\"$p\"/" "$ROOT/pentest.json" 2>/dev/null || true
  fi
}

do_profile() {
  local p="$1"
  echo; echo "Kratos $p profile"
  PROFILE="$p"
  export KRATOS_TOOLS_IMAGE="kratos-tools:${p}-v1"
  do_up || return $?
  set_profile "$p"
  ok "image_profile saved as '$p'"
  info "switch back anytime: ./kratos.sh core"
}

do_status_termux() {
  echo; echo "Kratos status (runtime=termux, wrapper-only)"
  termux_status
  count=$(find "$ROOT/playbooks" -name SKILL.md 2>/dev/null | wc -l)
  ok "playbooks: $count"
  if [[ -n "$PYBIN" && -f "$ROOT/scripts/check-freshness.py" ]]; then
    fresh_out="$("$PYBIN" "$ROOT/scripts/check-freshness.py" 2>&1)"; fresh_rc=$?
    while IFS= read -r line; do
      case "$line" in
        STALE*) warn "$line" ;;
        OK*)    ok "${line#OK }" ;;
      esac
    done <<< "$fresh_out"
    [[ $fresh_rc -ne 0 ]] && warn "freshness: stale generated artifacts - see STALE line(s) above"
  else
    info "freshness: python missing"
  fi
  reg=0
  for p in "$HOME/.config/opencode/opencode.json" "$ROOT/opencode.json" "$ROOT/.opencode/opencode.json" "$ROOT/.opencode/opencode.jsonc"; do
    [[ -f "$p" ]] && grep -q "adapters/opencode" "$p" && reg=1
  done
  [[ $reg -eq 1 ]] && ok "OpenCode plugin registered (project/global)" || warn "OpenCode plugin not registered - run: bash scripts/install.sh --project"
  if [[ -d "$ROOT/.agents/skills" ]]; then ok "Freebuff skills synced: $(find "$ROOT/.agents/skills" -name SKILL.md 2>/dev/null | wc -l | tr -d ' ')"; else warn "Freebuff skills missing - run: bash scripts/sync-playbooks.sh . freebuff"; fi
  if [[ -d "$ROOT/.pentest/engagement" ]]; then
    slugs=$(find "$ROOT/.pentest/engagement" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2>/dev/null | tr '\n' ' ')
    [[ -n "${slugs:-}" ]] && ok "engagements: $slugs" || info "no engagements yet"
  else info "no engagements yet"; fi
  info "terminal/NetHunter execution uses the configured backend; run: bash scripts/termux-selftest.sh"
}

do_status() {
  if [[ "$RUNTIME" == "termux" ]]; then do_status_termux; return 0; fi
  echo; echo "Kratos status"
  test_docker && ok "docker daemon running" || bad "docker daemon not running"
  info "profile: $PROFILE (expected image: kratos-tools:${PROFILE}-v1)"
  if test_image "kratos-tools:${PROFILE}-v1"; then ok "image kratos-tools:${PROFILE}-v1"
  elif test_image "kratos-tools:core-v1"; then ok "image kratos-tools:core-v1"
  elif test_image "kratos-tools:full-v1"; then ok "image kratos-tools:full-v1"
  else warn "image missing: kratos-tools:${PROFILE}-v1"; fi
  test_image "kratos-vpn-gateway:v1" && ok "image kratos-vpn-gateway:v1" || warn "image missing: kratos-vpn-gateway:v1"
  test_container kratos-vpn-gateway && ok "container kratos-vpn-gateway" || warn "container not running: kratos-vpn-gateway"
  test_container kratos-tools && ok "container kratos-tools" || warn "container not running: kratos-tools"
  [[ -f "$ROOT/docker/secrets/wg0.conf" ]] && ok "WireGuard config present" || warn "no WireGuard config (fail-closed)"
  count=$(find "$ROOT/playbooks" -name SKILL.md 2>/dev/null | wc -l)
  ok "playbooks: $count"
  # Freshness (1.3): skills sync hashes, MCP config path/pin, playbook index, intel ages.
  if [[ -n "$PYBIN" && -f "$ROOT/scripts/check-freshness.py" ]]; then
    fresh_out="$("$PYBIN" "$ROOT/scripts/check-freshness.py" 2>&1)"; fresh_rc=$?
    while IFS= read -r line; do
      case "$line" in
        STALE*) warn "$line" ;;
        OK*)    ok "${line#OK }" ;;
      esac
    done <<< "$fresh_out"
    [[ $fresh_rc -ne 0 ]] && warn "freshness: stale generated artifacts - see STALE line(s) above"
  else
    info "freshness: python missing"
  fi
  reg=0
  for p in "$HOME/.config/opencode/opencode.json" "$ROOT/opencode.json" "$ROOT/.opencode/opencode.json"; do
    [[ -f "$p" ]] && grep -q "adapters/opencode" "$p" && reg=1
  done
  [[ $reg -eq 1 ]] && ok "OpenCode plugin registered" || warn "plugin not registered - run: ./kratos.sh install"
  if [[ -d "$ROOT/.pentest/engagement" ]]; then
    slugs=$(find "$ROOT/.pentest/engagement" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2>/dev/null | tr '\n' ' ')
    [[ -n "${slugs:-}" ]] && ok "engagements: $slugs" || info "no engagements yet"
  else info "no engagements yet"; fi
}

do_engagement() {
  local target="${1:-}"
  [[ -z "$target" ]] && { bad "usage: ./kratos.sh engagement <host-or-cidr>"; return 1; }
  local hostpart slug norm dir eid excl_json
  hostpart="$(echo "$target" | sed -E 's#^https?://##; s#/.*$##; s#:[0-9]+$##')"
  slug="$(echo "$hostpart" | tr '[:upper:]' '[:lower:]' | sed 's/\./-/g; s/[^a-z0-9-]/-/g')"
  dir="$ROOT/.pentest/engagement/$slug"
  mkdir -p "$dir/evidence" "$dir/logs" "$dir/report"

  if [[ "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then norm="cidr:$target"
  elif [[ "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then norm="ip:$target"
  else norm="host:$hostpart"; fi

  [[ -f "$dir/scope.txt" ]] || { echo "$norm" > "$dir/scope.txt"; ok "scope: $norm"; }
  if [[ ! -f "$dir/metadata.json" ]]; then
    eid="ENG-$(date +%Y%m%d)-$(printf '%04X' $((RANDOM % 65536)))"
    # Exclusions live in scope.txt (!host: / !ip: / !cidr:). Mirror them into the record so metadata
    # matches what the wrappers and the gateway actually enforce.
    excl_json="[]"
    if [[ -f "$dir/scope.txt" ]]; then
      excl_json="[$(awk '
        { sub(/#.*/, ""); gsub(/^[ \t]+|[ \t]+$/, "") }
        /^!/ {
          body = substr($0, 2); i = index(body, ":")
          if (i > 1) {
            t = tolower(substr(body, 1, i - 1)); v = substr(body, i + 1)
            gsub(/"/, "", t); gsub(/"/, "", v)
            if (v != "") printf "%s{\"type\":\"%s\",\"value\":\"%s\"}", (n++ ? "," : ""), t, v
          }
        }' "$dir/scope.txt")]"
    fi
    printf '{"engagement_id":"%s","target":"%s","slug":"%s","intensity":"balanced","scope":[{"type":"%s","value":"%s","notes":""}],"exclusions":%s,"egress":{"profile":"pending","verified_ip":null},"created":"%s"}\n' \
      "$eid" "$target" "$slug" "${norm%%:*}" "${norm#*:}" "$excl_json" "$(date -Iseconds)" > "$dir/metadata.json"
    ok "metadata: $eid"
  fi
  [[ -f "$dir/findings.md" ]] || echo "# Findings - $target" > "$dir/findings.md"
  echo; ok "engagement ready: $slug"
  echo "  dir:   $dir"
  echo "  next:  open your harness (Freebuff, OpenCode or Cline) and say: continue the engagement for $slug"
}

# python3 first (Linux/macOS), then a real interpreter from a Windows install: `python3` on
# Git-Bash can be the Microsoft Store stub, which exits non-zero instead of running anything.
find_python() {
  local c
  for c in python3 python py; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c "" >/dev/null 2>&1; then
      printf '%s' "$c"; return 0
    fi
  done
  for c in "$LOCALAPPDATA"/Programs/Python/Python*/python.exe /c/Python3*/python.exe; do
    if [ -x "$c" ] && "$c" -c "" >/dev/null 2>&1; then
      printf '%s' "$c"; return 0
    fi
  done
  return 1
}
PYBIN="$(find_python)" || true

# state/coverage/accounting/resume/report accept an optional engagement as the second argument;
# with KRATOS_ENGAGEMENT exported (kx sets it) the slug can be omitted entirely.
run_state() {
  local mode="$1"
  [ -n "$PYBIN" ] || { echo "python 3 required"; exit 1; }
  if [ -n "$ARG" ]; then
    "$PYBIN" "$ROOT/scripts/kratos-state.py" "$mode" --engagement "$ARG"
  else
    "$PYBIN" "$ROOT/scripts/kratos-state.py" "$mode"
  fi
}

run_report() {
  [ -n "$PYBIN" ] || { echo "python 3 required"; exit 1; }
  if [ -n "$ARG" ]; then
    "$PYBIN" "$ROOT/scripts/kratos-report.py" --engagement "$ARG"
  else
    "$PYBIN" "$ROOT/scripts/kratos-report.py"
  fi
}


run_py() {
  local script="$1"; shift
  [ -n "$PYBIN" ] || { bad "python 3 required for $script"; exit 1; }
  local -a a=()
  local x
  for x in "$@"; do [ -n "$x" ] && a+=("$x"); done
  "$PYBIN" "$ROOT/scripts/$script" "${a[@]}"
}

do_pause() {
  local reason="${1:-}"
  mkdir -p "$ROOT/.pentest"
  printf '{"paused":true,"reason":"%s","by":"%s","ts":"%s"}\n' \
    "$(printf '%s' "$reason" | tr -d '"')" "${USER:-operator}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    > "$ROOT/.pentest/pause.json"
  ok "engagement paused - kx refuses every command now (exit 8)"
  [ -n "$reason" ] && info "reason: $reason"
  info "resume: ./kratos.sh unpause"
}

do_unpause() {
  if [ -f "$ROOT/.pentest/pause.json" ]; then rm -f "$ROOT/.pentest/pause.json"; ok "pause lifted - kx accepts commands again"
  else info "not paused"; fi
}

do_hooks() {
  local src="$ROOT/scripts/git-hooks/pre-commit" dst="$ROOT/.git/hooks/pre-commit"
  [ -d "$ROOT/.git" ] || { bad "not a git repository"; return 1; }
  [ -f "$src" ] || { bad "missing $src"; return 1; }
  mkdir -p "$ROOT/.git/hooks"
  if [[ "$RUNTIME" == "termux" && -n "${PREFIX:-}" && -x "${PREFIX}/bin/bash" ]]; then
    { printf '#!%s/bin/bash\n' "$PREFIX"; tail -n +2 "$src" | sed 's/\r$//'; } > "$dst" \
      && chmod +x "$dst" && ok "pre-commit secret guard installed (Termux bash shebang)"
  else
    sed 's/\r$//' "$src" > "$dst" && chmod +x "$dst" && ok "pre-commit secret guard installed"
  fi
}

case "$(echo "$CMD" | tr '[:upper:]' '[:lower:]')" in
  up)         if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no Docker stack; run: bash scripts/termux/setup.sh"; exit 1; fi; do_up ;;
  full)       if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no Docker image profile; setup uses --full"; exit 1; fi; do_profile full ;;
  core)       if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no Docker image profile"; exit 1; fi; do_profile core ;;
  down)       if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no Docker stack to stop"; exit 1; fi; echo; echo "Kratos down"; docker compose -f "$COMPOSE" down && ok "stack stopped" ;;
  status)     do_status ;;
  doctor)     if [[ "$RUNTIME" == "termux" ]]; then bash "$ROOT/scripts/termux/runtime.sh" doctor; else "$ROOT/scripts/doctor.sh"; fi ;;
  build)      if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no Docker build; tools are installed inside the backend by setup"; exit 1; fi; "$ROOT/scripts/build-image.sh" "$PROFILE" ;;
  install)    if [[ "$RUNTIME" == "termux" ]]; then bash "$ROOT/scripts/install.sh" --project; else bash "$ROOT/scripts/install.sh"; fi ;;
  termux)     bash "$ROOT/scripts/termux/setup.sh" "${@:2}" ;;
  engagement) do_engagement "$ARG" ;;
  state)      run_state build ;;
  coverage)   run_state coverage ;;
  accounting) run_state accounting ;;
  resume)     run_state resume ;;
  note)       run_py kratos-state.py note "$ARG" "${@:3}" ;;
  export)     run_py kratos-state.py export "$ARG" "${@:3}" ;;
  report)     run_report ;;
  pause)      do_pause "$ARG" ;;
  unpause)    do_unpause ;;
  oob)        run_py kratos-oob.py "$ARG" "${@:3}" ;;
  auth)       run_py kratos-auth.py "$ARG" "${@:3}" ;;
  plan)       run_py kratos-plan.py "$ARG" "${@:3}" ;;
  duplicates) run_py kratos-merge.py "$ARG" "${@:3}" ;;
  intel)      run_py check-intel.py ;;
  scope)      run_py scope.py "$ARG" "${@:3}" ;;
  impact)     run_py impact.py "$ARG" "${@:3}" ;;
  operator)   run_py kratos-operator.py "$ARG" "${@:3}" ;;
  guard)      run_py guard.py "$ARG" "${@:3}" ;;
  findings)   run_py findings.py "$ARG" "${@:3}" ;;
  archive)    run_py kratos-archive.py archive "$ARG" "${@:3}" ;;
  handover)   run_py kratos-archive.py handover "$ARG" "${@:3}" ;;
  hooks)      do_hooks ;;
  shell)      if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: interactive shell bypasses wrapper-only scope validation; run commands via kx '<cmd>'"; exit 1; fi; docker exec -it kratos-tools bash ;;
  logs)       if [[ "$RUNTIME" == "termux" ]]; then bad "runtime=termux: no container logs; backend logs are in .pentest/termux/ and the tool matrix"; exit 1; fi; which="${ARG:-gateway}"; [[ "$which" == "tools" ]] && docker logs --tail 80 kratos-tools || docker logs --tail 80 kratos-vpn-gateway ;;
  help)
    cat <<'EOF'
Kratos CLI

  ./kratos.sh                     setup + build (first run) + start + health check
  ./kratos.sh up                  start everything (idempotent)
  ./kratos.sh full                build (if needed) + switch to full profile (C2/phishing tools)
  ./kratos.sh core                switch back to the core profile
  ./kratos.sh down                stop the stack
  ./kratos.sh status              compact status
  ./kratos.sh doctor              full environment check
  ./kratos.sh build               build images (PROFILE=core|full)
  ./kratos.sh install             register the OpenCode plugin
  ./kratos.sh engagement <target> scaffold an engagement (host or CIDR)
  ./kratos.sh state [eng]        rebuild findings.json + graph.db from the ledger and logs
  ./kratos.sh coverage [eng]     per scope entry: linked intents, facts, findings (--write saves coverage.md)
  ./kratos.sh note intent|fact --asset <a> --text <t> [--rung E1] [--closes <id>] [--engagement eng]
  ./kratos.sh export [--format json|graphml|cypher] [--out <file>] [--engagement eng]
  ./kratos.sh operator ask|status|complete|cancel ...   CAPTCHA/2FA handoff (expiring, exit 10 lock)
  ./kratos.sh accounting [eng]   command counts, failures, bypass events
  ./kratos.sh resume [eng]       everything a fresh session needs to continue
  ./kratos.sh report [eng]       assemble the engagement report from artifacts on disk
  ./kratos.sh pause [reason]      stop target traffic (kx exit 8 until unpause)
  ./kratos.sh unpause             resume target traffic
  ./kratos.sh oob <init|ingest|list|status>   out-of-band callback harness
  ./kratos.sh auth <set|list|show|env|rm>     per-engagement auth profiles
  ./kratos.sh plan [eng]          per-asset probe order from the asset graph + intel
  ./kratos.sh archive <slug> [--encrypt]   encrypted engagement archive (operator key / age / gpg)
  ./kratos.sh handover <slug>     client handover bundle (report/findings/manifest)
  ./kratos.sh duplicates [eng]    findings that look like the same bug on several hosts
  ./kratos.sh intel               intel freshness
  ./kratos.sh hooks               install the pre-commit secret guard
  ./kratos.sh shell               shell inside kratos-tools (Docker runtime only)
  ./kratos.sh logs [gateway|tools] (Docker runtime only)
  ./kratos.sh termux [--full]     run Termux/NetHunter setup (wrapper-only runtime)

  C2 sessions:  python scripts/c2-session.py open --label ... | close <id> --killed --removed --verified | list
  Retest:       python scripts/kratos-retest.py list | replay --finding F-01 | record --finding F-01 --verdict reproduced|fixed|inconclusive
EOF
    ;;
  *) bad "unknown command: $CMD (try: ./kratos.sh help)"; exit 1 ;;
esac
