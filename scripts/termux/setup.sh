#!/usr/bin/env bash
# Termux/NetHunter setup for the Kratos Termux runtime profile.
#
# Run inside Termux with:  bash scripts/termux/setup.sh [--full] [--dry-run]
#   --full       also attempt full-profile tools (metasploit/sliver/gophish/...)
#   --dry-run    print the planned actions without changing the device
#   --no-tools   install wrappers/harness but skip the Kali tool bootstrap
#   --no-harness skip OpenCode/Freebuff wiring and git hook installation
#
# Rooted devices: detects an existing NetHunter chroot (nh/nethunter, common
# /data/local/nhsystem/kali-arm64 paths, or KRATOS_NETHUNTER_ROOT). This script never
# installs NetHunter or flashes a kernel.
# Non-root: installs a Kali arm64 rootfs with proot-distro and uses that as the backend.
# Runtime is wrapper-only: no Docker isolation, nftables allowlist or fail-closed gateway.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROFILE="core"
DRY=0
DO_TOOLS=1
DO_HARNESS=1
for arg in "$@"; do
  case "$arg" in
    --full) PROFILE="full" ;;
    --dry-run) DRY=1 ;;
    --no-tools) DO_TOOLS=0 ;;
    --no-harness) DO_HARNESS=0 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg (see --help)" >&2; exit 1 ;;
  esac
done

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
TERMUX_DETECTED=0
if [[ -n "${TERMUX_VERSION:-}" || "$PREFIX" == *com.termux* || -d /data/data/com.termux/files/usr ]]; then
  TERMUX_DETECTED=1
fi
say() { echo "[termux-setup] $*"; }
step() { if [[ "$DRY" == "1" ]]; then echo "DRY: $*"; else say "$*"; fi; }
run() {
  if [[ "$DRY" == "1" ]]; then echo "DRY: $*"; return 0; fi
  "$@"
}

if [[ "$TERMUX_DETECTED" != "1" && "$DRY" != "1" ]]; then
  echo "This setup script must run inside Termux on Android." >&2
  echo "For a dry-run preview anywhere: bash scripts/termux/setup.sh --dry-run" >&2
  exit 1
fi

step "Kratos Termux setup (runtime=termux, wrapper-only; profile=$PROFILE)"
step "repo: $ROOT"
step "Note: Termux runtime has NO Docker isolation, NO nftables scope allowlist and NO verified fail-closed WireGuard gateway; Android VPN is unmanaged."
step "Backend preference: rooted NetHunter chroot (auto-detect / KRATOS_NETHUNTER_ROOT), else proot-distro Kali (non-root)."

# ── 1. Termux packages ─────────────────────────────────────────────────────
BASE_PKGS="bash coreutils findutils grep sed gawk tar gzip unzip curl jq openssl git python proot-distro termux-tools util-linux procps"
step "installing Termux packages: $BASE_PKGS"
if [[ "$DRY" == "1" ]]; then
  echo "DRY: pkg install -y $BASE_PKGS"
else
  if ! command -v pkg >/dev/null 2>&1; then
    echo "ERROR: pkg command not found - is this Termux?" >&2
    exit 1
  fi
  if ! pkg install -y $BASE_PKGS; then
    echo "WARN: pkg install reported errors; continuing with what is available" >&2
  fi
fi

# Ensure python3 on host (Termux's python package provides python/python3).
if [[ "$DRY" != "1" ]] && command -v python3 >/dev/null 2>&1; then :; fi

# ── 2. Backend detection/install ───────────────────────────────────────────
# shellcheck disable=SC1091
. "$ROOT/scripts/termux/runtime.sh"
DISTRO="${KRATOS_PROOT_DISTRO:-kali}"

if [[ "$DRY" == "1" ]]; then
  echo "DRY: detect NetHunter chroot: $(command -v su >/dev/null 2>&1 && echo su-available || echo su-missing) / candidates /data/local/nhsystem/kali-arm64, kali-armhf, kali, \$KRATOS_NETHUNTER_ROOT"
  echo "DRY: if NetHunter chroot absent: proot-distro install $DISTRO (non-root Kali arm64 fallback)"
  echo "DRY: proot-distro login $DISTRO -- mkdir -p /workspace /engagements /kratos /tmp (requires proot-distro login --bind)"
  BACKEND_PLANNED="nethunter-or-proot"
else
  if termux_nethunter_available; then
    NH_ROOT="$(termux_nethunter_root)"
    say "using existing rooted NetHunter chroot: $NH_ROOT"
    BACKEND_PLANNED="nethunter"
  else
    say "NetHunter chroot not available; installing proot-distro Kali fallback"
    if ! command -v proot-distro >/dev/null 2>&1; then
      echo "ERROR: proot-distro not installed (pkg install failed?)" >&2
      exit 1
    fi
    if ! proot-distro login --help 2>&1 | grep -q -- '--bind'; then
      echo "ERROR: this proot-distro version lacks login --bind; update proot-distro (pkg upgrade) and retry." >&2
      exit 1
    fi
    if proot-distro list 2>/dev/null | grep -qE "(^|[^A-Za-z0-9_-])${DISTRO}([^A-Za-z0-9_-]|\$)"; then
      say "proot-distro $DISTRO already installed"
    else
      say "installing proot-distro $DISTRO rootfs (large download)"
      proot-distro install "$DISTRO" || echo "WARN: proot-distro install $DISTRO reported a failure; checking login" >&2
    fi
    proot-distro login "$DISTRO" -- sh -c 'mkdir -p /workspace /engagements /kratos /tmp' \
      || { echo "ERROR: cannot initialize rootfs directories (is $DISTRO installed? run proot-distro install $DISTRO)" >&2; exit 1; }
    BACKEND_PLANNED="proot"
    say "using proot-distro Kali backend (non-root)"
  fi
  mkdir -p "$ROOT/.pentest/termux"
fi

# ── 3. Tool bootstrap inside the backend ───────────────────────────────────
if [[ "$DO_TOOLS" == "1" ]]; then
  INNER="$ROOT/.pentest/termux/setup-tools.sh"
  STRATEGY_LINE="python3 /kratos/docker/install-tools.py --tools /kratos/docker/tools.yml --profile core --best-effort"
  if [[ "$PROFILE" == "full" ]]; then
    STRATEGY_LINE="$STRATEGY_LINE
python3 /kratos/docker/install-tools.py --tools /kratos/docker/tools.yml --profile full --best-effort"
  fi
  if [[ "$DRY" == "1" ]]; then
    echo "DRY: write $INNER and run via scripts/termux/runtime.sh setup-script (backend=$BACKEND_PLANNED)"
    echo "DRY: apt-get update && install python3 python3-yaml python3-pip ca-certificates curl"
    echo "DRY: $STRATEGY_LINE"
    echo "DRY: probe raw socket; if unavailable install /usr/local/bin/nmap wrapper (--unprivileged)"
    echo "DRY: python3 /kratos/scripts/termux/tool-matrix.py --profile $PROFILE --out /kratos/.pentest/termux/tool-matrix.tsv"
  fi
  if [[ "$DRY" == "1" ]]; then
    :
  else
    mkdir -p "$ROOT/.pentest/termux"
    cat > "$INNER" <<'INNER_EOF'
#!/bin/bash
# Generated by scripts/termux/setup.sh - runs inside NetHunter chroot or proot Kali.
set -u
export DEBIAN_FRONTEND=noninteractive
cd /kratos || exit 1
mkdir -p /kratos/.pentest/termux
echo "[termux-setup] backend uid=$(id -u) arch=$(uname -m) python=$(python3 --version 2>&1 || true)"
if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import yaml' >/dev/null 2>&1; then
  apt-get update || echo "[termux-setup] WARN apt-get update failed"
  apt-get install -y --no-install-recommends python3 python3-yaml python3-pip ca-certificates curl \
    || echo "[termux-setup] WARN bootstrap apt install failed"
fi
python3 /kratos/docker/install-tools.py --tools /kratos/docker/tools.yml --profile core --best-effort \
  || echo "[termux-setup] WARN core install-tools exited nonzero"
INNER_EOF
    if [[ "$PROFILE" == "full" ]]; then
      cat >> "$INNER" <<'INNER_EOF'
python3 /kratos/docker/install-tools.py --tools /kratos/docker/tools.yml --profile full --best-effort \
  || echo "[termux-setup] WARN full install-tools exited nonzero"
INNER_EOF
    fi
    cat >> "$INNER" <<'INNER_EOF'
if python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s.close()' >/dev/null 2>&1; then
  echo "[termux-setup] raw socket available; leaving nmap unwrapped"
else
  if [ -x /usr/bin/nmap ]; then
    cat > /usr/local/bin/nmap <<'NMAP_WRAP'
#!/bin/sh
# Kratos Termux unprivileged nmap wrapper (proot/non-root: no CAP_NET_RAW).
if [ "${KRATOS_NMAP_ALLOW_PRIVILEGED:-0}" = "1" ]; then exec /usr/bin/nmap "$@"; fi
case " $* " in *" --unprivileged "*) exec /usr/bin/nmap "$@";; esac
exec /usr/bin/nmap --unprivileged "$@"
NMAP_WRAP
    chmod +x /usr/local/bin/nmap
    echo "[termux-setup] installed unprivileged nmap wrapper (/usr/local/bin/nmap)"
  else
    echo "[termux-setup] WARN /usr/bin/nmap missing; cannot install wrapper"
  fi
fi
python3 /kratos/scripts/termux/tool-matrix.py --tools /kratos/docker/tools.yml \
  --out /kratos/.pentest/termux/tool-matrix.tsv --profile __PROFILE__ \
  || echo "[termux-setup] WARN tool matrix failed"
INNER_EOF
    sed -i "s/__PROFILE__/$PROFILE/g" "$INNER" 2>/dev/null || true
    chmod +x "$INNER"
    if ! bash "$ROOT/scripts/termux/runtime.sh" setup-script "$INNER"; then
      echo "WARN: backend tool bootstrap reported failures; see log and tool-matrix.tsv" >&2
    fi
  fi
else
  step "skipping tool bootstrap (--no-tools)"
fi

# ── 4. Runtime config + Termux wrappers ────────────────────────────────────
step "writing runtime=termux into pentest.json"
if [[ "$DRY" == "1" ]]; then
  echo "DRY: update $ROOT/pentest.json runtime=termux (create from pentest.example.json if absent)"
else
  [[ -f "$ROOT/pentest.json" ]] || cp "$ROOT/pentest.example.json" "$ROOT/pentest.json"
  python3 - "$ROOT/pentest.json" <<'PY'
import json, sys
p = sys.argv[1]
with open(p, encoding="utf-8-sig") as fh:
    data = json.load(fh)
data["runtime"] = "termux"
with open(p, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(data, fh, indent=2)
    fh.write("\n")
PY
fi

BIN_DIR="$PREFIX/bin"
step "installing Termux wrappers in $BIN_DIR: kx, kratos, docker (shim only if no real docker)"
if [[ "$DRY" == "1" ]]; then
  echo "DRY: $BIN_DIR/kx -> bash $ROOT/scripts/kx.sh (KRATOS_RUNTIME=termux)"
  echo "DRY: $BIN_DIR/kratos -> bash $ROOT/scripts/kratos.sh (KRATOS_RUNTIME=termux)"
  echo "DRY: $BIN_DIR/docker -> bash $ROOT/scripts/termux/docker-shim.sh (only if docker absent/no Kratos shim)"
else
  mkdir -p "$BIN_DIR"
  cat > "$BIN_DIR/kx" <<EOF
#!$PREFIX/bin/bash
export KRATOS_RUNTIME="\${KRATOS_RUNTIME:-termux}"
export KRATOS_ROOT="$ROOT"
exec bash "$ROOT/scripts/kx.sh" "\$@"
EOF
  chmod +x "$BIN_DIR/kx"
  cat > "$BIN_DIR/kratos" <<EOF
#!$PREFIX/bin/bash
export KRATOS_RUNTIME="\${KRATOS_RUNTIME:-termux}"
export KRATOS_ROOT="$ROOT"
exec bash "$ROOT/scripts/kratos.sh" "\$@"
EOF
  chmod +x "$BIN_DIR/kratos"
  real_docker=""
  if command -v docker >/dev/null 2>&1; then real_docker="$(command -v docker)"; fi
  if [[ -e "$BIN_DIR/docker" ]] && ! grep -q KRATOS_TERMUX_SHIM "$BIN_DIR/docker" 2>/dev/null; then
    echo "WARN: $BIN_DIR/docker exists and is not the Kratos shim; leaving real docker alone" >&2
  elif [[ -n "$real_docker" && "$real_docker" != "$BIN_DIR/docker" ]]; then
    echo "WARN: real docker found at $real_docker; not install a shadowing shim" >&2
  else
    cat > "$BIN_DIR/docker" <<EOF
#!$PREFIX/bin/bash
# KRATOS_TERMUX_SHIM
export KRATOS_RUNTIME="\${KRATOS_RUNTIME:-termux}"
export KRATOS_ROOT="$ROOT"
exec bash "$ROOT/scripts/termux/docker-shim.sh" "\$@"
EOF
    chmod +x "$BIN_DIR/docker"
    say "installed docker compatibility shim (exec kratos-tools -> kx)"
  fi
fi

# ── 5. Harness wiring (project-local OpenCode + Freebuff) ─────────────────
if [[ "$DO_HARNESS" == "1" ]]; then
  step "project-local harness wiring: Freebuff skills/MCP + OpenCode plugin/agents + git hook"
  if [[ "$DRY" == "1" ]]; then
    echo "DRY: bash $ROOT/scripts/sync-playbooks.sh $ROOT freebuff  (skills -> .agents/skills, AGENTS.md block, .agents/mcp.json)"
    echo "DRY: bash $ROOT/scripts/install.sh --project  (OpenCode plugin/agents -> .opencode, npm deps if available)"
    echo "DRY: KRATOS_RUNTIME=termux bash $ROOT/scripts/kratos.sh hooks  (Termux-safe pre-commit shebang)"
    echo "DRY: verify: python3 scripts/check-freshness.py && python3 scripts/verify/runner.py --shell sh"
  else
    bash "$ROOT/scripts/sync-playbooks.sh" "$ROOT" freebuff || echo "WARN: sync-playbooks.sh failed" >&2
    if command -v npm >/dev/null 2>&1; then
      bash "$ROOT/scripts/install.sh" --project || echo "WARN: OpenCode project install reported a problem" >&2
    else
      bash "$ROOT/scripts/install.sh" --project 2>&1 | sed 's/^/  /' || true
      echo "WARN: npm not found - OpenCode plugin dependencies may need manual npm install in adapters/opencode" >&2
    fi
    KRATOS_RUNTIME=termux bash "$ROOT/scripts/kratos.sh" hooks || echo "WARN: hook install failed" >&2
    python3 "$ROOT/scripts/check-freshness.py" || echo "WARN: check-freshness reported stale artifacts" >&2
  fi
else
  step "skipping harness wiring (--no-harness)"
fi

# ── 6. State + next steps ──────────────────────────────────────────────────
if [[ "$DRY" != "1" ]]; then
  mkdir -p "$ROOT/.pentest/termux"
  python3 - "$ROOT/.pentest/termux/setup.json" "$BACKEND_PLANNED" "$PROFILE" <<'PY'
import datetime, json, sys
p, backend, profile = sys.argv[1:4]
with open(p, "w", encoding="utf-8", newline="\n") as fh:
    json.dump({"runtime": "termux", "enforcement": "wrapper-only", "backend": backend,
               "profile": profile, "installed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
              fh, indent=2)
    fh.write("\n")
PY
fi
echo
echo "Next:"
echo "  1. Termux runtime is wrapper-only: use an Android WireGuard VPN if you need tunneled egress; kx cannot attest it."
echo "  2. Run the on-device selftest: bash scripts/termux-selftest.sh"
echo "  3. Start OpenCode/Freebuff in this repo (or from the project-local .opencode config) and use /pentest-scan or kratos commands."
echo "  4. If the repo moves, rerun setup so \$PREFIX/bin wrappers point at the new path."
exit 0
