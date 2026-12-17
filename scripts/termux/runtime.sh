#!/usr/bin/env bash
# Kratos Termux runtime backend helper (sourceable or invoked as a CLI).
#
# Runtime profiles:
#   docker  (default) - the fail-closed WireGuard gateway + kratos-tools sandbox
#   termux            - wrapper-only execution in a rooted NetHunter chroot (preferred)
#                       or a proot-distro Kali rootfs (non-root fallback)
#
# Termux mode has NO nftables allowlist, NO Docker isolation and NO verified egress
# gateway. kx still validates scope/guard/ledger/pacing, and the docker compatibility
# shim routes `docker exec kratos-tools ...` back through kx so playbook commands stay
# validated. Treat Termux as degraded/wrapper-only, never as the Docker security model.
#
# Environment:
#   KRATOS_RUNTIME=termux             runtime selected (or pentest.json .runtime)
#   KRATOS_TERMUX_BACKEND=auto|nethunter|proot
#   KRATOS_NETHUNTER_ROOT=<dir>       override chroot path (default /data/local/nhsystem/kali-arm64 ...)
#   KRATOS_PROOT_DISTRO=kali          proot-distro distro name
#   KRATOS_PROOT_DISTRO_BIN=proot-distro
#   KRATOS_SU_MODE=auto|dash-c|zero-sh   how to invoke su on rooted Android (default dash-c: su -c)
#   KRATOS_TERMUX_QUIET=1             suppress the per-command wrapper-only warning

termux_rt_root() {
  printf '%s\n' "${ROOT:-${KRATOS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}}"
}

termux_is_termux() {
  [[ -n "${TERMUX_VERSION:-}" || "${PREFIX:-}" == *com.termux* || -d /data/data/com.termux/files/usr ]]
}

termux_runtime_selected() { # env KRATOS_RUNTIME or pentest.json .runtime == termux
  local rt="${KRATOS_RUNTIME:-}" cfg
  cfg="$(termux_rt_root)/pentest.json"
  if [[ -z "$rt" && -f "$cfg" ]]; then
    if command -v jq >/dev/null 2>&1; then
      rt="$(jq -r '.runtime // empty' "$cfg" 2>/dev/null || true)"
    else
      rt="$(sed -n 's/.*"runtime"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$cfg" 2>/dev/null | head -1)"
    fi
  fi
  [[ "$rt" == "termux" ]]
}

termux_sq() { # shell single-quote a path for an outer root shell
  local s=${1//\'/\'\\\'\'}
  printf "'%s'" "$s"
}

termux_nethunter_root() {
  if [[ -n "${KRATOS_NETHUNTER_ROOT:-}" ]]; then
    if [[ -d "$KRATOS_NETHUNTER_ROOT" ]]; then
      printf '%s\n' "$KRATOS_NETHUNTER_ROOT"
      return 0
    fi
    return 1
  fi
  local d cmd path cand
  # An installed NetHunter terminal wrapper (nh/nethunter) may carry the chroot path.
  for cmd in nethunter nh; do
    path="$(command -v "$cmd" 2>/dev/null || true)"
    if [[ -n "$path" && -f "$path" ]]; then
      cand="$(grep -a -oE '/data/local/nhsystem/[A-Za-z0-9._-]+' "$path" 2>/dev/null | head -1)"
      if [[ -n "$cand" && -d "$cand" && ( -x "$cand/bin/bash" || -x "$cand/usr/bin/bash" ) ]]; then
        printf '%s\n' "$cand"
        return 0
      fi
    fi
  done
  for d in /data/local/nhsystem/kali-arm64 /data/local/nhsystem/kali-armhf /data/local/nhsystem/kali; do
    if [[ -d "$d" && ( -x "$d/bin/bash" || -x "$d/usr/bin/bash" ) ]]; then
      printf '%s\n' "$d"
      return 0
    fi
  done
  return 1
}

termux_nethunter_shell() { # shell path INSIDE the chroot
  local root="$1"
  if [[ -x "$root/bin/bash" ]]; then printf '/bin/bash\n'; return 0; fi
  if [[ -x "$root/usr/bin/bash" ]]; then printf '/usr/bin/bash\n'; return 0; fi
  if [[ -x "$root/bin/sh" ]]; then printf '/bin/sh\n'; return 0; fi
  return 1
}

termux_root_available() {
  [[ "$(id -u)" == "0" ]] || command -v su >/dev/null 2>&1
}

termux_nethunter_available() {
  local root shell
  root="$(termux_nethunter_root 2>/dev/null)" || return 1
  shell="$(termux_nethunter_shell "$root" 2>/dev/null)" || return 1
  termux_root_available || return 1
  return 0
}

termux_proot_bin() { printf '%s\n' "${KRATOS_PROOT_DISTRO_BIN:-proot-distro}"; }

termux_proot_available() {
  local bin
  bin="$(termux_proot_bin)"
  if [[ -x "$bin" ]]; then return 0; fi
  command -v "$bin" >/dev/null 2>&1
}

termux_backend_detect() {
  local want="${KRATOS_TERMUX_BACKEND:-auto}"
  case "$want" in
    auto)
      if termux_nethunter_available; then echo nethunter; return 0; fi
      if termux_proot_available; then echo proot; return 0; fi
      echo none
      return 1
      ;;
    nethunter)
      if termux_nethunter_available; then echo nethunter; return 0; fi
      echo none
      return 1
      ;;
    proot)
      if termux_proot_available; then echo proot; return 0; fi
      echo none
      return 1
      ;;
    *)
      echo "ERROR: unknown KRATOS_TERMUX_BACKEND='$want' (use auto|nethunter|proot)" >&2
      echo none
      return 2
      ;;
  esac
}

termux_su_exec() { # run one outer shell script as root (cached su grant on Magisk)
  local script="$1"
  if [[ "$(id -u)" == "0" ]]; then
    bash -c "$script"
    return $?
  fi
  case "${KRATOS_SU_MODE:-auto}" in
    zero-sh|su0) su 0 sh -c "$script" ;;
    dash-c|auto) su -c "$script" ;;
    *) echo "ERROR: bad KRATOS_SU_MODE='${KRATOS_SU_MODE}' (use auto|dash-c|zero-sh)" >&2; return 1 ;;
  esac
}

# Execute a command script inside the selected backend. `slug` may be "-" for
# maintenance/setup commands (repository bind mounted at /kratos, no workspace bind).
# For a real engagement: /engagements -> .pentest/engagement and /workspace -> the
# engagement directory (per execution bind, no shared mutable symlink race).
termux_run_script() {
  local slug="$1" script="$2" root backend
  root="$(termux_rt_root)"
  backend="$(termux_backend_detect)" || {
    echo "REFUSED: Termux runtime backend unavailable." >&2
    echo "  run: bash scripts/termux/setup.sh   (installs proot-distro Kali fallback)" >&2
    echo "  or set KRATOS_NETHUNTER_ROOT / KRATOS_PROOT_DISTRO_BIN" >&2
    return 97
  }
  if [[ "$backend" == "proot" ]]; then
    local bin distro args=() inner_b64
    bin="$(termux_proot_bin)"
    distro="${KRATOS_PROOT_DISTRO:-kali}"
    # proot-distro syntax: login [OPTIONS] CONTAINER -- COMMAND. Pass the command
    # base64-encoded so proot-distro's login-shell wrapper cannot re-evaluate user text.
    inner_b64="$(printf '%s' "$script" | base64 | tr -d '\r\n')"
    args=(login -b "$root:/kratos")
    if [[ -n "$slug" && "$slug" != "-" ]]; then
      local engbase="$root/.pentest/engagement"
      args+=(-b "$engbase:/engagements" -b "$engbase/$slug:/workspace")
    fi
    args+=("$distro" -- /bin/bash -lc "printf %s '$inner_b64' | base64 -d | /bin/bash -s")
    "$bin" "${args[@]}"
    return $?
  fi
  # Rooted NetHunter chroot: build an outer root script with no user content except
  # base64-encoded inner script; bind mounts are set up/removed per execution.
  local nhroot nhshell inner_b64 out script_quoted
  nhroot="$(termux_nethunter_root)" || { echo "REFUSED: no NetHunter rootfs found." >&2; return 97; }
  nhshell="$(termux_nethunter_shell "$nhroot")" || { echo "REFUSED: no shell in NetHunter rootfs '$nhroot'." >&2; return 97; }
  inner_b64="$(printf '%s' "$script" | base64 | tr -d '\r\n')"
  local q_nh q_engbase q_engdir q_root q_uid q_gid
  q_nh="$(termux_sq "$nhroot")"
  q_engbase="$(termux_sq "$root/.pentest/engagement")"
  q_engdir="$(termux_sq "$root/.pentest/engagement/$slug")"
  q_root="$(termux_sq "$root")"
  q_uid="$(id -u)"
  q_gid="$(id -g)"
  # Everything below is trusted literal paths/base64; the user command is decoded
  # into a temp file inside the chroot and executed once as a script (no double eval).
  out="set -u
r=$q_nh
mkdir -p \"\$r/kratos\" \"\$r/tmp\" || { echo 'termux runtime: cannot create mount points in NetHunter rootfs' >&2; exit 97; }
umount \"\$r/kratos\" 2>/dev/null || true
mount --bind $q_root \"\$r/kratos\" || { echo 'termux runtime: bind mount of /kratos failed (SELinux or mount permission?)' >&2; exit 97; }"
  if [[ -n "$slug" && "$slug" != "-" ]]; then
    out+="
mkdir -p \"\$r/engagements\" \"\$r/workspace\" || exit 97
umount \"\$r/engagements\" 2>/dev/null || true
umount \"\$r/workspace\" 2>/dev/null || true
mount --bind $q_engbase \"\$r/engagements\" || { echo 'termux runtime: bind mount of /engagements failed' >&2; umount \"\$r/kratos\" 2>/dev/null || true; exit 97; }
mount --bind $q_engdir \"\$r/workspace\" || { echo 'termux runtime: bind mount of /workspace failed' >&2; umount \"\$r/engagements\" 2>/dev/null || true; umount \"\$r/kratos\" 2>/dev/null || true; exit 97; }"
  fi
  out+="
tmp=\"/tmp/.kratos-cmd-\$\$\"
printf '%s' '$inner_b64' | base64 -d > \"\$r\$tmp\" || { echo 'termux runtime: cannot write command script' >&2; exit 97; }
chroot \"\$r\" $nhshell \"\$tmp\"
rc=\$?
rm -f \"\$r\$tmp\""
  if [[ -n "$slug" && "$slug" != "-" ]]; then
    out+="
chown -R $q_uid:$q_gid $q_engdir 2>/dev/null || true
umount \"\$r/workspace\" 2>/dev/null || true
umount \"\$r/engagements\" 2>/dev/null || true"
  fi
  out+="
umount \"\$r/kratos\" 2>/dev/null || true
exit \$rc"
  termux_su_exec "$out"
}

termux_run_exec() { # <slug> <shell-script>
  termux_run_script "$1" "$2"
}

termux_status() {
  local backend nhroot prootbin distro
  echo "runtime: termux (wrapper-only enforcement)"
  echo "warning: no Docker isolation, no nftables scope allowlist, no verified fail-closed WireGuard gateway; Android VPN is unmanaged"
  if termux_is_termux; then echo "termux: detected (${TERMUX_VERSION:-PREFIX=${PREFIX:-?}})"; else echo "termux: NOT detected on this host"; fi
  if nhroot="$(termux_nethunter_root 2>/dev/null)"; then
    echo "nethunter rootfs: $nhroot (shell: $(termux_nethunter_shell "$nhroot" 2>/dev/null || echo none))"
  else
    echo "nethunter rootfs: not found (set KRATOS_NETHUNTER_ROOT to override)"
  fi
  if termux_root_available; then echo "root/su: available ($(id -u))"; else echo "root/su: unavailable (non-root; proot fallback)"; fi
  prootbin="$(termux_proot_bin)"; distro="${KRATOS_PROOT_DISTRO:-kali}"
  if termux_proot_available; then echo "proot-distro: $prootbin (distro: $distro)"; else echo "proot-distro: missing"; fi
  backend="$(termux_backend_detect 2>/dev/null || echo none)"
  echo "selected backend: $backend"
  echo "playbooks: $(find "$(termux_rt_root)/playbooks" -name SKILL.md 2>/dev/null | wc -l | tr -d ' ')"
  return 0
}

termux_doctor() {
  local rc=0 backend probe
  termux_status
  echo "--- termux runtime checks"
  if termux_is_termux; then echo "PASS  Termux host detected"; else echo "WARN  not running in Termux (helper can still be tested with mocked binaries)"; fi
  backend="$(termux_backend_detect 2>/dev/null || echo none)"
  if [[ "$backend" == "none" ]]; then
    echo "FAIL  no backend available (need rooted NetHunter chroot or proot-distro)"
    return 1
  fi
  echo "PASS  backend: $backend"
  probe="$(termux_run_script - "echo TERMUX_RUNTIME_OK; id; python3 --version 2>/dev/null || true" 2>&1)"
  if [[ "$probe" == *TERMUX_RUNTIME_OK* ]]; then
    echo "PASS  backend executes commands"
  else
    echo "FAIL  backend execution failed: ${probe//$'\n'/ }"
    rc=1
  fi
  for p in kx kratos; do
    if [[ -x "${PREFIX:-}/bin/$p" ]]; then echo "PASS  wrapper installed: ${PREFIX:-}/bin/$p"; else echo "WARN  wrapper missing: ${PREFIX:-}/bin/$p (run setup)"; fi
  done
  if [[ -x "${PREFIX:-}/bin/docker" ]] && grep -q KRATOS_TERMUX_SHIM "${PREFIX:-}/bin/docker" 2>/dev/null; then
    echo "PASS  docker compatibility shim present (routes exec -> kx)"
  else
    echo "WARN  docker compatibility shim not installed (playbook docker exec lines will not run)"
  fi
  if [[ -f "$(termux_rt_root)/.pentest/termux/tool-matrix.tsv" ]]; then
    echo "INFO  tool matrix: $(termux_rt_root)/.pentest/termux/tool-matrix.tsv"
  else
    echo "WARN  tool matrix not generated yet (run setup)"
  fi
  return $rc
}

# CLI when executed directly (not sourced)
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  case "${1:-status}" in
    backend)      termux_backend_detect ;;
    status)       termux_status ;;
    diagnose|doctor) termux_doctor ;;
    setup-script)
      [[ -f "${2:-}" ]] || { echo "usage: runtime.sh setup-script <repo-script>" >&2; exit 1; }
      termux_run_script - "$(cat "$2")"
      ;;
    exec)
      [[ -n "${2:-}" && -n "${3:-}" ]] || { echo "usage: runtime.sh exec <slug> <command>" >&2; exit 1; }
      termux_run_exec "$2" "cd /workspace && $3"
      ;;
    *)
      echo "usage: runtime.sh backend|status|diagnose|setup-script <file>|exec <slug> <cmd>" >&2
      exit 1
      ;;
  esac
fi
