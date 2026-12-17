# Kratos on Termux (Android) — wrapper-only runtime

Kratos can run from Termux with OpenCode and Freebuff using a Kali userspace backend instead
of Docker. This is a deliberately degraded **wrapper-only** profile:

- **No Docker isolation, no nftables scope allowlist, and no verified fail-closed WireGuard
  gateway.** `kx` still validates scope, approval drift, guard policy, pacing, budgets, pause/
  window, handoff and ledger accounting, but the guard files live under the same Termux user
  (the agent can read/write them) and egress is unmanaged (Android WireGuard VPN only; `kx`
  cannot attest the tunnel or DNS leak protection).
- Only use Termux mode for labs or authorized work where the client accepts wrapper-only
  enforcement. Keep Docker for the strict fail-closed posture. `kx` prints a warning and the
  ledger records `runtime:"termux","enforcement":"wrapper-only"` on every exec row.

## Prerequisites (Termux)

- Termux from F-Droid/GitHub (Play Store builds are outdated), with `pkg` working
- OpenCode and/or Freebuff installed in Termux (for harness wiring)
- Node/npm if you want OpenCode plugin dependencies installed (`adapters/opencode`); without
  npm the plugin files are still copied but you must `npm install` later
- Rooted devices: an **existing** NetHunter chroot (this setup never installs NetHunter or
  flashes a kernel). Non-root devices: free space and network for a `proot-distro` Kali rootfs.

## Setup

Run from the repository root in Termux:

```bash
bash scripts/termux/setup.sh            # core tools + wrappers + OpenCode/Freebuff (project-local)
bash scripts/termux/setup.sh --full     # also attempt full-profile tools (metasploit/sliver/...)
bash scripts/termux/setup.sh --dry-run  # preview without changing the device
bash scripts/termux/setup.sh --no-tools # wrappers/harness only
```

What it does:

1. Installs Termux packages (`bash`, `coreutils`, `findutils`, `grep`, `sed`, `gawk`, `tar`, `curl`,
   `jq`, `openssl`, `git`, `python`, `python-pip`, `proot-distro`, `termux-tools`, `util-linux`,
   `procps`).
2. Backend selection:
   - **Rooted NetHunter** (preferred): detects `nh`/`nethunter` / `/data/local/nhsystem/kali-arm64`,
     `/data/local/nhsystem/kali-armhf`, `/data/local/nhsystem/kali`, or `KRATOS_NETHUNTER_ROOT`.
     Commands run via `su` into the chroot with per-exec bind mounts (`/kratos`, `/engagements`,
     `/workspace`), base64 script transport (no double eval), and ownership restored to the
     Termux uid/gid afterwards.
   - **Non-root fallback**: installs `proot-distro` Kali (ARM64) and runs via
     `proot-distro login kali -b … -- /bin/bash -lc …` (requires a proot-distro with `--bind`).
3. Tool bootstrap inside the backend using `docker/install-tools.py --best-effort` (core first;
   `--full` opt-in). When raw sockets are unavailable (proot/non-root), installs an
   unprivileged `nmap` wrapper (`/usr/local/bin/nmap` → `--unprivileged`); override with
   `KRATOS_NMAP_ALLOW_PRIVILEGED=1`. A tool matrix is written to
   `.pentest/termux/tool-matrix.tsv` (`ok`/`missing` per tool).
4. Writes `runtime: "termux"` into `pentest.json` (persisted opt-in so MCP/plugin children pick
   it up too) and installs `$PREFIX/bin/kx`, `$PREFIX/bin/kratos`, and `$PREFIX/bin/docker`
   (shim **only if** no real Docker exists and no non-shim file is there).
5. Harness wiring is project-local by default:
   - Freebuff: `bash scripts/sync-playbooks.sh . freebuff` → `.agents/skills`, managed
     `AGENTS.md` block, POSIX `.agents/mcp.json` (uses `python` or `python3`)
   - OpenCode: `bash scripts/install.sh --project` → `.opencode/` (gitignored)
   - `bash scripts/kratos.sh hooks` installs the pre-commit secret guard with the Termux
     `$PREFIX/bin/bash` shebang (no `/bin/sh` on Android).

Rerun setup if the repository moves (the `$PREFIX/bin` wrappers contain its absolute path).

## Runtime selection and environment

`pentest.json` `"runtime": "docker"` (default) or `"termux"`; `KRATOS_RUNTIME` overrides.
Termux wrappers default `KRATOS_RUNTIME=termux`.

| Variable | Purpose |
|---|---|
| `KRATOS_TERMUX_BACKEND=auto\|nethunter\|proot` | Force backend (default auto: NetHunter then proot) |
| `KRATOS_NETHUNTER_ROOT=<dir>` | Override NetHunter chroot path |
| `KRATOS_SU_MODE=auto\|dash-c\|zero-sh` | Root invocation style (`su -c …` default; try `zero-sh` for `su 0 sh -c …`) |
| `KRATOS_PROOT_DISTRO=kali` | proot-distro distro name |
| `KRATOS_PROOT_DISTRO_BIN=proot-distro` | Override proot-distro binary |
| `KRATOS_TERMUX_QUIET=1` | Suppress per-command wrapper-only warning |
| `KRATOS_NMAP_ALLOW_PRIVILEGED=1` | Skip the unprivileged nmap wrapper |
| `KRATOS_ADB_ALLOW_UNSCOPED_SERIAL=1` | Permit a local `adb -s emulator-*` serial (lab only; default refuses unscoped serials) |

## Playbook commands and the docker compatibility shim

All 79 playbooks use host-level lines like:

```bash
docker exec kratos-tools bash -lc '<command>'
```

In Termux, `$PREFIX/bin/docker` (the shim) accepts only that shape (and `-c`) and routes the
inner command through `kx` — **it does not execute the backend directly**, so scope/guard/
ledger/pacing apply even for direct playbook lines. Interactive `docker exec -it kratos-tools
bash`, `docker info`, `compose`, `image`, etc. fail with an explanatory error. `docker info`
returning non-zero makes the shared verification runner mark Docker-dependent checks `SKIP`.
Use `kx '<command>'` directly as usual.

## Scope semantics in Termux mode

- Every target token (including private IPs and `localhost`/`127.0.0.1`) must be in the
  approved `scope.txt`; the Docker-only implicit bypass for private/localhost IPs is disabled
  because there is no nftables allowlist behind the wrapper.
- `service:` entries remain reachable but are not targets.
- `adb`: `adb connect <host:port>` is target-checked. `adb -s <serial>` must contain an
  in-scope `host:port` (or a scoped host); bare serials like `emulator-5554` are refused in
  wrapper-only mode unless `KRATOS_ADB_ALLOW_UNSCOPED_SERIAL=1` is set for a local lab emulator.
  Connecting through `adb-lab.sh` keeps the serial as the scoped `host:port`.

## Android lab dynamic checks (network adb only)

USB/OTG passthrough depends on a rooted kernel and is not managed. For a lab emulator/device
reachable over the network (its address must be in `scope.txt`):

```bash
KRATOS_ENGAGEMENT=<slug> bash scripts/termux/adb-lab.sh connect 192.0.2.10:5555
KRATOS_ENGAGEMENT=<slug> bash scripts/termux/adb-lab.sh devices
KRATOS_ENGAGEMENT=<slug> bash scripts/termux/adb-lab.sh disconnect 192.0.2.10:5555
# add --dry-run to validate scope without touching adb
```

Then run `mobile-android` phases, using `kx 'adb -s 192.0.2.10:5555 shell …'` so every command
stays validated and ledgered. Use engagement-owned emulators/test accounts/marker data only;
never a customer device or real user data.

## Commands that behave differently

- `kx` / `kratos`: run via `$PREFIX/bin` wrappers; `bash scripts/kx.sh` also works.
- `kratos status`: Termux status (backend, rootfs/proot, freshness, OpenCode/Freebuff wiring).
- `kratos doctor`: runtime backend/execute probe; `kratos shell` and `kratos logs` are refused
  in Termux mode (interactive shell would bypass wrapper-only scope validation).
- `kratos up|down|full|core|build`: Docker-only; print a Termux message and exit 1. Use
  `bash scripts/termux/setup.sh` / `--full`.
- `scripts/egress-check.sh`: reports `EGRESS UNMANAGED` and exits 2 (no gateway attestation).
- Python-backed commands (`scope`, `engagement`, `state`, `coverage`, `report`, `plan`,
  `findings`, `archive`, `handover`, `operator`, `retest`, `bench`, `intel`, `duplicates`,
  `export`, `impact`, `guard`, `pause`/`unpause`, `termux`) work on Termux host Python.
- `python scripts/verify/runner.py --shell sh` runs the shared list; Docker-dependent checks
  SKIP (never use `--strict` on Termux). Use `bash scripts/verify.sh` only if you have a
  working bash; the Termux wrapper commands above avoid missing `/usr/bin/env`.

## Selftest

```bash
bash scripts/termux-selftest.sh              # includes the shared verification suite
bash scripts/termux-selftest.sh --no-verify  # quick backend/wrapper/shim/MCP checks
```

It creates an isolated fixture engagement and cleans it up. It checks backend selection,
`kx` dry-run scope enforcement (including strict private IPs and adb serial rules), a benign
backend execution, `/workspace` binding, ledger `runtime/enforcement`, the docker shim
mapping/refusals, `adb-lab.sh` dry-run scope checks, MCP initialize, wrappers, OpenCode/Freebuff
wiring and the tool matrix.

## Known limits (surface them honestly)

- **Isolation/authorisation:** same Termux UID owns `.pentest/guard`; wrapper-only scope/guard
  is a policy check, not a network boundary. Android VPN is unmanaged; `kx` cannot verify
  tunnel health, DNS leak protection or fail-closed egress.
- **Rooted NetHunter:** bind-mounts into the chroot can be blocked by SELinux/kernel; `su`
  invocation style varies (`su -c` vs `su 0 sh -c`); root execution can change file ownership
  (setup restores engagement ownership after each command). The selftest/doctor report failures.
- **Non-root proot:** no raw sockets/CAP_NET_RAW (unprivileged nmap wrapper; `masscan`,
  tcpdump, raw `responder`/`mitm6`, OS detection and some UDP scans remain unavailable);
  `proot-distro` must support `login --bind`; root-only NetHunter features (Wi-Fi monitor/
  injection, HID, USB OTG) are unavailable. `adb` USB is unavailable; use network adb.
- **Tooling:** `hashcat` may lack OpenCL/GPU (use CPU-friendly `john` where possible);
  Playwright/Chromium, `mitmproxy` browser/proxy capture, Metasploit/Sliver and heavy Go or
  GitHub binaries may be missing or partially working on ARM/proot — check
  `.pentest/termux/tool-matrix.tsv` and treat browser/proxy capture as unavailable unless the
  selftest/your test proves it. Wireless/OT playbooks keep their own limitations (operator
  radio, vendor/serial OT gear).
- **Storage/time:** Kali rootfs + full tool install can consume significant storage and time;
  `--full` is opt-in and install failures are best-effort (matrix marks missing tools).
- **Re-verification:** run `bash scripts/termux-selftest.sh` after Termux/Kali updates and
  paste the output so any device-specific breakage can be fixed.
