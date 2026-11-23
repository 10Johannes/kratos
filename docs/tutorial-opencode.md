# Kratos on OpenCode — Tutorial

Hands-on guide: install the plugin, start an engagement, run recon and a
proof-first test, and generate the report. Reference documentation lives in
`docs/usage.md` as it lands; this is the walkthrough.

---

## 1. Prerequisites

- Docker Desktop running (Windows) or Docker (Linux) with the M2 images built:
  `kratos-tools:core-v1` + `kratos-vpn-gateway:v1` (`scripts/build-image.ps1`)
- A WireGuard config at `docker/secrets/wg0.conf` (ProtonVPN dedicated IP or
  your own endpoint). Validate it with `scripts/check-wg-conf.ps1`
- OpenCode V2 with the `@opencode/plugin` runtime (the plugin pins 2.2.6)
- `pentest.json` at the toolkit root (created by the installer from the example)

## 2. Install

Fast path — from the toolkit root:

```powershell
.\kratos.ps1
```

That single command does everything in this section and the next (Docker startup, image build on first run, config, stack, plugin install, health check). The steps below are documented for transparency and manual control.

### Manual install

```powershell
.\scripts\install.ps1            # global (~\.config\opencode)
.\scripts\install.ps1 -Project   # project (<toolkit>\.opencode)
```

The installer:

- copies the three agents (`pentest`, `pentest-recon`, `pentest-web`) with the
  toolkit path substituted
- registers `<toolkit>/adapters/opencode` in `opencode.json` → `plugins`
  (backs up the file first; if your config is JSONC with comments it will stop
  and print the one line to add manually)
- creates `pentest.json` from the example if missing

The plugin registers **every playbook as a skill at load time** — there is no
playbook copy/sync step for OpenCode. Edit a playbook, reload OpenCode, done.

## 3. Start the sandbox and verify egress

```powershell
docker compose -f docker/compose.egress.yml up -d
.\scripts\egress-check.ps1
```

Expected: `EGRESS HEALTHY` with the tunnel's exit IP. If you see
`EGRESS UNHEALTHY`, the gateway is down, the config is wrong, or the VPN
subscription/account changed — fix that before testing. `kx` refuses to run
target-touching commands (exit 3) while the tunnel is unhealthy.

## 4. What you get in OpenCode

**Tools** (`pentest_*` namespace):

| Tool | Use |
|---|---|
| `pentest_docker_init` | start the compose stack |
| `pentest_exec` | run a command in the sandbox via `kx` (scope + egress enforced) |
| `pentest_exec_async` | long scans (masscan, amass, full nuclei) → returns a job log |
| `pentest_job` | list/tail those job logs |
| `pentest_scope` | show / add / check scope entries |
| `pentest_egress` | run the egress health check |
| `pentest_report` | assemble the Markdown report |

**Commands:** `/pentest-scan`, `/pentest-recon`, `/pentest-report`

**Agents:** `pentest` (primary), `pentest-recon`, `pentest-web` (subagents)

**Skills:** the full playbook library, auto-triggered by description (16 today; 56 planned by M6 — e.g. asking for "sql injection testing" loads `vuln-sqli`).

## 5. First engagement walkthrough

### Step 1 — Declare scope

Ask:

> Start a new engagement for `app.example.com` and the CIDR `203.0.113.0/24`.
> Exclude `mail.example.com`. Intensity balanced.

The agent runs `engagement-start`, creating:

```
.pentest/engagement/app-example-com/
├── metadata.json      # engagement_id (e.g. ENG-20261108-7K2Q), scope, intensity
├── scope.txt          # host:app.example.com · cidr:203.0.113.0/24 · !host:mail.example.com
├── findings.md
├── evidence/
├── logs/
└── report/
```

Verify with `pentest_scope { action: "show" }`.

### Step 2 — Verify egress

`pentest_egress` → expect healthy + the tunnel exit IP recorded as the baseline.

### Step 3 — Recon

> Run recon for the current engagement.

The agent reads `recon-domain` → `recon-web` and executes through
`pentest_exec`. Artifacts land in `/workspace/logs/recon-*/` inside the
sandbox, i.e. `.pentest/engagement/<slug>/logs/recon-*/` on the host. Expect:
`subdomains.txt`, `live.txt` (tech + CDN flags), `wafw00f.json`, `cdncheck.txt`,
`js-inventory.txt`.

### Step 4 — A proof-first test

> Test the login parameters for SQL injection, prove it with a marker.

The agent loads `vuln-sqli`, probes manually, confirms with
`sqlmap --batch --banner` (names first; `--dump` only if the finding requires
it and the target is in scope), and saves:

```
evidence/vuln-sqli-login-password/
├── request.txt
├── response.txt
├── sqlmap.log
└── README.md          # exact commands + interpretation
```

…plus a `findings.md` entry with CVSS and the marker/banner output.

For RCE-class findings the marker is `pwned-<engagement_id>` — proof of
execution, nothing more. Escalation (shells, dumps, C2) requires you to say so
explicitly in chat and routes to the gated playbook.

### Step 5 — Report

`/pentest-report` → the agent calls `pentest_report`, which writes
`.pentest/engagement/<slug>/report/report-<timestamp>.md` with engagement
metadata, the findings log, and the evidence index.

## 6. Useful prompts

```
Show the current scope.
Add 198.51.100.7 to scope.
Check whether 198.51.100.7 is in scope.
Run recon, then test the API endpoints from the JS inventory for IDOR.
Re-run the egress check — scans are failing.
Start the sandbox stack.
Tail the last 80 lines of the newest job log.
Summarize findings.md by severity.
```

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `EGRESS DOWN: kratos-vpn-gateway is not running` | `docker compose -f docker/compose.egress.yml up -d` |
| `EGRESS UNHEALTHY: no recent WireGuard handshake` | expired subscription, revoked key, changed account, or blocked endpoint — run `scripts/egress-check.ps1`, rotate `wg0.conf` if needed |
| `BLOCKED by scope enforcement` | the command's URL/IP isn't in `scope.txt`; add it or fix the target |
| `No single engagement found` | run `engagement-start` first, or set `KRATOS_ENGAGEMENT=<slug>` when several engagements exist |
| Tools "not found" inside the sandbox | the image build didn't finish or used an older tag — rebuild with `scripts/build-image.ps1` |
| Skills don't trigger | ask with the playbook's trigger words, or invoke explicitly by describing the phase ("run recon-domain") |
| OpenCode config has comments (JSONC) | installer backs up and prints the `plugins` line to add manually |
