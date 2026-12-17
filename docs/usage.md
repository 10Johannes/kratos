# Kratos — Usage Reference

Day-to-day reference for the toolkit. For hands-on walkthroughs see the
per-harness tutorials; for the plan and milestone status see the tracker.

---

## 1. One-liner

```powershell
.\kratos.ps1            # setup + build (first run) + start + health check + plugin install
```

Linux/macOS: `./kratos`.

Re-runs are idempotent. First run builds the Kali sandbox (long) and starts the
fail-closed WireGuard gateway.

## 2. CLI

| Command | Purpose |
|---|---|
| `.\kratos.ps1` / `up` | start the stack (builds if missing) and verify |
| `.\kratos.ps1 full` | build (if needed) + switch to the **full profile** (Sliver, Metasploit, SET, evilginx3, gophish, Ghidra/ghidriff) |
| `.\kratos.ps1 core` | switch back to the core profile |
| `.\kratos.ps1 down` | stop the stack |
| `.\kratos.ps1 status` | docker · images · containers · egress conf · playbooks · plugin · engagements |
| `.\kratos.ps1 doctor` | full environment check |
| `.\kratos.ps1 build [-Profile full]` | build images |
| `.\kratos.ps1 install` | register the OpenCode plugin + agents |
| `.\kratos.ps1 engagement <host-or-cidr>` | scaffold an engagement directory **and approve its scope** |
| `.\kratos.ps1 scope approve --note "why"` | approve `scope.txt`; the enforced copy lands in `.pentest/guard/` |
| `.\kratos.ps1 scope add host:api.example.com` | add an entry and re-approve in one step |
| `.\kratos.ps1 scope show` | approved entries, who/when, and whether `scope.txt` has drifted |
| `.\kratos.ps1 impact grant --profile elevated --ref "RoE s4.2" --until <ISO>` | record a client's authorisation for heavier impact (time-boxed, revocable) |
| `.\kratos.ps1 impact show` / `impact revoke` | current impact envelope, or end it now |
| `.\kratos.ps1 operator ask --reason captcha\|mfa --target <url>` | expiring CAPTCHA/2FA handoff; while pending `kx` exits 10 until `operator complete <id>` or expiry |
| `.\kratos.ps1 guard add --decision deny --type argv_prefix --value "sqlmap --dump" --reason "RoE"` | engagement policy rule (allow / ask / deny) |
| `.\kratos.ps1 guard list` / `guard remove --id r1` | show or drop policy rules |
| `.\kratos.ps1 guard turbo on` / `off` | auto-accept destructive-but-reversible commands (never irreversible) |
| `.\kratos.ps1 guard target-gate off` / `on` | toggle the wrapper's declared-target pre-check (recorded in the ledger) |
| `.\kratos.ps1 findings lint` | validate findings.json (CVSS vs vector, evidence paths, playbook tags, artifact gate) |
| `.\kratos.ps1 findings export --format sarif\|json\|csv [--fail-on high]` | write `report/findings.<ext>`; `--fail-on` exits 2 when a finding meets the threshold |
| `.\kratos.ps1 findings manifest` | hash `evidence/` into `evidence/MANIFEST.json`; state build sets `verified` |
| `.\kratos.ps1 archive <slug> --encrypt` | encrypted engagement archive (operator key / `--age` / `--gpg`); removes plaintext tar + writes sha256 manifest |
| `.\kratos.ps1 handover <slug>` | client handover bundle (report, findings, manifest referencing the encrypted archive) |
| `python scripts/kratos-retest.py record --finding F-01 --verdict fixed --patched-build v1.2.3` | patched-build retest verdict (original evidence untouched) |
| `.\kratos.ps1 shell` | shell inside `kratos-tools` |
| `.\kratos.ps1 logs [gateway|tools]` | container logs |

Flags: `-SkipBuild`, `-NoInstall`, `-RequireEgress`, `-Profile core|full`.

## 3. Configuration (`pentest.json`)

```jsonc
{
  "image_profile": "core",
  "scope_enforcement": "strict",      // strict | off  (off needs KRATOS_LAB_MODE=1)
  "intensity": "balanced",            // stealth | balanced | aggressive
  "aggression_guard": { "enabled": true, "max_rate": null },
  "budgets": {
    "max_commands": 0,                // kx refuses (exit 6) past this many ledgered execs
    "max_mcp_calls": 0                // MCP server refuses past this many tool calls per session
  },
  "destructive": {
    "irreversible_requires_auth_ref": true   // exit 7 for wipe/drop/reformat without KRATOS_AUTH_REF
  },
  "egress": {
    "enforce": true,
    "profile": "wireguard",           // wireguard | protonvpn | proxychains | direct
    "conf": "docker/secrets/wg0.conf",
    "expected_ip": null               // optional: alert on egress IP change
  }
}
```

`aggression_guard` injects/clamps rate and concurrency flags (ffuf, feroxbuster,
nuclei, masscan, hydra) per intensity, so one command cannot exceed the agreed
traffic profile.

`budgets` are **turn** budgets, not token budgets: `0` means unlimited, and neither layer can see
model token usage. `max_commands` is counted from the engagement ledger, so it covers every wrapper
(`kx.ps1`, `kx.sh`, MCP `kratos_exec`); `max_mcp_calls` is per MCP server process, i.e. per session.
A dry run executes nothing and spends nothing, so it is still allowed at the ceiling.

## 4. Engagements & artifacts

```
.pentest/engagement/<slug>/
├── metadata.json      # engagement_id, scope, intensity, egress IP
├── scope.txt          # host:/ip:/cidr: entries, !exclusions
├── findings.md        # running findings log
├── evidence/          # per-finding request/response + tool logs + README
├── logs/              # raw tool output per playbook; logs/jobs/ for async
└── report/            # generated Markdown reports
```

Inside the sandbox the engagement is mounted at `/workspace`
(`/engagements/<slug>` under the hood).

## 5. Execution entry point (`kx`)

All target-touching commands go through the wrapper:

```powershell
.\scripts\kx.ps1 'nmap -Pn -sV in-scope-host'
```

It: validates targets against `scope.txt` (strict mode), applies the SOCKS
adaptation when the egress profile is proxychains, applies the aggression guard,
checks tunnel health (exit 3 when unhealthy), enforces the command budget (exit 6
when spent), enforces the destructive preconditions (exit 4 without a blast radius,
exit 7 for an irreversible action without a disposition authority), syncs the
gateway allowlist, and runs the command inside `kratos-tools`.

`scope.txt` exclusions (`!host:` / `!ip:` / `!cidr:`) win over includes and over `service:` entries:
an excluded target is refused (exit 2) and dropped by the gateway allowlist, and an exclusion form the
wrapper cannot evaluate is refused (exit 1) rather than ignored.

Bare hostnames are targets too: `nmap -Pn host` with a host that `scope.txt` does not carry is
refused (exit 2) on both wrappers. Values that are payload rather than a destination — `-H/--header`,
`--sni`, `--vhost`, `--origin`, `--referer`, `--dns-servers`, `--resolver`, `-w/--wordlist` and
`-o…` output paths — are stripped before tokens are judged, so a hostname inside one of those is
never mistaken for a target.

Diagnostics: `-DryRun` (or `KRATOS_DRY_RUN=1`) shows the final command without
executing. `KRATOS_EGRESS_OFFLINE=1` is a lab-only override.

## 6. Playbook domains

`_meta` (3) · `recon` (6) · `web` (32) · `network` (5) · `ad` (8) · `cloud` (6) ·
`wireless` (1) · `ot` (1) · `creds` (1) · `c2-evasion` (6) · `phishing` (3) ·
`post-exploit` (3) · `code` (1) · `mobile` (1) · `report` (2) - 79 playbooks across 15 domains.

Every playbook lists preconditions, phases, expected output, evidence rules,
proof policy, continuation conditions, and references.

### Termux / Android runtime

Kratos also runs inside Termux for OpenCode/Freebuff. Run `bash scripts/termux/setup.sh`
(optionally `--full` for full-profile tools, `--dry-run` to preview): it uses a rooted
NetHunter chroot if present, otherwise installs a `proot-distro` Kali rootfs, bootstraps
the core tools best-effort, writes `runtime: "termux"` into `pentest.json`, and installs
`$PREFIX/bin/kx`, `kratos`, and a `docker` shim (only when no real Docker exists) that
routes `docker exec kratos-tools …` playbook lines back through `kx`. Harness wiring is
project-local (`.agents/skills`/`.agents/mcp.json` for Freebuff, `.opencode/` for
OpenCode, Termux-shebang pre-commit hook). This is **wrapper-only**: no Docker
isolation, no nftables allowlist, no verified fail-closed gateway; private/localhost
targets must be explicitly in approved scope. Run `bash scripts/termux-selftest.sh`
on the device. Full details, environment overrides, network `adb` lab helper and
limits: `docs/termux.md`.

## 7. Harnesses

| Harness | Install | Invoke |
|---|---|---|
| OpenCode | `.\kratos.ps1 install` (plugin registers skills at load) | `/pentest-scan`, `/pentest-recon`, `/pentest-report` |
| Cline | `.\scripts\sync-playbooks.ps1 -Target <workspace>` | `/` menu or natural language; enable Skills in settings |
| Freebuff | same sync | natural language; reads `AGENTS.md` + `.agents/skills` |

## 8. Reports

`pentest_report` (OpenCode) or the `report-generation` playbook assembles
Markdown: executive summary, findings with CVSS + PoC evidence, evidence index,
coverage gaps, **Criticality** (Critical/High/E2 claims without a non-empty `impact.*`, self-only caps), and **What was NOT tested** (the `## Limitations` bullets of every playbook
evidenced by logs, finding classes or evidence slugs). Every playbook carries a
lint-enforced `## Definition of done` checklist and `## Limitations` section. Reports stay
inside `.pentest/` (gitignored).

**Compliance addendum.** When the contract asks for framework mapping, `compliance-mapping`
adds a separate `report/compliance-<framework>.md` for PCI-DSS v4.0, NIST SP 800-115 or
optionally ISO/IEC 27001:2022 — evidence-backed rows for findings, explicit
gap / tested-no-finding / not-assessed states, and a non-certification disclaimer.

**Exploit chains.** A chain is filed as `C-<nn>` in `findings.md` and scored once, at its final
impact. The report places **Attack chains** above the finding list: the chain entry, then a
constituents table linking each member to its own severity and status. Members are not counted again
in the executive totals, so one compromise does not read as four findings.

```markdown
## C-01 Token theft via XSS plus wildcard CORS — Critical

- Chain: F-04 -> F-02 -> F-07        (execution order; `->`, `>>` and `→` are equivalent)
- Rung: E2
- Class: exploit-chain · CVSS: CVSS:3.1/... — 9.3 · Tags: WSTG-CLNT-01
- Target: https://target/login   Evidence: evidence/chain-C-01/
- Links:
  1. F-04 — stored XSS rendered; playbook `vuln-xss`
  2. F-02 — cross-origin read of the token endpoint; playbook `vuln-cors-csrf`
- Remediation: fix the sink first; the CORS allowlist is defence in depth
```

Rules the build enforces:

| Rule | Behaviour |
|---|---|
| `Chain:` needs two or more ids | a one-link chain is rejected with a message; a finding with a `Chain:` line |
| `Rung:` is `E0`, `E1`, `E2`, `E3` or `E0-negative` | a chain without one is reported as *promotion unstated* |
| severity from the heading | editing a `C-` heading and rebuilding is enough; `F-` entries keep operator edits in `findings.json` |
| a withdrawn member | prints `chain C-01 references missing F-07`, sets `broken: true`, and the report says so |
| `E0` / `E0-negative` | excluded from the totals and rendered under **Untested and negative probes**, never as findings |

The ladder and the Critical gate are in `playbooks/_meta/engagement-conventions/SKILL.md`; the
templates and the per-family artifact that proves each rung are in
`playbooks/_meta/exploit-chains/SKILL.md`.

## 9. Verification & maintenance

```powershell
.\scripts\verify.ps1          # full harness (lint, syntax, kx matrices, guard, egress, gateway scope pair)
.\scripts\egress-check.ps1    # tunnel health + baseline IP
.\scripts\check-wg-conf.ps1   # validate a WireGuard config without printing keys
.\scripts\coverage-report.ps1 # coverage.md (ATT&CK/WSTG index)
.\scripts\fetch-wordlists.ps1 # refresh curated wordlists
```

The harness prints PASS/FAIL/SKIP and exits non-zero on failures; Docker-busy
moments yield SKIPs (retry later), never hidden failures.

### Engagement state

`scripts/kratos-state.py` turns a run's leftovers into queryable state:

```bash
python scripts/kratos-state.py build       # ledger + scope + logs -> findings.json, graph.db
python scripts/kratos-state.py coverage [--write]   # per-entry anchor linkage; --write saves coverage.md
python scripts/kratos-state.py note intent --asset host:x --text "question to answer"
python scripts/kratos-state.py note fact --asset host:x --text "what was learned" --rung E1 [--closes N]
python scripts/kratos-state.py accounting  # command counts, failures, bypass events
python scripts/kratos-state.py resume      # context to continue without chat history (incl. open intents)
python scripts/kratos-state.py export --format json|graphml|cypher [--out graph.cypher] [--engagement slug]
python scripts/kratos-archive.py keygen [--key-file PATH]        # operator key (hex, 0600, never printed)
python scripts/kratos-archive.py archive <slug> --encrypt        # .pentest/archives/<slug>-<stamp>.tar.gz.enc
python scripts/kratos-archive.py handover <slug>                 # report/findings/manifest bundle
python scripts/kratos-archive.py decrypt <file.enc> --key-file PATH --out <tar.gz>
python scripts/kratos-archive.py check --root .                  # plaintext engagement tree warnings
python scripts/check-wg-conf.sh --rotation-only                  # renamed/stale WireGuard keys (doctor calls this)
python scripts/kratos-operator.py ask --reason captcha|mfa --target https://TARGET/ [--ttl 600]
python scripts/kratos-operator.py status | complete <id> --note done | cancel <id> | check
python scripts/kratos-proxy.py open|close <id>|list      # explicit proxy capture lifecycle (verifies capture)
python scripts/kratos-browser.py open|current|close <id>|list   # browser capture session record
python scripts/coverage-report.py --engagement <slug>   # linkage coverage.md for one engagement
python scripts/kratos-report.py            # assemble the deliverable
python scripts/c2-session.py open|close|list   # C2 session records (`kx` enforces teardown)
python scripts/kratos-oob.py init --domain ENGID.<oast-host>|ingest|list|status
python scripts/kratos-auth.py set <profile> --cookie '<value>'|list|show|env|rm
python scripts/kratos-plan.py [--write]    # per-asset probe order (exploration-ranked) + intel
python scripts/kratos-merge.py [--write]   # duplicate finding groups (same bug, many hosts)
python scripts/check-intel.py              # intel freshness (dated CVE/tech/port files)
python scripts/check-secrets.py --staged   # pre-commit secret guard
python scripts/kratos-retest.py list       # findings with their latest verdict
python scripts/kratos-retest.py replay --finding F-01 [--dry-run]   # re-issue the saved request
python scripts/kratos-retest.py replay --finding C-01 [--dry-run]   # walk a chain's members in order
python scripts/kratos-retest.py record --finding F-01 --verdict reproduced|fixed|inconclusive
python scripts/kratos-retest.py record --finding C-01 --verdict fixed --broken-at F-07
```

A finding is closed only by a retest. `replay` rebuilds the request from the finding's
`evidence/<slug>/request.txt` and runs it through `kx`, so scope, egress and budget still apply;
the response lands next to the evidence as `retest-<stamp>.txt`. `record` appends to `retests.md`
and moves `status` in `findings.json` (`reproduced` → open, `fixed` → fixed, `inconclusive` → no
change). The report prints the latest verdict per finding under **Retest status**.

A chain has no request of its own — each link keeps its evidence with its member finding. `replay
--finding C-01` therefore walks `members` in execution order, replays each member's own
`request.txt`, and stops at the first link that is missing, unreadable, refused by `kx`, or returns a
different status than its evidence recorded, writing `broken_at` into `findings.json`. It does not
change severity: demote by editing the `C-` heading, then rebuild.

The same is reachable through the CLI: `.\kratos.ps1 state | coverage | accounting | resume | report | note | export | operator`,
plus `plan | duplicates | intel | oob | auth | pause | unpause | hooks`.
Each takes an optional engagement slug (`.\kratos.ps1 report e-sim-cloud`); with `KRATOS_ENGAGEMENT`
exported — which `kx` does on every call — the slug can be omitted, and it is only required when more
than one engagement exists on disk.

`graph.db` holds assets (`root_domain` → `subdomain` / `ip` → `service` / `endpoint`), the scope
denominator with a tested flag, and the run history from `ledger.jsonl`. Rebuilding is idempotent
and never overwrites findings already recorded in `findings.json`.

The exploration graph lives in the same database (`intents`, `facts`, `exploration_edges`,
`anchors`) and is **preserved** across rebuilds. `kratos note intent --asset <a> --text <t>`
records a question to answer; `kratos note fact --asset <a> --text <t> [--rung E1] [--closes N]`
records what was learned and closes the oldest open intent on that asset (or the id named by
`--closes`). Both are also reachable via MCP `kratos_state` with `command=note`, and through
both CLIs (`kratos note ...`). `kratos coverage` renders each scope entry's observation flag
plus the linked intents, facts and findings via anchors — linkage, not a binary flag;
`--write` (or `coverage-report.py --engagement <slug>`) writes `coverage.md` in the engagement
directory. `kratos plan` ranks assets by exploration state: open intents first, then assets
with no recorded facts/findings, then the least-explored, before falling back to the
port/technology/CVE correlations.

`kratos export` (or `kratos-state.py export`) serializes the whole graph: nodes for assets,
scope entries, anchor targets, intents, facts and findings, and edges for hierarchy
(`belongs_to`), observation (`observed`), anchors (`anchored_to`) and exploration
(`about`/`resolves`). Formats: `json` (parseable dump), `graphml` (namespaced XML,
NetworkX/yEd), and `cypher` (Neo4j `CREATE CONSTRAINT` + `MERGE` nodes + `MATCH`/`MERGE`
edges, e.g. `cypher-shell -f graph.cypher`). `--out <file>` writes instead of stdout.

MCP tools `kratos_browser` (`open` → `capture url=<in-scope URL>` → `close`) and `kratos_proxy`
(`open` → `close`, or `list`) run the capture lifecycle. A second open while one is open is refused
(exit 2). Browser capture runs Playwright inside `kratos-tools` through `kx` (scope enforced) and
writes `traffic.har`, `trace.zip` and `screenshot.png` under `evidence/browser-<id>/`; proxy capture
writes `.har`/`.mitm`/`.jsonl` under `evidence/proxy-<id>/`. Closing verifies a non-empty capture on
disk and records `capture_verified` (a WARNING is printed when teardown has no capture).

OpenCode subagents are `pentest-recon`, `pentest-web`, `pentest-ad` and `pentest-cloud`. They all
run target commands through `pentest_exec` (kx) and record findings with `pentest_note_finding`
(MCP `kratos_note_finding` / `findings.py add`), which holds a cross-platform lock across id
allocation, append and `findings.json` rebuild so concurrent children cannot clobber each other.

The MCP server also exposes these over stdio resources and prompts: resources
`kratos://graph` (`?engagement=<slug>&format=json|graphml|cypher`), `kratos://findings`
(`?engagement=<slug>&format=md`), and `kratos://playbook/<name>` (plus matching
resource templates); prompts one per domain directory (`_meta`, `recon`, `web`, `network`,
`ad`, `cloud`, `wireless`, `ot`, `creds`, `c2-evasion`, `phishing`, `post-exploit`, `code`, `mobile`, `report`), each taking an
optional `engagement` argument and listing that domain's playbooks with the conventions
reminder.

Structured tool output is parsed rather than regex-scanned (`scripts/kratos_parsers.py`): nmap XML
and text (open ports, product/version), nuclei JSONL (template, severity, matched-at), httpx JSONL
and text, ffuf JSON. Nuclei-style detections land in a `tool_findings` table and appear in the report
under **Tool detections (unreviewed)** — they are leads, never findings, until triaged into
`findings.md`. Golden fixtures live in `scripts/fixtures/`; `python scripts/test-parsers.py` asserts
them.

CVSS scores are checked, not trusted: `scripts/kratos_cvss.py` computes the v3.1 base score from the
vector, and the report prints **CVSS consistency** — either "every stated score matches" or the
findings whose number contradicts their vector. Base score only (no temporal/environmental).
`python scripts/test-cvss.py` holds a table of published vector→score anchors.

## 10. Safety model

- Egress is tunnel-only with a fail-closed kill-switch; out-of-scope
  destinations are unreachable at the network layer.
- Scope enforcement is literal host/IP/CIDR matching; the gateway allowlist is
  the backstop.
- Proof-first: default to benign markers; continue past them when the finding
  requires it and the target is in scope, recording blast radius and rollback.
- DoS and availability attacks are excluded by design. The aggression guard
  enforces traffic ceilings.
- `certipy`/`kiterunner` land with the next image rebuild; `bloodhound-python`,
  `awscli`, `ldapsearch`, `nc` are in the current manifest.
