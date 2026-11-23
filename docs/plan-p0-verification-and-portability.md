# Kratos — P0 Plan: Verification & Portability

> **Superseded (2026-11-23).** This plan predates the flat-authority doctrine revision. Its
> "PoC-first" references describe the previous policy — see `AGENTS.md` and
> `playbooks/_meta/engagement-conventions/SKILL.md` for the current rule. Kept for history; do not
> implement from this document.

**Status:** superseded
**Scope:** P0 only (3 defects + 5 work steps). Backlog is recorded at the end, not built.
**Gate:** `scripts/verify.ps1 -Strict` after every step; a step lands green before the next starts.

---

## Context

Kratos is a local-only repo (no git remote; README line 107: "This repository is
private to its maintainers"). There is no upstream to diff against, so P0 was
chosen by benchmarking against the closest public projects in the space:

| Project | What it demonstrates |
|---|---|
| `usestrix/strix` | agent graph, local web viewer, CI/CD integration |
| `vxcontrol/pentagi` | multi-agent flows, task planning + reflector, API tokens |
| `0x4m4/hexstrike-ai` | MCP server, 150+ tools, agent routing |
| `samugit83/redamon` | attack-surface graph, RBAC/RoE, plugins, RAG |
| `xalgorix/xalgorix` | 22-phase methodology + independent exploit verifier |
| `ASCIT31/Dark-Moon` | sub-agent orchestration, benchmark suite |
| `mukul975/Anthropic-Cybersecurity-Skills` | 818 skills, 34 domains, 6 framework mappings |

The two gaps that matter most for this project's own story are:

1. **Verification** — "PoC-first" is a *policy* here (marker payloads,
   `playbooks/_meta/engagement-conventions/SKILL.md:34-56`), not a *mechanism*.
   Nothing re-executes a PoC, nothing detects tampered evidence, and findings are
   free-text Markdown with no machine-readable form.
2. **Portability** — the sandbox is only reachable through the OpenCode plugin.
   The "3 harnesses" claim (`README.md:28`) holds for skills but not for tooling.

### What already exists (do not rebuild)

56 playbooks / 11 domains with ATT&CK+WSTG tags (`coverage.md`); Docker Kali
sandbox (`docker/tools.yml`, includes `python3`, `jq`, optional Playwright);
fail-closed WireGuard gateway with nftables scope allowlist; `kx` wrapper with
scope validation + aggression guard; OpenCode plugin with 8 `pentest_*` tools, 3
commands, and playbook auto-registration as skills; Cline/Freebuff adapters;
engagement artifact layout; `intel/` seed files; `scripts/` (doctor, verify,
lint-playbooks, coverage-report, egress-check, kx).

---

## Design principle

`findings.md` stays the human working log. **`findings.json` becomes the machine
source of truth**, and SARIF export, the PoC verifier, and the report all derive
from it.

No new enforcement logic anywhere. The verifier and the MCP server go *through
`kx`*, so scope validation, egress gating, and the aggression guard are inherited
unchanged.

---

## Decisions (locked)

| Decision | Choice | Consequence |
|---|---|---|
| EPSS/CVE enrichment | opt-in `--enrich` flag | default output stays offline + byte-identical between runs; enrichment is written as `advisory:{...}` and never affects severity, gates, or `--fail-on` |
| MCP runtime | TypeScript in `adapters/mcp/` | consistent with `adapters/opencode/`; spawn surface extracted to `adapters/shared/kx.ts` and shared by both |
| Stale `AGENTS.md` | fixed in P0 | it still claims the container is "not yet built" and "never execute", contradicting README/`coverage.md` |
| Playbook expansion | deferred to P1 | P0 only *deepens* nothing; taxonomy backfill is P1 |

---

## Step 0 — Defects (do first; one is a safety bug)

### 0.1 Enforce `!exclusions` (🔴 safety bug)

`playbooks/_meta/engagement-conventions/SKILL.md:24` documents `scope.txt` as
`host:/cidr:/ip: entries, !exclusions`. Both enforcers silently **drop** exclusion
lines:

- `scripts/kx.ps1:65` — `if (-not $line -or $line.StartsWith('!')) { continue }`
- `docker/gateway/scope-sync.sh` — `case "$line" in "!"*) continue`

Result: an exclusion a client puts in their RoE is accepted and ignored. The host
stays reachable at the wrapper **and** at the network layer — the exact guarantee
the defense-in-depth design rests on.

**Fix**
- Parse exclusions into a separate set in `kx.ps1` / `kx.sh`; an exclusion
  matching the target wins over any matching include → deny (exit 2).
- `scope-sync.sh`: collect exclusions, subtract them from `allowed4`/`allowed6`
  after the include pass (nftables sets are additive, so subtraction must be
  explicit — resolve the host/CIDR to addresses and remove, or skip adding any
  address that falls inside an excluded range).
- Exclusions apply to `host:`, `ip:`, and `cidr:` forms; exclusion of a CIDR
  covers every include inside it.

**Acceptance**
- `verify.ps1` scope matrix gains 2 cases: `!host:example.com` with
  `cidr:203.0.113.0/24` in scope → target inside the excluded host exits 2;
  `!cidr:203.0.113.128/25` → included address in that half exits 2, address in
  the other half exits 0.
- Gateway test: excluded address unreachable even though its parent CIDR is
  allowlisted.

### 0.2 Gateway fail-closed test (🟡)

Today only the *happy* egress path is asserted. Add to `verify.ps1`: stop the
tunnel (`docker compose stop vpn-gateway`, or the documented down path), then
assert `kx` exits 3 and the gateway drops target traffic; restore and re-assert
the happy path.

### 0.3 Skill routing instead of blanket `autoinvoke` (🟡)

`adapters/opencode/src/index.ts:190` sets `autoinvoke = true` on all 56 skills →
56 descriptions + trigger lists in every session's context, and the model is
pulled toward irrelevant playbooks.

**Fix**
- Generate `playbooks/index.json` from `scripts/lint-playbooks.py` (domain,
  name, triggers, attack/wstg tags, risk, intensity).
- Add a routing layer (small `_meta/router` skill or plugin-side trigger match)
  that surfaces only the relevant domain's playbooks as auto-invoked; everything
  else stays registered but non-invoked.
- `index.json` is also the data source for the MCP/CLI playbook listing later.

**Acceptance**
- Session with a "recon a domain" prompt auto-invokes only `recon/*` (plus
  `_meta/*`), not `ad-*`/`phishing-*`.
- `playbooks/index.json` regenerates deterministically; `verify.ps1` fails if it
  is stale relative to the playbook tree.

---

## Step 1 — Findings schema + enrichment

**New**
- `schemas/findings.schema.json` (JSON Schema draft 2020-12, `schema_version: "1.0"`)
- `scripts/findings.py` (stdlib only; container has `python3`, `docker/tools.yml:19`)
- `templates/finding.example.json`

**Schema** (per finding)
```
id: F-001 | title | class (playbook name) | status (confirmed|likely|unverified|remediated)
severity (critical|high|medium|low|info)
cvss { vector: "CVSS:3.1/...", score, computed: true }
cwe | confidence
target { asset, url, param, method }
tags { attack[], wstg[] }          # must be a subset of the playbook's frontmatter tags
evidence { dir, files[] }
poc { payload, marker, observed_output, recorded_at }
replay { command, expect_contains, timeout_s, reversible }   # consumed by step 3
remediation
advisory { epss, cve[], source, fetched_at }                 # only with --enrich
verification { verified, at, replay_file }                   # written by step 3
```

**Subcommands**
| cmd | behaviour |
|---|---|
| `add` | validate + append one finding; refuse if `evidence/<slug>/` is missing |
| `lint` | schema check; **recompute CVSS v3.1 score from the vector** and fail on mismatch; verify every evidence path resolves; check tags ⊆ playbook frontmatter tags; emit `evidence/MANIFEST.json` (path → sha256 → mtime) |
| `render` | regenerate `findings.md` entries from JSON so the two stay in sync |
| `export` | `--format sarif\|json\|csv` |
| `migrate` | one-way bootstrap: parse existing `findings.md` entries into JSON |
| `--enrich` | opt-in EPSS/CVE lookup → `advisory` block only |

CVSS scoring is a small pure-Python implementation (base metrics) unit-tested
against the FIRST spec examples. No network, no third-party dependency.

**Acceptance**
- `lint` fails on: invalid vector, score/vector mismatch, dangling evidence path,
  tag not declared by the playbook, drifted evidence hash.
- `migrate` round-trips the findings in `docs/sample-report.md`.
- Output without `--enrich` is identical across runs (no timestamps in the
  hashed payloads).

---

## Step 2 — SARIF / JSON / CSV export

- `findings.py export --format sarif` → `report/findings.sarif`, SARIF 2.1.0:
  - one **rule per playbook class**; `level` mapped from severity
  - `locations[].physicalLocation` → `evidence/<slug>/`
  - `partialFingerprints` for correct dedupe across re-scans
  - `properties`: cvss vector+score, cwe, attack/wstg
- `adapters/opencode/src/index.ts` → `pentest_report` gains
  `formats: ["md","sarif","json"]` (default keeps today's Markdown behaviour).
- `--fail-on <severity>` exit code (CI hook for later).
- `playbooks/report/report-generation/SKILL.md` Phase 4 + Phase 5 QA updated.

**Acceptance** — SARIF validates against 2.1.0; ingests cleanly in GitHub code
scanning on a sample; `--fail-on high` exits non-zero when a high finding exists.

---

## Step 3 — PoC replay verifier

**New:** `scripts/verify-poc.py` + `verify-poc.ps1` / `verify-poc.sh` thin wrappers.

Per finding:
1. read `replay.command`
2. **reject** via a hard-coded safety gate (not configurable):
   - no `;` `&&` `|` `$()` backticks, no heredocs
   - no `rm`, `mkfs`, `dd`, `shutdown`, `reboot`; no writes outside `/tmp`
   - no non-GET HTTP methods unless the finding is `vuln-file-upload` **and**
     `reversible: true`
   - command must be sanctioned by the finding's own playbook
3. execute via `kx` (scope + egress + rate guard inherited)
4. assert `expect_contains` (`pwned-<engagement_id>`) appears in output
5. write `evidence/<slug>/replay-<ts>.json` — command, stdout, exit code,
   sha256 of both, timestamp
6. set `verification:{verified, at, replay_file}` on the finding

**Integrity:** a finding whose evidence hash drifts (per `MANIFEST.json`) loses
`verified`. Verified/unverified counts surface in the report and in
`findings.md`.

**Exposed as:** `pentest_verify` in the OpenCode plugin and `kratos_verify_poc`
over MCP (step 4).

**Acceptance**
- tampered evidence file → finding drops to `unverified`
- replay command writing outside `/tmp` → refused, non-zero exit
- verified count appears in the generated report

---

## Step 4 — MCP server over `kx`

**New**
```
adapters/mcp/package.json
adapters/mcp/tsconfig.json
adapters/mcp/src/index.ts        # stdio server
adapters/shared/kx.ts            # spawn surface shared with the OpenCode plugin
docs/mcp.md                      # config snippets: Cline, Freebuff, Claude Code
```

**Tools:** `kratos_exec`, `kratos_exec_async`, `kratos_job`, `kratos_scope`,
`kratos_egress`, `kratos_findings`, `kratos_verify_poc`, `kratos_report`.

**Rule:** zero duplicated policy. Every call shells out to `scripts/kx.ps1` /
`kx.sh`; the plugin is refactored to import the same `kx.ts`, so there is one
implementation of the spawn surface.

**Acceptance** — server starts and lists 8 tools; `kratos_scope show` works;
out-of-scope `kratos_exec` exits 2, identical to the OpenCode plugin today.

---

## Step 5 — Documentation + staleness fix

| File | Change |
|---|---|
| `AGENTS.md` | rewrite capability + execution sections to match README/`coverage.md` (M2–M7 done, container exists, execution allowed *inside* the sandbox). Keep scope / PoC-first / container-only rules — still correct. |
| `playbooks/_meta/engagement-conventions/SKILL.md` | artifact layout gains `findings.json` + `evidence/MANIFEST.json`; evidence rules gain the replay requirement; exclusion semantics made explicit |
| `playbooks/report/report-generation/SKILL.md` | SARIF/JSON export, verification state, "not tested" sourced from real data |
| `CONTRIBUTING.md` | finding-authoring rules for JSON + replay block |
| `README.md` | status table rows for verification + MCP |
| `docs/usage.md`, `docs/handoff.md` | new commands, new artifacts |

---

## File manifest

**New**
```
schemas/findings.schema.json
templates/finding.example.json
scripts/findings.py
scripts/verify-poc.py
scripts/verify-poc.ps1
scripts/verify-poc.sh
adapters/mcp/package.json
adapters/mcp/tsconfig.json
adapters/mcp/src/index.ts
adapters/shared/kx.ts
docs/mcp.md
playbooks/index.json            # generated by lint
```

**Modified**
```
scripts/kx.ps1                  # exclusion enforcement
scripts/kx.sh                   # exclusion enforcement
docker/gateway/scope-sync.sh    # exclusion subtraction
scripts/lint-playbooks.py       # emit playbooks/index.json
scripts/verify.ps1              # +9 checks
adapters/opencode/src/index.ts  # routing, report formats, pentest_verify, shared kx
playbooks/_meta/engagement-conventions/SKILL.md
playbooks/report/report-generation/SKILL.md
AGENTS.md
CONTRIBUTING.md
README.md
docs/usage.md
docs/handoff.md
```

---

## Verify harness additions (`scripts/verify.ps1`)

1. exclusion matrix (2 cases, ps1 + sh)
2. gateway exclusion + fail-closed pair
3. `playbooks/index.json` freshness
4. schema round-trip (`migrate` → `lint` → `render`)
5. CVSS recompute against known vectors
6. SARIF 2.1.0 validity
7. verifier deny-list (5 adversarial commands)
8. evidence manifest drift detection
9. MCP smoke test (starts, lists 8 tools, dry-run exec through the scope matrix)

---

## Acceptance gate for "P0 done"

- `python scripts/findings.py lint` fails on bad vector, dangling evidence path,
  undeclared tag, drifted hash
- `report/findings.sarif` validates and ingests in GitHub code scanning
- verifier refuses all 5 adversarial commands; tampered finding → `unverified`
- excluded host is unreachable at both `kx` and the gateway
- MCP server lists 8 tools; out-of-scope exec exits 2
- `scripts/verify.ps1 -Strict` passes (only Docker-not-built skips allowed)

---

## Deferred backlog (recorded, not in P0)

**P1 — deepen existing playbooks**
Add `cwe`, `owasp`, `last_reviewed` frontmatter across all 56; backfill WSTG IDs
(only 9 across 19 web playbooks today); enforce coverage thresholds in
`lint-playbooks.py`; staleness report from `last_reviewed`.

**P1 — harness**
pytest suite (CVSS, schema, SARIF, deny-list); `check-tool-refs.py` (playbook tool
names vs `docker/tools.yml`); JSONL `kx` audit log; `kx --explain`; `scripts/ci.*`.

**P2 — workflow**
`state.json` flow state + `kratos resume`; finding fingerprints + dedupe;
`assets.json` inventory from `logs/`; auto-generated "what was NOT tested"
appendix; encrypted loot/credential vault; `kratos snapshot` handover archive.

**P2 — interfaces**
Single-file HTML report (`report --format html`); `kratos playbooks|findings|verify|mcp`
subcommands; MCP wiring in `scripts/install.*` for all three harnesses; SARIF
GitHub Action.

**P3 — domains**
`api-security`, `llm-security`, `mobile`, `cloud-gcp-azure`, `ot-ics`,
`wireless`, `compliance`.

---

## Notes / cautions

- Comparative "star" counts observed during research looked inflated; the gap
  analysis was weighted on documented feature surface, not popularity.
- Playwright is already an optional core tool (`docker/tools.yml:319`) — the
  browser-automation gap is a playbook/tool-surface gap, not a binary gap.
- `AGENTS.md` is currently the most misleading file in the repo for a fresh
  agent; it is fixed in step 5, but step 0 should not be executed by an agent
  that trusts it — read README/`coverage.md` for capability state until then.
