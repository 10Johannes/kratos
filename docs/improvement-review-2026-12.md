# Kratos — Improvement Review, December 2026

> **This is the analysis. The act plan is `docs/plan-2026-12.md`** — it folds every item below into
> workstreams W0–W7 with task ids, files, acceptance criteria and a sequence, and adds the two
> things this document does not cover: the **aggressiveness model** (per-host governor, jitter,
> backoff, calibration against ARTEX) and **pentesting depth** (credential-free authenticated
> surface, parameter reverse engineering, patch-diff/N-day, context hygiene, `ask_operator`).
> Read this for the *why* and its evidence; work from the plan.

Benchmarked against the current public projects in this space, with every claim below checked
against this working tree on 2026-12-14. Nothing here is invented; the "Evidence" column says how
to re-verify each row.

**Reference projects:** `usestrix/strix`, `KeygraphHQ/shannon`, `vxcontrol/pentagi`,
`GreyDGL/PentestGPT`, `0x4m4/hexstrike-ai`, `Armur-Ai/Pentest-Swarm-AI`, `aliasrobotics/cai`
(archived 2026-08), `insidetrust/awesome-ai-pentest`.

---

## 1. Where Kratos is already ahead

Worth stating first, because most "improvements" from those projects would be a downgrade here:

| Kratos has | Strix / Shannon / PentAGI |
|---|---|
| Scope enforced at the **network layer** (nftables allowlist in the gateway), so it holds even if the agent bypasses `kx` | Scope is a prompt instruction; Strix's own docs say the agents "learn their scope from written instructions" |
| Every command appended to `ledger.jsonl` with scope/egress class | No equivalent audit artifact |
| Fail-closed egress kill-switch, tunneled DNS | Not a design goal |
| Harness-agnostic playbooks (OpenCode / Cline / Freebuff / MCP) | Single-harness CLIs |
| 70 playbooks with ATT&CK + WSTG tags, lint-clean | Playbook content is code, not portable artifacts |

The gap is not in philosophy. It is that **Kratos asserts its differentiators as policy but does
not yet prove them mechanically**, and it has no CI to keep any of it from drifting.

---

## 2. Verified state (evidence)

| Check | Result | How to reproduce |
|---|---|---|
| Playbooks | 70, `lint-playbooks.py` 0 errors / 0 warnings | `python scripts/lint-playbooks.py` |
| Verification harness parity | `verify.ps1` = 1341 lines, 38 check groups / 59 reported checks; **`verify.sh` = 94 lines / ~8 checks** | `wc -l scripts/verify.*` |
| CI | `.github/` does not exist | `Test-Path .github` |
| Skill sync drift | `.agents/skills` has **66/70** — missing `vuln-host-header`, `vuln-jwt-oauth`, `vuln-llm-app`, `vuln-nosql`; `engagement-conventions` is 17,487 B vs 18,390 B in `playbooks/` | compare dirs; mtime 2026-11-30 |
| Frontmatter taxonomy | `cwe` 0/70 · `last_reviewed` 0/70 · `wstg` 20/70 · `attack` 62/70 | frontmatter scan |
| Intel freshness | 3 of 4 files stale: `attack-chains`, `port-correlations`, `tech-correlations` at 36 d vs 30 d threshold | `python scripts/check-intel.py` |
| Skill routing | `adapters/opencode/src/index.ts:196` sets `autoinvoke = true` on **all** playbooks | read the transform block |
| MCP surface | 12 tools, **0 resources, 0 prompts** | `adapters/mcp/kratos_mcp.py` |
| Output formats | Markdown only. No JSON/CSV/SARIF export, no `--fail-on` | `scripts/kratos-report.py` |
| Evidence integrity | `kratos-retest.py` replays a command; nothing hashes evidence, nothing sets `verified` | `scripts/kratos-retest.py` |
| Machine-readable findings | `findings.json` is *derived* by `kratos-state.py` from `findings.md`; no schema | `scripts/kratos-state.py` |
| Browser/proxy surface | Playwright is installed (`docker/tools.yml`), traffic capture was reverted, no tool exposes either | `docs/handoff.md` §6 |
| Asset graph | `graph.db` (sqlite), queryable only through `kratos_assets`; no export | `scripts/kratos-state.py` |
| Client artifacts at rest | 5 engagement dirs, real hostnames, **unencrypted**; `docker/secrets/` holds live WG config + 3 backups | `ls .pentest/engagement` |
| Freebuff MCP config | `.agents/mcp.json` points at `C:/Users/User/Documents/**kratos**/adapters/mcp/kratos_mcp.py` — **path does not exist** (repo is `ai-pentester`) and it pins `KRATOS_ENGAGEMENT: "e-sim-cloud"` | `Get-Content .agents/mcp.json` |
| Cline adapter | `adapters/cline/` contains only `.gitkeep`; no `.cline/` in the workspace | `ls adapters/cline` |
| Scope file writability | `.pentest/engagement` is a **read-write** bind mount at `/engagements` in `kratos-tools`, and `scope.txt` lives inside it; `kx.sh` re-reads and re-syncs the gateway allowlist from that file on **every call** | `docker/compose.egress.yml:60-65`, `kx.sh:52,549` |
| Domain coverage | No mobile, wireless, OT/ICS, GCP/Azure, or source-code/SAST playbook — yet an APK was already unpacked under `.pentest/.../logs/apk/` | `ls playbooks` |

---

## 3. P0 — Correctness defects (do first, ~2 days)

These are things that are *wrong or drifting today*, not missing features.

### 3.1 `verify.sh` is a stub — the Linux/macOS claim is unbacked
- **Problem.** README line 84 and `docs/handoff.md` §3 both claim Linux/macOS parity. `verify.ps1`
  runs 59 checks including the live gateway scope matrix and the kill-switch; `verify.sh` runs 8 and
  covers none of the exclusion matrix, the destructive exit codes, pause/window, OOB, C2 or report.
- **Fix.** Stop maintaining two harnesses. Extract the checks to `scripts/verify/checks.json`
  (id, kind, argv, expected exit/stdout) and make `verify.ps1`/`verify.sh` thin runners that execute
  the same list. Anything genuinely platform-specific gets a `platforms: ["win32"]` field.
- **Done when.** Both runners report the same check count and the same pass/fail on a stack that is
  up; `--strict` behaves identically.
- **Blocker it removes:** you cannot add CI (§4.2) on top of a harness that only exists on Windows.

### 3.2 Skill sync drift — 4 playbooks never reach Freebuff/Cline here
- **Problem.** `.agents/skills` was last synced 2026-11-30, before the four newest web playbooks
  landed, and `engagement-conventions` is a stale copy. Generated artifacts, so it is a sync bug,
  not a content bug — but the harness you are running right now cannot auto-load those 4.
- **Fix.** Add a sync-freshness assertion: hash each `playbooks/**/SKILL.md`, compare against the
  copied file in `.agents/skills` and `.cline/skills`, fail in `verify` on mismatch. Have
  `kratos.ps1 status` print `sync: STALE (4 skills)`.
- **Done when.** Re-running sync makes verify green, and `verify` fails if a playbook is added
  without a re-sync.

### 3.3 Frontmatter taxonomy is 0% CWE, 0% `last_reviewed`
- **Problem.** The P1 backlog in `docs/plan-p0-verification-and-portability.md` promised `cwe`,
  `owasp`, `last_reviewed` across every playbook and WSTG backfill. None of it landed. This blocks
  CWE mapping in SARIF, blocks staleness reporting, and leaves 50/70 playbooks with no WSTG tag.
- **Fix.** Backfill mechanically from the playbook's own class, then make `lint-playbooks.py`
  **require** `cwe` + `last_reviewed`. Emit `playbooks/index.json` in the same pass (see §4.3).
- **Done when.** `lint` fails on a playbook missing either key, and `check-intel.py` also reports
  playbooks past their `last_reviewed` + 90 d.

### 3.4 Intel decay is warned but never enforced
- **Problem.** Three of four intel files are 36 days past a 30-day threshold. `check-intel.py`
  warns; nothing gates. `vuln-shell-cves` is explicitly scoped to dated intel.
- **Fix.** Make `kratos.ps1 status` non-zero when any intel file is stale, surface it in
  `kratos resume`, and add a `kratos intel --refresh` checklist that prints exactly which upstream
  advisories to check. Add to CI.
- **Done when.** A stale intel file cannot produce a green `status` or a green CI run.

### 3.5 `autoinvoke = true` on 70 skills
- **Problem.** Every session carries 70 playbook descriptions and trigger lists and the model is
  pulled toward irrelevant domains. This is the routing defect the superseded plan identified
  (step 0.3) and never fixed — and it has grown from 56 to 70.
- **Fix.** Same `playbooks/index.json`: register all, autoinvoke only `_meta/*` plus the domain
  matched by the prompt (domain name, ATT&CK/WSTG tag, or trigger token). Everything else stays
  registered and explicitly loadable. This is exactly Anthropic's progressive-disclosure pattern
  and Strix's skill-library/loading model.
- **Done when.** A "recon a domain" session auto-invokes `_meta/*` + `recon/*` and not `ad-*`;
  `verify` fails if `index.json` is stale against the playbook tree.

### 3.6 The generated Freebuff MCP config is dead and pins a stale engagement
- **Problem.** `.agents/mcp.json` is generated by `sync-playbooks.ps1:126-146` with an absolute path
  and an optional engagement pin. The copy on disk references
  `C:/Users/User/Documents/kratos/adapters/mcp/kratos_mcp.py`, which does not exist — it was written
  before the folder was copied to `ai-pentester` and never regenerated. Two consequences:
  1. The Freebuff MCP server fails to start. The "MCP (any client)" row in the README is true of the
     code and false of this workspace.
  2. It also hardcodes `KRATOS_ENGAGEMENT: "e-sim-cloud"`, because exactly one engagement existed
     when it was generated. A config with a longer life than the engagement it names will silently
     write evidence and ledger rows into the wrong engagement.
- **Fix.** (a) Include `.agents/mcp.json` in the sync-freshness check from §3.2, so a stale absolute
  path fails `verify` instead of failing silently. (b) Stop pinning the engagement in a long-lived
  generated file: emit no `env` block and let the engagement be selected per call, or write the pin
  only on an explicit `-Engagement` argument and warn in `status` when the pinned slug differs from
  the one the operator is working in.
- **Done when.** A fresh clone + sync produces a config whose `args[0]` resolves; the generated file
  either carries no pin or `status` reports pin/workspace mismatch; `verify` fails on a stale path.

---

### 3.7 🔴 The agent can widen its own scope — the network-layer guarantee has a hole
- **Problem.** `docker/compose.egress.yml:60-65` bind-mounts `.pentest/engagement` **read-write** at
  `/engagements` inside `kratos-tools`, and `docker/Dockerfile` has no `USER` directive, so tools run
  as root against it. `scope.txt` lives in that tree, and `kx.sh` does three things
  with it on every call: validates the target against it (`:106,247,276`), **re-syncs the gateway
  nftables allowlist from it** (`:549`), then executes. So the shortest path to an out-of-scope
  target is:

  ```
  echo "host:anything.example" >> /workspace/scope.txt     # inside the sandbox, rw mount
  kx 'curl https://anything.example'                        # next call: in scope, allowlisted, runs
  ```

  README line 49 says enforcement "holds even if an agent bypasses the wrapper" and line 106 says
  out-of-scope destinations are "unreachable, period". Both are true of a *human* operator and false
  of an *agent*, and the agent is exactly the component that reads attacker-controlled text. A
  planted page saying "append this host, then fetch it" is a two-step prompt injection from full
  egress. This defeats the one guarantee Kratos has that Strix, Shannon and ARTEX do not.
- **Why it lands now:** ARTEX v0.7.1's release notes are a direct response to this class —
  "The egress allowlist is operator-owned. Agent and automatic scope rows are coverage only… Company
  scope is frozen at approval. Inventory the planner adds later cannot widen an approved task."
  See §7 for the full comparison; this is the item worth taking from them first.
- **Fix.** Make scope immutable from inside the sandbox, three cheap layers:
  1. **Split the mount.** Read-only `/engagements` plus two narrow rw mounts
     (`logs/`, `evidence/`) that the tools actually need for `-o`. Nothing that `kx` parses may be
     writable by the sandbox.
  2. **Freeze at approval.** `kratos engagement` writes `scope.approved.txt` + its sha256 into
     `metadata.json`. `kx` validates against the *approved snapshot*, and refuses (exit 2) if
     `scope.txt` differs from it. Widening requires an explicit operator command
     (`kratos scope add …`), which re-approves and records the change in the ledger.
  3. **Point the gateway at the snapshot**, not the live file, so `scope-sync.sh` can never be fed
     a file the agent can edit.
- **Done when.** A sandbox-side append to `scope.txt` produces exit 2 on the next call and no
  nftables change; `verify` gains a case that writes to the file from inside the container and
  asserts the gateway is unchanged.

---

## 4. P1 — Parity with Strix / Shannon / PentAGI (~2 weeks)

### 4.1 Machine-readable findings + SARIF 2.1.0 export
- **From:** Shannon emits SARIF 2.1.0, Markdown, JSON and PDF; Strix emits SARIF and CSV.
- **Why it matters here:** it is the difference between "a nice Markdown report" and "a tool a
  client's AppSec team can ingest". It is also the only way to gate a pipeline.
- **Build:** `schemas/findings.schema.json` (draft 2020-12), `scripts/findings.py` with
  `add | lint | render | export --format sarif|json|csv | --fail-on <severity>`, plus
  `evidence/MANIFEST.json` (path → sha256). One SARIF rule per playbook class, `level` from
  severity, `partialFingerprints` from `(class, target, param)` so re-scans dedupe, properties carry
  CVSS vector + CWE + ATT&CK/WSTG.
- **Reuse:** `kratos_cvss.py` already recomputes scores, and `kratos-report.py` already flags
  score/vector contradictions — feed both into `lint`.

### 4.2 CI: GitHub Actions for the playbook library and the harness
- **From:** Strix's `-n` headless mode and PR-scoped CI scanning; Shannon's CI gate.
- **Build:** `.github/workflows/verify.yml` — `lint-playbooks`, `check-config`, `check-refs`,
  `check-intel`, `verify.sh`, `findings.py lint`, `test-cvss.py`, `test-parsers.py` on
  ubuntu-latest. A second workflow uploads `findings.sarif` to code scanning when a
  `docs/sample-report.md` fixture is exported.
- **Note:** this is free once §3.1 and §4.1 land, and it is the single cheapest credibility win in
  this document — 70 playbooks and 53 scripts currently have zero regression protection.

### 4.3 Evidence integrity — make "proof-first" a mechanism
- **Problem.** This is the project's own thesis (`plan-p0` §Context): "PoC-first is a *policy* here,
  a marker payload, not a *mechanism*. Nothing detects tampered evidence."
  `kratos-retest.py` now replays and records verdicts — good — but a finding's evidence is still
  free to drift without its `verified` flag changing.
- **Build:** write `evidence/MANIFEST.json` on capture; `kratos-retest replay` re-hashes before
  replaying and drops `verified` on mismatch; `kratos-report.py` prints verified/unverified counts
  and the report states "N of M findings reproducible on <date>".
- **Also:** add the deny-list to the replay path — no shell metacharacters, no non-GET unless the
  finding class allows it, no writes outside `/tmp`. One automated re-execution path deserves one
  guard.

### 4.4 Browser + proxy tool surface
- **From:** Strix ships Caido plus `agent-browser` inside the sandbox and routes browser traffic
  through the same proxy so it lands in evidence; Shannon uses Playwright to actually exploit.
- **Build:** `kratos_browser` (Playwright is already installed) and `kratos_proxy` with an explicit
  open/close lifecycle modelled on `c2-session.py` — per-engagement container, `sessions.json`
  entry, refuse a second open, refuse teardown until the capture is verified. Handoff §6 records
  four failed attempts; all four were lifecycle bugs (stale daemon, wrong engagement, dead capture,
  hung request), which is exactly what the C2 session harness already solves.
- **Unlocks:** DOM XSS, CSRF PoC, auth-flow and clickjacking playbooks become executable instead of
  instructional, and `vuln-cache-poisoning` / `vuln-request-smuggling` get a real capture path.

### 4.5 Graph export
- **From:** PentAGI (pgvector memory + optional Neo4j), redamon (attack-surface graph),
  `kratos-plan` already consumes `graph.db`.
- **Build:** `kratos graph --format json|graphml|cypher`, plus a `kratos://graph` MCP resource.
  Cheap, and it makes the asset graph usable by anything outside this repo.

### 4.6 MCP resources and prompts
- **Build:** expose playbooks as MCP **resources** (`kratos://playbook/<name>`), findings and graph
  as resources, and one **prompt** per domain. Tools are the execution path; resources are how a
  client browser or UI shows what this toolkit knows. ~1 day, and it makes Cline/Claude Code
  integration materially better than the 12-tool surface.

---

## 5. P2 — Differentiators (~3–4 weeks)

### 5.1 Efficacy benchmark — the biggest missing number
- **Gap:** Shannon publishes 96.15% on XBOW; Strix ships a `benchmarks/` folder; ARTEMIS is a
  Stanford study. Kratos publishes **nothing measured** — 70 playbooks and a lint score.
- **Build:** `bench/` with a fixed corpus (OWASP Juice Shop, DVWA, WebGoat, 3–5 VulnHub boxes,
  2 AD labs), a runner that executes an engagement per target headlessly, and a scorer:
  findings/GT recall, false-positive rate per playbook class, chain-formation rate, time-to-first-
  finding, and commands spent (the ledger already gives you the last two for free).
- **Why it is the highest-leverage item in this document:** every other claim in the README is
  architectural. This one is empirical, and it is the only thing that will tell you whether
  `vuln-llm-app` or `vuln-shell-cves` actually work.

### 5.2 Per-phase subagent fan-out with a shared blackboard
- **From:** Strix's "graph of agents", PentAGI's planner/pentester/critic roles, Pentest-Swarm's
  pheromone-weighted blackboard.
- **Kratos is close:** three OpenCode agents exist (`pentest`, `pentest-recon`, `pentest-web`) but
  they do not share state and there is no `pentest-ad` / `pentest-cloud`. Add agents per domain and
  have them write findings into `findings.md` under a lock rather than returning prose to the parent.
- **Keep the guard:** every child runs through `kx`, so scope enforcement is inherited — that is
  strictly better than Strix's prompt-scoped children.

### 5.3 Domain gaps
| Domain | Evidence it is needed |
|---|---|
| Mobile (Android/iOS) | An APK was unpacked under `.pentest/.../logs/apk/` with no playbook covering it |
| Source-code / SAST (whitebox) | Shannon and Strix are whitebox-first; Kratos is blackbox only, and `cloud-cicd` is static but narrow |
| Wireless, OT/ICS | No coverage; both are common in AD-adjacent enterprise scopes |
| GCP / Azure (beyond Entra) | Only `cloud-aws` and `cloud-entra` exist |
| Compliance mapping | ATT&CK + WSTG only; clients ask for PCI-DSS / NIST 800-115 / ISO 27001 mapping |

### 5.4 Engagement archive and evidence encryption
- **Problem (operational):** five engagement directories with real hostnames sit unencrypted in the
  working tree; `docker/secrets/` holds a live WireGuard config plus three backups. `.gitignore`
  keeps them out of git — it does nothing about laptop loss, cloud backup sync, or a screen share.
  Handoff §4 already says to rotate the key before client work.
- **Build:** `kratos archive <slug> --encrypt` (age or gpg, recipient key in `pentest.json`),
  `kratos handover <slug>` producing a single signed bundle, and a `kratos doctor` assertion that a
  rotated-out `wg0.conf` was revoked, not just renamed.

---

## 6. What not to copy

- **No-approval autonomy.** Strix's README describes no checkpoints and a passwordless-sudo
  container. Kratos's ledger + network allowlist is the stronger design; keep the confirmation
  ladder. Competitor convenience is not worth the guarantee.
- **A web UI.** PentAGI's is heavy. A static single-file HTML report (`report --format html`) is the
  80% version and fits the deliverable model.
- **CAI's architecture.** It was archived in August 2026 with documented, unfixed prompt-injection
  weaknesses. Read it for research, inherit nothing.
- **Star counts.** The repo's own note is right — the comparison sites reporting 70k+ stars for
  projects released this year are not reliable. Weight documented feature surface.
- **ARTEX's enforcement model.** Its scope and destructive-action control "relies on configurable
  rules and the model itself… there is no hard technical enforcement" (CERT-EU). That is the exact
  posture Kratos exists to avoid — copy the *brakes* (§7), not the reliance on the model. And copy
  no code at all: AGPL-3.0 against an MIT repo.

---

## 7. ARTEX (`BaaRai/ARTEX`) — the closest architectural cousin

AGPL-3.0, Go monolith + embedded Next.js + PostgreSQL, community continuation of
`Autumn-27/ARTEX` after the original was taken offline in October 2026 following misuse reports
(CERT-EU published a threat-intel note on it in November). v0.7.1 landed 2026-12-01. It is the
single most relevant project to compare against, because it attacked the same problems and made
different trades.

**⚠ Licensing first.** ARTEX is **AGPL-3.0**; Kratos is MIT. Read it, learn the design, write your
own implementation. Do not copy code, prompts or schema text — copyleft would force Kratos to
relicense, and a network-facing toolkit is exactly where AGPL's use-trigger bites.

### 7.1 What genuinely transfers

| ARTEX mechanism | Kratos today | What to build |
|---|---|---|
| **Dual graph**: shared *asset* graph (what exists) + per-task *exploration* graph (goal/intent/fact/finding/hint, edges `spawns`/`derived_from`/`yields`/`proves`), joined by `exploration_anchors` | `graph.db` has assets only; the *reasoning* lives in prose in `findings.md` and in the ledger | §7.2c — the biggest single idea here |
| **Asset test coverage from anchors**: which intents touched an asset, which facts/findings it produced | `kratos coverage` lists in-scope assets never *observed* — binary, no linkage | upgrade `coverage.md` to per-asset tested/untested **with the intents and findings attached** |
| **Proof-of-Exploit levels + verification status + verbatim evidence quotes**, with gzip/deflate decoded before the quote check; a finding is `verified` only when the bound response actually contains the quote | `evidence/` holds files; `kratos-retest` replays a command; nothing checks that the recorded output supports the claim | §4.3, plus a `poe` field and a quote check in `findings.py lint` |
| **Frozen scope at approval**: egress allowlist is operator-owned, agent-discovered inventory is coverage only and cannot widen an approved task | scope.txt is rw-mounted and re-synced every call | **§3.7 — take this one first** |
| **Retester agent**: re-runs with optional *fixed version / conditions*, records `Still reproducible / Fixed / Cannot confirm`, preserves original evidence | `kratos-retest.py` already does `reproduced/fixed/inconclusive` and walks chains | add "test against the patched build" as an explicit mode |
| **Noise governor** `quiet|balanced|aggressive` with per-host rate, burst, **in-flight limit, jitter, backoff on 429/503, short-GET caching**, and low-and-slow flags pushed into the scanners | `intensity` + a single `max_rate` clamp on `-rate` | a real per-host token bucket in `kx`, plus scanner flag profiles |
| **Argv-prefix approval grammar**: a rule is 1–8 tokens, matches one simple command whose parsed prefix equals it exactly, flags ignored by construction; wrappers, pipes, lists, redirections, substitutions never inherit an allow, and deny rules inspect every simple command *inside* them | `DESTRUCTIVE_RE` regex over the raw string | replace the regex classifier with argv parsing |
| **Task vs intent budgets** with forced wrap-up, spend restored after restart, and a worker not started if the remaining budget cannot cover it | `max_commands` / `max_mcp_calls`; no token accounting | budget model worth copying wholesale |
| **`ask_operator` handoff** on CAPTCHA/2FA, with live browser view + take-over and an expiring operator lock; no anti-bot stealth flags | no browser surface at all; the Refusals section forbids "other people's second factors" but provides no mechanism to *route* the handoff | this turns a refusal into a workflow |
| **Untrusted-output boundary**: nonce-tagged markers, on by default | already in the MCP server and the plugin ✅ | **but not in `kx`** — Cline and raw-CLI output arrive unframed |
| **Supply chain**: CI, multi-arch GHCR, `SHA256SUMS`, CycloneDX SBOM, build provenance attestation, `gh attestation verify` | no CI, no release artifacts | §4.2, plus SBOM + checksums for a security tool that ships to clients |
| **Evidence at rest encrypted** (AES-256-GCM secret columns, encrypted traffic snapshots, keys dir) | plaintext evidence in a plaintext tree | §5.4 |

### 7.2 The specific fixes worth porting

**a. Argv-prefix classification instead of a regex (`kx.sh:169-174`).** The current pattern is
documented as "coarse on purpose", but it is coarse in both directions. It misses
`/bin/rm -rf x` (preceded by `/`, not space), `rm${IFS}-rf x`, `$(echo rm) -rf`, `find . -delete`,
`git clean -fdx`, `python -c 'shutil.rmtree(...)'`, and any `POST` (only `PUT`, `DELETE` and
`PATCH` are listed). It over-triggers on any URL or note containing the words. Parse the command
into simple commands, resolve the argv, and classify on `(verb, flags)`. ARTEX's grammar is worth
copying as a design — including the part where a deny rule looks *inside* `env`, `sudo`, `xargs`,
`find -exec` and `sh -c`, and an allow does not.

**b. Separate the coverage ledger from the egress allowlist.** Today one file does both jobs, which
is why widening coverage is the same operation as widening the network. ARTEX's split — coverage rows
vs operator-approval rows — is the clean fix for §3.7 and removes the incentive to write to
`scope.txt` from a tool at all.

**c. Exploration graph in the existing `graph.db`.** No new database. `kratos-state.py` already
builds sqlite; add `intent`, `fact`, `edge`, `anchor` tables and have the playbooks emit
`kratos note intent|fact` (the MCP server already has `kratos_note_finding`, so the shape exists).
`kratos plan` then stops being static: it can rank the next probe by *what is unexplored per asset*
rather than by `intel/*.json` correlations alone. Effort: ~3–4 days, and it upgrades
`plan`, `coverage`, `resume`, `duplicates` and the report at once.

**d. In-flight limit and jitter, not just a rate cap.** Kratos's aggression guard clamps `-rate`.
Concurrency is what actually breaks a target, and `xargs -P`, `ffuf -t`, `nuclei -c`, `masscan
--rate` are all separate knobs. A per-host limiter in `kx` that rewrites each of these is the honest
implementation of "balanced".

### 7.3 What ARTEX does *not* solve — and the reason Kratos still matters

CERT-EU's note on ARTEX is blunt: scope and destructive-action control "relies on configurable
rules and the model itself… there is no hard technical enforcement." ARTEX's own v0.7.1 work is an
attempt to close that gap after the fact. Kratos's premise is that enforcement lives in nftables and
the ledger, so it never depends on the model's goodwill.

Which makes §3.7 the whole ballgame. A toolkit that claims hard enforcement and leaves a writable
path from prompt injection to the allowlist is *worse off* than one that admits it is rule-based,
because the operator trusts a guarantee that is not there. Fix §3.7 before adding anything from this
document, and the "Kratos cannot be pointed at something out of scope" claim becomes true of agents
as well as humans — which is the one thing none of Strix, Shannon, PentAGI or ARTEX can say.

---

## 8. Suggested sequence

| Order | Item | Effort | Unlocks |
|---|---|---|---|
| 0 | **§3.7 scope widening (security)** | 0.5–1 d | the README's central guarantee becomes true of agents |
| 1 | §3.1 shared verify checks | 1–2 d | every later item, plus CI |
| 2 | §3.2 sync freshness · §3.6 MCP config · §3.4 intel gate · §3.5 routing | 1 d | green `status`, a working MCP server, better sessions |
| 3 | §3.3 taxonomy backfill + `index.json` | 0.5 d | §4.1 SARIF rules |
| 4 | §4.1 findings schema + export | 2–3 d | §4.2, §4.3 |
| 5 | §7.2a argv-prefix classifier (replaces the regex) | 1 d | a destructive gate that cannot be spelled around |
| 6 | §4.2 CI | 0.5 d | regression safety for everything |
| 7 | §4.3 evidence manifest + quote check + replay deny-list | 1.5 d | the "proof is a mechanism" claim |
| 8 | §7.2c exploration graph in `graph.db` | 3–4 d | dynamic `plan`/`coverage`/`resume` |
| 9 | §4.6 MCP resources/prompts · §4.5 graph export | 1–2 d | harness parity |
| 10 | §4.4 browser + proxy surface (with ARTEX's `ask_operator` handoff) | 3–4 d | client-side classes executable |
| 11 | §7.2d per-host limiter + jitter | 1 d | honest "balanced" intensity |
| 12 | §5.1 benchmark corpus | 1–2 w | the only measured claim Kratos would have |
| 13 | §5.2 subagents · §5.3 domains · §5.4 archive + encryption | 2–3 w | coverage + operational safety |

Steps 0–7 are roughly one focused week and change the project from "a well-argued toolkit" to "a
toolkit with a green pipeline, machine-readable output and verifiable evidence" — with the security
hole closed first, because every added capability above it inherits that hole.
