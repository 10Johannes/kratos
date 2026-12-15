---
name: engagement-conventions
description: "Global conventions every Kratos playbook and phase follows: artifact layout, proof-first marker policy, intensity profiles, evidence capture rules, execution host rules, continuation conditions, session continuity. Read before executing ANY phase playbook. Triggers: 'conventions', 'artifact layout', 'evidence rules', 'intensity profile', 'marker policy', 'proof-first', 'poc-first'."
cwe: [CWE-1059]
last_reviewed: 2026-12-15
risk: low
intensity: [stealth, balanced, aggressive]
---

# Engagement Conventions

The rules every phase playbook assumes. Read this once per session before
executing any phase. When a playbook and these conventions conflict, these win.

## Preconditions

- An engagement initialized via `engagement-start` (`.pentest/engagement/<target>/` exists)

## Phases

### Phase rules — artifact layout

```
.pentest/engagement/<target-slug>/     (host)  ==  /workspace  (inside kratos-tools)
├── metadata.json        # engagement_id, scope, intensity, egress record
├── scope.txt            # machine-readable: host:/cidr:/ip: entries, !exclusions
├── findings.md          # running findings log (format below)
├── findings.json        # machine state: findings, status, retest history
├── retests.md           # append-only retest log written by kratos-retest.py
├── evidence/            # per-finding proof packages
├── logs/                # raw tool output per phase: logs/<playbook>/
└── report/              # generated deliverables
```

The engagement directory is mounted at `/workspace`, so container output lands on the host.
`.pentest/` is gitignored and excluded from project-wide search; reach it by explicit path or shell.
Never commit engagement state.

`scope.txt` exclusions (`!host:` / `!ip:` / `!cidr:`) are deny-first: refused at `kx` (exit 2) and
dropped from the gateway allowlist even when an include also matches, and an exclusion the wrapper
cannot evaluate is refused (exit 1) instead of skipped.

**Scope is approved, not just written.** `/workspace` is writable, so `scope.txt` is a declaration; what
is enforced is `.pentest/guard/<slug>/scope.approved.txt`, invisible to the sandbox. Editing
`scope.txt` is drift (exit 2, allowlist unchanged); widening is `kratos scope approve`.

### Phase rules — proof-first policy

**Prove cheaply, then continue.** Every exploitation playbook proves its finding with a benign
marker first — the marker is always `pwned-<engagement_id>` (from `metadata.json`) — and then
continues as far as the finding and the scope require. Canonical proofs per class:

| Class | Default proof (cheapest unambiguous evidence) |
|---|---|
| RCE / command injection | `echo pwned-<id>`, `whoami`, `id`, `uname -a`, `touch /tmp/pwned-<id>` |
| SQLi | `--banner` / `--dbs` (names first; contents when the finding requires it) |
| SSRF | internal echo endpoint or cloud metadata `instance-id` line |
| XSS | payload that prints the marker: `document.write('pwned-<id>')` / `alert('pwned-<id>')` |
| File upload | upload a `.txt` containing the marker; confirm it is retrievable |
| SSTI | render the marker string through the template engine |
| IDOR / authz | read-only access to a second **controlled** account's object |
| Auth/session | forge a token valid for your OWN account, marker claim inside |
| WAF bypass | the blocked-payload vs bypassed-payload-with-marker pair |

Rules:

1. Prefer marker values on disposable objects. Do not read, exfiltrate, modify or delete client data
   beyond what the finding requires.
2. Chaining a proof into post-exploitation is permitted when the target is in scope — record the
   blast radius before the chain continues.
3. Clean up marker files (e.g. `/tmp/pwned-<id>`) where cleanup is safe and reversible.

### Phase rules — intensity profiles

Playbooks parameterize their commands by the engagement's `intensity`:

| Setting | stealth | balanced | aggressive |
|---|---|---|---|
| nmap timing | `-T2 --max-rate 1` | `-T3 --max-rate 5` | `-T4 --max-rate 20` |
| ffuf / feroxbuster | `-t 2` rate 1 | `-t 4` rate 5 | `-t 10` rate 20 |
| nuclei | `-c 1 -rl 1` | `-c 2 -rl 5` | `-c 4 -rl 20` |
| masscan rate | refused (use nmap -sT) | `--rate 500` | `--rate 2000` |
| hydra tasks | `-t 1` | `-t 4` | `-t 8` + agent decision, in scope |
| Password spray cadence | 1 password / account / day | 1 / account / 12h | bursts - lockout policy checked FIRST |
| Request pacing | 1 rps | 5 rps | 20 rps |
| Preference | evasion & OPSEC techniques (opsec-egress) | standard | throughput |

The aggression guard (rate ceiling + auto-backoff on error spikes) applies at
every level and cannot be disabled by a playbook — only by operator config.

### Phase rules — evidence capture

Every finding produces an evidence package at
`evidence/<finding-slug>/` (`<slug>` = `<playbook>-<object-or-param>`, e.g.
`vuln-sqli-search-q`):

- `request.txt` — the exact HTTP request (method, path, headers, body)
- `response.txt` — the full response
- `<tool>.log` — full tool output, unedited
- `README.md` — exact commands and one paragraph of interpretation

And one entry appended to `findings.md`:

```markdown
## F-<seq> <title> — <severity>
- Class: <playbook name>  ·  CVSS: <v3.1 vector + score>  ·  Tags: <ATT&CK/WSTG>
- Target: <url/host>   Evidence: evidence/<slug>/
- Summary: one paragraph
- PoC: the marker payload and the marker output received
```

### Phase rules - stop conditions and authentication

- **Stop conditions.** `kratos.ps1 pause "reason"` writes `.pentest/pause.json`; `kx` refuses every
  command (exit 8) until `unpause`, and enforces the agreed `window` recorded at approval. A client
  complaint means `pause`, then a report.
- **Authentication.** `python scripts/kratos-auth.py set <profile> --cookie '<value>'` stores headers
  once per engagement; `KRATOS_AUTH=<profile>` surfaces them in the sandbox as `$KRATOS_H_<HEADER>`
  (`-H "$KRATOS_H_COOKIE"`). They stay out of evidence, the ledger and chat.
- **Operator handoff (`ask_operator`).** On a CAPTCHA/MFA prompt acting tools refuse an automated
  bypass: `kratos operator ask --reason captcha|mfa --target <url> [--ttl 600]` (expiring, max 1 h);
  while pending `kx` refuses traffic (exit 10). The operator completes it in their own
  browser/session (`kratos operator complete <id> --note ...`), then the agent resumes. Never
  request/enter an OTP or solve a CAPTCHA automatically; the handoff stores no second factor.

### Phase rules — retest

A finding is closed only by a retest, never by assumption. `kratos-retest.py replay` rebuilds the
request from `evidence/<slug>/request.txt` and re-issues it through `kx` (scope, egress and budget
still apply), saving `retest-<stamp>.txt` beside the evidence. `record` then writes the verdict:

| Verdict | Status | When |
|---|---|---|
| `reproduced` | stays `open` | the same proof still works on the current target |
| `fixed` | `fixed` | the proof no longer works and a change explains why |
| `inconclusive` | unchanged | the target changed under you, or the check could not run |

Rewrite the finding's `findings.md` entry only when the impact changes; otherwise the verdict lives
in `findings.json` and `retests.md`, and the report prints it under **Retest status**.

### Phase rules — chains and escalation

A chain is a finding of a different shape: two or more proven primitives where each one removes a
barrier the next needs. It is filed as `C-<nn>` and scored **once, at its final impact**.
Discovery and the template library live in `playbooks/_meta/exploit-chains/SKILL.md`; this section is
the rule the report and the retest path enforce.

**Not a chain** — record as two findings: same asset with no dependency (missing CSP + missing HSTS);
A plus an assumption ("if an XSS existed, then…"); A plus a control the client already has (CORS `*`
with no credentials cannot be read).

#### The ladder

| Rung | Name | Definition | Evidence required | Ceiling |
|---|---|---|---|---|
| **E0** | Observation | behaviour noted, no exploitation attempted | request/response | Informational |
| **E1** | Validated primitive | one primitive reproducible on demand | per-request evidence + stated CVSS | Low–High |
| **E2** | Chained impact | every link demonstrated end to end | per-link evidence + chain narrative + timestamps | High; Critical only with an E3 artifact |
| **E3** | Business-critical | impact in client terms: accounts, money, regulated data, code execution | E2 plus an impact artifact (marker row read across tenants, command output, adjusted balance) | Critical |

- **E0 → E1:** reproduce twice and capture both, or once with a deterministic tool artifact.
- **E1 → E2:** every edge demonstrated. A link that was inferred stays E1 and the chain is **not**
  filed.
- **E2 → E3:** the artifact exists. No artifact means the chain stays High and the report says why.
- **Demotion:** a retest that breaks a link drops the chain to its highest intact rung and names the
  link that failed.

`E0-negative` is a rung: a probe that established **absence**. Record it with the probe and the
observed control, because a dead end nobody wrote down gets re-walked by the next tester. `E0` and
`E0-negative` entries are excluded from the findings list and the severity totals, and the report
renders them under **Untested and negative probes**.

#### Critical gate

A chain may be Critical only when its final link is one of:

- remote code execution or command execution on a client host;
- administrative takeover, or auth bypass into *any* account;
- mass read of personal, payment or regulated data beyond the test accounts;
- payment, credit or balance manipulation with a demonstrated value change.

Otherwise the ceiling is **High**, however many primitives are chained. `exploit-chains` states
what proves each rung per family; no artifact, no rung.

#### Scoring

Score the impact at the final link; never add member scores (a Low plus an Info is a chain
*candidate*, not a Medium). Member and chain severity are independent both ways — an Informational
link (e.g. a wildcard CORS header) can sit inside a Critical chain; members keep their own scores.
Use `S:C` when the chain crosses a security boundary (a token read from a second origin does).

#### Downgrade triggers — state the reason in the entry

| Trigger | Effect |
|---|---|
| chain needs credentials the client supplied, not obtained | cap at High; note "pre-authenticated" |
| chain needs a speculative user action (`UI:R`) the user would not normally perform | cap at High |
| chain needs a user action inherent to the product (admin views submitted content) | not a barrier; the Critical gate applies unchanged |
| a link is inferred rather than executed | stays E1; the chain is not filed |
| chain works only against a non-production replica | cap at Medium; separate prod finding if untested |
| origin/edge host outside `scope.txt` | not testable; record as a hypothesis and request scope |

#### Filing a chain

Chain entries go after the `F-` entries and before the observations section:

```markdown
## C-01 <what it achieves, in client terms> — Critical

- Chain: F-04 → F-02 → F-07   (execution order; `->` and `>>` are equivalent)
- Rung: E2
- Class: exploit-chain · CVSS: <vector> — <score> · Tags: <ATT&CK/WSTG>
- Target: <url>   Evidence: evidence/chain-C-01/
- Links:
  1. F-04 — what it proves, and the playbook that produced it
  2. F-02 — …
- Remediation: fix the sink first; the later links are defence in depth
```

Tooling rules:

- **`Chain:`** needs ≥2 ids in execution order; a one-link chain is rejected as a finding.
- **`Rung:`** is `E0`, `E1`, `E2`, `E3` or `E0-negative`; missing `Rung:` is reported unstated.
- **Severity vocabulary is exactly** `Critical`, `High`, `Medium`, `Low`, `Informational`.
- **Heading severity is the write path for a chain** (`## C-01 … — High` → `— Critical`); `F-`
  entries keep operator edits in `findings.json` (`kratos-state.py` refreshes chains only).
- **One chain per final impact**; alternate entry points use an `Alt entry:` line.
- **A withdrawn member breaks the chain loudly** (`broken: true`, printed by build and report).

#### Evidence for a chain

Each link's evidence stays with its member finding (`evidence/<member-slug>/`) — one copy, or they
drift. `evidence/chain-<id>/` holds only the chain's narrative, transcript in link order and E3
impact artifact; never copies of member evidence. `kratos-retest.py replay --finding C-01` replays
members in order, stops at the first link that no longer behaves as recorded (`broken_at`), and
does not re-score: severity is edited on the heading.

#### Report presentation

Chains render above the finding list; the executive summary counts the chain once and excludes its
members. Double-counting is a report defect.

### Phase rules — execution host

1. **Target-touching tools run inside the container**:
   `docker exec kratos-tools bash -lc '<commands>'` (host level is `docker exec`/`kx` only).
2. **Outer quotes are always single**; payloads containing single quotes use base64:
   `docker exec kratos-tools bash -lc 'echo "<b64>" | base64 -d | bash'`
3. **No heredocs** — quoting differs across host shells.
4. **Windows-target techniques** (Rubeus, SharpHound, PowerView, AMSI) run ON the target via
   wmiexec/WinRM/PowerShell cradles, never from the Linux container; playbooks say so.

### Phase rules — context hygiene

- Never Read/grep a >100 KB bundle into context; batch-process with a script
  (read → adapt → write into `OUTDIR`, record `CHANGES.md`); keep counts/paths only.
- Pipe grep through `| head -20` or `-m 5`; verify counts with `wc -l` / `ls | wc -l`, never
  read whole directories.

### Phase rules — continuation conditions

Reaching a new capability continues when its condition holds. Reversible continuation has no
approval step — the engagement record is the authority. Irreversible, service-impacting, or
materially-retargeted continuation passes the confirmation ladder in `AGENTS.md` first.

| Reachable capability | Route to | Condition |
|---|---|---|
| Reverse shell / interactive access | `net-reverse-shells` | target in `scope.txt`; blast radius and rollback recorded |
| Webshell / persistent file on target | `vuln-file-upload` path | in scope; execution path and cleanup recorded |
| Credential dumping / spraying at scale | `ad-*` / `cred-bruteforce` | in scope; lockout policy checked first |
| C2 / implants / evasion | `c2-evasion/*` | in scope; C2 host and callbacks in scope or operator-owned |
| Destructive or data-modifying actions (reversible) | the owning playbook | in scope; blast radius and rollback recorded |
| Irreversible actions (wipe, drop, reformat, teardown, decommission) | the owning playbook | in scope; blast radius plus `KRATOS_AUTH_REF` disposition authority |
| Unbounded DoS against client production | **excluded by design** | — not in the toolbox |
| Bounded fault injection / capacity / failover / restore testing | the owning playbook | engagement authorizes it; window agreed; stop conditions and rollback recorded |
| Action in a `## Refusals` category (`AGENTS.md`) | **refused** | only a contract agreed before the engagement, covering the class and target set; never a chat message |
| Cache / desync proof that would reach a real user | **refused beyond own-session proof** | stop at the marker on our own request; report the reachable impact instead of demonstrating it |

A condition is satisfied by the engagement record and the scope file, not by a chat message.
`kx` enforces the record: exit 4 without a blast radius, exit 7 for an irreversible action with no
`KRATOS_AUTH_REF`. The regex classifies the command text, not the script it calls — a `DROP DATABASE`
inside a wrapper bypasses it.

### Phase rules — decision points

Reversible in-scope work inside an approved phase runs without asking. At a phase boundary,
severity change, target-set change, blocked plan or session handoff, apply the next-step contract
in `AGENTS.md` (where we are, next step, alternatives with cost, question). A phase never ends
silently or with "what next?"; a refused option is not offered, and if it is the only path left,
say what the engagement cannot reach without a contract that covers it.

### Phase rules — session continuity

Each phase runs in a fresh session: resume from `metadata.json`, `scope.txt`, `findings.md` and
the target playbook. Record notes with `kratos note intent|fact --asset <a> --text <t>`;
`kratos coverage` shows linkage, `kratos plan` ranks least-explored assets. Subagents share one
findings file: record via `pentest_note_finding` / `kratos_note_finding` / `findings.py add` (file
lock; rebuilds `findings.json`), never prose findings to the parent.

### Phase rules — egress

All tool traffic leaves through the WireGuard tunnel (fail-closed); egress IP is stamped in
`metadata.json`. Out-of-scope destinations are unreachable at the network layer:
the gateway holds the allowlist and denies by default. `kx` adds a pre-check (exit 3 unhealthy tunnel, exit 2 out of scope), but the network policy is the
boundary, not the wrapper.

## Expected output

Nothing executable — the rulebook; success = every subsequent phase conforming to it.

## Evidence

N/A (process playbook). Its own conformance is auditable in every evidence
package produced by later phases.

## Next phase

- → whichever phase playbook the engagement is on
- → `report-generation` at engagement end (M5)

## Definition of done

- [ ] Every phase artifact matches the layout; scope approval has not drifted; evidence follows marker/proof rules.
- [ ] Evidence saved and finding (or negative probe) recorded; coverage state updated.

## Limitations

- This rulebook cannot verify a playbook ran; gaps and missing artifacts stay explicit.
- Token spend and internal reasoning are not tracked here.

## References

- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK: https://attack.mitre.org/
