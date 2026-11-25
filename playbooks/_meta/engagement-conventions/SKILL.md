---
name: engagement-conventions
description: "Global conventions every Kratos playbook and phase follows: artifact layout, proof-first marker policy, intensity profiles, evidence capture rules, execution host rules, continuation conditions, session continuity. Read before executing ANY phase playbook. Triggers: 'conventions', 'artifact layout', 'evidence rules', 'intensity profile', 'marker policy', 'proof-first', 'poc-first'."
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

The engagement directory is volume-mounted into the container at `/workspace`,
so tool output saved inside the container lands on the host automatically.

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
| nmap timing | `-T2` | `-T4` | `-T5` |
| ffuf / feroxbuster threads | `-t 10` | `-t 50` | `-t 200` |
| nuclei concurrency | `-c 10` | `-c 25` | `-c 75` |
| masscan rate | n/a (use nmap) | (see recon-aggressive) | `--rate` per playbook |
| hydra tasks | `-t 4` | `-t 16` | `-t 64` + agent decision, in scope |
| Password spray cadence | 1 password / account / day | 1 / account / 12h | bursts — lockout policy checked FIRST |
| Request pacing | 1 rps + jitter | ~10 rps | ceiling per aggression guard |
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
- `README.md` — the exact command lines used and one paragraph of interpretation

And one entry appended to `findings.md`:

```markdown
## F-<seq> <title> — <severity>
- Class: <playbook name>  ·  CVSS: <v3.1 vector + score>  ·  Tags: <ATT&CK/WSTG>
- Target: <url/host>   Evidence: evidence/<slug>/
- Summary: one paragraph
- PoC: the marker payload and the marker output received
```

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

### Phase rules — execution host

1. **All target-touching tools run inside the container.** Host level is only
   for `docker exec`/`kx` one-liners, PowerShell- AND bash-safe:
   `docker exec kratos-tools bash -lc '<commands>'`
2. **Outer quotes are always single** (PowerShell passes them verbatim).
   Payloads that themselves contain single quotes are delivered base64:
   `docker exec kratos-tools bash -lc 'echo "<b64>" | base64 -d | bash'`
3. **No heredocs** — quoting differs across host shells.
4. **Windows-target techniques** (Rubeus, SharpHound, PowerView, AMSI tricks)
   execute ON the target via wmiexec/WinRM/PowerShell cradles, never from the
   Linux container. Each such playbook states its execution host explicitly.

### Phase rules — continuation conditions

Reaching a new capability continues when its condition holds. There is no approval step; the
engagement record is the authority.

| Reachable capability | Route to | Condition |
|---|---|---|
| Reverse shell / interactive access | `net-reverse-shells` | target in `scope.txt`; blast radius and rollback recorded |
| Webshell / persistent file on target | `vuln-file-upload` path | in scope; execution path and cleanup recorded |
| Credential dumping / spraying at scale | `ad-*` / `cred-bruteforce` | in scope; lockout policy checked first |
| C2 / implants / evasion | `c2-evasion/*` | in scope; C2 host and callbacks in scope or operator-owned |
| Destructive or data-modifying actions | the owning playbook | in scope; blast radius and rollback recorded |
| DoS / availability attacks | **excluded by design** | — not in the toolbox |

A condition is satisfied by the engagement record and the scope file, not by a chat message.

### Phase rules — session continuity

Run each phase in a fresh agent session when context grows: the engagement
directory carries all state. A new session resumes by reading `metadata.json`,
`scope.txt`, `findings.md`, and the target playbook — no conversation history
needed.

### Phase rules — egress

All tool traffic leaves exclusively through the WireGuard tunnel (fail-closed). The engagement
egress IP is verified and stamped into `metadata.json` at start, and out-of-scope destinations are
unreachable at the network layer: the gateway holds the scope allowlist and denies by default.
`kx` adds a pre-check on top — exit 3 when the tunnel is unhealthy, exit 2 when the target is out of
scope — but the network policy is the boundary, not the wrapper.

## Expected output

Nothing executable — this playbook is the rulebook. Success = every subsequent
phase conforming to it.

## Evidence

N/A (process playbook). Its own conformance is auditable in every evidence
package produced by later phases.

## Next phase

- → whichever phase playbook the engagement is on
- → `report-generation` at engagement end (M5)

## References

- Internal: `playbooks/_meta/engagement-start/SKILL.md`
- OWASP WSTG: https://owasp.org/www-project-web-security-testing-guide/
- MITRE ATT&CK: https://attack.mitre.org/
