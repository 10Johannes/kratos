# Execution plan — the criticality slice (1.7 → 5.14 → 5.13)

Parent: `docs/plan-2026-12.md` (tasks **1.7**, **5.14**, **5.13**)
Effort: ~3 d · Risk: **low** — every change is additive or text-only, except one lint rule
Gate: `scripts/verify.ps1` must stay green after each step; a step is not done until it is

**Status: executed 2026-12-14.** Steps A, B and C landed. `verify.ps1` **60 pass / 0 fail / 0 skip**
(59 before, +1 for the criticality gate). `verify.sh` 12 checks, of which the gateway in-scope probe
fails on this machine — **pre-existing and environmental**: the WireGuard handshake is ~8 h stale, so
the tunnel is dark and both fetches return `000`. Confirmed by stashing every change and re-running
(identical failure). See "Outcome" at the end.

---

## Why this slice, and why this order

Kratos has the strongest impact framework of any project compared here — E0–E3 ladder, per-family
artifact table, Critical gate, downgrade triggers — and then caps it three ways:

1. **Six playbooks instruct the agent to stop at the marker.** That contradicts `AGENTS.md`
   ("Continue past the marker when the finding requires it and the target is in scope") and rule 1
   says conflicts are fixed by editing the repo. So the text is void but still present.
2. **No artifact is cheap to produce.** The ceilings that require an E3 artifact (`mass read`,
   `demonstrated value change`) have no technique anywhere in the toolkit.
3. **Nothing checks the claim.** Phase 5 is doctrine; `kratos-report.py` validates CVSS arithmetic
   but never asks whether the artifact exists.

The order follows the dependency: **remove the ceiling → give the agent something to reach for →
enforce that it reached it.** Doing 5.13 first would flag every real finding as unproven because
nothing yet produces the artifact. Doing 5.14 first would write techniques into files that still say
"never chain past".

### One sequencing note

`5.13` as written in the parent plan targets `scripts/findings.py`, which is task **2.1** in wave 4 and
does not exist yet. This slice runs ahead of it, so the check lands where the findings are already
parsed today — `scripts/kratos-state.py` — behind a small importable module. Task 2.1 then reuses the
module unchanged. Do **not** start 2.1 early for this.

---

## Step A — 1.7: purge the superseded policy text (0.5 d)

### A1. Replace the six blocks

Each file keeps a class-specific continuation sentence that names what "past the marker" means and
keeps the blast-radius condition. Nothing else in the file changes.

| File | Current line | Replace the sentence with |
|---|---|---|
| `playbooks/web/vuln-rce/SKILL.md` | 132 | Continue past the marker when the finding needs it and the target is in scope: shell stabilisation, file read/write and post-exploitation are available under the continuation conditions in `engagement-conventions`. Record `KRATOS_BLAST_RADIUS` (and `KRATOS_ROLLBACK` where reversible) before a command that changes state on the target. |
| `playbooks/web/vuln-idor/SKILL.md` | 149 | Continue past the controlled-account retrieval when the finding needs it and the target is in scope: mass enumeration, writes and deletes on other objects, and vertical escalation are available under the continuation conditions. Record the blast radius before a write or a mass run. |
| `playbooks/web/vuln-sqli/SKILL.md` | 155 | Continue past database names when the finding needs it and the target is in scope: table contents, file read/write and OS interaction are available under the continuation conditions. Record the blast radius before extraction. |
| `playbooks/web/vuln-ssrf/SKILL.md` | 165 | Continue past the canary when the finding needs it and the target is in scope: internal service enumeration and credential use against internal APIs are available under the continuation conditions. Record the blast radius before an internal sweep. |
| `playbooks/web/vuln-xss/SKILL.md` | 177 | Continue past the marker when the finding needs it and the target is in scope: token replay, session takeover and CSRF-equivalent actions are available under the continuation conditions. The victim is a controlled account or the operator; a real user is refused. |
| `playbooks/web/vuln-auth-session/SKILL.md` | 192 | Continue past the own-account marker when the finding needs it and the target is in scope: 2FA bypass execution and cross-account session takeover are available under the continuation conditions, against operator-provided accounts. A customer's second factor is refused. |

The two sentences that mention a victim or a second factor carry the Refusals constraint inline —
`vuln-xss` and `vuln-auth-session` — because those are the two classes where "continue" could be
misread as permission to aim at a real person.

### A2. Add the guard so it cannot come back

In `scripts/lint-playbooks.py`, add next to the other module constants (after `INTENSITY`):

```python
# Text that caps continuation. Superseded by AGENTS.md "Execution authority"; a playbook that
# still carries it contradicts the governing policy, and rule 1 says that is fixed by editing the
# repo, not by deviating at runtime.
SUPERSEDED = (
    (re.compile(r"never chain past", re.I),
     "superseded: continuation is permitted when the finding requires it (AGENTS.md)"),
    (re.compile(r"even when the next step looks safe", re.I),
     "superseded: remove the ceiling, keep the blast-radius condition"),
    (re.compile(r"do not chain past", re.I),
     "superseded: continuation is permitted when the finding requires it (AGENTS.md)"),
)
```

and inside `check_playbook()`, after the exploitation-section block (currently ending at line 152):

```python
    for rx, msg in SUPERSEDED:
        if rx.search(body):
            issues.append((ERROR, f"{domain}/{name}: {msg}"))
```

Search `body`, not `low` — `low` in that function is the list of lowercased *headings* (line 140), not
the lowercased body. The patterns carry `re.I`, so no preprocessing is needed.

### A3. Acceptance

```bash
grep -rn "Never chain past" playbooks/        # must return nothing
grep -rni "even when the next step looks safe" playbooks/   # nothing
python scripts/lint-playbooks.py              # 70 checked, 0 errors
```

Negative test — prove the rule bites:

```bash
printf '\nNever chain past the marker.\n' >> playbooks/web/vuln-rce/SKILL.md
python scripts/lint-playbooks.py              # must FAIL on vuln-rce
git checkout playbooks/web/vuln-rce/SKILL.md
```

---

## Step B — 5.14: non-exfiltrating impact artifacts (1.5 d)

The Refusals already allow "a marker, a count, a schema or a hash" as proof. Nothing in the toolkit
uses that permission, which is why ceilings stall at E2. These artifacts reach the true ceiling
**without moving a single client record**.

### B1. `playbooks/_meta/exploit-chains/SKILL.md` — insert into Phase 4

Insert immediately after the family artifact table (between the row ending `Spreadsheet / export` and
the **"Shell chains get an extra rule"** paragraph at line 148):

```markdown
### Non-exfiltrating artifacts

When the family's E3 artifact would mean moving client data, prove the impact a different way. The
Refusals permit "a marker, a count, a schema or a hash":

| Family | Artifact instead of the data | Reaches |
|---|---|---|
| Mass read (IDOR / BOLA) | count of reachable objects + the response schema + a sha256 per row; **the rows are not stored** | Critical |
| Arbitrary file read | sha256 + size + the first 16 bytes of a file the test account cannot read | Critical |
| RCE / command execution | `id` output + a unique file write + the sha256 of that file | Critical |
| Business logic / race | before/after balance or quantity on a disposable account — the **delta**, not the ledger | Critical with a value delta |
| Cloud / IMDS | the role ARN + one API call that succeeds; no credential material retained | Critical |
| ATO | an action only the victim could authorise, performed from the attacker session | Critical |

Record which artifact was used in the `C-` entry. `impact.txt` holds the artifact, never the data it
stands for.
```

### B2. PoC sections — one line each

Insertion points confirmed in this tree:

| Playbook | `## PoC` at | Add |
|---|---|---|
| `vuln-rce` | line 113 | `id` + `touch /tmp/pwned-<id>` and the sha256 of that file — the E3 artifact, without reading anything |
| `vuln-idor` | line 132 | Mass read without data: fetch N ids, record the **count**, the response **schema** and a **sha256 per row**, then delete the bodies |
| `vuln-lfi` | line 140 | Arbitrary read proven by **sha256 + size**, not the file content |
| `vuln-business-logic` | line 107 | Value delta on a disposable account: the two requests, before/after state, the delta |

Do not touch the existing marker PoCs. These are additive lines under the same heading.

### B3. Acceptance

- `exploit-chains` Phase 4 contains the new table; `lint-playbooks.py` still 0 errors
  (the file must keep its required sections).
- Each of the four playbooks names its new artifact in the `## PoC` section.
- A read-through check: every row of the new table maps to a line in a `vuln-*` PoC section, so
  `exploit-chains` is not promising a technique no playbook supplies.

---

## Step C — 5.13: mechanical criticality check (1 d)

### C1. New module

`scripts/kratos_criticality.py` — importable, no CLI, no network, stdlib only:

```python
"""Criticality gate: a severity claim must carry the artifact that earns it.

Reads the entries kratos-state.py already parses. Pure functions so the report, the state build and
(later) findings.py lint can share one implementation.
"""

# A Critical entry must have an artifact on disk. High without one is a warning, not an error:
# a confirmed IDOR read is legitimately High with no `impact.*`.
GATED = {"critical"}
WARNED = {"high"}

SELF_ONLY = (
    r"\bself[- ]xss\b",
    r"\bown account\b",
    r"\btest account only\b",
    r"\bonly the tester'?s own\b",
)


def missing_artifact(entry, engagement):
    """Return a reason string, or None when the entry is fine."""
    sev = (entry.get("severity") or "").lower()
    if sev not in GATED and sev not in WARNED:
        return None
    rung = (entry.get("rung") or "").upper()
    if rung == "E0-NEGATIVE":
        return None
    ev = entry.get("evidence")
    if not ev:
        return "no Evidence: path"
    d = engagement / ev
    if not d.is_dir():
        return f"evidence directory missing: {ev}"
    if sev in GATED and not any(d.glob("impact.*")):
        return f"Critical with no impact.* artifact in {ev}"
    return None


def self_only_capped(entry):
    """True when a High/Critical entry describes impact that only lands on the tester."""
    import re
    sev = (entry.get("severity") or "").lower()
    if sev not in GATED and sev not in WARNED:
        return False
    text = " ".join(str(entry.get(k) or "") for k in ("title", "class", "notes")).lower()
    return any(re.search(p, text) for p in SELF_ONLY)
```

Guard rails baked in: `E0-negative` is never gated (a closed question is not a claim), `High` only
warns, and the self-only test reads title/class/notes rather than the body so a passing mention of
"self-XSS" in a chain narrative cannot demote a real finding.

### C2. Wire into the state build

In `scripts/kratos-state.py`, where an entry is finalised into `findings.json`, set:

```python
reason = crit.missing_artifact(entry, ENGAGEMENT_DIR)
entry["artifact_missing"] = reason
if crit.self_only_capped(entry):
    entry["self_only"] = True
```

`ENGAGEMENT_DIR` is the per-engagement path the script already resolves.

### C3. Surface in the report

In `scripts/kratos-report.py`, add a **Criticality** subsection under the findings section:

```
### Criticality
- F-03 — Critical — **artifact missing**: Critical with no impact.* artifact in evidence/vuln-sqli-param/
- F-07 — High — no impact artifact (acceptable; state the ceiling in the entry)
- C-01 — Critical — artifact present: evidence/chain-C-01/impact.txt
```

A `self_only` entry additionally prints `— capped: impact lands only on the test account`.

Nothing is auto-demoted. The report states the gap; the operator edits the heading, as Phase 5 of
`exploit-chains` already requires ("takes severity from the heading on every rebuild").

### C4. Verify cases

Add three checks to both `verify.ps1` and `verify.sh` (they move to `checks.json` in task 1.1):

| Case | Setup | Expect |
|---|---|---|
| Critical without artifact | fixture engagement, `## F-99 x — Critical` with `Evidence: evidence/x/` and an empty dir | build sets `artifact_missing`; report prints it |
| Critical with artifact | add `impact.txt` to that dir | flag clears |
| Self-only cap | `## F-98 self-XSS in profile — High` | `self_only` true; report prints the cap |

Fixtures live under a throwaway `_verify-<random>` engagement and are removed at the end, matching the
existing scope-matrix pattern in `verify.sh`.

### C5. Acceptance

```bash
python scripts/kratos-state.py build          # findings.json gains artifact_missing / self_only
python scripts/kratos-report.py --engagement _verify-xyz   # Criticality section renders
./scripts/verify.sh                           # all pass, 3 new cases
```

---

## Final gate

```bash
grep -rn "Never chain past" playbooks/ && echo FAIL
python scripts/lint-playbooks.py
python scripts/check-refs.py
python scripts/kratos-state.py build
./scripts/verify.sh
```

Then a read-through of the deliverable on the last real engagement: every `Critical` in
`report/` must name an artifact that exists on disk, and every `High` without one must state its
ceiling.

---

## Rollback

Every change is additive or text-only. No data migration, no schema change to existing keys —
`artifact_missing` and `self_only` are new optional fields, and readers that do not know them ignore
them.

- Step A: `git checkout playbooks/web/vuln-*/SKILL.md scripts/lint-playbooks.py`
- Step B: `git checkout playbooks/_meta/exploit-chains/ playbooks/web/vuln-*/SKILL.md`
- Step C: `git rm scripts/kratos_criticality.py` + revert the two call sites; the fields simply stop
  appearing in `findings.json` on the next build

If C proves noisy on a real engagement, the safe degradation is to flip `GATED` to `set()` — the
report then lists artifacts without failing anything. Do not delete the module.

---

## What this unlocks

| Now | After |
|---|---|
| Six playbooks tell the agent to stop | One uniform continuation rule, class-specific about what "past" means |
| No cheap E3 artifact exists | Count/schema/hash, file hash, `id` + file write, value delta |
| "Critical" is a heading | "Critical" is a heading plus a file that must exist |
| Self-XSS can be filed High | Capped at Informational |

Next slice after this: **2.1 + 2.2** (findings schema and SARIF), which reuses
`kratos_criticality.py` instead of re-deriving the gate, then **2.3** to make `verified` mean what it
says.

---

## Outcome

### What landed

| Step | Files | Result |
|---|---|---|
| A (1.7) | 6 `SKILL.md`, `lint-playbooks.py` | `grep -rn "Never chain past" playbooks/` → nothing. Deny-list proven by a negative test: appending the phrase makes lint report `1 error(s)` and `FAIL`; restoring returns `OK` |
| B (5.14) | `_meta/exploit-chains`, `vuln-rce`, `vuln-idor`, `vuln-lfi`, `vuln-business-logic` | Non-exfiltrating artifact paragraph in Phase 4; four PoC sections gained their E3 line. Lint 70/0, refs 279 resolve |
| C (5.13) | `kratos_criticality.py` (new), `kratos-state.py`, `kratos-report.py`, `verify.ps1`, `verify.sh` | `artifact_missing` / `self_only` on each entry; **Criticality** section in the report; one new check in both harnesses |

### The dry run — why it was worth doing before enforcing

Built every engagement in the tree: **5 engagements, 17 entries, 1 flagged.**

```
127-0-0-1                 F-01 [critical] Critical with no impact.* in evidence/vuln-sqli-login/
e-sim-cloud               clean (6)
europalegarda-com         clean (3)
igatecloud-7-eleven-com-ph clean (0)
nauticaloptionslms-com    clean (7)
```

The single flag is correct, not a false positive: that finding records the SQLi auth bypass
(`401` → `200` with an admin JWT) but never performs an admin action with the token. Under the
`Auth / ATO` row of the artifact table that is E2, not E3 — so a **Critical** claim is one rung above
its evidence. The gate found exactly the case it was built for, on the first run, and stayed silent
on the other 16.

That is the argument for observation-first: had the gate been wired straight into CI, this one entry
would have been the only thing standing between a green pipeline and the real state of the tree.

### The one flag, resolved the same day

The flag was real and is now closed on the merits, not by demotion. The lab target was brought up on
loopback inside the gateway namespace (`--network container:kratos-vpn-gateway`, which is where
`kratos-tools` already lives via `network_mode: service:vpn-gateway`), and the proof ran through `kx`
under `KRATOS_LAB_MODE=1 KRATOS_EGRESS_OFFLINE=1`. The ledger recorded `egress_bypass: true` with
`scope_check: "enforced"` — lab mode skips the **egress** pre-check and does not touch scope.

| # | Request | Result |
|---|---|---|
| 1 | `POST /rest/user/login`, invalid credentials | 401 `Invalid email or password.` |
| 2 | `POST /rest/user/login`, `email = "' OR 1=1--"` | 200 + 732-char token |
| 3 | `GET /api/Users` **without** the token | **401** |
| 4 | `GET /api/Users` **with** the token | **200**, 20 records |

Claims decode to `id=1 email=admin@juice-sh.op role=admin`. Steps 3→4 are the point: the same URL
answers 401 and 200 depending only on the token, so the token authorises rather than merely exists.
The body from step 4 was hashed (`b0db3a8d…bb7f`, 5793 bytes) and deleted — the non-exfiltrating form
from step B, used on its first real finding.

`findings.md` gained `- Rung: E3` and an `Impact:` line; `impact.txt` holds the artifact. Rebuild
clears `artifact_missing`, and the report's Criticality section disappears because there is nothing
unbacked left. **All 5 engagements, 17 entries, 0 unbacked.** The lab container was destroyed at the
end, which rotates the signing secret and invalidates the token in the evidence.

### A trap worth encoding later

`GET /rest/user/whoami` answers **200 anonymously** on Juice Shop. It looked like the obvious
authorization artifact and proved nothing — the first probe returned `{"user":{}}` and would have
been filed as success by a less careful run. The lesson is the same one ARTEX states for BOLA: *a
200 is not proof*. Generalise it when the token budget allows:

> An endpoint that answers 200 without the credential is not an authorization artifact, whatever it
> returns. The artifact is a **401 → 200** transition on the same URL, or an action the anonymous
> caller is refused.

`_meta/exploit-chains` is at 17,998 of 18,000 chars, so this belongs with task **5.15**'s trim/split,
not as a ninth-hour append.

### Two things the work surfaced

1. **`_meta/exploit-chains` is now at 17,998 of its 18,000-char lint budget.** The first draft added
   a second six-row table, which pushed it to 18,600 and tripped the warning; collapsing it to a
   paragraph duplicated less and fit. Task **5.15** adds six more chain templates to the same file
   and will therefore break the budget — it must ship with a trim or a split into
   `_meta/exploit-chains/templates.md`. Recorded in the parent plan.
2. **`verify.sh` is environment-fragile in a way `verify.ps1` is not.** Its gateway probe fails on a
   stale tunnel and reports `VERIFY FAILED`, where the PowerShell harness passed the same probe in
   the same session. Not a defect introduced here, but it is exactly the divergence task **1.1**
   (one check list, two runners) removes.

### Unrelated working-tree changes

`scripts/kx.sh` and `scripts/kratos-auth.py` were already modified before this slice and were left
untouched. Do not attribute them to this work.

