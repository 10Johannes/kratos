---
name: adversary-emulation
description: "Execute ATT&CK-aligned multi-stage chains from the intel library in a lab: map a chain to playbooks, run it end to end, capture telemetry expectations, and report detection gaps. Lab-scoped emulation. Triggers: 'adversary emulation', 'attack chain', 'ttp chain', 'red team simulation', 'emulation', 'kill chain', 'adversary-emulation'."
attack: [T1078]
cwe: [CWE-693]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Adversary Emulation

Runs a chosen chain from `intel/attack-chains.json` in a lab to validate both
the toolkit and the defenders' telemetry. Each step carries its own continuation
condition; the chain is a plan, and the engagement scope is what authorizes it.

## Preconditions

- Lab or contracted environment; a production target only when it is in `scope.txt`
- The chain's playbooks exist and their continuation conditions are known
- Credentials/sessions for the chain's steps, consistent with the scope
- Operator watching the run (time-boxed)
- `engagement-conventions` read

## Phases

### Phase 1 — Select and scope the chain

```bash
# host level: list chains and their techniques
docker exec kratos-tools bash -lc 'jq -r ".chains[] | \"\(.id) :: \(.name) :: \(.path | join(\" -> \"))\"" /workspace/intel/attack-chains.json 2>/dev/null || echo "copy intel/ into the engagement or read it from the toolkit"'
```

Pick one chain; write the explicit step list and, for each step, its precondition
check — target in `scope.txt`, blast radius noted, rollback recorded where
reversible.

### Phase 2 — Execute step by step

Follow the chain's `path` array, reading each playbook. Between steps:

- verify the previous step's evidence is saved
- verify the next step's continuation condition holds (target in scope, blast radius recorded)
- record the timestamp for telemetry correlation

### Phase 3 — Capture telemetry expectations

For each step, note the expected detection source (EventID/Sysmon/auditd/EDR/
WAF). The operator checks the SIEM for each.

### Phase 4 — Gap analysis

Produce a chain table:

| Step | Technique | Playbook | Expected alert | Observed | Gap |
|---|---|---|---|---|---|
| … | … | … | … | yes/no | … |

"Attack succeeded, no alert" is the finding — that is the value of emulation.

### Phase 5 — Teardown and report

Revert lab state, kill sessions/listeners, and feed both the toolkit findings
and the detection gaps into `report-generation`.

## Expected output

- Chain execution log with step timestamps
- Telemetry correlation table
- Detection-gap findings

## Evidence

`evidence/adversary-emulation-<chain>/`: step logs, timing table, gap analysis.

## PoC

**Chain completion:**

- Every step's proof evidence (identity output, proof pair, lab artifact)
- Persistence only where the chain requires it, with the teardown recorded

Prove first, then continue as the chain and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Any step in the chain | that step's playbook | target in `scope.txt`; blast radius and rollback recorded |
| Production execution | the target's own playbooks | permitted when the production asset is in scope and the engagement covers emulation |
| Persistence / implant survival | `c2-frameworks` | in scope; teardown and cleanup recorded |

## Next phase

- → `siem-evasion` for per-technique detection validation
- → `report-generation`

## Definition of done

- [ ] Chain mapped to playbooks, lab steps executed with telemetry expectations, detection-gap table saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Lab-scoped only; production execution and log tampering are refused; templates do not imply client detection coverage.

## References

- MITRE ATT&CK: https://attack.mitre.org/
- intel/attack-chains.json (this toolkit)
- red-book (further reading, not copied): https://red.infiltr8.io/redbook/
