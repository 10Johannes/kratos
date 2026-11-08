---
name: adversary-emulation
description: "Execute ATT&CK-aligned multi-stage chains from the intel library in a lab: map a chain to playbooks, run it end to end, capture telemetry expectations, and report detection gaps. Lab-scoped emulation. Triggers: 'adversary emulation', 'attack chain', 'ttp chain', 'red team simulation', 'emulation', 'kill chain', 'adversary-emulation'."
attack: [T1078]
risk: high
intensity: [stealth, balanced, aggressive]
---

# Adversary Emulation

Runs a chosen chain from `intel/attack-chains.json` in a lab to validate both
the toolkit and the defenders' telemetry. Each step keeps its own gate; the
chain is a plan, not an authorization.

## Preconditions

- Lab or contracted environment (no production emulation)
- The chain's playbooks exist and their gates are understood
- Approved credentials/sessions for the chain's steps
- Operator watching the run (time-boxed)
- `engagement-conventions` read

## Phases

### Phase 1 — Select and scope the chain

```bash
# host level: list chains and their techniques
docker exec kratos-tools bash -lc 'jq -r ".chains[] | \"\(.id) :: \(.name) :: \(.path | join(\" -> \"))\"" /engagements/current/intel/attack-chains.json 2>/dev/null || jq -r ".chains[].id" /workspace/intel/attack-chains.json 2>/dev/null || echo "copy intel/ into the engagement or read it from the toolkit"'
```

Pick one chain; write the explicit step list and the approval for each gated
step.

### Phase 2 — Execute step by step

Follow the chain's `path` array, reading each playbook. Between steps:

- verify the previous step's evidence is saved
- verify the next step's gate is passed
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

**Chain completion in lab:**

- Every step's marker evidence (identity output, proof pair, lab artifact)
- No production execution, no persistence

Demonstrate, document, stop.

## Escalation gate

| Capability reached | Route | Requires |
|---|---|---|
| Any gated step in the chain | that step's playbook gate | explicit operator instruction |
| Production execution | **refused** | never |
| Persistence/implant survival | **refused** | never |

## Next phase

- → `siem-evasion` for per-technique detection validation
- → `report-generation`

## References

- MITRE ATT&CK: https://attack.mitre.org/
- intel/attack-chains.json (this toolkit)
- red-book (further reading, not copied): https://red.infiltr8.io/redbook/
