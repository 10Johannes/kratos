---
name: siem-evasion
description: "Validate detection coverage (purple-team): map each technique to its expected telemetry source, run it in the lab, and record whether the SIEM alerted. Produces the detection-gap matrix; client log tampering is refused. Triggers: 'siem', 'detection', 'purple team', 'telemetry', 'event id', 'sysmon', 'alert gap', 'siem-evasion'."
attack: [T1562.006, T1070]
cwe: [CWE-778, CWE-693]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# SIEM Detection Validation

The deliverable is a matrix: **technique → expected telemetry → observed alert →
gap**. Evasion that succeeds without an alert is the finding; silencing the
client's SIEM is never part of this playbook.

## Preconditions

- Lab or contracted environment with a SIEM (owner's lab currently has no SIEM —
  run this in a lab with one, or validate on the client's stack with permission)
- Agreement on the techniques to test (a chain from `adversary-emulation` or a
  playbook list)
- Operator with access to the SIEM console for alert checks
- `engagement-conventions` read

## Phases

### Phase 1 — Telemetry inventory

Record what the environment collects:

| Source | Events |
|---|---|
| Windows Security | 4688 process creation, 4624/4625 logon, 4768/4769 Kerberos |
| Sysmon | 1 process, 3 network, 7 image load, 11 file create, 22 DNS |
| PowerShell | 4104 script block, 4103 module logging |
| Linux auditd | execve, connect, file writes |
| Network | DNS/proxy/Zeek/Suricata |
| Cloud | CloudTrail, Entra sign-in, K8s audit |

### Phase 2 — Run one technique

Execute a single technique from the approved list (e.g., LOLBin download,
Kerberoast, AS-REP roast, WAF-triggering payload) with a marker. Capture the
timestamp precisely.

### Phase 3 — Alert check

The operator searches the SIEM for the expected source in a ±10 minute window.
Record: fired (yes/no), rule name, and latency.

### Phase 4 — Build the gap matrix

| Technique | Expected source | Fired? | Rule/latency | Gap note |
|---|---|---|---|---|
| T1059.001 PowerShell | 4104/Sysmon 1 | no | none | script-block logging off |
| T1558.003 Kerberoast | 4769 RC4 | yes | "Kerberoast" | 12 min latency |
| T1190 WAF payload | WAF logs | no | none | logging disabled for path |

### Phase 5 — Report and recommendations

For each gap: the missing source/rule, the attack it enables, and a concrete
detection recommendation (rule logic in words, source to enable). This is the
purple-team value of the toolkit.

## Expected output

- Telemetry inventory
- Gap matrix with fired/no-fired + latency
- Detection recommendations

## Evidence

`evidence/siem-evasion-<stack>/`: the matrix, raw alert excerpts (redacted), and
README.

## PoC

**Detection-gap proof:**

- A technique executed in lab/approved scope with a marker
- The SIEM showing no alert (the finding) or the alert with latency
- Log and SIEM changes only under the preflight, with exported rules and a verified restore

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Disabling/altering logging or SIEM rules | permitted | rules exported before the edit, re-imported, diff verified |
| Testing on a production SIEM | permitted in scope | blast radius noted |
| Running further techniques | `adversary-emulation` | in scope + blast radius noted |

## Next phase

- → `report-generation` (detection gaps are client-actionable findings)
- → `adversary-emulation` for the next chain

## Definition of done

- [ ] Technique mapped to a telemetry source, run in lab, alert/no-alert recorded in the detection-gap matrix.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Client log tampering refused; lab-only validation does not guarantee SIEM coverage; event IDs vary by platform/Sysmon version.

## References

- MITRE ATT&CK data sources: https://attack.mitre.org/datasources/
- Sysmon configuration: https://learn.microsoft.com/sysinternals/downloads/sysmon
- red-book Defense Evasion (further reading, not copied): https://red.infiltr8.io/redbook/redteam/evasion/
