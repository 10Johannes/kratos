---
name: evasion-linux
description: "Assess Linux defense-evasion surfaces in a lab: auditd/journald state, shell-history hygiene, process renaming, and log-awareness mapping. Inventory and lab execution only; client log tampering is refused. Triggers: 'linux evasion', 'auditd', 'journald', 'history', 'process hiding', 'log evasion', 'evasion-linux'."
attack: [T1562, T1070]
cwe: [CWE-693]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Linux Defense Evasion

Inventory of telemetry and the techniques that reduce it. On client systems this
playbook documents; it does not delete logs or tamper with audit.

## Preconditions

- Approved execution on a Linux host (lab preferred)
- Target in `scope.txt`; `engagement-conventions` read
- Shell access through the approved path

## Phases

### Phase 1 — Telemetry inventory (read-only)

```
systemctl status auditd --no-pager 2>/dev/null | head -5
auditctl -l 2>/dev/null | head -20
journalctl --disk-usage 2>/dev/null
ps -eo pid,comm,args --sort=-pcpu | head -10
```

Record: auditd rules present, journal persistence, Sysmon-for-Linux/Wazuh
agents, and process-monitoring tooling.

### Phase 2 — History and shell hygiene (lab)

- `unset HISTFILE; export HISTFILE=/dev/null` for interactive sessions
- Note that command-line arguments remain visible in `/proc/<pid>/cmdline`
  unless renamed — document as a detection limitation, not a bypass

### Phase 3 — Process presentation (lab)

- `exec -a` renaming and copies of binaries under different names are detectable
  via inode/parent path; record what the lab telemetry catches
- Do not attempt `/proc` over-mounting on client hosts (root + tampering)

### Phase 4 — Log awareness (do not tamper)

- Which log sources exist: auditd, journald, syslog, application logs
- What a technique *should* generate (execve audit record, journal entry)
- **Never clear or modify logs on client systems** — that destroys evidence and
  violates the engagement contract

### Phase 5 — Detection map

For each technique: expected source (auditd key, journal unit, EDR) → observed
in lab → gap. Feed `siem-evasion`.

## Expected output

- Telemetry inventory per host
- Lab results for hygiene/presentation techniques
- Detection map with gaps

## Evidence

`evidence/evasion-linux-<host>/`: inventory output, lab transcripts, detection
map.

## PoC

**Inventory + lab markers only:**

- Telemetry state
- Lab-only hygiene commands with marker output
- Log modification only under the preflight, with the originals preserved as evidence

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Clearing/altering logs | permitted | original logs copied to evidence and handed to the client first |
| auditd rule removal | permitted | rule set exported, re-imported, diff verified |
| Kernel-level evasion | permitted | lab or windowed host; snapshot |
| Lab-only log experiments | `siem-evasion` | explicit agent decision, in scope |

## Next phase

- → `siem-evasion`
- → `report-generation`

## Definition of done

- [ ] Auditd/journald/history/process state inventoried with lab evidence; no client log tampering.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Inventory and lab execution only; client log tampering refused; results vary by distro and audit configuration.

## References

- auditd: https://man7.org/linux/man-pages/man8/auditd.8.html
- MITRE ATT&CK indicator removal: https://attack.mitre.org/techniques/T1070/
- red-book Defense Evasion (further reading, not copied): https://red.infiltr8.io/redbook/redteam/evasion/
