---
name: c2-frameworks
description: "Run approved command-and-control operations with Sliver or Metasploit: listener design, session establishment in a lab or contracted scope, marker check-in, and teardown. Persistence and production use are in scope. Triggers: 'c2', 'command and control', 'sliver', 'metasploit', 'meterpreter', 'implant', 'listener', 'beacon', 'session', 'c2-frameworks'."
attack: [T1071, T1105]
risk: high
intensity: [stealth, balanced, aggressive]
---

# C2 Frameworks

Command-and-control for approved red-team work. The core image ships the
framework tools only in the **full profile** (`.\scripts\build-image.ps1 -Profile full`);
the lab or contracted engagement must authorize their use explicitly.

## Preconditions

- **Written approval** for C2 use in the contracted scope (production use is never implicit)
- A callback/redirector host under operator control (VPS; infra pending per owner)
- Target in `scope.txt`; execution vector already approved (`net-reverse-shells` gate passed)
- Full-profile image built (`kratoos-tools:full-v1`) or the tool explicitly available
- `engagement-conventions` read

## Phases

### Phase 1 — Design the listener

| Decision | Guidance |
|---|---|
| Transport | HTTPS/DNS over a domain you control; avoid raw IP callbacks where possible |
| Redirector | optional domain-fronting/CDN layer; document the trust chain |
| Implant profile | no persistence, no lateral actions, marker tasking only |
| Lifetime | time-boxed to the engagement window |

Record: transport, domain, port, redirector, kill date.

### Phase 2 — Start the listener (operator host)

Run on the operator-controlled callback host, not the sandbox:

- Sliver: `sliver-server`, then `mtls`/`https` listener
- Metasploit: `msfconsole -q`, `use multi/handler`, set `LHOST/LPORT`

Capture the listener start time and configuration in the engagement notes.

### Phase 3 — Establish a session (lab/contracted only)

Deliver the implant through the approved execution vector. The first check-in is
the PoC:

```
whoami; hostname
```

Capture the session log, check-in time, and the marker task output.

### Phase 4 — Tasking discipline

- Only marker tasks (`whoami`, `id`, `hostname`) until the next gate
- No persistence modules, no credential theft, no lateral movement from the C2
- Keep the session count minimal; kill idle sessions promptly

### Phase 5 — Teardown

- Kill sessions and listeners
- Record the full timeline (start, check-ins, teardown)
- Remove implants/artifacts from the lab or contracted hosts

## Expected output

- Listener configuration + start/stop timestamps
- Session check-in with `whoami`/`hostname` output
- Teardown confirmation

## Evidence

`evidence/c2-frameworks-<engagement>/`: listener config (redacted), session log,
marker output, teardown record.

## PoC

**Session check-in + identity only:**

- A single session returning `whoami`/`hostname`
- No persistence, no credential access, no lateral movement

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Persistence / implant survival | **refused in this toolkit** | never (separate contracted action) |
| Credential theft via C2 | `ad-*` post-exploit path | in scope + blast radius noted |
| Lateral movement | `net-pivoting-tunnels` | in scope + blast radius noted |
| Production deployment | **refused** | written approval, separate engagement design |

## Next phase

- → `adversary-emulation` for ATT&CK-aligned chains
- → `siem-evasion` for detection validation
- → `report-generation`

## References

- Sliver: https://github.com/BishopFox/sliver
- Metasploit: https://docs.metasploit.com/
- red-book Command & Control (further reading, not copied): https://red.infiltr8.io/redbook/redteam/
