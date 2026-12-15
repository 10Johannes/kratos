---
name: c2-frameworks
description: "Run approved command-and-control operations with Sliver or Metasploit: listener design, session establishment in a lab or contracted scope, marker check-in, and teardown. Persistence and production use are in scope. Triggers: 'c2', 'command and control', 'sliver', 'metasploit', 'meterpreter', 'implant', 'listener', 'beacon', 'session', 'c2-frameworks'."
attack: [T1071, T1105]
cwe: [CWE-693]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# C2 Frameworks

Command-and-control for approved red-team work. The core image ships the
framework tools only in the **full profile** (`.\scripts\build-image.ps1 -Profile full`);
the engagement scope authorizes their use.

## Preconditions

- C2 use covered by the engagement scope; production deployment only with blast radius and rollback recorded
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

The record is enforced, not advisory: `kx` refuses new C2-class commands (exit 5) while
`sessions.json` holds a session with `"status": "open"`. Open the record when the session starts and
close it only when killed, removed and verified are all true:

```bash
python scripts/c2-session.py open --label lab-box --target 10.0.0.5 --tool sliver
python scripts/c2-session.py close S-01 --killed --removed --verified --note "listener stopped, implant removed"
python scripts/c2-session.py list
```

A close with flags missing prints which teardown step is unconfirmed, and `kratos.ps1 accounting`
reports any session still open. Never leave the record open to "finish later" — that is the exact
failure this gate exists to prevent.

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
| Persistence / implant survival | permitted in scope | teardown recorded |
| Credential theft via C2 | `ad-*` post-exploit path | in scope + blast radius noted |
| Lateral movement | `net-pivoting-tunnels` | in scope + blast radius noted |
| Production deployment | permitted in scope | blast radius and rollback plan recorded |

## Next phase

- → `adversary-emulation` for ATT&CK-aligned chains
- → `siem-evasion` for detection validation
- → `report-generation`

## Definition of done

- [ ] Listener/implant designed in scope, marker check-in recorded, session closed with killed/removed/verified teardown flags.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- C2 infrastructure is operator-owned; no persistence or production use; an open session blocks new C2 commands in kx until teardown.

## References

- Sliver: https://github.com/BishopFox/sliver
- Metasploit: https://docs.metasploit.com/
- red-book Command & Control (further reading, not copied): https://red.infiltr8.io/redbook/redteam/
