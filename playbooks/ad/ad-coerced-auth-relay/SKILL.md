---
name: ad-coerced-auth-relay
description: "Test authentication coercion and NTLM relay: LLMNR/NBT-NS/mDNS/DHCPv6 poisoning, coercion via coerce_plus (PetitPotam/DFSCoerce/PrinterBug), and relay to LDAP/ADCS HTTP endpoints. Capture/relay proof only; ADCS abuse and account takeover are in scope. Triggers: 'responder', 'mitm6', 'ntlmrelayx', 'coerce', 'petitpotam', 'printerbug', 'df scoerce', 'ntlm relay', 'llmnr poisoning', 'ad-coerced-auth'."
attack: [T1557.001, T1187]
cwe: [CWE-294, CWE-522]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# Coerced Authentication & NTLM Relay

Poisoning and coercion require a position **on the target's LAN**. The sandbox
is remote, so these commands execute on an approved foothold or a
client-authorized internal host — never from the sandbox. The proof is a
captured authentication or a relay to a controlled listener.

## Preconditions

- Engagement initialized; the internal network is in `scope.txt`
- `engagement-conventions` read
- An approved foothold on the target LAN (`net-reverse-shells` gate passed) **or** a client-provided internal test host
- Relay target identified: LDAP, LDAPS, SMB, HTTP enrollment (ESC8)
- `kratos-tools` sandbox up for `nxc` coercion checks

## Phases

### Phase 1 — Coercion check (from the sandbox, no poisoning yet)

```bash
# host level: one PowerShell-safe line; coerce_plus attempts safe coercion methods
docker exec kratos-tools bash -lc 'nxc smb TARGET -u USER -p PASS -d DOMAIN.LOCAL -M coerce_plus 2>&1 | tee /workspace/logs/ad-coerced-auth-relay/coerce-check.txt'
```

Record which coercion method responds (PetitPotam, DFSCoerce, PrinterBug).

### Phase 2 — Poisoning on the LAN (foothold)

These run on the foothold (execution host), not in the sandbox:

- `responder -I eth0 -dwv` — LLMNR/NBT-NS/mDNS poisoning
- `mitm6 -d domain.local` — DHCPv6/NDP spoofing
- `ntlmrelayx.py -tf relay-targets.txt -smb2support` — relay listener

```bash
# operator runs these via ssh to the foothold; capture the output path
ssh user@FOOTHOLD 'responder -I eth0 -dwv > /tmp/responder.log 2>&1 &'
```

PoC: a captured NetNTLMv2 hash in the responder log (redacted in the report),
or a relayed authentication reaching the controlled listener.

### Phase 3 — Relay (careful target selection)

Relay targets must be hosts where NTLM auth grants something read-only:

- LDAP: relay of a machine account to create a computer object (RBCD setup) — **gate**
- ADCS HTTP enrollment (ESC8): relay to request a certificate — **gate**
- SMB signing disabled hosts: relay to a marker command — **gate**

For the PoC, relay to a listener you control and stop at "authentication
received".

### Phase 4 — Teardown

Stop responder/mitm6, remove relay targets, and record the timeline. Poisoning
left running affects the client network — always stop it.

## Expected output

- Coercion method that responded
- Captured authentication (hash redacted) or relay-received proof
- Timeline of poisoning start/stop

## Evidence

`evidence/ad-coerced-auth-relay-<segment>/`: coercion output, responder log
excerpt, relay proof, and README with execution host and teardown.

## PoC

**Capture proof only:**

- One coerced/captured authentication, redacted
- Relay reaching a controlled listener, no privilege obtained

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Relaying to LDAP to create/modify objects | `ad-privesc-lateral` | in scope + blast radius noted |
| Relaying to ADCS for a certificate | `ad-certificate-services` | in scope + blast radius noted |
| Relaying to SMB for command execution | post-exploit path | in scope + blast radius noted |
| Sustained poisoning of the client LAN | time-boxed | permitted in scope; poisoning window and rollback recorded |

## Next phase

- → `ad-certificate-services` for ESC8 chains
- → `ad-privesc-lateral` for RBCD/delegation paths
- → `report-generation`

## Definition of done

- [ ] Capture/relay proof saved (request/response, hash or relay output) for in-scope hosts; no persistence left.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Relay depends on signing/EPA settings on the target; poisoning affects shared networks and stops before third-party traffic.

## References

- Responder: https://github.com/lgandx/Responder
- mitm6: https://github.com/dirkjanm/mitm6
- Impacket ntlmrelayx: https://github.com/fortra/impacket
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/
