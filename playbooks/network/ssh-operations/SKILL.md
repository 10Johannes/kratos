---
name: ssh-operations
description: "SSH operational hygiene for engagements: key handling, jump hosts (ProxyJump), connection multiplexing, local/remote/dynamic tunnels, known_hosts and history hygiene, and teardown. Use whenever an engagement relies on SSH access. Triggers: 'ssh', 'proxyjump', 'jump host', 'controlmaster', 'ssh tunnel', 'known_hosts', 'ssh key', 'ssh-operations'."
attack: [T1021.004]
cwe: [CWE-522]
last_reviewed: 2026-12-15
risk: medium
intensity: [stealth, balanced, aggressive]
---

# SSH Operations

Consistent, quiet SSH usage across an engagement: no host-key leakage into
your own known_hosts, no shell history on shared hosts, multiplexed sessions,
and tunnels that are easy to tear down. Tunnel usage against internal networks
is covered by `net-pivoting-tunnels`; this playbook is the hygiene layer.

## Preconditions

- SSH access in scope (a foothold or a contracted test host)
- A keypair dedicated to the engagement (never a personal key)
- `engagement-conventions` read

## Phases

### Phase 1 — Connection hygiene

```bash
# host level: no host-key persistence, no local history for the session
docker exec kratos-tools bash -lc 'ssh -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR user@TARGETHOST "id"'
```

Rules:

- Dedicated key per engagement; keep it out of the repo (it lives with the engagement or in the operator's vault)
- `UserKnownHostsFile=/dev/null` unless the client requires strict pinning (then pin deliberately and document it)
- On the target: `unset HISTFILE; export HISTFILE=/dev/null` before any work
- Never enable agent forwarding to untrusted hosts

### Phase 2 — Multiplexing (one TCP connection, many sessions)

```bash
# host level: master connection
docker exec kratos-tools bash -lc 'ssh -M -S /tmp/ssh-ENGID.sock -fN user@TARGETHOST && ssh -S /tmp/ssh-ENGID.sock NONE "id"'
```

Reuse the socket for scp/sftp (`-o ControlPath=/tmp/ssh-ENGID.sock`) to avoid
repeated authentication and reduce alert volume.

### Phase 3 — Jump chains

```bash
# host level: end-to-end encrypted through two jumps, no shell on the middle hosts
docker exec kratos-tools bash -lc 'ssh -J jump1@HOST1,jump2@HOST2 user@FINALHOST "id"'
```

Prefer ProxyJump over nested `ssh` sessions on intermediate hosts — it keeps
credentials off the pivots and is easier to audit.

### Phase 4 — Tunnels (pointer)

Local/remote/dynamic forwarding details, SOCKS usage, and reachability proofs
live in `net-pivoting-tunnels`. Establish tunnels there, not ad hoc.

### Phase 5 — Teardown

- Close multiplexed sockets: `ssh -S /tmp/ssh-ENGID.sock -O exit NONE`
- Remove any `/tmp` artifacts created for the connection
- Record the session timeline (start, end, hosts, purpose) in engagement notes

## Expected output

- Working SSH sessions/tunnels with no personal-key or known_hosts contamination
- Multiplexed sockets logged and cleanly closed

## Evidence

`logs/ssh-operations/` with the connection timeline and the exact options used
(no keys, no passwords). Cite it in the report appendix when SSH was part of
the attack path.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Tunnels into internal networks | `net-pivoting-tunnels` | in scope + blast radius noted |
| Credential/key discovery on the target | `cred-bruteforce` (M5) | in scope + blast radius noted |
| Using SSH keys found on target systems | logged as credential use | permitted when the destination is in scope; blast radius and rollback recorded |

## Next phase

- → `net-pivoting-tunnels` when forwarding is needed
- → `report-generation` when SSH work is complete

## Definition of done

- [ ] Key handling, jump host, multiplexing and known_hosts/history hygiene recorded; tunnels torn down.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires an approved SSH key/host and in-scope jump host; no credential theft; session state is operator infrastructure.

## References

- OpenSSH manual: https://man.openbsd.org/ssh
- OpenSSH ProxyJump: https://man.openbsd.org/ssh_config#ProxyJump
- red-book Lateral Movement (further reading, not copied): https://red.infiltr8.io/redbook/redteam/pivoting/
- THC SSH tricks (further reading, not copied): https://github.com/hackerschoice/thc-tips-tricks-hacks-cheat-sheet
