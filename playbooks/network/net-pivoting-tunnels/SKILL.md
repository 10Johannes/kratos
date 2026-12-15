---
name: net-pivoting-tunnels
description: "Pivot through an approved foothold into internal networks: map what the foothold can reach, establish local/remote/dynamic tunnels (ssh -L/-R/-D, socat), prove connectivity with a marker, and use scope-limited scanning through the tunnel. Requires agent decision, in scope before use. Triggers: 'pivot', 'pivoting', 'tunnel', 'port forward', 'ssh -L', 'ssh -R', 'ssh -D', 'socks proxy', 'socat', 'internal network access', 'net-pivoting'."
attack: [T1090, T1572]
cwe: [CWE-284]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Network Pivoting & Tunnels

Reaches internal networks through an approved foothold. This is a **in scope
playbook**: it runs only after an operator has explicitly approved pivoting
(the continuation conditions in `vuln-rce` / `net-reverse-shells`). Everything here is
read-only reachability work until a further gate is passed.

Execution hosts matter: foothold-side commands run **on the foothold**, proxy
commands run **inside the `kratos-tools` sandbox**, and only the sandbox side
is wrapped in `docker exec`.

## Preconditions

- Foothold and internal ranges listed in `scope.txt`; pivot recorded in the ledger with blast radius
- A working foothold (shell or command execution) on the approved target
- Internal CIDRs to reach are declared in `scope.txt`
- Callback/listener host available to the operator (own VPS), because the
  sandbox publishes no inbound ports by default
- `engagement-conventions` read

## Phases

### Phase 1 — Map the foothold (read-only)

Run on the foothold:

```
ip route; cat /etc/hosts; arp -a; ss -tunlp; cat /etc/resolv.conf
```

Record: internal subnets, reachable services, DNS resolver, and whether the
foothold can reach the internet (directly or only via proxy). Save the output
to `logs/net-pivoting-tunnels/foothold-map.txt` (paste into the evidence
package on the operator side).

### Phase 2 — Choose the tunnel

| Need | Method |
|---|---|
| Reach one internal host:port | `ssh -L <localport>:<internal-host>:<port> user@foothold` (from the sandbox) |
| Expose a sandbox listener inward | `ssh -R <remoteport>:localhost:<port> user@foothold` |
| Reach a whole internal subnet | `ssh -D 1080 user@foothold` + `proxychains4` (TCP only) |
| Forward without SSH | `socat TCP-LISTEN:…,fork TCP:<internal-host>:<port>` on the foothold |

If the foothold has no SSH server, use `socat` (foothold side) or a userspace
forwarder from the full-profile image (`chisel`, `ligolo-ng`) — those are
M6 additions, not part of the core toolset.

### Phase 3 — Establish and prove connectivity

From the sandbox, a dynamic SOCKS tunnel with an encrypted transport:

```bash
# host level: one PowerShell-safe line; the ssh client runs inside the sandbox
docker exec kratos-tools bash -lc 'ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -D 1080 -N -f user@FOOTHOLD'
```

Prove it with a read-only request through the proxy — never a scan first:

```bash
docker exec kratos-tools bash -lc 'printf "[ProxyList]\nsocks5 127.0.0.1 1080\n" > /tmp/pc.conf && proxychains4 -f /tmp/pc.conf -q curl -s -o /dev/null -w "%{http_code}\n" --max-time 10 http://INTERNAL-HOST/'
```

PoC: an HTTP status or internal echo response through the tunnel, plus the
internal host's resolved IP, is sufficient proof of reachability.

### Phase 4 — Scope-limited use

- Only internal CIDRs declared in `scope.txt` may be touched.
- Through SOCKS, nmap must use `-sT -Pn` (no raw sockets); masscan is impossible.
- Pace per intensity; the aggression guard applies.
- Record every route/tunnel (local port, foothold, internal target) in the
  engagement notes so teardown is deterministic.

### Phase 5 — Teardown

Close tunnels (`kill` the background ssh/socat, remove `/tmp/pc.conf`), and
note the teardown time in the evidence README.

## Expected output

- `logs/net-pivoting-tunnels/foothold-map.txt` — reachable subnets/services
- Connectivity proof: HTTP status/echo through the tunnel + resolved internal IP
- A routes/tunnels table in the evidence README

## Evidence

`evidence/net-pivoting-tunnels-<foothold>/`:

- `foothold-map.txt`, `tunnel-proof.txt` (status/echo + timestamps)
- `README.md` — tunnel method, ports, internal CIDRs touched, teardown

## PoC

**Marker/read-only proof only:**

- One HTTP status or echo response through the tunnel from an in-scope internal host
- `curl ifconfig.me` style proof is NOT appropriate here — the point is internal reachability

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Testing internal web services | web playbooks (`vuln-*`) against the internal target | in scope + blast radius noted; internal target must be in scope |
| Internal credential access / AD | `ad-*` / `cred-bruteforce` (M5) | in scope + blast radius noted |
| Userspace forwarders / C2-grade tunnels | `c2-frameworks` (M6) | in scope + blast radius noted |
| Any write/change on internal systems | permitted in scope | blast radius and rollback recorded |

## Next phase

- → web playbooks against confirmed internal services
- → `report-generation` when pivoting is documented and complete

## Definition of done

- [ ] Foothold reachability mapped, tunnel established through an approved host, connectivity marker saved, teardown recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires agent decision and in-scope internal targets; scans are limited to approved ranges; tunnels must be torn down.

## References

- OpenSSH port forwarding: https://man.openbsd.org/ssh#SSH-BASED_VIRTUAL_PRIVATE_NETWORKS
- proxychains-ng: https://github.com/rofl0r/proxychains-ng
- socat: https://www.dest-unreach.org/socat/
- red-book Lateral Movement (further reading, not copied): https://red.infiltr8.io/redbook/redteam/pivoting/
- THC cheat sheet (further reading, not copied): https://github.com/hackerschoice/thc-tips-tricks-hacks-cheat-sheet
