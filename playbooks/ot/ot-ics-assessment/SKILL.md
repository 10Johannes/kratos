---
name: ot-ics-assessment
description: "Assess authorized OT/ICS environments safely: asset and protocol inventory, passive/low-impact visibility, read-only Modbus/S7/BACnet/EtherNet-IP identification, HMI and remote-access surface review, and IT/OT segmentation gaps. No writes, downloads or process disruption. Triggers: 'ot', 'ics', 'scada', 'plc', 'rtu', 'hmi', 'modbus', 's7', 's7comm', 'dnp3', 'bacnet', 'ethernet/ip', 'opc ua', 'purdue', 'ot-ics-assessment'."
attack: [T1046, T1018, T1040]
cwe: [CWE-306, CWE-319, CWE-732, CWE-287, CWE-522]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# OT/ICS Assessment

Safety-first, read-only assessment of an authorized OT/ICS estate: PLCs, RTUs, HMIs,
SCADA/engineering workstations, historians and their remote-access paths. It maps what
is exposed and misconfigured without changing process state. Exploitation of OT devices,
coil/register writes, program downloads, firmware changes and process manipulation are
outside this playbook; any change is a separate, client-approved change-control action
with a rollback plan. Serial/fieldbus-only gear and RF/IoT protocols need client-supplied
captures or an on-site adapter and are only noted as uncovered.

## Preconditions

- Engagement initialized; exact OT asset IPs/hostnames and allowed protocols/ports are in
  `scope.txt`. Never sweep a plant subnet as a whole unless the contract names that range
- `engagement-conventions` read; client process/safety owner named, with an emergency
  stop contact and an agreed maintenance window for any active probe
- Written confirmation that the test is read-only: no writes, no restarts, no login
  lockout pressure, no firmware/config reads that stress legacy CPUs
- `kratos-tools` up with `nmap` (NSE scripts `modbus-discover`, `s7-info`,
  `bacnet-info`, `enip-info`, `iec-identify`), `curl`, `whatweb`; vendor clients such as
  `pymodbus`/`plcscan` are not installed — do not invoke them
- **Stop immediately** on any process alarm, PLC fault, unexpected device reboot, loss of
  telemetry, client complaint or safety concern; notify the client, record the time and
  last command, and resume only when the client says so

## Phases

### Phase 1 — Safety briefing and asset register

Build the register from client documentation and authorized observations before any
active packet: asset name, role (PLC/RTU/HMI/historian/EWS/switch), Purdue level,
vendor/model/firmware if known, IP, protocol, criticality, owner-approved probes, and
window. Save as `logs/ot/asset-register.csv`. Confirm the stop conditions and rollback
contact in writing.

### Phase 2 — Passive inventory (no active probes)

Prefer client-supplied SPAN/pcap exports, firewall/flow logs, or an approved passive
sensor. Identify protocols and peers without transmitting:

| Protocol | Typical port | Notes |
|---|---|---|
| Modbus/TCP | 502/tcp | clear text, no auth |
| S7comm | 102/tcp | Siemens PLCs/EWS |
| DNP3 | 20000/tcp, udp | SCADA/RTUs |
| EtherNet/IP | 44818/tcp, 2222/udp | Rockwell/ODVA devices |
| BACnet/IP | 47808/udp | building automation |
| OPC UA | 4840/tcp | TLS variants separate |
| HMI/web | 80, 443, 8080/tcp | vendor panels, HMIs |
| Remote access | 22, 3389, 5900/tcp | jump hosts, VNC, RDP |

Record which assets exist in the register but were not observed (unseen is not absent).

### Phase 3 — Bounded read-only protocol identification

Only inside an agreed window, at the profile's nmap timing cap and one target at a time
(the aggression guard clamps `-T`/`--max-rate`; do not raise it). Run the least
intrusive script for the known protocol first; never run a flood or brute NSE script.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/ot && nmap -sT -Pn -T2 --max-rate 5 -p 102,502,4840 <plc-host> --script modbus-discover,s7-info -oA /workspace/logs/ot/plc-ident'
```

For BACnet or EtherNet/IP use one targeted script per host and port, with the same
timing cap:

```bash
docker exec kratos-tools bash -lc 'nmap -sU -Pn -T2 --max-rate 5 -p 47808 <bacnet-host> --script bacnet-info -oA /workspace/logs/ot/bacnet-ident'
```

Interpretation: device identity, vendor/product/firmware and supported function codes
are the deliverable. Do not read live process values, recipes, setpoints or production
data; an NSE script that dumps memory/maps is out of scope unless the client explicitly
approved that read. A refused or timed-out probe is a recorded negative, not a failure
to force.

### Phase 4 — HMI and remote-access surface review

Passive/polite GETs of HMI/engineering web interfaces and certificate/TLS metadata:

```bash
docker exec kratos-tools bash -lc 'curl -sS -m 10 -D /workspace/logs/ot/hmi-headers.txt -o /workspace/logs/ot/hmi-index.html https://<hmi-host>/ ; whatweb --no-errors https://<hmi-host>/ | tee /workspace/logs/ot/hmi-whatweb.txt'
```

Check: exposed default/vendor login pages, weak TLS, self-signed certs, directory listing,
version banners, unauthenticated status/engineering pages, shared/generic accounts and
flat access from IT. Do NOT password-spray OT HMIs or PLCs — lockouts or crashes are an
availability risk. One client-provided test credential may validate an approved finding,
with the client's safety owner present; prefer config review. Route any remote-access
service (RDP/VNC/SSH/VPN) assessment to `net-protocol-attacks` / `ssh-operations`.

### Phase 5 — Segmentation and architecture observations

Map the observed paths between enterprise IT and OT (jump hosts, dual-homed EWS,
shared AD, internet-exposed gateways, flat VLANs, direct vendor remote access). Confirm
with targeted tests only where in scope (e.g. from an approved EWS/jump host, connect to
a named PLC port with `curl`/`nc` marker). Do not sweep across Purdue levels.

### Phase 6 — Reportable findings

Separate: confirmed exposure (device identity/version from read-only probe, weak TLS,
unauthenticated page, default credential age via approved single check), architectural
observations (unprobed), and not-assessed zones. For each finding state safety impact
(why the evidence is non-disruptive), the tested host/port, and the exact command/window.

## Expected output

- Asset register (`logs/ot/asset-register.csv`) with Purdue level, protocol, owner, probe status
- Read-only identification output for each probed PLC/RTU/BACnet/EtherNet-IP device
- HMI/web and remote-access surface table (exposed login, TLS, banners, default content)
- IT/OT segmentation observations with the paths actually observed
- Negative/unseen list and safety stop log (any alarm or aborted probe recorded)

## Evidence

`evidence/ot-<asset>-<port>/`: nmap `.nmap`/`.xml` output, `curl` headers/body excerpt,
`whatweb` output, and `README.md` with commands, window, probe authorization, target and
interpretation. Keep raw captures under `logs/ot/` (never the repo). Capture only device
identity/status metadata, never process values or recipes. Record the `findings.md`
entry with class and evidence path per `engagement-conventions`.

## PoC

**Read-only device identity by default, no writes:**

- `nmap` NSE `modbus-discover` / `s7-info` / `bacnet-info` output naming vendor, model,
  firmware or device id for an in-scope asset
- Polite HTTP response excerpt (200/401/403) plus server header/cert details for HMI exposure
- A recorded negative/open-port matrix for hosts in scope (E0-negative when no service
  answered, not a claim of absence)

Never prove OT impact by writing coils/registers, toggling outputs, restarting a PLC or
downloading a project. Any such action is refused absent a separate contract change and
client-approved maintenance window; this playbook documents it as out of scope.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Exposed HMI/web vulnerability requiring active request tampering | `web` playbooks (`vuln-sqli`, `vuln-auth-session`, ...) | client written approval, safety owner present, bounded probes |
| Default/shared HMI credentials | `cred-bruteforce` | single approved test credential only; no lockout-risk spraying |
| Windows engineering workstation / domain | `ad-recon-enum`, `ad-privesc-lateral` | in-scope AD/EWS, read-only first |
| Pivot from IT to OT jump host | `net-pivoting-tunnels` | pivot in scope, blast radius + rollback recorded |
| Any OT configuration/write action | client change control | separate approval, preflight, rollback and safety window; not automated here |

## Next phase

- → `report-generation` after each finding; `compliance-mapping` for NIST/PCI mapping
- → `net-protocol-attacks` for remote-access service validation when in scope

## Definition of done

- [ ] Asset register, bounded read-only protocol identification and HMI/remote-access observations saved with commands, window and safety stop log; no writes/process disruption occurred.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated; unprobed/unseen zones listed.

## Limitations

- OT responses are only what the read-only NSE scripts and web GETs expose; vendor-specific or serial/fieldbus devices and passive-only protocols are not covered without client captures/adapters.
- OT availability and safety constrain active testing; no authentication brute force, exploit or write validation is performed, so findings are configuration/exposure evidence rather than process-impact proof.
- Legacy firmware, fragile network stacks and maintenance windows may mean some assets are intentionally probed only passively or not at all on a given day.

## References

- NIST SP 800-82, Guide to Operational Technology Security: https://csrc.nist.gov/pubs/sp/800/82/r3/final
- MITRE ATT&CK for ICS: https://attack.mitre.org/matrices/ics/
- Nmap NSE scripts (modbus-discover, s7-info, bacnet-info): https://nmap.org/nsedoc/
- CISA ICS advisories and best practices: https://www.cisa.gov/topics/industrial-control-systems
