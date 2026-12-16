---
name: wireless-assessment
description: "Assess authorized wireless networks: controller-plane inventory, operator-supplied capture review, WPA2/WPA3 and WPS posture, offline PSK verification with hashcat/john, rogue-AP detection and bounded on-site checks. No jamming, deauth floods or real-user capture. Triggers: 'wireless', 'wifi', 'wi-fi', 'wlan', 'wpa2', 'wpa3', 'wps', 'psk', '802.1x', 'eap', 'rogue ap', 'evil twin', 'wireless-assessment'."
attack: [T1557, T1040, T1016]
cwe: [CWE-319, CWE-326, CWE-327, CWE-521, CWE-306]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# Wireless Assessment

Assesses a client's authorized Wi-Fi estate: the controller/management plane, wireless
security configuration, and any operator-supplied 802.11 captures. The sandbox has no
radio and no monitor-mode/injection tooling: RF survey and handshake capture are done by
the operator with a client-owned adapter on an agreed window, or captures are supplied
into the engagement. This playbook does not cover BLE/Zigbee/RFID or wired 802.1X
switches (`ad-*`, `net-protocol-attacks`).

## Preconditions

- Engagement initialized; SSIDs, BSSIDs, controller management hosts and RADIUS servers
  are listed in `scope.txt` (BSSIDs as observations, controllers as `host:` entries)
- `engagement-conventions` read; intensity/agreement window known; operator-owned adapter
  and on-site authorization confirmed in writing before any RF transmission
- Operator-supplied captures have provenance (who/where/when), sha256 and are taken on
  client-owned test equipment or with a client-owned monitoring adapter
- `kratos-tools` up with `hashcat`, `john`, `nmap`, `curl`; no wordlist fetched without
  approval
- Any controller/AP configuration change requires the §5.1 preflight and a rollback plan
- **Stop conditions:** no monitor-mode injection, no deauthentication/disassociation
  floods, no rogue AP cloning a production SSID to harvest real clients, no cracking of
  captures belonging to bystanders or other tenants. A process alarm or client complaint
  stops RF activity immediately.

## Phases

### Phase 1 — Scope and management-plane inventory

Confirm each SSID/BSSID belongs to the client and map the controller, captive portal,
RADIUS and management interfaces. All commands run through `kx` in production engagements.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/wireless && nmap -sT -Pn -p 80,443,8080,8443,1812,1813,5246 <wlc-host> -oA /workspace/logs/wireless/wlc-ports'
```

Record controller vendor/version, admin surface, RADIUS reachability and DNS realms.
Do not credential-spray the controller: lockout policy discovery and one approved test
credential belong to `cred-bruteforce`.

### Phase 2 — Capture intake and offline PSK verification

Place operator-supplied captures under `logs/wireless/captures/` using the approved
transfer path (`net-file-transfer-exfil`) and hash each file. Record provenance before
analysis. Work only from copies; never modify the original capture.

```bash
docker exec kratos-tools bash -lc 'sha256sum /workspace/logs/wireless/captures/* | tee /workspace/logs/wireless/captures.sha256'
```

Convert the capture to hashcat mode 22000 (WPA-PBKDF2-PMKID+EAPOL) on the operator's
radio workstation if needed; the sandbox only consumes the converted hash file.
Confirm with a dry identification, then attempt the approved wordlist offline:

```bash
docker exec kratos-tools bash -lc 'hashcat -m 22000 /workspace/logs/wireless/lab.hc22000 <wordlist> --potfile-path /workspace/logs/wireless/hashcat.pot --runtime 300'
docker exec kratos-tools bash -lc 'hashcat -m 22000 /workspace/logs/wireless/lab.hc22000 --potfile-path /workspace/logs/wireless/hashcat.pot --show | tee /workspace/logs/wireless/cracked.txt'
```

A recovered PSK is a finding only when the SSID is client-owned and the test is named in
scope (prefer a lab SSID/test PSK). Record the potfile hash/line and whether it is the
lab or production SSID; never print or reuse production passphrases in the report — mask
them and reference the evidence file. `john` is an acceptable alternate offline engine.

### Phase 3 — WLAN security configuration review

From supplied beacons, controller exports or read-only console screenshots, evaluate:

| Control | Weak signal | Pass signal |
|---|---|---|
| Authentication | WEP/WPA/TKIP, WPS enabled, open guest | WPA3-SAE or WPA2-AES with PMF |
| Transition | WPA2/WPA3 mixed without downgrade review | WPA3-only or reviewed transition mode |
| 802.1X / EAP | PEAP without cert validation, weak EAP method | EAP-TLS with cert validation and CRL/OCSP |
| Guest isolation | guest reaches management/other clients | client isolation + segmented VLAN |
| Secrets | weak PSK crackable offline; shared default admin | strong unique PSK, MFA/SSO on controller |
| Monitoring | no rogue-AP/WIDS logging | WIDS/rogue detection alerts in SIEM |

Lean on evidence, not assumptions: a hidden SSID is not a control; WPA2-PSK with a
long random passphrase is not automatically weak; an open guest network is only a finding
if it exposes client traffic or management access.

### Phase 4 — Rogue-AP and on-site validation (bounded)

If the engagement authorizes on-site testing, use a client-owned test SSID and a
named test client in an isolated lab/segment. Validate rogue-AP detection by raising a
benign test beacon with an unmistakable marker name (`kratos-rogue-<engagement>`) and
checking whether the WIDS/controller logs alert. Do NOT clone a production SSID.

```bash
docker exec kratos-tools bash -lc 'curl -s -o /workspace/logs/wireless/rogue-console.html -w "%{http_code}\n" https://<wlc-host>/console/rogue | tee /workspace/logs/wireless/rogue-console.status'
```

If the client asks for an evil-twin usability demonstration, it runs only in a lab
window with an authorized test client and no real users present; proof is the client's
detection log or a test-client connectivity record, never captured real credentials.
Route any AP config change through preflight with rollback.

### Phase 5 — Findings and evidence

Record findings with exact bounds: SSID/controller, window, capture hash, command,
observed configuration. Severe-but-unproven flags (e.g. "guest Wi-Fi may be flat")
stay observations until a test client proves reachability to an in-scope marker.

## Expected output

- Management-plane inventory: controller, RADIUS, captive portal, ports/versions
- Capture provenance manifest (`captures.sha256` + who/where/when)
- Offline PSK outcome for the approved lab/test SSID (cracked / not cracked / not tested)
- Configuration posture table with pass/weak/unverified rows
- Rogue-AP detection result (alerted / silent / not tested)
- Authorized on-site checks only if the window and lab test equipment existed

## Evidence

`evidence/wireless-<ssid-or-controller>/`:

- `request.txt` / `response.txt` for controller/API requests; `captures.sha256`,
  `cracked.txt`, `nmap` output or `README.md` with exact commands and interpretation
- Capture files may stay under `logs/wireless/captures/` (referenced by sha256 in
  evidence); never commit real client captures
- State which captures came from the operator's radio and whether any RF transmission
  occurred (and its authorization reference)

## PoC

**Offline, marker-bounded proof by default:**

- Recovered test/lab PSK from an operator-supplied capture via `hashcat --show`
  (record line + masked value; no real-user credential)
- Rogue-AP WIDS alert on the benign `kratos-rogue-<engagement>` test beacon
- Config observation backed by exported setting/console response (e.g. WPS enabled)

Prove cheaply first, then continue as the finding and scope require. Do not harvest
real client handshakes or decrypt bystander traffic.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Weak controller admin/service credential | `cred-bruteforce` | lockout policy discovered, window agreed, bounded attempts |
| Captured EAP credential/misconfigured 802.1X cert | `ad-certificate-services` / `ad-kerberos` | domain/RADIUS in scope, captured material from authorized test client |
| Guest/management network reachability | `net-pivoting-tunnels` / `recon-network` | pivot in scope, blast radius + rollback recorded |
| Authorized AP/controller configuration change | this playbook Phase 4 | client-approved window, preflight + rollback recorded |
| Rogue AP or WIDS gap | `report-generation` | evidence-backed observation/finding |

## Next phase

- → `cred-bruteforce` when a lockout-safe credential test is approved
- → `report-generation`; `compliance-mapping` if the client requests PCI-DSS/NIST mapping

## Definition of done

- [ ] Scope-bounded inventory, capture provenance hashes, controller/config posture, and any offline PSK or rogue-AP result captured with exact commands and window.
- [ ] No real-user capture/cracking or disruptive RF (no deauth/jamming); every RF action tied to a written authorization; scope-cited evidence under `evidence/` and an entry in `findings.md` (or recorded negative probe); coverage state updated.

## Limitations

- The sandbox has no wireless adapter or monitor-mode/injection tools; RF capture quality, channel coverage and WPA3 downgrade behavior depend on the operator's radio and cannot be verified from a capture alone.
- Offline PSK success depends on wordlist coverage and capture completeness; failure to crack does not prove a strong passphrase, and controller logs/WIDS may be incomplete.
- WPA3/PMF/802.11w and EAP-TLS behavior can only be confirmed with a controlled test client in the agreed window; BLE/Zigbee/RFID and wired 802.1X are out of scope.

## References

- Wi-Fi Alliance security: https://www.wi-fi.org/security
- hashcat example hashes / WPA mode 22000: https://hashcat.net/wiki/doku.php?id=example_hashes
- NIST SP 800-153, Guidelines for Securing WLANs: https://csrc.nist.gov/pubs/sp/800/153/final
- OWASP WSTG (related web surfaces on captive portals/controllers): https://owasp.org/www-project-web-security-testing-guide/
