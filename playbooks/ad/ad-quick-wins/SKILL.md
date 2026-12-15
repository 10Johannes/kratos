---
name: ad-quick-wins
description: "Check for high-impact AD vulnerabilities without exploiting them: Zerologon, MS17-010, PrintNightmare, GPP passwords, LAPS access, and coercion-capable hosts. Check-then-stop: detection output is the PoC; exploitation is in scope. Triggers: 'zerologon', 'ms17-010', 'printnightmare', 'gpp password', 'laps', 'quick wins', 'cve check', 'ad-quick-wins'."
attack: [T1210]
cwe: [CWE-287, CWE-306]
last_reviewed: 2026-12-15
risk: high
intensity: [balanced, aggressive]
---

# AD Quick-Win Checks

A pass over known high-impact conditions that are cheap to detect and dangerous
to exploit. Every module here is a **check**; none is executed. A positive check
is a finding with an abuse path, not a green light.

## Preconditions

- Engagement initialized; targets in `scope.txt`
- `engagement-conventions` read
- Approved credentials or anonymous access, per check
- `kratos-tools` sandbox up

## Phases

### Phase 1 — DC-critical checks (check-only)

```bash
# host level: one PowerShell-safe line per check
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u "" -p "" -M zerologon 2>&1 | tee /workspace/logs/ad-quick-wins/zerologon.txt'
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u USER -p PASS -M ms17-010 2>&1 | tee /workspace/logs/ad-quick-wins/ms17-010.txt'
docker exec kratos-tools bash -lc 'nxc smb TARGET -u USER -p PASS -M printnightmare 2>&1 | tee /workspace/logs/ad-quick-wins/printnightmare.txt'
```

`VULNERABLE` output is the finding. Do not run the exploit primitive — Zerologon
and PrintNightmare are domain/host-destructive when executed.

### Phase 2 — Credential material in SYSVOL/GPP

```bash
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u USER -p PASS -M gpp_password 2>&1 | tee /workspace/logs/ad-quick-wins/gpp-password.txt'
docker exec kratos-tools bash -lc 'nxc smb DC-IP -u USER -p PASS -M gpp_autologin 2>&1 | tee /workspace/logs/ad-quick-wins/gpp-autologin.txt'
```

A recovered GPP credential is a finding; using it is `ad-netexec` + gate.
Document the cpassword location and the account it belongs to.

### Phase 3 — LAPS and local admin exposure

```bash
docker exec kratos-tools bash -lc 'nxc ldap DC-IP -u USER -p PASS -M laps 2>&1 | tee /workspace/logs/ad-quick-wins/laps.txt'
```

Readable LAPS passwords for hosts you should not control = finding.

### Phase 4 — Triage output

| Check | PoC | Severity |
|---|---|---|
| Zerologon | `VULNERABLE` line on the DC | Critical |
| MS17-010 | vulnerable host list | Critical |
| PrintNightmare | vulnerable spooler line | Critical |
| GPP password | cpassword found + account | High |
| LAPS readable | host + account readable | High |

## Expected output

- One log per check with explicit vulnerable/clean verdicts
- A findings table with the abuse path in words (no exploit steps executed)

## Evidence

`evidence/ad-quick-wins-<target>/`: module outputs and a README with the verdict
table. No exploit artifacts.

## PoC

**Detection output only:**

- Module verdict lines (`VULNERABLE`, credential location)
- Check-then-stop is the default; exploitation continues only under the two-class preflight

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Exploiting Zerologon/MS17-010/PrintNightmare | permitted | irreversible-class: DC snapshot + authorized window + `KRATOS_AUTH_REF` |
| Using a GPP/LAPS credential | `ad-netexec` | in scope + blast radius noted |
| Chaining the finding into a report | `report-generation` | none |

## Next phase

- → `report-generation` (these are report-only findings)
- → `ad-netexec` only for credential use, with the gate

## Definition of done

- [ ] Each quick-win check (Zerologon, MS17-010, PrintNightmare, GPP, LAPS) has detection output or a negative record.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Check-then-stop detection is not exploitation; unpatched/unknown versions need manual confirmation and checks can be FP/FN.

## References

- NetExec modules: https://www.netexec.wiki/
- Zerologon (CVE-2020-1472) advisory: https://nvd.nist.gov/vuln/detail/CVE-2020-1472
- red-book Active Directory (further reading, not copied): https://red.infiltr8.io/redbook/ad/
