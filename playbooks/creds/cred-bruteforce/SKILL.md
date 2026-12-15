---
name: cred-bruteforce
description: "Lockout-aware credential testing: policy discovery first, username harvesting, controlled password spraying, targeted brute force, and offline hash cracking with CPU expectations. Proves one successful authentication and stops. Triggers: 'password spray', 'spraying', 'brute force', 'bruteforce', 'hydra', 'hashcat', 'john', 'lockout policy', 'credential testing', 'cred-bruteforce'."
attack: [T1110]
cwe: [CWE-307, CWE-521]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# Credential Testing

The discipline that separates a professional credential test from an outage:
**policy first, one credential proof, then continue in scope**. Lockout is the primary risk; the
aggressive profile must never outrun the target's policy discovery.

## Preconditions

- Authentication testing in scope (`scope.txt`)
- Target lockout policy known — or discovered in Phase 1 before any attempt
- Username list prepared from the engagement's own recon (never a random dump)
- Test accounts, if provided, are used separately from discovered names

## Phases

### Phase 1 — Policy discovery (before any attempt)

```bash
# host level: password policy for domain accounts (if a domain is in scope)
docker exec kratos-tools bash -lc 'nxc smb TARGETHOST --pass-pol -u "" -p "" 2>&1 | tee /workspace/logs/cred-bruteforce/policy.txt'
```

Establish: lockout threshold, observation window, reset counter. If the policy
cannot be determined, assume **3 attempts / 30 minutes** or tighter, and cap
spraying at one password per window.

### Phase 2 — Username preparation

- Harvest from `recon-secrets-osint` output, OSINT, and the client's own
  documented accounts
- Normalize to the observed naming convention (first.last, flast, …)
- Deduplicate, cap the list, and record its provenance

```bash
docker exec kratos-tools bash -lc 'wc -l /workspace/logs/cred-bruteforce/users.txt'
```

### Phase 3 — Password spraying (the default technique)

```bash
# host level: ONE password, paced; continue-on-success to find every hit
docker exec kratos-tools bash -lc 'nxc smb TARGETHOST -u /workspace/logs/cred-bruteforce/users.txt -p "Winter2026!" --continue-on-success 2>&1 | tee /workspace/logs/cred-bruteforce/spray-1.txt'
```

Rules:

- One password per lockout window; stop immediately on lockout indicators
- Prefer the client's tested weak-password list (`passwords-500.txt`) before any larger list
- Never spray against accounts outside the engagement scope
- Track each password tried and its timestamp — the report needs it

### Phase 4 — Targeted brute force (only where spraying is inappropriate)

```bash
docker exec kratos-tools bash -lc 'hydra -l knownuser -P /opt/wordlists/passwords-500.txt -t 4 -f ssh://TARGETHOST -o /workspace/logs/cred-bruteforce/hydra-ssh.txt'
```

Use single-account, small-list attempts; hydra `-t 4` under stealth, `-t 16`
balanced. Never max out task counts against production authentication.

### Phase 5 — Offline cracking (hashes from an approved dump)

```bash
docker exec kratos-tools bash -lc 'hashcat -m 1000 /workspace/logs/cred-bruteforce/hashes.txt /opt/wordlists/passwords-500.txt -r /usr/share/hashcat/rules/best64.rule --force -o /workspace/logs/cred-bruteforce/cracked.txt'
```

CPU baseline in-container: small wordlists + rules only. GPU masks are an
upgrade path, not an expectation. Set expectations in the finding if cracking
is slow.

### Phase 6 — Prove and stop

One successful authentication is the PoC: it is recorded, then the session is
used for **nothing** until the next gate.

## Expected output

- `policy.txt` — lockout policy and the spray plan derived from it
- `spray-*.txt` — timed results, one password per window
- `cracked.txt` — offline results (if hashes were approved for cracking)
- A finding per valid credential, with the policy-safe method documented

## Evidence

`evidence/cred-bruteforce-<service>/`:

- `policy.txt`, `spray-N.txt`, `README.md` — attempts, timestamps, lockout safety margin
- Credentials are referenced by account, never by plaintext password in the report

## PoC

**One successful authentication:**

- A single valid credential per account, proven once, then logged out
- No post-authentication actions, no mailbox/share access, no lateral movement

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Using discovered credentials for enumeration | `ad-recon-enum` (M5) | in scope + blast radius noted |
| Credential dumping on hosts | `ad-*` / post-exploit playbooks (M5) | in scope + blast radius noted |
| Account lockout observed | **stop the playbook**, report it | — |
| Spraying beyond the scope | **refused** | never |

## Next phase

- → `ad-recon-enum` when domain access is obtained and approved
- → `report-generation` when credential testing completes

## Definition of done

- [ ] Lockout policy discovered first; controlled spray/bruteforce proves at most one successful auth and stops; crack results recorded.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Account lockouts are real availability impact - cadence is bounded; cracking is CPU-bounded; no real customer credentials.

## References

- NetExec: https://www.netexec.wiki/
- Hydra: https://github.com/vanhauser-thc/thc-hydra
- hashcat wiki: https://hashcat.net/wiki/
- red-book Credential Access (further reading, not copied): https://red.infiltr8.io/redbook/redteam/credentials/
