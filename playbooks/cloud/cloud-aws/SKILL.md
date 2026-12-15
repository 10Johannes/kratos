---
name: cloud-aws
description: "Assess AWS environments with approved credentials: identity, IAM posture, S3 and EC2 inventory, secret listings, and public-bucket discovery. Read-only list calls; secret retrieval and privilege escalation are in scope. Triggers: 'aws', 'amazon web services', 'iam', 's3', 'ec2', 'sts', 'awscli', 'cloud enum', 'instance metadata', 'imds', 'cloud-aws'."
attack: [T1078.004, T1526]
cwe: [CWE-284, CWE-732, CWE-200]
last_reviewed: 2026-12-15
risk: high
intensity: [stealth, balanced, aggressive]
---

# AWS Assessment

Read-only map of an AWS account with operator-approved credentials. Listing is
the deliverable; reading secret values, data, or escalating IAM is in scope.

## Preconditions

- Engagement initialized; account/region in `scope.txt`
- `engagement-conventions` read
- Operator-provided credentials with explicit scope (or an approved SSRF-derived token)
- `kratos-tools` rebuilt (`aws` CLI present)
- Operator confirms the account and regions in scope

## Phases

### Phase 1 — Identity and account

```bash
# host level: one PowerShell-safe line
docker exec kratos-tools bash -lc 'aws sts get-caller-identity --output json | tee /workspace/logs/cloud-aws/identity.json'
```

Record account id (redact the last digits in the report), principal ARN, and
whether it is a user, role, or assumed role.

### Phase 2 — IAM posture (read-only)

```bash
docker exec kratos-tools bash -lc 'aws iam list-users --max-items 20 --output json > /workspace/logs/cloud-aws/iam-users.json; aws iam list-roles --max-items 20 --output json > /workspace/logs/cloud-aws/iam-roles.json; aws iam get-account-summary --output json > /workspace/logs/cloud-aws/account-summary.json'
```

Look for: users without MFA, broad managed policies, roles trustable by
external accounts, and password policy gaps (note only).

### Phase 3 — Resource inventory

```bash
docker exec kratos-tools bash -lc 'aws s3api list-buckets --output json > /workspace/logs/cloud-aws/s3-buckets.json; aws ec2 describe-instances --max-items 20 --output json > /workspace/logs/cloud-aws/ec2.json; aws secretsmanager list-secrets --max-items 20 --output json > /workspace/logs/cloud-aws/secrets-list.json'
```

Listing secret *names* is fine; `get-secret-value` is in scope.

### Phase 4 — Public exposure (no credentials)

```bash
docker exec kratos-tools bash -lc 'cloud_enum -k TARGET 2>&1 | tee /workspace/logs/cloud-aws/public-assets.txt'
```

Public buckets/apps are findings; downloading contents is in scope.

### Phase 5 — IMDS check (from an approved foothold only)

On the foothold, the only approved read is the instance-id marker:

- `curl -s http://169.254.169.254/latest/meta-data/instance-id`
- IMDSv2 token request if v1 is disabled

Full credential paths (`/iam/security-credentials/`) are in scope.

## Expected output

- Caller identity + account summary
- IAM user/role listing with notable gaps
- Resource counts: buckets, instances, secret names
- Public asset list

## Evidence

`evidence/cloud-aws-<account>/`: JSON excerpts (redacted), a findings table, and
a README with the read-only call list.

## PoC

**Read-only listing only:**

- `get-caller-identity`, list calls, public-bucket enumeration, instance-id marker
- No secret values, no object downloads, no IAM changes

Marker first: prove it, record it, continue as the finding and scope require.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading secret values / object contents | `report-generation` as finding | in scope + blast radius noted |
| IAM privilege escalation (policy attach, role assumption abuse) | this playbook (IAM policy path) | in scope + blast radius noted |
| Using IMDS credentials | `cloud-*`/post-exploit path | in scope + blast radius noted |
| Modifying any resource | permitted in scope | blast radius and rollback recorded |

## Next phase

- → `cloud-entra` / `cloud-kubernetes` when those surfaces exist
- → `report-generation`

## Definition of done

- [ ] Identity/IAM posture, S3/EC2/secret inventory gathered read-only with account/role evidence; no data exfiltration.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated.

## Limitations

- Requires approved AWS credentials/role; secret retrieval and escalation need continuation; CloudTrail/rate limits may alert or mask.

## References

- AWS CLI reference: https://awscli.amazonaws.com/v2/documentation/api/latest/index.html
- cloud_enum: https://github.com/initstring/cloud_enum
- red-book Cloud & CI/CD (further reading, not copied): https://red.infiltr8.io/redbook/cloud-cicd-pentesting/kubernetes/
