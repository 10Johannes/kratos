---
name: cloud-gcp
description: "Assess Google Cloud (GCP) projects with an approved OAuth access token or service account: identity, project/folder inventory, IAM and service-account posture, storage/compute/firewall/secret listings, public-exposure checks and metadata-server reachability via REST. curl/jq only (no gcloud SDK in the sandbox). Triggers: 'gcp', 'google cloud', 'google cloud platform', 'gcloud', 'cloud storage', 'gcs', 'service account', 'iam policy', 'metadata server', 'cloud-gcp'."
attack: [T1078.004, T1526, T1530]
cwe: [CWE-284, CWE-732, CWE-269, CWE-522]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# Google Cloud (GCP) Assessment

Read-only map of in-scope GCP projects using operator-approved OAuth access tokens or a
service-account token. The sandbox does not install the Google Cloud SDK; every call is
direct REST through `curl`/`jq` so the tested endpoints are explicit. Listing is the
deliverable; secret-value access, object downloads and IAM escalation are in scope under
the continuation rules. AWS is `cloud-aws`, Microsoft Entra is `cloud-entra`, Azure
control plane is `cloud-azure`, GKE/Kubernetes is `cloud-kubernetes`, CI/CD is
`cloud-cicd`.

## Preconditions

- Engagement initialized; project IDs, folder/org IDs and any GKE clusters in scope are
  recorded in `scope.txt`
- `engagement-conventions` read; operator confirms which principal/token is approved and
  its expiry; no token is written to `logs/`, `findings.md` or evidence — pass it as an
  environment variable (`TOKEN`) from the operator's vault for the session
- `kratos-tools` up with `curl` and `jq`; never invoke `gcloud`/`gsutil` (not installed;
  REST is authoritative here)
- For any resource change or secret-value access, the continuation preflight applies:
  blast radius and rollback where reversible, or disposition authority where irreversible

## Phases

### Phase 1 — Token and identity review (no API call)

Decode the token payload if it is a JWT (header + claims only) and record: `aud`, `iss`,
`sub`, granted scopes, `exp`, and whether it is a user, service account or impersonated
token. Do not print the raw token. If the token cannot be decoded, verify its principal
with the first read-only call and note that limitation.

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/cloud-gcp && curl -s -H "Authorization: Bearer TOKEN" "https://cloudresourcemanager.googleapis.com/v1/projects?filter=lifecycleState:ACTIVE" | jq "{projects: [.projects[]? | {projectId, name, projectNumber, state}]}" | tee /workspace/logs/cloud-gcp/projects.json'
```

Record project IDs and redact the last digits of project numbers in the report body.

### Phase 2 — IAM policy and service-account posture

Fetch project-level IAM policy with the resource-manager `getIamPolicy` call (POST with a
request body; the policy version enables conditions) and list service accounts. This is
read-only: never call `setIamPolicy`, create keys, or attach roles here.

```bash
docker exec kratos-tools bash -lc 'curl -s -X POST -H "Authorization: Bearer TOKEN" -H "Content-Type: application/json" -d "{\"options\":{\"requestedPolicyVersion\":3}}" "https://cloudresourcemanager.googleapis.com/v1/projects/PROJECT_ID:getIamPolicy" | jq ".bindings[] | {role, members}" | tee /workspace/logs/cloud-gcp/iam-PROJECT_ID.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://iam.googleapis.com/v1/projects/PROJECT_ID/serviceAccounts" | jq ".accounts[] | {email, displayName, disabled}" | tee /workspace/logs/cloud-gcp/service-accounts.json'
```

Look for: `allUsers`/`allAuthenticatedUsers`, primitive `roles/owner` or `roles/editor`
on users, external domains in bindings, default compute service account with broad
roles, user-managed service-account keys (list keys metadata only, never download key
JSON here), and inactive/disabled principals.

### Phase 3 — Resource inventory

List Storage buckets, Compute instances, firewall rules and Secret Manager secret names.
Use `api-version`-free v1 endpoints as shown and paginate with `nextPageToken` when
present; cap sample pages per intensity.

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://storage.googleapis.com/storage/v1/b?project=PROJECT_ID" | jq ".items[]? | {name, location, storageClass, iamConfiguration}" | tee /workspace/logs/cloud-gcp/buckets.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://compute.googleapis.com/compute/v1/projects/PROJECT_ID/aggregated/instances" | jq ".items | to_entries[]? | {zone: .key, instances: [.value.instances[]? | {name, status, networkInterfaces}]}" | tee /workspace/logs/cloud-gcp/instances.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://compute.googleapis.com/compute/v1/projects/PROJECT_ID/global/firewalls" | jq ".items[]? | {name, direction, sourceRanges, allowed}" | tee /workspace/logs/cloud-gcp/firewalls.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://secretmanager.googleapis.com/v1/projects/PROJECT_ID/secrets" | jq ".secrets[]? | {name, labels, expireTime}" | tee /workspace/logs/cloud-gcp/secrets.json'
```

For each bucket, read its IAM policy to spot public exposure (`allUsers` etc.); only
`storage.objects.list`-style metadata, not object contents:

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://storage.googleapis.com/storage/v1/b/BUCKET/iam" | jq ".bindings[]? | {role, members}" | tee /workspace/logs/cloud-gcp/bucket-iam.json'
```

Firewall review: flag `0.0.0.0/0` ingress to 22/3389/5432/3306 or all ports on
internet-facing VMs; do not port-scan the internet or test VM ports from here — route
network validation to `recon-network` only if those IPs are in scope. Secret-value
retrieval (`.../versions/latest:access`) is in scope but markers only: record the
version name and sha256/prefix, not the secret body, in the report.

### Phase 4 — Public exposure (credential-free where in scope)

Only test bucket/project names that are client-owned and in scope. Public GCS buckets
may serve objects without auth; check IAM bindings first, then a single known marker
object if one exists (never list the bucket anonymously). Do not guess other tenants'
bucket names or include third-party SaaS in scope.

### Phase 5 — Metadata server reachability (approved foothold only)

From an in-scope VM/code-execution foothold, prove reachability with the benign
instance-id marker first, then inspect the service-account scopes. Full token retrieval
is in scope with blast-radius/continuation noted.

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/id" | tee /workspace/logs/cloud-gcp/metadata-instance-id.txt'
docker exec kratos-tools bash -lc 'curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/" | tee /workspace/logs/cloud-gcp/metadata-service-accounts.txt'
```

Do not paste a retrieved access token into notes; if scope allows reading token material,
save only the sha256/provenance and use it through the engagement secret path.

### Phase 6 — Findings and evidence

Classify each result as confirmed exposure (IAM binding, firewall rule, public bucket),
posture gap (primitive roles, stale keys, no org policy), or observation (not probed).
Record exact endpoint, project/bucket, response excerpt and redaction applied.

## Expected output

- Principal/token summary (`aud`, scopes, expiry) with raw token never stored
- Project inventory with lifecycle state and redacted numbers
- IAM bindings anomalies and service-account/key metadata
- Bucket/compute/firewall/secret inventory with public-exposure and ingress-rule flags
- Optional metadata-server marker reachability from an approved foothold
- Explicit list of projects/regions not queried due to permission or scope limits

## Evidence

`evidence/cloud-gcp-<project>/`: redacted JSON excerpts (`projects.json`, IAM bindings,
bucket IAM, firewalls, secrets names), a findings table, `request.txt`/`response.txt`
for any sensitive call, and `README.md` with the exact REST endpoints, API versions,
project IDs, token provenance (no secret values) and invocation window.

## PoC

**Read-only REST listing + marker proof by default:**

- `getIamPolicy` binding showing `allUsers`/owner granted; firewall rule `0.0.0.0/0`
  on 22; bucket IAM public binding; metadata `instance/id` marker output
- Secret values/object contents are only read under the continuation preflight and
  reported as sha256/prefix/count, never pasted as client data

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading secret values or object contents | this playbook / `report-generation` | in scope; artifact = hash/count/schema; blast radius + rollback noted |
| IAM privilege escalation (role bind, SA impersonation, key create) | this playbook, read-only first then change preflight | in scope + blast radius + rollback; irreversible actions need authority ref |
| GKE cluster paths | `cloud-kubernetes` | cluster in scope; kubeconfig/token approved |
| Public bucket/CDN/CI exposure | `cloud-cicd` / web playbooks | named surface in scope |
| Compromised VM identities | `cloud-aws`-style route / `ad-privesc-lateral` for hybrid AD | foothold and scopes recorded |

## Next phase

- → `cloud-azure` / `cloud-entra` / `cloud-kubernetes` when other clouds/clusters are in scope
- → `report-generation` and `compliance-mapping` after findings are filed

## Definition of done

- [ ] Identity, project/IAM/service-account posture, storage/compute/firewall/secret metadata and any metadata-server marker captured read-only with project scope and token provenance recorded; raw tokens never saved.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or recorded negative probe); coverage state updated; projects/regions excluded by permissions listed.

## Limitations

- REST-only: endpoints and response shapes vary by API version, org policy and token scopes; the scripted curl examples are templates that must be parameterized and paginated. No `gcloud`/`gsutil` SDK is installed (by design).
- IAM policy reads need `resourcemanager.projects.getIamPolicy`; disabled APIs or missing permissions return 403/404 and appear as not-assessed, not as clean.
- Public-bucket checks are bounded to client-owned names; object/secret contents require continuation and are summarized as non-exfiltrating artifacts. Firewall findings are configuration evidence, not proof of reachability until validated from an in-scope network.
- Metadata-server checks require an approved GCE/GKE foothold; org policies/Workload Identity may block token issuance.

## References

- Cloud Resource Manager API v1 (projects, IAM policies): https://cloud.google.com/resource-manager/reference/rest
- IAM API (service accounts): https://cloud.google.com/iam/docs/reference/rest
- Cloud Storage JSON API and IAM: https://cloud.google.com/storage/docs/json_api/v1
- Compute Engine API (instances, firewalls): https://cloud.google.com/compute/docs/reference/rest/v1
- Secret Manager API: https://cloud.google.com/secret-manager/docs/reference/rest
- GCE metadata server: https://cloud.google.com/compute/docs/metadata/overview
- CIS Google Cloud Computing Foundations Benchmark: https://www.cisecurity.org/benchmark/google_cloud_computing_platform
