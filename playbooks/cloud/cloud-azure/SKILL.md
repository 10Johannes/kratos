---
name: cloud-azure
description: "Assess Azure control-plane resources beyond Entra ID: subscriptions, resource groups, ARM resource inventory, RBAC role assignments, storage/network/key-vault metadata, managed-identity and IMDS reachability via REST. curl/jq only (no az CLI in the sandbox). Triggers: 'azure', 'microsoft azure', 'arm', 'azure subscription', 'resource group', 'rbac', 'role assignment', 'managed identity', 'imds', 'key vault', 'azure storage', 'cloud-azure'."
attack: [T1078.004, T1526, T1087.004]
cwe: [CWE-284, CWE-269, CWE-732, CWE-522]
last_reviewed: 2026-12-16
risk: high
intensity: [stealth, balanced, aggressive]
---

# Microsoft Azure (Control Plane) Assessment

Read-only map of in-scope Azure subscriptions and resource groups through the Azure
Resource Manager (ARM) REST API and a managed-identity IMDS check from an approved
foothold. The sandbox does not install the `az` CLI; every request is explicit `curl` +
`jq`. Microsoft Entra ID tenant configuration, Graph, app registrations and conditional
access belong to `cloud-entra`; Kubernetes/AKS clusters to `cloud-kubernetes`; pipelines
to `cloud-cicd`; AWS to `cloud-aws`; GCP to `cloud-gcp`.

## Preconditions

- Engagement initialized; subscription IDs, resource-group names and any VM/storage
  hostnames in scope are listed in `scope.txt`
- `engagement-conventions` read; operator confirms the bearer token principal, tenant
  and expiry; the token is supplied as an environment variable (`TOKEN`) from the
  operator's vault and never written to logs, findings or evidence
- `kratos-tools` up with `curl` and `jq`; `az` CLI is not installed (do not invoke it)
- For change actions, role changes, secret retrieval or data-plane access, the
  continuation preflight applies (blast radius + rollback or disposition authority)

## Phases

### Phase 1 — Token and scope review (no API call)

Decode JWT claims if the token is a JWT and record `aud`, `tid`, `oid`, `scp`/`roles`,
`exp` and whether it is a user, service principal or managed identity. Confirm
`aud` is `https://management.azure.com/` for ARM calls; a Graph-only token (`graph.microsoft.com`)
routes to `cloud-entra` instead. Redact principal/tenant IDs in report prose.

### Phase 2 — Subscription and resource inventory

```bash
docker exec kratos-tools bash -lc 'mkdir -p /workspace/logs/cloud-azure && curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions?api-version=2022-12-01" | jq ".value[] | {subscriptionId, displayName, state}" | tee /workspace/logs/cloud-azure/subscriptions.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/resources?api-version=2021-04-01" | jq ".value[] | {name, type, location, resourceGroup}" | tee /workspace/logs/cloud-azure/resources.json'
```

If the response has `nextLink`, follow it with the same token up to the engagement's
sample cap and record the count; do not loop unbounded. Group resources by type
(Microsoft.Compute/virtualMachines, Microsoft.Storage/storageAccounts,
Microsoft.Network/networkSecurityGroups, Microsoft.KeyVault/vaults,
Microsoft.ManagedIdentity/userAssignedIdentities, Microsoft.Web/sites).

### Phase 3 — RBAC and identity posture

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01" | jq ".value[] | {principalId, principalType, roleDefinitionId, scope}" | tee /workspace/logs/cloud-azure/role-assignments.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01" | jq ".value[] | select(.roleName == \"Owner\" or .roleName == \"Contributor\" or .roleName == \"User Access Administrator\") | {roleName, id}" | tee /workspace/logs/cloud-azure/key-roles.json'
```

Review: Owner/Contributor/User Access Administrator granted at subscription/root scope,
guest/external principals with privileged roles, classic administrators
(`/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-06-01` read),
managed identities with broad roles, and orphaned/duplicate assignments. Team-owned
service principals require Entra-side ownership checks — route to `cloud-entra`.

### Phase 4 — Data-plane exposure metadata

Read resource configuration metadata only (no data-plane list-keys or blob reads):

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01" | jq ".value[] | {name, location, allowBlobPublicAccess, minimumTlsVersion, networkAcls: .properties.networkAcls.defaultAction}" | tee /workspace/logs/cloud-azure/storage-accounts.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/providers/Microsoft.Network/networkSecurityGroups?api-version=2022-07-01" | jq ".value[] | {name, rules: [.properties.securityRules[]? | {name, direction, access, protocol, destinationPortRange, sourceAddressPrefix}]}" | tee /workspace/logs/cloud-azure/nsgs.json'
docker exec kratos-tools bash -lc 'curl -s -H "Authorization: Bearer TOKEN" "https://management.azure.com/subscriptions/SUBSCRIPTION_ID/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01" | jq ".value[] | {name, location, vaultUri, enabledForDeployment, enabledForTemplateDeployment, enableSoftDelete}" | tee /workspace/logs/cloud-azure/key-vaults.json'
```

Flag: storage accounts with `allowBlobPublicAccess: true`, minimum TLS < 1.2, public
network access enabled; NSG rules allowing Any/`0.0.0.0/0`/Internet to 22/3389/1433/3306
or all ports; Key Vaults permitting deployment/template access or lacking soft-delete;
publicly reachable App Service/Function endpoints (hostnames as metadata only; actual
HTTP probing only when those hostnames are explicitly in `scope.txt`). Do not call
`listKeys`, download blobs, or retrieve secrets in this phase.

### Phase 5 — Managed identity / IMDS from an approved foothold

From an in-scope VM/App/Function foothold, prove reachability with the instance metadata
marker first, then request a token for ARM only if scope allows; never paste the token.

```bash
docker exec kratos-tools bash -lc 'curl -s -H "Metadata: true" "http://169.254.169.254/metadata/instance/compute/name?api-version=2021-02-01&format=text" | tee /workspace/logs/cloud-azure/imds-vm-name.txt'
docker exec kratos-tools bash -lc 'curl -s -H "Metadata: true" "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/" | jq "{expires_on, resource, token_type, availableToOtherTenants: .availableToOtherTenants, token_sha256: null}" | tee /workspace/logs/cloud-azure/imds-token-meta.json'
```

The token itself must be captured only to an operator-controlled variable/file with
`chmod 600` and deleted after use; the evidence stores the response metadata and token
sha256, not the bearer value.

### Phase 6 — Findings and evidence

Classify confirmed exposure (public storage setting, permissive NSG rule, privileged
role assignment), posture gap (TLS floor, soft-delete, unused managed identity) and
observation. For every finding include subscription/resource ID (redacted), API version,
response excerpt and whether it was metadata-only or validated from a foothold.

## Expected output

- Token/principal and tenant/subscription scope summary (raw token never stored)
- Resource inventory counts by type with resource groups and regions
- RBAC anomalies and privileged role-assignment list
- Storage/NSG/Key Vault exposure table with concrete properties
- Optional IMDS marker and token metadata (subject/expiry, no bearer value)
- Not-assessed list (subscriptions/RGs not readable with this token)

## Evidence

`evidence/cloud-azure-<subscription>/`: redacted JSON excerpts (`resources.json`,
`role-assignments.json`, `storage-accounts.json`, `nsgs.json`, `key-vaults.json`),
request/response for any IMDS call, and `README.md` with exact ARM paths, `api-version`,
subscription IDs, token provenance and read-only boundary. Never store bearer tokens.

## PoC

**Read-only ARM listings + metadata marker by default:**

- JSON excerpt showing `allowBlobPublicAccess: true`, NSG rule `sourceAddressPrefix:
  Internet`, or Owner/User Access Administrator assignment
- IMDS `instance/compute/name` marker output from an approved foothold
- Metadata-only counts for not-probed resources (observations, not findings)

Data-plane reads (blob/key-vault secret) run only under continuation and are summarized
as hash/count/provenance; no customer data is copied into evidence.

## Continuation

| Capability reached | Route | Condition |
|---|---|---|
| Reading Key Vault secrets or storage blobs | this playbook, continuation gate | in scope; artifact = hash/count; blast radius + rollback noted |
| RBAC role assignment / managed identity changes | change preflight | client-authorized window, blast radius + rollback, irreversible needs authority ref |
| AKS cluster / workload paths | `cloud-kubernetes` | cluster and kubeconfig in scope |
| Tenant-wide Entra ID / Graph / consent paths | `cloud-entra` | tenant in scope; Graph token approved |
| Public App Service / web surface | `web` playbooks | hostname explicitly in `scope.txt`; follow intensity profile |
| CI/CD service connections / deploy keys | `cloud-cicd` | repository/pipeline in scope |

## Next phase

- → `cloud-entra` for tenant/Graph findings; `cloud-kubernetes` for AKS workloads
- → `report-generation` and `compliance-mapping` after findings are filed

## Definition of done

- [ ] Subscription/resource inventory, RBAC anomalies and storage/NSG/Key Vault metadata captured read-only with API versions and subscription IDs; raw token never persisted; optional IMDS marker recorded from an approved foothold.
- [ ] Scope-cited evidence under `evidence/` and an entry in `findings.md` (or a recorded negative probe); coverage state updated; not-assessed subscriptions/RGs listed.

## Limitations

- REST-only: ARM `api-version` values and property names vary by resource type; permissions gaps (403) appear as not-assessed rather than clean, and `nextLink` pagination is bounded by design.
- Metadata findings (public storage flag, NSG rule) are configuration evidence; actual data-plane reachability needs a validated request with the client's approval and is summarized non-exfiltratingly.
- Entra ID tenant roles, PIM, app consent and Conditional Access require Graph (`cloud-entra`); billing/subscription-level policy and Azure Policy compliance reports are not covers unless explicitly added and permitted.
- IMDS checks require an approved Azure foothold; App Service/Functions have different identity endpoints and are listed as not tested.

## References

- Azure REST API reference (ARM): https://learn.microsoft.com/rest/api/azure/
- Azure RBAC role assignments: https://learn.microsoft.com/azure/role-based-access-control/overview
- Azure Instance Metadata Service (IMDS): https://learn.microsoft.com/azure/virtual-machines/instance-metadata-service
- Azure Storage security / public access: https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-configure
- Key Vault soft-delete and network security: https://learn.microsoft.com/azure/key-vault/general/security-features
- CIS Microsoft Azure Foundations Benchmark: https://www.cisecurity.org/benchmark/azure
