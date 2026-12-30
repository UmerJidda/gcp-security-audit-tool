# GCP Security Audit Tool

A read-only security assessment tool for Google Cloud. It authenticates with a service account JSON key, scans every accessible project, and writes one Excel workbook.

```
Service account JSON key  ->  read-only scan of accessible projects  ->  Excel security assessment
```

The tool never creates, changes or deletes cloud resources. Remediation text is informational only.

A sample workbook built from entirely synthetic data is in [`samples/sample_security_assessment.xlsx`](samples/sample_security_assessment.xlsx). Regenerate it with `python tests/build_sample_report.py`.

---

## Installation

Developed and tested on Python 3.12.

```bash
pip install -r requirements.txt
```

Development and tests:

```bash
pip install -r requirements-dev.txt
python -m pytest tests
```

The tests use mocked GCP responses. They need no credentials and make no network calls.

---

## Usage

```bash
python gcp_audit.py
```

The tool prompts for the path to the service account JSON key, discovers the active projects that key can see, scans them in parallel and writes `gcp_security_audit.xlsx`.

Options (all optional):

| Option | Meaning |
|---|---|
| `--output FILE` | Report path (default `gcp_security_audit.xlsx`) |
| `--key-file FILE` | Key path. Skips the interactive prompt |
| `--projects ID[,ID...]` | Scan only these projects instead of discovering all |
| `--categories KEY[,KEY...]` | Scan only these services: `iam, compute, vpc, storage, gke, load_balancers, logging_monitoring, cloud_functions, cloud_run, bigquery, pubsub, secret, artifact, dns, scheduler, tasks, iam_principals, service_accounts, service_account_keys, firewall_rules, subnets, disks, snapshots_images, org_policies, public_iam_sweep, firewall_policies, cloud_sql, gke_node_pools`. `iam` is the original IAM binding sheet. `vpc`, `compute` and `storage` keep their original sheets |
| `--allowed-domains D[,D...]` | Identity domains treated as internal. Users, groups and domains outside the list are flagged (GCP-IAM-008, GCP-IAM-015, GCP-STORAGE-008). Personal Gmail accounts are always flagged. Without this option, other domains are not assessed |
| `--workers N` | Projects scanned in parallel (default 10) |
| `--service-workers N` | Services scanned in parallel per project (default 6) |
| `--rate-limit N` | Cap API calls per second across all threads (default unlimited) |
| `--verbose` | Debug logging (credential-like text is redacted) |

Ctrl+C stops the scan and writes a partial report. Projects that did not finish are listed as `NOT_SCANNED` in the Scan Summary sheet.

---

## Authentication

A service account JSON key is the only supported credential. The key is read from the path you give, used to build credentials with the `cloud-platform` scope, and never printed or written to the report. Keep key files out of the repository (`*.json` is git-ignored).

## Required permissions

The scanner only calls read methods (list, get, getIamPolicy, query, and the read-only Phase 4 methods getEffectivePolicy, getEffectiveFirewalls and searchAllIamPolicies, all HTTP GET). It performs no remediation and changes nothing. Grant the service account read-only access on each project to scan. `roles/viewer` plus `roles/iam.securityReviewer` is a practical starting point. The calls used are:

- Resource Manager: list projects (names included), get a project (for `--projects`), get the project IAM policy
- Compute: list instances, networks, subnetworks, firewall rules, routes, disks, snapshots, images and forwarding rules; get the project (its common instance metadata); get the IAM policy of snapshots and images
- Cloud Storage: list buckets, get the bucket IAM policy, and read bucket and default object ACLs (`storage.buckets.get`, only for buckets that still have ACLs enabled). Object contents and object ACLs are never read
- Instance metadata is reduced to flags and counts (OS Login, serial port, number of SSH keys). Startup scripts, SSH key material and other metadata values are never stored
- IAM: get role definitions (`iam.roles.get`), list service accounts and their keys, get each service account's IAM policy
- GKE clusters, BigQuery datasets, Pub/Sub topics, Secret Manager secrets (metadata only; secret values are never read)
- Cloud DNS, Cloud Functions, Artifact Registry, Cloud Scheduler, Cloud Tasks (list)
- Cloud Run: list services, get each service's IAM policy (`run.services.getIamPolicy`), and the project IAM policy for inherited invoker grants
- Service Usage: list enabled services
- Phase 4. All of these are HTTP GET methods (checked in the discovery documents). Permissions are from Google's reference pages unless marked unverified:
  - Cloud Asset Inventory: `searchAllIamPolicies` needs `cloudasset.assets.searchAllIamPolicies` (and `serviceusage.services.use`). The Cloud Asset API must be enabled
  - Organization Policy: `projects.policies.getEffectivePolicy` needs `orgpolicy.policies.get`. `projects.policies.list` and `projects.constraints.list` are also read; their permissions (assumed `orgpolicy.policies.list` and `orgpolicy.constraints.list`) are unverified. The Organization Policy API must be enabled
  - Compute: `instances.getEffectiveFirewalls` needs `compute.instances.getEffectiveFirewalls`. The network list (already read) supplies the enforcement order
  - Cloud SQL Admin: `instances.list` needs `cloudsql.instances.list`. `flags.list` needs no permission. The Cloud SQL Admin API must be enabled
  - GKE: `clusters.list` needs `container.clusters.list`. `getServerConfig` is also read; its permission is unverified (Google's reference page does not state it)
- Policy Analyzer (dormant accounts and unused keys, optional): query last-authentication activity. Needs the Policy Analyzer API enabled and the `policyanalyzer.*LastAuthenticationActivities.query` permissions (for example `roles/policyanalyzer.activityAnalysisViewer`). If it is unavailable, the rest of the scan is unaffected

**Organization-level custom roles.** A project IAM policy can reference custom roles that are defined on the organization. Reading such a role needs `iam.roles.get` on the organization, which a project-scoped key usually lacks. The scanner then reports that role's permissions as *not assessed*, names the role, its scope (`organization-level custom role organizations/123/roles/x`) and the missing permission when the API names it. It never treats an unreadable role as harmless, and it still reports everything it can establish from the roles it can read.

Missing permissions never produce a security finding. They produce an `ERROR` result, listed as an assessment limitation. The permission lists above come from the API documentation and have not been validated against every project configuration.

---

## The workbook

Sheets, in order:

| Sheet | Purpose |
|---|---|
| `Executive Summary` | First sheet. Scan overview, security posture, three native charts and executive observations |
| `Scan Summary` | What was scanned, what each service produced, and why anything is incomplete |
| `Findings` | One register of every finding with type, confidence, evidence, why it matters, remediation and a documentation link |
| `IAM`, `IAM Principals`, `Service Accounts`, `SA Keys` | Identity |
| `Compute Engine`, `Disks`, `Snapshots & Images` | Compute |
| `VPC Networking`, `Firewall Rules`, `Firewall Policies`, `Subnets`, `Load Balancers` | Network (Firewall Policies: Phase 4) |
| `Cloud Storage`, `Cloud SQL`, `GKE`, `GKE Node Pools`, `Logging & Monitoring`, `Org Policies`, `Other Services` | Storage and platform services (Cloud SQL, GKE Node Pools, Org Policies: Phase 4; the Cloud Asset Inventory sweep is a section at the end of Other Services) |

The original eight sheets (`IAM`, `Compute Engine`, `VPC Networking`, `Cloud Storage`, `GKE`, `Load Balancers`, `Logging & Monitoring`, `Other Services`) keep their names and column layouts. Their order changed so that related sheets sit together. Phase 4 appends 13 cluster columns to the GKE sheet **after** `Customer Comment`; the first 19 columns keep their names and positions, and `audit_gke()` still returns 19 columns. Firewall Rules (a Phase 3 sheet) gained `Effective Verdict` and `Effective Detail` after `Exposure`. Other Services gained one section at the end. The counting definitions on the Executive Summary and Scan Summary are unchanged; organization policy rows, firewall policy rules and Cloud Asset Inventory bindings are assessment entries, not inventory.

### Executive Summary

Every figure on it is calculated from the scan results when the workbook is written, and matches the `Findings` and `Scan Summary` sheets. The three charts reference the cells in the tables on this sheet (findings by severity, findings by category, service scan status), not typed-in numbers. The values are fixed at generation time, not live formulas, so editing another sheet does not update the page.

- **Scan overview**: project ID and name (a table of projects when several are scanned), scan time (UTC), scanner version, scan status, services assessed, services partially assessed or failed, services not scanned, unique resources inventoried, resource assessments, check results.
- **Security posture**: unique findings, counts by severity, confirmed misconfigurations, warnings, unknown or incomplete check results, and resources with a finding.
- **Executive observations**: up to five priority observations (what was found, how many resources, confirmed or potential, why it matters, next step), findings by area, the important assessment limitations, and what needs human review. The wording follows the evidence: it does not call a project "insecure", and when the scan is incomplete it says the results reflect only what could be read.
- **How the numbers are counted**: the definition of every count and the arithmetic between service-level and unique totals (see below).

"Findings" here means unique findings with status `FAIL` or `WARNING`. Assessment limitations (reads that failed) are counted separately as unknown or incomplete check results.

### Scan Summary

One row per project and service: `Result` (`COMPLETE`, `PARTIAL`, `ERROR`, `SKIPPED`, `NOT_SCANNED`), `Resources Inventoried`, `Resource Assessments`, `Detail`, `Check Results`, and the split of those into `Assessed` (pass, fail or warning), `Flagged Results` (fail or warning), `Not Assessed` (error, unknown or skipped) and `Not Applicable`, plus the `Cause` of anything incomplete (permission denied, API not enabled, quota, excluded by `--categories`, interrupted). Below the table, outside the filter, are a service-level total row and the counting notes. Service rows can overlap, so their sum can exceed the unique totals on the Executive Summary.

### Findings

Grouped where it removes repetition without losing detail. Subnets without flow logs, for example, appear once per VPC ("4 of 4 subnets in VPC default (Default VPC)"), with every subnet and region listed in `Location(s)`. The per-subnet rows stay on the `Subnets` sheet. Default VPC findings are never suppressed. Assessment limitations are grouped the same way, one row per check and reason. Sorted by severity; filter and sort freely.

### Presentation

Navy header bands, banded rows, borders, frozen header rows, filters, wrapped text, consistent date and number formats, severity and status colours applied as **conditional formatting** (so they follow the values if you sort or edit), tab colours by area, landscape A4 fit-to-width printing with repeating header rows, and page headers and footers. A yellow `Customer Comment` column is left for your notes. The header row stays on row 1 of every technical sheet, so filters, scripts and pivot tables keep working.

Not verified: the workbook was checked programmatically (`tests/validate_workbook.py`: well-formed XML parts, merged ranges, chart references and values, filters, freeze panes, widths, conditional formats, hyperlinks, no formulas, print setup), not by opening it in Microsoft Excel. Fonts, colours, wrapping, row heights and chart appearance have not been seen rendered.

---

## How findings are classified

### Status

| Status | Meaning |
|---|---|
| `PASS` / `FAIL` | A check ran against collected evidence |
| `WARNING` | Needs a human decision: a potential risk, hardening recommendation or observation |
| `ERROR` | The data could not be read (for example permission denied). This is a limitation, not a finding |
| `SKIPPED` | The API is not enabled in that project |
| `UNKNOWN` | No evidence was collected |
| `NOT_APPLICABLE` | The check does not apply to this resource |

### Finding type

| Type | Meaning |
|---|---|
| Confirmed misconfiguration | The collected configuration deviates from a clear baseline (a `FAIL`). It does not mean the resource is reachable or exploited |
| Potential risk | An exposure or capability that needs a decision, such as an admin holding an escalation permission |
| Hardening recommendation | Defence in depth or resilience, such as versioning or public access prevention. Not a vulnerability by itself |
| Informational observation | Worth knowing, not a weakness by itself, such as a web server with ports 80/443 open |
| Assessment limitation | The scanner could not assess this |

Severity says how much a finding matters; type says what kind of statement it is; confidence says how sure the evidence makes us. Severity can be lowered by context (below) and is never raised to make a report look more impressive. There is no environment label: a finding in a QA or staging project is assessed exactly like one in production.

### Firewall rules: configuration, applicability, reachability

A firewall finding separates three questions:

1. **Permissive configuration**: the rule allows traffic from `0.0.0.0/0` or `::/0` on a sensitive or unusual port.
2. **Applicability**: which VMs the rule applies to, matched by network and by target tag or target service account. Each rule shows `Applies To` and `Exposure`.
3. **Effective verdict** (Phase 4): how rule priority, deny rules and hierarchical, system and network firewall policies resolve the traffic, from `instances.getEffectiveFirewalls`. Reported next to the configured result without changing it (see below). Reachability is still not established.

| Exposure | Status | Severity |
|---|---|---|
| Applies to a running VM with an external IP | `FAIL` (reachability not verified) | the port's severity |
| Applies to VMs, but none is running with an external IP | `WARNING` | one step lower |
| Applies to no VM | `WARNING`, hardening | two steps lower |
| VM inventory could not be read | `WARNING`, low confidence | one step lower |

Port severity when exposed: SSH, RDP and database or data-store ports (PostgreSQL, MySQL, MongoDB, Redis and others) are `HIGH`; MQTT, FTP and a few cleartext services are `MEDIUM`; rules that open every protocol or port are `CRITICAL`; custom application ports are `MEDIUM` (`HIGH` for wide ranges) and reported as potential risk because the service behind them is unknown. HTTP and HTTPS (80/443) are not reported as a weakness.

### Effective firewall verdicts (Phase 4)

For each running VM with an external IP, the scanner reads `instances.getEffectiveFirewalls` once per network interface. The response holds the VPC firewall rules and the firewall policies that apply to the interface, each with a type (Google documents `HIERARCHY`, `NETWORK`, `NETWORK_REGIONAL`, `SYSTEM_GLOBAL` and `SYSTEM_REGIONAL`). It is the only read-only method that also returns system policies. The verdict is evaluated in Google's documented order, which depends on the network's `networkFirewallPolicyEnforcementOrder`:

| `AFTER_CLASSIC_FIREWALL` (default) | `BEFORE_CLASSIC_FIREWALL` |
|---|---|
| 1. Hierarchical policies | 1. Hierarchical policies |
| 2. Regional system policies | 2. Regional system policies |
| 3. VPC firewall rules | 3. Global network policy |
| 4. Global network policy | 4. Regional network policies |
| 5. Regional network policies | 5. VPC firewall rules |
| 6. Implied ingress deny | 6. Implied ingress deny |

Within a tier, rules are taken by priority. A VPC deny wins over an allow at equal priority. `goto_next` continues to the next tier. Ports are tracked as ranges, so a deny on 22 followed by an allow-all leaves the other ports allowed. IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) are evaluated separately.

| Verdict | Meaning |
|---|---|
| `ALLOWED` | A fully evaluated rule allows internet traffic on at least one port the configured rule opens |
| `BLOCKED` | Every such port is denied, or falls to the implied deny |
| `UNCERTAIN` | The outcome could not be established. Causes: a rule matches by FQDN, geolocation, address group, threat intelligence or secure tag; a source covers only part of the internet; several policies in one tier have no documented order between them (for example two hierarchical policies, since the response does not say which is the organization's); a policy type with no documented place in the order (`SYSTEM_GLOBAL`, unknown types); `apply_security_profile_group`; or the configured rule is missing from the effective response |
| `NOT_EVALUATED` | The effective read failed (permission, API error), the network list could not be read, or the enforcement order is not recognised. The service is marked `PARTIAL` with the cause |
| `NOT_APPLICABLE` | No running VM with an external IP is affected |

The verdict is shown in `Effective Verdict` and `Effective Detail` on the Firewall Rules sheet, and in `Why It Matters` on the Findings sheet for GCP-NET-002/003/004/005/016 and GCP-COMPUTE-001. **It never changes the configured finding's status, severity or comment.** A `BLOCKED` verdict only removes the exposure boost from the executive priority score. GCP-NET-017 reports firewall *policy* rules (hierarchical, system or network) that allow internet ingress to administrative, database or all ports; they appear on the Firewall Policies sheet. Policy rules are only visible when they apply to a running VM with an external IP. None of this is a reachability test.

### Effective Organization Policy (Phase 4)

For 11 constraints the scanner reads the project's effective policy (`projects.policies.getEffectivePolicy`), lists the policies set on the project itself (`projects.policies.list`) and lists the available constraints with their defaults (`projects.constraints.list`). All 11 appear on the Org Policies sheet with the effective state (`ENFORCED`, `NOT_ENFORCED`, `ALLOW_ALL`, `DENY_ALL`, `RESTRICTED`, `UNSET`, `CONDITIONAL`, `RESET`, `DENIED`, `UNSUPPORTED`, `UNKNOWN`), the source (`Set on this project`, `Inherited (the originating policy is not identified)` or `Not set`), the values and the constraint default. The effective result does not say which folder or organization set a rule, and the scanner never claims to know.

Findings are generated for six constraints only, each a LOW hardening recommendation, and only when the constraint is not enforced *and* the related exposure was observed:

| ID | Constraint | Related exposure |
|---|---|---|
| GCP-ORG-001 | `iam.disableServiceAccountKeyCreation` | user-managed service account keys exist |
| GCP-ORG-002 | `compute.vmExternalIpAccess` | VMs with external IPs exist |
| GCP-ORG-003 | `storage.publicAccessPrevention` | buckets without bucket-level prevention |
| GCP-ORG-004 | `iam.allowedPolicyMemberDomains` | public or external principals in the project policy |
| GCP-ORG-005 | `compute.requireOsLogin` | VMs without OS Login |
| GCP-ORG-006 | `sql.restrictPublicIp` | Cloud SQL instances with a public IP |

The other five (`compute.skipDefaultNetworkCreation`, `iam.automaticIamGrantsForDefaultServiceAccounts`, `compute.requireShieldedVm`, `compute.disableSerialPortAccess`, `gcp.resourceLocations`) are reported for context only. `gcp.resourceLocations` shows its state and values; resource locations are not checked against it. An enforced constraint is noted on related findings (for example GCP-COMPUTE-005) as governing new or changed resources. That note never changes the finding, because enforcement does not prove that existing resources comply.

### Cloud Asset Inventory public IAM sweep (GCP-IAM-017)

`searchAllIamPolicies` is called with `scope=projects/<id>` and the queries `policy:allUsers` and `policy:allAuthenticatedUsers`, reading every page. Each binding is then checked for an exact public principal, because the server matches text, including conditions. Resource types that already have a direct check (project, bucket, service account, snapshot, image, Cloud Run service) are counted but not reported again. Severity follows the role:

| Role | Unconditional | Conditional |
|---|---|---|
| Administrative, impersonation or secret access (owner, editor, `*.admin`, secret accessor, KMS decrypt, token creator; custom roles with `setIamPolicy`, wildcards or impersonation permissions) | `FAIL` CRITICAL | `WARNING` MEDIUM |
| Known data roles (BigQuery data viewer/editor, Pub/Sub subscriber/publisher, Artifact Registry reader/writer, ...) | `FAIL` HIGH | `WARNING` MEDIUM |
| Metadata-only or intentionally public roles (viewers, invoker roles) | `WARNING` MEDIUM | `WARNING` MEDIUM |
| Unknown roles, or custom roles whose definition cannot be read | `WARNING` MEDIUM, confidence LOW | `WARNING` MEDIUM |

Every result says that Cloud Asset Inventory IAM data can lag the live policy by about 36 hours (documented). The sweep is project scope only. Inherited folder and organization policies are not expanded, so it is not organization-wide coverage.

### Cloud SQL (Phase 4)

`sqladmin` `instances.list` (all pages) supplies the configuration, and `flags.list` per database version decides whether a flag exists for that engine. Only an explicitly permissive setting is a `FAIL`: an authorized network of `0.0.0.0/0` on a public IP (GCP-SQL-002, HIGH). A public IP is MEDIUM with authorized networks and an observation without them, since only the Auth Proxy can connect then. Connections that may be unencrypted are MEDIUM on a public IP and LOW on private IP. Backups, point-in-time recovery, deletion protection, PostgreSQL connection logging, IAM database authentication and CMEK are LOW hardening recommendations. Database flags that are not set on the instance are `UNKNOWN`, because the API does not return defaults. A stopped instance (activation policy `NEVER`) is reported one severity step lower. Read replicas are `NOT_APPLICABLE` for backup checks.

### GKE (Phase 4)

GKE is now assessed from the control-plane API only (`clusters.list` and `getServerConfig`). Kubernetes RBAC, workloads, NetworkPolicy objects and pod security need the Kubernetes API. The GKE sheet says so in `Kubernetes-Level Controls`, and those controls are never reported as `PASS`. `missing_zones` from the list call marks both GKE services `PARTIAL`. `FAIL` is limited to explicit insecure settings: legacy ABAC (HIGH), basic authentication (HIGH) and an authorized network of `0.0.0.0/0` (MEDIUM, because the API still authenticates). Broad node scopes are at most a HIGH warning, and only with the default service account and without the GKE metadata server. Everything else is a MEDIUM potential risk or a LOW/MEDIUM hardening recommendation. Version support compares the minor version with the versions `getServerConfig` offers for the location. If that call fails the result is `UNKNOWN`. Autopilot clusters are `NOT_APPLICABLE` for settings Google manages.

### Compute: VM state and external IPs

An external IP alone does not make a VM reachable. GCP-COMPUTE-001 combines it with the firewall rules that apply to the VM. A VM that is not running keeps its findings, with severity one step lower and a note that nothing is exposed until it starts; its exposure findings are warnings, not confirmed. States are grouped as running, stopped (`STOPPED`, `TERMINATED`, `SUSPENDED`), other (transitions) and unknown. Disk encryption is shown (Google-managed, CMEK, CSEK) but never flagged.

### Identity: principal classes

Every principal is classified: human user, Google Group, user-created service account, Google-managed service agent, default service account, external principal (personal account or domain outside `--allowed-domains`), public principal, or other. A Google-managed service agent is **not** suppressed, and not treated as a human administrator either: its findings are reported one severity step lower with an explanation of why the grant is noteworthy. Default service accounts get an explanation that the grant applies to every workload using them.

### Storage: exposure versus configuration

IAM exposure (GCP-STORAGE-001) and ACL exposure (GCP-STORAGE-002) are assessed separately. A public grant is a `FAIL` only when the role is known to allow something and public access prevention is not enforced; the comment says what the role allows ("read objects"). A custom role is a `WARNING` because its permissions were not assessed. With public access prevention enforced, a public binding is a warning that it should be removed, since the prevention is documented to block it. Uniform bucket-level access, public access prevention, versioning, retention and logging are hardening or resilience recommendations, not claims that data is public.

### Cloud Run: ingress is not authentication (GCP-RUN-001)

Ingress controls which networks can reach a service. The invoker IAM policy controls who may call it. The scanner reads both (Cloud Run v1: the service list for ingress, `projects.locations.services.getIamPolicy` with policy version 3 for the invoker policy, and the project IAM policy for grants the service inherits) and classifies the combination. Ingress other than `all` is a pass.

| Evidence with ingress `all` | Result | Type | Severity | Confidence |
| --- | --- | --- | --- | --- |
| `allUsers` holds `roles/run.invoker` or `roles/run.admin` with no condition (on the service or the project), or the invoker IAM check is disabled | `FAIL` | Confirmed misconfiguration | HIGH | HIGH |
| `allUsers` appears only through a conditional binding, or with a role not known to grant invocation | `WARNING` | Potential risk | MEDIUM | MEDIUM |
| `allAuthenticatedUsers` can invoke (any Google account, not unauthenticated) | `WARNING` | Potential risk | MEDIUM | MEDIUM |
| The invoker policy or the project policy could not be read (permission, missing region) | `WARNING`, the comment says what could not be assessed and which permission is needed (`run.services.getIamPolicy`) | Potential risk | MEDIUM | LOW |
| Policy readable, no public invoker access | `WARNING` | Informational observation | LOW | MEDIUM |

Conditions are kept as evidence but not evaluated, so a conditional grant is never reported as unconditional. A failed read marks the Cloud Run service scan `PARTIAL` with its cause. Folder and organization IAM policies are not read.

### How the numbers are counted

The workbook uses one set of definitions on the Executive Summary (section "How the numbers are counted") and the Scan Summary:

| Measure | Meaning |
| --- | --- |
| Unique resources inventoried | Distinct resources, each counted once even if several services list it. Identity: project, type, name and location. |
| Resource assessments | Every entry a collector produced and checks evaluated, including IAM bindings, principals and API status entries that are not resources. |
| Check results | One check on one entry. Each is PASS, FAIL, WARNING, ERROR, UNKNOWN, SKIPPED or NOT_APPLICABLE. |
| Flagged check results (service level) | FAIL and WARNING results summed across services. Services can overlap. |
| Unique findings | Flagged results after exact duplicates are dropped and grouped results (such as the subnets of one VPC) are merged into one row. Identity: check, resource and location, outcome, severity, confidence, explanation and evidence, so findings with different evidence are never merged. |
| Resources with a finding | Distinct resources named by at least one unique finding. |

The totals are expected to differ, and the Executive Summary shows the arithmetic: resource assessments = unique resources + policy and status entries + resources listed by more than one service; flagged check results = unique findings + results merged into groups + exact duplicates removed. The Scan Summary adds a service-level total row below the table and says that service rows can overlap.

### Executive observation priority

Observations are ordered by a score, not by the order the scanner found them: severity weight (Critical 100, High 60, Medium 30, Low 10, Informational 2) x evidence weight (confirmed 1.0, potential 0.5, hardening 0.25, observation 0.1) x confidence weight (High 1.0, Medium 0.8, Low 0.5), times 1.25 for a confirmed finding of a check that detects public or internet exposure. A potential finding therefore does not outrank a confirmed one on static severity alone. Whether a rule applies to a running VM with an external IP is already part of the status and severity the checks assign, so a stopped VM scores lower than a running one. No asset-criticality data is collected, so business impact is represented only by the check's severity. Ties are broken by confirmed status, severity, affected resources and check id, which makes the order deterministic. Findings that describe one underlying risk (for example every internet-open firewall rule and external IP) form one observation. Each observation says what was found, how many resources it affects, whether it is confirmed or potential, why it matters and the next step, and it notes when the confidence is low or the assessment of that area is incomplete. Up to five are shown.

---

## Checks implemented

Severity is the highest the check can report; the actual severity depends on context as described above.

| ID | Check | Severity |
|---|---|---|
| GCP-IAM-001 | `allUsers` / `allAuthenticatedUsers` in the project IAM policy | CRITICAL |
| GCP-IAM-002 | `roles/owner` or `roles/editor` assigned (conditional: warning; Google-managed agent: lower warning) | HIGH |
| GCP-IAM-003 | Custom role with wildcard or escalation-capable permissions, or one that cannot be read | MEDIUM |
| GCP-IAM-004 | Binding for a deleted principal | LOW |
| GCP-IAM-005 | Principal holds direct privilege-escalation permissions (set IAM policy, create SA keys, update custom role, create HMAC keys) | HIGH |
| GCP-IAM-006 | `actAs` plus a permission that creates a resource running as a service account | MEDIUM |
| GCP-IAM-007 | Principal can impersonate any service account in the project | HIGH |
| GCP-IAM-008 | Personal Google account, or a domain outside `--allowed-domains` | MEDIUM |
| GCP-IAM-009 | Service account from another project holds privileged access | MEDIUM |
| GCP-IAM-010 | Default Compute/App Engine service account holds `roles/editor` | MEDIUM |
| GCP-IAM-011 | Service account has user-managed keys | MEDIUM |
| GCP-IAM-012 | User-managed key older than 90 days (disabled and expired keys excluded) | MEDIUM |
| GCP-IAM-013 | User-managed key not used within 90 days (Policy Analyzer, inferred) | LOW |
| GCP-IAM-014 | Service account IAM policy grants public access | CRITICAL |
| GCP-IAM-015 | Impersonation of a service account granted to a personal or unapproved-domain principal | HIGH |
| GCP-IAM-016 | Service account appears dormant, no authentication in 90 days (Policy Analyzer, inferred) | LOW |
| GCP-NET-001 | External load balancer forwarding rule | MEDIUM |
| GCP-NET-002 | Firewall rule allows SSH (22) from the internet | HIGH |
| GCP-NET-003 | Firewall rule allows RDP (3389) from the internet | HIGH |
| GCP-NET-004 | Firewall rule allows all protocols or all ports from the internet | CRITICAL |
| GCP-NET-005 | Firewall rule exposes database or management ports to the internet (see `SENSITIVE_PORTS`) | HIGH |
| GCP-NET-006 | Internet-open firewall rule has logging disabled | LOW |
| GCP-NET-007 | Explicit allow-all egress rule to the internet | LOW |
| GCP-NET-008 | Default VPC network exists | MEDIUM |
| GCP-NET-009 | Legacy network exists | MEDIUM |
| GCP-NET-010 | VPC peering with a network in another project | LOW (observation) |
| GCP-NET-011 | VPC peering is not ACTIVE | LOW |
| GCP-NET-012 | Custom 0.0.0.0/0 route to a non-gateway next hop | LOW |
| GCP-NET-013 | VPC Flow Logs disabled on a subnet (grouped per VPC in `Findings`) | MEDIUM |
| GCP-NET-014 | Private Google Access disabled on a subnet (grouped per VPC) | LOW |
| GCP-NET-015 | External load balancer with a plain HTTP listener | MEDIUM |
| GCP-NET-016 | Custom application ports open to the internet | MEDIUM (HIGH for wide ranges) |
| GCP-COMPUTE-001 | VM external IP, judged with the firewall rules that apply to it | HIGH |
| GCP-COMPUTE-002 | Instance runs as the default Compute Engine service account | MEDIUM |
| GCP-COMPUTE-003 | Default service account with the cloud-platform scope (FAIL) or other broad scopes (WARNING) | HIGH |
| GCP-COMPUTE-004 | Shielded VM: vTPM or integrity monitoring off (FAIL); Secure Boot off or no configuration (WARNING) | MEDIUM |
| GCP-COMPUTE-005 | OS Login not enabled (instance, else project) | MEDIUM |
| GCP-COMPUTE-006 | Project-wide SSH keys apply (OS Login off, project keys exist, not blocked) | MEDIUM |
| GCP-COMPUTE-007 | Serial port access enabled (instance, else project) | MEDIUM |
| GCP-COMPUTE-008 | IP forwarding enabled | MEDIUM |
| GCP-COMPUTE-009 | SSH keys stored in instance metadata (OS Login off) | LOW |
| GCP-COMPUTE-010 | Persistent disk not attached to any instance | LOW (observation) |
| GCP-COMPUTE-011 | Snapshot or image shared with allUsers / allAuthenticatedUsers | CRITICAL |
| GCP-STORAGE-001 | Bucket IAM policy grants a public principal (role capability and public access prevention taken into account) | CRITICAL |
| GCP-STORAGE-002 | Bucket ACL or default object ACL grants public access (only while uniform access is off) | CRITICAL |
| GCP-STORAGE-003 | Public access prevention not enforced (hardening) | LOW |
| GCP-STORAGE-004 | Uniform bucket-level access disabled (hardening; MEDIUM only when custom ACLs grant access) | MEDIUM |
| GCP-STORAGE-005 | Object versioning disabled (resilience recommendation) | LOW |
| GCP-STORAGE-006 | Retention policy exists but is not locked (resilience recommendation) | LOW |
| GCP-STORAGE-007 | Bucket access logging not configured (hardening; Data Access audit logs not evaluated) | LOW |
| GCP-STORAGE-008 | Bucket access granted to a personal account or an unapproved domain | MEDIUM |
| GCP-RUN-001 | Cloud Run service reachable from the internet: ingress `all` combined with the invoker policy (FAIL only when `allUsers` can invoke; see above) | HIGH |
| GCP-LOG-001 | Cloud Logging API enabled | MEDIUM |
| GCP-LOG-002 | Cloud Monitoring API enabled | LOW |
| GCP-IAM-017 | Public principal in a resource IAM policy (Cloud Asset Inventory, non-covered types) | role-aware: CRITICAL / HIGH / MEDIUM |
| GCP-NET-017 | Firewall policy rule allows internet ingress to administrative, database or all ports | HIGH (CRITICAL for all ports) |
| GCP-ORG-001..006 | Preventive organization policy not enforced where the related exposure exists (see above) | LOW, hardening |
| GCP-SQL-001 | Cloud SQL public IPv4 | MEDIUM (LOW observation without authorized networks) |
| GCP-SQL-002 | Authorized network `0.0.0.0/0` (FAIL) or a very broad public range | HIGH / MEDIUM |
| GCP-SQL-003 | Unencrypted connections allowed | MEDIUM public / LOW private |
| GCP-SQL-004..006 | Backups, point-in-time recovery, deletion protection | LOW, hardening |
| GCP-SQL-007 | MySQL `local_infile` on | MEDIUM |
| GCP-SQL-008 | PostgreSQL `log_connections` / `log_disconnections` off | LOW, hardening |
| GCP-SQL-009 | SQL Server `cross db ownership chaining` / `contained database authentication` on | MEDIUM |
| GCP-SQL-010 | IAM database authentication not enabled | LOW, hardening |
| GCP-SQL-011 | No customer-managed encryption key | LOW, hardening |
| GCP-GKE-001 | Public control-plane endpoint | LOW, hardening |
| GCP-GKE-002 | Authorized networks off (WARNING) or `0.0.0.0/0` (FAIL) | MEDIUM |
| GCP-GKE-003 | No network policy enforcer (network policy or Dataplane V2) | MEDIUM, hardening |
| GCP-GKE-004 | Legacy ABAC enabled | HIGH |
| GCP-GKE-005 | Basic authentication (FAIL, HIGH) or client certificate issued (WARNING, MEDIUM) | HIGH / MEDIUM |
| GCP-GKE-006 | Workload Identity not configured | MEDIUM, hardening |
| GCP-GKE-007 | Node pool uses the default Compute Engine service account | MEDIUM |
| GCP-GKE-008 | Node pool broad OAuth scopes | MEDIUM (HIGH with default SA and no GKE metadata server) |
| GCP-GKE-009 | Shielded GKE nodes off | LOW, hardening |
| GCP-GKE-010 | Node image not Container-Optimized OS | LOW, hardening |
| GCP-GKE-011 | GKE metadata server not used | MEDIUM, hardening |
| GCP-GKE-012 | No release channel | LOW, hardening |
| GCP-GKE-013 | Node auto-upgrade or auto-repair off | LOW, hardening |
| GCP-GKE-014 | Control-plane or node version no longer offered (`getServerConfig`) | MEDIUM |
| GCP-GKE-015 | Binary Authorization not enabled | LOW, hardening |
| GCP-GKE-016 | Application-layer secrets encryption off | LOW, hardening |
| GCP-GKE-017 | Logging or monitoring disabled | MEDIUM, hardening |
| GCP-GKE-018 | Security posture disabled | LOW, hardening |

Every check has an ID, description, evidence requirements, remediation and a documentation link. BigQuery, Pub/Sub, Secret Manager, DNS, Functions, Artifact Registry, Scheduler and Tasks are inventory only for now.

Documentation links point to `cloud.google.com` pages and were checked to resolve. Section anchors (the part after `#`) cannot be checked that way.

## Settings and thresholds

The thresholds live in one place, the `SETTINGS` object near the top of `gcp_audit.py`. They are deliberately not command-line options. To change one, edit the file.

| Setting | Default | Used by | Meaning |
|---|---|---|---|
| `SETTINGS.key_max_age_days` | 90 | GCP-IAM-012 | A user-managed service account key older than this fails. Disabled and expired keys are excluded |
| `SETTINGS.dormant_days` | 90 | GCP-IAM-013, GCP-IAM-016 | No authentication for this long (per Policy Analyzer) is reported as possible dormancy |
| `SETTINGS.allowed_domains` | none | GCP-IAM-008, GCP-IAM-015, GCP-STORAGE-008 | Set with `--allowed-domains`. Personal Gmail accounts are always flagged; other domains are only judged when this is set |

Other fixed lists in the same file: `SENSITIVE_PORTS` and `PORT_SEVERITY` (firewall port severity), `WEB_PORTS`, `DIRECT_ESCALATION`, `ACT_AS_COMBINATIONS` and `IMPERSONATION_PERMISSIONS` (IAM escalation), `USER_SUBNET_PURPOSES` (which subnets flow-log and Private Google Access checks apply to), `FULL_ACCESS_SCOPE` and `BROAD_SCOPES` (VM access scopes), `BUCKET_ROLE_CAPABILITY` (what a public bucket role allows), and `CHECK_META` (documentation link and finding type for each check).

Policy Analyzer results (GCP-IAM-013, GCP-IAM-016) are qualified on purpose. They come from a bounded observation window, so they are reported as `WARNING` with `LOW` severity, never as `FAIL`, and the comment says the dormancy is inferred and not confirmed. When the API has no record of an account or key, the result is `UNKNOWN`.

---

## History of changes to behaviour

**v4.0.0: Phase 4, Integration 1 (effective controls, Cloud SQL, GKE)**

- 37 new checks (91 in total): GCP-IAM-017, GCP-NET-017, GCP-ORG-001..006, GCP-SQL-001..011, GCP-GKE-001..018. Five new services and four new sheets (Firewall Policies, Cloud SQL, GKE Node Pools, Org Policies), plus a Cloud Asset Inventory section in Other Services.
- Firewall Rules shows an effective verdict next to every internet-open rule; configured results are unchanged. Wording of the firewall comments changed from "priority, deny rules and firewall policies are not evaluated" to "the effective verdict ... is reported separately".
- GKE is no longer inventory only. GKE rows may now be WARNING or FAIL. Cluster status is written as its name (`RUNNING`) instead of an enum number.
- Compute and network library calls and the new GKE calls now go through the shared retry and `--rate-limit` path.

**Phase 3.5 final refinement (Cloud Run, counts, priorities)**

- GCP-RUN-001 no longer reports `ingress=all` alone as a confirmed HIGH failure. It reads the invoker IAM policy and classifies the combination (table above). A failed read is a qualified warning and marks the service scan partial.
- Resource and finding counts have central definitions, are deduplicated by a documented identity, and are explained on the Executive Summary and Scan Summary. Scan Summary columns were renamed and one added (`Resources Inventoried`, `Resource Assessments`, `Check Results`, `Flagged Results`).
- Executive observations are ordered by a deterministic score, one per underlying risk. The Executive Summary section "Most important confirmed findings" became "Priority observations".
- Tests: sanitized regression estate (`tests/regression_estate.py`), workbook validator (`tests/validate_workbook.py`).

**Phase 3.5 (live validation, detection quality, reporting)**

- Executive Summary, Scan Summary and Findings sheets; all sheets restyled; sheet order grouped. Scan Summary gained check counts and causes.
- Firewall findings now state which VMs a rule applies to, and a confirmed finding needs a running VM with an external IP. Severity follows the port and the applicability. Custom application ports are reported (new GCP-NET-016); HTTP/HTTPS is not.
- GCP-COMPUTE-001 no longer claims "exposed to the internet" from an external IP alone. Its comment changed accordingly.
- VM operational state is taken into account; stopped VMs keep findings at lower severity with a note.
- Organization-level and project-level custom roles are distinguished. Unreadable roles are reported as not assessed with the scope and missing permission.
- Principals are classified; Google-managed service agents are reported with context, one step lower.
- Subnet findings are grouped per VPC in `Findings`, with default and custom VPCs distinguished.
- Storage: IAM and ACL exposure are separate; public access prevention and the role's capability are considered; uniform access, versioning and retention are labelled as hardening or resilience recommendations.
- GCP-STORAGE-004 is a `WARNING`, not a `FAIL`: disabling uniform access is not exposure.
- Findings carry a type, a confidence and a documentation link.

**Phase 3 (network, compute, storage)**

- Compute, VPC and storage sheets carry collected evidence instead of placeholders. Four sheets added: `Firewall Rules`, `Subnets`, `Disks`, `Snapshots & Images`.
- The `Load Balancers` `IP` and `Protocol` columns were always `-` because the scanner read attribute names that do not exist on the real client objects. They now show the address and protocol.
- Bucket IAM policies are read with conditions (policy version 3).
- Rows with a finding list the checks that could not run, as `(not assessed: ...)`.

**Phase 2 (identity and IAM)**

- 14 identity checks (GCP-IAM-003 to 016); three sheets: `IAM Principals`, `Service Accounts`, `SA Keys`.
- A conditional Owner/Editor binding is a `WARNING` (condition not evaluated).
- Rows with several warnings show all their comments. Only `FAIL`, `WARNING`, `ERROR`, `UNKNOWN` and `SKIPPED` results are stored as findings.

**Phase 1 (core engine)**

- A failed read is `ERROR` (or `SKIPPED` when the API is off), never `PASS` or an empty sheet.
- Hardcoded values were replaced with collected data or `UNKNOWN`. Inventory-only rows are `INFORMATIONAL` / `UNKNOWN`.
- The Logging/Monitoring check asks for enabled services only and reads every page.
- Buckets with `allAuthenticatedUsers` are detected. S.No is unique per sheet. Cloud Functions no longer fail on a missing `region` field.

---

## Limitations and known issues

**Validation.** The scanner has been tested with mocked API responses and checked against Google's published schemas and the client libraries' types. The earlier phases were also run once against a real project by the project owner. The Phase 3.5 changes, including the Cloud Run invoker-policy reads, and all Phase 4 Integration 1 reads (effective firewalls, organization policy, Cloud Asset Inventory, Cloud SQL, GKE) have not been run against a live project, and the workbook has not been opened in Microsoft Excel. Regression tests use a sanitized, invented estate that reproduces the patterns of the first live run; they are not recordings of live responses.

**Firewalls and networking**

- Reachability is never confirmed. The effective verdict covers the rules and policies `instances.getEffectiveFirewalls` returns for running VMs with an external IP; Cloud Armor, Cloud NAT, load balancer paths, routes and the VM's own firewall are not evaluated. Verdicts rely on Google's documented evaluation order and were tested only against synthetic responses. Hierarchical policies are treated as unordered (the response does not identify organization vs folder). `SYSTEM_GLOBAL` and unknown policy types make affected traffic `UNCERTAIN`. A rule with no source specified is not treated as open to the internet.
- Organization policy: only the project's effective policy for 11 constraints is read. The response shape for an unset constraint and the `policies.list` / `constraints.list` permissions are documented assumptions, not observed. Conditional organization policies are reported as `CONDITIONAL` and not evaluated.
- Cloud Asset Inventory: project scope only, data up to about 36 hours old. Role classes come from a built-in table; roles not in it are capped at MEDIUM.
- Cloud SQL: flag names were taken from Google's flag documentation and checked against `flags.list` at scan time; database flags that are not set are `UNKNOWN`. End-of-life versions are not assessed.
- GKE: RBAC, workloads, NetworkPolicy objects and runtime state are not assessed (no Kubernetes API access). Version support is a minor-version comparison against `getServerConfig`, whose permission is unverified.
- Applicability is matched by network, target tag and target service account. Instances in other projects that use a shared VPC network are matched only if they are listed in the scanned project.
- Only custom default routes (0.0.0.0/0, ::/0) with a non-gateway next hop are reported. Peering is checked for state and cross-project peers, not for the routes exchanged.
- Instance templates, managed instance groups, machine images, Cloud NAT, Cloud VPN/Interconnect, Private Service Connect, DNS policies and SSL policies are not assessed.
- Organization policy constraints (serial port, OS Login, public access prevention, shielded VM, allowed domains) are not read. A control enforced only by organization policy shows as not set on the resource.
- Only custom images of the scanned project are listed.

**Storage.** Object ACLs and object contents are not read. Signed URLs, HMAC keys, lifecycle rules, soft delete and replication are not assessed. Bucket access logging is a weak signal; Data Access audit logs are not evaluated. "Public access prevention blocks a public binding" is taken from Google's documentation and not tested against a live bucket.

**Identity**

- Cloud IAM at project level only. Organization and folder policies, Google Workspace / Cloud Identity controls (MFA, password policy, security keys, inactive human users) and workforce or workload identity federation are not assessed. Human users cannot be assessed for dormancy.
- Escalation detection uses a fixed list of permissions from published GCP research and covers project-level bindings. It does not trace bindings on individual resources, and does not detect every known path.
- Dormancy and unused-key results come from Policy Analyzer's bounded observation window. The missing-field case (no authentication seen) is an inference from an undocumented response shape, and unverified against a live project.
- Service account and principal classes are recognised by email pattern.

**Other services.** The Logging/Monitoring check verifies that the APIs are enabled, not audit log settings, sinks or alert policies. Cloud Run: unauthenticated access is established only from an unconditional `allUsers` invoker grant on the service or project, or the documented `run.googleapis.com/invoker-iam-disabled` annotation. Conditions are not evaluated, folder and organization IAM policies are not read, and `allUsers` with a custom role is not assumed to grant invocation. Cloud Run is read through the global v1 endpoint, which may not list every region, and the service region is taken from the `cloud.googleapis.com/location` label.

**Scale.** Each snapshot and image needs one IAM-policy call, and each bucket with ACLs enabled needs two ACL calls. Large estates take longer; use `--rate-limit` if you hit quotas.

**Report.** Executive Summary figures are calculated when the workbook is written, not live formulas. A `Customer Comment` column is kept for notes but is not read back by the scanner.
