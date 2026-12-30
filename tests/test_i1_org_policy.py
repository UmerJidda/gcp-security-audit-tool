"""Phase 4, Integration 1: effective Organization Policy (projects.policies.getEffectivePolicy, policies.list,
constraints.list). All 11 constraints are inventoried; findings exist only for the six justified recommendations."""
import pytest

import fakes
import fixtures_i1 as f1
import fixtures_iam as fi
from fixtures_net import P, instances, net_estate, vm

CONSTRAINTS = [c for c, _k, _l in __import__("fakes").load_current().ORG_CONSTRAINTS]
CATS = ("--projects", P, "--categories", "org_policies")


def estate(effective=None, local=(), constraints=None, list_error=None, **extra):
    d = net_estate()
    d["discovery"].update(f1.org_tables(effective, local, constraints, list_error))
    for k, v in extra.items():
        d["discovery"][k] = v
    return d


def org_rows(sheets):
    return {r["Constraint"]: r for r in fakes.workbook_rows(sheets, "Org Policies")}


# ====================================================================== parsing

@pytest.mark.parametrize("kind,policy,state", [
    ("boolean", {"spec": {"rules": [{"enforce": True}]}}, "ENFORCED"),
    ("boolean", {"spec": {"rules": [{}]}}, "NOT_ENFORCED"),                   # proto3 JSON omits enforce=false
    ("boolean", {"spec": {"rules": [{"enforce": False}]}}, "NOT_ENFORCED"),
    ("boolean", {}, "UNSET"), ("boolean", {"spec": {}}, "UNSET"),
    ("boolean", {"dryRunSpec": {"rules": [{"enforce": True}]}}, "UNSET"),     # dry run is audit only
    ("boolean", {"spec": {"reset": True}}, "RESET"),
    ("boolean", {"spec": {"rules": [{"enforce": True, "condition": {"expression": "x"}}, {"enforce": False}]}},
     "CONDITIONAL"),
    ("list", {"spec": {"rules": [{"allowAll": True}]}}, "ALLOW_ALL"),
    ("list", {"spec": {"rules": [{"denyAll": True}]}}, "DENY_ALL"),
    ("list", {"spec": {"rules": [{"values": {"allowedValues": ["in:us-locations"]}}]}}, "RESTRICTED"),
])
def test_effective_policy_states(scanner, kind, policy, state):
    assert scanner.parse_effective_policy(kind, policy)[0] == state


def test_list_values_are_kept(scanner):
    _, values = scanner.parse_effective_policy("list", {"spec": {"rules": [
        {"values": {"allowedValues": ["in:us-locations"], "deniedValues": ["europe-west9"]}}]}})
    assert values == ["allow:in:us-locations", "deny:europe-west9"]


# ====================================================================== the sheet

def test_all_eleven_constraints_are_inventoried(run_scan):
    sheets, calls = run_scan(estate(), *CATS)
    rows = org_rows(sheets)
    assert list(rows) == CONSTRAINTS and len(rows) == 11
    assert sheets["Org Policies"][0] == ["S.No", "Project", "Constraint", "Type", "Effective State", "Source", "Values",
                                         "Constraint Default", "Severity", "Status", "Comment", "Customer Comment"]
    names = sorted(kw["name"] for key, kw in calls if key == "orgpolicy.projects.policies.getEffectivePolicy")
    assert names == sorted(f"projects/{P}/policies/{c}" for c in CONSTRAINTS)


def test_context_only_constraints_never_produce_findings(run_scan):
    d = estate({c: f1.not_enforced() for c in CONSTRAINTS if c != "gcp.resourceLocations"})
    sheets, _ = run_scan(d, *CATS)
    rows = org_rows(sheets)
    for c in ("compute.skipDefaultNetworkCreation", "iam.automaticIamGrantsForDefaultServiceAccounts",
              "compute.requireShieldedVm", "compute.disableSerialPortAccess", "gcp.resourceLocations"):
        assert rows[c]["Status"] == "NOT_APPLICABLE" and rows[c]["Comment"].startswith("Reported for context only"), c
    ids = {r["Finding ID"] for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"]}
    assert ids <= {f"GCP-ORG-00{n}" for n in range(1, 7)}


def test_resource_locations_reports_state_and_values_only(run_scan):
    sheets, _ = run_scan(estate({"gcp.resourceLocations": f1.allowed_values("in:us-locations")}), *CATS)
    row = org_rows(sheets)["gcp.resourceLocations"]
    assert row["Effective State"] == "RESTRICTED" and row["Values"] == "allow:in:us-locations"
    assert row["Status"] == "NOT_APPLICABLE"


def test_source_says_local_inherited_or_default_without_naming_an_ancestor(run_scan):
    d = estate({"compute.requireOsLogin": f1.enforced(), "storage.publicAccessPrevention": f1.enforced()},
               local=["storage.publicAccessPrevention"])
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["storage.publicAccessPrevention"]["Source"] == "Set on this project"
    assert rows["compute.requireOsLogin"]["Source"] == "Inherited (the originating policy is not identified)"
    assert rows["sql.restrictPublicIp"]["Source"] == "Not set (constraint default)"


def test_unreadable_policy_list_leaves_the_source_undetermined(run_scan):
    d = estate({"compute.requireOsLogin": f1.enforced()}, list_error=f1.forbidden())
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["compute.requireOsLogin"]["Source"] == "Not determined"
    assert rows["compute.requireOsLogin"]["Effective State"] == "ENFORCED"


# ====================================================================== the six findings

def test_enforced_constraint_passes(run_scan):
    rows = org_rows(run_scan(estate({"compute.requireOsLogin": f1.enforced()}), *CATS)[0])
    assert rows["compute.requireOsLogin"]["Status"] == "PASS"


def test_not_enforced_with_related_exposure_is_a_low_hardening_warning(run_scan):
    sheets, _ = run_scan(estate(), *CATS)                     # happy_data has VMs without OS Login and external IPs
    rows = org_rows(sheets)
    row = rows["compute.requireOsLogin"]
    assert (row["Severity"], row["Status"]) == ("LOW", "WARNING") and "without OS Login" in row["Comment"]
    findings = [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-ORG-005"]
    assert findings and findings[0]["Finding Type"] == "Hardening recommendation" and findings[0]["Status"] == "WARNING"


def test_no_related_exposure_means_not_applicable(run_scan):
    d = estate()
    d["instances"] = {P: instances(vm("private")), "proj-b": []}
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["compute.vmExternalIpAccess"]["Status"] == "NOT_APPLICABLE"


def test_unreadable_related_evidence_is_unknown_not_a_finding(run_scan):
    d = estate()
    d["instances"] = {P: f1.forbidden("no compute.instances.list"), "proj-b": []}
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["compute.vmExternalIpAccess"]["Status"] == "UNKNOWN"
    assert rows["compute.requireOsLogin"]["Status"] == "UNKNOWN"


def test_restricted_list_constraint_passes(run_scan):
    d = estate({"compute.vmExternalIpAccess": f1.allowed_values(f"projects/{P}/zones/us-central1-a/instances/vm-public"),
                "iam.allowedPolicyMemberDomains": f1.allowed_values("C0abc123")})
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["compute.vmExternalIpAccess"]["Status"] == "PASS"
    assert rows["iam.allowedPolicyMemberDomains"]["Status"] == "PASS"


def test_allow_all_list_constraint_is_a_warning(run_scan):
    rows = org_rows(run_scan(estate({"compute.vmExternalIpAccess": {"spec": {"rules": [{"allowAll": True}]}}}), *CATS)[0])
    assert rows["compute.vmExternalIpAccess"]["Status"] == "WARNING"


def test_boolean_with_a_deny_default_is_treated_as_enforced(run_scan):
    d = estate()
    items = d["discovery"]["orgpolicy.projects.constraints.list"]["constraints"]
    for item in items:
        if item["name"].endswith("compute.requireOsLogin"):
            item["constraintDefault"] = "DENY"
    assert org_rows(run_scan(d, *CATS)[0])["compute.requireOsLogin"]["Status"] == "PASS"


def test_sql_trigger_uses_cloud_sql_inventory(run_scan):
    d = estate(**f1.sql_tables([f1.sql_instance("db", networks=["203.0.113.0/24"])]))
    rows = org_rows(run_scan(d, *CATS)[0])
    assert rows["sql.restrictPublicIp"]["Status"] == "WARNING" and "1 Cloud SQL instance" in rows["sql.restrictPublicIp"]["Comment"]
    d = estate(**f1.sql_tables([f1.sql_instance("db", public=False)]))
    assert org_rows(run_scan(d, *CATS)[0])["sql.restrictPublicIp"]["Status"] == "NOT_APPLICABLE"


def test_key_trigger_counts_user_managed_keys_only(run_scan):
    sa = "app@proj-a.iam.gserviceaccount.com"
    d = fi.iam_estate([], accounts=[fi.account(sa)], keys={sa: {"keys": [
        fi.sa_key(sa, "sys", "2024-01-01T00:00:00Z", key_type="SYSTEM_MANAGED")]}})
    d["discovery"].update(f1.org_tables())
    assert org_rows(run_scan(d, *CATS)[0])["iam.disableServiceAccountKeyCreation"]["Status"] == "NOT_APPLICABLE"


# ====================================================================== failures

def test_permission_denied_is_an_error_and_the_service_is_partial(run_scan):
    denied = f1.forbidden("Permission 'orgpolicy.policies.get' denied on resource 'projects/proj-a'")
    sheets, _ = run_scan(estate({"compute.requireOsLogin": denied}), *CATS)
    row = org_rows(sheets)["compute.requireOsLogin"]
    assert row["Effective State"] == "DENIED" and row["Status"] == "ERROR" and "Permission denied" in row["Comment"]
    summary = {r[1]: r for r in fakes.summary_table(sheets)}
    assert summary["Org Policies"][2] == "PARTIAL"


def test_api_disabled_skips_the_service(run_scan):
    d = estate({c: f1.api_disabled() for c in CONSTRAINTS})
    sheets, _ = run_scan(d, *CATS)
    assert {r[1]: r for r in fakes.summary_table(sheets)}["Org Policies"][2] == "SKIPPED"
    assert "PASS" not in str(sheets["Org Policies"])


def test_constraint_missing_from_the_constraint_list_is_unsupported(run_scan):
    names = [c for c in CONSTRAINTS if c != "sql.restrictPublicIp"]
    d = estate({"sql.restrictPublicIp": f1.http_error(400, "Constraint not found")}, constraints=names)
    row = org_rows(run_scan(d, *CATS)[0])["sql.restrictPublicIp"]
    assert row["Effective State"] == "UNSUPPORTED" and row["Status"] in ("UNKNOWN", "NOT_APPLICABLE")
    assert row["Status"] != "PASS"


def test_not_found_with_a_known_constraint_is_unset(run_scan):
    d = estate({"compute.requireOsLogin": f1.http_error(404, "not found")})
    assert org_rows(run_scan(d, *CATS)[0])["compute.requireOsLogin"]["Effective State"] == "UNSET"


def test_conditional_policy_is_unknown_never_pass(run_scan):
    cond = {"spec": {"rules": [{"enforce": True, "condition": {"expression": "resource.matchTag('a/b', 'c')"}},
                               {"enforce": False}]}}
    row = org_rows(run_scan(estate({"compute.requireOsLogin": cond}), *CATS)[0])["compute.requireOsLogin"]
    assert row["Effective State"] == "CONDITIONAL" and row["Status"] == "UNKNOWN"


# ====================================================================== context on other findings

def test_enforced_policy_adds_context_without_suppressing_the_resource_finding(run_scan):
    sheets, _ = run_scan(estate({"compute.requireOsLogin": f1.enforced()}), "--projects", P,
                         "--categories", "compute,org_policies")
    finding = next(r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-COMPUTE-005")
    assert finding["Status"] == "WARNING"
    assert "compute.requireOsLogin is enforced" in finding["Why It Matters"]
    assert "does not show that this resource complies" in finding["Why It Matters"]
    assert "compute.requireOsLogin" not in finding["Detail"]                     # the technical comment is unchanged


def test_no_context_when_the_org_policy_service_is_excluded(run_scan):
    sheets, calls = run_scan(estate({"compute.requireOsLogin": f1.enforced()}), "--projects", P, "--categories", "compute")
    finding = next(r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-COMPUTE-005")
    assert "Organization policy" not in finding["Why It Matters"]
    assert not [k for k, _ in calls if k.startswith("orgpolicy.")]


def test_only_read_methods(run_scan):
    _, calls = run_scan(estate(), *CATS)
    assert {k.rsplit(".", 1)[1] for k, _ in calls if k.startswith("orgpolicy.")} == {"getEffectivePolicy", "list"}
