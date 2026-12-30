"""Phase 4, Integration 1: Cloud Asset Inventory public IAM sweep (GCP-IAM-017), project scope only."""
import pytest

import fakes
import fixtures_i1 as f1
import fixtures_iam as fi
from fixtures_net import P, net_estate

CATS = ("--projects", P, "--categories", "public_iam_sweep")
BQ = "bigquery.googleapis.com/Dataset"
DS = "//bigquery.googleapis.com/projects/proj-a/datasets/d1"
COND = {"title": "until-2026", "expression": "request.time < timestamp('2026-01-01T00:00:00Z')"}


def estate(results, pages=1, errors=None, **disc):
    d = net_estate()
    d["discovery"]["cloudasset.v1.searchAllIamPolicies"] = f1.cai_table(results, pages, errors)
    d["discovery"].update(disc)
    return d


def sweep_rows(sheets):
    from conftest import sections
    return sections(sheets["Other Services"])["Public IAM Sweep (Cloud Asset Inventory)"]


def by_role(sheets):
    headers, rows = sweep_rows(sheets)
    return {r[4]: dict(zip(headers, r)) for r in rows if r[4] not in (None, "-")}


@pytest.mark.parametrize("role,status,severity", [
    ("roles/owner", "FAIL", "CRITICAL"), ("roles/secretmanager.secretAccessor", "FAIL", "CRITICAL"),
    ("roles/bigquery.admin", "FAIL", "CRITICAL"), ("roles/bigquery.dataViewer", "FAIL", "HIGH"),
    ("roles/pubsub.subscriber", "FAIL", "HIGH"), ("roles/pubsub.viewer", "WARNING", "MEDIUM"),
    ("roles/some.newRole", "WARNING", "MEDIUM"),
])
def test_severity_follows_what_the_role_allows(run_scan, role, status, severity):
    sheets, _ = run_scan(estate([f1.cai_result(DS, BQ, role, "allUsers")]), *CATS)
    row = by_role(sheets)[role]
    assert (row["Status"], row["Severity"]) == (status, severity)
    assert "about 36 hours" in row["Comment"]


def test_unknown_role_is_low_confidence_and_never_high(run_scan):
    sheets, _ = run_scan(estate([f1.cai_result(DS, BQ, "roles/some.newRole", "allUsers")]), *CATS)
    finding = next(r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-IAM-017")
    assert finding["Confidence"] == "LOW" and finding["Severity"] == "MEDIUM" and "not established" in finding["Detail"]


def test_readable_custom_role_is_classified_by_its_permissions(run_scan):
    escalate, data = "projects/proj-a/roles/custom1", "projects/proj-a/roles/custom2"
    d = estate([f1.cai_result(DS, BQ, escalate, "allUsers"), f1.cai_result(DS, BQ, data, "allUsers")])
    d["discovery"]["iam.projects.roles.get"] = fi._custom_get
    rows = by_role(run_scan(d, *CATS)[0])
    assert rows[escalate]["Severity"] == "CRITICAL"          # iam.serviceAccountKeys.create: impersonation
    assert rows[data]["Severity"] == "HIGH"                  # storage.objects.get only: data access


def test_custom_role_with_control_permissions_is_critical(scanner):
    assert scanner.classify_permissions(["bigquery.datasets.setIamPolicy"]) == "control"
    assert scanner.classify_permissions(["storage.*"]) == "control"
    assert scanner.classify_permissions(["bigquery.tables.getData"]) == "data"
    assert scanner.classify_permissions(["resourcemanager.projects.getIamPolicy"]) == "low"
    assert scanner.classify_permissions(None) == "unknown"


def test_unreadable_custom_role_is_medium_with_the_reason(run_scan):
    role = "organizations/123456789012/roles/publicish"
    d = estate([f1.cai_result(DS, BQ, role, "allUsers")])
    d["discovery"]["iam.organizations.roles.get"] = fi._org_role_get
    sheets, _ = run_scan(d, *CATS)
    row = by_role(sheets)[role]
    assert (row["Status"], row["Severity"]) == ("WARNING", "MEDIUM")
    assert "organization-level custom role" in row["Comment"] and "iam.roles.get" in row["Comment"]


def test_conditional_binding_is_never_treated_as_unconditional(run_scan):
    sheets, _ = run_scan(estate([f1.cai_result(DS, BQ, "roles/owner", "allUsers", condition=COND)]), *CATS)
    row = by_role(sheets)["roles/owner"]
    assert (row["Status"], row["Severity"]) == ("WARNING", "MEDIUM") and row["Condition"] == "until-2026"
    assert "condition not evaluated" in row["Comment"]


def test_all_authenticated_users_is_public_with_honest_wording(run_scan):
    sheets, _ = run_scan(estate([f1.cai_result(DS, BQ, "roles/bigquery.dataViewer", "allAuthenticatedUsers")]), *CATS)
    row = by_role(sheets)["roles/bigquery.dataViewer"]
    assert row["Status"] == "FAIL" and "anyone with a Google account" in row["Comment"]


def test_only_exact_public_principals_are_reported(run_scan):
    # The server matches text: a binding mentioning allUsers in a condition or a member name must not count.
    lookalike = f1.cai_result(DS, BQ, "roles/bigquery.dataViewer", "group:allusers-fans@example.com",
                              condition={"title": "allUsers", "expression": "true"})
    sheets, _ = run_scan(estate([lookalike]), *CATS)
    assert by_role(sheets) == {}
    assert not [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-IAM-017"]


def test_types_assessed_directly_are_not_reported_twice(run_scan):
    covered = [f1.cai_result("//storage.googleapis.com/b", "storage.googleapis.com/Bucket", "roles/storage.objectViewer", "allUsers"),
               f1.cai_result(f"//cloudresourcemanager.googleapis.com/projects/{P}",
                             "cloudresourcemanager.googleapis.com/Project", "roles/viewer", "allUsers"),
               f1.cai_result("//run.googleapis.com/x", "run.googleapis.com/Service", "roles/run.invoker", "allUsers")]
    sheets, _ = run_scan(estate(covered), *CATS)
    assert not [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-IAM-017"]
    headers, rows = sweep_rows(sheets)
    assert "3 left to direct checks" in str(rows[0])


def test_same_binding_from_both_searches_is_one_finding(run_scan):
    both = f1.cai_result(DS, BQ, "roles/bigquery.dataViewer", "allUsers", "allAuthenticatedUsers")
    sheets, _ = run_scan(estate([both]), *CATS)
    found = [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-IAM-017"]
    assert len(found) == 2 and {("allUsers" in r["Detail"]) for r in found} == {True, False}


def test_every_page_is_read(run_scan):
    results = [f1.cai_result(f"//bigquery.googleapis.com/projects/proj-a/datasets/d{i}", BQ,
                             "roles/bigquery.dataViewer", "allUsers") for i in range(6)]
    sheets, calls = run_scan(estate(results, pages=3), *CATS)
    assert len([r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-IAM-017"]) == 6
    made = [kw for key, kw in calls if key == "cloudasset.v1.searchAllIamPolicies"]
    assert all(kw["scope"] == f"projects/{P}" for kw in made)                 # project scope only
    assert {kw["query"] for kw in made} == {"policy:allUsers", "policy:allAuthenticatedUsers"}


def test_no_public_bindings_pass_with_the_scope_caveat_in_the_description(run_scan, scanner):
    sheets, _ = run_scan(estate([]), *CATS)
    headers, rows = sweep_rows(sheets)
    assert rows[0][9] == "PASS"
    assert "Project scope only" in scanner.CHECKS["GCP-IAM-017"].description
    assert "36 hours" in scanner.CHECKS["GCP-IAM-017"].description


def test_one_failed_search_makes_the_sweep_incomplete_not_clean(run_scan):
    sheets, _ = run_scan(estate([], errors={"allAuthenticatedUsers": f1.http_error(503, "unavailable")}), *CATS)
    headers, rows = sweep_rows(sheets)
    assert rows[0][9] == "ERROR" and "incomplete" in rows[0][10]
    assert {r[1]: r for r in fakes.summary_table(sheets)}["Public IAM Sweep"][2] == "PARTIAL"


def test_permission_denied_on_both_searches_is_an_error(run_scan):
    denied = f1.forbidden("Permission 'cloudasset.assets.searchAllIamPolicies' denied")
    sheets, _ = run_scan(estate([], errors={"allUsers": denied, "allAuthenticatedUsers": denied}), *CATS)
    summary = {r[1]: r for r in fakes.summary_table(sheets)}
    assert summary["Public IAM Sweep"][2] == "ERROR" and "Permission denied" in summary["Public IAM Sweep"][11]


def test_api_disabled_is_skipped(run_scan):
    off = f1.api_disabled("cloudasset.googleapis.com")
    sheets, _ = run_scan(estate([], errors={"allUsers": off, "allAuthenticatedUsers": off}), *CATS)
    assert {r[1]: r for r in fakes.summary_table(sheets)}["Public IAM Sweep"][2] == "SKIPPED"


def test_search_is_a_read_method(run_scan):
    _, calls = run_scan(estate([]), *CATS)
    assert {k for k, _ in calls if k.startswith("cloudasset.")} == {"cloudasset.v1.searchAllIamPolicies"}
