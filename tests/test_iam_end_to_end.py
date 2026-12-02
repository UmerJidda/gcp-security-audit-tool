"""Phase 2 end to end: mocked GCP API -> collectors -> checks -> Excel."""
from datetime import datetime, timezone

import pytest

import fakes
from fixtures_iam import (account, activity, binding, forbidden, iam_estate, sa_key)

NOW = datetime(2025, 1, 1, tzinfo=timezone.utc)
IAM_CATEGORIES = ("--categories", "iam,iam_principals,service_accounts,service_account_keys",
                  "--projects", "proj-a")
APP = "app@proj-a.iam.gserviceaccount.com"
DEFAULT = "123-compute@developer.gserviceaccount.com"
OLD = "old@proj-a.iam.gserviceaccount.com"


@pytest.fixture(autouse=True)
def fixed_clock(scanner, monkeypatch):
    monkeypatch.setattr(scanner, "_utcnow", lambda: NOW)


def by(rows, col):
    return {r[col]: r for r in rows[1:]}


BINDINGS = [
    binding("roles/owner", "user:alice@example.com"),
    binding("roles/iam.serviceAccountUser", "user:dev@example.com"),                 # actAs ...
    binding("roles/compute.instanceAdmin.v1", "user:dev@example.com"),               # ... + create VM, in a different binding
    binding("roles/iam.serviceAccountTokenCreator", "group:ops@example.com"),
    binding("roles/iam.serviceAccountTokenCreator", "user:temp@example.com",
            condition={"title": "temp-access", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}),
    binding("roles/iam.serviceAccountKeyAdmin", "user:keys@example.com"),
    binding("roles/viewer", "user:bob@gmail.com", "user:eve@other.org", "deleted:user:old@example.com?uid=1"),
    binding("roles/editor", f"serviceAccount:{DEFAULT}", "serviceAccount:ci@other-proj.iam.gserviceaccount.com",
            "serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"),
    binding("projects/proj-a/roles/custom1", "user:custom@example.com"),
    binding("projects/proj-a/roles/custom2", "user:safe@example.com"),
    binding("projects/proj-a/roles/wild", "user:wild@example.com"),
    binding("roles/broken", "user:broken@example.com"),
    binding("roles/storage.objectViewer", "allUsers"),
]


def estate(**kw):
    return iam_estate(BINDINGS, **kw)


# ----------------------------------------------------------------- IAM binding sheet (legacy layout)

def test_iam_binding_sheet_keeps_layout_and_gains_new_findings(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES)
    rows = {(r[2], r[4]): r for r in sheets["IAM"][1:]}
    header = sheets["IAM"][0]
    assert header == ["S.No", "Project", "Principal", "Member Type", "Role", "Scope", "Condition", "Severity",
                      "Status", "Comment", "Customer Comment"]
    assert rows[("user:alice@example.com", "roles/owner")][7:10] == ["HIGH", "FAIL", "Privileged role assigned"]
    assert rows[("allUsers", "roles/storage.objectViewer")][7:10] == ["CRITICAL", "FAIL", "Public IAM access"]
    assert rows[("user:temp@example.com", "roles/iam.serviceAccountTokenCreator")][6] == "temp-access"
    old = rows[("deleted:user:old@example.com?uid=1", "roles/viewer")]
    assert old[7:10] == ["LOW", "WARNING", "Binding references a deleted principal"]
    c1 = rows[("user:custom@example.com", "projects/proj-a/roles/custom1")]
    assert c1[8] == "WARNING" and "iam.serviceAccountKeys.create" in c1[9]
    assert rows[("user:safe@example.com", "projects/proj-a/roles/custom2")][8] == "PASS"
    assert "storage.*" in rows[("user:wild@example.com", "projects/proj-a/roles/wild")][9]


def test_predefined_role_that_cannot_be_read_does_not_affect_binding_rows(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES)
    row = by(sheets["IAM"], 2)["user:broken@example.com"]
    assert row[8] == "PASS"                         # per-binding checks do not need that role's permissions


# ----------------------------------------------------------------- principals sheet


def test_principal_sheet_findings(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES)
    sheet = sheets["IAM Principals"]
    assert sheet[0] == ["S.No", "Project", "Principal", "Principal Class", "Member Type", "Roles", "Conditional Roles",
                        "Unassessed Roles", "Escalation Paths", "Impersonation", "Domain", "Severity", "Status",
                        "Comment", "Customer Comment"]
    p = by(sheet, 2)
    CLASS, ROLES, COND, ESC, IMP, DOM, SEV, STATUS, COMMENT = 3, 5, 6, 8, 9, 10, 11, 12, 13

    alice = p["user:alice@example.com"]
    assert alice[CLASS] == "Human user"
    assert alice[STATUS] == "WARNING" and "rewrite the project IAM policy" in alice[ESC] and alice[IMP] == "Project-wide"

    dev = p["user:dev@example.com"]                                  # escalation only through the UNION of two bindings
    assert dev[STATUS] == "WARNING" and "create a VM that runs as a service account" in dev[ESC]
    assert dev[IMP] == "None" and dev[ROLES] == "roles/compute.instanceAdmin.v1, roles/iam.serviceAccountUser"

    ops = p["group:ops@example.com"]
    assert ops[CLASS] == "Google Group"
    assert ops[IMP] == "Project-wide" and ops[ESC] == "None" and ops[STATUS] == "WARNING"

    temp = p["user:temp@example.com"]                                # conditional only: potential, not confirmed
    assert temp[COND] == "roles/iam.serviceAccountTokenCreator" and temp[IMP] == "Conditional"
    assert "conditions not evaluated" in temp[COMMENT]

    assert "Can create keys for any service account" in p["user:keys@example.com"][ESC]

    bob = p["user:bob@gmail.com"]
    assert bob[CLASS] == "External principal" and bob[DOM] == "Personal account"
    assert "Personal Google account" in bob[COMMENT]
    assert p["user:eve@other.org"][DOM] == "Not assessed (no --allowed-domains)"
    assert p["user:eve@other.org"][STATUS] == "PASS" and p["user:eve@other.org"][CLASS] == "Human user"

    default = p[f"serviceAccount:{DEFAULT}"]
    assert default[CLASS] == "Default service account"
    assert default[STATUS] == "FAIL" and default[SEV] == "MEDIUM" and "roles/editor" in default[COMMENT]

    cross = p["serviceAccount:ci@other-proj.iam.gserviceaccount.com"]
    assert cross[CLASS] == "User-created service account"
    assert cross[STATUS] == "WARNING" and "other-proj" in cross[COMMENT]

    agent = p["serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"]
    assert agent[CLASS] == "Google-managed service agent"
    assert "other-proj" not in agent[COMMENT]                         # Google-managed agents are not cross-project findings
    assert agent[STATUS] == "WARNING" and agent[SEV] == "MEDIUM"      # reported, one step below the same grant on a person
    assert "not a human administrator" in agent[COMMENT]              # and the reader is told why it differs

    assert p["user:safe@example.com"][STATUS] == "PASS"


def test_google_managed_agent_is_reported_not_suppressed_and_ranks_below_a_human(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES)
    p, binding_rows = by(sheets["IAM Principals"], 2), {(r[2], r[4]): r for r in sheets["IAM"][1:]}
    human, agent = p["user:alice@example.com"], p["serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"]
    assert human[11] == "HIGH" and agent[11] == "MEDIUM" and agent[12] == human[12] == "WARNING"
    # the primitive-role finding on the binding sheet: FAIL for a person, a lower WARNING for the agent
    owner = binding_rows[("user:alice@example.com", "roles/owner")]
    agent_editor = binding_rows[("serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com", "roles/editor")]
    assert owner[7:9] == ["HIGH", "FAIL"] and owner[9] == "Privileged role assigned"
    assert agent_editor[7:9] == ["MEDIUM", "WARNING"] and "Google-managed service agent" in agent_editor[9]


def test_unreadable_role_makes_principal_error_and_scan_partial(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES)
    broken = by(sheets["IAM Principals"], 2)["user:broken@example.com"]
    assert broken[12] == "ERROR" and "Permission denied" in broken[13]
    assert broken[7] == "roles/broken"                                # the role is named as not assessed
    assert broken[8] == "UNKNOWN" and broken[9] == "UNKNOWN"          # not "None": nothing was proven
    assert "could not be assessed" in broken[13] and "cannot be ruled out" in broken[13]
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[("proj-a", "IAM Principals")][2] == "PARTIAL"



def test_allowed_domains_option_flags_outside_domains(run_scan):
    sheets, _ = run_scan(estate(), *IAM_CATEGORIES, "--allowed-domains", "Example.com, @corp.example")
    p = by(sheets["IAM Principals"], 2)
    eve = p["user:eve@other.org"]
    assert eve[10] == "Outside allowed domains" and eve[12] == "WARNING" and eve[3] == "External principal"
    assert "other.org" in eve[13]
    assert p["user:alice@example.com"][10] == "Allowed domain" and p["user:alice@example.com"][3] == "Human user"
    assert p["user:bob@gmail.com"][10] == "Personal account"


def test_role_definitions_are_read_once_per_scan(run_scan):
    data = estate(projects=("proj-a", "proj-b"))
    _, calls = run_scan(data, "--categories", "iam,iam_principals", "--projects", "proj-a,proj-b")
    role_calls = [kw["name"] for key, kw in calls if key == "iam.roles.get"]
    assert role_calls and len(role_calls) == len(set(role_calls))
    policy_reads = [kw["resource"] for key, kw in calls if key == "cloudresourcemanager.projects.getIamPolicy"]
    assert sorted(policy_reads) == ["proj-a", "proj-b"]               # one read per project, shared by two services


def test_requests_policy_version_3(run_scan):
    _, calls = run_scan(estate(), *IAM_CATEGORIES)
    bodies = [kw["body"] for key, kw in calls if key == "cloudresourcemanager.projects.getIamPolicy"]
    assert bodies and all(b == {"options": {"requestedPolicyVersion": 3}} for b in bodies)


def test_policy_read_failure_is_error_on_both_iam_sheets(run_scan):
    data = estate()
    data["discovery"]["cloudresourcemanager.projects.getIamPolicy"] = forbidden("no getIamPolicy")
    sheets, _ = run_scan(data, *IAM_CATEGORIES)
    assert sheets["IAM"][1][8] == "ERROR" and sheets["IAM Principals"][1][12] == "ERROR"
    assert "No findings" not in str(sheets["IAM Principals"])


# ----------------------------------------------------------------- service accounts and keys

KEYS = {
    APP: {"keys": [
        sa_key(APP, "k1", "2024-01-01T00:00:00Z"),                                      # 366 days: too old
        sa_key(APP, "k2", "2024-12-01T00:00:00Z"),                                      # 31 days
        sa_key(APP, "k3", "2020-01-01T00:00:00Z", disabled=True),
        sa_key(APP, "k4", "2020-01-01T00:00:00Z", expires="2024-06-01T00:00:00Z"),
        sa_key(APP, "sys1", "2024-12-20T00:00:00Z", key_type="SYSTEM_MANAGED"),
    ]},
    DEFAULT: {"keys": [sa_key(DEFAULT, "sys2", "2024-12-20T00:00:00Z", key_type="SYSTEM_MANAGED")]},
    OLD: {"keys": []},
}
ACCOUNTS = [account(APP, "App"), account(DEFAULT), account(OLD, disabled=True)]
SA_POLICIES = {
    APP: {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                        "members": ["user:bob@gmail.com", "user:ok@example.com"]}]},
    DEFAULT: {"bindings": [{"role": "roles/iam.serviceAccountUser", "members": ["allUsers"]}]},
    OLD: forbidden("no serviceAccounts.getIamPolicy"),
}
SA_ACTIVITY = {"activities": [
    activity(APP, last="2024-12-20T07:00:00Z"),
    activity(DEFAULT, last="2024-01-02T07:00:00Z"),
]}
KEY_ACTIVITY = {"activities": [
    activity(APP, last="2024-02-01T07:00:00Z", key_id="k1"),
    activity(APP, key_id="k2"),                                                        # none observed in 214 days
]}


def sa_estate(**kw):
    args = dict(accounts=ACCOUNTS, keys=KEYS, sa_policies=SA_POLICIES, sa_activity=SA_ACTIVITY,
                key_activity=KEY_ACTIVITY)
    args.update(kw)
    return iam_estate(BINDINGS, **args)


def test_service_account_sheet(run_scan):
    sheets, _ = run_scan(sa_estate(), *IAM_CATEGORIES)
    sheet = sheets["Service Accounts"]
    assert sheet[0] == ["S.No", "Project", "Service Account", "Display Name", "Type", "Disabled",
                        "User-Managed Keys", "Oldest Key Age (days)", "Google-Managed Keys",
                        "Last Authentication", "Impersonators", "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 2)

    app = rows[APP]
    assert app[3:11] == ["App", "User-created", False, 4, 366, 1, "2024-12-20", "user:bob@gmail.com, user:ok@example.com"]
    assert app[12] == "WARNING" and "4 user-managed key(s) exist" in app[13]

    default = rows[DEFAULT]
    assert default[4] == "Default Compute Engine" and default[6] == 0 and default[7] == "-"
    assert default[12] == "FAIL" and default[11] == "CRITICAL"                     # public principal on the SA policy
    assert default[9] == "2024-01-02" and "public access" in default[13]

    old = rows[OLD]
    assert old[5] is True and old[10] == "UNKNOWN"                                  # policy unreadable
    assert old[12] == "ERROR" and "Permission denied" in old[13]


def test_dormant_service_account_is_reported_by_itself(run_scan):
    data = sa_estate(sa_policies={DEFAULT: {"bindings": []}})
    sheets, _ = run_scan(data, *IAM_CATEGORIES)
    default = by(sheets["Service Accounts"], 2)[DEFAULT]
    assert default[12] == "WARNING" and default[11] == "LOW" and "364 days ago" in default[13]


def test_service_account_keys_sheet(run_scan):
    sheets, _ = run_scan(sa_estate(), *IAM_CATEGORIES)
    sheet = sheets["SA Keys"]
    assert sheet[0] == ["S.No", "Project", "Service Account", "Key ID", "Created", "Expires", "Age (days)",
                        "Disabled", "Last Authentication", "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 3)
    assert set(rows) == {"k1", "k2", "k3", "k4"}                                   # Google-managed keys are not listed
    assert rows["k1"][4:9] == ["2024-01-01", "Never", 366, False, "2024-02-01"]
    assert rows["k1"][10] == "FAIL" and rows["k1"][9] == "MEDIUM" and "366 days old" in rows["k1"][11]
    assert rows["k2"][10] == "WARNING" and rows["k2"][9] == "LOW"                  # young, but never used in the window
    assert rows["k2"][8].startswith("None observed (2024-06-01 to 2025-01-01)")
    assert rows["k3"][10] == "PASS" or rows["k3"][10] == "NOT_APPLICABLE"
    assert rows["k3"][7] is True
    assert rows["k4"][5] == "2024-06-01"
    assert [r[0] for r in sheet[1:]] == list(range(1, 5))                          # S.No


def test_policy_analyzer_unavailable_does_not_degrade_assessed_rows(run_scan):
    data = sa_estate()
    data["discovery"]["policyanalyzer.projects.locations.activityTypes.activities.query"] = forbidden(
        "Policy Analyzer API has not been used in project 1 before or it is disabled.")
    sheets, _ = run_scan(data, *IAM_CATEGORIES)
    rows = by(sheets["Service Accounts"], 2)
    assert rows[APP][9] == "UNKNOWN"                                                # last authentication unknown, not "never"
    assert rows[APP][12] == "WARNING"                                               # still judged on keys
    assert rows[DEFAULT][12] == "FAIL"
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[("proj-a", "Service Accounts")][2] == "PARTIAL"
    assert "API not enabled" in summary[("proj-a", "Service Accounts")][5]
    key_rows = by(sheets["SA Keys"], 3)
    assert key_rows["k1"][10] == "FAIL" and key_rows["k2"][10] == "PASS"            # unused-key check cannot run


def test_activity_results_are_paginated(run_scan):
    pages = [{"activities": [activity(APP, last="2024-12-20T07:00:00Z")], "nextPageToken": "t"},
             {"activities": [activity(DEFAULT, last="2024-12-25T07:00:00Z")]}]
    sheets, calls = run_scan(sa_estate(sa_activity=pages, key_activity={"activities": []}), *IAM_CATEGORIES)
    rows = by(sheets["Service Accounts"], 2)
    assert rows[APP][9] == "2024-12-20" and rows[DEFAULT][9] == "2024-12-25"
    assert len([1 for k, _ in calls if k.endswith("activities.query")]) >= 2


def test_service_account_list_is_paginated(run_scan):
    pages = [{"accounts": [account(APP)], "nextPageToken": "t"}, {"accounts": [account(DEFAULT)]}]
    data = sa_estate()
    data["discovery"]["iam.projects.serviceAccounts.list"] = pages
    sheets, _ = run_scan(data, *IAM_CATEGORIES)
    assert set(by(sheets["Service Accounts"], 2)) == {APP, DEFAULT}


def test_key_list_failure_is_visible_not_empty(run_scan):
    keys = dict(KEYS)
    keys[APP] = forbidden("no serviceAccountKeys.list")
    sheets, _ = run_scan(sa_estate(keys=keys), *IAM_CATEGORIES)
    app = by(sheets["Service Accounts"], 2)[APP]
    assert app[6] == "UNKNOWN" and app[7] == "UNKNOWN" and app[12] == "ERROR"
    key_rows = sheets["SA Keys"][1:]
    assert any(r[10] == "ERROR" and APP in r[11] for r in key_rows)                 # reported, not silently dropped
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[("proj-a", "Service Account Keys")][2] == "PARTIAL"


def test_untyped_keys_are_not_guessed(run_scan):
    keys = {APP: {"keys": [sa_key(APP, "kx", "2020-01-01T00:00:00Z", key_type=None)]}}
    sheets, _ = run_scan(sa_estate(keys=keys, accounts=[account(APP)]), *IAM_CATEGORIES)
    app = by(sheets["Service Accounts"], 2)[APP]
    assert app[6] == "UNKNOWN" and app[12] == "ERROR"
    assert "kx" not in str(sheets["SA Keys"])                                       # type unknown: not assumed user-managed


def test_no_service_accounts_means_no_activity_calls(run_scan):
    sheets, calls = run_scan(iam_estate(BINDINGS), *IAM_CATEGORIES)
    assert not [k for k, _ in calls if "policyanalyzer" in k or k.endswith("activities.query")]
    assert sheets["Service Accounts"][1] == ["No findings"] and sheets["SA Keys"][1] == ["No findings"]


def test_new_sheets_are_read_only_calls(run_scan):
    _, calls = run_scan(sa_estate(), *IAM_CATEGORIES)
    used = {k.rsplit(".", 1)[1] for k, _ in calls}
    assert used <= {"list", "get", "getIamPolicy", "query"}


def test_sno_unique_and_rows_fit_headers(run_scan, scanner):
    sheets, _ = run_scan(sa_estate(), "--categories", "iam,iam_principals,service_accounts,service_account_keys")
    for name in ("IAM Principals", "Service Accounts", "SA Keys"):
        body = [r for r in sheets[name][1:] if isinstance(r[0], int)]
        assert [r[0] for r in body] == list(range(1, len(body) + 1)), name
        assert all(len(r) <= len(sheets[name][0]) for r in sheets[name][1:]), name


def test_categories_excluding_new_services_label_their_sheets(run_scan):
    sheets, _ = run_scan(sa_estate(), "--categories", "iam", "--projects", "proj-a")
    for name in ("IAM Principals", "Service Accounts", "SA Keys"):
        assert sheets[name][1] == ["Not scanned (excluded by --categories)"]


def test_findings_carry_evidence_and_schema(scanner, run_scan):
    run_scan(sa_estate(), *IAM_CATEGORIES)
    scan = scanner.scan_project_detailed("proj-a", object(), categories=["iam_principals", "service_accounts"])
    finds = scan.findings
    esc = next(f for f in finds if f.id == "GCP-IAM-005" and f.affected_resources[0].endswith("user:alice@example.com"))
    d = esc.to_dict()
    assert d["status"] == "WARNING" and d["severity"] == "HIGH" and d["cloud"] == "GCP"
    assert d["evidence"][0]["attribute"] == "matched_permissions" and d["evidence"][0]["value"]
    assert d["recommendation"] and d["why_it_matters"] and d["cve"] == [] and d["cwe"] == []
    assert all(f.evidence or f.status in ("ERROR", "SKIPPED", "UNKNOWN") for f in finds), \
        "every WARNING/FAIL finding must carry evidence"


# ----------------------------------------------------------------- guards against mock/real API drift

def test_fake_rejects_calls_the_real_api_would_not_accept():
    """Regression: serviceAccounts.getIamPolicy has no request body. The mock used to accept one."""
    svc = fakes.make_build({})("iam", "v1")
    with pytest.raises(TypeError):
        svc.projects().serviceAccounts().getIamPolicy(resource="projects/p/serviceAccounts/x", body={})
    with pytest.raises(AttributeError):
        svc.projects().serviceAccounts().noSuchMethod()


def test_service_account_policy_is_requested_with_the_query_parameter(run_scan):
    _, calls = run_scan(sa_estate(), *IAM_CATEGORIES)
    sa_calls = [kw for key, kw in calls if key == "iam.projects.serviceAccounts.getIamPolicy"]
    assert sa_calls and all(kw["options_requestedPolicyVersion"] == 3 and "body" not in kw for kw in sa_calls)


def test_oldest_key_age_ignores_disabled_and_expired_keys(run_scan):
    sheets, _ = run_scan(sa_estate(), *IAM_CATEGORIES)
    assert by(sheets["Service Accounts"], 2)[APP][7] == 366         # k1; k3 (disabled) and k4 (expired) are older


def test_not_applicable_results_are_not_findings(scanner, run_scan):
    run_scan(sa_estate(), *IAM_CATEGORIES)
    scan = scanner.scan_project_detailed("proj-a", object(), categories=["iam_principals", "service_account_keys"])
    assert scan.findings and all(f.status not in ("PASS", "NOT_APPLICABLE") for f in scan.findings)
