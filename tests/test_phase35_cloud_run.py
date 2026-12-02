"""GCP-RUN-001: ingress is network reachability, the invoker IAM policy decides who may call the service.

Every scenario goes through the real collector and the real check, against a fake API that rejects calls
the real Cloud Run API would not accept. No network, no credentials, synthetic names only."""
import pytest

import fakes
import fixtures_iam as fi

P = "proj-a"
INVOKER = "roles/run.invoker"
CONDITION = {"title": "business-hours", "expression": "request.time.getHours('UTC') < 18"}


def svc(name, ingress="all", region="us-central1", annotations=None):
    labels = {"cloud.googleapis.com/location": region} if region else {}
    return {"metadata": {"name": name, "labels": labels,
                         "annotations": {"run.googleapis.com/ingress": ingress, **(annotations or {})}},
            "status": {"url": f"https://{name}-x.a.run.app"}}


def run_table(services, policies=None, project_bindings=(), project_policy_error=None):
    """API responses for one project. `policies` maps service name -> policy dict or an Exception."""
    table = fi.iam_estate(list(project_bindings))["discovery"]
    table["run.namespaces.services.list"] = {"items": services}

    def policy(kw):
        name = kw["resource"].rsplit("/", 1)[1]
        return (policies or {}).get(name, {"bindings": []})

    table["run.projects.locations.services.getIamPolicy"] = policy
    if project_policy_error:
        table["cloudresourcemanager.projects.getIamPolicy"] = project_policy_error
    return table


def scan(scanner, table):
    calls = []
    scanner.build = fakes.make_build(table, calls)
    scanner._MEMO.clear()
    run = scanner.run_service(scanner.SERVICES["cloud_run"], P, object())
    return run, calls


def finding(run):
    found = [f for f in run.findings if f.id == "GCP-RUN-001"]
    assert len(found) <= 1
    return found[0] if found else None


def pol(*bindings):
    return {"bindings": list(bindings)}


def grant(role, *members, condition=None):
    return fi.binding(role, *members, condition=condition)


# ===================================================== Scenario B: public ingress + confirmed public invoker

def test_public_ingress_and_unconditional_allusers_invoker_is_a_confirmed_failure(scanner):
    run, _ = scan(scanner, run_table([svc("open")], {"open": pol(grant(INVOKER, "allUsers"))}))
    f = finding(run)
    assert (f.status, f.severity, f.finding_type, f.confidence) == ("FAIL", "HIGH", "Confirmed misconfiguration", "HIGH")
    assert "allUsers can invoke the service" in f.comment and "unauthenticated" in f.comment
    assert f.resource_name == "open" and f.location == "us-central1"
    assert {e["attribute"] for e in f.evidence} == {"ingress", "invoker_bindings"}
    assert run.outcome == "COMPLETE"


def test_run_admin_role_also_grants_invocation(scanner):
    run, _ = scan(scanner, run_table([svc("open")], {"open": pol(grant("roles/run.admin", "allUsers"))}))
    assert finding(run).status == "FAIL"


def test_unconditional_binding_wins_over_a_conditional_one(scanner):
    policy = pol(grant(INVOKER, "allUsers", condition=CONDITION), grant("roles/run.admin", "allUsers"))
    run, _ = scan(scanner, run_table([svc("open")], {"open": policy}))
    assert finding(run).status == "FAIL"


def test_public_invoker_granted_on_the_project_is_inherited_by_the_service(scanner):
    run, _ = scan(scanner, run_table([svc("open")], project_bindings=[grant(INVOKER, "allUsers")]))
    f = finding(run)
    assert f.status == "FAIL" and "on the project" in f.comment


def test_invoker_iam_check_disabled_means_anyone_can_call_it(scanner):
    table = run_table([svc("open", annotations={"run.googleapis.com/invoker-iam-disabled": "true"})])
    f = finding(scan(scanner, table)[0])
    assert f.status == "FAIL" and "invoker IAM check is disabled" in f.comment


def test_invoker_iam_check_disabled_but_internal_ingress_is_not_internet_exposed(scanner):
    table = run_table([svc("closed", ingress="internal", annotations={"run.googleapis.com/invoker-iam-disabled": "true"})])
    assert finding(scan(scanner, table)[0]) is None


# ===================================================== Scenario A: ingress only, auth not established

def test_conditional_allusers_binding_is_potential_not_confirmed(scanner):
    run, _ = scan(scanner, run_table([svc("cond")], {"cond": pol(grant(INVOKER, "allUsers", condition=CONDITION))}))
    f = finding(run)
    assert (f.status, f.finding_type, f.confidence, f.severity) == ("WARNING", "Potential risk", "MEDIUM", "MEDIUM")
    assert "conditional binding 'business-hours'" in f.comment and "not established" in f.comment
    assert "request.time" in str(f.evidence)       # the condition is preserved as evidence


def test_allusers_with_a_role_not_known_to_invoke_is_not_assumed_to_be_public(scanner):
    run, _ = scan(scanner, run_table([svc("odd")], {"odd": pol(grant("projects/proj-a/roles/custom", "allUsers"))}))
    f = finding(run)
    assert f.status == "WARNING" and f.severity == "MEDIUM"
    assert "not known to grant invocation" in f.comment


def test_allauthenticatedusers_is_reported_as_any_google_account_not_as_unauthenticated(scanner):
    run, _ = scan(scanner, run_table([svc("auth")], {"auth": pol(grant(INVOKER, "allAuthenticatedUsers"))}))
    f = finding(run)
    assert f.status == "WARNING" and f.finding_type == "Potential risk"
    assert "any Google account" in f.comment and "unauthenticated" not in f.comment.replace("not unauthenticated", "")


def test_evidence_that_was_never_collected_is_not_treated_as_a_clean_policy(scanner):
    res = scanner.CloudResource(id="gcp://p/cloud_run_service/x", type="cloud_run_service", name="x", project="p",
                                source="t", properties={"ingress": "all", "invoker_bindings": None,
                                                        "inherited_invoker_bindings": None})
    result = scanner.CHECKS["GCP-RUN-001"].evaluate(res)
    assert result.status == "WARNING" and "not collected" in result.comment and result.confidence == "LOW"


# ===================================================== Scenario C: invoker policy cannot be read

def test_unreadable_invoker_policy_never_reports_unauthenticated_access(scanner):
    denied = fi.forbidden("Permission 'run.services.getIamPolicy' denied on resource "
                          "'projects/proj-a/locations/us-central1/services/locked' (or it may not exist).")
    run, _ = scan(scanner, run_table([svc("locked")], {"locked": denied}))
    f = finding(run)
    assert f.status == "WARNING" and f.confidence == "LOW" and f.finding_type == "Potential risk"
    assert "could not be assessed" in f.comment and "neither confirmed nor ruled out" in f.comment
    assert "run.services.getIamPolicy" in f.comment
    assert "unauthenticated requests" not in f.comment
    assert run.outcome == "PARTIAL" and "Permission denied" in run.causes


def test_failure_is_recorded_on_the_resource_with_the_missing_permission(scanner):
    denied = fi.forbidden("Permission 'run.services.getIamPolicy' denied on resource "
                          "'projects/proj-a/locations/us-central1/services/locked' (or it may not exist).")
    run, _ = scan(scanner, run_table([svc("locked")], {"locked": denied}))
    issue = run.resources[0].errors["invoker_bindings"]
    assert issue.kind == "PERMISSION_DENIED" and issue.permission == "run.services.getIamPolicy"


def test_unreadable_project_policy_means_inherited_access_is_unknown(scanner):
    # The service policy is readable and not public, but a public grant on the project cannot be ruled out.
    run, _ = scan(scanner, run_table([svc("a")], project_policy_error=fi.forbidden()))
    f = finding(run)
    assert f.status == "WARNING" and f.confidence == "LOW" and "the project IAM policy" in f.comment
    assert run.outcome == "PARTIAL"


def test_unreadable_project_policy_does_not_hide_a_confirmed_service_level_grant(scanner):
    table = run_table([svc("open")], {"open": pol(grant(INVOKER, "allUsers"))}, project_policy_error=fi.forbidden())
    assert finding(scan(scanner, table)[0]).status == "FAIL"


def test_missing_region_means_the_policy_cannot_be_requested(scanner):
    run, calls = scan(scanner, run_table([svc("noloc", region=None)]))
    f = finding(run)
    assert f.status == "WARNING" and "region was not returned" in f.comment
    assert not [c for c in calls if c[0].endswith("services.getIamPolicy") and c[0].startswith("run.")]
    assert run.outcome == "PARTIAL"


# ===================================================== Scenario D: policy readable, no public access

def test_public_ingress_without_public_invoker_stays_visible_as_an_observation(scanner):
    run, _ = scan(scanner, run_table([svc("private")], {
        "private": pol(grant(INVOKER, "serviceAccount:caller@proj-a.iam.gserviceaccount.com"))}))
    f = finding(run)
    assert f is not None, "ingress all must not silently become a clean result"
    assert (f.status, f.finding_type, f.severity, f.confidence) == ("WARNING", "Informational observation", "LOW", "MEDIUM")
    assert "No public invoker access was found" in f.comment and "callers need an authorized identity" in f.comment
    assert run.outcome == "COMPLETE"


def test_public_principal_with_a_known_non_invoking_role_is_not_public_access(scanner):
    run, _ = scan(scanner, run_table([svc("viewer")], {"viewer": pol(grant("roles/run.viewer", "allUsers"))}))
    assert finding(run).finding_type == "Informational observation"


@pytest.mark.parametrize("ingress", ["internal", "internal-and-cloud-load-balancing"])
def test_restricted_ingress_passes_even_when_allusers_may_invoke(scanner, ingress):
    run, _ = scan(scanner, run_table([svc("lb", ingress=ingress)], {"lb": pol(grant(INVOKER, "allUsers"))}))
    assert finding(run) is None
    assert run.counts.get("PASS") == 1


def test_missing_ingress_annotation_is_unknown(scanner):
    table = run_table([{"metadata": {"name": "x", "labels": {"cloud.googleapis.com/location": "r"}}, "status": {}}])
    run, _ = scan(scanner, table)
    assert run.counts.get("UNKNOWN") == 1


# ===================================================== API contract and read-only

def test_the_collector_calls_the_documented_iam_method_with_policy_version_3(scanner):
    run, calls = scan(scanner, run_table([svc("a")], {"a": pol()}))
    made = [kw for key, kw in calls if key == "run.projects.locations.services.getIamPolicy"]
    assert made == [{"resource": "projects/proj-a/locations/us-central1/services/a",
                     "options_requestedPolicyVersion": 3}]


def test_only_read_methods_are_called(scanner):
    _, calls = scan(scanner, run_table([svc("a")], {"a": pol(grant(INVOKER, "allUsers"))}))
    for key, _kw in calls:
        assert key.rsplit(".", 1)[1] in ("list", "get", "getIamPolicy"), key


def test_the_project_policy_is_read_once_for_many_services(scanner):
    _, calls = scan(scanner, run_table([svc("a"), svc("b"), svc("c")]))
    assert sum(1 for key, _ in calls if key == "cloudresourcemanager.projects.getIamPolicy") == 1


def test_invoker_evidence_keeps_public_principals_only(scanner):
    policy = pol(grant(INVOKER, "allUsers", "user:private.person@example.com"))
    run, _ = scan(scanner, run_table([svc("a")], {"a": policy}))
    stored = run.resources[0].properties["invoker_bindings"]
    assert [g["member"] for g in stored] == ["allUsers"]
    assert "private.person" not in str(finding(run).evidence)


def test_services_in_a_project_are_assessed_independently(scanner):
    policies = {"open": pol(grant(INVOKER, "allUsers")), "cond": pol(grant(INVOKER, "allUsers", condition=CONDITION)),
                "locked": fi.forbidden(), "private": pol()}
    run, _ = scan(scanner, run_table([svc(n) for n in policies] + [svc("internal", ingress="internal")], policies))
    got = {f.resource_name: f.status for f in run.findings}
    assert got == {"open": "FAIL", "cond": "WARNING", "locked": "WARNING", "private": "WARNING"}
    assert run.counts == {"FAIL": 1, "WARNING": 3, "PASS": 1}


def test_secrets_in_an_api_error_never_reach_the_workbook_or_the_console(scanner, tmp_path, capsys):
    import regression_estate
    from openpyxl import load_workbook
    estate = regression_estate.regression_estate()
    leaky = fi.forbidden("Permission denied. access_token=hunter2secret ya29.LEAKEDTOKENVALUE123 "
                         "-----BEGIN PRIVATE KEY-----MIIEvQ")
    estate["discovery"]["run.projects.locations.services.getIamPolicy"] = lambda kw: leaky
    out = tmp_path / "leak.xlsx"
    fakes.run_main(scanner, estate, out, argv_extra=["--projects", P, "--verbose"])
    wb = load_workbook(out)
    text = " ".join(str(c.value) for ws in wb.worksheets for row in ws.iter_rows() for c in row if c.value)
    wb.close()
    captured = capsys.readouterr()
    seen = text + captured.out + captured.err
    for secret in ("hunter2secret", "LEAKEDTOKENVALUE123", "MIIEvQ"):
        assert secret not in seen, secret
