"""CLI behaviour, read-only guarantees, partial scans and report generation."""
import sys

import pytest
from openpyxl import load_workbook

import fakes
from conftest import sections

# query = Policy Analyzer activities.query; getEffectivePolicy, getEffectiveFirewalls and searchAllIamPolicies are
# GET methods that compute or search policies (all verified as httpMethod GET in the discovery documents).
READ_ONLY_METHODS = {"list", "get", "getIamPolicy", "query", "getEffectivePolicy", "getEffectiveFirewalls",
                     "searchAllIamPolicies"}


def test_default_workflow_prompts_for_key_path(scanner, data, tmp_path):
    prompts = []
    import builtins
    out = tmp_path / "r.xlsx"
    fakes.patch_module(scanner, data)
    old_input, old_argv = builtins.input, sys.argv
    builtins.input = lambda p="": prompts.append(p) or "my-key.json"
    sys.argv = ["gcp_audit.py", "--output", str(out)]
    try:
        scanner.main()
    finally:
        builtins.input, sys.argv = old_input, old_argv
    assert prompts == ["Enter path to GCP Service Account JSON key: "]
    assert out.exists()


def test_key_file_option_skips_the_prompt(scanner, data, tmp_path, monkeypatch):
    import builtins
    monkeypatch.setattr(builtins, "input", lambda p="": pytest.fail("must not prompt"))
    out = tmp_path / "r.xlsx"
    fakes.patch_module(scanner, data)
    scanner.main(["--output", str(out), "--key-file", "k.json"])
    assert out.exists()


def test_default_output_name_is_unchanged(scanner):
    assert scanner.build_parser().parse_args([]).output == "gcp_security_audit.xlsx"


def test_only_read_methods_are_called(run_scan, data):
    _, calls = run_scan(data)
    assert calls
    assert {key.rsplit(".", 1)[1] for key, _ in calls} <= READ_ONLY_METHODS


def test_missing_key_file_is_a_clean_error(scanner, data):
    def boom(cls, path, scopes=None):
        raise FileNotFoundError(path)
    fakes.patch_module(scanner, data)
    scanner.service_account = type("SA", (), {"Credentials": type("C", (), {"from_service_account_file": classmethod(boom)})})
    with pytest.raises(SystemExit) as e:
        scanner.main(["--key-file", "nope.json"])
    assert "not found" in str(e.value)


def test_invalid_key_file_message_does_not_echo_contents(scanner, data):
    def bad(cls, path, scopes=None):
        raise ValueError("private_key=SUPERSECRET")
    fakes.patch_module(scanner, data)
    scanner.service_account = type("SA", (), {"Credentials": type("C", (), {"from_service_account_file": classmethod(bad)})})
    with pytest.raises(SystemExit) as e:
        scanner.main(["--key-file", "bad.json"])
    assert "SUPERSECRET" not in str(e.value)


def test_projects_option_skips_discovery(run_scan, data):
    sheets, calls = run_scan(data, "--projects", "proj-b")
    assert not any(k == "cloudresourcemanager.projects.list" for k, _ in calls)
    assert {r[1] for r in sheets["IAM"][1:]} == {"proj-b"}


def test_categories_option_limits_scan_and_labels_skipped_sheets(run_scan, data):
    sheets, calls = run_scan(data, "--categories", "iam,storage")
    assert sheets["Compute Engine"][1] == ["Not scanned (excluded by --categories)"]
    assert sections(sheets["Other Services"])["Cloud Run"][1] == [["Not scanned (excluded by --categories)"]]
    assert sheets["IAM"][1][1] == "proj-a"
    assert not any(k.startswith("run.") for k, _ in calls)


def test_unknown_category_is_rejected(scanner):
    with pytest.raises(SystemExit) as e:
        scanner.main(["--categories", "iam,bogus"])
    assert e.value.code == 2


def test_worker_options_validated(scanner):
    with pytest.raises(SystemExit):
        scanner.main(["--workers", "0"])


def test_partial_location_failure_is_reported_not_hidden(run_scan, data):
    from googleapiclient.errors import HttpError
    import httplib2
    data["discovery"]["cloudscheduler.projects.locations.list"] = {
        "locations": [{"locationId": "us-central1"}, {"locationId": "europe-west1"}]}

    def jobs(kw):
        if "europe-west1" in kw["parent"]:
            return HttpError(httplib2.Response({"status": 403}), b'{"error":{"message":"denied"}}')
        return {"jobs": [{"name": "projects/proj-a/locations/us-central1/jobs/job1", "schedule": "* * * * *"}]} \
            if "proj-a" in kw["parent"] else {}
    data["discovery"]["cloudscheduler.projects.locations.jobs.list"] = jobs
    sheets, _ = run_scan(data)
    body = sections(sheets["Other Services"])["Scheduler"][1]
    assert any(r[2] == "job1" for r in body)
    assert any("1 of 2 locations could not be read" in str(r[-1]) and r[-2] == "ERROR" for r in body)
    summary = {(r[0], r[1]): r[2] for r in fakes.summary_table(sheets)}
    assert summary[("proj-a", "Scheduler")] == "PARTIAL"


def test_scan_continues_when_project_listing_works_but_services_fail(run_scan, data):
    from google.api_core import exceptions as gexc
    for p in ("proj-a", "proj-b"):
        data["buckets"][p] = gexc.Forbidden("no storage.buckets.list")
    sheets, _ = run_scan(data)
    assert sheets["IAM"][1][8] in ("FAIL", "PASS")
    assert sheets["Cloud Storage"][1][16] == "ERROR"


def test_project_listing_failure_is_fatal_with_message(scanner, data, tmp_path):
    from googleapiclient.errors import HttpError
    import httplib2
    data["discovery"]["cloudresourcemanager.projects.list"] = HttpError(
        httplib2.Response({"status": 403}), b'{"error":{"message":"no list permission"}}')
    fakes.patch_module(scanner, data)
    with pytest.raises(SystemExit) as e:
        scanner.main(["--key-file", "k.json", "--output", str(tmp_path / "x.xlsx")])
    assert "Could not list projects" in str(e.value)


def test_interrupt_writes_partial_report(scanner, data, tmp_path):
    real = scanner.scan_project_detailed

    def flaky(project, *a, **k):
        if project == "proj-b":
            raise KeyboardInterrupt
        return real(project, *a, **k)
    fakes.patch_module(scanner, data)
    scanner.scan_project_detailed = flaky
    out = tmp_path / "partial.xlsx"
    with pytest.raises(SystemExit) as e:
        scanner.main(["--key-file", "k.json", "--output", str(out), "--workers", "1"])
    assert e.value.code == 130
    sheets = fakes.workbook_structure(out)
    assert {r[1] for r in sheets["IAM"][1:]} == {"proj-a"}
    summary = [r for r in fakes.summary_table(sheets) if r[0] == "proj-b"]
    assert summary and summary[0][2] == "NOT_SCANNED"


def test_legacy_entry_points_still_exist(scanner, data):
    fakes.patch_module(scanner, data)
    for name in ("authenticate", "get_projects", "scan_project", "generate_excel", "write_sheet",
                 "write_other_services", "excel_safe", "style_header", "main", "audit_iam", "audit_vpc",
                 "audit_compute", "audit_load_balancers", "audit_storage", "audit_gke", "audit_bigquery",
                 "audit_pubsub", "audit_secret", "audit_dns", "audit_logging_monitoring",
                 "audit_cloud_functions", "audit_cloud_run", "audit_artifact_registry", "audit_scheduler",
                 "audit_tasks"):
        assert callable(getattr(scanner, name)), name
    result = scanner.scan_project("proj-a", object())
    legacy_keys = ["iam", "compute", "vpc", "storage", "gke", "load_balancers", "logging_monitoring",
                   "cloud_functions", "cloud_run", "bigquery", "pubsub", "secret", "artifact", "dns",
                   "scheduler", "tasks"]
    assert list(result)[:16] == legacy_keys                           # the original 16 keys, legacy order
    assert list(result)[16:] == ["iam_principals", "service_accounts", "service_account_keys", "firewall_rules",
                                 "subnets", "disks", "snapshots_images", "org_policies", "public_iam_sweep",
                                 "firewall_policies", "cloud_sql", "gke_node_pools"]
    assert all(len(r) == 19 for r in scanner.audit_gke("proj-a", object()))     # legacy GKE rows keep 19 columns
    assert result["iam"][0][1] == "proj-a"
    assert scanner.audit_storage("proj-a", object())[0][2] == "a-public"


def test_legacy_generate_excel_signature(scanner, data, tmp_path):
    fakes.patch_module(scanner, data)
    final = scanner.aggregate([scanner.scan_project_detailed("proj-a", object())])
    out = tmp_path / "legacy_call.xlsx"
    scanner.generate_excel(final, str(out))            # original two-argument call
    wb = load_workbook(out)
    # the 8 original sheets keep their names and order; the identity and Phase 3 sheets follow
    # without a report there is no Executive Summary or Findings sheet; the technical sheets are grouped
    assert wb.sheetnames == ["IAM", "IAM Principals", "Service Accounts", "SA Keys", "VPC Networking",
                             "Firewall Rules", "Firewall Policies", "Subnets", "Load Balancers", "Compute Engine",
                             "Disks", "Snapshots & Images", "Cloud Storage", "Cloud SQL", "GKE", "GKE Node Pools",
                             "Logging & Monitoring", "Org Policies", "Other Services"]
    wb.close()


def test_headers_are_bold_like_before(scanner, data, tmp_path):
    fakes.patch_module(scanner, data)
    out = tmp_path / "bold.xlsx"
    scanner.generate_excel(scanner.aggregate([scanner.scan_project_detailed("proj-a", object())]), str(out))
    wb = load_workbook(out)
    cell = wb["IAM"]["A1"]
    assert cell.font.b and cell.fill.start_color.rgb.endswith("1B2A41") and cell.font.color.rgb.endswith("FFFFFF")
    wb.close()


def test_every_row_matches_its_sheet_width(run_scan, data, scanner):
    """Rows (including error rows) must line up with their header columns."""
    sheets, _ = run_scan(data)
    for layout in scanner.LAYOUTS.values():
        if layout.sheet:
            for r in sheets[layout.sheet][1:]:
                assert len(r) <= len(layout.headers), (layout.key, r)
    for title, (headers, rows) in sections(sheets["Other Services"]).items():
        for r in rows:
            assert len(r) <= len(headers) or r == ["No findings"], (title, r)


def test_error_rows_fit_every_layout(scanner):
    for layout in scanner.LAYOUTS.values():
        row = scanner.error_row(layout, "p", "label", "INFORMATIONAL", "ERROR", "why")
        assert len(row) == len(layout.headers)
        assert row[layout.status] == "ERROR" and row[layout.comment] == "why"
        assert row[layout.severity] == "INFORMATIONAL"
