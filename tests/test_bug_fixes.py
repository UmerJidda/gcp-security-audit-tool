"""The five approved bug fixes, plus the other defects found in the audit."""

import fakes
from conftest import sections


def rows_by(rows, col):
    return {r[col]: r for r in rows[1:]}


def test_fix1_failed_read_is_error_not_pass(run_scan, data, scanner):
    from googleapiclient.errors import HttpError
    import httplib2
    # bucket b-authd: IAM read forbidden
    good = data["buckets"]["proj-b"][0]

    def denied(*args, **kwargs):
        raise HttpError(httplib2.Response({"status": 403}),
                        b'{"error":{"message":"Permission denied on bucket"}}')
    good.get_iam_policy = denied
    sheets, _ = run_scan(data)
    row = rows_by(sheets["Cloud Storage"], 2)["b-authd"]
    assert row[7] == "UNKNOWN"                      # Public: not assumed False
    assert row[16] == "ERROR" and row[16] != "PASS"
    assert "Permission denied" in row[17]


def test_fix1_whole_service_failure_is_visible(run_scan, data):
    from googleapiclient.errors import HttpError
    import httplib2
    data["discovery"]["cloudresourcemanager.projects.getIamPolicy"] = HttpError(
        httplib2.Response({"status": 403}), b'{"error":{"message":"caller lacks permission"}}')
    sheets, _ = run_scan(data)
    iam = sheets["IAM"]
    assert iam[1][8] == "ERROR" and "Permission denied" in iam[1][9]
    assert ["No findings"] not in iam
    summary = {(r[0], r[1]): r[2] for r in fakes.summary_table(sheets)}
    assert summary[("proj-a", "IAM")] == "ERROR"
    assert summary[("proj-a", "Cloud Storage")] == "COMPLETE"      # other services unaffected


def test_fix1_disabled_api_is_skipped_not_failed(run_scan, data):
    from google.api_core import exceptions as gexc
    data["instances"]["proj-a"] = gexc.PermissionDenied(
        "Compute Engine API has not been used in project 123 before or it is disabled.")
    sheets, _ = run_scan(data)
    row = rows_by(sheets["Compute Engine"], 1)["proj-a"]
    assert row[15] == "SKIPPED" and "API not enabled" in row[16]
    assert row[14] == "INFORMATIONAL"


def test_fix2_hardcoded_security_values_are_unknown_or_evidence(run_scan, data):
    sheets, _ = run_scan(data)
    vm = rows_by(sheets["Compute Engine"], 2)["vm-public"]
    # OS Login and SSH keys are now collected from instance and project metadata (the project has none set)
    assert vm[10] == "Disabled" and vm[13] == "Instance keys: 0; project keys: 0"
    assert vm[8] == "vm-sa@proj-a.iam.gserviceaccount.com"        # real evidence
    assert vm[9] == "SecureBoot=False, vTPM=True, IntegrityMonitoring=True"
    vpc = sheets["VPC Networking"][1]
    assert vpc[3:9] == ["0 subnet(s)", "-", "-", "-", "-", 0]     # counted from the (empty) subnet/firewall lists
    assert vpc[10] == "WARNING"                                   # assessed: the default network exists
    gke = rows_by(sheets["GKE"], 2)
    assert gke["gke-1"][10:13] == [True, True, True]
    assert gke["gke-open"][10:13] == [False, False, False]
    bucket = rows_by(sheets["Cloud Storage"], 2)["a-public"]
    assert bucket[7] is True and bucket[13] == "access-logs"      # Public and Logging both from evidence


def test_fix3_logging_check_uses_enabled_filter_and_pagination(run_scan, data):
    sheets, calls = run_scan(data)
    rows = {(r[1], r[2]): r for r in sheets["Logging & Monitoring"][1:]}
    # proj-a: Monitoring API is DISABLED. Original reported Enabled/PASS.
    assert rows[("proj-a", "Cloud Monitoring")][3:6] == ["Disabled", "FAIL", "LOW"]
    assert rows[("proj-a", "Cloud Logging")][3:5] == ["Enabled", "PASS"]
    # proj-b: Monitoring is enabled but on page 2 of the API response. Original missed it.
    assert rows[("proj-b", "Cloud Monitoring")][3:5] == ["Enabled", "PASS"]
    su = [kw for key, kw in calls if key == "serviceusage.services.list"]
    assert su and all(kw["filter"] == "state:ENABLED" for kw in su)


def test_fix4_detects_all_authenticated_users_on_buckets(run_scan, data):
    sheets, _ = run_scan(data)
    row = rows_by(sheets["Cloud Storage"], 2)["b-authd"]
    assert row[7] is True and row[15:17] == ["CRITICAL", "FAIL"]
    assert row[17].startswith("Bucket allows public access: allAuthenticatedUsers hold roles/storage.objectViewer")


def test_fix5_sno_unique_across_projects(run_scan, data):
    sheets, _ = run_scan(data)
    for name in ("IAM", "Compute Engine", "VPC Networking", "Cloud Storage", "GKE", "Load Balancers",
                 "Logging & Monitoring"):
        numbers = [r[0] for r in sheets[name][1:] if isinstance(r[0], int)]
        assert numbers == list(range(1, len(numbers) + 1)), name
    for title, (_, rows) in sections(sheets["Other Services"]).items():
        numbers = [r[0] for r in rows if isinstance(r[0], int)]
        assert numbers == list(range(1, len(numbers) + 1)), title


def test_public_ip_must_be_assigned(scanner, data, run_scan):
    """Original flagged an access config with an empty nat IP (e.g. stopped VM) as exposed."""
    from google.cloud import compute_v1 as gc
    data["instances"]["proj-a"][0][1].instances[1].network_interfaces[0].access_configs = [
        gc.AccessConfig(nat_i_p="")]
    sheets, _ = run_scan(data)
    row = rows_by(sheets["Compute Engine"], 2)["vm-private"]
    assert row[7] == "-" and row[15] != "FAIL"                    # COMPUTE-001 must not fire
    assert "public IP" not in str(row[16])


def test_cloud_functions_no_longer_crash_on_missing_region_field(run_scan, data):
    sheets, _ = run_scan(data)
    rows = sections(sheets["Other Services"])["Cloud Functions"][1]
    assert rows[0][2:4] == ["fn1", "us-central1"]


def test_inventory_only_rows_are_not_reported_as_passing(run_scan, data):
    sheets, _ = run_scan(data)
    ds = sections(sheets["Other Services"])["Cloud DNS"][1][0]
    assert ds[5] == "UNKNOWN" and "Inventory only" in ds[6]
