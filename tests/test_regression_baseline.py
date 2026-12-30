"""Compare the current workbook with the one produced by the ORIGINAL scanner
(tests/baseline/legacy_workbook.json, captured from git 588848e on the same mocked data).

Every column that is allowed to differ is listed here with the reason. Any other
difference is a regression.
"""
import json
from pathlib import Path

import pytest

from conftest import sections

def cell(row, i):
    return row[i] if i < len(row) else None


def jsonable(structure):
    """Same normalisation the baseline went through (datetimes become strings)."""
    return json.loads(json.dumps(structure, default=str))


BASELINE = json.loads((Path(__file__).parent / "baseline" / "legacy_workbook.json").read_text("utf-8"))

# header names (first occurrence, or by layout attribute) that may differ per sheet, with the reason
ALLOWED = {
    "IAM": {"Condition": "conditions are now read (policy v3) instead of hardcoded 'No'"},
    "Compute Engine": {
        "Service Account": "collected instead of '-'", "Shielded VM": "collected instead of hardcoded False",
        "OS Login": "collected instead of '-'", "SSH Keys": "collected instead of '-'",
        "@result": "the row now also reflects the Phase 3 compute checks (OS Login, Secure Boot, ...)"},
    "VPC Networking": {
        "Subnet": "collected", "Region": "collected", "CIDR": "collected",
        "Private Access": "collected", "Flow Logs": "collected", "Firewall Count": "collected",
        "@result": "the row now reflects the Phase 3 network checks"},
    "Cloud Storage": {
        "Public": "evidence-based", "Access": "evidence-based", "Protection": "evidence-based",
        "Retention": "evidence-based", "Uniform Access": "evidence-based", "Versioning": "evidence-based",
        "Logging": "evidence-based", "Encryption": "evidence-based",
        "@result": "allAuthenticatedUsers is now detected and the Phase 3 storage checks apply"},
    "GKE": {"Private": "collected", "Network Policy": "collected", "Workload Identity": "collected",
            "@result": "inventory-only rows are UNKNOWN, not PASS"},
    "Load Balancers": {"@result": "external LB is WARNING instead of PASS with MEDIUM severity",
                       "IP": "legacy read non-existent attributes, so real objects always showed '-'",
                       "Protocol": "legacy read non-existent attributes, so real objects always showed '-'"},
    "Logging & Monitoring": {"Status": "service enablement check fixed", "@result": "check fixed"},
}
OTHER_INVENTORY = {"Cloud Functions", "BigQuery", "Pub/Sub", "Secret Manager", "Artifact Registry",
                   "Cloud DNS", "Scheduler", "Cloud Tasks"}
HEADER_FIXES = {"Artifact Registry", "Scheduler", "Cloud Tasks"}


def _compare(headers, old_rows, new_rows, allowed_names, result_cols, label):
    allowed_idx = {headers.index(n) for n in allowed_names if n in headers}
    for k, (old, new) in enumerate(zip(old_rows, new_rows)):
        for c in range(max(len(old), len(new))):
            if c == 0 or c in allowed_idx or c in result_cols:
                continue
            o = old[c] if c < len(old) else None
            n = new[c] if c < len(new) else None
            assert o == n, f"{label} row {k} col {c} ({headers[c] if c < len(headers) else '?'}): {o!r} != {n!r}"


def test_sheet_names_and_order_unchanged(run_scan, data):
    new, _ = run_scan(data)
    legacy = list(BASELINE)
    assert set(legacy) <= set(new)                  # every original sheet still exists under its original name
    # Phase 3.5 order: summaries first, then the technical sheets grouped by area
    # Phase 4 adds Firewall Policies, Cloud SQL, GKE Node Pools and Org Policies next to their siblings
    assert list(new) == ["Executive Summary", "Scan Summary", "Findings",
                         "IAM", "IAM Principals", "Service Accounts", "SA Keys",
                         "VPC Networking", "Firewall Rules", "Firewall Policies", "Subnets", "Load Balancers",
                         "Compute Engine", "Disks", "Snapshots & Images", "Cloud Storage", "Cloud SQL",
                         "GKE", "GKE Node Pools", "Logging & Monitoring", "Org Policies", "Other Services"]


@pytest.mark.parametrize("sheet", list(ALLOWED))
def test_top_level_sheet_layout_and_stable_columns(run_scan, data, sheet, scanner):
    new, _ = run_scan(data)
    new = jsonable(new)
    old = BASELINE[sheet]
    if sheet == "GKE":
        # Phase 4 appends cluster columns after Customer Comment; the original 19 keep their names and positions
        assert new[sheet][0][:len(old[0])] == old[0] and len(new[sheet][0]) == len(old[0]) + 13
        new[sheet] = [r[:len(old[0])] for r in new[sheet]]
    assert new[sheet][0] == old[0], "header row must be unchanged"
    assert len(new[sheet]) == len(old), "row count must be unchanged for the mocked estate"
    layout = next(l for l in scanner.LAYOUTS.values() if l.sheet == sheet)
    result_cols = {layout.severity, layout.status, layout.comment} if "@result" in ALLOWED[sheet] else set()
    allowed = {k for k in ALLOWED[sheet] if not k.startswith("@")}
    _compare(old[0], old[1:], new[sheet][1:], allowed, result_cols, sheet)


def test_legacy_checks_keep_their_severity_status_and_comment(run_scan, data):
    new, _ = run_scan(data)
    iam = {(r[1], r[2], r[4]): tuple(r[7:10]) for r in new["IAM"][1:]}
    assert iam[("proj-a", "user:alice@example.com", "roles/owner")] == ("HIGH", "FAIL", "Privileged role assigned")
    assert iam[("proj-a", "allUsers", "roles/storage.objectViewer")] == ("CRITICAL", "FAIL", "Public IAM access")
    assert iam[("proj-b", "allAuthenticatedUsers", "roles/pubsub.viewer")] == ("CRITICAL", "FAIL", "Public IAM access")
    assert iam[("proj-a", "group:auditors@example.com", "roles/viewer")][:2] == ("LOW", "PASS")
    # IAM sheet is identical to the baseline apart from the Condition column
    assert [r[1:6] + r[7:] for r in new["IAM"]][1:] == [r[1:6] + r[7:] for r in BASELINE["IAM"]][1:]

    vm = {r[2]: (r[7], r[14], r[15], cell(r, 16)) for r in new["Compute Engine"][1:]}
    # An external IP alone no longer claims internet exposure. With no firewall rule that allows internet
    # ingress to this VM it is a warning (see test_phase35_compute for the FAIL case with an open rule).
    assert vm["vm-public"][0] == "34.1.1.1" and vm["vm-public"][2] == "WARNING"
    assert "VM has an external IP (34.1.1.1) but no applicable firewall rule allows internet ingress" in vm["vm-public"][3]
    assert "exposed to the internet" not in vm["vm-public"][3]
    # no longer a bare PASS: the new checks found OS Login off and Secure Boot off (both WARNING)
    assert vm["vm-private"][1:3] == ("MEDIUM", "WARNING")
    assert "OS Login is not enabled" in vm["vm-private"][3]

    buckets = {r[2]: (r[15], r[16], cell(r, 17)) for r in new["Cloud Storage"][1:]}
    assert buckets["a-public"][:2] == ("CRITICAL", "FAIL")
    assert buckets["a-public"][2].startswith("Bucket allows public access: allUsers hold roles/storage.objectViewer")
    assert buckets["a-private"][:2] == ("LOW", "PASS")

    run = sections(new["Other Services"])["Cloud Run"][1]
    assert run[0][4:6] == ["HIGH", "FAIL"]  # ingress all + allUsers invoker (Phase 3.5 final: needs both)
    assert run[0][6].startswith("Ingress allows all traffic and allUsers can invoke the service")
    assert run[1][4:6] == ["LOW", "PASS"]

    lb = {r[2]: (r[8], r[9], cell(r, 10)) for r in new["Load Balancers"][1:]}
    assert lb["lb-ext"] == ("MEDIUM", "WARNING", "Externally accessible load balancer detected")


def test_other_services_sections(run_scan, data):
    new, _ = run_scan(data)
    old_sections = sections(BASELINE["Other Services"])
    new_sections = sections(new["Other Services"])
    # same sections, same order; Phase 4 appends one section (the Cloud Asset Inventory sweep) at the end
    assert list(new_sections)[:len(old_sections)] == list(old_sections)
    assert list(new_sections)[len(old_sections):] == ["Public IAM Sweep (Cloud Asset Inventory)"]
    for title, (old_headers, old_rows) in old_sections.items():
        new_headers, new_rows = new_sections[title]
        if title in HEADER_FIXES:
            # original header row lacked 'Region' so labels sat over the wrong values
            assert [h for h in new_headers if h != "Region"] == old_headers
            assert len(new_headers) == len(old_headers) + 1
        else:
            assert new_headers == old_headers, title
        if title == "Cloud Functions":
            assert old_rows == [["No findings"]]                  # original crashed on KeyError
            assert [r[2:4] for r in new_rows] == [["fn1", "us-central1"]]
            continue
        if title == "Cloud Run":
            continue                                              # covered above
        assert len(new_rows) == len(old_rows), title
        for old, new_row in zip(old_rows, new_rows):
            if old == ["No findings"]:
                continue
            ident = 3 if title in ("Pub/Sub", "Secret Manager") else 4
            assert old[1:ident] == new_row[1:ident], title        # project, name stay identical
