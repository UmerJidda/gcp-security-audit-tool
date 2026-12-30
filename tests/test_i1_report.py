"""Phase 4, Integration 1: workbook structure, counting, executive observations and the read-only guarantee."""
import ast
from datetime import datetime, timezone
from pathlib import Path

import pytest
from openpyxl import load_workbook

import fakes
import sample_estate
from validate_workbook import validate

NOW = datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).resolve().parent.parent
NEW_SHEETS = {
    "Firewall Policies": ["S.No", "Project", "Policy", "Policy Type", "Rule", "Priority", "Action", "Sources",
                          "Protocols / Ports", "Applies To", "Effective Verdict", "Effective Detail", "Severity",
                          "Status", "Comment", "Customer Comment"],
    "Cloud SQL": ["S.No", "Project", "Instance", "Region", "Database Version", "State", "Tier", "Public IP",
                  "Private IP", "SSL Mode", "Authorized Networks", "Backups", "Point-in-Time Recovery",
                  "Deletion Protection", "Encryption", "IAM Database Auth", "Severity", "Status", "Comment",
                  "Customer Comment"],
    "GKE Node Pools": ["S.No", "Project", "Cluster", "Node Pool", "Location", "Version", "Image", "Service Account",
                       "OAuth Scopes", "Secure Boot", "Metadata Mode", "Auto-Upgrade", "Auto-Repair", "Severity",
                       "Status", "Comment", "Customer Comment"],
    "Org Policies": ["S.No", "Project", "Constraint", "Type", "Effective State", "Source", "Values",
                     "Constraint Default", "Severity", "Status", "Comment", "Customer Comment"],
}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("i1") / "sample.xlsx"
    module = fakes.load_current()
    module._sleep = lambda s: None
    module._utcnow = lambda: NOW
    fakes.run_main(module, sample_estate.sample_estate(), out, argv_extra=["--projects", "proj-a",
                                                                           "--allowed-domains", "example.com"])
    wb = load_workbook(out)
    yield module, wb, out
    wb.close()


def test_new_sheets_exist_with_their_headers_and_table_features(built):
    _, wb, _ = built
    for name, headers in NEW_SHEETS.items():
        ws = wb[name]
        assert [c.value for c in ws[1]] == headers, name
        assert ws.freeze_panes == "A2" and ws.auto_filter.ref, name


def test_sample_workbook_with_integration1_data_validates(built):
    assert validate(built[2]) == []


def test_sample_shows_each_new_area(built):
    _, wb, _ = built
    fw = {r[2].value: r for r in wb["Firewall Rules"].iter_rows(min_row=2)}
    assert fw["default-allow-ssh"][14].value == "ALLOWED" and "BLOCKED" in fw["default-allow-ssh"][15].value
    assert wb["Firewall Policies"]["E2"].value == "allow-admin-anywhere"
    sql = {r[2].value: r for r in wb["Cloud SQL"].iter_rows(min_row=2)}
    assert sql["orders-db"][17].value == "FAIL"
    org = {r[2].value: r for r in wb["Org Policies"].iter_rows(min_row=2)}
    assert len(org) == 11 and org["iam.disableServiceAccountKeyCreation"][9].value == "PASS"
    pools = [r[3].value for r in wb["GKE Node Pools"].iter_rows(min_row=2)]
    assert "default-pool" in pools


def test_counts_still_reconcile_with_the_new_entry_types(built):
    module, wb, _ = built
    kv = {r[0].value: r[1].value for r in wb["Executive Summary"].iter_rows(min_col=2, max_col=3) if r[0].value}
    real = [r for r in wb["Findings"].iter_rows(min_row=2, values_only=True) if r[3] != "Assessment limitation" and r[7]]
    assert kv["Unique findings"] == len(real)
    for t in ("org_policy", "cai_public_binding", "cai_sweep", "firewall_policy_rule"):
        assert t in module.NON_INVENTORY_TYPES
    assert "cloud_sql_instance" not in module.NON_INVENTORY_TYPES and "gke_node_pool" not in module.NON_INVENTORY_TYPES
    # the counting definitions themselves are unchanged
    assert [k for k, _t, _m in module.COUNT_DEFINITIONS] == ["resources", "resource_assessments", "checks_run",
                                                             "flagged_results", "findings_total", "affected_resources"]


def test_executive_observations_cover_the_new_areas_without_alarmism(built):
    _, wb, _ = built
    ws = wb["Executive Summary"]
    text = " ".join(str(c.value) for row in ws.iter_rows() for c in row if c.value)
    assert "Cloud SQL instances are exposed or accept weaker connections" in text or "Other resources grant access" in text
    assert "not tested reachability" in text or "Reachability was not verified" in text
    for word in ("catastroph", "devastat", "compromised"):
        assert word not in text.lower()


def test_findings_sheet_links_new_checks_to_google_documentation(built):
    module, wb, _ = built
    ws = wb["Findings"]
    for row in ws.iter_rows(min_row=2):
        cid = row[6].value
        if cid and cid.startswith(("GCP-SQL", "GCP-GKE", "GCP-ORG", "GCP-IAM-017", "GCP-NET-017")):
            assert row[16].hyperlink is not None and row[16].hyperlink.target.startswith("https://cloud.google.com/")


def test_new_checks_have_metadata_and_no_blanket_failures(scanner):
    new = [c for cid, c in scanner.CHECKS.items() if cid.startswith(("GCP-SQL", "GCP-GKE", "GCP-ORG"))
           or cid in ("GCP-IAM-017", "GCP-NET-017")]
    assert len(new) == 37
    assert not [c for c in scanner.CHECKS if c == "GCP-SQL-012"]                 # removed from this integration
    for c in new:
        assert c.docs.startswith("https://cloud.google.com/") and c.description and c.remediation, c.id
    assert all(scanner.CHECKS[f"GCP-ORG-00{n}"].severity == "LOW" for n in range(1, 7))


# ====================================================================== read-only guarantee

WRITE_METHODS = {"insert", "patch", "delete", "setIamPolicy", "set_iam_policy", "create", "testIamPermissions",
                 "setLegacyAbac", "setMasterAuth", "setNetworkPolicy", "startIpRotation", "completeIpRotation",
                 "updateMaster", "exportAssets", "analyzeIamPolicyLongrunning", "queryAssets", "restart", "failover",
                 "promoteReplica", "resetSslConfig", "import_", "export", "addRule", "removeRule", "patchRule",
                 "addAssociation", "removeAssociation", "cloneRules", "set_labels", "stop", "start", "reset"}


def test_the_scanner_source_calls_no_write_method():
    tree = ast.parse((ROOT / "gcp_audit.py").read_text(encoding="utf-8"))
    called = {n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not called & WRITE_METHODS


def test_every_new_discovery_method_is_an_http_get():
    import json
    import os
    import googleapiclient
    docs = os.path.join(os.path.dirname(googleapiclient.__file__), "discovery_cache", "documents")

    def method(api, *path):
        node = json.load(open(os.path.join(docs, f"{api}.json"), encoding="utf-8"))
        for part in path[:-1]:
            node = node["resources"][part]
        return node["methods"][path[-1]]

    for api, path in (("cloudasset.v1", ("v1", "searchAllIamPolicies")),
                      ("orgpolicy.v2", ("projects", "policies", "getEffectivePolicy")),
                      ("orgpolicy.v2", ("projects", "policies", "list")),
                      ("orgpolicy.v2", ("projects", "constraints", "list")),
                      ("compute.v1", ("instances", "getEffectiveFirewalls")),
                      ("sqladmin.v1", ("instances", "list")), ("sqladmin.v1", ("flags", "list")),
                      ("container.v1", ("projects", "locations", "getServerConfig")),
                      ("container.v1", ("projects", "locations", "clusters", "list"))):
        assert method(api, *path)["httpMethod"] == "GET", (api, path)


def test_a_full_scan_only_calls_read_methods(run_scan):
    d = sample_estate.sample_estate()
    _, calls = run_scan(d, "--projects", "proj-a")
    verbs = {key.rsplit(".", 1)[1] for key, _ in calls}
    assert verbs <= {"list", "get", "getIamPolicy", "query", "getEffectivePolicy", "getEffectiveFirewalls",
                     "searchAllIamPolicies"}


# ====================================================================== retries go through the shared mechanism

def _flaky(value, failures=1):
    import fixtures_i1 as f1
    state = {"n": 0}

    def respond(kw):
        state["n"] += 1
        return f1.http_error(503, "backend unavailable") if state["n"] <= failures else value
    return respond, state


def test_transient_errors_are_retried_for_new_discovery_calls(run_scan):
    import fixtures_i1 as f1
    d = sample_estate.sample_estate()
    sql, sql_state = _flaky({"items": [f1.sql_instance("retried-db")]})
    d["discovery"]["sqladmin.instances.list"] = sql
    sheets, _ = run_scan(d, "--projects", "proj-a", "--categories", "cloud_sql")
    assert sql_state["n"] >= 2                      # the failed first attempt was retried (the pager also resolves)
    assert {r["Instance"] for r in fakes.workbook_rows(sheets, "Cloud SQL")} == {"retried-db"}


def test_transient_errors_are_retried_for_gke_library_calls(scanner):
    import fixtures_i1 as f1
    from types import SimpleNamespace as NS
    fakes.patch_module(scanner, sample_estate.sample_estate())
    state = {"n": 0}
    real = scanner.container_v1.ClusterManagerClient

    class Flaky(real):
        def list_clusters(self, parent=None, **kw):
            state["n"] += 1
            if state["n"] == 1:
                raise f1.http_error(503, "backend unavailable")
            return super().list_clusters(parent=parent, **kw)

    scanner.container_v1 = NS(ClusterManagerClient=Flaky)
    scanner._MEMO.clear()
    run = scanner.run_service(scanner.SERVICES["gke"], "proj-a", object())
    assert state["n"] == 2 and run.outcome == "COMPLETE" and len(run.resources) == 2
