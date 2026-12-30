"""Phase 4, Integration 1: GKE control-plane assessment (container v1 clusters.list and getServerConfig only; no
Kubernetes API). Clusters are real container_v1 messages."""
import pytest

import fakes
import fixtures_i1 as f1
from fixtures_net import P, net_estate

CATS = ("--projects", P, "--categories", "gke,gke_node_pools")


def estate(*clusters, missing=(), server=None):
    d = net_estate()
    d["clusters"] = {P: list(clusters), "proj-b": []}
    d["gke_missing_zones"] = {P: list(missing)}
    d["gke_server_config"] = server if server is not None else {"us-central1": f1.server_config("1.29", "1.30", "1.31")}
    return d


def cluster_res(scanner, c, server=None):
    props = dict(status="RUNNING", nodes=3, version=c.current_master_version, private_nodes=True, network_policy=None,
                 workload_pool=scanner.get_path(c, "workload_identity_config.workload_pool"), **scanner._cluster_props(c))
    props["server_config"] = server
    return scanner._resource(P, "gke_cluster", c.name, "test", location=c.location, **props)


def pool_res(scanner, c, pool, server=None):
    res = scanner._resource(P, "gke_node_pool", f"{c.name}/{pool.name}", "test", location=c.location,
                            **scanner._pool_props(c, pool))
    res.properties["server_config"] = server
    return res


def run(scanner, cid, res):
    return scanner.CHECKS[cid].evaluate(res)


def st(r):
    return r.status, r.severity


CFG = None


@pytest.fixture
def cfg(scanner):
    v = ["1.29.5-gke.100", "1.30.5-gke.100"]
    return v, v, {"REGULAR": v}


# ====================================================================== cluster checks

def test_secure_cluster_passes_every_cluster_check(scanner, cfg):
    res = cluster_res(scanner, f1.cluster(private_endpoint=True), cfg)
    for cid in scanner.SERVICES["gke"].checks:
        assert run(scanner, cid, res).status in ("PASS", "NOT_APPLICABLE"), cid


def test_public_endpoint_is_low_hardening(scanner):
    r = run(scanner, "GCP-GKE-001", cluster_res(scanner, f1.cluster()))
    assert st(r) == ("WARNING", "LOW") and r.kind == "Hardening recommendation"


def test_authorized_networks(scanner):
    off = run(scanner, "GCP-GKE-002", cluster_res(scanner, f1.cluster(authorized=None)))
    assert st(off) == ("WARNING", "MEDIUM") and off.kind == "Potential risk"
    anywhere = run(scanner, "GCP-GKE-002", cluster_res(scanner, f1.cluster(authorized=["0.0.0.0/0"])))
    assert st(anywhere) == ("FAIL", "MEDIUM")                       # the API still requires authentication
    assert run(scanner, "GCP-GKE-002", cluster_res(scanner, f1.cluster(authorized=["198.51.100.0/24"]))).status == "PASS"
    assert run(scanner, "GCP-GKE-002", cluster_res(scanner, f1.cluster(private_endpoint=True))).status == "NOT_APPLICABLE"


def test_network_policy_enforcer(scanner):
    assert run(scanner, "GCP-GKE-003", cluster_res(scanner, f1.cluster(datapath="ADVANCED_DATAPATH"))).status == "PASS"
    assert run(scanner, "GCP-GKE-003", cluster_res(scanner, f1.cluster(datapath="LEGACY_DATAPATH",
                                                                         network_policy=True))).status == "PASS"
    r = run(scanner, "GCP-GKE-003", cluster_res(scanner, f1.cluster(datapath="LEGACY_DATAPATH")))
    assert st(r) == ("WARNING", "MEDIUM") and r.kind == "Hardening recommendation"
    assert "Kubernetes API" in scanner.CHECKS["GCP-GKE-003"].description           # objects are not assessed


def test_legacy_abac_and_basic_auth_are_the_only_high_failures(scanner):
    assert st(run(scanner, "GCP-GKE-004", cluster_res(scanner, f1.cluster(abac=True)))) == ("FAIL", None)
    assert scanner.CHECKS["GCP-GKE-004"].severity == "HIGH"
    assert run(scanner, "GCP-GKE-005", cluster_res(scanner, f1.cluster(basic_auth=True))).status == "FAIL"
    cert = run(scanner, "GCP-GKE-005", cluster_res(scanner, f1.cluster(client_cert=True)))
    assert st(cert) == ("WARNING", "MEDIUM")


def test_credentials_are_never_stored(scanner):
    res = cluster_res(scanner, f1.cluster(basic_auth=True))
    assert "x" * 16 not in str(res.properties) and res.properties["basic_auth"] is True


def test_workload_identity_and_autopilot(scanner):
    r = run(scanner, "GCP-GKE-006", cluster_res(scanner, f1.cluster(workload_pool="")))
    assert st(r) == ("WARNING", "MEDIUM") and r.kind == "Hardening recommendation"
    assert run(scanner, "GCP-GKE-006", cluster_res(scanner, f1.cluster(autopilot=True, workload_pool=""))).status == "NOT_APPLICABLE"


@pytest.mark.parametrize("cid,kw", [
    ("GCP-GKE-009", {"shielded": False}), ("GCP-GKE-012", {"channel": None}),
    ("GCP-GKE-015", {"binauthz": "DISABLED"}), ("GCP-GKE-016", {"secrets": "DECRYPTED"}),
    ("GCP-GKE-018", {"posture": "DISABLED"}),
])
def test_hardening_recommendations_are_low_warnings(scanner, cid, kw):
    r = run(scanner, cid, cluster_res(scanner, f1.cluster(**kw)))
    assert st(r) == ("WARNING", "LOW") and r.kind == "Hardening recommendation", cid


def test_logging_or_monitoring_off_is_medium_hardening(scanner):
    r = run(scanner, "GCP-GKE-017", cluster_res(scanner, f1.cluster(logging="none")))
    assert st(r) == ("WARNING", "MEDIUM") and "logging" in r.comment
    assert run(scanner, "GCP-GKE-017", cluster_res(scanner, f1.cluster(logging="", monitoring=""))).status == "UNKNOWN"


def test_unset_enum_fields_are_unknown_not_pass(scanner):
    c = f1.cluster(binauthz="EVALUATION_MODE_UNSPECIFIED", secrets="UNKNOWN", posture="MODE_UNSPECIFIED")
    c.binary_authorization = None
    c.database_encryption = None
    c.security_posture_config = None
    res = cluster_res(scanner, c)
    for cid in ("GCP-GKE-015", "GCP-GKE-016", "GCP-GKE-018"):
        assert run(scanner, cid, res).status in ("UNKNOWN", "WARNING"), cid
        assert run(scanner, cid, res).status != "PASS"


# ====================================================================== versions (getServerConfig)

def test_version_support_is_compared_by_minor_version(scanner, cfg):
    assert run(scanner, "GCP-GKE-014", cluster_res(scanner, f1.cluster(version="1.30.9-gke.1"), cfg)).status == "PASS"
    old = run(scanner, "GCP-GKE-014", cluster_res(scanner, f1.cluster(version="1.26.1-gke.1"), cfg))
    assert st(old) == ("WARNING", "MEDIUM") and old.kind == "Potential risk" and "1.26" in old.comment


def test_unreadable_server_config_is_unknown(scanner):
    assert run(scanner, "GCP-GKE-014", cluster_res(scanner, f1.cluster(), None)).status == "UNKNOWN"
    assert run(scanner, "GCP-GKE-014", cluster_res(scanner, f1.cluster(), ([], [], {}))).status == "UNKNOWN"


# ====================================================================== node pools

def test_secure_pool_passes(scanner, cfg):
    c = f1.cluster()
    res = pool_res(scanner, c, f1.node_pool(sa="nodes@proj-a.iam.gserviceaccount.com", scopes=()), cfg)
    for cid in scanner.SERVICES["gke_node_pools"].checks:
        assert run(scanner, cid, res).status == "PASS", cid


def test_default_service_account_and_scopes(scanner):
    c = f1.cluster()
    for sa in ("", "default", f1.DEFAULT_SA):
        r = run(scanner, "GCP-GKE-007", pool_res(scanner, c, f1.node_pool(sa=sa)))
        assert st(r) == ("WARNING", "MEDIUM") and r.kind == "Potential risk", sa
    worst = run(scanner, "GCP-GKE-008", pool_res(scanner, c, f1.node_pool(sa="", metadata="GCE_METADATA")))
    assert st(worst) == ("WARNING", "HIGH")                                # never FAIL
    milder = run(scanner, "GCP-GKE-008", pool_res(scanner, c, f1.node_pool(sa="nodes@proj-a.iam.gserviceaccount.com")))
    assert st(milder) == ("WARNING", "MEDIUM")


def test_image_metadata_and_management(scanner):
    c = f1.cluster()
    assert st(run(scanner, "GCP-GKE-010", pool_res(scanner, c, f1.node_pool(image="UBUNTU_CONTAINERD")))) == ("WARNING", "LOW")
    assert run(scanner, "GCP-GKE-010", pool_res(scanner, c, f1.node_pool(image="WINDOWS_LTSC_CONTAINERD"))).status == "NOT_APPLICABLE"
    assert st(run(scanner, "GCP-GKE-011", pool_res(scanner, c, f1.node_pool(metadata="GCE_METADATA")))) == ("WARNING", "MEDIUM")
    assert run(scanner, "GCP-GKE-011", pool_res(scanner, c, f1.node_pool(metadata=None))).status == "UNKNOWN"
    r = run(scanner, "GCP-GKE-013", pool_res(scanner, c, f1.node_pool(auto_upgrade=False)))
    assert st(r) == ("WARNING", "LOW") and "auto-upgrade" in r.comment


def test_autopilot_pools_are_not_applicable(scanner):
    c = f1.cluster(autopilot=True)
    res = pool_res(scanner, c, f1.node_pool(sa="", image="UBUNTU_CONTAINERD", metadata="GCE_METADATA"))
    for cid in ("GCP-GKE-007", "GCP-GKE-008", "GCP-GKE-010", "GCP-GKE-011", "GCP-GKE-013"):
        assert run(scanner, cid, res).status == "NOT_APPLICABLE", cid


# ====================================================================== end to end

def test_legacy_gke_columns_are_preserved_and_new_ones_appended(run_scan, scanner):
    sheets, _ = run_scan(estate(f1.cluster("prod", abac=True)), *CATS)
    header = sheets["GKE"][0]
    assert header[:19] == ["S.No", "Project", "Cluster Name", "Location", "Status", "Fleet", "Nodes", "vCPU", "Memory",
                           "Version", "Private", "Network Policy", "Workload Identity", "Node Count", "Cluster Status",
                           "Severity", "Status", "Comment", "Customer Comment"]
    assert header[19:] == ["Autopilot", "Private Endpoint", "Authorized Networks", "Datapath", "Release Channel",
                           "Legacy ABAC", "Client Certificate", "Binary Authorization", "Secrets Encryption",
                           "Shielded Nodes", "Logging / Monitoring", "Security Posture", "Kubernetes-Level Controls"]
    row = sheets["GKE"][1]
    assert row[2] == "prod" and row[4] == "RUNNING" and row[15:17] == ["HIGH", "FAIL"]
    assert row[24] is True and row[31].startswith("Not assessed: needs the Kubernetes API")


def test_node_pool_sheet(run_scan):
    c = f1.cluster("prod", pools=[f1.node_pool("default-pool", sa="", metadata="GCE_METADATA"), f1.node_pool("ok",
                                  sa="nodes@proj-a.iam.gserviceaccount.com", scopes=())])
    sheets, _ = run_scan(estate(c), *CATS)
    rows = {r["Node Pool"]: r for r in fakes.workbook_rows(sheets, "GKE Node Pools")}
    assert rows["default-pool"]["Severity"] == "HIGH" and rows["default-pool"]["Status"] == "WARNING"
    assert rows["ok"]["Status"] == "PASS" and rows["default-pool"]["Cluster"] == "prod"
    grouped = [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-GKE-011"]
    assert grouped and "GKE cluster prod" in grouped[0]["Resource / Scope"]


def test_missing_zones_mark_both_gke_services_partial(run_scan):
    sheets, _ = run_scan(estate(f1.cluster(), missing=["us-east1-b"]), *CATS)
    summary = {r[1]: r for r in fakes.summary_table(sheets)}
    for name in ("GKE", "GKE Node Pools"):
        assert summary[name][2] == "PARTIAL" and "us-east1-b" in summary[name][5], name


def test_server_config_failure_only_affects_the_version_check(run_scan):
    sheets, _ = run_scan(estate(f1.cluster(), server={"us-central1": f1.forbidden()}), *CATS)
    row = sheets["GKE"][1]
    assert row[16] in ("PASS", "WARNING")
    lim = [r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-GKE-014"]
    assert lim and all(r["Status"] == "UNKNOWN" for r in lim)


def test_list_failure_is_an_error_for_both_services(run_scan):
    d = estate()
    d["clusters"] = {P: f1.forbidden("Required 'container.clusters.list' permission"), "proj-b": []}
    summary = {r[1]: r for r in fakes.summary_table(run_scan(d, *CATS)[0])}
    assert summary["GKE"][2] == "ERROR" and summary["GKE Node Pools"][2] == "ERROR"


def test_legacy_audit_gke_still_returns_19_columns(scanner):
    fakes.patch_module(scanner, estate(f1.cluster()))
    rows = scanner.audit_gke(P, object())
    assert rows and all(len(r) == 19 for r in rows)
