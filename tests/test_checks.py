"""Unit tests for check evaluation (positive, negative, missing evidence) and the registry."""
import pytest


def res(scanner, rtype, errors=None, **props):
    r = scanner.CloudResource(id=f"gcp://p/{rtype}/x", type=rtype, name="x", project="p",
                              source="test", properties=props)
    r.errors = errors or {}
    return r


def check(scanner, check_id, resource):
    return scanner.CHECKS[check_id].evaluate(resource)


def test_registry_metadata_is_complete(scanner):
    assert len(scanner.CHECKS) == 91      # 8 (Phase 1) + 14 (Phase 2, IAM) + 32 (Phase 3) + 37 (Phase 4, Integration 1)
    for c in scanner.CHECKS.values():
        assert c.docs.startswith("https://cloud.google.com/"), c.id
        assert c.warning_kind in scanner.FindingType.ALL, c.id
    for cid, c in scanner.CHECKS.items():
        assert cid.startswith("GCP-")
        for attr in ("name", "category", "description", "resource_types", "severity",
                     "evidence_requirements", "remediation", "evaluate"):
            assert getattr(c, attr), (cid, attr)
        assert c.severity in scanner.Severity.RANK


def test_duplicate_check_id_rejected(scanner):
    with pytest.raises(ValueError):
        scanner.register_check(id="GCP-IAM-001", name="x", category="x", subcategory="x",
                               description="x", resource_types=("x",), severity="LOW",
                               evidence_requirements="x", remediation="x")(lambda r: None)


@pytest.mark.parametrize("member,expected", [
    ("allUsers", "FAIL"), ("allAuthenticatedUsers", "FAIL"),
    ("user:a@example.com", "PASS"), ("domain:example.com", "PASS"),
])
def test_iam_public_principal(scanner, member, expected):
    r = res(scanner, "iam_binding", member=member, role="roles/viewer")
    assert check(scanner, "GCP-IAM-001", r).status == expected


@pytest.mark.parametrize("role,expected", [
    ("roles/owner", "FAIL"), ("roles/editor", "FAIL"),
    ("roles/viewer", "PASS"), ("roles/storage.admin", "PASS"),
])
def test_iam_primitive_roles(scanner, role, expected):
    r = res(scanner, "iam_binding", member="user:a@example.com", role=role)
    assert check(scanner, "GCP-IAM-002", r).status == expected


def test_compute_public_ip(scanner):
    ssh_open = [{"name": "ssh", "allowed": [{"protocol": "tcp", "ports": ["22"]}], "source_ranges": ["0.0.0.0/0"]}]
    exposed = res(scanner, "compute_instance", public_ips=["1.2.3.4"], internet_rules=ssh_open, state="running")
    assert check(scanner, "GCP-COMPUTE-001", exposed).status == "FAIL"            # external IP AND an applicable open rule
    assert check(scanner, "GCP-COMPUTE-001", res(scanner, "compute_instance", public_ips=[])).status == "PASS"
    # an external IP on its own is not reachability: without evidence of an open rule it is only a warning
    assert check(scanner, "GCP-COMPUTE-001", res(scanner, "compute_instance", public_ips=["1.2.3.4"])).status == "WARNING"


@pytest.mark.parametrize("members,expected", [
    (["allUsers"], "FAIL"), (["allAuthenticatedUsers", "user:a@example.com"], "FAIL"),
    (["user:a@example.com"], "PASS"), ([], "PASS"),
])
def test_storage_public(scanner, members, expected):
    assert check(scanner, "GCP-STORAGE-001", res(scanner, "storage_bucket", iam_members=members)).status == expected


def test_storage_failed_read_is_error_not_pass(scanner):
    issue = scanner.CollectionIssue("PERMISSION_DENIED", "no access")
    r = check(scanner, "GCP-STORAGE-001", res(scanner, "storage_bucket", errors={"iam_members": issue}))
    assert r.status == "ERROR" and "Permission denied" in r.comment


def test_storage_disabled_api_is_skipped(scanner):
    issue = scanner.CollectionIssue("API_DISABLED", "off")
    r = check(scanner, "GCP-STORAGE-001", res(scanner, "storage_bucket", errors={"iam_members": issue}))
    assert r.status == "SKIPPED"


def test_storage_uncollected_evidence_is_unknown(scanner):
    assert check(scanner, "GCP-STORAGE-001", res(scanner, "storage_bucket")).status == "UNKNOWN"


@pytest.mark.parametrize("scheme,expected", [
    ("EXTERNAL", "WARNING"), ("EXTERNAL_MANAGED", "WARNING"),
    ("INTERNAL", "PASS"), ("INTERNAL_MANAGED", "PASS"),
])
def test_lb_external(scanner, scheme, expected):
    assert check(scanner, "GCP-NET-001", res(scanner, "forwarding_rule", scheme=scheme, ip="x")).status == expected


@pytest.mark.parametrize("ingress,expected", [
    ("all", "WARNING"), ("internal", "PASS"), ("internal-and-cloud-load-balancing", "PASS"), (None, "UNKNOWN"),
])
def test_cloud_run_ingress(scanner, ingress, expected):
    assert check(scanner, "GCP-RUN-001", res(scanner, "cloud_run_service", ingress=ingress)).status == expected


@pytest.mark.parametrize("cid,rtype", [("GCP-LOG-001", "logging_api"), ("GCP-LOG-002", "monitoring_api")])
@pytest.mark.parametrize("enabled,expected", [(True, "PASS"), (False, "FAIL"), (None, "UNKNOWN")])
def test_api_enabled_checks(scanner, cid, rtype, enabled, expected):
    assert check(scanner, cid, res(scanner, rtype, enabled=enabled)).status == expected


def test_crashing_check_becomes_error_result(scanner):
    r = res(scanner, "iam_binding")          # missing 'member' -> KeyError inside the check
    result = scanner.run_check(scanner.CHECKS["GCP-IAM-001"], r)
    assert result.status == "ERROR"


def test_evaluate_resource_only_runs_applicable_checks(scanner):
    r = res(scanner, "iam_binding", member="allUsers", role="roles/owner")
    ids = {c.id for c, _ in scanner.evaluate_resource(("GCP-IAM-001", "GCP-IAM-002", "GCP-COMPUTE-001"), r)}
    assert ids == {"GCP-IAM-001", "GCP-IAM-002"}


def test_summarize_precedence(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    both_fail = [(C["GCP-IAM-001"], R("FAIL", "Public IAM access")),
                 (C["GCP-IAM-002"], R("FAIL", "Privileged role assigned"))]
    assert scanner.summarize(both_fail) == ("CRITICAL", "FAIL", "Public IAM access")   # worst severity wins
    assert scanner.summarize([(C["GCP-IAM-001"], R("PASS")), (C["GCP-IAM-002"], R("PASS"))]) == ("LOW", "PASS", "")
    assert scanner.summarize([(C["GCP-NET-001"], R("WARNING", "w"))]) == ("MEDIUM", "WARNING", "w")
    assert scanner.summarize([(C["GCP-IAM-001"], R("ERROR", "e")), (C["GCP-IAM-002"], R("PASS"))]) == \
        ("INFORMATIONAL", "ERROR", "e")
    assert scanner.summarize([]) == ("INFORMATIONAL", "UNKNOWN", scanner.INVENTORY_COMMENT)


def test_findings_use_the_normalised_schema(scanner, data, run_scan):
    run_scan(data)
    scan = scanner.scan_project_detailed("proj-a", object())     # module was patched by run_scan
    finds = scan.findings
    assert {f.id for f in finds} >= {"GCP-IAM-001", "GCP-IAM-002", "GCP-STORAGE-001", "GCP-COMPUTE-001"}
    pub = next(f for f in finds if f.id == "GCP-STORAGE-001")
    d = pub.to_dict()
    assert d["cloud"] == "GCP" and d["status"] == "FAIL" and d["severity"] == "CRITICAL"
    assert d["finding_type"] == "Confirmed misconfiguration" and d["docs_url"].startswith("https://cloud.google.com/")
    assert d["resource_name"] == "a-public" and d["location"] == "US"
    assert d["affected_resources"] == ["gcp://proj-a/storage_bucket/a-public"]
    assert d["evidence"][0]["attribute"] == "iam_members" and "allUsers" in d["evidence"][0]["value"]
    assert d["terraform_fix"] is None and d["cve"] == [] and d["risk_score"] is None
    assert all(f.status != "PASS" for f in finds)          # PASS results are not stored as findings
