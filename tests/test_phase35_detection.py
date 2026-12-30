"""Phase 3.5 detection quality: IAM role scope, principal classes, firewall applicability, port severity,
VM state, storage exposure and finding classification. All offline."""
import fakes
import pytest

import fixtures_iam as fi
from fixtures_net import firewall, instances, net_estate, vm
from test_network_checks import rule, status

P = "proj-a"
ORG_ROLE = "organizations/123456789012/roles/auditReader"
ORG_DENIED = ("Permission 'iam.roles.get' denied on resource '//iam.googleapis.com/organizations/123456789012/roles/"
              "auditReader' (or it may not exist).")


def res(scanner, rtype, errors=None, project=P, name="x", **props):
    r = scanner.CloudResource(id=f"gcp://{project}/{rtype}/{name}", type=rtype, name=name, project=project,
                              source="test", properties=props)
    r.errors = errors or {}
    return r


def issue(scanner, kind="PERMISSION_DENIED", message="denied", permission="", resource=""):
    return scanner.CollectionIssue(kind, message, "", permission, resource)


# ====================================================================== IAM: role scope and unreadable roles

def test_permission_named_by_the_api_is_extracted(scanner):
    assert scanner.extract_permission(ORG_DENIED) == (
        "iam.roles.get", "//iam.googleapis.com/organizations/123456789012/roles/auditReader")
    assert scanner.extract_permission("Caller does not have required permission to use project p. Grant the caller "
                                      "a custom role with the serviceusage.services.use permission") == (
        "serviceusage.services.use", "")
    assert scanner.extract_permission("The caller does not have permission") == ("", "")
    assert scanner.extract_permission("") == ("", "")


def test_role_scope_distinguishes_project_and_organization_custom_roles(scanner):
    assert scanner.role_scope("organizations/1/roles/x") == "organization"
    assert scanner.role_scope("projects/p/roles/x") == "project"
    assert scanner.role_scope("roles/storage.admin") == "predefined"
    assert scanner.role_scope("roles/owner") == "primitive"
    assert scanner.role_kind("organizations/1/roles/x") == scanner.role_kind("projects/p/roles/x") == "custom"


def test_unreadable_role_text_names_scope_and_missing_permission(scanner):
    named = issue(scanner, message="HTTP 403: " + ORG_DENIED, permission="iam.roles.get",
                  resource="//iam.googleapis.com/organizations/123456789012/roles/auditReader")
    text = scanner.describe_unread_role(ORG_ROLE, named)
    assert text.startswith(f"organization-level custom role {ORG_ROLE}:") and "iam.roles.get" in text
    assert text.count("iam.roles.get") == 1                                  # the permission is not repeated

    unnamed = scanner.describe_unread_role(ORG_ROLE, issue(scanner, message="HTTP 403: The caller does not have permission"))
    assert "inaccessible scope: organizations/123456789012" in unnamed and "did not name the missing permission" in unnamed

    project = scanner.describe_unread_role("projects/proj-a/roles/r", issue(scanner))
    assert project.startswith("project-level custom role projects/proj-a/roles/r:") and "inaccessible scope: projects/proj-a" in project
    assert "was not returned" in scanner.describe_unread_role(ORG_ROLE, None)


def test_issue_from_exception_records_the_missing_permission(scanner):
    exc = fi.forbidden(ORG_DENIED)
    got = scanner.issue_from_exception(exc, ORG_ROLE)
    assert got.kind == "PERMISSION_DENIED" and got.permission == "iam.roles.get"
    assert got.resource.endswith("organizations/123456789012/roles/auditReader")


def test_unreadable_custom_role_binding_is_not_assessed_and_not_harmless(scanner):
    r = res(scanner, "iam_binding", errors={"role_permissions": issue(scanner, permission="iam.roles.get")},
            member="group:secops@example.com", role=ORG_ROLE, role_kind="custom", role_scope="organization",
            role_permissions=None)
    out = scanner.CHECKS["GCP-IAM-003"].evaluate(r)
    assert out.status == "ERROR"                                              # an assessment limitation, never a PASS
    assert "could not be assessed" in out.comment and "organization-level custom role" in out.comment
    assert "not harmless" in out.comment and "visible" in out.comment


def test_unreadable_role_on_a_principal_lists_the_role_and_never_reads_as_none(scanner):
    detail = [{"role": ORG_ROLE, "scope": "organization",
               "text": scanner.describe_unread_role(ORG_ROLE, issue(scanner, permission="iam.roles.get"))}]
    r = res(scanner, "iam_principal", errors={"permissions": issue(scanner)}, member="group:secops@example.com",
            member_type="group", grants=[{"role": ORG_ROLE, "conditional": False, "condition": None}],
            permissions=set(), conditional_permissions=set(), unreadable_roles=[ORG_ROLE], unreadable_detail=detail)
    for cid in ("GCP-IAM-005", "GCP-IAM-006", "GCP-IAM-007"):
        out = scanner.CHECKS[cid].evaluate(r)
        assert out.status == "ERROR" and "could not be assessed" in out.comment
        assert "organization-level custom role" in out.comment and "cannot be ruled out" in out.comment
        assert "role assignment is visible" in out.comment


def test_unreadable_org_role_end_to_end_preserves_other_findings(run_scan):
    bindings = [fi.binding("roles/owner", "group:secops@example.com"),            # readable, escalation-capable
                fi.binding(ORG_ROLE, "group:secops@example.com"),                 # unreadable
                fi.binding(ORG_ROLE, "group:auditors@example.com")]               # only an unreadable role
    data = fi.iam_estate(bindings)
    sheets, _ = run_scan(data, "--projects", P, "--categories", "iam,iam_principals")
    principals = {r[2]: r for r in sheets["IAM Principals"][1:]}

    both = principals["group:secops@example.com"]
    assert both[7] == ORG_ROLE                                                    # listed as not assessed
    assert both[12] == "WARNING" and "rewrite the project IAM policy" in both[8]   # the readable role's findings survive

    only = principals["group:auditors@example.com"]
    assert only[12] == "ERROR" and only[8] == "UNKNOWN" and only[9] == "UNKNOWN"
    assert "organization-level custom role" in only[13] and "iam.roles.get" in only[13]

    binding = {(r[2], r[4]): r for r in sheets["IAM"][1:]}
    owner = binding[("group:secops@example.com", "roles/owner")]
    assert owner[8] == "FAIL"                                                     # unaffected by the unreadable role
    org = binding[("group:auditors@example.com", ORG_ROLE)]
    assert org[8] == "ERROR" and "not harmless" in org[9]
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "IAM")][2] == "PARTIAL" and "Permission denied" in summary[(P, "IAM")][11]


# ====================================================================== principal classification

@pytest.mark.parametrize("member,code,label", [
    ("user:alice@example.com", "human", "Human user"),
    ("group:ops@example.com", "group", "Google Group"),
    ("serviceAccount:app@proj-a.iam.gserviceaccount.com", "user_sa", "User-created service account"),
    ("serviceAccount:service-123@gcp-sa-pubsub.iam.gserviceaccount.com", "agent", "Google-managed service agent"),
    ("serviceAccount:123@cloudservices.gserviceaccount.com", "agent", "Google-managed service agent"),
    ("serviceAccount:123-compute@developer.gserviceaccount.com", "default_sa", "Default service account"),
    ("serviceAccount:my-proj@appspot.gserviceaccount.com", "default_sa", "Default service account"),
    ("user:me@gmail.com", "external", "External principal"),
    ("allUsers", "public", "Public principal"),
    ("allAuthenticatedUsers", "public", "Public principal"),
    ("deleted:user:old@example.com?uid=1", "other", "Other / unclassified (deleted principal)"),
    ("principalSet://iam.googleapis.com/x", "other", "Other / unclassified"),
    ("serviceAccount:someone@weird.example", "other", "Other / unclassified"),
])
def test_principal_classification(scanner, member, code, label):
    got = scanner.classify_principal(member, P)
    assert (got.code, got.label) == (code, label)


def test_domain_decides_whether_a_person_is_external(scanner, monkeypatch):
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("example.com",))
    assert scanner.classify_principal("user:a@example.com").code == "human"
    assert scanner.classify_principal("user:a@other.org").code == "external"
    assert scanner.classify_principal("group:g@other.org").code == "external"
    assert scanner.classify_principal("domain:other.org").code == "external"


def test_google_managed_agents_are_explained_and_ranked_lower_but_never_suppressed(scanner):
    perms = {"iam.serviceAccountKeys.create"}
    def principal(member):
        return res(scanner, "iam_principal", member=member, member_type="serviceAccount",
                   grants=[{"role": "roles/editor", "conditional": False, "condition": None}],
                   permissions=perms, conditional_permissions=set(), unreadable_roles=[])
    agent = scanner.CHECKS["GCP-IAM-005"].evaluate(principal("serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"))
    human = scanner.CHECKS["GCP-IAM-005"].evaluate(principal("user:alice@example.com"))
    assert agent.status == human.status == "WARNING"                              # reported in both cases
    assert human.severity is None                                                 # the check's own HIGH
    assert agent.severity == "MEDIUM"                                             # one step lower
    assert "Google-managed service agent" in agent.context and "not a human administrator" in agent.context
    assert "still real" in agent.context
    assert human.context == ""
    default = scanner.CHECKS["GCP-IAM-005"].evaluate(principal("serviceAccount:1-compute@developer.gserviceaccount.com"))
    assert default.severity is None and "default service account" in default.context   # explained, not lowered


def test_primitive_role_on_an_agent_is_a_lower_warning_with_context(scanner):
    def binding(member, **kw):
        return res(scanner, "iam_binding", member=member, role="roles/editor", has_condition=False, **kw)
    agent = scanner.CHECKS["GCP-IAM-002"].evaluate(binding("serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com"))
    assert agent.status == "WARNING" and agent.severity == "MEDIUM" and agent.confidence == "MEDIUM"
    assert "Google-managed service agent" in agent.comment
    user_sa = scanner.CHECKS["GCP-IAM-002"].evaluate(binding("serviceAccount:ci@proj-a.iam.gserviceaccount.com"))
    assert (user_sa.status, user_sa.comment) == ("FAIL", "Privileged role assigned")      # unchanged for everyone else
    person = scanner.CHECKS["GCP-IAM-002"].evaluate(binding("user:bob@example.com"))
    assert (person.status, person.comment) == ("FAIL", "Privileged role assigned")


# ====================================================================== firewall applicability

def fw_rule(tags=(), accounts=(), network="default", network_project="proj-a"):
    return {"network": network, "network_project": network_project, "target_tags": list(tags),
            "target_service_accounts": list(accounts)}


def vm_summary(tags=(), accounts=(), network=("proj-a", "default")):
    return {"network_refs": {network}, "tags": list(tags), "sa_emails": list(accounts)}


def test_rule_with_no_targets_applies_to_every_vm_in_its_network(scanner):
    assert scanner.rule_applies_to_vm(fw_rule(), vm_summary())
    assert scanner.rule_applies_to_vm(fw_rule(), vm_summary(tags=["web"]))
    assert not scanner.rule_applies_to_vm(fw_rule(), vm_summary(network=("proj-a", "other-net")))


def test_target_tags_must_match_the_vm_network_tags(scanner):
    assert scanner.rule_applies_to_vm(fw_rule(tags=["web"]), vm_summary(tags=["web", "prod"]))
    assert scanner.rule_applies_to_vm(fw_rule(tags=["db", "web"]), vm_summary(tags=["web"]))
    assert not scanner.rule_applies_to_vm(fw_rule(tags=["web"]), vm_summary(tags=["db"]))
    assert not scanner.rule_applies_to_vm(fw_rule(tags=["web"]), vm_summary())


def test_target_service_accounts_must_match_the_vm_attached_accounts(scanner):
    sa = "app@proj-a.iam.gserviceaccount.com"
    assert scanner.rule_applies_to_vm(fw_rule(accounts=[sa]), vm_summary(accounts=[sa]))
    assert not scanner.rule_applies_to_vm(fw_rule(accounts=[sa]), vm_summary(accounts=["other@proj-a.iam.gserviceaccount.com"]))
    assert not scanner.rule_applies_to_vm(fw_rule(accounts=[sa]), vm_summary(tags=["app"]))     # a tag is not an account


def test_a_rule_does_not_apply_across_projects_or_networks(scanner):
    assert not scanner.rule_applies_to_vm(fw_rule(network_project="host-proj"), vm_summary(network=("proj-a", "default")))
    assert scanner.rule_applies_to_vm(fw_rule(network_project="host-proj"), vm_summary(network=("host-proj", "default")))
    assert scanner.rule_applies_to_vm(fw_rule(network_project=None), vm_summary(network=(None, "default")))


def test_matching_end_to_end_by_tag_and_by_service_account(run_scan):
    sa = "app@proj-a.iam.gserviceaccount.com"
    data = net_estate(firewalls={P: [
        firewall("by-tag", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_tags=["bastion"]),
        firewall("by-sa", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_sas=[sa]),
        firewall("nobody", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_tags=["ghost"]),
        firewall("broad", allow=[("tcp", "22")], sources=["0.0.0.0/0"])]})
    from fixtures_net import sa as sa_list
    data["instances"] = {P: instances(
        vm("tagged", public_ip="34.0.0.1", tags=["bastion"]),
        vm("by-account", public_ip="34.0.0.2", service_accounts=sa_list(sa)),
        vm("unrelated"))}
    sheets, _ = run_scan(data, "--projects", P, "--categories", "firewall_rules")
    rows = {r[2]: r for r in sheets["Firewall Rules"][1:]}
    assert rows["by-tag"][12] == "1 VM(s), 1 running: tagged"
    assert rows["by-sa"][12] == "1 VM(s), 1 running: by-account"
    assert rows["nobody"][12] == "No matching VM" and rows["nobody"][16:18] == ["LOW", "WARNING"]
    assert rows["broad"][12].startswith("3 VM(s), 3 running")


def test_applicability_levels_set_status_and_severity(scanner):
    def vms(*items):
        return list(items)
    run_ext = {"name": "a", "zone": "z", "status": "RUNNING", "state": "running", "external": True}
    run_int = {**run_ext, "name": "b", "external": False}
    stopped = {**run_ext, "name": "c", "status": "TERMINATED", "state": "stopped"}
    ssh = [("tcp", "22")]
    expected = [
        (vms(run_ext), "FAIL", "HIGH", "MEDIUM"),           # applies to a running VM with an external IP
        (vms(run_int), "WARNING", "MEDIUM", "LOW"),          # applies, but not running with an external IP
        (vms(stopped), "WARNING", "MEDIUM", "LOW"),
        ([], "WARNING", "LOW", "LOW"),                       # applies to nothing
        (None, "WARNING", "MEDIUM", "LOW"),                  # inventory unreadable: insufficient evidence
    ]
    for matching, st, sev, conf in expected:
        out = status(scanner, "GCP-NET-002", rule(scanner, allow=ssh, vms=matching))
        assert (out.status, out.severity, out.confidence) == (st, sev, conf), matching
        assert "not verified" in out.comment or out.status == "FAIL" and "Effective reachability" in out.comment


def test_a_permissive_rule_that_matches_nothing_is_a_hardening_item_not_a_vulnerability(scanner):
    out = status(scanner, "GCP-NET-004", rule(scanner, allow=[("all",)], vms=[]))
    assert out.status == "WARNING" and out.kind == "Hardening recommendation" and out.severity == "MEDIUM"
    assert "exposes nothing today" in out.comment


# ====================================================================== port and protocol severity

@pytest.mark.parametrize("ports,cid,severity", [
    (("22",), "GCP-NET-002", "HIGH"),
    (("3389",), "GCP-NET-003", "HIGH"),
    (("5432",), "GCP-NET-005", "HIGH"),            # PostgreSQL
    (("3306",), "GCP-NET-005", "HIGH"),            # MySQL
    (("27017",), "GCP-NET-005", "HIGH"),           # MongoDB
    (("6379",), "GCP-NET-005", "HIGH"),            # Redis
    (("1883",), "GCP-NET-005", "MEDIUM"),          # MQTT: cleartext broker, one step below the data stores
    (("1883", "5432"), "GCP-NET-005", "HIGH"),     # the most serious port in the rule decides
])
def test_exposed_service_severity_for_a_running_externally_addressed_vm(scanner, ports, cid, severity):
    out = status(scanner, cid, rule(scanner, allow=[("tcp", *ports)]))
    assert out.status == "FAIL" and out.severity == severity


def test_all_protocol_and_all_port_rules_are_critical(scanner):
    for allow in ([("all",)], [("tcp",)], [("tcp", "0-65535")]):
        out = status(scanner, "GCP-NET-004", rule(scanner, allow=allow))
        assert out.status == "FAIL" and out.severity == "CRITICAL"


@pytest.mark.parametrize("ports", [("80",), ("443",), ("80", "443")])
def test_http_and_https_exposure_is_not_a_finding(scanner, ports):
    r = rule(scanner, allow=[("tcp", *ports)], logging=True)
    for cid in ("GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016"):
        assert status(scanner, cid, r).status == "PASS", cid


def test_custom_application_ports_are_reported_without_pretending_to_know_the_service(scanner):
    out = status(scanner, "GCP-NET-016", rule(scanner, allow=[("tcp", "8080", "9000-9100")]))
    assert out.status == "FAIL" and out.severity == "MEDIUM"
    assert "8080" in out.comment and "9000-9100" in out.comment and "service not identified" in out.comment
    wide = status(scanner, "GCP-NET-016", rule(scanner, allow=[("tcp", "30000-32000")]))
    assert wide.severity == "HIGH"                                                # >= 1000 ports is a broad opening
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("udp", "5060")])).status == "FAIL"
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("tcp", "8080")], vms=[])).severity == "LOW"
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("tcp", "8080")], sources=("10.0.0.0/8",))).status == "PASS"
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("icmp",)])).status == "PASS"
    # ports that other checks own are not reported twice
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("tcp", "22", "8080")])).status == "NOT_APPLICABLE"
    assert status(scanner, "GCP-NET-016", rule(scanner, allow=[("all",)])).status == "NOT_APPLICABLE"


@pytest.mark.parametrize("entries,expected", [
    ([{"protocol": "tcp", "ports": ["80", "443"]}], "web"),
    ([{"protocol": "tcp", "ports": ["8080"]}], "custom"),
    ([{"protocol": "tcp", "ports": ["22"]}], "admin"),
    ([{"protocol": "tcp", "ports": ["5432"]}], "admin"),
    ([{"protocol": "tcp", "ports": ["20-25"]}], "admin"),
    ([{"protocol": "all", "ports": []}], "all"),
    ([{"protocol": "icmp", "ports": []}], "none"),
    ([{"protocol": "tcp", "ports": ["443"]}, {"protocol": "tcp", "ports": ["8443"]}], "custom"),
])
def test_exposure_class(scanner, entries, expected):
    assert scanner.exposure_class(entries) == expected


# ====================================================================== VM operational state

@pytest.mark.parametrize("status_text,state", [
    ("RUNNING", "running"), ("TERMINATED", "stopped"), ("STOPPED", "stopped"), ("SUSPENDED", "stopped"),
    ("STOPPING", "other"), ("PROVISIONING", "other"), ("STAGING", "other"), ("REPAIRING", "other"),
    ("", "unknown"), (None, "unknown")])
def test_vm_state_class(scanner, status_text, state):
    assert scanner.vm_state_class(status_text) == state


def instance_res(scanner, state, status_text, **props):
    base = dict(state=state, status=status_text, can_ip_forward=True, public_ips=[], sa_emails=[], sa_scopes=[],
                md={"enable-oslogin": True}, project_md={})
    base.update(props)
    return res(scanner, "compute_instance", **base)


def test_state_changes_severity_and_context_but_never_hides_the_finding(scanner):
    check = scanner.CHECKS["GCP-COMPUTE-008"]                                     # MEDIUM, WARNING when enabled
    running = scanner.run_check(check, instance_res(scanner, "running", "RUNNING"))
    assert running.status == "WARNING" and running.severity is None and running.context == ""
    stopped = scanner.run_check(check, instance_res(scanner, "stopped", "TERMINATED"))
    assert stopped.status == "WARNING" and stopped.severity == "LOW"              # one step lower, still reported
    assert "TERMINATED" in stopped.context and "no workload is running or exposed" in stopped.context
    other = scanner.run_check(check, instance_res(scanner, "other", "STOPPING"))
    assert other.severity == "LOW" and "in transition (STOPPING)" in other.context
    unknown = scanner.run_check(check, instance_res(scanner, "unknown", ""))
    assert unknown.severity is None and "state was not reported" in unknown.context   # no guess in either direction


def test_state_context_applies_only_to_findings_on_instances(scanner):
    ok = scanner.run_check(scanner.CHECKS["GCP-COMPUTE-008"], instance_res(scanner, "stopped", "TERMINATED",
                                                                           can_ip_forward=False))
    assert ok.status == "PASS" and ok.context == ""
    disk = res(scanner, "compute_disk", state="READY", attached_to=[])
    assert scanner.run_check(scanner.CHECKS["GCP-COMPUTE-010"], disk).context == ""


def test_external_ip_exposure_is_confirmed_only_while_the_vm_runs(scanner):
    ssh = [{"name": "ssh", "allowed": [{"protocol": "tcp", "ports": ["22"]}], "source_ranges": ["0.0.0.0/0"]}]
    def check(state, status_text):
        r = instance_res(scanner, state, status_text, public_ips=["34.1.1.1"], internet_rules=ssh)
        return scanner.run_check(scanner.CHECKS["GCP-COMPUTE-001"], r)
    running, stopped, unknown = check("running", "RUNNING"), check("stopped", "TERMINATED"), check("unknown", "")
    assert (running.status, running.severity) == ("FAIL", "HIGH")
    assert stopped.status == "WARNING" and stopped.severity == "MEDIUM"           # HIGH lowered one step
    assert unknown.status == "WARNING"                                            # not confirmed without a known state
    assert "exposed to the internet" not in running.comment                       # no reachability claim, ever


def test_external_ip_exposure_depends_on_the_applicable_rules(scanner):
    def check(rules):
        r = instance_res(scanner, "running", "RUNNING", public_ips=["34.1.1.1"], internet_rules=rules)
        return scanner.run_check(scanner.CHECKS["GCP-COMPUTE-001"], r)
    def open_rule(*ports, proto="tcp"):
        return [{"name": "r", "allowed": [{"protocol": proto, "ports": list(ports)}], "source_ranges": ["0.0.0.0/0"]}]
    assert check(open_rule("22")).status == "FAIL"
    assert check(open_rule(proto="all")).status == "FAIL"
    custom = check(open_rule("8080"))
    assert custom.status == "WARNING" and custom.severity == "MEDIUM"
    web = check(open_rule("80", "443"))
    assert web.status == "WARNING" and web.severity == "INFORMATIONAL" and web.kind == "Informational observation"
    assert "expected for a web server" in web.comment
    none = check([])
    assert none.severity == "INFORMATIONAL" and "not reachable by the rules evaluated" in none.comment
    unknown = check(None)
    assert unknown.severity == "MEDIUM" and unknown.confidence == "LOW" and "could not be read" in unknown.comment


def test_default_service_account_scopes(scanner):
    check = scanner.CHECKS["GCP-COMPUTE-003"].evaluate
    default = ["123456-compute@developer.gserviceaccount.com"]
    full, broad = ["https://www.googleapis.com/auth/cloud-platform"], ["https://www.googleapis.com/auth/devstorage.read_write"]
    narrow = ["https://www.googleapis.com/auth/logging.write"]
    assert check(res(scanner, "compute_instance", sa_emails=default, sa_scopes=full)).status == "FAIL"
    out = check(res(scanner, "compute_instance", sa_emails=default, sa_scopes=broad))
    assert out.status == "WARNING" and out.severity == "MEDIUM" and "devstorage.read_write" in out.comment
    assert check(res(scanner, "compute_instance", sa_emails=default, sa_scopes=narrow)).status == "PASS"
    assert check(res(scanner, "compute_instance", sa_emails=["app@p.iam.gserviceaccount.com"], sa_scopes=full)
                 ).status == "PASS"                                               # dedicated account: the recommended pattern


# ====================================================================== finding classification

def test_finding_type_follows_status_unless_overridden(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    ft = scanner.finding_type
    assert ft(C["GCP-IAM-001"], R("FAIL")) == "Confirmed misconfiguration"
    assert ft(C["GCP-IAM-005"], R("WARNING")) == "Potential risk"
    assert ft(C["GCP-STORAGE-005"], R("WARNING")) == "Hardening recommendation"
    assert ft(C["GCP-NET-010"], R("WARNING")) == "Informational observation"
    for s in ("ERROR", "SKIPPED", "UNKNOWN"):
        assert ft(C["GCP-IAM-005"], R(s)) == "Assessment limitation"
    assert ft(C["GCP-IAM-005"], R("PASS")) == "" and ft(C["GCP-IAM-005"], R("NOT_APPLICABLE")) == ""
    assert ft(C["GCP-IAM-005"], R("WARNING", kind="Hardening recommendation")) == "Hardening recommendation"


def test_every_check_has_a_documented_type_and_hardening_items_are_low_severity_findings(scanner):
    types = {c.warning_kind for c in scanner.CHECKS.values()}
    assert types <= set(scanner.FindingType.ALL) and "Hardening recommendation" in types
    assert {cid for cid, c in scanner.CHECKS.items() if c.group_by} == {
        "GCP-NET-013", "GCP-NET-014", "GCP-GKE-007", "GCP-GKE-008", "GCP-GKE-010", "GCP-GKE-011", "GCP-GKE-013"}


def test_context_severity_overrides_the_check_severity_and_confidence_travels_to_the_finding(scanner):
    check = scanner.CHECKS["GCP-NET-002"]
    result = scanner.CheckResult("WARNING", "x", severity="LOW", confidence="LOW")
    r = res(scanner, "firewall_rule")
    finding = scanner.build_finding(check, result, r)
    assert finding.severity == "LOW" and finding.confidence == "LOW" and check.severity == "HIGH"
    assert finding.finding_type == "Potential risk" and finding.docs_url == check.docs
    gap = scanner.build_finding(check, scanner.CheckResult("ERROR", "denied"), r)
    assert gap.severity == "INFORMATIONAL" and gap.finding_type == "Assessment limitation"


def test_summarize_uses_the_context_adjusted_severity(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    lowered = [(C["GCP-NET-002"], R("WARNING", "w", severity="LOW"))]
    assert scanner.summarize(lowered)[:2] == ("LOW", "WARNING")
    a, b = (C["GCP-NET-002"], R("FAIL", "ssh", severity="MEDIUM")), (C["GCP-NET-003"], R("FAIL", "rdp"))
    assert scanner.summarize([a, b]) == ("HIGH", "FAIL", "rdp")                   # the higher effective severity wins
    with_context = [(C["GCP-NET-002"], R("WARNING", "w", context="because"))]
    assert scanner.summarize(with_context)[2] == "w (Context: because)"


def test_lower_severity_never_goes_below_the_floor_or_raises(scanner):
    assert scanner.lower_severity("CRITICAL", 2) == "MEDIUM"
    assert scanner.lower_severity("HIGH", 1) == "MEDIUM"
    assert scanner.lower_severity("LOW", 3) == "LOW" and scanner.lower_severity("INFORMATIONAL", 1) == "INFORMATIONAL"
    assert scanner.lower_severity("MEDIUM", 5, floor="INFORMATIONAL") == "INFORMATIONAL"


# ====================================================================== routes: every next-hop kind

def test_default_route_overrides_are_reported_for_every_kind_of_next_hop(run_scan):
    from fixtures_net import network, route
    gateway = "projects/proj-a/global/gateways/default-internet-gateway"
    routes = [
        route("normal", "0.0.0.0/0", "prod", gateway=gateway),                                  # the default: not reported
        route("via-peer", "0.0.0.0/0", "prod", peering="peer-a"),
        route("via-ip", "::/0", "prod", ip="10.1.1.1"),
        route("via-vm", "0.0.0.0/0", "prod", instance="projects/proj-a/zones/z/instances/fw-vm"),
        route("internal-only", "10.0.0.0/8", "prod", ip="10.2.2.2"),                            # not an internet route
        route("other-net", "0.0.0.0/0", "other", ip="10.3.3.3")]                                # a different network
    data = net_estate(networks={P: [network("prod")]}, routes={P: routes})
    sheets, _ = run_scan(data, "--projects", P, "--categories", "vpc")
    row = {r[2]: r for r in sheets["VPC Networking"][1:]}["prod"]
    assert row[10] == "WARNING"
    for expected in ("via-peer -> peer-a", "via-ip -> 10.1.1.1", "via-vm -> fw-vm"):
        assert expected in row[11], expected
    assert "normal" not in row[11] and "internal-only" not in row[11] and "other-net" not in row[11]
