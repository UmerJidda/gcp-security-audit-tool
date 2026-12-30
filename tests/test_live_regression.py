"""Regression tests built from the sanitized live-scan estate (regression_estate.py).

Each test names a situation the first live run got wrong or left ambiguous and pins what the scanner must say now.
The estate is invented from scratch (see its docstring); nothing here reads a real project or credential."""
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from openpyxl import load_workbook

import fakes
import regression_estate as est

P = est.P
NOW = datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc)
TESTS = Path(__file__).parent


@pytest.fixture(scope="module")
def scanned():
    module = fakes.load_current()
    module._sleep = lambda s: None
    module._utcnow = lambda: NOW
    fakes.patch_module(module, est.regression_estate())
    scan = module.scan_project_detailed(P, object())
    report = module.build_report([scan], [{"id": P, "name": "Sanitized estate", "number": ""}], [P], NOW, NOW)
    return module, scan, report


def rows(report, check=None, scope=None):
    out = [r for r in report.register if (check is None or r["id"] == check)
           and (scope is None or r["scope"].endswith(scope))]
    return out


def one(report, check, scope):
    found = rows(report, check, scope)
    assert len(found) == 1, (check, scope, [r["scope"] for r in report.register if r["id"] == check])
    return found[0]


# ====================================================================== firewall target matching

@pytest.mark.parametrize("rule,check,status,fragments", [
    ("fw-ssh-any-target", "GCP-NET-002", "FAIL", ["applies to all instances", "2 running, 2 of them with an external IP"]),
    ("fw-ssh-by-sa", "GCP-NET-002", "FAIL", [f"targets {est.WORKER_SA}", "1 VM(s) match", "vm-job-01"]),
    ("fw-rdp-win-tag", "GCP-NET-003", "WARNING", ["the rule targets win", "none is both running and has an external IP", "vm-win-01"]),
    ("fw-db-tag", "GCP-NET-005", "WARNING", ["PostgreSQL (5432)", "the rule targets db", "none is both running"]),
    ("fw-ssh-no-match", "GCP-NET-002", "WARNING", ["no VM currently matches", "the rule targets ghost", "exposes nothing today"]),
])
def test_firewall_rule_is_judged_by_the_vms_it_actually_applies_to(scanned, rule, check, status, fragments):
    row = one(scanned[2], check, rule)
    assert row["status"] == status
    for fragment in fragments:
        assert fragment in row["detail"], fragment
    assert "Effective reachability" in row["detail"] or "reachab" in row["detail"].lower()      # limits are disclosed


def test_a_rule_that_matches_nothing_is_visible_but_lowered(scanned):
    nothing = one(scanned[2], "GCP-NET-002", "fw-ssh-no-match")
    applies = one(scanned[2], "GCP-NET-002", "fw-ssh-any-target")
    assert (nothing["severity"], nothing["type"]) == ("LOW", "Hardening recommendation")
    assert (applies["severity"], applies["type"]) == ("HIGH", "Confirmed misconfiguration")


def test_http_and_https_alone_are_not_reported_as_exposed_ports(scanned):
    flagged = {r["id"] for r in scanned[2].register if r["scope"].endswith("fw-web")}
    assert not flagged & {"GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016"}


# ====================================================================== VM operational state

def test_a_terminated_vm_is_not_presented_like_a_running_one(scanned):
    report = scanned[2]
    running = one(report, "GCP-COMPUTE-001", "vm-web-01")
    stopped = one(report, "GCP-COMPUTE-001", "vm-win-01")
    assert (running["status"], running["severity"]) == ("FAIL", "HIGH")
    assert (stopped["status"], stopped["severity"], stopped["type"]) == ("WARNING", "MEDIUM", "Potential risk")
    assert scanned[0].priority_score(running) > 2 * scanned[0].priority_score(stopped)


def test_a_vm_without_an_external_ip_is_not_an_exposure_finding(scanned):
    assert rows(scanned[2], "GCP-COMPUTE-001", "vm-db-01") == []


# ====================================================================== Cloud Run: ingress is not authentication

@pytest.mark.parametrize("service,status,kind,severity,confidence,fragment", [
    ("svc-public", "FAIL", "Confirmed misconfiguration", "HIGH", "HIGH", "allUsers can invoke the service"),
    ("svc-conditional", "WARNING", "Potential risk", "MEDIUM", "MEDIUM", "conditional binding 'temporary-access'"),
    ("svc-unreadable", "WARNING", "Potential risk", "MEDIUM", "LOW", "could not be assessed"),
    ("svc-private", "WARNING", "Informational observation", "LOW", "MEDIUM", "No public invoker access was found"),
])
def test_cloud_run_ingress_all_is_classified_by_the_invoker_policy(scanned, service, status, kind, severity, confidence, fragment):
    row = one(scanned[2], "GCP-RUN-001", service)
    assert (row["status"], row["type"], row["severity"], row["confidence"]) == (status, kind, severity, confidence)
    assert fragment in row["detail"]


def test_restricted_ingress_has_no_cloud_run_finding(scanned):
    assert rows(scanned[2], "GCP-RUN-001", "svc-internal") == []


def test_an_unreadable_invoker_policy_marks_cloud_run_partial_with_the_cause(scanned):
    run = scanned[1].runs["cloud_run"]
    assert run.outcome == "PARTIAL" and "Permission denied" in run.causes
    assert "run.services.getIamPolicy" in run.detail


# ====================================================================== IAM: conditions, agents, unreadable org role

def test_a_conditional_privileged_binding_is_potential_and_keeps_its_condition(scanned):
    conditional = one(scanned[2], "GCP-IAM-002", "roles/owner|user:temp@example.com")
    plain = one(scanned[2], "GCP-IAM-002", "roles/owner|user:alice@example.com")
    assert (conditional["status"], conditional["confidence"]) == ("WARNING", "MEDIUM")
    assert "conditional binding 'temporary-access'" in conditional["detail"] and "condition not evaluated" in conditional["detail"]
    assert (plain["status"], plain["severity"]) == ("FAIL", "HIGH")


def test_google_managed_agents_are_reported_one_step_lower_never_hidden(scanned):
    s, report = scanned[0], scanned[2]
    agent = one(report, "GCP-IAM-002", f"roles/editor|serviceAccount:{est.AGENT}")
    human = one(report, "GCP-IAM-002", "roles/owner|user:alice@example.com")
    assert agent["status"] == "WARNING" and "Google-managed service agent" in agent["detail"]
    assert s.Severity.RANK[agent["severity"]] == s.Severity.RANK[human["severity"]] - 1
    assert agent["type"] == "Potential risk"


def test_principal_classes_separate_agents_defaults_and_people(scanned):
    s = scanned[0]
    classes = {m: s.classify_principal(m, P).code for m in (
        f"serviceAccount:{est.AGENT}", f"serviceAccount:{est.DEFAULT_SA}", f"serviceAccount:{est.WORKER_SA}",
        "user:alice@example.com", "group:ops@example.com", "allUsers")}
    assert classes[f"serviceAccount:{est.AGENT}"] == "agent" and classes[f"serviceAccount:{est.DEFAULT_SA}"] == "default_sa"
    assert classes[f"serviceAccount:{est.WORKER_SA}"] == "user_sa" and classes["user:alice@example.com"] == "human"
    assert "not a human administrator" in s.classify_principal(f"serviceAccount:{est.AGENT}", P).note


def test_an_unreadable_organization_role_is_a_limitation_and_other_findings_survive(scanned):
    report = scanned[2]
    limits = [r for r in report.register if r["type"] == "Assessment limitation" and est.ORG_ROLE in r["detail"]]
    assert limits and all("organization-level custom role" in r["detail"] and "Permission denied" in r["detail"] for r in limits)
    assert one(report, "GCP-IAM-002", "roles/owner|user:alice@example.com")["status"] == "FAIL"
    assert not any(r["status"] in ("PASS",) for r in limits)


# ====================================================================== storage: configuration vs confirmed exposure

def test_a_public_bucket_without_prevention_is_a_confirmed_critical_finding(scanned):
    row = one(scanned[2], "GCP-STORAGE-001", "bkt-public-open")
    assert (row["status"], row["severity"], row["type"]) == ("FAIL", "CRITICAL", "Confirmed misconfiguration")


def test_a_public_binding_blocked_by_prevention_is_hardening_not_a_confirmed_exposure(scanned):
    row = one(scanned[2], "GCP-STORAGE-001", "bkt-public-blocked")
    assert (row["status"], row["type"], row["severity"]) == ("WARNING", "Hardening recommendation", "MEDIUM")
    assert "public access prevention is enforced" in row["detail"]


def test_missing_uniform_access_and_prevention_are_low_hardening_notes(scanned):
    legacy = one(scanned[2], "GCP-STORAGE-004", "bkt-legacy-acl")
    assert (legacy["status"], legacy["severity"], legacy["type"]) == ("WARNING", "LOW", "Hardening recommendation")
    assert "does not make data public" in legacy["detail"]
    assert one(scanned[2], "GCP-STORAGE-003", "bkt-public-open")["type"] == "Hardening recommendation"


def test_a_clean_bucket_has_no_findings(scanned):
    assert not [r for r in scanned[2].register if "bkt-plain" in r["resources"]]


# ====================================================================== subnets: one finding per VPC

def test_subnet_findings_are_grouped_by_vpc_and_keep_names_and_regions(scanned):
    report = scanned[2]
    default = one(report, "GCP-NET-013", "VPC default (Default VPC)")
    assert default["count"] == 4 and "4 of 4 subnet(s) in VPC default" in default["detail"]
    for region in est.REGIONS:
        assert f"default-{region} ({region})" in default["resources"]
    custom = one(report, "GCP-NET-013", "VPC prod (Custom VPC)")
    assert custom["count"] == 1 and "app-subnet (us-central1)" in custom["resources"]


def test_default_and_custom_vpcs_are_both_reported_and_not_suppressed(scanned):
    report = scanned[2]
    assert one(report, "GCP-NET-008", "default")["type"] == "Hardening recommendation"      # default VPC exists
    assert len(rows(report, "GCP-NET-013")) == 2


def test_grouping_does_not_lose_any_subnet_from_the_technical_sheet(scanned):
    assert len(scanned[1].runs["subnets"].resources) == 5


# ====================================================================== executive observations and counts

def test_executive_observations_lead_with_confirmed_exposure(scanned):
    top = scanned[2].observations["priorities"]
    assert [o["key"] for o in top[:3]] == ["public-buckets", "GCP-RUN-001", "internet-exposure"]
    assert top[0]["tag"] == "Confirmed" and top[0]["severity"] == "CRITICAL"
    scores = [o["score"] for o in top]
    assert scores == sorted(scores, reverse=True)


def test_cloud_run_is_described_once_with_each_outcome_counted(scanned):
    run = next(o for o in scanned[2].observations["priorities"] if o["key"] == "GCP-RUN-001")
    assert run["affected"] == 4 and "1 confirmed, 2 potential, 1 informational" in run["body"]
    assert run["partial"] and "incomplete" in run["body"]


def test_counts_reconcile_for_the_sanitized_estate(scanned):
    m = scanned[2].metrics
    assert m["resource_assessments"] == m["resources"] + m["policy_entries"] + m["duplicate_resources"]
    assert m["flagged_results"] == m["findings_total"] + m["findings_merged"] + m["duplicate_findings"] + m["flagged_other"]
    assert m["findings_merged"] == 3 and m["flagged_other"] == 0       # four default-VPC subnets became one row


# ====================================================================== the fixtures themselves are sanitized

FIXTURE_FILES = ["regression_estate.py", "sample_estate.py", "fixtures.py", "fixtures_iam.py", "fixtures_net.py",
                 "fixtures_i1.py"]
ALLOWED_PROJECTS = {"proj-a", "proj-b", "proj-gone", "other-proj", "shared-svc", "p"}
ALLOWED_EMAIL_DOMAINS = ("example.com", "gmail.com", "iam.gserviceaccount.com", "developer.gserviceaccount.com",
                         "gcp-sa-pubsub.iam.gserviceaccount.com", "gcp-sa-x.iam.gserviceaccount.com",
                         "appspot.gserviceaccount.com", "other.org")
EMAIL = re.compile(r"[A-Za-z0-9._+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
SECRET = re.compile(r"-----BEGIN|ya29\.|AIza[0-9A-Za-z_\-]{10,}|private_key|client_secret|\"type\": \"service_account\"")
LONG_NUMBER = re.compile(r"(?<![\w.])\d{9,}(?![\w.])")


def _audit_text(text, where):
    problems = []
    for domain in EMAIL.findall(text):
        if not domain.endswith(ALLOWED_EMAIL_DOMAINS):
            problems.append(f"{where}: unexpected e-mail domain {domain}")
    if SECRET.search(text):
        problems.append(f"{where}: credential-looking text")
    if re.search(r"\bccd\b", text, re.I):
        problems.append(f"{where}: the scanned organization's name")
    for number in LONG_NUMBER.findall(text):
        if number not in (est.NUMBER, "1000000000"):
            problems.append(f"{where}: unexpected long number {number}")
    for project in re.findall(r"projects/([a-z][a-z0-9-]+)", text):
        if project not in ALLOWED_PROJECTS:
            problems.append(f"{where}: unexpected project id {project}")
    return problems


@pytest.mark.parametrize("name", FIXTURE_FILES)
def test_fixture_modules_contain_no_real_identity_or_credentials(name):
    assert _audit_text((TESTS / name).read_text(encoding="utf-8"), name) == []


def test_the_generated_workbook_contains_no_real_identity_or_credentials(scanned, tmp_path):
    module = fakes.load_current()
    module._sleep = lambda s: None
    out = tmp_path / "regression.xlsx"
    fakes.run_main(module, est.regression_estate(), out, argv_extra=["--projects", P])
    wb = load_workbook(out)
    problems = []
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                for text in (cell.value, cell.hyperlink.target if cell.hyperlink else None):
                    if isinstance(text, str):
                        problems += _audit_text(text, f"{ws.title}!{cell.coordinate}")
    wb.close()
    assert problems == []


def test_the_sanitization_scan_catches_what_it_should():
    leaks = ("bob.smith@realcorp.co", "-----BEGIN PRIVATE KEY-----", "ya29.a0AbCdEf", "ccd-prod", "projects/real-proj-1/roles/x",
             "service account 998877665544", "AIzaSyA1234567890abcdefghij")
    for leak in leaks:
        assert _audit_text(f"value {leak} here", "probe"), leak
    assert _audit_text("alice@example.com projects/proj-a/roles/x 123456789012", "probe") == []
