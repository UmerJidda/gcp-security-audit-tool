"""Counting rules and executive observation priority.

The scans here are built by hand from the scanner's own model classes, so each test states exactly which resources,
check results and findings exist and what the totals must be. Nothing touches the network."""
import random
from datetime import datetime, timezone
from dataclasses import asdict

import pytest

NOW = datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc)
P = "proj-a"


# ------------------------------------------------------------------ builders

def resource(s, rtype, name, project=P, location=None):
    return s.CloudResource(id=f"gcp://{project}/{rtype}/{name}", type=rtype, name=name, project=project,
                           location=location, source="test")


def finding(s, cid, name, *, status="FAIL", severity="HIGH", kind=None, confidence="HIGH", comment=None,
            rtype=None, location="", evidence=(("attr", "v"),), project=P, group_key=""):
    check = s.CHECKS[cid]
    rtype = rtype or check.resource_types[0]
    return s.Finding(
        id=cid, title=check.name, category=check.category, severity=severity, status=status,
        why_it_matters=check.why_it_matters, affected_resources=[f"gcp://{project}/{rtype}/{name}"],
        evidence=[asdict(s.Evidence("test", name, a, v, "t")) for a, v in evidence],
        recommendation=check.remediation, confidence=confidence, project=project,
        comment=comment or f"{cid} on {name}", location=location, resource_name=name, resource_type=rtype,
        finding_type=kind or {"FAIL": s.FindingType.CONFIRMED, "WARNING": s.FindingType.POTENTIAL}[status],
        group_key=group_key)


def run(s, key, resources=(), findings=(), counts=None, outcome="COMPLETE"):
    flagged = {}
    for f in findings:
        flagged[f.status] = flagged.get(f.status, 0) + 1
    return s.ServiceRun(key, resources=list(resources), findings=list(findings), outcome=outcome,
                        counts=counts if counts is not None else flagged)


def report(s, *runs_by_project):
    scans = []
    for project, runs in runs_by_project:
        scan = s.ProjectScan(project)
        scan.runs = {r.key: r for r in runs}
        for key in s.SERVICES:
            scan.runs.setdefault(key, s.ServiceRun(key))
        scans.append(scan)
    return s.build_report(scans, [], [p for p, _ in runs_by_project], NOW, NOW)


# ================================================================== resource counts

def test_a_resource_listed_by_two_collectors_is_inventoried_once(scanner):
    vm = resource(scanner, "compute_instance", "vm-1", location="us-central1-a")
    again = resource(scanner, "compute_instance", "vm-1", location="us-central1-a")
    rep = report(scanner, (P, [run(scanner, "compute", [vm]), run(scanner, "disks", [again])]))
    m = rep.metrics
    assert m["resources"] == 1 and m["resource_assessments"] == 2 and m["duplicate_resources"] == 1
    rows = {r[1]: r for r in scanner.summary_rows(rep.scans, [P])}
    assert rows["Compute Engine"][3] == rows["Disks"][3] == 1            # each service still shows what it holds


def test_same_name_in_different_locations_is_two_resources(scanner):
    a = resource(scanner, "compute_instance", "vm-1", location="us-central1-a")
    b = resource(scanner, "compute_instance", "vm-1", location="europe-west1-b")
    assert report(scanner, (P, [run(scanner, "compute", [a, b])])).metrics["resources"] == 2


def test_the_same_name_in_two_projects_is_two_resources(scanner):
    rep = report(scanner, (P, [run(scanner, "storage", [resource(scanner, "storage_bucket", "data")])]),
                 ("proj-b", [run(scanner, "storage", [resource(scanner, "storage_bucket", "data", "proj-b")])]))
    assert rep.metrics["resources"] == 2


def test_policy_entries_are_assessed_but_not_inventoried(scanner):
    entries = [resource(scanner, "iam_binding", "roles/viewer|user:a@example.com"),
               resource(scanner, "iam_principal", "user:a@example.com"),
               resource(scanner, "logging_api", "logging")]
    vm = resource(scanner, "compute_instance", "vm-1")
    m = report(scanner, (P, [run(scanner, "iam", entries), run(scanner, "compute", [vm])])).metrics
    assert (m["resources"], m["resource_assessments"], m["policy_entries"]) == (1, 4, 3)


def test_service_level_totals_can_exceed_unique_totals_and_the_gap_is_explained(scanner):
    vm = resource(scanner, "compute_instance", "vm-1")
    entries = [resource(scanner, "iam_binding", f"r|m{i}") for i in range(3)]
    rep = report(scanner, (P, [run(scanner, "compute", [vm]), run(scanner, "disks", [vm]), run(scanner, "iam", entries)]))
    rows = scanner.summary_rows(rep.scans, [P])
    assert sum(r[3] for r in rows) == 2 and sum(r[4] for r in rows) == 5        # service-level sums
    m = rep.metrics
    assert m["resources"] == 1                                                    # unique
    assert m["resource_assessments"] == m["resources"] + m["policy_entries"] + m["duplicate_resources"]
    line = scanner.reconciliation_lines(m)[0]
    assert "5 resource assessments = 1 unique resources + 3 policy and status entries" in line
    assert "1 resources listed by more than one service" in line


# ================================================================== finding counts

def test_multiple_checks_on_one_resource_are_separate_findings_but_one_affected_resource(scanner):
    fs = [finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL"),
          finding(scanner, "GCP-STORAGE-003", "b1", status="WARNING", severity="LOW", kind="Hardening recommendation"),
          finding(scanner, "GCP-STORAGE-005", "b1", status="WARNING", severity="LOW", kind="Hardening recommendation")]
    m = report(scanner, (P, [run(scanner, "storage", [resource(scanner, "storage_bucket", "b1")], fs)])).metrics
    assert m["findings_total"] == 3 and m["affected_resources"] == 1


def test_one_check_on_many_resources_is_many_findings(scanner):
    fs = [finding(scanner, "GCP-STORAGE-001", f"b{i}", severity="CRITICAL") for i in range(4)]
    rep = report(scanner, (P, [run(scanner, "storage", [], fs)]))
    assert rep.metrics["findings_total"] == 4 and rep.metrics["affected_resources"] == 4


def test_the_same_finding_reported_through_two_services_is_counted_once(scanner):
    f1 = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    f2 = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    rep = report(scanner, (P, [run(scanner, "storage", [], [f1]), run(scanner, "disks", [], [f2])]))
    m = rep.metrics
    assert m["findings_total"] == 1 and m["duplicate_findings"] == 1 and m["flagged_results"] == 2
    assert [r["labels"] for r in rep.register] == [["b1"]]                         # not listed twice
    assert m["flagged_results"] == m["findings_total"] + m["findings_merged"] + m["duplicate_findings"]


@pytest.mark.parametrize("change", [
    dict(evidence=(("attr", "other"),)), dict(comment="a different explanation"), dict(severity="MEDIUM"),
    dict(confidence="LOW"), dict(status="WARNING"), dict(location="us-east1")])
def test_findings_that_differ_in_evidence_or_outcome_are_never_merged(scanner, change):
    base = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    other = finding(scanner, "GCP-STORAGE-001", "b1", **{"severity": "CRITICAL", **change})
    rep = report(scanner, (P, [run(scanner, "storage", [], [base]), run(scanner, "disks", [], [other])]))
    assert rep.metrics["findings_total"] == 2 and rep.metrics["duplicate_findings"] == 0


def test_set_valued_evidence_has_a_stable_identity(scanner):
    a = finding(scanner, "GCP-STORAGE-001", "b1", evidence=(("members", {"x", "y", "z"}),))
    b = finding(scanner, "GCP-STORAGE-001", "b1", evidence=(("members", {"z", "y", "x"}),))
    assert scanner.finding_identity(P, a) == scanner.finding_identity(P, b)


def test_findings_in_a_group_become_one_row_and_the_merge_is_counted(scanner):
    fs = [finding(scanner, "GCP-NET-013", f"sn{i}", status="FAIL", severity="MEDIUM", rtype="vpc_subnet",
                  location=f"r{i}", group_key="default") for i in range(5)]
    rep = report(scanner, (P, [run(scanner, "subnets", [], fs)]))
    m = rep.metrics
    assert m["findings_total"] == 1 and m["findings_merged"] == 4 and m["flagged_results"] == 5
    assert rep.register[0]["count"] == 5 and "sn0" in rep.register[0]["resources"] and "(r4)" in rep.register[0]["resources"]
    assert m["affected_resources"] == 5                                        # every subnet is still an affected resource


def test_groups_are_not_merged_across_projects(scanner):
    mk = lambda p: [finding(scanner, "GCP-NET-013", f"sn{i}", severity="MEDIUM", rtype="vpc_subnet", group_key="default",
                            project=p) for i in range(2)]
    rep = report(scanner, (P, [run(scanner, "subnets", [], mk(P))]), ("proj-b", [run(scanner, "subnets", [], mk("proj-b"))]))
    assert rep.metrics["findings_total"] == 2


def test_assessment_limitations_are_not_findings(scanner):
    lim = finding(scanner, "GCP-IAM-005", "p1", status="ERROR", kind=scanner.FindingType.LIMITATION, severity="INFORMATIONAL")
    real = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    m = report(scanner, (P, [run(scanner, "iam_principals", [], [lim]), run(scanner, "storage", [], [real])])).metrics
    assert m["findings_total"] == 1 and m["affected_resources"] == 1


# ================================================================== partial scans and failed collections

def test_partial_and_failed_services_are_counted_and_the_totals_still_reconcile(scanner):
    good = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    rep = report(scanner, (P, [
        run(scanner, "storage", [resource(scanner, "storage_bucket", "b1")], [good]),
        run(scanner, "compute", [], [], counts={}, outcome="ERROR"),
        run(scanner, "iam", [resource(scanner, "iam_binding", "r|m")], [], counts={"ERROR": 1}, outcome="PARTIAL")]))
    m = rep.metrics
    assert m["services_partial_or_failed"] == 2 and not m["complete"]
    assert m["flagged_results"] == m["findings_total"] + m["findings_merged"] + m["duplicate_findings"] + m["flagged_other"]
    assert scanner.reconciliation_lines(m)[-1] == "This scan is incomplete, so every count covers only what could be read."


def test_a_complete_scan_does_not_carry_the_incomplete_note(scanner):
    rep = report(scanner, (P, [run(scanner, "storage", [resource(scanner, "storage_bucket", "b1")])]))
    assert not any("incomplete" in line for line in scanner.reconciliation_lines(rep.metrics))


def test_failed_collection_contributes_no_resources_and_no_findings(scanner):
    rep = report(scanner, (P, [run(scanner, "compute", [], [], counts={}, outcome="ERROR")]))
    assert rep.metrics["resources"] == rep.metrics["findings_total"] == rep.metrics["flagged_results"] == 0


def test_the_arithmetic_holds_on_a_full_scan_of_the_sample_estate(scanner):
    import fakes
    import sample_estate
    fakes.patch_module(scanner, sample_estate.sample_estate())
    scan = scanner.scan_project_detailed(P, object())
    m = scanner.build_report([scan], [], [P], NOW, NOW).metrics
    assert m["resource_assessments"] == m["resources"] + m["policy_entries"] + m["duplicate_resources"]
    assert m["flagged_results"] == m["findings_total"] + m["findings_merged"] + m["duplicate_findings"] + m["flagged_other"]
    assert m["flagged_other"] == 0 and m["findings_merged"] > 0


def test_every_defined_count_is_a_reported_metric(scanner):
    rep = report(scanner, (P, [run(scanner, "storage", [resource(scanner, "storage_bucket", "b1")])]))
    for key, term, meaning in scanner.COUNT_DEFINITIONS:
        assert key in rep.metrics and term and meaning.endswith("."), key


# ================================================================== priority

def obs(rep):
    return rep.observations["priorities"]


def test_confirmed_public_data_exposure_outranks_a_storage_hardening_recommendation(scanner):
    fs = [finding(scanner, "GCP-STORAGE-005", "b1", status="WARNING", severity="MEDIUM", kind="Hardening recommendation"),
          finding(scanner, "GCP-STORAGE-001", "b2", severity="CRITICAL")]
    top = obs(report(scanner, (P, [run(scanner, "storage", [], fs)])))
    assert [o["key"] for o in top] == ["public-buckets", "storage-hardening"]
    assert top[0]["tag"] == "Confirmed" and top[1]["tag"] == "Hardening recommendation"


def test_confirmed_internet_exposed_admin_access_outranks_an_informational_observation(scanner):
    fs = [finding(scanner, "GCP-NET-010", "peer", status="WARNING", severity="LOW", kind="Informational observation",
                  rtype="vpc_network"),
          finding(scanner, "GCP-NET-002", "fw-ssh", severity="HIGH", confidence="MEDIUM")]
    top = obs(report(scanner, (P, [run(scanner, "firewall_rules", [], [fs[1]]), run(scanner, "vpc", [], [fs[0]])])))
    assert top[0]["key"] == "internet-exposure" and top[-1]["tag"] == "Observation"


def test_a_potential_high_does_not_outrank_a_confirmed_medium_on_static_severity(scanner):
    fs = [finding(scanner, "GCP-IAM-007", "p1", status="WARNING", severity="HIGH", confidence="MEDIUM"),
          finding(scanner, "GCP-NET-013", "sn1", severity="MEDIUM", rtype="vpc_subnet", group_key="default")]
    top = obs(report(scanner, (P, [run(scanner, "iam_principals", [], [fs[0]]), run(scanner, "subnets", [], [fs[1]])])))
    assert [o["tag"] for o in top] == ["Confirmed", "Potential"]
    assert top[0]["severity"] == "MEDIUM" and top[1]["severity"] == "HIGH"


def test_a_potential_finding_never_outranks_a_confirmed_critical(scanner):
    fs = [finding(scanner, "GCP-IAM-007", "p1", status="WARNING", severity="CRITICAL", confidence="HIGH"),
          finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")]
    top = obs(report(scanner, (P, [run(scanner, "iam_principals", [], [fs[0]]), run(scanner, "storage", [], [fs[1]])])))
    assert top[0]["key"] == "public-buckets"


def test_a_stopped_vm_does_not_rank_like_a_running_vm(scanner):
    running = finding(scanner, "GCP-NET-002", "fw-run", severity="HIGH", confidence="MEDIUM")
    stopped = finding(scanner, "GCP-NET-003", "fw-stopped", status="WARNING", severity="MEDIUM", confidence="LOW",
                      kind="Potential risk")
    r1 = report(scanner, (P, [run(scanner, "firewall_rules", [], [running])])).register[0]
    r2 = report(scanner, (P, [run(scanner, "firewall_rules", [], [stopped])])).register[0]
    assert scanner.priority_score(r1) > 4 * scanner.priority_score(r2)


def test_confidence_lowers_the_score_and_low_confidence_is_flagged(scanner):
    def top_for(confidence):
        f = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL", confidence=confidence)
        return obs(report(scanner, (P, [run(scanner, "storage", [], [f])])))[0]
    high, low = top_for("HIGH"), top_for("LOW")
    assert high["score"] > low["score"] and "Confidence is low" in low["body"] and "Confidence is low" not in high["body"]


def test_exposure_boost_applies_only_to_confirmed_exposure_checks(scanner):
    def score(cid, status, severity="HIGH"):
        kind = {"FAIL": "Confirmed misconfiguration", "WARNING": "Potential risk"}[status]
        return scanner.priority_score({"severity": severity, "type": kind, "confidence": "HIGH", "status": status, "id": cid})
    assert score("GCP-NET-002", "FAIL") == 75.0 and score("GCP-IAM-002", "FAIL") == 60.0
    assert score("GCP-NET-002", "WARNING") == 30.0


def test_findings_describing_one_risk_become_one_observation(scanner):
    fs = [finding(scanner, "GCP-NET-002", "fw-a", rtype="firewall_rule"), finding(scanner, "GCP-NET-003", "fw-b", rtype="firewall_rule"),
          finding(scanner, "GCP-NET-004", "fw-c", severity="CRITICAL", rtype="firewall_rule"),
          finding(scanner, "GCP-COMPUTE-001", "vm-1", rtype="compute_instance")]
    top = obs(report(scanner, (P, [run(scanner, "firewall_rules", [], fs)])))
    assert len(top) == 1 and top[0]["key"] == "internet-exposure" and top[0]["affected"] == 4
    assert top[0]["severity"] == "CRITICAL" and len(top[0]["check_ids"]) == 4


def test_affected_resources_are_not_double_counted_within_an_observation(scanner):
    fs = [finding(scanner, "GCP-NET-002", "fw-a", rtype="firewall_rule"), finding(scanner, "GCP-NET-003", "fw-a", rtype="firewall_rule")]
    assert obs(report(scanner, (P, [run(scanner, "firewall_rules", [], fs)])))[0]["affected"] == 1


def test_partial_evidence_is_stated_on_the_observation(scanner):
    f = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    complete = obs(report(scanner, (P, [run(scanner, "storage", [], [f])])))[0]
    partial = obs(report(scanner, (P, [run(scanner, "storage", [], [f], outcome="PARTIAL")])))[0]
    assert not complete["partial"] and "incomplete" not in complete["body"]
    assert partial["partial"] and "Assessment of this area is incomplete, so more may exist." in partial["body"]


def test_limitations_never_become_priority_observations(scanner):
    lim = finding(scanner, "GCP-IAM-005", "p1", status="ERROR", kind=scanner.FindingType.LIMITATION, severity="INFORMATIONAL")
    assert obs(report(scanner, (P, [run(scanner, "iam_principals", [], [lim])]))) == []


def test_an_observation_states_what_why_how_many_status_and_next_step(scanner):
    f = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    o = obs(report(scanner, (P, [run(scanner, "storage", [], [f])])))[0]
    assert o["headline"] == "1. Cloud Storage buckets grant access to the public  [Critical | Confirmed]"
    for part in ("Identified: 1 unique finding (1 confirmed) affecting 1 bucket (b1).", "Why it matters:", "Next step:"):
        assert part in o["body"], part


def test_the_list_is_limited_and_ranked_from_one(scanner):
    fs = [finding(scanner, cid, "x", severity="MEDIUM") for cid in
          ("GCP-IAM-002", "GCP-STORAGE-001", "GCP-NET-002", "GCP-RUN-001", "GCP-COMPUTE-011", "GCP-IAM-014", "GCP-LOG-002")]
    top = obs(report(scanner, (P, [run(scanner, "iam", [], fs)])))
    assert len(top) == scanner.OBSERVATION_LIMIT == 5 and [o["rank"] for o in top] == [1, 2, 3, 4, 5]
    assert [o["score"] for o in top] == sorted((o["score"] for o in top), reverse=True)


def test_order_does_not_depend_on_the_order_findings_arrive_in(scanner):
    fs = [finding(scanner, cid, name, severity=sev, status=st, confidence=conf,
                  kind={"FAIL": "Confirmed misconfiguration", "WARNING": "Potential risk"}[st])
          for cid, name, sev, st, conf in (
              ("GCP-STORAGE-001", "b1", "CRITICAL", "FAIL", "HIGH"), ("GCP-NET-002", "fw1", "HIGH", "FAIL", "MEDIUM"),
              ("GCP-IAM-007", "p1", "HIGH", "WARNING", "HIGH"), ("GCP-IAM-002", "bind1", "HIGH", "FAIL", "HIGH"),
              ("GCP-RUN-001", "svc1", "MEDIUM", "WARNING", "MEDIUM"), ("GCP-STORAGE-005", "b2", "LOW", "WARNING", "HIGH"))]
    expected = None
    for seed in range(6):
        shuffled = fs[:]
        random.Random(seed).shuffle(shuffled)
        got = [(o["key"], o["score"]) for o in obs(report(scanner, (P, [run(scanner, "iam", [], shuffled)])))]
        expected = expected or got
        assert got == expected


def test_wording_is_measured(scanner):
    f = finding(scanner, "GCP-STORAGE-001", "b1", severity="CRITICAL")
    text = " ".join(o["headline"] + o["body"] for o in obs(report(scanner, (P, [run(scanner, "storage", [], [f])])))).lower()
    for word in ("catastroph", "devastat", "severe", "dangerous", "compromised", "disaster", "urgent"):
        assert word not in text


# ================================================================== workbook: the same definitions on both sheets

@pytest.fixture(scope="module")
def sample_book(tmp_path_factory):
    import fakes
    import sample_estate
    out = tmp_path_factory.mktemp("counts") / "sample.xlsx"
    module = fakes.load_current()
    module._sleep = lambda s: None
    module._utcnow = lambda: NOW
    fakes.run_main(module, sample_estate.sample_estate(), out, argv_extra=["--projects", P, "--allowed-domains", "example.com"])
    from openpyxl import load_workbook
    wb = load_workbook(out)
    yield module, wb
    wb.close()


def test_executive_summary_defines_every_count_and_shows_the_arithmetic(sample_book):
    module, wb = sample_book
    ws = wb["Executive Summary"]
    cells = {(c.row, c.column): c.value for row in ws.iter_rows() for c in row if c.value not in (None, "")}
    text = "\n".join(str(v) for v in cells.values())
    assert "HOW THE NUMBERS ARE COUNTED" in text
    for _, term, meaning in module.COUNT_DEFINITIONS:
        assert term in text and meaning in text, term
    assert "resource assessments = " in text and "flagged check results = " in text


def test_scan_summary_uses_the_same_terms_and_definitions(sample_book):
    module, wb = sample_book
    ws = wb["Scan Summary"]
    notes = " ".join(str(c.value) for row in ws.iter_rows() for c in row if c.value)
    meanings = {k: m for k, _, m in module.COUNT_DEFINITIONS}
    for key, header in (("resources", "Resources Inventoried"), ("resource_assessments", "Resource Assessments"),
                        ("checks_run", "Check Results"), ("flagged_results", "Flagged Results")):
        assert f"{header}: {meanings[key]}" in notes
    assert "can overlap" in notes and "Nothing is removed from the technical sheets" in notes


def test_scan_summary_total_row_is_the_sum_of_the_service_rows_and_sits_outside_the_filter(sample_book):
    _, wb = sample_book
    ws = wb["Scan Summary"]
    body = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if row[0] is None:
            break
        body.append(row)
    total = next(r for r in ws.iter_rows(values_only=True) if str(r[0]).startswith("All services"))
    for col in (3, 4, 6, 7, 8, 9, 10):
        assert total[col] == sum(r[col] for r in body), col
    assert ws.auto_filter.ref == f"A1:L{len(body) + 1}"


def test_unique_totals_in_the_workbook_match_the_findings_sheet_and_the_notes(sample_book):
    module, wb = sample_book
    ws, findings = wb["Executive Summary"], wb["Findings"]
    kv = {r[0].value: r[1].value for r in ws.iter_rows(min_col=2, max_col=3) if r[0].value}
    real = [r for r in findings.iter_rows(min_row=2, values_only=True) if r[3] != "Assessment limitation" and r[7]]
    assert kv["Unique findings"] == len(real)
    notes = " ".join(str(c.value) for row in wb["Scan Summary"].iter_rows() for c in row if c.value)
    assert f"{kv['Unique resources inventoried']:,} unique resources inventoried, {kv['Unique findings']:,} unique findings" in notes
