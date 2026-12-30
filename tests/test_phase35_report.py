"""Phase 3.5 reporting: Executive Summary, Scan Summary, Findings sheet, charts and workbook usability.

The workbook is built from the synthetic estate in sample_estate.py with a fixed clock, so every assertion is
deterministic and nothing touches the network."""
import re
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from openpyxl import load_workbook

import fakes
import sample_estate

P = sample_estate.P
FIXED = datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc)
SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
TECHNICAL = ["IAM", "IAM Principals", "Service Accounts", "SA Keys", "VPC Networking", "Firewall Rules", "Subnets",
             "Load Balancers", "Compute Engine", "Disks", "Snapshots & Images", "Cloud Storage", "GKE",
             "Logging & Monitoring"]


def build(path, argv=("--projects", P, "--allowed-domains", "example.com")):
    module = fakes.load_current()
    module._sleep = lambda s: None
    module._utcnow = lambda: FIXED
    fakes.run_main(module, sample_estate.sample_estate(), path, argv_extra=list(argv))
    return module


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("report") / "sample.xlsx"
    module = build(out)
    wb = load_workbook(out)
    yield SimpleNamespace(module=module, wb=wb, path=out)
    wb.close()


def table(ws):
    """Rows of a header-on-row-1 sheet as dicts (first occurrence wins for repeated header names). Stops at the
    first blank row: the Scan Summary keeps its total and notes below the table."""
    headers = [c.value for c in ws[1]]
    out = []
    for values in ws.iter_rows(min_row=2, values_only=True):
        if all(v in (None, "") for v in values):
            break
        row = {}
        for h, v in zip(headers, values):
            row.setdefault(h, v)
        out.append(row)
    return out


def category_ref(series):
    return (series.cat.strRef or series.cat.numRef).f


def cell_range(wb, ref):
    """Values of a chart reference such as 'Executive Summary'!$C$22:$C$26."""
    sheet, rng = ref.rsplit("!", 1)
    ws = wb[sheet.strip("'")]
    return [c.value for row in ws[rng.replace("$", "")] for c in row]


def exec_cells(ws):
    return {c.coordinate: c.value for row in ws.iter_rows() for c in row if c.value not in (None, "")}


def exec_kv(ws, label):
    for row in ws.iter_rows(min_col=2, max_col=3):
        if row[0].value == label:
            return row[1].value
    raise KeyError(label)


def findings_rows(wb):
    return [r for r in table(wb["Findings"]) if r["Finding"]]


# ====================================================================== sheet order and naming

def test_executive_summary_is_first_and_scan_summary_is_second(built):
    names = built.wb.sheetnames
    assert names[:3] == ["Executive Summary", "Scan Summary", "Findings"]
    assert built.wb.active.title == "Executive Summary"


def test_technical_sheets_are_grouped_logically_and_none_is_lost(built):
    names = built.wb.sheetnames
    assert names[3:] == ["IAM", "IAM Principals", "Service Accounts", "SA Keys", "VPC Networking", "Firewall Rules",
                         "Firewall Policies", "Subnets", "Load Balancers", "Compute Engine", "Disks", "Snapshots & Images",
                         "Cloud Storage", "Cloud SQL", "GKE", "GKE Node Pools", "Logging & Monitoring", "Org Policies",
                         "Other Services"]
    for original in ("IAM", "Compute Engine", "VPC Networking", "Cloud Storage", "GKE", "Load Balancers",
                     "Logging & Monitoring", "Other Services"):
        assert original in names                                                   # the original eight sheets keep their names


def test_sheet_names_are_valid_for_excel(built):
    for name in built.wb.sheetnames:
        assert len(name) <= 31 and not re.search(r"[\[\]:*?/\\]", name), name


# ====================================================================== Executive Summary calculations

def test_overview_section(built):
    ws = built.wb["Executive Summary"]
    assert ws["B2"].value == "GCP Security Assessment"
    assert exec_kv(ws, "Project ID") == P
    assert exec_kv(ws, "Project name") == sample_estate.PROJECT_NAME
    assert exec_kv(ws, "Scan date and time (UTC)") == FIXED.replace(tzinfo=None)
    assert exec_kv(ws, "Scanner version") == built.module.__version__ == "4.0.0"
    assert exec_kv(ws, "Scan status").startswith("Partial: 4 of ")
    assert "Scanner v4.0.0" in ws["B3"].value and "2025-06-15 12:00 UTC" in ws["B3"].value


def test_service_counts_match_the_scan_summary(built):
    summary = table(built.wb["Scan Summary"])
    ws = built.wb["Executive Summary"]
    by_result = {}
    for r in summary:
        by_result[r["Result"]] = by_result.get(r["Result"], 0) + 1
    assert exec_kv(ws, "Services assessed") == by_result.get("COMPLETE", 0) + by_result.get("PARTIAL", 0)
    assert exec_kv(ws, "Services partially assessed or failed") == sum(
        by_result.get(k, 0) for k in ("PARTIAL", "ERROR", "SKIPPED")) == 4
    assert exec_kv(ws, "Services not scanned") == by_result.get("NOT_SCANNED", 0) == 0
    assert exec_kv(ws, "Check results") == sum(r["Check Results"] for r in summary)


def test_resources_inventoried_excludes_policy_entries(built):
    summary = table(built.wb["Scan Summary"])
    ws = built.wb["Executive Summary"]
    entries = sum(r["Resource Assessments"] for r in summary)
    inventoried = exec_kv(ws, "Unique resources inventoried")
    iam_entries = sum(r["Resource Assessments"] for r in summary
                      if r["Service"] in ("IAM", "IAM Principals", "Logging/Monitoring", "Org Policies",
                                          "Public IAM Sweep", "Firewall Policies"))
    assert exec_kv(ws, "Resource assessments") == entries
    assert inventoried == entries - iam_entries and inventoried == sum(r["Resources Inventoried"] for r in summary) > 0


def test_security_posture_counts_equal_the_findings_sheet(built):
    ws = built.wb["Executive Summary"]
    rows = [r for r in findings_rows(built.wb) if r["Finding Type"] != "Assessment limitation"]
    assert exec_kv(ws, "Unique findings") == len(rows) > 0
    for name in SEVERITIES:
        assert exec_kv(ws, name) == sum(1 for r in rows if r["Severity"] == name.upper()), name
    assert sum(exec_kv(ws, n) for n in SEVERITIES) == len(rows)
    assert exec_kv(ws, "Confirmed misconfigurations (FAIL)") == sum(1 for r in rows if r["Status"] == "FAIL")
    assert exec_kv(ws, "Warnings (potential risk / recommendation)") == sum(1 for r in rows if r["Status"] == "WARNING")
    limits = [r for r in findings_rows(built.wb) if r["Finding Type"] == "Assessment limitation"]
    summary = table(built.wb["Scan Summary"])
    assert exec_kv(ws, "Unknown or incomplete check results") == sum(r["Not Assessed"] for r in summary)
    assert limits and sum(r["Affected"] for r in limits) <= exec_kv(ws, "Unknown or incomplete check results") + 100


def test_category_and_type_tables_are_derived_from_the_findings(built):
    ws = built.wb["Executive Summary"]
    rows = [r for r in findings_rows(built.wb) if r["Finding Type"] != "Assessment limitation"]
    cells = exec_cells(ws)
    top = next(c.row for row in ws.iter_rows() for c in row if c.value == "Category")
    categories = {}
    for r in range(top + 1, top + 12):
        name = cells.get(f"E{r}")
        if name:
            categories[name] = cells[f"F{r}"]
    assert categories == {c: sum(1 for r in rows if r["Category"] == c) for c in {r["Category"] for r in rows}}
    types = {cells[f"K{r}"]: cells[f"M{r}"] for r in range(top + 1, top + 6) if f"K{r}" in cells}
    assert types == {t: sum(1 for r in rows if r["Finding Type"] == t) for t in types}


# ====================================================================== charts use workbook data

def test_three_native_charts_exist(built):
    kinds = sorted(type(c).__name__ for c in built.wb["Executive Summary"]._charts)
    assert kinds == ["BarChart", "BarChart", "PieChart"]


def test_chart_series_point_at_cells_that_hold_the_real_counts(built):
    wb, ws = built.wb, built.wb["Executive Summary"]
    rows = [r for r in findings_rows(wb) if r["Finding Type"] != "Assessment limitation"]
    summary = table(wb["Scan Summary"])
    charts = {c.title.tx.rich.p[0].r[0].t: c for c in ws._charts}
    assert set(charts) == {"Findings by severity", "Findings by category", "Assessment coverage (service scans)"}

    sev = charts["Findings by severity"].series[0]
    assert cell_range(wb, category_ref(sev)) == SEVERITIES
    assert cell_range(wb, sev.val.numRef.f) == [sum(1 for r in rows if r["Severity"] == s.upper()) for s in SEVERITIES]

    cat = charts["Findings by category"].series[0]
    labels, counts = cell_range(wb, category_ref(cat)), cell_range(wb, cat.val.numRef.f)
    assert dict(zip(labels, counts)) == {c: sum(1 for r in rows if r["Category"] == c) for c in {r["Category"] for r in rows}}

    pie = charts["Assessment coverage (service scans)"].series[0]
    status, n = cell_range(wb, category_ref(pie)), cell_range(wb, pie.val.numRef.f)
    assert dict(zip(status, n)) == {s: sum(1 for r in summary if r["Result"] == s)
                                    for s in ("COMPLETE", "PARTIAL", "ERROR", "SKIPPED", "NOT_SCANNED")}
    assert sum(n) == len(summary)


def test_severity_chart_uses_the_severity_colours(built):
    chart = next(c for c in built.wb["Executive Summary"]._charts if type(c).__name__ == "BarChart")
    colours = [getattr(p.spPr.solidFill.srgbClr, "val", p.spPr.solidFill.srgbClr) for p in chart.series[0].dPt]
    assert colours[:2] == ["9B1C1C", "D9480F"] and len(colours) == 5


# ====================================================================== executive observations

def observation_text(wb):
    ws = wb["Executive Summary"]
    start = next(c.row for row in ws.iter_rows() for c in row if c.value == "EXECUTIVE OBSERVATIONS")
    return [c.value for row in ws.iter_rows(min_row=start, min_col=2, max_col=2) for c in row if c.value]


def test_observations_cover_the_four_required_topics(built):
    text = "\n".join(observation_text(built.wb))
    for heading in ("Priority observations", "Findings by area", "Important assessment limitations",
                    "Areas requiring human review"):
        assert heading in text
    assert "[Critical | Confirmed]" in text and "Cloud Storage buckets grant access to the public" in text
    assert "Virtual machines are exposed to the internet" in text and "Reachability was not verified" in text
    assert "could not be completed" in text and "iam.roles.get" in text          # the unreadable org role is explained
    assert "should be reviewed first" in text and "Re-run the scan" in text


def test_observations_are_measured_not_alarmist(built):
    text = "\n".join(observation_text(built.wb)).lower()
    for phrase in ("insecure", "critically", "compromised", "dangerous", "severely", "unsafe", "catastroph"):
        assert phrase not in text, phrase
    assert "not penetration test results" in text and "not a confirmed vulnerability" in text


def test_posture_statement_wording_follows_the_evidence(scanner):
    def metrics(**kw):
        m = {"findings_total": 0, "confirmed": 0, "warnings": 0, "complete": True,
             "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}}
        m.update(kw)
        return m
    assert scanner.posture_statement(metrics()) == "No findings were identified in the assessed scope."
    none_high = scanner.posture_statement(metrics(findings_total=4, warnings=4, by_severity={
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 3, "LOW": 1, "INFORMATIONAL": 0}))
    assert none_high.startswith("No finding rated High or Critical was identified in the assessed scope")
    assert "insecure" not in none_high.lower()
    high = scanner.posture_statement(metrics(findings_total=3, confirmed=1, warnings=2, by_severity={
        "CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFORMATIONAL": 0}))
    assert high.startswith("2 findings rated High or Critical need prompt review") and "1 confirmed" in high
    incomplete = scanner.posture_statement(metrics(complete=False))
    assert incomplete.endswith("so these results reflect only the evidence that could be read.")
    assert "incomplete" in incomplete


def test_a_scan_without_findings_does_not_invent_any(scanner, tmp_path):
    report = scanner.build_report([], [], [], FIXED, FIXED)
    assert report.register == [] and report.metrics["findings_total"] == 0
    assert report.metrics["completion"] == "Nothing was scanned"
    assert report.observations["priorities"] == []
    assert report.observations["priority_none"].startswith("No confirmed misconfiguration or potential exposure")
    assert report.observations["themes"] == ["No findings were identified in any area."]
    out = tmp_path / "empty.xlsx"
    scanner.generate_excel({k: [] for k in scanner.SERVICES}, str(out), report=report,
                           summary=scanner.summary_rows([], []))
    wb = load_workbook(out)
    assert wb["Findings"]["A2"].value == "No findings" and wb["Executive Summary"]["B2"].value
    wb.close()


# ====================================================================== Scan Summary

def test_scan_summary_columns_and_arithmetic(built):
    ws = built.wb["Scan Summary"]
    assert [c.value for c in ws[1]] == ["Project", "Service", "Result", "Resources Inventoried",
                                        "Resource Assessments", "Detail", "Check Results", "Assessed", "Flagged Results",
                                        "Not Assessed", "Not Applicable", "Cause"]
    rows = table(ws)
    assert len(rows) == 28
    for r in rows:                                                                   # every check result is accounted for
        assert r["Check Results"] == r["Assessed"] + r["Not Assessed"] + r["Not Applicable"], r["Service"]
        assert r["Flagged Results"] <= r["Assessed"]
        assert r["Resources Inventoried"] <= r["Resource Assessments"]


def test_partial_scans_are_explained(built):
    partial = [r for r in table(built.wb["Scan Summary"]) if r["Result"] == "PARTIAL"]
    assert {r["Service"] for r in partial} == {"IAM", "IAM Principals", "Cloud Storage", "Cloud Run"}
    for r in partial:
        assert r["Cause"] == "Permission denied" and "could not be fully read" in r["Detail"]
        # Cloud Run still reports its exposure (ingress is known) as a WARNING when the invoker policy is unreadable,
        assert r["Not Assessed"] >= 1 or r["Service"] == "Cloud Run"
    complete = [r for r in table(built.wb["Scan Summary"]) if r["Result"] == "COMPLETE"]
    assert complete and all(not r["Cause"] for r in complete)       # a complete service has no cause


def test_excluded_categories_and_a_failed_service_are_shown_with_their_cause(tmp_path):
    out = tmp_path / "subset.xlsx"
    build(out, argv=("--projects", P, "--categories", "iam,storage"))
    wb = load_workbook(out)
    rows = {r["Service"]: r for r in table(wb["Scan Summary"])}
    assert rows["Compute Engine"]["Result"] == "NOT_SCANNED" and rows["Compute Engine"]["Cause"] == "Excluded by --categories"
    assert rows["IAM"]["Result"] == "PARTIAL"
    ws = wb["Executive Summary"]
    assert exec_kv(ws, "Services not scanned") == 26
    assert exec_kv(ws, "Services assessed") == 2
    wb.close()


def test_an_interrupted_scan_is_reported_as_such(scanner):
    import fixtures
    data = fixtures.happy_data()
    fakes.patch_module(scanner, data)
    scan = scanner.scan_project_detailed("proj-a", object(), categories=["iam"])
    report = scanner.build_report([scan], [], ["proj-a", "proj-b"], FIXED, FIXED, interrupted=True)
    assert report.metrics["completion"] == "Interrupted (partial report)"
    assert report.metrics["service_status"]["NOT_SCANNED"] == 27 + 1             # excluded services + the unstarted project
    rows = scanner.summary_rows([scan], ["proj-a", "proj-b"])
    assert rows[-1][:3] == ["proj-b", "(all services)", "NOT_SCANNED"] and rows[-1][-1] == "Interrupted"


# ====================================================================== Findings sheet

def test_findings_sheet_columns_and_ordering(built):
    ws = built.wb["Findings"]
    assert [c.value for c in ws[1]] == [
        "#", "Severity", "Status", "Finding Type", "Confidence", "Category", "Finding ID", "Finding", "Project",
        "Resource / Scope", "Affected", "Location(s)", "Detail", "Evidence", "Why It Matters", "Recommendation",
        "Documentation", "Customer Comment"]
    rows = findings_rows(built.wb)
    assert [r["#"] for r in rows] == list(range(1, len(rows) + 1))
    rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}
    order = [rank[r["Severity"]] for r in rows]
    assert order == sorted(order, reverse=True)                                       # most severe first


def test_every_finding_carries_evidence_remediation_and_a_documentation_link(built):
    ws = built.wb["Findings"]
    for r in findings_rows(built.wb):
        assert r["Recommendation"] and r["Why It Matters"] and r["Finding ID"].startswith("GCP-")
        assert r["Confidence"] in ("HIGH", "MEDIUM", "LOW")
        if r["Finding Type"] != "Assessment limitation" and r["Status"] in ("FAIL", "WARNING"):
            assert r["Evidence"], r["Finding ID"]
    links = [c.hyperlink.target for c in ws["Q"][1:] if c.hyperlink]
    assert links and all(t.startswith("https://cloud.google.com/") for t in links)
    assert len(links) == len(findings_rows(built.wb))


def test_subnet_findings_are_grouped_by_vpc_without_losing_the_subnets(built):
    flow = [r for r in findings_rows(built.wb) if r["Finding ID"] == "GCP-NET-013"]
    default = next(r for r in flow if "default" in r["Resource / Scope"])
    assert default["Resource / Scope"] == "VPC default (Default VPC)"                  # default VPC is named as such
    assert default["Affected"] == 4
    assert default["Detail"].startswith("4 of 4 subnet(s) in VPC default (Default VPC): VPC Flow Logs are disabled")
    for subnet in ("default-us-central1 (us-central1)", "default-europe-west1 (europe-west1)",
                   "default-asia-east1 (asia-east1)", "default-us-east1 (us-east1)"):
        assert subnet in default["Location(s)"]                                       # names and regions stay accessible
    prod = next(r for r in flow if "prod" in r["Resource / Scope"])
    assert prod["Resource / Scope"] == "VPC prod (Custom VPC)" and prod["Affected"] == 1
    assert prod["Detail"].startswith("1 of 2 subnet(s) in VPC prod (Custom VPC)")      # custom VPC kept apart
    assert default is not prod and len(flow) == 2                                      # one row per VPC, not per subnet

    subnets = [r for r in table(built.wb["Subnets"]) if r["Status"] == "FAIL"]
    assert {r["Subnet"] for r in subnets} == {"default-us-central1", "default-europe-west1", "default-asia-east1",
                                              "default-us-east1", "prod-db"}          # per-subnet results are preserved
    assert {r["VPC Type"] for r in subnets} == {"Default VPC", "Custom VPC"}


def test_default_vpc_findings_are_not_suppressed(built):
    ids = {r["Finding ID"] for r in findings_rows(built.wb) if "Default VPC" in r["Resource / Scope"]}
    assert "GCP-NET-013" in ids


def test_assessment_limitations_are_grouped_and_say_what_could_not_be_assessed(built):
    limits = [r for r in findings_rows(built.wb) if r["Finding Type"] == "Assessment limitation"]
    assert limits and all(r["Severity"] == "INFORMATIONAL" and r["Status"] in ("ERROR", "SKIPPED", "UNKNOWN") for r in limits)
    iam = [r for r in limits if r["Category"] == "IAM"]
    assert any("organization-level custom role" in r["Detail"] and "iam.roles.get" in r["Detail"] for r in iam)


def test_findings_never_contain_secret_material(built):
    blob = " ".join(str(c.value) for ws in built.wb for row in ws.iter_rows() for c in row if c.value)
    for secret in ("AAAAEXAMPLEONLY", "BEGIN PRIVATE KEY", "ya29."):
        assert secret not in blob


# ====================================================================== formatting and usability

ALL_TABLES = ["Scan Summary", "Findings"] + TECHNICAL


@pytest.mark.parametrize("name", ALL_TABLES)
def test_table_header_freeze_filter_and_widths(built, name):
    ws = built.wb[name]
    header = ws["A1"]
    assert header.font.b and header.fill.start_color.rgb.endswith("1B2A41") and header.font.color.rgb.endswith("FFFFFF")
    assert ws.freeze_panes in ("A2", "I2")                                              # header row stays visible
    rows = [r for r in ws.iter_rows(min_row=2, values_only=True) if len([v for v in r if v not in (None, "")]) > 1]
    if rows:
        assert ws.auto_filter.ref and ws.auto_filter.ref.startswith("A1:")
    widths = [ws.column_dimensions[c.column_letter].width for c in ws[1]]
    assert all(w and w >= 6 for w in widths), widths
    assert ws.sheet_view.showGridLines is False


@pytest.mark.parametrize("name", ALL_TABLES)
def test_text_columns_wrap_and_other_cells_are_aligned_to_the_top(built, name):
    ws = built.wb[name]
    headers = {c.value: c.column for c in ws[1]}
    comment_col = headers.get("Comment") or headers.get("Detail")
    if comment_col and ws.max_row > 1 and ws.cell(2, 2).value not in (None, ""):
        cell = ws.cell(2, comment_col)
        assert cell.alignment.wrap_text and cell.alignment.vertical == "top"


@pytest.mark.parametrize("name", ALL_TABLES)
def test_status_and_severity_use_conditional_formatting(built, name):
    ws = built.wb[name]
    headers = [c.value for c in ws[1]]
    ranges = {str(r.sqref).split(":")[0].rstrip("0123456789") for r in ws.conditional_formatting}
    # some sheets have two "Status" columns (the resource state, then the check status); the check status is the last
    for header in [h for h in ("Severity", "Status", "Result") if h in headers and not (h == "Status" and "Result" in headers)]:
        letter = ws.cell(1, len(headers) - headers[::-1].index(header)).column_letter
        assert letter in ranges, (name, header)
    rules = [rule for cf in ws.conditional_formatting for rule in cf.rules]
    assert rules and all(rule.type == "cellIs" and rule.operator == "equal" for rule in rules)


def test_conditional_formatting_colours_match_the_scheme(built):
    ws = built.wb["Findings"]
    by_value = {}
    for cf in ws.conditional_formatting:
        for rule in cf.rules:
            by_value[(str(cf.sqref).split(":")[0].rstrip("0123456789"), rule.formula[0])] = rule.dxf.fill.bgColor.rgb
    assert by_value[("B", '"CRITICAL"')].endswith("9B1C1C") and by_value[("B", '"HIGH"')].endswith("D9480F")
    assert by_value[("C", '"FAIL"')].endswith("F8D0D0") and by_value[("C", '"PASS"')].endswith("D6EFD8")


@pytest.mark.parametrize("name", ["Executive Summary"] + ALL_TABLES + ["Other Services"])
def test_print_setup_headers_and_footers(built, name):
    ws = built.wb[name]
    assert ws.page_setup.orientation == "landscape" and int(ws.page_setup.paperSize) == 9
    assert ws.page_setup.fitToWidth == 1 and ws.page_setup.fitToHeight == 0
    assert ws.sheet_properties.pageSetUpPr.fitToPage is True
    assert ws.print_area
    assert ws.oddHeader.left.text == "GCP Security Assessment" and ws.oddHeader.right.text == "&A"
    assert "Page &P of &N" in ws.oddFooter.right.text and ws.oddFooter.left.text.startswith("gcp_audit.py v")
    if name in ALL_TABLES:
        assert ws.print_title_rows.replace("$", "") == "1:1"                                            # header repeats on every printed page


def test_tabs_are_coloured_by_area(built):
    colour = lambda n: built.wb[n].sheet_properties.tabColor.rgb[-6:]                # noqa: E731
    assert colour("Executive Summary") == colour("Scan Summary") == colour("Findings") == "1B2A41"
    assert colour("IAM") == colour("Service Accounts") == "2F6DB5"
    assert colour("Firewall Rules") == colour("Subnets") == "1F8A70"
    assert colour("Compute Engine") == "7B5EA7" and colour("Cloud Storage") == "C77C0E"


def test_banding_borders_and_customer_comment_column(built):
    ws = built.wb["Cloud Storage"]
    assert ws.cell(3, 1).fill.start_color.rgb.endswith("F6F8FB") and not ws.cell(2, 1).fill.start_color.rgb.endswith("F6F8FB")
    assert ws.cell(2, 3).border.left.style == "thin"
    customer = next(c for c in ws[1] if c.value == "Customer Comment")
    assert ws.cell(2, customer.column).fill.start_color.rgb.endswith("FFFBE6")      # a visibly editable input column


def test_dates_and_numbers_have_consistent_formats(built):
    ws = built.wb["Executive Summary"]
    date_cell = next(c for row in ws.iter_rows() for c in row if isinstance(c.value, datetime))
    assert date_cell.number_format == "yyyy-mm-dd hh:mm"
    count = next(c for row in ws.iter_rows(min_col=3, max_col=3) for c in row if c.value == built.wb["Executive Summary"]["C14"].value)
    assert count.number_format in ("#,##0", "General")
    storage = built.wb["Cloud Storage"]
    created = storage.cell(2, 6)
    assert isinstance(created.value, datetime) and created.number_format == "yyyy-mm-dd hh:mm"


def test_executive_summary_layout_is_safe_for_excel(built):
    ws = built.wb["Executive Summary"]
    ranges = [str(r) for r in ws.merged_cells.ranges]
    assert len(ranges) == len(set(ranges))                                           # a duplicate merge corrupts the file
    assert ws.sheet_view.showGridLines is False
    for row in ws.iter_rows(min_col=2, max_col=2):                                   # merged paragraphs get an explicit height
        for c in row:
            if isinstance(c.value, str) and c.value.startswith("\u2022") and len(c.value) > 140:
                assert ws.row_dimensions[c.row].height and ws.row_dimensions[c.row].height > 20
    assert ws.freeze_panes is None


def test_workbook_properties_and_reopening(built):
    assert built.wb.properties.title == "GCP Security Assessment"
    assert built.wb.properties.creator == "gcp_audit.py v4.0.0"
    again = load_workbook(built.path)
    assert again.sheetnames == built.wb.sheetnames
    again.close()


def test_other_services_sheet_keeps_its_sections_and_gets_styled(built):
    ws = built.wb["Other Services"]
    titles = [c.value for c in ws["A"] if c.value in ("Cloud Functions", "Cloud Run", "BigQuery", "Pub/Sub", "Secret Manager",
                                                       "Artifact Registry", "Cloud DNS", "Scheduler", "Cloud Tasks")]
    assert len(titles) == 9
    title_cell = next(c for c in ws["A"] if c.value == "Cloud Run")
    assert title_cell.font.b and title_cell.font.sz == 13
    header = ws.cell(title_cell.row + 2, 1)
    assert header.value == "S.No" and header.fill.start_color.rgb.endswith("1B2A41")


# ====================================================================== determinism and compatibility

def test_the_workbook_is_deterministic(tmp_path, built):
    second = tmp_path / "again.xlsx"
    build(second)
    a, b = fakes.workbook_structure(built.path), fakes.workbook_structure(second)
    assert a.keys() == b.keys()
    for name in a:
        assert a[name] == b[name], name


def test_original_sheets_keep_their_original_columns(built):
    expected = {
        "IAM": ["S.No", "Project", "Principal", "Member Type", "Role", "Scope", "Condition", "Severity", "Status",
                "Comment", "Customer Comment"],
        "Compute Engine": ["S.No", "Project", "Instance Name", "Instance ID", "Machine Type", "Zone", "Status",
                           "Public IP", "Service Account", "Shielded VM", "OS Login", "Deletion Protection",
                           "Creation Time", "SSH Keys", "Severity", "Status", "Comment", "Customer Comment"],
        "VPC Networking": ["S.No", "Project", "Network", "Subnet", "Region", "CIDR", "Private Access", "Flow Logs",
                           "Firewall Count", "Severity", "Status", "Comment", "Customer Comment"],
        "Load Balancers": ["S.No", "Project", "Name", "Type", "IP", "Protocol", "Backend", "Region", "Severity",
                           "Status", "Comment", "Customer Comment"],
    }
    for name, headers in expected.items():
        assert [c.value for c in built.wb[name][1]] == headers, name


def test_generate_excel_without_a_report_still_works_and_puts_the_summary_first(scanner, tmp_path):
    import fixtures
    fakes.patch_module(scanner, fixtures.happy_data())
    scan = scanner.scan_project_detailed("proj-a", object())
    out = tmp_path / "legacy.xlsx"
    scanner.generate_excel(scanner.aggregate([scan]), str(out), summary=scanner.summary_rows([scan], ["proj-a"]))
    wb = load_workbook(out)
    assert wb.sheetnames[0] == "Scan Summary" and "Executive Summary" not in wb.sheetnames
    wb.close()
