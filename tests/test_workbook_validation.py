"""Automated workbook validation: the generated files must pass, and the validator must catch real defects.

Rendering in Excel is not tested here (no Excel is available to the tests); see validate_workbook.py."""
from datetime import datetime, timezone

import pytest
from openpyxl import Workbook, load_workbook
from openpyxl.chart import BarChart, Reference

import fakes
import regression_estate
import sample_estate
from validate_workbook import validate

NOW = datetime(2025, 6, 15, 12, 0, tzinfo=timezone.utc)


def generate(path, estate, *argv):
    module = fakes.load_current()
    module._sleep = lambda s: None
    module._utcnow = lambda: NOW
    fakes.run_main(module, estate, path, argv_extra=list(argv))
    return module


@pytest.mark.parametrize("name,estate,argv", [
    ("sample", sample_estate.sample_estate, ("--projects", "proj-a", "--allowed-domains", "example.com")),
    ("regression", regression_estate.regression_estate, ("--projects", "proj-a")),
    ("subset", sample_estate.sample_estate, ("--projects", "proj-a", "--categories", "iam,storage")),
])
def test_generated_workbooks_pass_every_structural_check(tmp_path, name, estate, argv):
    out = tmp_path / f"{name}.xlsx"
    generate(out, estate(), *argv)
    assert validate(out) == []


def test_a_scan_with_no_projects_still_produces_a_valid_workbook(scanner, tmp_path):
    report = scanner.build_report([], [], [], NOW, NOW)
    out = tmp_path / "empty.xlsx"
    scanner.generate_excel({k: [] for k in scanner.SERVICES}, str(out), report=report, summary=scanner.summary_rows([], []))
    assert validate(out) == []


def test_the_legacy_call_without_a_report_still_produces_a_valid_workbook(scanner, tmp_path):
    out = tmp_path / "legacy.xlsx"
    scanner.generate_excel({k: [] for k in scanner.SERVICES}, str(out))
    wb = load_workbook(out)
    assert "Executive Summary" not in wb.sheetnames
    wb.close()


def test_the_checked_in_sample_workbook_passes(tmp_path):
    from pathlib import Path
    sample = Path(__file__).resolve().parent.parent / "samples" / "sample_security_assessment.xlsx"
    assert sample.exists() and validate(sample) == []


# ---------------------------------------------------------------- the validator itself

def _save(tmp_path, build):
    wb = Workbook()
    ws = wb.active
    ws.title = "Executive Summary"
    ws.append(["Label", "Count"])
    for row in (("A", 1), ("B", 2)):
        ws.append(row)
    build(wb, ws)
    ws.print_area = "A1:B3"
    out = tmp_path / "x.xlsx"
    wb.save(out)
    return out


def test_validator_accepts_a_minimal_good_workbook(tmp_path):
    def build(wb, ws):
        chart = BarChart()
        chart.add_data(Reference(ws, min_col=2, min_row=2, max_row=3))
        chart.set_categories(Reference(ws, min_col=1, min_row=2, max_row=3))
        ws.add_chart(chart, "D2")
    assert validate(_save(tmp_path, build)) == []


def test_validator_flags_overlapping_merged_ranges(tmp_path):
    def build(wb, ws):
        ws.merge_cells("A1:B2")
        ws.merge_cells("B2:C3")
    assert any("overlapping merged" in p for p in validate(_save(tmp_path, build)))


def test_validator_flags_formulas_where_static_values_are_expected(tmp_path):
    def build(wb, ws):
        ws["B3"] = "=SUM(B2:B2)"
    assert any("formula" in p for p in validate(_save(tmp_path, build)))


def test_validator_flags_a_chart_that_points_outside_the_data(tmp_path):
    def build(wb, ws):
        chart = BarChart()
        chart.add_data(Reference(ws, min_col=2, min_row=2, max_row=40))
        chart.set_categories(Reference(ws, min_col=1, min_row=2, max_row=40))
        ws.add_chart(chart, "D2")
    problems = validate(_save(tmp_path, build))
    assert any("outside the data" in p for p in problems)


def test_validator_flags_a_chart_whose_values_are_not_numbers(tmp_path):
    def build(wb, ws):
        chart = BarChart()
        chart.add_data(Reference(ws, min_col=1, min_row=2, max_row=3))
        chart.set_categories(Reference(ws, min_col=1, min_row=2, max_row=3))
        ws.add_chart(chart, "D2")
    assert any("not all numbers" in p for p in validate(_save(tmp_path, build)))


def test_validator_flags_hyperlinks_that_do_not_go_to_google_cloud_docs(tmp_path):
    def build(wb, ws):
        ws["A2"].hyperlink = "http://example.test/x"
    problems = validate(_save(tmp_path, build))
    assert any("unexpected hyperlink" in p for p in problems)


def test_validator_flags_a_filter_that_does_not_match_the_data(tmp_path):
    def build(wb, ws):
        sheet = wb.create_sheet("Data")
        sheet.append(["h"])
        sheet.append(["v"])
        sheet.auto_filter.ref = "A1:A20"
        sheet.freeze_panes = "A2"
        sheet.column_dimensions["A"].width = 10
        sheet.print_area = "A1:A2"
    assert any("filter" in p for p in validate(_save(tmp_path, build)))


def test_validator_flags_a_missing_frozen_header_and_missing_print_area(tmp_path):
    def build(wb, ws):
        sheet = wb.create_sheet("Data")
        sheet.append(["h"])
        sheet.append(["v"])
        sheet.column_dimensions["A"].width = 10
    problems = validate(_save(tmp_path, build))
    assert any("no frozen header" in p for p in problems) and any("no print area" in p for p in problems)


def test_validator_flags_a_damaged_package(tmp_path):
    import zipfile
    good = _save(tmp_path, lambda wb, ws: None)
    broken = tmp_path / "broken.xlsx"
    with zipfile.ZipFile(good) as src, zipfile.ZipFile(broken, "w") as dst:
        for item in src.namelist():
            data = src.read(item)
            dst.writestr(item, data[:-10] if item == "xl/worksheets/sheet1.xml" else data)
    problems = validate(broken)
    assert any("not well-formed" in p for p in problems)


def test_charts_do_not_cover_any_cell_with_content(tmp_path):
    """A chart is a floating object: if it were anchored over text, the text would be hidden in Excel."""
    import math
    out = tmp_path / "layout.xlsx"
    generate(out, sample_estate.sample_estate(), "--projects", "proj-a", "--allowed-domains", "example.com")
    wb = load_workbook(out)
    ws = wb["Executive Summary"]
    assert ws._charts
    for chart in ws._charts:
        anchor = chart.anchor._from
        first_row, first_col = anchor.row + 1, anchor.col + 1
        rows = math.ceil(chart.height / 0.529)                      # default row height is 15 pt = 0.529 cm
        cols = math.ceil(chart.width / 1.6)                          # columns here are at least 2 characters wide
        for r in range(first_row, first_row + rows):
            for c in range(first_col, min(first_col + cols, 14)):
                assert ws.cell(r, c).value in (None, ""), (chart.title.tx.rich.p[0].r[0].t, r, c)
    wb.close()
