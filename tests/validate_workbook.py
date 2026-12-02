"""Automated structural validation of a generated workbook.

This checks the things that make Excel report a damaged file or show wrong numbers: malformed XML parts,
overlapping merged ranges, chart references that point nowhere, formulas where static values are expected,
over-long cells or links, invalid sheet names and filters outside the data. It is not a substitute for opening the
file in Excel: layout, fonts, colours and chart appearance can only be judged by rendering it.

    python tests/validate_workbook.py report.xlsx
"""
import re
import sys
import zipfile
from xml.etree import ElementTree

from openpyxl import load_workbook
from openpyxl.utils import range_boundaries

MAX_CELL = 32767
MAX_LINK = 2079
INVALID_SHEET_CHARS = re.compile(r"[\[\]:*?/\\]")
TABLE_SHEETS_EXCLUDED = {"Executive Summary", "Other Services"}
REF = re.compile(r"^'?(?P<sheet>[^'!]+)'?!(?P<range>\$?[A-Z]+\$?\d+(?::\$?[A-Z]+\$?\d+)?)$")


def _overlap(a, b):
    return not (a[2] < b[0] or b[2] < a[0] or a[3] < b[1] or b[3] < a[1])


def _xml_problems(path):
    problems = []
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad:
            problems.append(f"corrupt zip member {bad}")
        names = z.namelist()
        if "[Content_Types].xml" not in names or "xl/workbook.xml" not in names:
            problems.append("missing required package parts")
        for name in names:
            if name.endswith((".xml", ".rels")):
                try:
                    ElementTree.fromstring(z.read(name))
                except ElementTree.ParseError as exc:
                    problems.append(f"{name}: not well-formed XML ({exc})")
        for name in names:
            if name.startswith("xl/externalLinks") or name.endswith("vbaProject.bin"):
                problems.append(f"unexpected external link or macro part {name}")
    return problems


def _resolve(wb, ref, problems, what):
    match = REF.match(ref.replace(" ", " "))
    if not match:
        problems.append(f"{what}: unreadable reference {ref!r}")
        return []
    if match["sheet"] not in wb.sheetnames:
        problems.append(f"{what}: refers to missing sheet {match['sheet']!r}")
        return []
    ws = wb[match["sheet"]]
    c1, r1, c2, r2 = range_boundaries(match["range"].replace("$", ""))
    if r2 > ws.max_row or c2 > ws.max_column:
        problems.append(f"{what}: range {match['range']} lies outside the data of {ws.title}")
    return [ws.cell(r, c).value for r in range(r1, r2 + 1) for c in range(c1, c2 + 1)]


def validate(path):
    """Return a list of problems (empty when the workbook passes every check)."""
    problems = _xml_problems(path)
    try:
        wb = load_workbook(path)
    except Exception as exc:
        return problems + [f"cannot be opened: {type(exc).__name__}"]
    try:
        if len(set(wb.sheetnames)) != len(wb.sheetnames):
            problems.append("duplicate sheet names")
        for name in wb.sheetnames:
            if not name or len(name) > 31 or INVALID_SHEET_CHARS.search(name):
                problems.append(f"invalid sheet name {name!r}")
        if wb.active is not wb.worksheets[0]:
            problems.append("the workbook does not open on its first sheet")

        for ws in wb.worksheets:
            where = ws.title
            merged = [range_boundaries(str(m)) for m in ws.merged_cells.ranges]
            for i, a in enumerate(merged):
                if any(_overlap(a, b) for b in merged[i + 1:]):
                    problems.append(f"{where}: overlapping merged ranges")
                    break
            for row in ws.iter_rows():
                for cell in row:
                    value = cell.value
                    if cell.data_type == "f":
                        problems.append(f"{where}!{cell.coordinate}: formula {str(value)[:40]!r} (summary values must be static)")
                    if isinstance(value, str) and len(value) > MAX_CELL:
                        problems.append(f"{where}!{cell.coordinate}: text longer than {MAX_CELL}")
                    if cell.hyperlink is not None:
                        target = cell.hyperlink.target or ""
                        if not target.startswith("https://cloud.google.com/") or len(target) > MAX_LINK:
                            problems.append(f"{where}!{cell.coordinate}: unexpected hyperlink {target[:60]!r}")
                        if not cell.value:
                            problems.append(f"{where}!{cell.coordinate}: hyperlink without text")
            if ws.auto_filter.ref:
                c1, r1, c2, r2 = range_boundaries(ws.auto_filter.ref)
                if r2 > ws.max_row or c2 > ws.max_column or r1 != 1:
                    problems.append(f"{where}: filter {ws.auto_filter.ref} does not match the data")
            if where not in TABLE_SHEETS_EXCLUDED and ws.max_row > 1 and ws.freeze_panes is None:
                problems.append(f"{where}: no frozen header")
            if where not in TABLE_SHEETS_EXCLUDED:
                for c in range(1, ws.max_column + 1):
                    if ws.cell(1, c).value and not ws.column_dimensions[ws.cell(1, c).column_letter].width:
                        problems.append(f"{where}: column {ws.cell(1, c).value!r} has no width")
            for cf in ws.conditional_formatting:
                try:
                    range_boundaries(str(cf.sqref).split()[0])
                except Exception:
                    problems.append(f"{where}: invalid conditional-format range {cf.sqref}")
                if not cf.rules or any(rule.dxf is None for rule in cf.rules):
                    problems.append(f"{where}: conditional format without a style")
            if not ws.print_area:
                problems.append(f"{where}: no print area")

            for chart in ws._charts:
                label = f"{where} chart"
                if not chart.series:
                    problems.append(f"{label}: no series")
                for series in chart.series:
                    values = _resolve(wb, series.val.numRef.f, problems, f"{label} values")
                    cats_ref = series.cat.strRef or series.cat.numRef
                    cats = _resolve(wb, cats_ref.f, problems, f"{label} categories")
                    if not values or any(not isinstance(v, (int, float)) for v in values):
                        problems.append(f"{label}: values are not all numbers {values}")
                    if len(values) != len(cats) or any(c in (None, "") for c in cats):
                        problems.append(f"{label}: categories do not line up with the values")
                    sheet = REF.match(series.val.numRef.f)
                    if sheet and sheet["sheet"] != where:
                        problems.append(f"{label}: draws from another sheet")
        for name, defined in wb.defined_names.items():
            for sheet, _ in defined.destinations:
                if sheet not in wb.sheetnames:
                    problems.append(f"defined name {name} points at missing sheet {sheet}")
    finally:
        wb.close()
    return problems


if __name__ == "__main__":
    found = validate(sys.argv[1])
    print("\n".join(found) if found else "workbook passed every structural check")
    sys.exit(1 if found else 0)
