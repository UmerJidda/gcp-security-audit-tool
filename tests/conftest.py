import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import fakes  # noqa: E402
import fixtures  # noqa: E402


@pytest.fixture
def scanner(monkeypatch):
    """A freshly loaded gcp_audit module that never sleeps and never touches the network."""
    mod = fakes.load_current()
    monkeypatch.setattr(mod, "_sleep", lambda s: None)
    return mod


@pytest.fixture
def data():
    return fixtures.happy_data()


@pytest.fixture
def run_scan(scanner, tmp_path):
    """run_scan(data, *extra_args) -> (workbook structure, recorded API calls)."""
    def _run(data, *extra_args, **kw):
        out = tmp_path / "report.xlsx"
        calls = []
        try:
            fakes.run_main(scanner, data, out, argv_extra=extra_args, calls=calls, **kw)
        finally:
            pass
        return fakes.workbook_structure(out), calls
    return _run


def sections(other_rows):
    """Split the 'Other Services' sheet into {title: (headers, rows)}."""
    out, i = {}, 0
    while i < len(other_rows):
        row = other_rows[i]
        if len(row) == 1 and i + 1 < len(other_rows) and other_rows[i + 1] and \
                str(other_rows[i + 1][0]).startswith("---"):
            title, headers = row[0], other_rows[i + 2]
            body, i = [], i + 3
            while i < len(other_rows) and other_rows[i]:
                body.append(other_rows[i])
                i += 1
            out[title] = (headers, body)
        i += 1
    return out
