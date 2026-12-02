"""One-off tool: run the ORIGINAL scanner (git 588848e) against the mocked
fixtures and store the resulting workbook structure as the regression baseline.

    python tests/capture_baseline.py
"""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import fakes  # noqa: E402
import fixtures  # noqa: E402

OUT = Path(__file__).parent / "baseline" / "legacy_workbook.json"


def main():
    legacy = fakes.load_legacy()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        xlsx = Path(tmp) / "legacy.xlsx"
        fakes.run_main(legacy, fixtures.happy_data(), xlsx)
        structure = fakes.workbook_structure(xlsx)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(structure, indent=1, default=str), encoding="utf-8")
    print("baseline written:", OUT)
    for sheet, rows in structure.items():
        print(f"  {sheet}: {len(rows)} rows (incl. header)")


if __name__ == "__main__":
    main()
