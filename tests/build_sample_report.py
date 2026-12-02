"""Generate the sample workbook from the synthetic estate (no credentials, no network).

    python tests/build_sample_report.py [output.xlsx]
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))
import fakes  # noqa: E402
import sample_estate  # noqa: E402

DEFAULT_OUT = Path(__file__).resolve().parent.parent / "samples" / "sample_security_assessment.xlsx"


def build(out_path, allowed_domains="example.com"):
    module = fakes.load_current()
    module._sleep = lambda s: None
    fakes.run_main(module, sample_estate.sample_estate(), out_path,
                   argv_extra=["--projects", sample_estate.P, "--allowed-domains", allowed_domains])
    return module


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    target.parent.mkdir(parents=True, exist_ok=True)
    build(target)
    print("sample workbook written:", target)
