"""Defects found in the Phase 1 verification pass."""
import io
import logging

from google.api_core import exceptions as gexc

import fakes

SECRETS = ["ya29.LEAKTOKEN123", "MIIEvQIBADANLEAK", "AIzaSyLEAKKEY1234567890abcdef", "hunter2LEAK"]


def test_verbose_logging_never_contains_credentials(scanner, data, tmp_path):
    data["instances"]["proj-a"] = gexc.InternalServerError("boom ya29.LEAKTOKEN123 AIzaSyLEAKKEY1234567890abcdef")
    data["instances"]["proj-b"] = gexc.Forbidden(
        'denied "private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANLEAK\n-----END PRIVATE KEY-----" '
        "password=hunter2LEAK")
    stream = io.StringIO()
    fakes.patch_module(scanner, data)
    real_handler = logging.StreamHandler

    class Capture(real_handler):
        def __init__(self):
            super().__init__(stream)
    scanner.logging.StreamHandler = Capture
    try:
        scanner.main(["--key-file", "k.json", "--output", str(tmp_path / "r.xlsx"), "--verbose"])
    finally:
        scanner.logging.StreamHandler = real_handler
        logging.getLogger().handlers.clear()
    log_text = stream.getvalue()
    assert "Traceback" in log_text                      # debug detail is still produced...
    for secret in SECRETS:
        assert secret not in log_text, secret           # ...but scrubbed


def test_redacting_formatter_scrubs_tracebacks(scanner):
    fmt = scanner.RedactingFormatter("%(message)s")
    try:
        raise ValueError("token ya29.LEAKTOKEN123")
    except ValueError:
        import sys
        rec = logging.LogRecord("x", logging.DEBUG, __file__, 1, "msg", None, sys.exc_info())
    assert "LEAKTOKEN" not in fmt.format(rec)


def test_summary_is_partial_when_a_single_resource_could_not_be_read(run_scan, data):
    data["buckets"]["proj-b"][0].get_iam_policy = lambda *a, **k: (_ for _ in ()).throw(gexc.Forbidden("no getIamPolicy"))
    sheets, _ = run_scan(data)
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    row = summary[("proj-b", "Cloud Storage")]
    assert row[2] == "PARTIAL"
    assert "1 resource(s) could not be fully read" in row[5] and "Permission denied" in row[5]
    assert summary[("proj-a", "Cloud Storage")][2] == "COMPLETE"
