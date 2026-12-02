"""Error classification, retry/backoff, pagination, rate limiting, redaction."""
import httplib2
import pytest
from google.api_core import exceptions as gexc
from googleapiclient.errors import HttpError

import fakes


def http_error(status, message="boom", reason=None):
    detail = f', "errors":[{{"reason":"{reason}"}}]' if reason else ""
    return HttpError(httplib2.Response({"status": status}),
                     f'{{"error":{{"message":"{message}"{detail}}}}}'.encode())


@pytest.mark.parametrize("exc,kind", [
    (http_error(403, "The caller does not have permission"), "PERMISSION_DENIED"),
    (http_error(403, "Cloud Run API has not been used in project 1 before or it is disabled"), "API_DISABLED"),
    (http_error(403, "x", reason="accessNotConfigured"), "API_DISABLED"),
    (http_error(403, "x", reason="rateLimitExceeded"), "QUOTA"),
    (http_error(401), "AUTH"),
    (http_error(404), "NOT_FOUND"),
    (http_error(429), "QUOTA"),
    (http_error(503), "TRANSIENT"),
    (http_error(400), "OTHER"),
    (gexc.PermissionDenied("denied"), "PERMISSION_DENIED"),
    (gexc.PermissionDenied("Service SERVICE_DISABLED for project"), "API_DISABLED"),
    (gexc.Unauthenticated("bad creds"), "AUTH"),
    (gexc.ResourceExhausted("quota"), "QUOTA"),
    (gexc.ServiceUnavailable("down"), "TRANSIENT"),
    (gexc.NotFound("gone"), "NOT_FOUND"),
    (ConnectionError("reset"), "TRANSIENT"),
    (ValueError("bug"), "OTHER"),
])
def test_classify_error(scanner, exc, kind):
    assert scanner.classify_error(exc) == kind


def test_retry_recovers_from_transient_errors_with_exponential_backoff(scanner, monkeypatch):
    sleeps = []
    monkeypatch.setattr(scanner, "_sleep", sleeps.append)
    attempts = []

    def flaky():
        attempts.append(1)
        if len(attempts) < 4:
            raise http_error(503)
        return "ok"

    assert scanner.call_with_retry(flaky) == "ok"
    assert len(attempts) == 4 and len(sleeps) == 3
    for n, s in enumerate(sleeps):                       # base * 2^n, jitter 50-100 %
        top = scanner.RETRY_BASE_DELAY * 2 ** n
        assert top * 0.5 <= s <= top


def test_retry_gives_up_after_max_attempts(scanner):
    attempts = []

    def always():
        attempts.append(1)
        raise http_error(429)

    with pytest.raises(HttpError):
        scanner.call_with_retry(always)
    assert len(attempts) == scanner.RETRY_MAX_ATTEMPTS


@pytest.mark.parametrize("exc", [http_error(403), http_error(404), ValueError("x")])
def test_retry_does_not_retry_permanent_errors(scanner, exc):
    attempts = []

    def fail():
        attempts.append(1)
        raise exc

    with pytest.raises(type(exc)):
        scanner.call_with_retry(fail)
    assert len(attempts) == 1


def test_rate_limit_error_is_retried_end_to_end(run_scan, data):
    seen = {"n": 0}
    original = data["discovery"]["cloudresourcemanager.projects.getIamPolicy"]

    def flaky(kw):
        seen["n"] += 1
        if seen["n"] <= 2:
            return http_error(429, "Quota exceeded")
        return original(kw)
    data["discovery"]["cloudresourcemanager.projects.getIamPolicy"] = flaky
    sheets, _ = run_scan(data)
    assert not any(r[8] == "ERROR" for r in sheets["IAM"][1:])


def test_paged_execute_follows_every_page(scanner):
    table = {"api.items.list": [{"items": [1, 2]}, {"items": [3]}, {"items": []}, {"items": [4]}]}
    svc = fakes.make_build(table, validate=False)("api", "v1")
    res = svc.items()
    assert list(scanner.paged_execute(res, res.list(), "items")) == [1, 2, 3, 4]


def test_paged_execute_without_list_next(scanner):
    class Req:
        def execute(self, **_):
            return {"items": [1, 2]}

    class Res:   # e.g. Cloud Run list has no list_next
        pass

    assert list(scanner.paged_execute(Res(), Req(), "items")) == [1, 2]


def test_get_projects_paginates_and_filters_inactive(scanner, data):
    crm = fakes.make_build(data["discovery"])("cloudresourcemanager", "v1")
    assert scanner.get_projects(crm) == ["proj-a", "proj-b"]


def test_rate_limiter_spaces_calls(scanner, monkeypatch):
    sleeps = []
    monkeypatch.setattr(scanner.time, "sleep", sleeps.append)
    monkeypatch.setattr(scanner.time, "monotonic", lambda: 100.0)
    limiter = scanner.RateLimiter(2)          # one call every 0.5 s
    for _ in range(3):
        limiter.acquire()
    assert sleeps == pytest.approx([0.5, 1.0])


def test_rate_limiter_disabled_by_default(scanner, monkeypatch):
    monkeypatch.setattr(scanner.time, "sleep", lambda s: pytest.fail("should not sleep"))
    scanner.RateLimiter(0).acquire()


def test_redact_removes_credentials(scanner):
    text = ("token ya29.A0ARrdaM-abc_def key AIzaSyA1234567890abcdefghijk "
            '"private_key": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----" password=hunter2')
    out = scanner.redact(text)
    for secret in ("ya29.", "AIzaSy", "MIIE", "hunter2"):
        assert secret not in out


def test_error_messages_in_report_are_redacted(scanner):
    exc = http_error(500, "failed with token ya29.SECRETTOKEN123")
    assert "SECRETTOKEN" not in scanner.describe_error(exc)


def test_excel_safe_strips_illegal_characters_and_timezones(scanner):
    from datetime import datetime, timezone
    assert scanner.excel_safe("a\x00b\x1fc") == "abc"
    assert scanner.excel_safe(datetime(2024, 1, 1, tzinfo=timezone.utc)).tzinfo is None
    assert scanner.excel_safe({"a": 1}) == "{'a': 1}"
