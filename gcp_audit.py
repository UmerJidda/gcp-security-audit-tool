"""GCP Security Audit Tool.

Service account JSON key -> read-only GCP scan -> Excel security report.

The scanner is a single file organised in these sections:

  1. Imports and constants
  2. Utilities (redaction, Excel-safe values)
  3. Error classification, retry/backoff, rate limiting, pagination
  4. Data model (CloudResource, Evidence, CheckResult, Finding)
  5. Check registry and evaluation helpers
  6. Report layouts (legacy worksheet column layouts)
  7. GCP collectors (provider-specific API calls; evidence collection only)
  8. Security checks (provider-neutral evaluation of collected evidence)
  9. Service registry and row renderers
 10. Scan engine (per-service and per-project execution)
 11. Authentication and project discovery
 12. Excel reporting
 13. CLI / main

Collectors only read from GCP. Checks only look at collected evidence. Nothing in
this file creates, modifies or deletes a cloud resource.
"""
import argparse
import json
import logging
import random
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict, replace as dc_replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

# ======================================================================
# 1. IMPORTS AND CONSTANTS
# ======================================================================

try:
    from google.oauth2 import service_account
    from googleapiclient.discovery import build
    from googleapiclient.errors import HttpError
    from google.api_core import exceptions as gexc

    from google.cloud import compute_v1
    from google.cloud import storage
    from google.cloud import container_v1
    from google.cloud import bigquery
    from google.cloud import pubsub_v1
    from google.cloud import secretmanager

    from openpyxl import Workbook
    from openpyxl.chart import BarChart, PieChart, Reference
    from openpyxl.chart.label import DataLabelList
    from openpyxl.chart.series import DataPoint
    from openpyxl.formatting.rule import CellIsRule
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.page import PageMargins
    from openpyxl.worksheet.properties import PageSetupProperties
except ImportError as _import_error:  # pragma: no cover - environment problem
    sys.exit(
        f"Missing dependency '{_import_error.name}'. "
        "Install the requirements with: pip install -r requirements.txt"
    )

log = logging.getLogger("gcp_audit")

__version__ = "3.5.0"

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
PUBLIC_PRINCIPALS = ("allUsers", "allAuthenticatedUsers")
PRIVILEGED_PRIMITIVE_ROLES = ("roles/owner", "roles/editor")

DEFAULT_OUTPUT = "gcp_security_audit.xlsx"
DEFAULT_PROJECT_WORKERS = 10   # same as the original scanner
DEFAULT_SERVICE_WORKERS = 6    # same as the original scanner

# Retry settings (read at call time so tests can change them).
RETRY_MAX_ATTEMPTS = 5
RETRY_BASE_DELAY = 1.0
RETRY_MAX_DELAY = 30.0
_sleep = time.sleep  # indirection so tests do not really sleep


class Status:
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"
    SKIPPED = "SKIPPED"


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

    RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFORMATIONAL": 0}


class FindingType:
    """What kind of statement a finding makes. Severity says how much it matters; type says how sure we are of what it is."""
    CONFIRMED = "Confirmed misconfiguration"        # the collected configuration deviates from a clear baseline
    POTENTIAL = "Potential risk"                    # exposure or capability that needs a human decision
    OBSERVATION = "Informational observation"       # worth knowing, not a weakness by itself
    HARDENING = "Hardening recommendation"          # resilience / defence-in-depth, not a vulnerability by itself
    LIMITATION = "Assessment limitation"            # the scanner could not assess this (permissions, API, evidence)

    ALL = (CONFIRMED, POTENTIAL, OBSERVATION, HARDENING, LIMITATION)


_SEVERITY_ORDER = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def lower_severity(severity, steps=1, floor="LOW"):
    """Move a severity down by `steps`, but never below `floor` (and never raise a severity that is already lower)."""
    index = _SEVERITY_ORDER.index(severity)
    return _SEVERITY_ORDER[min(index, max(index - steps, _SEVERITY_ORDER.index(floor)))]


# Rows for resources that are listed but not security-assessed yet.
# Status UNKNOWN means "no evidence-based check exists", never "passed".
INVENTORY_STATUS = Status.UNKNOWN
INVENTORY_SEVERITY = Severity.INFORMATIONAL
INVENTORY_COMMENT = "Inventory only - no security check performed"

# Placeholder for a detail that is not security relevant and not collected yet.
NOT_COLLECTED = "-"
# Placeholder for a security relevant detail that was not (or could not be) collected.
UNKNOWN = "UNKNOWN"


@dataclass
class Settings:
    """Assessment thresholds and context. Set from the command line in main()."""
    key_max_age_days: int = 90                 # user-managed service account keys older than this fail
    dormant_days: int = 90                     # no authentication for this long = potentially dormant
    allowed_domains: Tuple[str, ...] = ()      # identity domains treated as internal (--allowed-domains)


SETTINGS = Settings()
CONSUMER_DOMAINS = ("gmail.com", "googlemail.com")   # personal Google accounts, never an organisation


# ======================================================================
# 2. UTILITIES
# ======================================================================

_REDACTIONS = [
    (re.compile(r"ya29\.[A-Za-z0-9_\-\.]+"), "[REDACTED_TOKEN]"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "[REDACTED_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S),
     "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"(?i)(access_token|private_key|client_secret|password)(\"?\s*[:=]\s*\"?)[^\s\",}]+"),
     r"\1\2[REDACTED]"),
]
_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def redact(text):
    """Remove credential-looking material from text destined for logs or reports."""
    text = str(text)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFormatter(logging.Formatter):
    """Log formatter that scrubs credential-looking text, including tracebacks."""

    def format(self, record):
        return redact(super().format(record))


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _utcnow():
    return datetime.now(timezone.utc)      # indirection so tests can fix the clock


_TS = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_ts(value):
    """RFC 3339 timestamp (as returned by Google APIs) -> aware datetime, or None if unparseable."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    m = _TS.match(str(value or "").strip())
    if not m:
        return None
    day, clock, frac, tz = m.groups()
    frac = (frac or "0")[:6].ljust(6, "0")
    if tz in (None, "Z"):
        tz = "+00:00"
    elif ":" not in tz:
        tz = tz[:3] + ":" + tz[3:]
    try:
        return datetime.fromisoformat(f"{day}T{clock}.{frac}{tz}")
    except ValueError:
        return None


def days_since(ts):
    return (_utcnow() - ts).days


def get_path(obj, path, default=None):
    """Safe attribute navigation: get_path(c, "a.b.c") -> default if any step is missing/None."""
    for part in path.split("."):
        if obj is None:
            return default
        obj = getattr(obj, part, None)
    return default if obj is None else obj


def excel_safe(v):

    if isinstance(v, (dict, list, set, tuple)):
        v = str(v)

    if isinstance(v, datetime):
        if v.tzinfo:
            return v.replace(tzinfo=None)

    if isinstance(v, str):
        return _ILLEGAL_XML.sub("", v)

    return v


def style_header(ws, row=1):
    """Navy header band with white bold text (the original helper only made the text bold)."""
    for c in ws[row]:
        if c.value is None:
            continue
        c.font = Font(name="Calibri", bold=True, size=11, color="FFFFFF")
        c.fill = PatternFill(start_color="1B2A41", end_color="1B2A41", fill_type="solid")
        c.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True)
        c.border = Border(*(Side(style="thin", color="D5DCE6"),) * 4)
    ws.row_dimensions[row].height = 30


# ======================================================================
# 3. ERRORS, RETRY, RATE LIMITING, PAGINATION
# ======================================================================

class ErrorKind:
    PERMISSION_DENIED = "PERMISSION_DENIED"
    API_DISABLED = "API_DISABLED"
    AUTH = "AUTH"
    NOT_FOUND = "NOT_FOUND"
    QUOTA = "QUOTA"
    TRANSIENT = "TRANSIENT"
    OTHER = "OTHER"

    RETRYABLE = ("QUOTA", "TRANSIENT")


_API_DISABLED_MARKERS = (
    "accessnotconfigured", "service_disabled", "has not been used in project",
    "api has not been used", "is not enabled", "it is disabled",
)
_QUOTA_MARKERS = (
    "ratelimitexceeded", "userratelimitexceeded", "quotaexceeded",
    "resource_exhausted", "rate_limit_exceeded",
)


def _http_status(exc):
    if isinstance(exc, HttpError):
        try:
            return int(exc.resp.status)
        except (AttributeError, TypeError, ValueError):
            return None
    if isinstance(exc, gexc.GoogleAPICallError):
        try:
            return int(exc.code)
        except (TypeError, ValueError):
            return None
    return None


def _error_text(exc):
    if isinstance(exc, HttpError):
        try:
            body = exc.content.decode("utf-8", "replace")
        except Exception:
            body = ""
        return (body + " " + str(exc)).lower()
    return str(exc).lower()


def classify_error(exc):
    """Map an exception from a GCP call to an ErrorKind."""
    status = _http_status(exc)
    text = _error_text(exc)

    if status == 401 or isinstance(exc, gexc.Unauthenticated):
        return ErrorKind.AUTH
    if status == 403:
        if any(m in text for m in _API_DISABLED_MARKERS):
            return ErrorKind.API_DISABLED
        if any(m in text for m in _QUOTA_MARKERS):
            return ErrorKind.QUOTA
        return ErrorKind.PERMISSION_DENIED
    if status == 404:
        return ErrorKind.NOT_FOUND
    if status == 429:
        return ErrorKind.QUOTA
    if status in (500, 502, 503, 504):
        return ErrorKind.TRANSIENT
    if isinstance(exc, (gexc.RetryError, ConnectionError, TimeoutError)):
        return ErrorKind.TRANSIENT
    return ErrorKind.OTHER


def describe_error(exc):
    """Short, credential-free description of an exception for reports."""
    message = None
    status = _http_status(exc)
    if isinstance(exc, HttpError):
        try:
            message = json.loads(exc.content.decode("utf-8", "replace"))["error"]["message"]
        except Exception:
            message = None
    if message is None:
        message = getattr(exc, "message", None) or str(exc) or exc.__class__.__name__
    message = " ".join(str(message).split())[:300]
    prefix = f"HTTP {status}: " if status else ""
    return redact(prefix + message)


_PERMISSION_DENIED = re.compile(
    r"[Pp]ermissions?\s+'?([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)'?\s+denied(?:\s+on\s+(?:resource\s+)?'([^']+)')?")
_PERMISSION_REQUIRED = re.compile(
    r"(?:with|has|requires?|needs?)\s+(?:the\s+)?'?([a-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)'?\s+permission")


def extract_permission(message):
    """(permission, resource) when an API error message names them, else ("", "")."""
    m = _PERMISSION_DENIED.search(message or "")
    if m:
        return m.group(1), m.group(2) or ""
    m = _PERMISSION_REQUIRED.search(message or "")
    return (m.group(1), "") if m else ("", "")


@dataclass
class CollectionIssue:
    """A read that failed. Failed reads are evidence of an assessment gap, never of a misconfiguration."""
    kind: str
    message: str
    scope: str = ""
    permission: str = ""        # the missing permission, only when the API error names it
    resource: str = ""          # the resource it was missing on, only when the API error names it

    @property
    def status(self):
        return Status.SKIPPED if self.kind == ErrorKind.API_DISABLED else Status.ERROR

    @property
    def comment(self):
        labels = {
            ErrorKind.PERMISSION_DENIED: "Permission denied",
            ErrorKind.API_DISABLED: "API not enabled",
            ErrorKind.AUTH: "Authentication failed",
            ErrorKind.NOT_FOUND: "Not found",
            ErrorKind.QUOTA: "Quota/rate limit exceeded",
            ErrorKind.TRANSIENT: "Service unavailable",
            ErrorKind.OTHER: "Read failed",
        }
        return f"{labels.get(self.kind, 'Read failed')}: {self.message}"


def issue_from_exception(exc, scope=""):
    message = describe_error(exc)
    permission, resource = extract_permission(message)
    return CollectionIssue(classify_error(exc), message, scope, permission, resource)


_CAUSE_LABELS = {
    ErrorKind.PERMISSION_DENIED: "Permission denied", ErrorKind.API_DISABLED: "API not enabled",
    ErrorKind.AUTH: "Authentication failed", ErrorKind.NOT_FOUND: "Not found",
    ErrorKind.QUOTA: "Quota or rate limit", ErrorKind.TRANSIENT: "Service unavailable",
    ErrorKind.OTHER: "Read failed"}


def cause_label(kind):
    return _CAUSE_LABELS.get(kind, "Read failed")


def call_with_retry(fn, *args, **kwargs):
    """Call fn, retrying quota and transient errors with exponential backoff and jitter."""
    attempt = 0
    while True:
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            kind = classify_error(exc)
            attempt += 1
            if kind not in ErrorKind.RETRYABLE or attempt >= RETRY_MAX_ATTEMPTS:
                raise
            delay = min(RETRY_MAX_DELAY, RETRY_BASE_DELAY * (2 ** (attempt - 1)))
            delay *= random.uniform(0.5, 1.0)
            log.debug("retry %d after %s (%s): sleeping %.1fs", attempt, kind, describe_error(exc), delay)
            _sleep(delay)


class RateLimiter:
    """Global minimum spacing between API calls. per_second <= 0 disables it."""

    def __init__(self, per_second=0.0):
        self.interval = (1.0 / per_second) if per_second and per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def acquire(self):
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            wait = self._next - now
            self._next = max(now, self._next) + self.interval
        if wait > 0:
            time.sleep(wait)


_rate_limiter = RateLimiter(0.0)


def set_rate_limit(per_second):
    global _rate_limiter
    _rate_limiter = RateLimiter(per_second)


def api_call(fn, *args, **kwargs):
    """Rate-limited, retried API call."""
    _rate_limiter.acquire()
    return call_with_retry(fn, *args, **kwargs)


def paged_execute(resource, request, items_key, next_method="list_next"):
    """Yield every item of a googleapiclient request, following all pages.

    next_method is the discovery client's pager (list_next for list calls, query_next for query calls).
    """
    while request is not None:
        response = api_call(request.execute)
        for item in response.get(items_key) or []:
            yield item
        list_next = getattr(resource, next_method, None)
        request = list_next(request, response) if list_next else None


class Memo:
    """Thread-safe compute-once cache. Failures are cached too, so a denied call is not repeated."""

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = {}

    def get(self, key, compute):
        with self._lock:
            entry = self._entries.setdefault(key, {"lock": threading.Lock(), "done": False})
        with entry["lock"]:
            if not entry["done"]:
                try:
                    entry["value"] = compute()
                except Exception as exc:
                    entry["error"] = exc
                entry["done"] = True
        if "error" in entry:
            raise entry["error"]
        return entry["value"]

    def clear(self):
        with self._lock:
            self._entries.clear()


# Evidence shared by several services (project IAM policy, role definitions, service account
# inventory, activity history) is read once per scan.
_MEMO = Memo()


# ======================================================================
# 4. DATA MODEL
# ======================================================================

@dataclass
class CloudResource:
    """Normalised asset. Provider-specific details live in `properties`."""
    id: str
    type: str
    name: str
    project: str
    location: Optional[str] = None
    source: str = ""                       # API that produced the evidence
    properties: Dict[str, Any] = field(default_factory=dict)
    errors: Dict[str, CollectionIssue] = field(default_factory=dict)   # property -> failed read
    collected_at: str = field(default_factory=now_iso)


@dataclass
class Evidence:
    source: str
    resource: str
    attribute: str
    value: Any
    collected_at: str = ""


@dataclass
class CheckResult:
    status: str
    comment: str = ""
    evidence: List[Evidence] = field(default_factory=list)
    confidence: Optional[str] = None
    severity: Optional[str] = None      # context-adjusted severity; the check's own severity when unset
    kind: Optional[str] = None          # FindingType override; derived from the status when unset
    context: str = ""                   # why this matters for this particular resource or principal


@dataclass
class Collection:
    """What a collector returns: the resources it read plus any reads that failed."""
    resources: List[CloudResource] = field(default_factory=list)
    issues: List[CollectionIssue] = field(default_factory=list)


@dataclass
class Finding:
    """Normalised finding (internal). Feeds the Excel report; fields that do not apply stay empty."""
    id: str
    title: str
    category: str
    subcategory: str = ""
    cloud: str = "GCP"
    severity: str = Severity.INFORMATIONAL
    status: str = Status.UNKNOWN
    risk_score: Optional[int] = None
    description: str = ""
    why_it_matters: str = ""
    attack_scenario: str = ""
    affected_resources: List[str] = field(default_factory=list)
    evidence: List[dict] = field(default_factory=list)
    recommendation: str = ""
    remediation_steps: List[str] = field(default_factory=list)
    cli_fix: Optional[str] = None
    terraform_fix: Optional[str] = None
    cloudformation_fix: Optional[str] = None
    arm_bicep_fix: Optional[str] = None
    api_fix: Optional[str] = None
    documentation: List[str] = field(default_factory=list)
    mitre_attack: List[str] = field(default_factory=list)
    cis_mapping: List[str] = field(default_factory=list)
    nist_mapping: List[str] = field(default_factory=list)
    pci_mapping: List[str] = field(default_factory=list)
    cwe: List[str] = field(default_factory=list)
    cve: List[str] = field(default_factory=list)
    confidence: str = "HIGH"
    estimated_effort: Optional[str] = None
    references: List[str] = field(default_factory=list)
    project: str = ""
    comment: str = ""
    finding_type: str = ""
    location: str = ""
    resource_name: str = ""
    resource_type: str = ""
    docs_url: str = ""
    group_key: str = ""
    context: str = ""
    group_detail: str = ""

    def to_dict(self):
        return asdict(self)


# ======================================================================
# 5. CHECK REGISTRY
# ======================================================================

@dataclass(frozen=True)
class CheckDef:
    id: str
    name: str
    category: str
    subcategory: str
    description: str
    resource_types: Tuple[str, ...]
    severity: str
    evaluate: Callable
    evidence_requirements: str
    remediation: str
    why_it_matters: str = ""
    confidence: str = "HIGH"
    compliance: Dict[str, List[str]] = field(default_factory=dict)   # framework -> control ids (Phase 2+)
    mitre: Tuple[str, ...] = ()
    advisory: bool = False     # optional telemetry: if its data is unavailable the row status is not downgraded
    warning_kind: str = "Potential risk"     # FindingType of this check's WARNING results
    docs: str = ""                           # Google Cloud documentation for the control
    group_by: Optional[str] = None           # resource property under which findings are grouped in the report


CHECKS: Dict[str, CheckDef] = {}


def register_check(*, id, name, category, subcategory, description, resource_types, severity,
                   evidence_requirements, remediation, why_it_matters="", confidence="HIGH",
                   compliance=None, mitre=(), advisory=False):
    """Decorator that registers fn(resource) -> CheckResult as a security check."""
    def decorator(fn):
        if id in CHECKS:
            raise ValueError(f"duplicate check id {id}")
        CHECKS[id] = CheckDef(
            id=id, name=name, category=category, subcategory=subcategory,
            description=description, resource_types=tuple(resource_types), severity=severity,
            evaluate=fn, evidence_requirements=evidence_requirements, remediation=remediation,
            why_it_matters=why_it_matters, confidence=confidence,
            compliance=compliance or {}, mitre=tuple(mitre), advisory=advisory,
        )
        return fn
    return decorator


def evidence_for(res, *fields):
    return [Evidence(res.source, res.id, f, res.properties.get(f), res.collected_at) for f in fields]


def missing_evidence(res, key):
    """Return a non-PASS/FAIL result when the evidence needed by a check is absent, else None.

    A failed read becomes ERROR (or SKIPPED if the API is off). Evidence that was never
    collected becomes UNKNOWN. Neither is ever reported as a pass or a fail.
    """
    issue = res.errors.get(key)
    if issue:
        return CheckResult(issue.status, issue.comment)
    if res.properties.get(key) is None:
        return CheckResult(Status.UNKNOWN, f"Evidence '{key}' was not collected")
    return None


def vm_state_class(status):
    """running | stopped | other | unknown, from a Compute Engine instance status."""
    s = (status or "").upper()
    if s == "RUNNING":
        return "running"
    if s in ("STOPPED", "TERMINATED", "SUSPENDED"):
        return "stopped"
    return "unknown" if not s else "other"


def _apply_state_context(check, res, result):
    """A weakness on a VM that is not running is still a weakness, but nothing is exposed right now."""
    if res.type != "compute_instance" or result.status not in (Status.FAIL, Status.WARNING):
        return result
    state, status = res.properties.get("state", "unknown"), res.properties.get("status") or "unknown"
    if state == "running":
        return result
    if state == "stopped":
        note = (f"The instance is {status}: the weakness remains in its configuration, but no workload is "
                "running or exposed until it is started.")
    elif state == "other":
        note = f"The instance is in transition ({status}), so it may be running again soon."
    else:
        note = "The instance state was not reported, so its operational exposure is unknown."
    result.context = f"{result.context} {note}".strip()
    if state in ("stopped", "other"):
        result.severity = lower_severity(result.severity or check.severity, 1)
    return result


def run_check(check, res):
    try:
        result = check.evaluate(res)
    except Exception as exc:  # a bug in a check must not take down the scan
        log.debug("check %s crashed on %s", check.id, res.id, exc_info=True)
        return CheckResult(Status.ERROR, f"Check could not be evaluated: {describe_error(exc)}")
    return _apply_state_context(check, res, result)


def effective_severity(check, result):
    return result.severity or check.severity


def finding_type(check, result):
    """FindingType for a check result ('' for results that are not findings)."""
    if result.kind:
        return result.kind
    if result.status == Status.FAIL:
        return FindingType.CONFIRMED
    if result.status == Status.WARNING:
        return check.warning_kind
    if result.status in (Status.ERROR, Status.SKIPPED, Status.UNKNOWN):
        return FindingType.LIMITATION
    return ""


def _text(result):
    if result.context and result.comment:
        return f"{result.comment} (Context: {result.context})"
    return result.comment or result.context


def evaluate_resource(check_ids, res):
    """Run every registered check that applies to this resource type."""
    out = []
    for cid in check_ids:
        check = CHECKS[cid]
        if res.type in check.resource_types:
            out.append((check, run_check(check, res)))
    return out


def summarize(results):
    """Collapse check results for one resource into (severity, status, comment) for a report row."""
    if not results:
        return INVENTORY_SEVERITY, INVENTORY_STATUS, INVENTORY_COMMENT

    # Advisory checks rely on optional telemetry (for example activity history). When that data is
    # unavailable the row is assessed on the remaining checks; the gap is still stored on the
    # finding and reflected as PARTIAL in the Scan Summary.
    counted = [(c, r) for c, r in results
               if not (c.advisory and r.status in (Status.ERROR, Status.UNKNOWN, Status.SKIPPED))]
    if not counted:
        return Severity.INFORMATIONAL, Status.UNKNOWN, results[0][1].comment
    results = counted

    def pick(status):
        return [(c, r) for c, r in results if r.status == status]

    # A row that reports a finding must not hide that other checks could not run.
    gaps = "; ".join(dict.fromkeys(r.comment for _, r in results
                                   if r.status in (Status.ERROR, Status.SKIPPED) and r.comment))
    note = f" (not assessed: {gaps})" if gaps else ""

    fails = pick(Status.FAIL)
    if fails:
        top = max(Severity.RANK[effective_severity(c, r)] for c, r in fails)
        worst = [(c, r) for c, r in fails if Severity.RANK[effective_severity(c, r)] == top]
        comments = "; ".join(dict.fromkeys(_text(r) for _, r in worst if _text(r)))
        return effective_severity(*worst[0]), Status.FAIL, comments + note

    for status in (Status.ERROR, Status.WARNING, Status.UNKNOWN, Status.SKIPPED):
        hits = pick(status)
        if hits:
            comments = "; ".join(dict.fromkeys(_text(r) for _, r in hits if _text(r)))
            severity = Severity.INFORMATIONAL
            if status == Status.WARNING:
                severity = max((effective_severity(c, r) for c, r in hits), key=Severity.RANK.get)
                comments += note
            return severity, status, comments

    if all(r.status == Status.NOT_APPLICABLE for _, r in results):
        return Severity.INFORMATIONAL, Status.NOT_APPLICABLE, ""
    return Severity.LOW, Status.PASS, ""


def build_finding(check, result, res):
    reportable = result.status in (Status.FAIL, Status.WARNING)
    return Finding(
        id=check.id, title=check.name, category=check.category, subcategory=check.subcategory,
        severity=effective_severity(check, result) if reportable else Severity.INFORMATIONAL,
        status=result.status, description=check.description,
        why_it_matters=" ".join(x for x in (check.why_it_matters, result.context) if x),
        affected_resources=[res.id], evidence=[asdict(e) for e in result.evidence],
        recommendation=check.remediation, mitre_attack=list(check.mitre),
        confidence=result.confidence or check.confidence, project=res.project,
        comment=result.comment, finding_type=finding_type(check, result), location=res.location or "",
        resource_name=res.name, resource_type=res.type, docs_url=check.docs,
        group_key=str(res.properties.get(check.group_by, "")) if check.group_by else "",
        context=result.context,
        group_detail=str(res.properties.get("vpc_type", "")) if check.group_by else "",
    )


# ======================================================================
# 6. REPORT LAYOUTS (legacy worksheet column layouts)
# ======================================================================

@dataclass(frozen=True)
class SheetLayout:
    key: str
    headers: Tuple[str, ...]
    severity: int          # column index of Severity
    status: int            # column index of the PASS/FAIL style status
    comment: int           # column index of Comment
    sheet: Optional[str] = None     # worksheet name; None -> section of "Other Services"
    title: str = ""        # section title inside "Other Services"
    extra: bool = False    # sheet added after the original ones (written after "Other Services")


def _L(key, headers, sev, status, comment, sheet=None, title="", extra=False):
    return SheetLayout(key, tuple(headers), sev, status, comment, sheet, title, extra)


LAYOUTS: Dict[str, SheetLayout] = {l.key: l for l in [
    _L("iam", ["S.No", "Project", "Principal", "Member Type", "Role", "Scope", "Condition", "Severity",
               "Status", "Comment", "Customer Comment"], 7, 8, 9, sheet="IAM"),
    _L("compute", ["S.No", "Project", "Instance Name", "Instance ID", "Machine Type", "Zone", "Status",
                   "Public IP", "Service Account", "Shielded VM", "OS Login", "Deletion Protection",
                   "Creation Time", "SSH Keys", "Severity", "Status", "Comment", "Customer Comment"],
       14, 15, 16, sheet="Compute Engine"),
    _L("vpc", ["S.No", "Project", "Network", "Subnet", "Region", "CIDR", "Private Access", "Flow Logs",
               "Firewall Count", "Severity", "Status", "Comment", "Customer Comment"],
       9, 10, 11, sheet="VPC Networking"),
    _L("storage", ["S.No", "Project", "Bucket", "Location Type", "Location", "Created", "Class", "Public",
                   "Access", "Protection", "Retention", "Uniform Access", "Versioning", "Logging",
                   "Encryption", "Severity", "Status", "Comment", "Customer Comment"],
       15, 16, 17, sheet="Cloud Storage"),
    _L("gke", ["S.No", "Project", "Cluster Name", "Location", "Status", "Fleet", "Nodes", "vCPU", "Memory",
               "Version", "Private", "Network Policy", "Workload Identity", "Node Count", "Cluster Status",
               "Severity", "Status", "Comment", "Customer Comment"],
       15, 16, 17, sheet="GKE"),
    _L("load_balancers", ["S.No", "Project", "Name", "Type", "IP", "Protocol", "Backend", "Region",
                          "Severity", "Status", "Comment", "Customer Comment"],
       8, 9, 10, sheet="Load Balancers"),
    _L("logging_monitoring", ["S.No", "Project", "Service", "Status", "Result", "Severity", "Comment",
                              "Customer Comment"], 5, 4, 6, sheet="Logging & Monitoring"),
    # Sections of the "Other Services" sheet
    _L("cloud_functions", ["S.No", "Project", "Name", "Region", "Severity", "Status", "Comment"],
       4, 5, 6, title="Cloud Functions"),
    _L("cloud_run", ["S.No", "Project", "Service", "URL", "Severity", "Status", "Comment"],
       4, 5, 6, title="Cloud Run"),
    _L("bigquery", ["S.No", "Project", "Dataset", "Region", "Severity", "Status", "Comment"],
       4, 5, 6, title="BigQuery"),
    _L("pubsub", ["S.No", "Project", "Topic", "Severity", "Status", "Comment"],
       3, 4, 5, title="Pub/Sub"),
    _L("secret", ["S.No", "Project", "Secret", "Severity", "Status", "Comment"],
       3, 4, 5, title="Secret Manager"),
    # Region header added: the original header row omitted it, shifting every label one column.
    _L("artifact", ["S.No", "Project", "Repository", "Format", "Region", "Severity", "Status", "Comment"],
       5, 6, 7, title="Artifact Registry"),
    _L("dns", ["S.No", "Project", "Zone", "DNS Name", "Severity", "Status", "Comment"],
       4, 5, 6, title="Cloud DNS"),
    _L("scheduler", ["S.No", "Project", "Job", "Region", "Schedule", "Severity", "Status", "Comment"],
       5, 6, 7, title="Scheduler"),
    _L("tasks", ["S.No", "Project", "Queue", "Region", "State", "Severity", "Status", "Comment"],
       5, 6, 7, title="Cloud Tasks"),
    # Phase 2 sheets (identity and IAM). Appended after the original sheets.
    _L("iam_principals", ["S.No", "Project", "Principal", "Principal Class", "Member Type", "Roles",
                          "Conditional Roles", "Unassessed Roles", "Escalation Paths", "Impersonation", "Domain",
                          "Severity", "Status", "Comment", "Customer Comment"], 11, 12, 13,
       sheet="IAM Principals", extra=True),
    _L("service_accounts", ["S.No", "Project", "Service Account", "Display Name", "Type", "Disabled",
                            "User-Managed Keys", "Oldest Key Age (days)", "Google-Managed Keys",
                            "Last Authentication", "Impersonators", "Severity", "Status", "Comment",
                            "Customer Comment"], 11, 12, 13, sheet="Service Accounts", extra=True),
    _L("service_account_keys", ["S.No", "Project", "Service Account", "Key ID", "Created", "Expires",
                                "Age (days)", "Disabled", "Last Authentication", "Severity", "Status",
                                "Comment", "Customer Comment"], 9, 10, 11, sheet="SA Keys", extra=True),
    # Phase 3 sheets (network, compute, storage detail). Appended after the identity sheets.
    _L("firewall_rules", ["S.No", "Project", "Rule", "Network", "Direction", "Action", "Priority",
                          "Sources / Destinations", "Targets", "Protocols / Ports", "Logging", "Disabled",
                          "Applies To", "Exposure", "Severity", "Status", "Comment", "Customer Comment"],
       14, 15, 16, sheet="Firewall Rules", extra=True),
    _L("subnets", ["S.No", "Project", "Network", "VPC Type", "Subnet", "Region", "CIDR", "Purpose",
                   "Private Google Access", "Flow Logs", "Severity", "Status", "Comment", "Customer Comment"],
       10, 11, 12, sheet="Subnets", extra=True),
    _L("disks", ["S.No", "Project", "Disk", "Zone", "Size (GB)", "Type", "State", "Attached To", "Encryption",
                 "Severity", "Status", "Comment", "Customer Comment"], 9, 10, 11, sheet="Disks", extra=True),
    _L("snapshots_images", ["S.No", "Project", "Name", "Kind", "Created", "Encryption", "Public", "Severity",
                            "Status", "Comment", "Customer Comment"], 7, 8, 9, sheet="Snapshots & Images", extra=True),
]}


def error_row(layout, project, label, severity, status, comment):
    """A row in the sheet's own layout that records a failed or skipped scan."""
    row = [NOT_COLLECTED] * len(layout.headers)
    row[0] = 0
    row[1] = project
    row[2] = label
    row[layout.severity] = severity
    row[layout.status] = status
    row[layout.comment] = comment
    if layout.headers[-1] == "Customer Comment":
        row[-1] = ""
    return row


# ======================================================================
# 7. GCP COLLECTORS (provider-specific, read-only)
# ======================================================================

def _resource(project, rtype, name, source, location=None, **props):
    return CloudResource(id=f"gcp://{project}/{rtype}/{name}", type=rtype, name=name,
                         project=project, location=location, source=source, properties=props)


# ---- identity and IAM evidence (read once per scan, shared by several services) ----

PRIMITIVE_ROLES = ("roles/owner", "roles/editor", "roles/viewer")

_DEFAULT_COMPUTE_SA = re.compile(r"^\d+-compute@developer\.gserviceaccount\.com$")
_DEFAULT_APPENGINE_SA = re.compile(r"^[a-z][a-z0-9\-]*@appspot\.gserviceaccount\.com$")
_GOOGLE_AGENT_SA = re.compile(
    r"(^service-\d+@.+\.iam\.gserviceaccount\.com$)|(@gcp-sa-[a-z0-9\-]+\.iam\.gserviceaccount\.com$)"
    r"|(@cloudservices\.gserviceaccount\.com$)|(^\d+@cloudbuild\.gserviceaccount\.com$)")
_USER_SA = re.compile(r"^([^@]+)@([a-z][a-z0-9\-]*)\.iam\.gserviceaccount\.com$")
_ACTIVITY_NAME = re.compile(r"/serviceAccounts/([^/]+)(?:/keys/([^/]+))?$")


def sa_kind(email):
    """default_compute | default_appengine | google_agent | user_managed | other (by email pattern)."""
    e = (email or "").lower()
    if _DEFAULT_COMPUTE_SA.match(e):
        return "default_compute"
    if _DEFAULT_APPENGINE_SA.match(e):
        return "default_appengine"
    if _GOOGLE_AGENT_SA.search(e):
        return "google_agent"
    if _USER_SA.match(e):
        return "user_managed"
    return "other"


def role_kind(role):
    if role in PRIMITIVE_ROLES:
        return "primitive"
    if role.startswith("roles/"):
        return "predefined"
    if role.startswith(("projects/", "organizations/")):
        return "custom"
    return "unknown"


def role_scope(role):
    """primitive | predefined | project | organization | unknown: where a role is defined."""
    if role in PRIMITIVE_ROLES:
        return "primitive"
    if role.startswith("roles/"):
        return "predefined"
    if role.startswith("projects/"):
        return "project"
    if role.startswith("organizations/"):
        return "organization"
    return "unknown"


def _role_scope_resource(role):
    """'organizations/123' or 'projects/my-project' for a custom role name, else ''."""
    parts = role.split("/")
    return "/".join(parts[:2]) if role_scope(role) in ("project", "organization") and len(parts) >= 2 else ""


_ROLE_SCOPE_LABEL = {"organization": "organization-level custom role", "project": "project-level custom role",
                     "predefined": "predefined role", "primitive": "primitive role"}


def describe_unread_role(role, issue):
    """Plain statement of why a role's permission set could not be assessed, with the scope and any named permission."""
    label = _ROLE_SCOPE_LABEL.get(role_scope(role), "role")
    if issue is None:
        return f"{label} {role}: the role definition was not returned"
    why = issue.comment
    if issue.permission and issue.permission not in issue.message:
        why += f" [missing permission: {issue.permission}" + (f" on {issue.resource}" if issue.resource else "") + "]"
    elif not issue.permission and _role_scope_resource(role):
        why += (f" [inaccessible scope: {_role_scope_resource(role)}; the API did not name the missing permission]")
    return f"{label} {role}: {why}"


@dataclass
class RoleInfo:
    name: str
    kind: str
    permissions: Optional[List[str]] = None      # None = could not be read
    issue: Optional[CollectionIssue] = None
    scope: str = ""                              # primitive / predefined / project / organization


def _fetch_role(iam, role):
    kind = role_kind(role)
    try:
        if role.startswith("projects/"):
            request = iam.projects().roles().get(name=role)
        elif role.startswith("organizations/"):
            request = iam.organizations().roles().get(name=role)
        else:
            request = iam.roles().get(name=role)
        resp = api_call(request.execute)
    except Exception as exc:
        return RoleInfo(role, kind, issue=issue_from_exception(exc, role), scope=role_scope(role))
    if not isinstance(resp, dict) or "name" not in resp:
        return RoleInfo(role, kind, issue=CollectionIssue(
            ErrorKind.OTHER, "the role definition was not returned", role), scope=role_scope(role))
    return RoleInfo(role, kind, permissions=sorted(resp.get("includedPermissions") or []), scope=role_scope(role))


def _iam_analysis(project, credentials):
    """(project IAM policy, {role: RoleInfo}) read once per project; role definitions once per scan."""
    def load():
        crm = build("cloudresourcemanager", "v1", credentials=credentials)
        # Policy version 3 is required for the API to return IAM Conditions.
        request = crm.projects().getIamPolicy(
            resource=project, body={"options": {"requestedPolicyVersion": 3}})
        policy = api_call(request.execute)
        iam = build("iam", "v1", credentials=credentials)
        roles = {}
        for role in sorted({b["role"] for b in policy.get("bindings", [])}):
            roles[role] = _MEMO.get(("role", id(credentials), role), lambda r=role: _fetch_role(iam, r))
        return policy, roles
    return _MEMO.get(("iam", id(credentials), project), load)


def collect_iam(project, credentials):
    policy, roles = _iam_analysis(project, credentials)
    out = Collection()
    for b in policy.get("bindings", []):
        role = b["role"]
        condition = b.get("condition")
        info = roles.get(role)
        for m in b.get("members", []):
            res = _resource(
                project, "iam_binding", f"{role}|{m}", "cloudresourcemanager.projects.getIamPolicy",
                member=m, member_type=m.split(":")[0], role=role, scope="Project",
                condition=(condition.get("title") or "Yes") if condition else "No",
                has_condition=bool(condition),
                condition_expression=(condition or {}).get("expression"),
                role_kind=role_kind(role), role_scope=role_scope(role),
                role_permissions=info.permissions if info else None)
            # Only custom roles are evaluated per binding, so only they need the definition.
            if info and info.issue and res.properties["role_kind"] == "custom":
                res.errors["role_permissions"] = info.issue
            out.resources.append(res)
    return out


def collect_iam_principals(project, credentials):
    """One resource per principal with the union of permissions it holds through project-level bindings."""
    policy, roles = _iam_analysis(project, credentials)
    grants = {}
    for b in policy.get("bindings", []):
        condition = b.get("condition")
        for m in b.get("members", []):
            grants.setdefault(m, []).append({
                "role": b["role"], "conditional": bool(condition),
                "condition": ((condition.get("title") or "Yes") if condition else None)})
    out = Collection()
    for member, items in grants.items():
        unconditional, conditional, unreadable = set(), set(), []
        first_issue = None
        for g in items:
            info = roles.get(g["role"])
            if info is None or info.permissions is None:
                unreadable.append(g["role"])
                first_issue = first_issue or (info.issue if info else None)
                continue
            (conditional if g["conditional"] else unconditional).update(info.permissions)
        res = _resource(
            project, "iam_principal", member,
            "cloudresourcemanager.projects.getIamPolicy + iam.roles.get",
            member=member, member_type=member.split(":")[0], grants=items,
            permissions=unconditional, conditional_permissions=conditional - unconditional,
            unreadable_roles=sorted(set(unreadable)),
            unreadable_detail=[{"role": r, "scope": role_scope(r),
                                "text": describe_unread_role(r, roles[r].issue if r in roles else None)}
                               for r in sorted(set(unreadable))])
        if unreadable:
            res.errors["permissions"] = first_issue or CollectionIssue(
                ErrorKind.OTHER, "role permissions could not be read")
        out.resources.append(res)
    return out


def _activity(project, credentials, activity_type):
    """Policy Analyzer last-authentication records: ({(email, key id or None): record}, issue)."""
    def load():
        try:
            pa = build("policyanalyzer", "v1", credentials=credentials)
            activities = pa.projects().locations().activityTypes().activities()
            request = activities.query(
                parent=f"projects/{project}/locations/global/activityTypes/{activity_type}", pageSize=1000)
            records = {}
            for a in paged_execute(activities, request, "activities", next_method="query_next"):
                m = _ACTIVITY_NAME.search(a.get("fullResourceName", ""))
                if not m:
                    continue
                period = a.get("observationPeriod") or {}
                records[(m.group(1).lower(), m.group(2))] = {
                    "last": (a.get("activity") or {}).get("lastAuthenticatedTime"),
                    "start": period.get("startTime"), "end": period.get("endTime")}
            return records, None
        except Exception as exc:
            return None, issue_from_exception(exc, activity_type)
    return _MEMO.get(("activity", id(credentials), project, activity_type), load)


def _sa_inventory(project, credentials):
    """Service accounts with their keys and their own IAM policy, read once per project."""
    def load():
        iam = build("iam", "v1", credentials=credentials)
        accounts = iam.projects().serviceAccounts()
        items = []
        for sa in paged_execute(accounts, accounts.list(name=f"projects/{project}", pageSize=100), "accounts"):
            email = sa["email"]
            name = f"projects/{project}/serviceAccounts/{email}"
            entry = {"sa": sa, "keys": None, "keys_issue": None, "policy": None, "policy_issue": None}
            try:
                entry["keys"] = api_call(accounts.keys().list(name=name).execute).get("keys", [])
            except Exception as exc:
                entry["keys_issue"] = issue_from_exception(exc, email)
            try:
                # This method takes the policy version as a query parameter (no request body).
                entry["policy"] = api_call(accounts.getIamPolicy(
                    resource=name, options_requestedPolicyVersion=3).execute)
            except Exception as exc:
                entry["policy_issue"] = issue_from_exception(exc, email)
            items.append(entry)
        return items
    return _MEMO.get(("sa", id(credentials), project), load)


def _key_id(key):
    return key.get("name", "").split("/")[-1]


def collect_service_accounts(project, credentials):
    inventory = _sa_inventory(project, credentials)
    activity, activity_issue = (_activity(project, credentials, "serviceAccountLastAuthentication")
                                if inventory else ({}, None))
    out = Collection()
    for e in inventory:
        sa, email = e["sa"], e["sa"]["email"]
        res = _resource(
            project, "service_account", email, "iam.serviceAccounts.list",
            display_name=sa.get("displayName", ""), unique_id=sa.get("uniqueId"),
            disabled=bool(sa.get("disabled")), kind=sa_kind(email),
            user_keys=None, google_keys=None, oldest_key_age_days=None, policy_members=None,
            activity=None, activity_checked=activity is not None)

        if e["keys_issue"]:
            res.errors["user_keys"] = e["keys_issue"]
        else:
            keys = e["keys"] or []
            user = [k for k in keys if k.get("keyType") == "USER_MANAGED"]
            system = [k for k in keys if k.get("keyType") == "SYSTEM_MANAGED"]
            if len(user) + len(system) != len(keys):
                res.errors["user_keys"] = CollectionIssue(
                    ErrorKind.OTHER, "the API did not report the type of every key", email)
            else:
                res.properties["user_keys"] = len(user)
                res.properties["google_keys"] = len(system)
                # Oldest key that can still be used: disabled and expired keys are not a live credential.
                now = _utcnow()
                live = [k for k in user if not k.get("disabled")
                        and not (parse_ts(k.get("validBeforeTime")) or now) < now]
                ages = [days_since(t) for t in (parse_ts(k.get("validAfterTime")) for k in live) if t]
                res.properties["oldest_key_age_days"] = max(ages) if ages else None

        if e["policy_issue"]:
            res.errors["policy_members"] = e["policy_issue"]
        else:
            res.properties["policy_members"] = [
                {"role": b["role"], "member": m, "conditional": bool(b.get("condition"))}
                for b in (e["policy"] or {}).get("bindings", []) for m in b.get("members", [])]

        if activity_issue:
            res.errors["activity"] = activity_issue
        elif activity is not None:
            res.properties["activity"] = activity.get((email.lower(), None))
        out.resources.append(res)
    return out


def collect_service_account_keys(project, credentials):
    """User-managed keys only. Google-managed keys are rotated by Google and are only counted."""
    inventory = _sa_inventory(project, credentials)
    user_keys = [(e["sa"]["email"], k) for e in inventory for k in (e["keys"] or [])
                 if k.get("keyType") == "USER_MANAGED"]
    activity, activity_issue = (_activity(project, credentials, "serviceAccountKeyLastAuthentication")
                                if user_keys else ({}, None))
    out = Collection()
    for e in inventory:
        if e["keys_issue"]:
            first = e["keys_issue"]
            out.issues.append(CollectionIssue(first.kind, f"{e['sa']['email']}: {first.message}"))
    for email, k in user_keys:
        key_id = _key_id(k)
        created = k.get("validAfterTime")
        ts = parse_ts(created)
        res = _resource(
            project, "service_account_key", f"{email}/{key_id}", "iam.serviceAccounts.keys.list",
            sa_email=email, key_id=key_id, created=created, expires=k.get("validBeforeTime"),
            age_days=days_since(ts) if ts else None, disabled=bool(k.get("disabled")),
            activity=None, activity_checked=activity is not None)
        if activity_issue:
            res.errors["activity"] = activity_issue
        elif activity is not None:
            res.properties["activity"] = activity.get((email.lower(), key_id))
        out.resources.append(res)
    return out


# ---- network, compute and storage evidence ----
#
# Compute objects come from the google-cloud-compute client (protobuf messages). Fields are read by
# direct attribute access so that a wrong name fails loudly in tests instead of reading as "missing".
# Security-relevant instance metadata is reduced to flags and counts: values can hold secrets (startup
# scripts, SSH key material) and are never kept.

INTERNET_RANGES = ("0.0.0.0/0", "::/0")
SSH_PORT, RDP_PORT = 22, 3389
# Ports that should rarely be reachable from the internet. SSH and RDP have their own checks.
SENSITIVE_PORTS = {
    21: "FTP", 23: "Telnet", 135: "MS RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server",
    1521: "Oracle", 2375: "Docker API", 2376: "Docker API (TLS)", 2379: "etcd", 3306: "MySQL",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 10250: "Kubelet",
    11211: "Memcached", 27017: "MongoDB", 1883: "MQTT"}
# Severity when a rule exposes the port to a running VM with an external IP. Anything not listed is HIGH.
# Cleartext or rarely-public services that are not direct data stores are one step lower.
PORT_SEVERITY = {21: "MEDIUM", 135: "MEDIUM", 139: "MEDIUM", 1883: "MEDIUM", 2376: "MEDIUM", 11211: "MEDIUM"}
WEB_PORTS = (80, 443)       # web exposure is normal for a web server and is not reported as a weakness
FULL_ACCESS_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
BROAD_SCOPES = ("https://www.googleapis.com/auth/compute", "https://www.googleapis.com/auth/devstorage.full_control",
                "https://www.googleapis.com/auth/devstorage.read_write", "https://www.googleapis.com/auth/bigquery")
# Subnet purposes for which flow logs and Private Google Access are a user decision.
USER_SUBNET_PURPOSES = ("", "PRIVATE", "PRIVATE_RFC_1918")

_NET_URL = re.compile(r"projects/([^/]+)/global/networks/([^/]+)")
_PROTOCOL_NUMBERS = {"6": "tcp", "17": "udp", "1": "icmp", "132": "sctp", "50": "esp", "51": "ah"}


def _has(msg, field_name):
    """True if a protobuf message field is set (presence, not just a non-default value)."""
    try:
        return type(msg).pb(msg).HasField(field_name)
    except Exception:
        return False


def _url_tail(url):
    return (url or "").rstrip("/").split("/")[-1]


def _net_ref(url):
    m = _NET_URL.search(url or "")
    return (m.group(1), m.group(2)) if m else (None, _url_tail(url))


def _same_net(url, project, name):
    proj, net = _net_ref(url)
    return net == name and proj in (None, project)


def _port_ranges(ports):
    out = []
    for p in ports:
        lo, _, hi = str(p).partition("-")
        try:
            out.append((int(lo), int(hi or lo)))
        except ValueError:
            continue
    return out


def firewall_entries(entries):
    """Protocol/port entries of a firewall rule as plain dicts, with numeric protocols named."""
    out = []
    for e in entries:
        proto = str(e.I_p_protocol).lower()
        out.append({"protocol": _PROTOCOL_NUMBERS.get(proto, proto), "ports": [str(p) for p in e.ports]})
    return out


def allows_all_traffic(entries):
    """True if the entries open every protocol, or every TCP/UDP port."""
    for e in entries:
        if e["protocol"] == "all":
            return True
        if e["protocol"] in ("tcp", "udp"):
            if not e["ports"] or any(lo <= 1 and hi >= 65535 for lo, hi in _port_ranges(e["ports"])):
                return True
    return False


def tcp_port_open(entries, port):
    for e in entries:
        if e["protocol"] == "all":
            return True
        if e["protocol"] == "tcp" and (not e["ports"] or
                                       any(lo <= port <= hi for lo, hi in _port_ranges(e["ports"]))):
            return True
    return False


def explicit_ports_open(entries, ports):
    """{port: label} for the given ports that entries open through an explicit port list."""
    found = {}
    for e in entries:
        if e["protocol"] in ("tcp", "udp") and e["ports"]:
            for lo, hi in _port_ranges(e["ports"]):
                found.update({p: label for p, label in ports.items() if lo <= p <= hi})
    return found


def _net_inventory(project, credentials):
    """Networks, subnets, firewall rules and routes, each read once per project. A failed part is
    recorded, not raised, so one denied API does not blank the others."""
    def load():
        inv = {"errors": {}, "exceptions": {}}

        def part(name, read):
            try:
                inv[name] = read()
            except Exception as exc:
                inv[name], inv["exceptions"][name] = None, exc
                inv["errors"][name] = issue_from_exception(exc, name)

        part("networks", lambda: list(compute_v1.NetworksClient(credentials=credentials).list(project=project)))
        part("subnets", lambda: [
            (region.split("/")[-1], s)
            for region, resp in compute_v1.SubnetworksClient(credentials=credentials).aggregated_list(project=project)
            for s in resp.subnetworks])
        part("firewalls", lambda: list(compute_v1.FirewallsClient(credentials=credentials).list(project=project)))
        part("routes", lambda: list(compute_v1.RoutesClient(credentials=credentials).list(project=project)))
        return inv
    return _MEMO.get(("net", id(credentials), project), load)


def _require(inv, part):
    if inv[part] is None:
        raise inv["exceptions"][part]
    return inv[part]


def collect_vpc(project, credentials):
    inv = _net_inventory(project, credentials)
    out = Collection()
    for n in _require(inv, "networks"):
        subnets = None if inv["subnets"] is None else [
            (region, s) for region, s in inv["subnets"] if _same_net(s.network, project, n.name)]
        user_subnets = None if subnets is None else [
            (r, s) for r, s in subnets if s.purpose in USER_SUBNET_PURPOSES]
        firewalls = None if inv["firewalls"] is None else [
            f for f in inv["firewalls"] if _same_net(f.network, project, n.name)]
        overrides = None
        if inv["routes"] is not None:
            overrides = []
            for r in inv["routes"]:
                if _same_net(r.network, project, n.name) and r.dest_range in INTERNET_RANGES \
                        and not r.next_hop_gateway.endswith("default-internet-gateway"):
                    hop = (r.next_hop_instance or r.next_hop_ip or r.next_hop_vpn_tunnel or r.next_hop_ilb
                           or r.next_hop_peering or r.next_hop_gateway)
                    overrides.append({"route": r.name, "next_hop": _url_tail(hop) or "(not specified)",
                                      "priority": r.priority})
        peerings = []
        for pr in n.peerings:
            peer_project, peer_net = _net_ref(pr.network)
            peerings.append({"name": pr.name, "peer_project": peer_project, "peer_network": peer_net,
                             "state": pr.state, "export_custom_routes": pr.export_custom_routes,
                             "import_custom_routes": pr.import_custom_routes})
        res = _resource(
            project, "vpc_network", n.name, "compute.networks.list",
            auto_mode=n.auto_create_subnetworks, legacy=bool(n.I_pv4_range),
            routing_mode=n.routing_config.routing_mode or None, peerings=peerings,
            subnet_count=None if subnets is None else len(subnets),
            regions=None if subnets is None else sorted({r for r, _ in subnets}),
            cidrs=None if subnets is None else [s.ip_cidr_range for _, s in subnets],
            pga_enabled=None if user_subnets is None else sum(1 for _, s in user_subnets if s.private_ip_google_access),
            flow_logs_enabled=None if user_subnets is None else sum(
                1 for _, s in user_subnets if s.log_config.enable or s.enable_flow_logs),
            assessed_subnets=None if user_subnets is None else len(user_subnets),
            firewall_count=None if firewalls is None else len(firewalls),
            internet_route_overrides=overrides)
        for part, keys in (("subnets", ("subnet_count", "regions", "cidrs", "pga_enabled",
                                        "flow_logs_enabled", "assessed_subnets")),
                           ("firewalls", ("firewall_count",)), ("routes", ("internet_route_overrides",))):
            for key in keys:
                if inv["errors"].get(part):
                    res.errors[key] = inv["errors"][part]
        out.resources.append(res)
    return out


def _firewall_props(fw):
    allowed, denied = firewall_entries(fw.allowed), firewall_entries(fw.denied)
    net_project, net = _net_ref(fw.network)
    return dict(
        name=fw.name, network=net, network_project=net_project, direction=fw.direction or "INGRESS",
        priority=fw.priority, disabled=fw.disabled, action="ALLOW" if allowed else "DENY",
        allowed=allowed, denied=denied, source_ranges=list(fw.source_ranges),
        destination_ranges=list(fw.destination_ranges), source_tags=list(fw.source_tags),
        target_tags=list(fw.target_tags), source_service_accounts=list(fw.source_service_accounts),
        target_service_accounts=list(fw.target_service_accounts), logging=bool(fw.log_config.enable))


def _instances(project, credentials):
    """[(zone, [instances])] read once per project; shared by the compute and firewall services."""
    def load():
        client = compute_v1.InstancesClient(credentials=credentials)
        return [(zone, list(resp.instances)) for zone, resp in client.aggregated_list(project=project)
                if resp.instances]
    return _MEMO.get(("instances", id(credentials), project), load)


def _vm_summary(zone, inst):
    """What firewall matching needs to know about a VM."""
    return {"name": inst.name, "zone": zone.split("/")[-1], "status": inst.status,
            "state": vm_state_class(inst.status),
            "network_refs": {_net_ref(nic.network) for nic in inst.network_interfaces},
            "tags": list(inst.tags.items), "sa_emails": [sa.email for sa in inst.service_accounts],
            "external": any(ac.nat_i_p for nic in inst.network_interfaces for ac in nic.access_configs)}


def _vm_summaries(project, credentials):
    """([VM summaries], issue). Never raises: an unreadable inventory is reported, not hidden."""
    def load():
        try:
            return [_vm_summary(z, i) for z, group in _instances(project, credentials) for i in group], None
        except Exception as exc:
            return None, issue_from_exception(exc, "instances")
    return _MEMO.get(("vms", id(credentials), project), load)


def _firewall_rules(project, credentials):
    """([firewall rule property dicts], issue). Never raises."""
    def load():
        try:
            return [_firewall_props(fw) for fw in _require(_net_inventory(project, credentials), "firewalls")], None
        except Exception as exc:
            return None, issue_from_exception(exc, "firewalls")
    return _MEMO.get(("fw", id(credentials), project), load)


def rule_applies_to_vm(rule, vm):
    """True if the rule's network and targets (tags or service accounts) include the VM."""
    same_network = any(n == rule["network"] and (p is None or rule["network_project"] is None
                                                or p == rule["network_project"])
                       for p, n in vm["network_refs"])
    if not same_network:
        return False
    tags, accounts = rule["target_tags"], rule["target_service_accounts"]
    if tags or accounts:
        return bool(set(tags) & set(vm["tags"])) or bool(set(accounts) & set(vm["sa_emails"]))
    return True


def is_internet_ingress_allow(rule):
    return (not rule["disabled"] and rule["direction"] == "INGRESS" and bool(rule["allowed"])
            and bool(set(rule["source_ranges"]) & set(INTERNET_RANGES)))


def custom_port_ranges(entries):
    """Explicit TCP/UDP port ranges that are not a single web port (80/443)."""
    found = set()
    for e in entries:
        if e["protocol"] in ("tcp", "udp"):
            for lo, hi in _port_ranges(e["ports"]):
                if not (lo == hi and lo in WEB_PORTS):
                    found.add((lo, hi))
    return sorted(found)


def exposure_class(entries):
    """all | admin | custom | web | none: the most serious way an internet-open rule's ports can be described."""
    if allows_all_traffic(entries):
        return "all"
    if explicit_ports_open(entries, {**SENSITIVE_PORTS, SSH_PORT: "SSH", RDP_PORT: "RDP"}) or \
            tcp_port_open(entries, SSH_PORT) or tcp_port_open(entries, RDP_PORT):
        return "admin"
    if custom_port_ranges(entries):
        return "custom"
    return "web" if any(e["protocol"] in ("tcp", "udp") and e["ports"] for e in entries) else "none"


def collect_firewall_rules(project, credentials):
    rules = [_firewall_props(fw) for fw in _require(_net_inventory(project, credentials), "firewalls")]
    vms, vm_issue = _vm_summaries(project, credentials)
    out = Collection()
    for rule in rules:
        props = {k: v for k, v in rule.items() if k != "name"}
        res = _resource(project, "firewall_rule", rule["name"], "compute.firewalls.list", **props)
        if vms is None:
            res.properties["matching_vms"] = None
            res.errors["matching_vms"] = vm_issue
        else:
            res.properties["matching_vms"] = [
                {"name": v["name"], "zone": v["zone"], "status": v["status"], "state": v["state"],
                 "external": v["external"]} for v in vms if rule_applies_to_vm(rule, v)]
        out.resources.append(res)
    return out


def _vpc_type(name, network_project, project, networks):
    """Default VPC | Auto-mode VPC | Custom VPC | Shared VPC (host project) | Unknown."""
    if networks is None:
        return "Unknown"
    known = {n.name: n for n in networks}
    if network_project not in (None, project) and name not in known:
        return "Shared VPC (host project)"
    if name == "default":
        return "Default VPC"
    if name in known:
        return "Auto-mode VPC" if known[name].auto_create_subnetworks else "Custom VPC"
    return "Unknown"


def collect_subnets(project, credentials):
    inv = _net_inventory(project, credentials)
    out = Collection()
    for region, s in _require(inv, "subnets"):
        net_project, net = _net_ref(s.network)
        out.resources.append(_resource(
            project, "vpc_subnet", s.name, "compute.subnetworks.aggregatedList", location=region,
            network=net, vpc_type=_vpc_type(net, net_project, project, inv["networks"]),
            cidr=s.ip_cidr_range, purpose=s.purpose,
            private_google_access=bool(s.private_ip_google_access),
            flow_logs=bool(s.log_config.enable or s.enable_flow_logs)))
    return out


_METADATA_FLAGS = ("enable-oslogin", "block-project-ssh-keys", "serial-port-enable")


def metadata_flags(metadata):
    """Security-relevant metadata reduced to booleans and counts. Values are never kept."""
    flags = {k: None for k in _METADATA_FLAGS}
    ssh_keys, startup = 0, False
    for item in metadata.items:
        if item.key in flags:
            flags[item.key] = str(item.value).strip().lower() == "true"
        elif item.key in ("ssh-keys", "sshKeys"):
            ssh_keys += sum(1 for line in str(item.value).splitlines() if line.strip())
        elif item.key in ("startup-script", "startup-script-url"):
            startup = True
    flags["ssh_key_count"], flags["startup_script"] = ssh_keys, startup
    return flags


def _project_flags(project, credentials):
    """(flags from the project's common instance metadata, issue). Never raises."""
    def load():
        try:
            info = compute_v1.ProjectsClient(credentials=credentials).get(project=project)
            return metadata_flags(info.common_instance_metadata), None
        except Exception as exc:
            return None, issue_from_exception(exc, project)
    return _MEMO.get(("project_md", id(credentials), project), load)


def collect_compute(project, credentials):
    project_md, project_issue = _project_flags(project, credentials)
    all_rules, rules_issue = _firewall_rules(project, credentials)
    out = Collection()
    for zone, instances in _instances(project, credentials):
        for inst in instances:
            public_ips = []
            for nic in inst.network_interfaces:
                for ac in nic.access_configs:
                    if ac.nat_i_p:
                        public_ips.append(ac.nat_i_p)

            shielded, shielded_text = None, UNKNOWN
            if _has(inst, "shielded_instance_config"):
                s = inst.shielded_instance_config
                shielded = {"secure_boot": s.enable_secure_boot, "vtpm": s.enable_vtpm,
                            "integrity": s.enable_integrity_monitoring}
                shielded_text = (f"SecureBoot={bool(s.enable_secure_boot)}, vTPM={bool(s.enable_vtpm)}, "
                                 f"IntegrityMonitoring={bool(s.enable_integrity_monitoring)}")

            emails = [sa.email for sa in inst.service_accounts]
            res = _resource(
                project, "compute_instance", inst.name, "compute.instances.aggregatedList",
                location=zone.split("/")[-1],
                instance_id=inst.id, machine_type=inst.machine_type.split("/")[-1],
                status=inst.status, public_ips=public_ips,
                service_accounts=emails or ["None attached"], sa_emails=emails,
                sa_scopes=sorted({sc for sa in inst.service_accounts for sc in sa.scopes}),
                shielded_vm=shielded_text, shielded=shielded, can_ip_forward=inst.can_ip_forward,
                deletion_protection=inst.deletion_protection, created=inst.creation_timestamp,
                md=metadata_flags(inst.metadata), project_md=project_md,
                state=vm_state_class(inst.status), tags=list(inst.tags.items), internet_rules=None)
            if project_issue:
                res.errors["project_metadata"] = project_issue
            if all_rules is None:
                res.errors["internet_rules"] = rules_issue
            else:
                vm = _vm_summary(zone, inst)
                res.properties["internet_rules"] = [
                    {"name": r["name"], "allowed": r["allowed"], "source_ranges": r["source_ranges"]}
                    for r in all_rules if is_internet_ingress_allow(r) and rule_applies_to_vm(r, vm)]
            out.resources.append(res)
    return out


def _encryption_label(message, present):
    if not present:
        return "Google-managed"
    return "CMEK" if message.kms_key_name else "Customer-supplied (CSEK)"


def collect_disks(project, credentials):
    out = Collection()
    for scope, resp in compute_v1.DisksClient(credentials=credentials).aggregated_list(project=project):
        for d in resp.disks:
            out.resources.append(_resource(
                project, "compute_disk", d.name, "compute.disks.aggregatedList", location=scope.split("/")[-1],
                size_gb=d.size_gb, disk_type=_url_tail(d.type_), state=d.status,
                attached_to=[_url_tail(u) for u in d.users],
                encryption=_encryption_label(d.disk_encryption_key, _has(d, "disk_encryption_key")),
                created=d.creation_timestamp))
    return out


def collect_snapshots_images(project, credentials):
    """Custom snapshots and images of the project, with whether their IAM policy is public."""
    snapshots = compute_v1.SnapshotsClient(credentials=credentials)
    images = compute_v1.ImagesClient(credentials=credentials)
    kinds = (("snapshot", "compute_snapshot", snapshots, compute_v1.GetIamPolicySnapshotRequest,
              "snapshot_encryption_key"),
             ("image", "compute_image", images, compute_v1.GetIamPolicyImageRequest, "image_encryption_key"))
    out, failures = Collection(), []
    for kind, rtype, client, request_cls, key_field in kinds:
        try:
            items = list(client.list(project=project))
        except Exception as exc:
            failures.append(exc)
            first = issue_from_exception(exc, kind)
            out.issues.append(CollectionIssue(first.kind, f"{kind}s: {first.message}"))
            continue
        for item in items:
            res = _resource(project, rtype, item.name, f"compute.{kind}s.list", kind=kind.title(),
                            created=item.creation_timestamp,
                            encryption=_encryption_label(getattr(item, key_field), _has(item, key_field)),
                            public=None, iam_members=None)
            try:
                policy = call_with_retry(client.get_iam_policy, request=request_cls(
                    project=project, resource=item.name, options_requested_policy_version=3))
                members = sorted({m for b in policy.bindings for m in b.members})
                res.properties["iam_members"] = members
                res.properties["public"] = any(m in PUBLIC_PRINCIPALS for m in members)
            except Exception as exc:
                res.errors["public"] = issue_from_exception(exc, item.name)
            out.resources.append(res)
    if len(failures) == len(kinds):
        raise failures[0]
    return out


def collect_load_balancers(project, credentials):
    client = compute_v1.ForwardingRulesClient(credentials=credentials)
    out = Collection()
    for region, resp in client.aggregated_list(project=project):
        if not resp.forwarding_rules:
            continue
        for lb in resp.forwarding_rules:
            out.resources.append(_resource(
                project, "forwarding_rule", lb.name,
                "compute.forwardingRules.aggregatedList", location=region.split("/")[-1],
                scheme=lb.load_balancing_scheme, ip=lb.I_p_address, protocol=lb.I_p_protocol,
                backend=lb.backend_service, target=lb.target, port_range=lb.port_range))
    return out


def _acl_state(acl, applicable):
    """(entries, issue). ACLs have no effect, and cannot be read, once uniform bucket-level access is on."""
    if not applicable:
        return [], None
    try:
        call_with_retry(acl.reload)
        return [{"entity": e.get("entity"), "role": e.get("role")} for e in acl], None
    except Exception as exc:
        return None, issue_from_exception(exc)


def collect_storage(project, credentials):
    client = storage.Client(project=project, credentials=credentials)
    out = Collection()
    for b in client.list_buckets():
        iam_cfg = b.iam_configuration
        uniform = iam_cfg.uniform_bucket_level_access_enabled
        res = _resource(
            project, "storage_bucket", b.name, "storage.buckets.list", location=b.location,
            location_type=b.location_type, created=b.time_created,
            storage_class=b.storage_class,
            uniform_access=uniform,
            public_access_prevention=iam_cfg.public_access_prevention,
            versioning=b.versioning_enabled,
            retention_period=b.retention_period, retention_locked=b.retention_policy_locked,
            logging=b.get_logging(), cmek_key=b.default_kms_key_name,
            iam_members=None, iam_bindings=None, acl_entries=None, default_acl_entries=None)
        try:
            # Version 3 is needed so that conditional bindings come back with their conditions.
            policy = call_with_retry(b.get_iam_policy, requested_policy_version=3)
            bindings = [{"role": bind["role"], "member": m, "conditional": bool(bind.get("condition"))}
                        for bind in policy.bindings for m in bind.get("members", [])]
            res.properties["iam_bindings"] = bindings
            res.properties["iam_members"] = sorted({x["member"] for x in bindings})
        except Exception as exc:
            res.errors["iam_members"] = res.errors["iam_bindings"] = issue_from_exception(exc, b.name)

        # Legacy ACLs only apply when uniform bucket-level access is off. Object ACLs are not read:
        # that would mean listing objects.
        applicable = uniform is not True
        res.properties["acl_entries"], issue = _acl_state(b.acl, applicable)
        if issue:
            res.errors["acl_entries"] = issue
        res.properties["default_acl_entries"], issue = _acl_state(b.default_object_acl, applicable)
        if issue:
            res.errors["default_acl_entries"] = issue
        out.resources.append(res)
    return out


def collect_gke(project, credentials):
    client = container_v1.ClusterManagerClient(credentials=credentials)
    clusters = client.list_clusters(parent=f"projects/{project}/locations/-")
    out = Collection()
    for c in clusters.clusters:
        out.resources.append(_resource(
            project, "gke_cluster", c.name, "container.clusters.list", location=c.location,
            status=c.status, nodes=c.current_node_count, version=c.current_master_version,
            private_nodes=get_path(c, "private_cluster_config.enable_private_nodes"),
            network_policy=get_path(c, "network_policy.enabled"),
            workload_pool=get_path(c, "workload_identity_config.workload_pool")))
    return out


def collect_bigquery(project, credentials):
    client = bigquery.Client(project=project, credentials=credentials)
    out = Collection()
    for d in client.list_datasets():
        out.resources.append(_resource(project, "bigquery_dataset", d.dataset_id, "bigquery.datasets.list",
                                       location=getattr(d, "location", "-")))
    return out


def collect_pubsub(project, credentials):
    client = pubsub_v1.PublisherClient(credentials=credentials)
    out = Collection()
    for t in client.list_topics(request={"project": f"projects/{project}"}):
        out.resources.append(_resource(project, "pubsub_topic", t.name.split("/")[-1],
                                       "pubsub.topics.list"))
    return out


def collect_secret(project, credentials):
    client = secretmanager.SecretManagerServiceClient(credentials=credentials)
    out = Collection()
    for s in client.list_secrets(request={"parent": f"projects/{project}"}):
        out.resources.append(_resource(project, "secret", s.name.split("/")[-1], "secretmanager.secrets.list"))
    return out


def collect_dns(project, credentials):
    dns = build("dns", "v1", credentials=credentials)
    zones = dns.managedZones()
    out = Collection()
    for z in paged_execute(zones, zones.list(project=project), "managedZones"):
        out.resources.append(_resource(project, "dns_zone", z["name"], "dns.managedZones.list",
                                       dns_name=z.get("dnsName", "-")))
    return out


def collect_logging_monitoring(project, credentials):
    """Which of the Logging/Monitoring APIs are *enabled* (filtered server side, all pages)."""
    su = build("serviceusage", "v1", credentials=credentials)
    services = su.services()
    request = services.list(parent=f"projects/{project}", filter="state:ENABLED", pageSize=200)
    enabled = {s.get("config", {}).get("name") for s in paged_execute(services, request, "services")
               if s.get("state") == "ENABLED"}
    source = "serviceusage.services.list"
    return Collection([
        _resource(project, "logging_api", "Cloud Logging", source,
                  enabled="logging.googleapis.com" in enabled),
        _resource(project, "monitoring_api", "Cloud Monitoring", source,
                  enabled="monitoring.googleapis.com" in enabled),
    ])


def collect_cloud_functions(project, credentials):
    cf = build("cloudfunctions", "v1", credentials=credentials)
    functions = cf.projects().locations().functions()
    request = functions.list(parent=f"projects/{project}/locations/-")
    out = Collection()
    for f in paged_execute(functions, request, "functions"):
        parts = f["name"].split("/")      # projects/P/locations/L/functions/F
        region = parts[3] if len(parts) >= 6 else f.get("region", "-")
        out.resources.append(_resource(project, "cloud_function", parts[-1],
                                       "cloudfunctions.functions.list", location=region))
    return out


RUN_REGION_LABEL = "cloud.googleapis.com/location"
RUN_INVOKER_IAM_DISABLED = "run.googleapis.com/invoker-iam-disabled"
RUN_INVOKER_PERMISSION = "run.services.getIamPolicy"


def _public_grants(policy, level):
    """The grants to allUsers / allAuthenticatedUsers in an IAM policy, with conditions kept so that a
    conditional grant is never reported as unconditional. Other principals are not stored."""
    out = []
    for b in policy.get("bindings", []):
        condition = b.get("condition")
        for m in b.get("members", []):
            if m in PUBLIC_PRINCIPALS:
                out.append({"role": b["role"], "member": m, "level": level, "conditional": bool(condition),
                            "condition": (condition.get("title") or "Yes") if condition else None,
                            "condition_expression": (condition or {}).get("expression")})
    return out


def _inherited_public_grants(project, credentials):
    """Public grants in the project IAM policy (inherited by every service), or (None, issue) if unreadable.
    Folder and organization policies are not read."""
    try:
        policy, _roles = _iam_analysis(project, credentials)
    except Exception as exc:
        return None, issue_from_exception(exc, project)
    return _public_grants(policy, "project"), None


def collect_cloud_run(project, credentials):
    """Cloud Run (v1) services plus who may invoke them.

    Ingress says which networks can reach a service; the invoker IAM policy says who may call it. They are
    separate, so the service IAM policy (projects.locations.services.getIamPolicy, policy version 3 so that
    conditions are returned) and the project policy are read as well."""
    run = build("run", "v1", credentials=credentials)
    services = run.namespaces().services()
    service_policies = run.projects().locations().services()
    inherited, inherited_issue = _inherited_public_grants(project, credentials)
    out = Collection()
    for s in paged_execute(services, services.list(parent=f"namespaces/{project}"), "items"):
        meta = s.get("metadata", {})
        annotations = meta.get("annotations") or {}
        name = meta["name"]
        region = (meta.get("labels") or {}).get(RUN_REGION_LABEL)
        res = _resource(
            project, "cloud_run_service", name, "run.namespaces.services.list", location=region,
            url=s.get("status", {}).get("url", "-"),
            ingress=annotations.get("run.googleapis.com/ingress"),
            invoker_iam_disabled=str(annotations.get(RUN_INVOKER_IAM_DISABLED, "")).lower() == "true",
            invoker_bindings=None, inherited_invoker_bindings=inherited)
        if inherited_issue:
            res.errors["inherited_invoker_bindings"] = inherited_issue
        if not region:
            res.errors["invoker_bindings"] = CollectionIssue(
                ErrorKind.OTHER, "The service region was not returned, so its invoker policy could not be requested", name)
        else:
            try:
                policy = api_call(service_policies.getIamPolicy(
                    resource=f"projects/{project}/locations/{region}/services/{name}",
                    options_requestedPolicyVersion=3).execute)
                res.properties["invoker_bindings"] = _public_grants(policy, "service")
            except Exception as exc:
                res.errors["invoker_bindings"] = issue_from_exception(exc, name)
        out.resources.append(res)
    return out


def _collect_by_location(project, credentials, api, version, children, items_key, to_resource):
    """List `items_key` under every location of an API; location-level failures are reported, not hidden."""
    svc = build(api, version, credentials=credentials)
    locs = svc.projects().locations()
    locations = [l["locationId"] for l in
                 paged_execute(locs, locs.list(name=f"projects/{project}"), "locations")]

    out = Collection()
    failures = []
    for region in locations:
        try:
            child = children(svc)
            request = child.list(parent=f"projects/{project}/locations/{region}")
            for item in paged_execute(child, request, items_key):
                out.resources.append(to_resource(project, region, item))
        except Exception as exc:
            failures.append((region, exc))

    if failures and len(failures) == len(locations):
        raise failures[0][1]
    if failures:
        first = issue_from_exception(failures[0][1], failures[0][0])
        out.issues.append(CollectionIssue(
            first.kind, f"{len(failures)} of {len(locations)} locations could not be read: {first.message}"))
    return out


def collect_artifact_registry(project, credentials):
    return _collect_by_location(
        project, credentials, "artifactregistry", "v1",
        lambda svc: svc.projects().locations().repositories(), "repositories",
        lambda p, region, r: _resource(p, "artifact_repository", r["name"].split("/")[-1],
                                       "artifactregistry.repositories.list", location=region,
                                       format=r.get("format", "-")))


def collect_scheduler(project, credentials):
    return _collect_by_location(
        project, credentials, "cloudscheduler", "v1",
        lambda svc: svc.projects().locations().jobs(), "jobs",
        lambda p, region, j: _resource(p, "scheduler_job", j["name"].split("/")[-1],
                                       "cloudscheduler.jobs.list", location=region,
                                       schedule=j.get("schedule", "-")))


def collect_tasks(project, credentials):
    return _collect_by_location(
        project, credentials, "cloudtasks", "v2",
        lambda svc: svc.projects().locations().queues(), "queues",
        lambda p, region, q: _resource(p, "tasks_queue", q["name"].split("/")[-1],
                                       "cloudtasks.queues.list", location=region,
                                       state=q.get("state", "-")))


# ======================================================================
# 8. SECURITY CHECKS (evaluate collected evidence only)
# ======================================================================

@register_check(
    id="GCP-IAM-001", name="Public principal granted access in project IAM policy",
    category="IAM", subcategory="Public Access", resource_types=("iam_binding",),
    severity=Severity.CRITICAL,
    description="The project IAM policy contains a binding for allUsers or allAuthenticatedUsers.",
    why_it_matters="Anyone on the internet (or anyone with a Google account) receives the role's permissions.",
    evidence_requirements="Project IAM policy from cloudresourcemanager projects.getIamPolicy.",
    remediation="Remove the allUsers/allAuthenticatedUsers binding and grant the role to specific identities.")
def check_iam_public_principal(res):
    if res.properties["member"] in PUBLIC_PRINCIPALS:
        return CheckResult(Status.FAIL, "Public IAM access", evidence_for(res, "member", "role"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-002", name="Primitive Owner/Editor role assigned",
    category="IAM", subcategory="Privileged Roles", resource_types=("iam_binding",),
    severity=Severity.HIGH,
    description="A principal holds the primitive roles/owner or roles/editor role on the project.",
    why_it_matters="Primitive roles grant broad permissions across nearly all services in the project.",
    evidence_requirements="Project IAM policy from cloudresourcemanager projects.getIamPolicy.",
    remediation="Replace primitive roles with predefined or custom roles that grant only the required permissions.")
def check_iam_primitive_role(res):
    if res.properties["role"] not in PRIVILEGED_PRIMITIVE_ROLES:
        return CheckResult(Status.PASS)
    cls = classify_principal(res.properties["member"], res.project)
    if res.properties.get("has_condition"):
        # The condition may narrow when the role applies. It is not evaluated, so this is a
        # potential issue rather than a confirmed one.
        result = CheckResult(
            Status.WARNING,
            f"Privileged role assigned (conditional binding '{res.properties['condition']}'; "
            "condition not evaluated)",
            evidence_for(res, "member", "role", "condition_expression"), confidence="MEDIUM")
    elif cls.code == "agent":
        # Reported, not suppressed. A Google-managed agent is not a human administrator, so it is a
        # potential risk one step lower than the same role held by a person or a user-created account.
        result = CheckResult(
            Status.WARNING, f"Privileged role {res.properties['role']} assigned to a Google-managed service agent",
            evidence_for(res, "member", "role"), confidence="MEDIUM")
    else:
        result = CheckResult(Status.FAIL, "Privileged role assigned", evidence_for(res, "member", "role"))
    if cls.note:
        result.context = cls.note
    if cls.code == "agent":
        result.severity = lower_severity(CHECKS["GCP-IAM-002"].severity, 1)
    return result


@register_check(
    id="GCP-COMPUTE-001", name="VM instance has an external IP address",
    category="Compute", subcategory="Network Exposure", resource_types=("compute_instance",),
    severity=Severity.HIGH, confidence="MEDIUM",
    description="A network interface of the instance has an external (NAT) IP address. The firewall rules that "
                "apply to the VM (by network and target tag or service account) are used to judge exposure. "
                "An external IP alone does not make a VM reachable.",
    why_it_matters="An external IP lets the VM be reached from the internet only if a firewall rule allows it. "
                   "Where an internet-open rule applies to a running VM the exposure is real; where none does, the "
                   "external IP is an unused entry point.",
    evidence_requirements="Instance network interfaces from compute instances.aggregatedList.",
    remediation="Remove the external IP and use Cloud NAT, IAP or a load balancer where internet access is needed.")
def check_compute_public_ip(res):
    p = res.properties
    if not p["public_ips"]:
        return CheckResult(Status.PASS)
    ips, evidence = ", ".join(p["public_ips"]), evidence_for(res, "public_ips", "internet_rules")
    rules = p.get("internet_rules")
    if rules is None:
        issue = res.errors.get("internet_rules")
        return CheckResult(
            Status.WARNING, f"VM has an external IP ({ips}). Firewall rules could not be read, so whether it is "
                            f"reachable from the internet was not assessed"
                            + (f" ({issue.comment})" if issue else ""),
            evidence, confidence="LOW", severity=Severity.MEDIUM)
    classes = {exposure_class(r["allowed"]) for r in rules}
    names = ", ".join(sorted({r["name"] for r in rules})[:4])
    tail = " Effective reachability is not verified (rule priority, deny rules and firewall policies are not evaluated)."
    if classes & {"all", "admin"}:
        what = "all ports" if "all" in classes else "administrative or database ports"
        # Confirmed only while the VM is running: a stopped VM exposes nothing until it is started.
        status = Status.FAIL if p.get("state") == "running" else Status.WARNING
        return CheckResult(status, f"VM has an external IP ({ips}) and internet-open firewall rule(s) expose "
                                   f"{what}: {names}.{tail}", evidence, confidence="MEDIUM", severity=Severity.HIGH)
    if "custom" in classes:
        return CheckResult(Status.WARNING, f"VM has an external IP ({ips}) and internet-open firewall rule(s) expose "
                                           f"application ports: {names}.{tail}", evidence, confidence="MEDIUM",
                           severity=Severity.MEDIUM)
    if "web" in classes:
        return CheckResult(Status.WARNING, f"VM has an external IP ({ips}); the applicable internet-open rule(s) allow "
                                           f"only web ports (80/443): {names}. This is expected for a web server.",
                           evidence, confidence="MEDIUM", severity=Severity.INFORMATIONAL,
                           kind=FindingType.OBSERVATION)
    return CheckResult(Status.WARNING, f"VM has an external IP ({ips}) but no applicable firewall rule allows "
                                       f"internet ingress, so it is not reachable by the rules evaluated "
                                       f"(hierarchical firewall policies are not evaluated).",
                       evidence, confidence="MEDIUM", severity=Severity.INFORMATIONAL, kind=FindingType.OBSERVATION)


# What a role lets a public principal do on a bucket. Roles not listed (custom roles, newer roles) are not assumed.
BUCKET_ROLE_CAPABILITY = {
    "roles/storage.objectViewer": "read objects", "roles/storage.legacyObjectReader": "read objects",
    "roles/storage.legacyBucketReader": "list objects and read bucket metadata",
    "roles/storage.objectUser": "read, write and delete objects", "roles/storage.objectAdmin": "read, write and delete objects",
    "roles/storage.objectCreator": "create objects (no read)",
    "roles/storage.legacyBucketWriter": "list, create and delete objects",
    "roles/storage.legacyObjectOwner": "read objects and change their permissions",
    "roles/storage.legacyBucketOwner": "manage the bucket and its objects",
    "roles/storage.admin": "full control of the bucket and its objects",
}
_WRITE_ONLY_ROLES = ("roles/storage.objectCreator",)


def _describe_roles(roles):
    return "; ".join(f"{r} ({BUCKET_ROLE_CAPABILITY[r]})" if r in BUCKET_ROLE_CAPABILITY
                     else f"{r} (permissions not assessed)" for r in roles)


@register_check(
    id="GCP-STORAGE-001", name="Bucket IAM policy grants access to public principals",
    category="Storage", subcategory="Public Access", resource_types=("storage_bucket",),
    severity=Severity.CRITICAL,
    description="The bucket IAM policy (read with conditions, policy version 3) contains allUsers or "
                "allAuthenticatedUsers. Bucket ACLs are checked by GCP-STORAGE-002.",
    why_it_matters="Objects in the bucket may be readable (or writable) by anyone.",
    evidence_requirements="Bucket IAM policy from storage buckets.getIamPolicy.",
    remediation="Remove public principals from the bucket policy and enable Public Access Prevention.")
def check_storage_public(res):
    missing = missing_evidence(res, "iam_members")
    if missing:
        return missing
    bindings = res.properties.get("iam_bindings")
    legacy_evidence = bindings is None
    if legacy_evidence:         # members only: no role or condition information
        bindings = [{"member": m, "role": None, "conditional": False} for m in res.properties["iam_members"]]
    public = [b for b in bindings if b["member"] in PUBLIC_PRINCIPALS]
    if not public:
        return CheckResult(Status.PASS)
    enforced = res.properties.get("public_access_prevention") == "enforced"
    unconditional = [b for b in public if not b["conditional"]]
    principals = ", ".join(sorted({b["member"] for b in public}))
    evidence = _matched(res, "iam_bindings", public)
    if not unconditional:
        # Conditions may narrow the access. They are not evaluated, so this is a potential issue.
        return CheckResult(Status.WARNING, f"{principals} are granted access through a conditional binding "
                           "(condition not evaluated), so it is not established that the bucket is public",
                           evidence, confidence="MEDIUM", severity=Severity.MEDIUM)
    roles = sorted({b["role"] for b in unconditional if b["role"]})
    what = _describe_roles(roles)
    if enforced:
        return CheckResult(Status.WARNING, f"{principals} hold {what or 'a role'} in the bucket policy, but public "
                           "access prevention is enforced on the bucket, which is documented to block public access. "
                           "The binding should not be effective; remove it so it cannot take effect if the "
                           "prevention is lifted", evidence, confidence="MEDIUM", severity=Severity.MEDIUM,
                           kind=FindingType.HARDENING)
    if legacy_evidence or any(r in BUCKET_ROLE_CAPABILITY for r in roles):
        write_only = bool(roles) and all(r in _WRITE_ONLY_ROLES for r in roles)
        detail = f": {principals} hold {what}" if what else ""
        return CheckResult(Status.FAIL, "Bucket allows public access" + detail, evidence_for(res, "iam_members"),
                           severity=Severity.HIGH if write_only else Severity.CRITICAL)
    return CheckResult(Status.WARNING, f"{principals} hold {what} in the bucket policy. The role's permissions were not "
                       "assessed, so it is not established what the public can do", evidence, confidence="MEDIUM",
                       severity=Severity.HIGH)


@register_check(
    id="GCP-NET-001", name="External load balancer forwarding rule",
    category="Network", subcategory="Internet-facing Services", resource_types=("forwarding_rule",),
    severity=Severity.MEDIUM,
    description="A forwarding rule uses an external load balancing scheme.",
    why_it_matters="The endpoint is reachable from the internet. This may be intended; review it.",
    evidence_requirements="Forwarding rules from compute forwardingRules.aggregatedList.",
    remediation="Confirm the endpoint is meant to be public and protect it with Cloud Armor and TLS policies.")
def check_lb_external(res):
    if str(res.properties.get("scheme", "")).startswith("EXTERNAL"):
        return CheckResult(Status.WARNING, "Externally accessible load balancer detected",
                           evidence_for(res, "scheme", "ip"))
    return CheckResult(Status.PASS)


RUN_INVOKE_ROLES = ("roles/run.invoker", "roles/run.admin")     # grant run.routes.invoke
RUN_NON_INVOKE_ROLES = ("roles/run.viewer",)                    # known not to grant it


def _run_grant_effect(grant):
    if grant["role"] in RUN_INVOKE_ROLES:
        return "invoke"
    return "none" if grant["role"] in RUN_NON_INVOKE_ROLES else "unknown"


def _grant_text(grants):
    return "; ".join(dict.fromkeys(
        f"{g['member']} has {g['role']} on the {g['level']}"
        + (f" through conditional binding '{g['condition']}'" if g["conditional"] else "") for g in grants))


@register_check(
    id="GCP-RUN-001", name="Cloud Run service is reachable from the internet",
    category="Serverless", subcategory="Network Exposure", resource_types=("cloud_run_service",),
    severity=Severity.HIGH, confidence="MEDIUM",
    description="Ingress 'all' lets the service accept traffic from the internet. Ingress is network reachability "
                "only. Whether anyone may call the service depends on the invoker IAM policy (service and project "
                "level, read with conditions), so the result combines both: FAIL only when allUsers holds an "
                "unconditional invoker role. Conditions are not evaluated, so a conditional grant is only potential. "
                "Folder and organization IAM policies are not read.",
    why_it_matters="A service that accepts internet traffic and also lets allUsers invoke it can be called by "
                   "anyone without authenticating. With ingress 'all' alone, callers still need an authorized identity.",
    evidence_requirements="Ingress annotation from run namespaces.services.list; invoker policy from run "
                          "projects.locations.services.getIamPolicy (needs run.services.getIamPolicy); project IAM policy.",
    remediation="Remove allUsers from the invoker role unless the service is meant to be public, and restrict ingress "
                "to 'internal' or 'internal-and-cloud-load-balancing' where internet access is not needed.")
def check_run_ingress(res):
    ingress = res.properties.get("ingress")
    if ingress is None:
        return CheckResult(Status.UNKNOWN, "Ingress setting not returned by the API")
    if ingress != "all":
        return CheckResult(Status.PASS)
    evidence = evidence_for(res, "ingress")
    if res.properties.get("invoker_iam_disabled"):
        return CheckResult(
            Status.FAIL, "Ingress allows all traffic and the invoker IAM check is disabled "
            f"({RUN_INVOKER_IAM_DISABLED}=true), so the service accepts unauthenticated requests from the internet",
            evidence + _matched(res, "invoker_iam_disabled", True), confidence="HIGH", severity=Severity.HIGH)

    grants = (res.properties.get("invoker_bindings") or []) + (res.properties.get("inherited_invoker_bindings") or [])
    anonymous = [g for g in grants if g["member"] == "allUsers"]
    authenticated = [g for g in grants if g["member"] == "allAuthenticatedUsers"]
    shown = evidence + (_matched(res, "invoker_bindings", grants) if grants else [])

    confirmed = [g for g in anonymous if not g["conditional"] and _run_grant_effect(g) == "invoke"]
    if confirmed:
        return CheckResult(
            Status.FAIL, "Ingress allows all traffic and allUsers can invoke the service, so it accepts "
            f"unauthenticated requests from the internet ({_grant_text(confirmed)})", shown,
            confidence="HIGH", severity=Severity.HIGH)

    # What could not be read: the exposure cannot be confirmed or ruled out.
    gaps = []
    for key, what in (("invoker_bindings", "the service invoker IAM policy"),
                      ("inherited_invoker_bindings", "the project IAM policy")):
        issue = res.errors.get(key)
        if issue:
            gaps.append(f"{what} ({issue.comment}; requires {RUN_INVOKER_PERMISSION} for the service)"
                        if key == "invoker_bindings" else f"{what} ({issue.comment})")
        elif res.properties.get(key) is None:
            gaps.append(f"{what} (not collected)")
    note = f" Not assessed: {'; '.join(gaps)}." if gaps else ""

    uncertain = [g for g in anonymous if _run_grant_effect(g) != "none"]       # conditional or unknown role
    if uncertain:
        return CheckResult(
            Status.WARNING, "Ingress allows all traffic and allUsers appears in the invoker policy, but "
            f"unauthenticated access is not established ({_grant_text(uncertain)}; conditions are not evaluated and "
            f"a role that is not known to grant invocation is not assumed to)." + note, shown,
            confidence="MEDIUM", severity=Severity.MEDIUM)
    open_to_google = [g for g in authenticated if _run_grant_effect(g) != "none"]
    if open_to_google:
        return CheckResult(
            Status.WARNING, "Ingress allows all traffic and allAuthenticatedUsers can invoke the service: callers "
            f"must sign in, but any Google account qualifies ({_grant_text(open_to_google)})." + note, shown,
            confidence="MEDIUM", severity=Severity.MEDIUM)
    if gaps:
        return CheckResult(
            Status.WARNING, "Ingress allows all traffic, but who may invoke the service could not be assessed, "
            f"so unauthenticated access is neither confirmed nor ruled out.{note}", shown,
            confidence="LOW", severity=Severity.MEDIUM)
    return CheckResult(
        Status.WARNING, "Ingress allows all traffic from the internet. No public invoker access was found in the "
        "service or project IAM policy, so callers need an authorized identity. Folder and organization policies "
        "were not read.", shown, confidence="MEDIUM", severity=Severity.LOW, kind=FindingType.OBSERVATION)


def _api_enabled_result(res, label):
    enabled = res.properties.get("enabled")
    if enabled is None:
        return CheckResult(Status.UNKNOWN, f"{label} API state was not collected")
    if enabled:
        return CheckResult(Status.PASS)
    return CheckResult(Status.FAIL, f"{label} API is not enabled in this project", evidence_for(res, "enabled"))


@register_check(
    id="GCP-LOG-001", name="Cloud Logging API enabled",
    category="Logging", subcategory="Service Enablement", resource_types=("logging_api",),
    severity=Severity.MEDIUM,
    description="logging.googleapis.com is enabled in the project. This does not verify audit log configuration.",
    why_it_matters="Without Cloud Logging, activity in the project is not recorded.",
    evidence_requirements="Enabled services from serviceusage services.list (state:ENABLED).",
    remediation="Enable the Cloud Logging API and review audit log and sink configuration.")
def check_logging_api(res):
    return _api_enabled_result(res, "Cloud Logging")


@register_check(
    id="GCP-LOG-002", name="Cloud Monitoring API enabled",
    category="Monitoring", subcategory="Service Enablement", resource_types=("monitoring_api",),
    severity=Severity.LOW,
    description="monitoring.googleapis.com is enabled in the project. This does not verify alerting policies.",
    why_it_matters="Without Cloud Monitoring, alerting on security-relevant events is not possible.",
    evidence_requirements="Enabled services from serviceusage services.list (state:ENABLED).",
    remediation="Enable the Cloud Monitoring API and configure alerting policies and notification channels.")
def check_monitoring_api(res):
    return _api_enabled_result(res, "Cloud Monitoring")


# ---- Phase 2: identity and IAM analysis helpers (pure functions over collected evidence) ----

# Permissions that let the holder widen its own access without any other permission.
# Derived from published GCP privilege-escalation research and Google's IAM documentation.
DIRECT_ESCALATION = {
    "resourcemanager.projects.setIamPolicy": "Can rewrite the project IAM policy",
    "iam.serviceAccountKeys.create": "Can create keys for any service account in the project",
    "iam.serviceAccounts.setIamPolicy": "Can grant itself access to a service account",
    "iam.roles.update": "Can add permissions to a custom role",
    "storage.hmacKeys.create": "Can create HMAC keys that act as a service account",
}
# Permissions that mint credentials for, or sign as, a service account.
IMPERSONATION_PERMISSIONS = frozenset({
    "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation"})
ACT_AS = "iam.serviceAccounts.actAs"
# With actAs, creating a resource that runs as a service account borrows that account's access.
ACT_AS_COMBINATIONS = {
    "compute.instances.create": "create a VM that runs as a service account",
    "compute.instances.setServiceAccount": "change the service account of a VM",
    "cloudfunctions.functions.create": "deploy a function that runs as a service account",
    "cloudfunctions.functions.update": "redeploy a function that runs as a service account",
    "run.services.create": "deploy a Cloud Run service that runs as a service account",
    "cloudbuild.builds.create": "run a build as a service account",
    "dataproc.clusters.create": "create a Dataproc cluster that runs as a service account",
    "composer.environments.create": "create a Composer environment that runs as a service account",
    "deploymentmanager.deployments.create": "run a deployment as a service account",
    "cloudscheduler.jobs.create": "create a scheduled job that authenticates as a service account",
    "aiplatform.customJobs.create": "run a Vertex AI job as a service account",
    "dataflow.jobs.create": "run a Dataflow job as a service account",
    "notebooks.instances.create": "create a notebook that runs as a service account",
}
# Roles that, bound on a service account, let the grantee use that service account.
SA_IMPERSONATION_ROLES = ("roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountUser",
                          "roles/iam.serviceAccountAdmin")


@dataclass
class EscalationPaths:
    direct: Dict[str, List[str]] = field(default_factory=dict)         # description -> permissions
    combinations: Dict[str, List[str]] = field(default_factory=dict)   # description -> permissions
    impersonation: List[str] = field(default_factory=list)


def escalation_paths(perms):
    perms = set(perms)
    paths = EscalationPaths(
        direct={desc: [p] for p, desc in DIRECT_ESCALATION.items() if p in perms},
        impersonation=sorted(perms & IMPERSONATION_PERMISSIONS))
    if ACT_AS in perms:
        paths.combinations = {desc: [ACT_AS, p] for p, desc in ACT_AS_COMBINATIONS.items() if p in perms}
    return paths


@dataclass
class PrincipalAnalysis:
    confirmed: EscalationPaths          # reachable through unconditional bindings
    conditional: EscalationPaths        # reachable only when conditional bindings are taken into account
    unreadable_roles: List[str]


def analyze_principal(res):
    p = res.properties
    sure = set(p.get("permissions") or ())
    maybe = sure | set(p.get("conditional_permissions") or ())
    confirmed, widest = escalation_paths(sure), escalation_paths(maybe)
    conditional = EscalationPaths(
        direct={k: v for k, v in widest.direct.items() if k not in confirmed.direct},
        combinations={k: v for k, v in widest.combinations.items() if k not in confirmed.combinations},
        impersonation=[x for x in widest.impersonation if x not in confirmed.impersonation])
    return PrincipalAnalysis(confirmed, conditional, list(p.get("unreadable_roles") or []))


def member_domain(member):
    kind, _, rest = member.partition(":")
    if kind in ("user", "group"):
        return rest.rpartition("@")[2].lower() if "@" in rest else None
    if kind == "domain":
        return rest.lower()
    return None


def domain_state(member):
    """consumer | outside | allowed | not_assessed | n/a (not a user, group or domain)."""
    domain = member_domain(member)
    if domain is None:
        return "n/a"
    if domain in CONSUMER_DOMAINS and member.startswith("user:"):
        return "consumer"
    if not SETTINGS.allowed_domains:
        return "not_assessed"
    return "allowed" if domain in SETTINGS.allowed_domains else "outside"


@dataclass(frozen=True)
class PrincipalClass:
    code: str       # human | group | user_sa | agent | default_sa | external | public | other
    label: str
    note: str = ""  # why a finding on this kind of principal is (or is not) alarming


_PRINCIPAL_NOTES = {
    "agent": "This is a Google-managed service agent, not a human administrator. Google creates it for a specific "
             "service and often grants it roles automatically when the service is enabled. The permission is still "
             "real, so confirm that the service is in use and that the role is the one Google documents for it.",
    "default_sa": "This is a default service account. It is created automatically and shared by every workload "
                  "that does not name another account, so a grant here applies to all of them.",
    "external": "This identity is outside the organisation's directory (a personal account or a domain that is not "
                "approved), so organisational controls such as MFA enforcement and offboarding may not apply to it.",
    "public": "This grant applies to anyone on the internet (or anyone with a Google account), not to a specific identity.",
}


def classify_principal(member, project=""):
    """Classify an IAM member: human, group, service account kind, external, public or other."""
    kind, _, rest = member.partition(":")
    if member in PUBLIC_PRINCIPALS:
        return PrincipalClass("public", "Public principal", _PRINCIPAL_NOTES["public"])
    if kind == "deleted":
        return PrincipalClass("other", "Other / unclassified (deleted principal)")
    if kind in ("user", "group", "domain"):
        if domain_state(member) in ("consumer", "outside"):
            return PrincipalClass("external", "External principal", _PRINCIPAL_NOTES["external"])
        if kind == "user":
            return PrincipalClass("human", "Human user")
        if kind == "group":
            return PrincipalClass("group", "Google Group")
        return PrincipalClass("other", "Other / unclassified (domain)")
    if kind == "serviceAccount":
        sa = sa_kind(rest)
        if sa in ("default_compute", "default_appengine"):
            return PrincipalClass("default_sa", "Default service account", _PRINCIPAL_NOTES["default_sa"])
        if sa == "google_agent":
            return PrincipalClass("agent", "Google-managed service agent", _PRINCIPAL_NOTES["agent"])
        if sa == "user_managed":
            return PrincipalClass("user_sa", "User-created service account")
    return PrincipalClass("other", "Other / unclassified")


def _apply_principal_context(res, result, cid):
    """Explain a principal finding in terms of who holds it. A Google-managed agent is reported, one step lower."""
    cls = classify_principal(res.properties["member"], res.project)
    if result.status in (Status.WARNING, Status.FAIL) and cls.note:
        result.context = cls.note
        if cls.code == "agent":
            result.severity = lower_severity(CHECKS[cid].severity, 1)
    return result


def _matched(res, attribute, value):
    return [Evidence(res.source, res.id, attribute, value, res.collected_at)]


def _unreadable_result(res, analysis):
    """The role assignments are visible, but what some of them allow is not: say so, and never treat it as harmless."""
    issue = res.errors.get("permissions")
    status = issue.status if issue else Status.UNKNOWN
    detail = res.properties.get("unreadable_detail") or []
    reasons = "; ".join(d["text"] for d in detail) or ", ".join(analysis.unreadable_roles)
    return CheckResult(
        status, f"Permissions of {len(analysis.unreadable_roles)} assigned role(s) could not be assessed ({reasons}). "
                "The role assignment is visible, but what it allows is not, so this capability cannot be ruled out.")


def _principal_path_check(res, pick, describe, cid):
    a = analyze_principal(res)
    found = pick(a.confirmed)
    if found:
        result = CheckResult(Status.WARNING, describe(found), _matched(res, "matched_permissions", found))
        return _apply_principal_context(res, result, cid)
    maybe = pick(a.conditional)
    if maybe:
        result = CheckResult(Status.WARNING,
                             describe(maybe) + " (only through conditional bindings; conditions not evaluated)",
                             _matched(res, "matched_permissions", maybe), confidence="MEDIUM")
        return _apply_principal_context(res, result, cid)
    if a.unreadable_roles:
        return _unreadable_result(res, a)
    return CheckResult(Status.PASS)


# ---- Phase 2: IAM binding checks ----

@register_check(
    id="GCP-IAM-003", name="Custom role contains wildcard or escalation-capable permissions",
    category="IAM", subcategory="Custom Roles", resource_types=("iam_binding",),
    severity=Severity.MEDIUM,
    description="A custom role bound in the project policy contains a wildcard permission, or a permission "
                "that allows privilege escalation or service account impersonation.",
    why_it_matters="Custom roles are meant to be narrow. A role that includes these permissions lets any "
                   "holder widen its own access.",
    evidence_requirements="Role definition from iam roles.get and the binding from the project IAM policy.",
    remediation="Remove the permissions that are not needed from the custom role, or split the role so that "
                "escalation-capable permissions are granted separately and only where required.")
def check_iam_custom_role(res):
    if res.properties["role_kind"] != "custom":
        return CheckResult(Status.NOT_APPLICABLE)
    issue = res.errors.get("role_permissions")
    if issue:
        return CheckResult(
            issue.status, "Role permissions could not be assessed: " + describe_unread_role(res.properties.get("role", res.name), issue)
            + ". The binding is visible, but the role's permission set is not, so its risk is unknown (not harmless).")
    if res.properties.get("role_permissions") is None:
        return CheckResult(Status.UNKNOWN, "Role permissions were not collected, so this binding was not assessed")
    perms = set(res.properties["role_permissions"])
    wildcard = sorted(p for p in perms if "*" in p)
    risky = sorted(perms & (set(DIRECT_ESCALATION) | IMPERSONATION_PERMISSIONS))
    if wildcard or risky:
        parts = ([f"wildcard permissions: {', '.join(wildcard)}"] if wildcard else []) + \
                ([f"escalation-capable permissions: {', '.join(risky)}"] if risky else [])
        return CheckResult(Status.WARNING, "Custom role contains " + "; ".join(parts),
                           _matched(res, "matched_permissions", wildcard + risky))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-004", name="Binding references a deleted principal",
    category="IAM", subcategory="Orphaned Identities", resource_types=("iam_binding",),
    severity=Severity.LOW,
    description="The project IAM policy contains a binding for a user, group or service account that was deleted.",
    why_it_matters="Stale bindings clutter the policy. A recreated principal with the same name does not "
                   "inherit them, but they hide which access is really in use.",
    evidence_requirements="Project IAM policy members prefixed with 'deleted:'.",
    remediation="Remove the binding from the project IAM policy.")
def check_iam_deleted_principal(res):
    if res.properties["member"].startswith("deleted:"):
        return CheckResult(Status.WARNING, "Binding references a deleted principal", evidence_for(res, "member", "role"))
    return CheckResult(Status.PASS)


# ---- Phase 2: principal checks ----

@register_check(
    id="GCP-IAM-005", name="Principal holds permissions that allow privilege escalation",
    category="IAM", subcategory="Privilege Escalation", resource_types=("iam_principal",),
    severity=Severity.HIGH,
    description="Through project-level bindings the principal holds a permission that lets it grant itself "
                "more access (set IAM policy, create service account keys, update a custom role, create HMAC keys).",
    why_it_matters="If this identity is compromised, the attacker can obtain broader access than the identity "
                   "was intended to have. This is a capability finding: whether it is justified depends on the role of the identity.",
    evidence_requirements="Project IAM policy and the permissions of each bound role (iam roles.get).",
    remediation="Confirm the identity needs these permissions. Otherwise replace the role with one that does not "
                "include them, or move the grant to a narrower scope.")
def check_principal_direct_escalation(res):
    return _principal_path_check(res, lambda p: p.direct, lambda f: "; ".join(sorted(f)), "GCP-IAM-005")


@register_check(
    id="GCP-IAM-006", name="Principal can run workloads as a service account (actAs combination)",
    category="IAM", subcategory="Privilege Escalation", resource_types=("iam_principal",),
    severity=Severity.MEDIUM,
    description="The principal holds iam.serviceAccounts.actAs together with a permission that creates a "
                "resource running as a service account.",
    why_it_matters="The principal can start a workload as any service account in the project and use that "
                   "account's access, so its effective access equals the most privileged service account.",
    evidence_requirements="Project IAM policy and the permissions of each bound role (iam roles.get).",
    remediation="Grant roles/iam.serviceAccountUser on specific service accounts instead of the whole project, "
                "or remove the resource-creation permission.")
def check_principal_actas_combination(res):
    return _principal_path_check(
        res, lambda p: p.combinations,
        lambda f: "Can act as a service account and " + "; ".join(sorted(f)), "GCP-IAM-006")


@register_check(
    id="GCP-IAM-007", name="Principal can impersonate any service account in the project",
    category="IAM", subcategory="Service Account Impersonation", resource_types=("iam_principal",),
    severity=Severity.HIGH,
    description="Through project-level bindings the principal can generate access tokens or sign as service "
                "accounts (getAccessToken, signBlob, signJwt, implicitDelegation).",
    why_it_matters="The principal inherits the access of every service account in the project, including the "
                   "most privileged one.",
    evidence_requirements="Project IAM policy and the permissions of each bound role (iam roles.get).",
    remediation="Replace the project-level grant (for example roles/iam.serviceAccountTokenCreator) with a grant "
                "on the specific service accounts the identity needs.")
def check_principal_impersonation(res):
    return _principal_path_check(
        res, lambda p: p.impersonation,
        lambda f: "Can impersonate any service account in the project via " + ", ".join(f), "GCP-IAM-007")


@register_check(
    id="GCP-IAM-008", name="Principal from a personal account or an unapproved domain",
    category="IAM", subcategory="External Identities", resource_types=("iam_principal",),
    severity=Severity.MEDIUM,
    description="A user, group or domain principal is a personal Google account (gmail.com), or its domain is "
                "not in --allowed-domains.",
    why_it_matters="Personal accounts and outside domains are not governed by the organisation's identity controls "
                   "(MFA, lifecycle, offboarding).",
    evidence_requirements="Principal names in the project IAM policy. Domains outside the organisation can only be "
                          "identified when --allowed-domains is supplied.",
    remediation="Replace the principal with an identity from the organisation's directory, or add the domain to "
                "--allowed-domains if it is approved.")
def check_principal_domain(res):
    state = domain_state(res.properties["member"])
    ev = _matched(res, "member", res.properties["member"])
    if state == "consumer":
        return CheckResult(Status.WARNING, "Personal Google account has access to the project", ev)
    if state == "outside":
        domain = member_domain(res.properties["member"])
        return CheckResult(Status.WARNING, f"Principal domain '{domain}' is not in the allowed domains", ev)
    if state == "allowed":
        return CheckResult(Status.PASS)
    return CheckResult(Status.NOT_APPLICABLE)       # n/a, or no --allowed-domains supplied


@register_check(
    id="GCP-IAM-009", name="Service account from another project holds privileged access",
    category="IAM", subcategory="Cross-Project Access", resource_types=("iam_principal",),
    severity=Severity.MEDIUM,
    description="A user-created service account that belongs to a different project holds a primitive role "
                "or escalation/impersonation permissions in this project.",
    why_it_matters="Compromise of the other project gives access to this one, which widens the blast radius "
                   "across project boundaries.",
    evidence_requirements="Project IAM policy members and role permissions. Google-managed service agents are excluded.",
    remediation="Confirm the cross-project access is intended. Otherwise remove it, or grant a narrower role.")
def check_cross_project_sa(res):
    member = res.properties["member"]
    if not member.startswith("serviceAccount:"):
        return CheckResult(Status.NOT_APPLICABLE)
    email = member.split(":", 1)[1].lower()
    m = _USER_SA.match(email)
    if sa_kind(email) != "user_managed" or m.group(2) == res.project.lower():
        return CheckResult(Status.NOT_APPLICABLE)
    primitive = sorted({g["role"] for g in res.properties["grants"] if g["role"] in PRIVILEGED_PRIMITIVE_ROLES})
    if primitive:
        return CheckResult(Status.WARNING, f"Service account from project '{m.group(2)}' holds {', '.join(primitive)}",
                           _matched(res, "roles", primitive))
    a = analyze_principal(res)
    for paths in (a.confirmed, a.conditional):
        found = {**paths.direct, **paths.combinations}
        if found or paths.impersonation:
            return CheckResult(
                Status.WARNING,
                f"Service account from project '{m.group(2)}' holds privileged permissions: "
                + "; ".join(sorted(found) or paths.impersonation),
                _matched(res, "matched_permissions", found or paths.impersonation),
                confidence="HIGH" if paths is a.confirmed else "MEDIUM")
    if a.unreadable_roles:
        return _unreadable_result(res, a)
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-010", name="Default service account holds the Editor role",
    category="IAM", subcategory="Service Account Security", resource_types=("iam_principal",),
    severity=Severity.MEDIUM,
    description="The default Compute Engine or App Engine service account holds roles/editor on the project.",
    why_it_matters="Any workload that runs as the default service account gets Editor access to the project.",
    evidence_requirements="Project IAM policy bindings for the default service account.",
    remediation="Create dedicated service accounts with only the roles each workload needs and remove roles/editor "
                "from the default service account.")
def check_default_sa_editor(res):
    member = res.properties["member"]
    if not member.startswith("serviceAccount:") or \
            sa_kind(member.split(":", 1)[1]) not in ("default_compute", "default_appengine"):
        return CheckResult(Status.NOT_APPLICABLE)
    editor = [g for g in res.properties["grants"] if g["role"] == "roles/editor"]
    if any(not g["conditional"] for g in editor):
        return CheckResult(Status.FAIL, "Default service account holds roles/editor", _matched(res, "roles", ["roles/editor"]))
    if editor:
        return CheckResult(Status.WARNING, "Default service account holds roles/editor through a conditional "
                           "binding (condition not evaluated)", _matched(res, "roles", ["roles/editor"]),
                           confidence="MEDIUM")
    return CheckResult(Status.PASS)


# ---- Phase 2: service account checks ----

@register_check(
    id="GCP-IAM-011", name="Service account has user-managed keys",
    category="IAM", subcategory="Service Account Keys", resource_types=("service_account",),
    severity=Severity.MEDIUM,
    description="The service account has one or more user-managed keys (downloadable long-lived credentials).",
    why_it_matters="A user-managed key is valid until it is deleted or expires and works from anywhere. If it leaks, "
                   "the attacker has the service account's access.",
    evidence_requirements="Key list from iam serviceAccounts.keys.list, with keyType.",
    remediation="Prefer attached service accounts, Workload Identity Federation or impersonation. Delete keys that are "
                "not needed and rotate the rest.")
def check_sa_user_keys(res):
    missing = missing_evidence(res, "user_keys")
    if missing:
        return missing
    n = res.properties["user_keys"]
    if n:
        return CheckResult(Status.WARNING, f"{n} user-managed key(s) exist", evidence_for(res, "user_keys", "google_keys"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-012", name="User-managed service account key is older than the rotation limit",
    category="IAM", subcategory="Service Account Keys", resource_types=("service_account_key",),
    severity=Severity.MEDIUM,
    description="A user-managed key was created more than 90 days ago (validAfterTime) and is neither disabled nor expired.",
    why_it_matters="Long-lived credentials increase the window in which a leaked key can be used.",
    evidence_requirements="Key creation time from iam serviceAccounts.keys.list.",
    remediation="Create a replacement key, update the consumers, then delete the old key. Better, stop using keys.")
def check_sa_key_age(res):
    p = res.properties
    if p["disabled"]:
        return CheckResult(Status.NOT_APPLICABLE, "Key is disabled")
    expires = parse_ts(p["expires"])
    if expires and expires < _utcnow():
        return CheckResult(Status.NOT_APPLICABLE, "Key has expired")
    created = parse_ts(p["created"])
    if created is None:
        return CheckResult(Status.UNKNOWN, "Key creation time was not returned")
    age = days_since(created)
    if age > SETTINGS.key_max_age_days:
        return CheckResult(Status.FAIL, f"Key is {age} days old (limit {SETTINGS.key_max_age_days})",
                           evidence_for(res, "created"))
    return CheckResult(Status.PASS)


def _inactivity(res, label):
    """Shared logic for dormant accounts and unused keys, from Policy Analyzer activity records."""
    issue = res.errors.get("activity")
    if issue:
        return CheckResult(issue.status, f"Activity history unavailable: {issue.comment}")
    if not res.properties.get("activity_checked"):
        return CheckResult(Status.UNKNOWN, "Activity history was not collected")
    rec = res.properties.get("activity")
    if rec is None:
        return CheckResult(Status.UNKNOWN, "No activity record was returned for this resource")
    evidence = _matched(res, "activity", rec)
    last = parse_ts(rec.get("last"))
    limit = SETTINGS.dormant_days
    if last:
        idle = days_since(last)
        if idle > limit:
            return CheckResult(Status.WARNING, f"{label} last authenticated {idle} days ago (Policy Analyzer; "
                               "possible dormancy, not confirmed)", evidence)
        return CheckResult(Status.PASS)
    start, end = parse_ts(rec.get("start")), parse_ts(rec.get("end"))
    if start and end and (end - start).days >= limit:
        return CheckResult(Status.WARNING, f"{label}: no authentication seen in the {(end - start).days}-day "
                           "Policy Analyzer observation period (inferred: a missing record is not proof of non-use)",
                           evidence, confidence="MEDIUM")
    return CheckResult(Status.UNKNOWN, "No authentication seen, but the observation period is shorter than the limit")


@register_check(
    id="GCP-IAM-013", name="User-managed service account key not used recently",
    category="IAM", subcategory="Service Account Keys", resource_types=("service_account_key",),
    severity=Severity.LOW, advisory=True,
    description="Policy Analyzer shows no authentication with this key within the dormancy limit (90 days). This is "
                "an inference from a bounded observation window, so it is reported as a potential risk, never as a confirmed issue.",
    why_it_matters="An unused key is an exposure with no benefit.",
    evidence_requirements="serviceAccountKeyLastAuthentication activities from the Policy Analyzer API "
                          "(needs the API enabled and policyanalyzer.* query permission). Observation is limited to its window.",
    remediation="Disable the key, confirm nothing breaks, then delete it.")
def check_sa_key_unused(res):
    if res.properties["disabled"]:
        return CheckResult(Status.NOT_APPLICABLE, "Key is disabled")
    expires = parse_ts(res.properties["expires"])
    if expires and expires < _utcnow():
        return CheckResult(Status.NOT_APPLICABLE, "Key has expired")
    return _inactivity(res, "Key")


@register_check(
    id="GCP-IAM-014", name="Service account IAM policy grants access to public principals",
    category="IAM", subcategory="Public Access", resource_types=("service_account",),
    severity=Severity.CRITICAL,
    description="The IAM policy attached to the service account contains allUsers or allAuthenticatedUsers.",
    why_it_matters="Anyone could use the service account, depending on the role granted.",
    evidence_requirements="Service account IAM policy from iam serviceAccounts.getIamPolicy.",
    remediation="Remove the public principal from the service account policy.")
def check_sa_policy_public(res):
    missing = missing_evidence(res, "policy_members")
    if missing:
        return missing
    public = [b for b in res.properties["policy_members"] if b["member"] in PUBLIC_PRINCIPALS]
    if public:
        return CheckResult(Status.FAIL, "Service account policy allows public access",
                           _matched(res, "policy_members", public))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-015", name="Service account can be impersonated by a personal or unapproved-domain principal",
    category="IAM", subcategory="Service Account Impersonation", resource_types=("service_account",),
    severity=Severity.HIGH,
    description="A personal Google account, or a principal outside --allowed-domains, holds Token Creator, "
                "Service Account User or Service Account Admin on this service account.",
    why_it_matters="That principal can act with the service account's access without being governed by the "
                   "organisation's identity controls.",
    evidence_requirements="Service account IAM policy from iam serviceAccounts.getIamPolicy. Outside domains "
                          "can only be identified when --allowed-domains is supplied.",
    remediation="Remove the binding, or replace the principal with an identity from the organisation.")
def check_sa_external_impersonation(res):
    missing = missing_evidence(res, "policy_members")
    if missing:
        return missing
    hits = [b for b in res.properties["policy_members"]
            if b["role"] in SA_IMPERSONATION_ROLES and domain_state(b["member"]) in ("consumer", "outside")]
    if hits:
        conditional = all(b["conditional"] for b in hits)
        return CheckResult(Status.WARNING, "Impersonation granted to: " + ", ".join(sorted({b["member"] for b in hits})),
                           _matched(res, "policy_members", hits), confidence="MEDIUM" if conditional else "HIGH")
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-IAM-016", name="Service account appears dormant",
    category="IAM", subcategory="Dormant Identities", resource_types=("service_account",),
    severity=Severity.LOW, advisory=True,
    description="Policy Analyzer shows no authentication by this enabled service account within the dormancy limit (90 days). "
                "This is an inference from a bounded observation window, so it is reported as a potential risk, never as a confirmed issue.",
    why_it_matters="Unused identities keep their permissions and keys but no one notices if they are abused.",
    evidence_requirements="serviceAccountLastAuthentication activities from the Policy Analyzer API (needs the API "
                          "enabled and policyanalyzer.* query permission). Observation is limited to its window.",
    remediation="Confirm the account is unused, then disable it and delete it after a quiet period.")
def check_sa_dormant(res):
    if res.properties["disabled"]:
        return CheckResult(Status.NOT_APPLICABLE, "Service account is disabled")
    return _inactivity(res, "Service account")


# ======================================================================
# Phase 3 checks: network, compute and storage
# ======================================================================

# ---- firewall rules ----

def _ingress_from_internet(res):
    """'yes' if an enabled ingress ALLOW rule has an internet source, 'no' if its sources are narrower,
    None if the rule is disabled, a deny rule or an egress rule (nothing to assess)."""
    p = res.properties
    if p["disabled"] or p["direction"] != "INGRESS" or not p["allowed"]:
        return None
    return "yes" if set(p["source_ranges"]) & set(INTERNET_RANGES) else "no"


def _scope(p):
    targets = p["target_tags"] + p["target_service_accounts"]
    return "all instances in the network" if not targets else "instances with " + ", ".join(targets)


_FIREWALL_NOTE = ("Rule configuration only: higher-priority deny rules, hierarchical and network firewall "
                  "policies, and whether any instance has an external IP are not evaluated.")


def exposure_context(res):
    """Which VMs a permissive rule applies to. level: running_external | applicable | no_match | unknown.

    This is applicability, not reachability: rule priority, deny rules and firewall policies are not evaluated."""
    p = res.properties
    vms = p.get("matching_vms")
    targets = p["target_tags"] + p["target_service_accounts"]
    scope = "the rule applies to all instances in the network" if not targets else "the rule targets " + ", ".join(targets)
    if vms is None:
        return {"level": "unknown", "text": f"the VM inventory could not be read, so it is unknown whether any VM "
                                            f"matches ({scope})"}
    if not vms:
        return {"level": "no_match", "text": f"no VM currently matches ({scope}), so the rule exposes nothing today"}
    running = [v for v in vms if v["state"] == "running"]
    exposed = [v for v in running if v["external"]]
    names = _brief([v["name"] for v in (exposed or vms)], 4)
    if exposed:
        return {"level": "running_external",
                "text": f"{len(vms)} VM(s) match ({scope}); {len(running)} running, {len(exposed)} of them with an "
                        f"external IP ({names})"}
    return {"level": "applicable",
            "text": f"{len(vms)} VM(s) match ({scope}) but none is both running and has an external IP ({names})"}


_REACHABILITY_NOTE = ("Effective reachability is not verified: rule priority, deny rules and hierarchical or network "
                      "firewall policies are not evaluated.")


def _exposure_result(res, base, headline):
    """FAIL only when the rule is permissive AND applies to a running VM with an external IP. Everything else is a
    WARNING with a lower severity, because without a matching VM there is nothing exposed to confirm."""
    ctx = exposure_context(res)
    level, text = ctx["level"], f"{headline}; {ctx['text']}. {_REACHABILITY_NOTE}"
    evidence = evidence_for(res, "source_ranges", "allowed", "target_tags", "matching_vms")
    if level == "running_external":
        return CheckResult(Status.FAIL, text, evidence, confidence="MEDIUM", severity=base)
    if level == "applicable":
        return CheckResult(Status.WARNING, text, evidence, confidence="LOW", severity=lower_severity(base, 1))
    if level == "no_match":
        return CheckResult(Status.WARNING, text, evidence, confidence="LOW", severity=lower_severity(base, 2),
                           kind=FindingType.HARDENING)
    return CheckResult(Status.WARNING, text, evidence, confidence="LOW", severity=lower_severity(base, 1))


def _internet_port_check(res, port, label):
    state = _ingress_from_internet(res)
    if state is None:
        return CheckResult(Status.NOT_APPLICABLE)
    if state == "yes" and tcp_port_open(res.properties["allowed"], port):
        return _exposure_result(res, Severity.HIGH, f"{label} (port {port}) is open to the internet")
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-002", name="Firewall rule allows SSH from the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.HIGH,
    description="An enabled ingress rule allows TCP port 22 from 0.0.0.0/0 or ::/0. " + _FIREWALL_NOTE,
    why_it_matters="SSH reachable from anywhere is exposed to password guessing and exploitation of SSH vulnerabilities.",
    evidence_requirements="Firewall rules from compute firewalls.list.",
    remediation="Restrict the source range to known addresses or use Identity-Aware Proxy TCP forwarding (35.235.240.0/20).")
def check_fw_ssh(res):
    return _internet_port_check(res, SSH_PORT, "SSH")


@register_check(
    id="GCP-NET-003", name="Firewall rule allows RDP from the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.HIGH,
    description="An enabled ingress rule allows TCP port 3389 from 0.0.0.0/0 or ::/0. " + _FIREWALL_NOTE,
    why_it_matters="RDP reachable from anywhere is a common target for credential attacks and ransomware.",
    evidence_requirements="Firewall rules from compute firewalls.list.",
    remediation="Restrict the source range to known addresses or use Identity-Aware Proxy TCP forwarding.")
def check_fw_rdp(res):
    return _internet_port_check(res, RDP_PORT, "RDP")


@register_check(
    id="GCP-NET-004", name="Firewall rule allows all protocols or all ports from the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.CRITICAL,
    description="An enabled ingress rule allows every protocol, or every TCP/UDP port, from 0.0.0.0/0 or ::/0. "
                + _FIREWALL_NOTE,
    why_it_matters="Every service on the targeted instances is reachable from the internet.",
    evidence_requirements="Firewall rules from compute firewalls.list.",
    remediation="Replace the rule with one that allows only the ports the workload serves, from the sources that need them.")
def check_fw_allow_all(res):
    state = _ingress_from_internet(res)
    if state is None:
        return CheckResult(Status.NOT_APPLICABLE)
    if state == "yes" and allows_all_traffic(res.properties["allowed"]):
        return _exposure_result(res, Severity.CRITICAL, "All protocols or ports are open to the internet")
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-005", name="Firewall rule exposes database or management ports to the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.HIGH,
    description="An enabled ingress rule opens well-known database, remote-access or orchestration ports "
                "(for example 3306, 5432, 6379, 27017, 2375, 10250) to 0.0.0.0/0 or ::/0. SSH and RDP are "
                "covered by GCP-NET-002/003; rules that open every port by GCP-NET-004. " + _FIREWALL_NOTE,
    why_it_matters="These services are frequent targets and are rarely meant to be public.",
    evidence_requirements="Firewall rules from compute firewalls.list.",
    remediation="Restrict the source range, or put the service behind a private address, VPN or Identity-Aware Proxy.")
def check_fw_sensitive_ports(res):
    state = _ingress_from_internet(res)
    if state is None or (state == "yes" and allows_all_traffic(res.properties["allowed"])):
        return CheckResult(Status.NOT_APPLICABLE)
    found = explicit_ports_open(res.properties["allowed"], SENSITIVE_PORTS) if state == "yes" else {}
    if found:
        listing = ", ".join(f"{label} ({port})" for port, label in sorted(found.items()))
        base = max((PORT_SEVERITY.get(port, Severity.HIGH) for port in found), key=Severity.RANK.get)
        return _exposure_result(res, base, f"Sensitive ports open to the internet: {listing}")
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-016", name="Application ports open to the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.MEDIUM,
    description="An enabled ingress rule opens TCP/UDP ports other than 80/443, SSH, RDP and the well-known "
                "database and management ports to 0.0.0.0/0 or ::/0. The service behind a custom port is not known, "
                "so this is reported as a potential risk; web ports (80/443) alone are not reported. "
                + _FIREWALL_NOTE,
    why_it_matters="A custom port often belongs to an application or an admin interface that was never meant to be public.",
    evidence_requirements="Firewall rules from compute firewalls.list and the VM inventory from compute instances.aggregatedList.",
    remediation="Confirm what listens on the port. Restrict the source range, or front the service with a load balancer or Identity-Aware Proxy.")
def check_fw_custom_ports(res):
    state = _ingress_from_internet(res)
    if state is None:
        return CheckResult(Status.NOT_APPLICABLE)
    entries = res.properties["allowed"]
    if state == "no" or exposure_class(entries) in ("web", "none"):
        return CheckResult(Status.PASS)
    if exposure_class(entries) != "custom":
        return CheckResult(Status.NOT_APPLICABLE)          # all / admin ports are covered by their own checks
    ranges = custom_port_ranges(entries)
    span = sum(hi - lo + 1 for lo, hi in ranges)
    listing = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in ranges[:6])
    base = Severity.HIGH if span >= 1000 else Severity.MEDIUM
    return _exposure_result(res, base, f"Application port(s) {listing} open to the internet (service not identified)")


@register_check(
    id="GCP-NET-006", name="Internet-facing firewall rule has logging disabled",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.LOW,
    description="An enabled ingress ALLOW rule open to the internet does not have firewall rules logging enabled.",
    why_it_matters="Without logs there is no record of which connections the rule admitted.",
    evidence_requirements="Firewall rule logConfig from compute firewalls.list.",
    remediation="Enable firewall rules logging on the rule, or replace the rule with a narrower one.")
def check_fw_logging(res):
    state = _ingress_from_internet(res)
    if state != "yes":
        return CheckResult(Status.NOT_APPLICABLE)
    if not res.properties["logging"]:
        return CheckResult(Status.WARNING, "Rule is open to the internet and logging is disabled",
                           evidence_for(res, "source_ranges", "logging"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-007", name="Explicit allow-all egress rule to the internet",
    category="Network", subcategory="Firewall Rules", resource_types=("firewall_rule",),
    severity=Severity.LOW,
    description="An enabled egress ALLOW rule opens every protocol or port to 0.0.0.0/0 or ::/0. GCP already "
                "allows egress by default (an implied rule), so this only appears when it was added explicitly.",
    why_it_matters="Unrestricted egress makes data exfiltration and command-and-control traffic easier. Whether "
                   "that matters depends on the workload.",
    evidence_requirements="Firewall rules from compute firewalls.list.",
    remediation="Restrict egress to the destinations the workload needs, or add deny rules for the rest.")
def check_fw_egress(res):
    p = res.properties
    if p["disabled"] or p["direction"] != "EGRESS" or not p["allowed"]:
        return CheckResult(Status.NOT_APPLICABLE)
    if set(p["destination_ranges"]) & set(INTERNET_RANGES) and allows_all_traffic(p["allowed"]):
        return CheckResult(Status.WARNING, "Explicit allow-all egress to the internet",
                           evidence_for(res, "destination_ranges", "allowed"))
    return CheckResult(Status.PASS)


# ---- VPC networks, peering and routes ----

@register_check(
    id="GCP-NET-008", name="Default VPC network exists",
    category="Network", subcategory="VPC Design", resource_types=("vpc_network",),
    severity=Severity.MEDIUM,
    description="The project still has the auto-created 'default' network, which comes with permissive "
                "default firewall rules (SSH, RDP, ICMP and all internal traffic).",
    why_it_matters="Workloads placed in the default network inherit open rules nobody chose.",
    evidence_requirements="Network list from compute networks.list.",
    remediation="Create purpose-built networks and delete the default network once nothing uses it.")
def check_default_network(res):
    if res.name == "default" and not res.properties["legacy"]:
        return CheckResult(Status.WARNING, "Default network exists", evidence_for(res, "auto_mode"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-009", name="Legacy network exists",
    category="Network", subcategory="VPC Design", resource_types=("vpc_network",),
    severity=Severity.MEDIUM,
    description="The network is a legacy network (it has an IPv4Range and no subnets).",
    why_it_matters="Legacy networks are deprecated and cannot use modern controls such as flow logs and Private Google Access.",
    evidence_requirements="Network IPv4Range from compute networks.list.",
    remediation="Migrate workloads to a VPC network with subnets and delete the legacy network.")
def check_legacy_network(res):
    if res.properties["legacy"]:
        return CheckResult(Status.FAIL, "Legacy network in use", evidence_for(res, "legacy"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-010", name="VPC peering with a network in another project",
    category="Network", subcategory="Peering", resource_types=("vpc_network",),
    severity=Severity.LOW,
    description="The network is peered with a network that belongs to a different project.",
    why_it_matters="Peered networks can reach each other, so a compromise in the peer's project can become a "
                   "path into this one. Peering is often intentional; confirm that the peer is trusted.",
    evidence_requirements="Network peerings from compute networks.list.",
    remediation="Confirm the peer project is trusted. Limit exchanged routes, and use firewall rules to restrict peer traffic.")
def check_cross_project_peering(res):
    foreign = [p for p in res.properties["peerings"] if p["peer_project"] not in (None, res.project)]
    if foreign:
        return CheckResult(Status.WARNING, "Peered with network(s) in other project(s): " + ", ".join(
            sorted(f"{p['peer_project']}/{p['peer_network']}" for p in foreign)),
            _matched(res, "peerings", foreign))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-011", name="VPC peering is not active",
    category="Network", subcategory="Peering", resource_types=("vpc_network",),
    severity=Severity.LOW,
    description="A peering of this network is in a state other than ACTIVE (typically INACTIVE after the peer "
                "network deleted its side).",
    why_it_matters="Stale peerings are left-over configuration. If the peer side is recreated the connection can come back unexpectedly.",
    evidence_requirements="Network peering state from compute networks.list.",
    remediation="Delete the peering if it is no longer needed.")
def check_inactive_peering(res):
    stale = [p for p in res.properties["peerings"] if p["state"] != "ACTIVE"]
    if stale:
        return CheckResult(Status.WARNING, "Peering not active: " + ", ".join(f"{p['name']} ({p['state'] or 'unknown'})" for p in stale),
                           _matched(res, "peerings", stale))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-NET-012", name="Custom default route sends internet traffic to a non-gateway next hop",
    category="Network", subcategory="Routing", resource_types=("vpc_network",),
    severity=Severity.LOW,
    description="A route for 0.0.0.0/0 or ::/0 points to an instance, IP address, VPN tunnel, load balancer or "
                "peering instead of the default internet gateway.",
    why_it_matters="All matching traffic is steered through that next hop. That is correct for a firewall "
                   "appliance or on-premises egress, and a traffic-interception path if it is not intended.",
    evidence_requirements="Routes from compute routes.list.",
    remediation="Confirm the next hop is an approved inspection or egress point and who can change the route.")
def check_route_override(res):
    missing = missing_evidence(res, "internet_route_overrides")
    if missing:
        return missing
    found = res.properties["internet_route_overrides"]
    if found:
        return CheckResult(Status.WARNING, "Default route via: " + ", ".join(
            f"{r['route']} -> {r['next_hop']}" for r in found), _matched(res, "internet_route_overrides", found))
    return CheckResult(Status.PASS)


# ---- subnets ----

def _user_subnet(res):
    return res.properties["purpose"] in USER_SUBNET_PURPOSES


@register_check(
    id="GCP-NET-013", name="VPC Flow Logs disabled on subnet",
    category="Network", subcategory="Logging", resource_types=("vpc_subnet",),
    severity=Severity.MEDIUM,
    description="Flow logs are not enabled on the subnet. Proxy-only and Private Service Connect subnets are not assessed.",
    why_it_matters="Flow logs are the main record of network connections for investigation and for spotting scanning or exfiltration.",
    evidence_requirements="Subnet logConfig / enableFlowLogs from compute subnetworks.aggregatedList.",
    remediation="Enable VPC Flow Logs on the subnet. Tune the sampling rate and aggregation interval to control cost.")
def check_flow_logs(res):
    if not _user_subnet(res):
        return CheckResult(Status.NOT_APPLICABLE, "Subnet purpose does not support flow logs")
    if res.properties["flow_logs"]:
        return CheckResult(Status.PASS)
    return CheckResult(Status.FAIL, "VPC Flow Logs are disabled", evidence_for(res, "flow_logs", "purpose"))


@register_check(
    id="GCP-NET-014", name="Private Google Access disabled on subnet",
    category="Network", subcategory="Private Connectivity", resource_types=("vpc_subnet",),
    severity=Severity.LOW,
    description="Private Google Access is off, so VMs without an external IP cannot reach Google APIs privately.",
    why_it_matters="Teams that cannot reach Google APIs privately often add external IPs or broad NAT, which widens exposure. "
                   "It does not matter for subnets whose VMs have no need for Google APIs.",
    evidence_requirements="Subnet privateIpGoogleAccess from compute subnetworks.aggregatedList.",
    remediation="Enable Private Google Access on subnets that host VMs without external IPs.")
def check_private_google_access(res):
    if not _user_subnet(res):
        return CheckResult(Status.NOT_APPLICABLE, "Subnet purpose does not support Private Google Access")
    if res.properties["private_google_access"]:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Private Google Access is disabled",
                       evidence_for(res, "private_google_access", "purpose"))


@register_check(
    id="GCP-NET-015", name="External load balancer accepts unencrypted HTTP",
    category="Network", subcategory="Internet-facing Services", resource_types=("forwarding_rule",),
    severity=Severity.MEDIUM,
    description="An external forwarding rule targets an HTTP proxy (not HTTPS). Redirects to HTTPS are not evaluated.",
    why_it_matters="Traffic and session cookies can be read or altered on the path.",
    evidence_requirements="Forwarding rule scheme and target from compute forwardingRules.aggregatedList.",
    remediation="Serve over HTTPS and redirect HTTP to HTTPS in the URL map.")
def check_lb_http(res):
    p = res.properties
    if not str(p["scheme"]).startswith("EXTERNAL") or "/targetHttpProxies/" not in p["target"]:
        return CheckResult(Status.NOT_APPLICABLE)
    return CheckResult(Status.WARNING, "External load balancer has a plain HTTP listener",
                       evidence_for(res, "scheme", "target", "port_range"))


# ---- Compute Engine instances ----

def effective_flag(res, key):
    """Instance metadata value if set, else the project's. None if it cannot be determined."""
    value = res.properties["md"].get(key)
    if value is not None:
        return value
    project = res.properties.get("project_md")
    return None if project is None else bool(project.get(key))


def _metadata_gap(res):
    issue = res.errors.get("project_metadata")
    if issue:
        return CheckResult(issue.status, f"Project metadata unavailable: {issue.comment}")
    return CheckResult(Status.UNKNOWN, "Project metadata was not collected")


@register_check(
    id="GCP-COMPUTE-002", name="Instance uses the default Compute Engine service account",
    category="Compute", subcategory="Service Account Attachment", resource_types=("compute_instance",),
    severity=Severity.MEDIUM,
    description="The instance runs as the default Compute Engine service account (PROJECT_NUMBER-compute@developer.gserviceaccount.com).",
    why_it_matters="The default account is shared by many workloads and often holds the Editor role, so a "
                   "compromised VM may reach far more than it needs.",
    evidence_requirements="Instance serviceAccounts from compute instances.aggregatedList.",
    remediation="Create a dedicated service account with only the roles the workload needs and attach it to the instance.")
def check_default_sa_attached(res):
    if any(sa_kind(e) == "default_compute" for e in res.properties["sa_emails"]):
        return CheckResult(Status.WARNING, "Instance runs as the default Compute Engine service account",
                           evidence_for(res, "sa_emails"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-003", name="Default service account with full access to all Cloud APIs",
    category="Compute", subcategory="Service Account Attachment", resource_types=("compute_instance",),
    severity=Severity.HIGH,
    description="The instance runs as the default Compute Engine service account with the cloud-platform access scope "
                "(FAIL), or with other broad scopes such as full Compute, Storage read/write or BigQuery (WARNING). "
                "A dedicated service account with the cloud-platform scope and least-privilege IAM roles is the "
                "recommended pattern and is not flagged.",
    why_it_matters="Access scopes do not narrow the account's IAM roles any further, so the VM can use every "
                   "permission the default account has.",
    evidence_requirements="Instance serviceAccounts and scopes from compute instances.aggregatedList.",
    remediation="Attach a dedicated service account, and grant only the roles it needs.")
def check_default_sa_full_scope(res):
    p = res.properties
    if not any(sa_kind(e) == "default_compute" for e in p["sa_emails"]):
        return CheckResult(Status.PASS)
    if FULL_ACCESS_SCOPE in p["sa_scopes"]:
        return CheckResult(Status.FAIL, "Default service account has the cloud-platform scope (all Cloud APIs)",
                           evidence_for(res, "sa_emails", "sa_scopes"))
    broad = sorted(set(p["sa_scopes"]) & set(BROAD_SCOPES))
    if broad:
        return CheckResult(Status.WARNING, "Default service account has broad access scopes: "
                           + ", ".join(s.rsplit("/", 1)[-1] for s in broad),
                           evidence_for(res, "sa_emails", "sa_scopes"), severity=Severity.MEDIUM)
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-004", name="Shielded VM features disabled",
    category="Compute", subcategory="Shielded VM", resource_types=("compute_instance",),
    severity=Severity.MEDIUM, confidence="MEDIUM",
    description="vTPM or integrity monitoring is off (confirmed), or Secure Boot is off or the instance has no "
                "Shielded VM configuration (potential: some images do not support it).",
    why_it_matters="Shielded VM protects against boot-level malware and lets you detect tampering.",
    evidence_requirements="Instance shieldedInstanceConfig from compute instances.aggregatedList.",
    remediation="Use a Shielded VM image and enable vTPM and integrity monitoring (and Secure Boot where the OS supports it).")
def check_shielded_vm(res):
    s = res.properties["shielded"]
    if s is None:
        return CheckResult(Status.WARNING, "No Shielded VM configuration on the instance (image may not support it)")
    off = [name for name, key in (("vTPM", "vtpm"), ("integrity monitoring", "integrity")) if not s[key]]
    if off:
        return CheckResult(Status.FAIL, "Shielded VM " + " and ".join(off) + " disabled",
                           evidence_for(res, "shielded"), confidence="HIGH")
    if not s["secure_boot"]:
        return CheckResult(Status.WARNING, "Secure Boot is disabled", evidence_for(res, "shielded"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-005", name="OS Login not enabled",
    category="Compute", subcategory="SSH Access", resource_types=("compute_instance",),
    severity=Severity.MEDIUM,
    description="OS Login is off for the instance (instance metadata, else project metadata). Organization "
                "policies that force OS Login are not evaluated.",
    why_it_matters="Without OS Login, SSH access is managed through keys in metadata, outside IAM and without central audit.",
    evidence_requirements="Instance metadata and project common instance metadata (enable-oslogin).",
    remediation="Set enable-oslogin=TRUE on the project (or the instance) and grant roles/compute.osLogin.")
def check_os_login(res):
    flag = effective_flag(res, "enable-oslogin")
    if flag is None:
        return _metadata_gap(res)
    if flag:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "OS Login is not enabled", evidence_for(res, "md", "project_md"))


@register_check(
    id="GCP-COMPUTE-006", name="Project-wide SSH keys allowed on the instance",
    category="Compute", subcategory="SSH Access", resource_types=("compute_instance",),
    severity=Severity.MEDIUM,
    description="The project has SSH keys in its metadata, OS Login is off and the instance does not block project-wide keys.",
    why_it_matters="Anyone whose key is in project metadata can log in to every such instance.",
    evidence_requirements="Instance metadata and project common instance metadata (block-project-ssh-keys, ssh-keys).",
    remediation="Enable OS Login, or set block-project-ssh-keys=TRUE on the instance and manage keys per instance.")
def check_project_ssh_keys(res):
    p = res.properties
    login = effective_flag(res, "enable-oslogin")
    if login is None or p.get("project_md") is None:
        return _metadata_gap(res)
    if login:
        return CheckResult(Status.NOT_APPLICABLE, "OS Login is enabled")
    if p["md"]["block-project-ssh-keys"]:
        return CheckResult(Status.PASS)
    keys = p["project_md"]["ssh_key_count"]
    if keys:
        return CheckResult(Status.WARNING, f"{keys} project-wide SSH key(s) apply to this instance",
                           evidence_for(res, "project_md"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-007", name="Serial port access enabled",
    category="Compute", subcategory="SSH Access", resource_types=("compute_instance",),
    severity=Severity.MEDIUM,
    description="Interactive serial port access is enabled (serial-port-enable on the instance, else the project). "
                "The constraints/compute.disableSerialPortAccess organization policy is not evaluated.",
    why_it_matters="The serial console bypasses network firewall rules and IP restrictions.",
    evidence_requirements="Instance metadata and project common instance metadata (serial-port-enable).",
    remediation="Remove serial-port-enable or set it to FALSE, and enforce the organization policy.")
def check_serial_port(res):
    flag = effective_flag(res, "serial-port-enable")
    if flag is None:
        return _metadata_gap(res)
    if flag:
        return CheckResult(Status.FAIL, "Serial port access is enabled", evidence_for(res, "md", "project_md"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-008", name="IP forwarding enabled on instance",
    category="Compute", subcategory="Network Exposure", resource_types=("compute_instance",),
    severity=Severity.MEDIUM,
    description="The instance can send and receive packets with a different source or destination IP.",
    why_it_matters="Needed for routers and appliances, and otherwise a way to bypass network controls that assume the source address.",
    evidence_requirements="Instance canIpForward from compute instances.aggregatedList.",
    remediation="Disable IP forwarding unless the instance is a gateway or network appliance.")
def check_ip_forwarding(res):
    if res.properties["can_ip_forward"]:
        return CheckResult(Status.WARNING, "IP forwarding is enabled", evidence_for(res, "can_ip_forward"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-009", name="SSH keys stored in instance metadata",
    category="Compute", subcategory="SSH Access", resource_types=("compute_instance",),
    severity=Severity.LOW,
    description="The instance has SSH keys in its own metadata and OS Login is not enabled. Key material is not recorded; only the count.",
    why_it_matters="Keys in metadata are not tied to IAM identities, are rarely rotated and survive staff changes.",
    evidence_requirements="Instance metadata (ssh-keys) from compute instances.aggregatedList.",
    remediation="Enable OS Login and remove the keys from metadata.")
def check_instance_ssh_keys(res):
    p = res.properties
    if effective_flag(res, "enable-oslogin"):
        return CheckResult(Status.NOT_APPLICABLE, "OS Login is enabled")
    count = p["md"]["ssh_key_count"]
    if count:
        return CheckResult(Status.WARNING, f"{count} SSH key(s) stored in instance metadata", evidence_for(res, "md"))
    return CheckResult(Status.PASS)


# ---- disks, snapshots, images ----

@register_check(
    id="GCP-COMPUTE-010", name="Persistent disk is not attached to any instance",
    category="Compute", subcategory="Unused Resources", resource_types=("compute_disk",),
    severity=Severity.LOW,
    description="A READY disk has no instances using it.",
    why_it_matters="Detached disks keep data nobody watches, and can be attached to another VM by anyone with the right permission.",
    evidence_requirements="Disk users from compute disks.aggregatedList.",
    remediation="Snapshot the disk if the data is needed and delete it, or reattach it.")
def check_unattached_disk(res):
    p = res.properties
    if p["state"] != "READY":
        return CheckResult(Status.NOT_APPLICABLE, f"Disk state is {p['state'] or 'unknown'}")
    if not p["attached_to"]:
        return CheckResult(Status.WARNING, "Disk is not attached to any instance", evidence_for(res, "attached_to", "state"))
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-COMPUTE-011", name="Snapshot or image is shared publicly",
    category="Compute", subcategory="Public Access", resource_types=("compute_snapshot", "compute_image"),
    severity=Severity.CRITICAL,
    description="The IAM policy of a custom snapshot or image contains allUsers or allAuthenticatedUsers.",
    why_it_matters="Anyone can create a disk from it and read the data, including credentials and customer data left on the disk.",
    evidence_requirements="Snapshot/image IAM policy from compute snapshots/images getIamPolicy.",
    remediation="Remove the public principal from the policy and rotate any secret that was on the disk.")
def check_public_snapshot_image(res):
    missing = missing_evidence(res, "public")
    if missing:
        return missing
    if res.properties["public"]:
        return CheckResult(Status.FAIL, f"{res.properties['kind']} is shared publicly", evidence_for(res, "iam_members"))
    return CheckResult(Status.PASS)


# ---- Cloud Storage ----

def _acl_hits(entries):
    return [e for e in (entries or []) if e["entity"] in PUBLIC_PRINCIPALS]


@register_check(
    id="GCP-STORAGE-002", name="Bucket ACL grants access to public principals",
    category="Storage", subcategory="Public Access", resource_types=("storage_bucket",),
    severity=Severity.CRITICAL,
    description="The bucket ACL, or the default ACL for new objects, grants access to allUsers or "
                "allAuthenticatedUsers. Only applies while uniform bucket-level access is off. Individual "
                "object ACLs are not read (that would require listing objects).",
    why_it_matters="Legacy ACLs make the bucket, or every object created later, readable by anyone.",
    evidence_requirements="Bucket ACL and default object ACL from storage buckets.get (full projection).",
    remediation="Enable uniform bucket-level access (which disables ACLs) and remove the public entries.")
def check_storage_acl_public(res):
    p = res.properties
    if p["uniform_access"] is True:
        return CheckResult(Status.NOT_APPLICABLE, "ACLs are disabled by uniform bucket-level access")
    bucket, default = _acl_hits(p["acl_entries"]), _acl_hits(p["default_acl_entries"])
    if bucket or default:
        parts = ([f"Bucket ACL grants {', '.join(sorted({e['role'] for e in bucket}))} to "
                  f"{', '.join(sorted({e['entity'] for e in bucket}))}"] if bucket else []) + \
                ([f"Default object ACL grants {', '.join(sorted({e['role'] for e in default}))} to "
                  f"{', '.join(sorted({e['entity'] for e in default}))} on new objects"] if default else [])
        text = "; ".join(parts)
        if p.get("public_access_prevention") == "enforced":
            return CheckResult(Status.WARNING, f"{text}, but public access prevention is enforced on the bucket, which "
                               "is documented to block public access. Remove the ACL entry so it cannot take effect "
                               "if the prevention is lifted", evidence_for(res, "acl_entries", "default_acl_entries"),
                               confidence="MEDIUM", severity=Severity.MEDIUM, kind=FindingType.HARDENING)
        return CheckResult(Status.FAIL, text, evidence_for(res, "acl_entries", "default_acl_entries"),
                           severity=Severity.CRITICAL if bucket else Severity.HIGH)
    for key in ("acl_entries", "default_acl_entries"):
        if res.errors.get(key):
            return CheckResult(res.errors[key].status, res.errors[key].comment)
    if p["acl_entries"] is None or p["default_acl_entries"] is None:
        return CheckResult(Status.UNKNOWN, "Bucket ACLs were not collected")
    return CheckResult(Status.PASS)


@register_check(
    id="GCP-STORAGE-003", name="Public access prevention not enforced",
    category="Storage", subcategory="Public Access", resource_types=("storage_bucket",),
    severity=Severity.MEDIUM, confidence="MEDIUM",
    description="Public access prevention is not set to 'enforced' on the bucket. An organization policy "
                "(constraints/storage.publicAccessPrevention) can enforce it without showing here.",
    why_it_matters="Enforcement blocks allUsers/allAuthenticatedUsers grants even if someone adds them later.",
    evidence_requirements="Bucket iamConfiguration.publicAccessPrevention from storage buckets.list.",
    remediation="Enforce public access prevention on the bucket, or through the organization policy.")
def check_storage_pap(res):
    if res.properties["public_access_prevention"] == "enforced":
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Public access prevention is not enforced on the bucket (hardening "
                       "recommendation: it blocks public grants, and its absence does not mean the data is public; "
                       "an organization policy may enforce it)", evidence_for(res, "public_access_prevention"),
                       severity=Severity.LOW)


@register_check(
    id="GCP-STORAGE-004", name="Uniform bucket-level access disabled",
    category="Storage", subcategory="Access Control", resource_types=("storage_bucket",),
    severity=Severity.MEDIUM,
    description="The bucket still uses fine-grained ACLs next to IAM.",
    why_it_matters="Two access systems make it hard to see who can read the data, and ACLs can grant public access that IAM review misses.",
    evidence_requirements="Bucket iamConfiguration.uniformBucketLevelAccess from storage buckets.list.",
    remediation="Enable uniform bucket-level access after checking that nothing depends on object ACLs.")
def check_storage_ubla(res):
    uniform = res.properties["uniform_access"]
    if uniform is None:
        return CheckResult(Status.UNKNOWN, "Uniform bucket-level access setting was not returned")
    if uniform:
        return CheckResult(Status.PASS)
    p = res.properties
    entries = (p.get("acl_entries") or []) + (p.get("default_acl_entries") or [])
    custom = sorted({e["entity"] for e in entries if not str(e["entity"]).startswith("project-")})
    if custom:
        return CheckResult(Status.WARNING, "Uniform bucket-level access is disabled and fine-grained ACLs grant access "
                           f"to: {', '.join(custom)} (hardening recommendation; this alone does not make data public)",
                           evidence_for(res, "uniform_access", "acl_entries"), severity=Severity.MEDIUM)
    return CheckResult(Status.WARNING, "Uniform bucket-level access is disabled (hardening recommendation; this alone "
                       "does not make data public)", evidence_for(res, "uniform_access"), severity=Severity.LOW)


@register_check(
    id="GCP-STORAGE-005", name="Object versioning disabled",
    category="Storage", subcategory="Data Protection", resource_types=("storage_bucket",),
    severity=Severity.LOW,
    description="Versioning is off, so overwritten or deleted objects cannot be recovered from the bucket.",
    why_it_matters="Accidental deletion and ransomware-style overwrites are not recoverable. Not every bucket needs versioning (for example caches and logs).",
    evidence_requirements="Bucket versioning from storage buckets.list.",
    remediation="Enable versioning on buckets with data that matters, with a lifecycle rule to limit old versions.")
def check_storage_versioning(res):
    versioning = res.properties["versioning"]
    if versioning is None:
        return CheckResult(Status.UNKNOWN, "Versioning setting was not returned")
    if versioning:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Object versioning is disabled (resilience recommendation: overwritten or "
                       "deleted objects cannot be recovered; not a security vulnerability by itself)",
                       evidence_for(res, "versioning"))


@register_check(
    id="GCP-STORAGE-006", name="Retention policy is not locked",
    category="Storage", subcategory="Data Protection", resource_types=("storage_bucket",),
    severity=Severity.LOW,
    description="The bucket has a retention policy that has not been locked, so it can still be shortened or removed. "
                "A bucket without a retention policy is not flagged: retention is a requirement only for some data.",
    why_it_matters="An unlocked policy does not protect against a privileged user or attacker removing it.",
    evidence_requirements="Bucket retentionPolicy from storage buckets.list.",
    remediation="Lock the retention policy once its duration is final (the lock cannot be undone).")
def check_storage_retention(res):
    p = res.properties
    if not p["retention_period"]:
        return CheckResult(Status.NOT_APPLICABLE, "No retention policy")
    if p["retention_locked"]:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Retention policy exists but is not locked (resilience recommendation: it "
                       "can still be shortened or removed)", evidence_for(res, "retention_period", "retention_locked"))


@register_check(
    id="GCP-STORAGE-007", name="Bucket access logging not configured",
    category="Storage", subcategory="Logging", resource_types=("storage_bucket",),
    severity=Severity.LOW, confidence="MEDIUM",
    description="The bucket has no usage/storage access log configuration. Cloud Audit Logs (Data Access) are the "
                "alternative and are not evaluated here, so this is a potential gap only.",
    why_it_matters="Without object-level access records, reads of sensitive data cannot be investigated.",
    evidence_requirements="Bucket logging from storage buckets.list.",
    remediation="Enable Data Access audit logs for Cloud Storage, or configure bucket usage logging to a separate bucket.")
def check_storage_logging(res):
    if res.properties["logging"]:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Bucket access logging is not configured (Data Access audit logs not evaluated)",
                       evidence_for(res, "logging"))


@register_check(
    id="GCP-STORAGE-008", name="Bucket access granted to a personal account or an unapproved domain",
    category="Storage", subcategory="External Identities", resource_types=("storage_bucket",),
    severity=Severity.MEDIUM,
    description="The bucket IAM policy grants a role to a personal Google account (gmail.com), or to a "
                "user/group/domain outside --allowed-domains.",
    why_it_matters="Those identities are not governed by the organization's identity controls.",
    evidence_requirements="Bucket IAM policy from storage buckets.getIamPolicy. Outside domains can only be identified when --allowed-domains is supplied.",
    remediation="Replace the principal with an identity from the organization, or add the domain to --allowed-domains if approved.")
def check_storage_external(res):
    missing = missing_evidence(res, "iam_members")
    if missing:
        return missing
    states = {m: domain_state(m) for m in res.properties["iam_members"]}
    flagged = sorted(m for m, s in states.items() if s in ("consumer", "outside"))
    if flagged:
        return CheckResult(Status.WARNING, "Access granted to: " + ", ".join(flagged), _matched(res, "iam_members", flagged))
    if any(s == "allowed" for s in states.values()):
        return CheckResult(Status.PASS)
    return CheckResult(Status.NOT_APPLICABLE)


# ======================================================================
# 9. SERVICE REGISTRY AND ROW RENDERERS
# ======================================================================

# ----------------------------------------------------------------------
# Per-check report metadata: documentation, finding type of WARNING results, grouping
# ----------------------------------------------------------------------

_G = "https://cloud.google.com/"
_VISIBLE_VS_ASSESSED = (" A role assignment is visible even when the role's permissions cannot be read; only permissions "
                        "that could be read are assessed, and unreadable roles are reported as not assessed.")

CHECK_META = {
    # identity and IAM
    "GCP-IAM-001": dict(docs=_G + "iam/docs/principal-identifiers"),
    "GCP-IAM-002": dict(docs=_G + "iam/docs/roles-overview#basic"),
    "GCP-IAM-003": dict(docs=_G + "iam/docs/creating-custom-roles", description_extra=_VISIBLE_VS_ASSESSED),
    "GCP-IAM-004": dict(docs=_G + "iam/docs/policies", warning_kind=FindingType.HARDENING),
    "GCP-IAM-005": dict(docs=_G + "iam/docs/roles-overview", description_extra=_VISIBLE_VS_ASSESSED),
    "GCP-IAM-006": dict(docs=_G + "iam/docs/service-account-impersonation", description_extra=_VISIBLE_VS_ASSESSED),
    "GCP-IAM-007": dict(docs=_G + "iam/docs/service-account-impersonation", description_extra=_VISIBLE_VS_ASSESSED),
    "GCP-IAM-008": dict(docs=_G + "iam/docs/principal-identifiers"),
    "GCP-IAM-009": dict(docs=_G + "iam/docs/best-practices-service-accounts"),
    "GCP-IAM-010": dict(docs=_G + "compute/docs/access/service-accounts#default_service_account"),
    "GCP-IAM-011": dict(docs=_G + "iam/docs/best-practices-for-managing-service-account-keys"),
    "GCP-IAM-012": dict(docs=_G + "iam/docs/best-practices-for-managing-service-account-keys"),
    "GCP-IAM-013": dict(docs=_G + "policy-intelligence/docs/activity-analyzer-service-account-authentication"),
    "GCP-IAM-014": dict(docs=_G + "iam/docs/principal-identifiers"),
    "GCP-IAM-015": dict(docs=_G + "iam/docs/service-account-impersonation"),
    "GCP-IAM-016": dict(docs=_G + "policy-intelligence/docs/activity-analyzer-service-account-authentication"),
    # network
    "GCP-NET-001": dict(docs=_G + "load-balancing/docs/https"),
    "GCP-NET-002": dict(docs=_G + "firewall/docs/firewalls"),
    "GCP-NET-003": dict(docs=_G + "firewall/docs/firewalls"),
    "GCP-NET-004": dict(docs=_G + "firewall/docs/firewalls"),
    "GCP-NET-005": dict(docs=_G + "firewall/docs/firewalls"),
    "GCP-NET-006": dict(docs=_G + "firewall/docs/firewall-rules-logging", warning_kind=FindingType.HARDENING),
    "GCP-NET-007": dict(docs=_G + "firewall/docs/firewalls", warning_kind=FindingType.HARDENING),
    "GCP-NET-008": dict(docs=_G + "vpc/docs/vpc#default-network", warning_kind=FindingType.HARDENING),
    "GCP-NET-009": dict(docs=_G + "vpc/docs/legacy"),
    "GCP-NET-010": dict(docs=_G + "vpc/docs/vpc-peering", warning_kind=FindingType.OBSERVATION),
    "GCP-NET-011": dict(docs=_G + "vpc/docs/vpc-peering", warning_kind=FindingType.HARDENING),
    "GCP-NET-012": dict(docs=_G + "vpc/docs/routes"),
    "GCP-NET-013": dict(docs=_G + "vpc/docs/flow-logs", group_by="network"),
    "GCP-NET-014": dict(docs=_G + "vpc/docs/private-google-access", group_by="network",
                        warning_kind=FindingType.HARDENING),
    "GCP-NET-015": dict(docs=_G + "load-balancing/docs/https"),
    "GCP-NET-016": dict(docs=_G + "firewall/docs/firewalls"),
    # compute
    "GCP-COMPUTE-001": dict(docs=_G + "vpc/docs/ip-addresses"),
    "GCP-COMPUTE-002": dict(docs=_G + "compute/docs/access/service-accounts#default_service_account"),
    "GCP-COMPUTE-003": dict(docs=_G + "compute/docs/access/service-accounts#accesscopesiam"),
    "GCP-COMPUTE-004": dict(docs=_G + "compute/shielded-vm/docs/shielded-vm", warning_kind=FindingType.HARDENING),
    "GCP-COMPUTE-005": dict(docs=_G + "compute/docs/oslogin", warning_kind=FindingType.HARDENING),
    "GCP-COMPUTE-006": dict(docs=_G + "compute/docs/connect/restrict-ssh-keys"),
    "GCP-COMPUTE-007": dict(docs=_G + "compute/docs/troubleshooting/troubleshooting-using-serial-console"),
    "GCP-COMPUTE-008": dict(docs=_G + "vpc/docs/routes"),
    "GCP-COMPUTE-009": dict(docs=_G + "compute/docs/connect/add-ssh-keys"),
    "GCP-COMPUTE-010": dict(docs=_G + "compute/docs/disks", warning_kind=FindingType.OBSERVATION),
    "GCP-COMPUTE-011": dict(docs=_G + "compute/docs/images/managing-access-custom-images"),
    # storage
    "GCP-STORAGE-001": dict(docs=_G + "storage/docs/access-control/making-data-public"),
    "GCP-STORAGE-002": dict(docs=_G + "storage/docs/access-control/lists"),
    "GCP-STORAGE-003": dict(docs=_G + "storage/docs/public-access-prevention", warning_kind=FindingType.HARDENING),
    "GCP-STORAGE-004": dict(docs=_G + "storage/docs/uniform-bucket-level-access", warning_kind=FindingType.HARDENING),
    "GCP-STORAGE-005": dict(docs=_G + "storage/docs/object-versioning", warning_kind=FindingType.HARDENING),
    "GCP-STORAGE-006": dict(docs=_G + "storage/docs/bucket-lock", warning_kind=FindingType.HARDENING),
    "GCP-STORAGE-007": dict(docs=_G + "storage/docs/access-logs", warning_kind=FindingType.HARDENING),
    "GCP-STORAGE-008": dict(docs=_G + "iam/docs/principal-identifiers"),
    # serverless, logging
    "GCP-RUN-001": dict(docs=_G + "run/docs/authenticating/public"),
    "GCP-LOG-001": dict(docs=_G + "logging/docs/overview"),
    "GCP-LOG-002": dict(docs=_G + "monitoring/docs/monitoring-overview"),
}


def _annotate_checks():
    """Attach documentation, finding type and grouping to the registered checks."""
    for cid, meta in CHECK_META.items():
        check = CHECKS[cid]
        extra = meta.get("description_extra", "")
        fields = {k: v for k, v in meta.items() if k != "description_extra"}
        if extra:
            fields["description"] = check.description + extra
        CHECKS[cid] = dc_replace(check, **fields)


_annotate_checks()


@dataclass(frozen=True)
class ServiceSpec:
    key: str
    label: str
    collect: Callable
    render: Callable      # (i, resource, severity, status, comment) -> legacy row
    checks: Tuple[str, ...] = ()

    @property
    def layout(self):
        return LAYOUTS[self.key]


def _yes_no_unknown(value):
    return UNKNOWN if value is None else value


def render_iam(i, r, sev, st, cm):
    p = r.properties
    return [i, r.project, p["member"], p["member_type"], p["role"], p["scope"], p["condition"],
            sev, st, cm, ""]


def _enabled_text(flag):
    return UNKNOWN if flag is None else ("Enabled" if flag else "Disabled")


def render_compute(i, r, sev, st, cm):
    p = r.properties
    ssh = f"Instance keys: {p['md']['ssh_key_count']}; project keys: "
    if p["md"]["block-project-ssh-keys"]:
        ssh += "blocked"
    elif p["project_md"] is None:
        ssh += UNKNOWN
    else:
        ssh += str(p["project_md"]["ssh_key_count"])
    return [i, r.project, r.name, p["instance_id"], p["machine_type"], r.location, p["status"],
            ", ".join(p["public_ips"]) or "-", ", ".join(p["service_accounts"]), p["shielded_vm"],
            _enabled_text(effective_flag(r, "enable-oslogin")), p["deletion_protection"], p["created"],
            ssh, sev, st, cm, ""]


def _ratio(enabled, total):
    if not total:
        return "-"
    return "All enabled" if enabled == total else ("None enabled" if not enabled else f"{enabled} of {total} enabled")


def _brief(items, limit=5):
    items = list(items)
    return ", ".join(items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def render_vpc(i, r, sev, st, cm):
    p = r.properties
    unknown = p["subnet_count"] is None
    return [i, r.project, r.name,
            UNKNOWN if unknown else f"{p['subnet_count']} subnet(s)",
            UNKNOWN if unknown else (", ".join(p["regions"]) or "-"),
            UNKNOWN if unknown else (_brief(p["cidrs"]) or "-"),
            UNKNOWN if p["pga_enabled"] is None else _ratio(p["pga_enabled"], p["assessed_subnets"]),
            UNKNOWN if p["flow_logs_enabled"] is None else _ratio(p["flow_logs_enabled"], p["assessed_subnets"]),
            UNKNOWN if p["firewall_count"] is None else p["firewall_count"], sev, st, cm, ""]


def _bucket_public(p):
    """True if public access is evidenced, False if both IAM and ACL are known to be clean, else UNKNOWN."""
    iam, acl, default = p.get("iam_members"), p.get("acl_entries"), p.get("default_acl_entries")
    if (iam and any(m in PUBLIC_PRINCIPALS for m in iam)) or _acl_hits(acl) or _acl_hits(default):
        return True
    return False if iam is not None and acl is not None and default is not None else UNKNOWN


def render_storage(i, r, sev, st, cm):
    p = r.properties
    uniform = p["uniform_access"]
    access = UNKNOWN if uniform is None else ("Uniform" if uniform else "Fine-grained (ACL)")
    retention = p["retention_period"]
    retention_text = "None" if not retention else f"{retention}s" + (" (locked)" if p["retention_locked"] else " (unlocked)")
    logging_cfg = p["logging"]
    return [i, r.project, r.name, p["location_type"] or NOT_COLLECTED, r.location, p["created"],
            p["storage_class"], _bucket_public(p), access, _yes_no_unknown(p["public_access_prevention"]),
            retention_text, _yes_no_unknown(uniform), _yes_no_unknown(p["versioning"]),
            (logging_cfg.get("logBucket") or "Configured") if logging_cfg else "Not configured",
            "CMEK" if p["cmek_key"] else "Google-managed", sev, st, cm, ""]


def _format_entries(entries):
    parts = []
    for e in entries:
        ports = ",".join(e["ports"])
        parts.append(f"{e['protocol']}:{ports}" if ports else (f"{e['protocol']} (all ports)"
                                                              if e["protocol"] in ("tcp", "udp") else e["protocol"]))
    return "; ".join(parts) or "-"


def render_firewall(i, r, sev, st, cm):
    p = r.properties
    if p["direction"] == "EGRESS":
        peers = p["destination_ranges"]
    else:
        peers = p["source_ranges"] + [f"tag:{t}" for t in p["source_tags"]] + \
                [f"sa:{s}" for s in p["source_service_accounts"]]
    targets = [f"tag:{t}" for t in p["target_tags"]] + [f"sa:{s}" for s in p["target_service_accounts"]]
    return [i, r.project, r.name, p["network"], p["direction"], p["action"], p["priority"],
            ", ".join(peers) or "(none)", ", ".join(targets) or "All instances",
            _format_entries(p["allowed"] or p["denied"]), p["logging"], p["disabled"],
            _applies_to(r), _exposure_label(r), sev, st, cm, ""]


def _applies_to(r):
    p = r.properties
    if p["direction"] != "INGRESS" or not p["allowed"] or p["disabled"]:
        return "-"
    vms = p.get("matching_vms")
    if vms is None:
        return UNKNOWN
    if not vms:
        return "No matching VM"
    running = sum(1 for v in vms if v["state"] == "running")
    return f"{len(vms)} VM(s), {running} running: " + _brief([v["name"] for v in vms], 4)


def _exposure_label(r):
    """Applicability of an internet-open rule: never claims reachability."""
    if _ingress_from_internet(r) != "yes":
        return "Not internet-open" if _ingress_from_internet(r) == "no" else "-"
    return {"running_external": "Applies to a running VM with an external IP",
            "applicable": "Applies to VM(s), none running with an external IP",
            "no_match": "Permissive rule, no matching VM",
            "unknown": "Not assessed (VM inventory unavailable)"}[exposure_context(r)["level"]]


def render_subnet(i, r, sev, st, cm):
    p = r.properties
    user = p["purpose"] in USER_SUBNET_PURPOSES
    return [i, r.project, p["network"], p["vpc_type"], r.name, r.location, p["cidr"], p["purpose"] or "PRIVATE",
            _enabled_text(p["private_google_access"]) if user else "N/A",
            _enabled_text(p["flow_logs"]) if user else "N/A", sev, st, cm, ""]


def render_disk(i, r, sev, st, cm):
    p = r.properties
    return [i, r.project, r.name, r.location, p["size_gb"], p["disk_type"], p["state"],
            ", ".join(p["attached_to"]) or "None", p["encryption"], sev, st, cm, ""]


def render_snapshot_image(i, r, sev, st, cm):
    p = r.properties
    public = UNKNOWN if p["public"] is None else p["public"]
    return [i, r.project, r.name, p["kind"], p["created"], p["encryption"], public, sev, st, cm, ""]


def render_gke(i, r, sev, st, cm):
    p = r.properties
    pool = p["workload_pool"]
    return [i, r.project, r.name, r.location, p["status"], NOT_COLLECTED, p["nodes"],
            NOT_COLLECTED, NOT_COLLECTED, p["version"],
            _yes_no_unknown(p["private_nodes"]), _yes_no_unknown(p["network_policy"]),
            UNKNOWN if pool is None else bool(pool), p["nodes"], p["status"], sev, st, cm, ""]


def render_load_balancer(i, r, sev, st, cm):
    p = r.properties
    return [i, r.project, r.name, p["scheme"], p["ip"] or "-", p["protocol"] or "-", p["backend"] or "-",
            r.location, sev, st, cm, ""]


def render_logging_monitoring(i, r, sev, st, cm):
    enabled = r.properties.get("enabled")
    state = UNKNOWN if enabled is None else ("Enabled" if enabled else "Disabled")
    return [i, r.project, r.name, state, st, sev, cm, ""]


def render_cloud_function(i, r, sev, st, cm):
    return [i, r.project, r.name, r.location, sev, st, cm]


def render_cloud_run(i, r, sev, st, cm):
    return [i, r.project, r.name, r.properties["url"], sev, st, cm]


def render_bigquery(i, r, sev, st, cm):
    return [i, r.project, r.name, r.location, sev, st, cm]


def render_named(i, r, sev, st, cm):         # Pub/Sub topics, secrets
    return [i, r.project, r.name, sev, st, cm]


def render_dns(i, r, sev, st, cm):
    return [i, r.project, r.name, r.properties["dns_name"], sev, st, cm]


def render_artifact(i, r, sev, st, cm):
    return [i, r.project, r.name, r.properties["format"], r.location, sev, st, cm]


def render_scheduler(i, r, sev, st, cm):
    return [i, r.project, r.name, r.location, r.properties["schedule"], sev, st, cm]


def render_tasks(i, r, sev, st, cm):
    return [i, r.project, r.name, r.location, r.properties["state"], sev, st, cm]


def _date(value):
    ts = parse_ts(value)
    return ts.strftime("%Y-%m-%d") if ts else (value or UNKNOWN)


def _last_authentication(res):
    p = res.properties
    if res.errors.get("activity") or not p.get("activity_checked") or p.get("activity") is None:
        return UNKNOWN
    rec = p["activity"]
    if rec.get("last"):
        return _date(rec["last"])
    return f"None observed ({_date(rec.get('start'))} to {_date(rec.get('end'))})"


_DOMAIN_TEXT = {"consumer": "Personal account", "outside": "Outside allowed domains",
                "allowed": "Allowed domain", "not_assessed": "Not assessed (no --allowed-domains)",
                "n/a": "-"}
_SA_TYPE_TEXT = {"default_compute": "Default Compute Engine", "default_appengine": "Default App Engine",
                 "google_agent": "Google-managed service agent", "user_managed": "User-created",
                 "other": "Other"}


def render_principal(i, r, sev, st, cm):
    p = r.properties
    a = analyze_principal(r)
    names = sorted({*a.confirmed.direct, *a.confirmed.combinations} | {*a.conditional.direct, *a.conditional.combinations})
    unreadable = bool(a.unreadable_roles)
    escalation = ", ".join(names) if names else (UNKNOWN if unreadable else "None")
    impersonation = "Project-wide" if a.confirmed.impersonation else (
        "Conditional" if a.conditional.impersonation else (UNKNOWN if unreadable else "None"))
    roles = ", ".join(sorted({g["role"] for g in p["grants"]}))
    conditional = ", ".join(sorted({g["role"] for g in p["grants"] if g["conditional"]})) or "None"
    return [i, r.project, p["member"], classify_principal(p["member"], r.project).label, p["member_type"], roles,
            conditional, ", ".join(a.unreadable_roles) or "None", escalation, impersonation,
            _DOMAIN_TEXT[domain_state(p["member"])], sev, st, cm, ""]


def render_service_account(i, r, sev, st, cm):
    p = r.properties
    keys = UNKNOWN if p["user_keys"] is None else p["user_keys"]
    oldest = UNKNOWN if p["user_keys"] is None else (
        p["oldest_key_age_days"] if p["oldest_key_age_days"] is not None else "-")
    google_keys = UNKNOWN if p["google_keys"] is None else p["google_keys"]
    members = p["policy_members"]
    impersonators = UNKNOWN if members is None else (", ".join(sorted(
        {b["member"] for b in members if b["role"] in SA_IMPERSONATION_ROLES})) or "None")
    return [i, r.project, r.name, p["display_name"] or "-", _SA_TYPE_TEXT[p["kind"]], p["disabled"],
            keys, oldest, google_keys, _last_authentication(r), impersonators, sev, st, cm, ""]


def render_service_account_key(i, r, sev, st, cm):
    p = r.properties
    expires = parse_ts(p["expires"])
    expires_text = "Never" if expires and expires.year >= 9999 else _date(p["expires"])
    age = UNKNOWN if p["age_days"] is None else p["age_days"]
    return [i, r.project, p["sa_email"], p["key_id"], _date(p["created"]), expires_text, age,
            p["disabled"], _last_authentication(r), sev, st, cm, ""]


# Order matters: it is the legacy scan and report order.
SERVICES: Dict[str, ServiceSpec] = {s.key: s for s in [
    ServiceSpec("iam", "IAM", collect_iam, render_iam,
                ("GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-003", "GCP-IAM-004")),
    ServiceSpec("compute", "Compute Engine", collect_compute, render_compute,
                ("GCP-COMPUTE-001", "GCP-COMPUTE-002", "GCP-COMPUTE-003", "GCP-COMPUTE-004", "GCP-COMPUTE-005",
                 "GCP-COMPUTE-006", "GCP-COMPUTE-007", "GCP-COMPUTE-008", "GCP-COMPUTE-009")),
    ServiceSpec("vpc", "VPC", collect_vpc, render_vpc,
                ("GCP-NET-008", "GCP-NET-009", "GCP-NET-010", "GCP-NET-011", "GCP-NET-012")),
    ServiceSpec("storage", "Cloud Storage", collect_storage, render_storage,
                ("GCP-STORAGE-001", "GCP-STORAGE-002", "GCP-STORAGE-003", "GCP-STORAGE-004", "GCP-STORAGE-005",
                 "GCP-STORAGE-006", "GCP-STORAGE-007", "GCP-STORAGE-008")),
    ServiceSpec("gke", "GKE", collect_gke, render_gke),
    ServiceSpec("load_balancers", "Load Balancers", collect_load_balancers, render_load_balancer,
                ("GCP-NET-001", "GCP-NET-015")),
    ServiceSpec("logging_monitoring", "Logging/Monitoring", collect_logging_monitoring,
                render_logging_monitoring, ("GCP-LOG-001", "GCP-LOG-002")),
    ServiceSpec("cloud_functions", "Cloud Functions", collect_cloud_functions, render_cloud_function),
    ServiceSpec("cloud_run", "Cloud Run", collect_cloud_run, render_cloud_run, ("GCP-RUN-001",)),
    ServiceSpec("bigquery", "BigQuery", collect_bigquery, render_bigquery),
    ServiceSpec("pubsub", "Pub/Sub", collect_pubsub, render_named),
    ServiceSpec("secret", "Secret Manager", collect_secret, render_named),
    ServiceSpec("artifact", "Artifact Registry", collect_artifact_registry, render_artifact),
    ServiceSpec("dns", "Cloud DNS", collect_dns, render_dns),
    ServiceSpec("scheduler", "Scheduler", collect_scheduler, render_scheduler),
    ServiceSpec("tasks", "Cloud Tasks", collect_tasks, render_tasks),
    # Phase 2: identity and IAM
    ServiceSpec("iam_principals", "IAM Principals", collect_iam_principals, render_principal,
                ("GCP-IAM-005", "GCP-IAM-006", "GCP-IAM-007", "GCP-IAM-008", "GCP-IAM-009", "GCP-IAM-010")),
    ServiceSpec("service_accounts", "Service Accounts", collect_service_accounts, render_service_account,
                ("GCP-IAM-011", "GCP-IAM-014", "GCP-IAM-015", "GCP-IAM-016")),
    ServiceSpec("service_account_keys", "Service Account Keys", collect_service_account_keys,
                render_service_account_key, ("GCP-IAM-012", "GCP-IAM-013")),
    # Phase 3: network, compute and storage detail
    ServiceSpec("firewall_rules", "Firewall Rules", collect_firewall_rules, render_firewall,
                ("GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-006", "GCP-NET-007",
                 "GCP-NET-016")),
    ServiceSpec("subnets", "Subnets", collect_subnets, render_subnet, ("GCP-NET-013", "GCP-NET-014")),
    ServiceSpec("disks", "Disks", collect_disks, render_disk, ("GCP-COMPUTE-010",)),
    ServiceSpec("snapshots_images", "Snapshots & Images", collect_snapshots_images, render_snapshot_image,
                ("GCP-COMPUTE-011",)),
]}


# ======================================================================
# 10. SCAN ENGINE
# ======================================================================

class Outcome:
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"
    NOT_SCANNED = "NOT_SCANNED"


@dataclass
class ServiceRun:
    key: str
    rows: List[list] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    resources: List[CloudResource] = field(default_factory=list)
    outcome: str = Outcome.COMPLETE
    detail: str = ""
    counts: Dict[str, int] = field(default_factory=dict)             # check result status -> number of results
    group_totals: Dict[Tuple[str, str], int] = field(default_factory=dict)   # (check id, group key) -> resources assessed
    causes: List[str] = field(default_factory=list)                  # why the service is not fully assessed

    @property
    def checks_run(self):
        return sum(self.counts.values())

    def add_cause(self, label):
        if label and label not in self.causes:
            self.causes.append(label)


@dataclass
class ProjectScan:
    project: str
    runs: Dict[str, ServiceRun] = field(default_factory=dict)

    @property
    def rows(self):
        """Legacy shape: {service key: [rows]}."""
        return {k: r.rows for k, r in self.runs.items()}

    @property
    def findings(self):
        return [f for r in self.runs.values() for f in r.findings]


_stop = threading.Event()   # set on Ctrl+C so running projects stop starting new services


def _failed_run(spec, project, issue):
    run = ServiceRun(spec.key,
                     outcome=Outcome.SKIPPED if issue.status == Status.SKIPPED else Outcome.ERROR,
                     detail=issue.comment)
    run.add_cause(cause_label(issue.kind))
    run.rows.append(error_row(spec.layout, project, f"({spec.label} scan {issue.status.lower()})",
                              Severity.INFORMATIONAL, issue.status, issue.comment))
    return run


def run_service(spec, project, credentials):
    """Collect, evaluate and render one service for one project. Never raises."""
    if _stop.is_set():
        return ServiceRun(spec.key, outcome=Outcome.NOT_SCANNED, detail="Scan interrupted", causes=["Interrupted"])
    try:
        collection = spec.collect(project, credentials)
        run = ServiceRun(spec.key, resources=list(collection.resources))
        for n, res in enumerate(collection.resources, start=1):
            results = evaluate_resource(spec.checks, res)
            severity, status, comment = summarize(results)
            run.rows.append(spec.render(n, res, severity, status, comment))
            run.findings += [build_finding(c, r, res) for c, r in results
                             if r.status not in (Status.PASS, Status.NOT_APPLICABLE)]
            for c, r in results:
                run.counts[r.status] = run.counts.get(r.status, 0) + 1
                if c.group_by and r.status != Status.NOT_APPLICABLE:
                    key = (c.id, str(res.properties.get(c.group_by, "")))
                    run.group_totals[key] = run.group_totals.get(key, 0) + 1
        unreadable = [r for r in collection.resources if r.errors]
        if unreadable:
            first = next(iter(unreadable[0].errors.values()))
            run.outcome = Outcome.PARTIAL
            run.detail = f"{len(unreadable)} resource(s) could not be fully read: {first.comment}"
            for r in unreadable:
                for issue in r.errors.values():
                    run.add_cause(cause_label(issue.kind))
        for issue in collection.issues:
            run.outcome, run.detail = Outcome.PARTIAL, issue.comment
            run.add_cause(cause_label(issue.kind))
            run.rows.append(error_row(spec.layout, project, f"({spec.label} partial scan)",
                                      Severity.INFORMATIONAL, issue.status, issue.comment))
        return run
    except Exception as exc:
        issue = issue_from_exception(exc)
        if issue.status == Status.SKIPPED:
            log.debug("%s skipped for %s: %s", spec.label, project, issue.comment)
        else:
            print(f"{spec.label} scan error:", project, issue.comment)
        log.debug("details", exc_info=True)
        return _failed_run(spec, project, issue)


def select_services(categories=None):
    if not categories:
        return list(SERVICES)
    unknown = [c for c in categories if c not in SERVICES]
    if unknown:
        raise ValueError(f"unknown categories: {', '.join(unknown)}")
    return [k for k in SERVICES if k in categories]   # keep legacy order


def scan_project_detailed(project, credentials, service_workers=DEFAULT_SERVICE_WORKERS, categories=None):
    print("Auditing:", project)
    selected = select_services(categories)
    scan = ProjectScan(project)
    with ThreadPoolExecutor(max_workers=service_workers) as executor:
        future_map = {executor.submit(run_service, SERVICES[k], project, credentials): k for k in selected}
        for future, key in future_map.items():
            try:
                scan.runs[key] = future.result()
            except Exception as exc:  # run_service should never raise; stay safe
                scan.runs[key] = _failed_run(SERVICES[key], project, issue_from_exception(exc))
    for key in SERVICES:
        scan.runs.setdefault(key, ServiceRun(key, outcome=Outcome.NOT_SCANNED,
                                             detail="Excluded by --categories", causes=["Excluded by --categories"]))
    return scan


def scan_project(project, credentials):
    """Original entry point: returns {service key: [rows]}."""
    return scan_project_detailed(project, credentials).rows


# Original per-service functions, kept so existing callers keep working.
def _legacy_audit(key):
    def audit(project, credentials):
        return run_service(SERVICES[key], project, credentials).rows
    audit.__name__ = f"audit_{key}"
    return audit


audit_iam = _legacy_audit("iam")
audit_vpc = _legacy_audit("vpc")
audit_compute = _legacy_audit("compute")
audit_load_balancers = _legacy_audit("load_balancers")
audit_storage = _legacy_audit("storage")
audit_gke = _legacy_audit("gke")
audit_bigquery = _legacy_audit("bigquery")
audit_pubsub = _legacy_audit("pubsub")
audit_secret = _legacy_audit("secret")
audit_dns = _legacy_audit("dns")
audit_logging_monitoring = _legacy_audit("logging_monitoring")
audit_cloud_functions = _legacy_audit("cloud_functions")
audit_cloud_run = _legacy_audit("cloud_run")
audit_artifact_registry = _legacy_audit("artifact")
audit_scheduler = _legacy_audit("scheduler")
audit_tasks = _legacy_audit("tasks")


def aggregate(scans):
    """Merge project scans into {service key: rows} with globally unique S.No per sheet/section."""
    final = {k: [] for k in SERVICES}
    for scan in scans:
        for key, run in scan.runs.items():
            final[key] += run.rows
    for rows in final.values():
        for n, row in enumerate(rows, start=1):
            row[0] = n
    return final


def summary_rows(scans, all_projects):
    """Rows for the 'Scan Summary' sheet: what was scanned, what each service produced and why anything is incomplete."""
    rows = []
    done = {s.project for s in scans}
    for scan in scans:
        for key, run in scan.runs.items():
            c = run.counts
            inventoried = {resource_identity(r) for r in run.resources if r.type not in NON_INVENTORY_TYPES}
            rows.append([
                scan.project, SERVICES[key].label, run.outcome, len(inventoried), len(run.resources), run.detail,
                run.checks_run,
                sum(c.get(s, 0) for s in (Status.PASS, Status.FAIL, Status.WARNING)),
                c.get(Status.FAIL, 0) + c.get(Status.WARNING, 0),
                sum(c.get(s, 0) for s in (Status.ERROR, Status.UNKNOWN, Status.SKIPPED)),
                c.get(Status.NOT_APPLICABLE, 0), "; ".join(run.causes)])
    for project in all_projects:
        if project not in done:
            rows.append([project, "(all services)", Outcome.NOT_SCANNED, 0, 0,
                         "Scan interrupted before this project started", 0, 0, 0, 0, 0, "Interrupted"])
    return rows


# ======================================================================
# 11. AUTHENTICATION AND PROJECT DISCOVERY
# ======================================================================

def authenticate(key_file=None):
    """Authenticate with a service account JSON key (prompting for its path unless given)."""
    key = key_file or input("Enter path to GCP Service Account JSON key: ")
    key = key.strip().strip('"').strip("'")

    try:
        credentials = service_account.Credentials.from_service_account_file(key, scopes=SCOPES)
    except FileNotFoundError:
        raise SystemExit(f"Key file not found: {key}")
    except (ValueError, KeyError):
        raise SystemExit("The file is not a valid service account JSON key.")

    crm = build("cloudresourcemanager", "v1", credentials=credentials)

    return credentials, crm


def list_projects(crm):
    """Active projects as [{"id", "name", "number"}] (the name is what the console shows)."""
    projects = []

    resource = crm.projects()
    for p in paged_execute(resource, resource.list(), "projects"):

        if p["lifecycleState"] == "ACTIVE":
            projects.append({"id": p["projectId"], "name": p.get("name", ""), "number": p.get("projectNumber", "")})

    return projects


def get_projects(crm):
    return [p["id"] for p in list_projects(crm)]


def project_details(crm, ids):
    """Names for explicitly requested projects. Best effort: a failed read leaves the name blank, never aborts."""
    out = []
    for pid in ids:
        name, number = "", ""
        try:
            p = api_call(crm.projects().get(projectId=pid).execute)
            name, number = p.get("name", ""), p.get("projectNumber", "")
        except Exception as exc:
            log.debug("could not read project %s: %s", pid, describe_error(exc))
        out.append({"id": pid, "name": name, "number": number})
    return out


# ======================================================================
# 12. EXCEL REPORTING
# ======================================================================

NOT_SCANNED_TEXT = "Not scanned (excluded by --categories)"
SUMMARY_HEADERS = ["Project", "Service", "Result", "Resources Inventoried", "Resource Assessments", "Detail",
                   "Check Results", "Assessed", "Flagged Results", "Not Assessed", "Not Applicable", "Cause"]
FINDINGS_HEADERS = ["#", "Severity", "Status", "Finding Type", "Confidence", "Category", "Finding ID", "Finding",
                    "Project", "Resource / Scope", "Affected", "Location(s)", "Detail", "Evidence", "Why It Matters",
                    "Recommendation", "Documentation", "Customer Comment"]

# ----------------------------------------------------------------------
# Report model: the findings register, metrics and observations the workbook is built from
# ----------------------------------------------------------------------

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
_STATUS_ORDER = {Status.FAIL: 0, Status.WARNING: 1, Status.ERROR: 2, Status.SKIPPED: 3, Status.UNKNOWN: 4}
RESOURCE_LABELS = {
    "vpc_subnet": "subnet", "vpc_network": "VPC network", "firewall_rule": "firewall rule",
    "compute_instance": "VM instance", "compute_disk": "disk", "compute_snapshot": "snapshot",
    "compute_image": "image", "storage_bucket": "bucket", "iam_binding": "IAM binding",
    "iam_principal": "principal", "service_account": "service account", "service_account_key": "service account key",
    "forwarding_rule": "forwarding rule", "cloud_run_service": "Cloud Run service", "logging_api": "API",
    "monitoring_api": "API"}
GROUP_LABELS = {"network": "VPC"}
# Pseudo-resources that describe policy entries or service state, not inventory.
NON_INVENTORY_TYPES = ("iam_binding", "iam_principal", "logging_api", "monitoring_api")


def _noun(rtype):
    return RESOURCE_LABELS.get(rtype, (rtype or "resource").replace("_", " "))


def _names(items, limit=25):
    items = list(dict.fromkeys(items))
    return ", ".join(items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _evidence_text(evidence, limit=500):
    parts = []
    for e in evidence:
        value = e["value"]
        if isinstance(value, (list, tuple, set)):
            value = ", ".join(str(v) for v in list(value)[:6]) + (" ..." if len(value) > 6 else "")
        elif isinstance(value, dict):
            value = ", ".join(f"{k}={v}" for k, v in list(value.items())[:6])
        parts.append(f"{e['attribute']}={value}")
    text = redact("; ".join(parts))
    return text if len(text) <= limit else text[:limit - 3] + "..."


def resource_identity(res):
    """Stable identity of a resource: its id (project, type and name) plus its location. The same resource
    listed by two collectors has the same identity and is counted once."""
    return (res.id, res.location or "")


def _stable_json(value):
    return json.dumps(value, sort_keys=True, default=lambda o: sorted(map(str, o)) if isinstance(o, (set, frozenset)) else str(o))


def finding_identity(project, f):
    """Identity of one finding: the same check, on the same resource (id and location), with the same outcome,
    severity, confidence, explanation and evidence. A finding that differs in any of these is a different finding,
    so findings with materially different evidence are never merged. Collection time is not part of it."""
    resource = f.affected_resources[0] if f.affected_resources else f.resource_name
    evidence = tuple((e["attribute"], _stable_json(e["value"])) for e in f.evidence)
    return (project, f.id, resource, f.location or "", f.status, f.severity, f.confidence, f.comment, evidence)


# What each count means. One definition, used by the Executive Summary and the Scan Summary, so both sheets
# describe the same numbers the same way. Keys are the names in build_metrics().
COUNT_DEFINITIONS = (
    ("resources", "Unique resources inventoried",
     "Distinct cloud resources found, each counted once even if more than one service lists it. A resource is "
     "identified by its project, type, name and location."),
    ("resource_assessments", "Resource assessments",
     "Entries that collectors produced and the checks evaluated. This includes IAM bindings, principals and API "
     "status entries, which are assessed but are not resources, so it is higher than the resource count."),
    ("checks_run", "Check results",
     "Each time one check ran on one entry. Every check result is PASS, FAIL, WARNING, ERROR, UNKNOWN, SKIPPED or "
     "NOT_APPLICABLE, and one entry usually has several."),
    ("flagged_results", "Flagged check results (service level)",
     "FAIL and WARNING check results added up across services. A resource or issue can appear under more than one "
     "service, and one issue can raise several results, so this is higher than the number of unique findings."),
    ("findings_total", "Unique findings",
     "Flagged check results after exact duplicates are removed and results that share a group (for example the "
     "subnets of one VPC) are merged into one row. A finding is identified by its check, resource, outcome, severity, "
     "confidence, explanation and evidence."),
    ("affected_resources", "Resources with a finding",
     "Distinct resources named by at least one unique finding, each counted once."),
)


def reconciliation_lines(m):
    """Plain-language arithmetic showing how the service-level totals relate to the unique totals."""
    lines = [
        f"Resources: {m['resource_assessments']:,} resource assessments = {m['resources']:,} unique resources + "
        f"{m['policy_entries']:,} policy and status entries (IAM bindings, principals, API status) + "
        f"{m['duplicate_resources']:,} resources listed by more than one service.",
        f"Findings: {m['flagged_results']:,} flagged check results = {m['findings_total']:,} unique findings + "
        f"{m['findings_merged']:,} merged into grouped findings + {m['duplicate_findings']:,} exact duplicates removed"
        + (f" + {m['flagged_other']:,} flagged results classed as assessment limitations" if m["flagged_other"] else "")
        + ".",
        "The Scan Summary counts per service, so a resource or issue can appear under more than one service and its "
        "totals can be higher than the unique totals above. Nothing is removed from the technical sheets.",
    ]
    if not m["complete"]:
        lines.append("This scan is incomplete, so every count covers only what could be read.")
    return lines


def build_register(scans, stats=None):
    """One row per finding, with findings that share a group (for example the subnets of one VPC) merged into
    one row that keeps every resource name. Assessment limitations are merged the same way. Exact duplicates
    (see finding_identity) are dropped. `stats`, if given, receives the counts needed to reconcile the totals."""
    rows, index, seen = [], {}, set()
    counted = stats if stats is not None else {}
    counted.update(inputs=0, duplicates=0, limitation_inputs=0, limitation_duplicates=0)
    for scan in scans:
        for key, run in scan.runs.items():
            for f in run.findings:
                if f.status in (Status.PASS, Status.NOT_APPLICABLE):
                    continue
                limitation = f.finding_type == FindingType.LIMITATION
                identity = finding_identity(scan.project, f)
                if identity in seen:
                    counted["limitation_duplicates" if limitation else "duplicates"] += 1
                    continue
                seen.add(identity)
                counted["limitation_inputs" if limitation else "inputs"] += 1
                if limitation:
                    gkey = ("L", scan.project, f.id, f.status, f.comment)
                elif f.group_key:
                    gkey = ("G", scan.project, f.id, f.group_key, f.status, f.severity, f.confidence)
                else:
                    gkey = ("I", len(rows))
                row = index.get(gkey)
                if row is None:
                    row = {"severity": f.severity if f.status in (Status.FAIL, Status.WARNING) else Severity.INFORMATIONAL,
                           "status": f.status, "type": f.finding_type, "confidence": f.confidence,
                           "category": f.category, "id": f.id, "title": f.title, "project": scan.project,
                           "service": key, "rtype": f.resource_type, "labels": [], "locations": [],
                           "keys": [], "group_key": "" if limitation else f.group_key, "group_prop": "",
                           "group_detail": "" if limitation else f.group_detail,
                           "total": 0, "detail": f.comment, "evidence": _evidence_text(f.evidence),
                           "why": f.why_it_matters, "recommendation": f.recommendation, "docs": f.docs_url}
                    if row["group_key"]:
                        row["group_prop"] = CHECKS[f.id].group_by or ""
                        row["total"] = run.group_totals.get((f.id, f.group_key), 0)
                    index[gkey] = row
                    rows.append(row)
                row["labels"].append(f.resource_name)
                row["keys"].append((f.affected_resources[0] if f.affected_resources else f.resource_name,
                                    f.location or ""))
                if f.location:
                    row["locations"].append(f"{f.resource_name} ({f.location})")
    for row in rows:
        count, noun = len(row["labels"]), _noun(row["rtype"])
        row["count"] = count
        if row["type"] == FindingType.LIMITATION:
            row["scope"] = f"{count} {noun}(s)"
        elif row["group_key"]:
            row["scope"] = (f"{GROUP_LABELS.get(row['group_prop'], row['group_prop'])} {row['group_key']}"
                            + (f" ({row['group_detail']})" if row["group_detail"] else ""))
            of = f" of {row['total']}" if row["total"] >= count else ""
            row["detail"] = f"{count}{of} {noun}(s) in {row['scope']}: {row['detail']}"
        else:
            row["scope"] = f"{noun}: {row['labels'][0]}"
        row["resources"] = _names(row["locations"] if row["locations"] else row["labels"])
    rows.sort(key=lambda r: (-Severity.RANK[r["severity"]], _STATUS_ORDER.get(r["status"], 9), r["category"],
                             r["title"], r["project"], r["scope"]))
    for n, row in enumerate(rows, start=1):
        row["n"] = n
    finding_rows = [r for r in rows if r["type"] != FindingType.LIMITATION]
    counted["findings"] = len(finding_rows)
    counted["merged"] = counted["inputs"] - len(finding_rows)
    return rows


@dataclass
class ReportContext:
    """Everything the Executive Summary and Findings sheets are built from."""
    started: datetime
    finished: datetime
    projects: List[dict]
    scans: List[ProjectScan]
    requested: List[str]
    skipped: Tuple[str, ...] = ()
    interrupted: bool = False
    version: str = __version__
    register: List[dict] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    observations: Dict[str, Any] = field(default_factory=dict)
    stats: Dict[str, Any] = field(default_factory=dict)


def build_metrics(report):
    runs = [(s.project, k, r) for s in report.scans for k, r in s.runs.items()]
    done = {s.project for s in report.scans}
    service_status = {o: 0 for o in (Outcome.COMPLETE, Outcome.PARTIAL, Outcome.ERROR, Outcome.SKIPPED, Outcome.NOT_SCANNED)}
    for _, _, run in runs:
        service_status[run.outcome] += 1
    service_status[Outcome.NOT_SCANNED] += sum(1 for p in report.requested if p not in done)
    totals = {}
    for _, _, run in runs:
        for status, n in run.counts.items():
            totals[status] = totals.get(status, 0) + n
    findings = [r for r in report.register if r["type"] != FindingType.LIMITATION]
    by_severity = {s: sum(1 for r in findings if r["severity"] == s) for s in SEVERITY_ORDER}
    categories = {}
    for r in findings:
        categories[r["category"]] = categories.get(r["category"], 0) + 1
    entries = [r for _, _, run in runs for r in run.resources]
    inventory = [r for r in entries if r.type not in NON_INVENTORY_TYPES]
    unique_resources = {resource_identity(r) for r in inventory}
    stats = report.stats
    flagged = totals.get(Status.FAIL, 0) + totals.get(Status.WARNING, 0)
    affected = {key for r in findings for key in r["keys"]}
    attempted = service_status[Outcome.COMPLETE] + service_status[Outcome.PARTIAL] + service_status[Outcome.ERROR] \
        + service_status[Outcome.SKIPPED]
    incomplete = service_status[Outcome.PARTIAL] + service_status[Outcome.ERROR] + service_status[Outcome.SKIPPED]
    if report.interrupted:
        completion = "Interrupted (partial report)"
    elif not attempted:
        completion = "Nothing was scanned"
    elif incomplete:
        completion = f"Partial: {incomplete} of {attempted} service scans were not fully assessed"
    else:
        completion = "Complete"
    return {
        "completion": completion, "complete": completion == "Complete",
        "services_assessed": service_status[Outcome.COMPLETE] + service_status[Outcome.PARTIAL],
        "services_partial_or_failed": incomplete, "services_not_scanned": service_status[Outcome.NOT_SCANNED],
        "service_status": service_status,
        "resources": len(unique_resources), "resource_assessments": len(entries),
        "policy_entries": len(entries) - len(inventory), "duplicate_resources": len(inventory) - len(unique_resources),
        "checks_run": sum(totals.values()), "check_status": totals, "flagged_results": flagged,
        "findings_merged": stats.get("merged", 0), "duplicate_findings": stats.get("duplicates", 0),
        "flagged_other": max(flagged - len(findings) - stats.get("merged", 0) - stats.get("duplicates", 0), 0),
        "findings_total": len(findings), "by_severity": by_severity,
        "confirmed": sum(1 for r in findings if r["status"] == Status.FAIL),
        "warnings": sum(1 for r in findings if r["status"] == Status.WARNING),
        "unassessed": sum(totals.get(s, 0) for s in (Status.ERROR, Status.UNKNOWN, Status.SKIPPED)),
        "by_category": dict(sorted(categories.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_type": {t: sum(1 for r in findings if r["type"] == t) for t in FindingType.ALL if t != FindingType.LIMITATION},
        "affected_resources": len(affected),
    }


def _plural(n, noun):
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def posture_statement(m):
    sev = m["by_severity"]
    top = sev["CRITICAL"] + sev["HIGH"]
    if m["findings_total"] == 0:
        text = "No findings were identified in the assessed scope."
    elif top:
        text = (f"{_plural(top, 'finding')} rated High or Critical need prompt review "
                f"({m['confirmed']} confirmed misconfiguration(s) in total, {m['warnings']} potential risk(s) or "
                f"recommendation(s) that need a decision).")
    else:
        text = (f"No finding rated High or Critical was identified in the assessed scope. {_plural(m['findings_total'], 'finding')} "
                "at Medium or below are listed for review, mostly potential risks and hardening recommendations.")
    if not m["complete"]:
        text += " The assessment is incomplete, so these results reflect only the evidence that could be read."
    return text


# ----------------------------------------------------------------------
# Executive observation priority
#
# score = severity weight x evidence weight x confidence weight (x 1.25 for confirmed exposure)
#   severity weight    CRITICAL 100, HIGH 60, MEDIUM 30, LOW 10, INFORMATIONAL 2
#   evidence weight    confirmed misconfiguration 1.0, potential risk 0.5, hardening 0.25, observation 0.1
#   confidence weight  HIGH 1.0, MEDIUM 0.8, LOW 0.5
#   exposure boost     a confirmed (FAIL) result of a check that detects public or internet exposure
# Applicability and operational state are already part of the status and severity the checks assign: a firewall
# rule or external IP is FAIL only when it applies to a running VM with an external IP, and is a lowered WARNING
# otherwise. No asset-criticality data is collected, so business impact is represented only by the check's severity.
# Ties are broken by confirmed status, severity, number of affected resources, then check id and scope, so the
# order is deterministic. Findings that describe one underlying risk are combined into one observation.
# ----------------------------------------------------------------------

SEVERITY_WEIGHT = {"CRITICAL": 100, "HIGH": 60, "MEDIUM": 30, "LOW": 10, "INFORMATIONAL": 2}
EVIDENCE_WEIGHT = {FindingType.CONFIRMED: 1.0, FindingType.POTENTIAL: 0.5, FindingType.HARDENING: 0.25,
                   FindingType.OBSERVATION: 0.1}
CONFIDENCE_WEIGHT = {"HIGH": 1.0, "MEDIUM": 0.8, "LOW": 0.5}
EXPOSURE_BOOST = 1.25
EXPOSURE_CHECKS = frozenset({
    "GCP-IAM-001", "GCP-IAM-014", "GCP-COMPUTE-001", "GCP-COMPUTE-011", "GCP-STORAGE-001", "GCP-STORAGE-002",
    "GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016", "GCP-RUN-001"})
OBSERVATION_LIMIT = 5

OBSERVATION_THEMES = {
    "public-buckets": dict(
        checks=("GCP-STORAGE-001", "GCP-STORAGE-002"),
        title="Cloud Storage buckets grant access to the public",
        why="Objects in these buckets may be readable or writable by anyone.",
        action="Remove public principals from the bucket policy or ACL and enforce public access prevention."),
    "internet-exposure": dict(
        checks=("GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016", "GCP-COMPUTE-001"),
        title="Virtual machines are exposed to the internet through firewall rules or external IP addresses",
        why="Open administrative, database or all-port access on an internet-facing VM is a common way in. "
            "Reachability was not verified: rule priority, deny rules and hierarchical firewall policies are not evaluated.",
        note="Confirmed means a permissive rule applies to a running VM with an external IP. Potential means it is "
             "permissive but no running, externally addressed VM matches it (for example the VM is stopped). ",
        action="Limit source ranges to known addresses, use Identity-Aware Proxy or a VPN for administration, and "
               "remove external IP addresses that are not needed."),
    "privilege-escalation": dict(
        checks=("GCP-IAM-005", "GCP-IAM-006", "GCP-IAM-007", "GCP-IAM-015"),
        title="Identities hold permissions that allow privilege escalation or impersonation",
        why="These permissions let an identity gain access beyond what it was granted.",
        action="Remove or narrow the roles, or replace them with roles that do not include these permissions."),
    "primitive-roles": dict(
        checks=("GCP-IAM-002",),
        title="Broad Owner or Editor roles are assigned",
        why="Primitive roles grant far more access than most workloads or people need.",
        action="Replace them with predefined or custom roles limited to the permissions needed."),
    "service-account-keys": dict(
        checks=("GCP-IAM-011", "GCP-IAM-012", "GCP-IAM-013", "GCP-IAM-016"),
        title="Service account keys and unused service accounts need review",
        why="A user-managed key is a long-lived credential. Old or unused keys and accounts add risk without benefit.",
        action="Rotate or delete old keys, prefer keyless authentication, and disable accounts that are not used."),
    "external-principals": dict(
        checks=("GCP-IAM-008", "GCP-IAM-009", "GCP-STORAGE-008"),
        title="Access is granted to personal accounts or identities outside the organization",
        why="These identities are outside central lifecycle control.",
        action="Confirm each is intended and move access to managed organizational identities."),
    "storage-hardening": dict(
        checks=("GCP-STORAGE-003", "GCP-STORAGE-004", "GCP-STORAGE-005", "GCP-STORAGE-006", "GCP-STORAGE-007"),
        title="Cloud Storage buckets lack recommended protective settings",
        why="These settings reduce the chance and impact of accidental exposure or data loss. They are not "
            "vulnerabilities by themselves.",
        action="Enable uniform bucket-level access, public access prevention, versioning and logging where appropriate."),
    "default-service-account": dict(
        checks=("GCP-COMPUTE-002", "GCP-COMPUTE-003", "GCP-IAM-010"),
        title="Workloads run as the default Compute Engine service account",
        why="That account typically holds the Editor role and, with the cloud-platform scope, can use every Cloud API. "
            "Anyone who gains control of such a VM inherits that access.",
        action="Create dedicated least-privilege service accounts for workloads and remove Editor from the default one."),
    "vm-hardening": dict(
        checks=("GCP-COMPUTE-004", "GCP-COMPUTE-005", "GCP-COMPUTE-006", "GCP-COMPUTE-007", "GCP-COMPUTE-008",
                "GCP-COMPUTE-009"),
        title="Virtual machines lack recommended hardening settings",
        why="Missing platform protections and extra access paths such as project-wide SSH keys or the serial port widen "
            "what an attacker can do after reaching a VM.",
        action="Enable OS Login and Shielded VM features and disable access paths that are not needed."),
    "network-hygiene": dict(
        checks=("GCP-NET-006", "GCP-NET-007", "GCP-NET-008", "GCP-NET-009", "GCP-NET-010", "GCP-NET-011",
                "GCP-NET-012", "GCP-NET-013", "GCP-NET-014"),
        title="Network configuration deviates from recommended practice",
        why="Missing flow logs, legacy or default networks and similar settings reduce visibility and control.",
        action="Enable flow logs and Private Google Access and retire default or legacy networks where possible."),
}
_THEME_OF = {cid: key for key, theme in OBSERVATION_THEMES.items() for cid in theme["checks"]}
_TAGS = {FindingType.POTENTIAL: "Potential", FindingType.HARDENING: "Hardening recommendation",
         FindingType.OBSERVATION: "Observation"}


def priority_score(row):
    """Deterministic priority of one register row (see the scoring rules above)."""
    score = (SEVERITY_WEIGHT[row["severity"]] * EVIDENCE_WEIGHT.get(row["type"], 0.1)
             * CONFIDENCE_WEIGHT.get(row["confidence"], 0.8))
    if row["status"] == Status.FAIL and row["id"] in EXPOSURE_CHECKS:
        score *= EXPOSURE_BOOST
    return round(score, 2)


def _priority_key(row):
    return (-priority_score(row), 0 if row["status"] == Status.FAIL else 1, -Severity.RANK[row["severity"]],
            -row["count"], row["id"], row["project"], row["scope"])


def _sentence(text):
    text = text.strip()
    return text if text.endswith((".", "!", "?")) else text + "."


def _make_observation(key, rows, partial):
    rows = sorted(rows, key=_priority_key)
    best = rows[0]
    theme = OBSERVATION_THEMES.get(key, {})
    confirmed = [r for r in rows if r["status"] == Status.FAIL]
    tag = "Confirmed" if confirmed else _TAGS.get(best["type"], "Potential")
    kinds = [(len(confirmed), "confirmed")] + [
        (sum(1 for r in rows if r["status"] != Status.FAIL and r["type"] == t), label)
        for t, label in ((FindingType.POTENTIAL, "potential"), (FindingType.HARDENING, "hardening"),
                         (FindingType.OBSERVATION, "informational"))]
    parts = ", ".join(f"{n} {label}" for n, label in kinds if n)
    keys = {k for r in rows for k in r["keys"]}
    labels = [name.split("|")[-1] for r in rows for name in r["labels"]]
    nouns = {_noun(r["rtype"]) for r in rows}
    noun = nouns.copy().pop() if len(nouns) == 1 else "resource"
    affected = f"{_plural(len(keys), noun)} ({_names(labels, 3)})"
    low = all(r["confidence"] == "LOW" for r in rows)
    text = (f"Identified: {_plural(len(rows), 'unique finding')} ({parts}) affecting {affected}. " + theme.get("note", "")
            + f"Why it matters: {_sentence(theme.get('why') or best['why'] or best['title'])} "
            + f"Next step: {_sentence(theme.get('action') or best['recommendation'])}")
    if low:
        text += " Confidence is low, so verify before acting."
    if partial:
        text += " Assessment of this area is incomplete, so more may exist."
    return {"key": key, "title": theme.get("title") or best["title"], "tag": tag, "severity": best["severity"],
            "score": priority_score(best), "affected": len(keys), "confidence": best["confidence"],
            "partial": partial, "check_ids": sorted({r["id"] for r in rows}), "body": text,
            "rows": len(rows), "rank": 0, "headline": ""}


def build_priority_observations(report, limit=OBSERVATION_LIMIT):
    """Executive observations ordered by priority_score, one per underlying risk."""
    gaps = {(scan.project, key) for scan in report.scans for key, run in scan.runs.items()
            if run.outcome in (Outcome.PARTIAL, Outcome.ERROR, Outcome.SKIPPED)}
    groups = {}
    for r in report.register:
        if r["type"] != FindingType.LIMITATION:
            groups.setdefault(_THEME_OF.get(r["id"], r["id"]), []).append(r)
    observations = [_make_observation(key, rows, any((r["project"], r["service"]) in gaps for r in rows))
                    for key, rows in groups.items()]
    observations.sort(key=lambda o: (-o["score"], 0 if o["tag"] == "Confirmed" else 1,
                                     -Severity.RANK[o["severity"]], -o["affected"], o["key"]))
    observations = observations[:limit]
    for n, o in enumerate(observations, start=1):
        o["rank"] = n
        o["headline"] = f"{n}. {o['title']}  [{o['severity'].capitalize()} | {o['tag']}]"
    return observations


PRIORITY_METHOD = ("Order: confirmed findings come before potential ones, then severity, confidence and whether exposure "
                   "is confirmed. A potential finding does not outrank a confirmed one on severity alone, and findings "
                   "that describe one risk are combined into one observation.")


def build_observations(report):
    m, reg = report.metrics, report.register
    findings = [r for r in reg if r["type"] != FindingType.LIMITATION]
    limits = [r for r in reg if r["type"] == FindingType.LIMITATION]
    high = [r for r in findings if r["severity"] in ("CRITICAL", "HIGH")]

    priorities = build_priority_observations(report)

    themes = []
    for category, n in m["by_category"].items():
        rows = [r for r in findings if r["category"] == category]
        parts = [f"{sum(1 for r in rows if r['type'] == t)} {label}" for t, label in (
            (FindingType.CONFIRMED, "confirmed"), (FindingType.POTENTIAL, "potential risk"),
            (FindingType.HARDENING, "hardening"), (FindingType.OBSERVATION, "informational")) if
            any(r["type"] == t for r in rows)]
        themes.append(f"{category}: {_plural(n, 'finding')} ({', '.join(parts)}).")
    if not themes:
        themes.append("No findings were identified in any area.")

    limitations = []
    causes = {}
    for scan in report.scans:
        for key, run in scan.runs.items():
            if run.outcome in (Outcome.PARTIAL, Outcome.ERROR, Outcome.SKIPPED):
                for cause in run.causes or ["Unspecified"]:
                    causes.setdefault(cause, []).append(SERVICES[key].label)
    for cause, services in sorted(causes.items(), key=lambda kv: -len(kv[1])):
        limitations.append(f"{_plural(len(services), 'service scan')} not fully assessed ({cause}): "
                           f"{_names(sorted(set(services)), 6)}.")
    by_category = {}
    for r in sorted(limits, key=lambda r: -r["count"]):
        by_category.setdefault(r["category"], []).append(r)
    for category, rows in by_category.items():
        total = sum(r["count"] for r in rows)
        example = rows[0]["detail"]
        example = example if len(example) <= 220 else example[:217] + "..."
        limitations.append(f"{category}: {_plural(total, 'check result')} could not be completed "
                           f"({_plural(len(rows), 'check type')}). Example: {example}")
    limitations.append("Firewall findings describe rule configuration and VM applicability. Effective reachability is "
                       "not verified: priority, deny rules and hierarchical or network firewall policies are not evaluated.")
    limitations.append("Organization policies and Google Workspace controls are not assessed, and dormancy results "
                       "from Policy Analyzer are inferences from a bounded observation window.")

    review = []
    if high:
        potential_high = [r for r in high if r["status"] == Status.WARNING]
        review.append(f"{_plural(len(high), 'finding')} rated High or Critical should be reviewed first "
                      f"({len(high) - len(potential_high)} confirmed, {len(potential_high)} potential).")
        for r in potential_high[:3]:
            review.append(f"Potential [{r['severity']}] {r['title']}: {r['scope']}.")
    else:
        review.append("No finding rated High or Critical needs immediate review in the assessed scope.")
    unreadable = [r for r in limits if r["id"].startswith("GCP-IAM") and "could not be assessed" in r["detail"]]
    if unreadable:
        review.append("Some IAM role definitions could not be read, so what those role assignments allow is unknown. "
                      "Have someone who can read those roles review them, or grant the scanner access to them.")
    if m["services_partial_or_failed"]:
        review.append("Re-run the scan with the missing permissions or APIs enabled to complete the assessment.")
    return {"posture": posture_statement(m), "priorities": priorities, "themes": themes,
            "priority_none": "No confirmed misconfiguration or potential exposure was identified in the assessed scope.",
            "limitations": limitations, "review": review}


def build_report(scans, projects=None, requested=None, started=None, finished=None, skipped=(), interrupted=False):
    finished = finished or _utcnow()
    requested = list(requested) if requested is not None else [s.project for s in scans]
    known = {p["id"]: p for p in (projects or [])}
    report = ReportContext(
        started=started or finished, finished=finished,
        projects=[known.get(pid, {"id": pid, "name": "", "number": ""}) for pid in requested],
        scans=list(scans), requested=requested, skipped=tuple(sorted(skipped)), interrupted=interrupted)
    report.register = build_register(report.scans, report.stats)
    report.metrics = build_metrics(report)
    report.observations = build_observations(report)
    return report


# ----------------------------------------------------------------------
# Workbook styling
# ----------------------------------------------------------------------

NAVY, BLUE, PALE, BAND, GRID = "1B2A41", "2F6DB5", "EAF0F8", "F6F8FB", "D5DCE6"
INK, MUTED, WHITE, INPUT = "1F2933", "5F6B7A", "FFFFFF", "FFFBE6"
FONT = "Calibri"
SEVERITY_COLORS = {"CRITICAL": ("9B1C1C", WHITE), "HIGH": ("D9480F", WHITE), "MEDIUM": ("F2B441", INK),
                   "LOW": ("8DB8E2", INK), "INFORMATIONAL": ("C9D1DC", INK)}
STATUS_COLORS = {
    "FAIL": ("F8D0D0", "8A1C1C"), "ERROR": ("F4C7C3", "8A1C1C"), "WARNING": ("FDE9B8", "7A5200"),
    "PASS": ("D6EFD8", "1E6B2F"), "NOT_APPLICABLE": ("ECEFF3", MUTED), "UNKNOWN": ("DDE3EC", "3D4B5C"),
    "SKIPPED": ("E6E0F0", "4B3F72"), "COMPLETE": ("D6EFD8", "1E6B2F"), "PARTIAL": ("FDE9B8", "7A5200"),
    "NOT_SCANNED": ("ECEFF3", MUTED)}
TYPE_COLORS = {FindingType.CONFIRMED: ("F8D0D0", "8A1C1C"), FindingType.POTENTIAL: ("FDE9B8", "7A5200"),
               FindingType.HARDENING: ("DCE9F7", "1F4E8C"), FindingType.OBSERVATION: ("ECEFF3", MUTED),
               FindingType.LIMITATION: ("E6E0F0", "4B3F72")}
CONFIDENCE_COLORS = {"HIGH": ("D6EFD8", "1E6B2F"), "MEDIUM": ("FDE9B8", "7A5200"), "LOW": ("ECEFF3", MUTED)}
TECH_ORDER = ("iam", "iam_principals", "service_accounts", "service_account_keys",
              "vpc", "firewall_rules", "subnets", "load_balancers",
              "compute", "disks", "snapshots_images", "storage", "gke", "logging_monitoring")
TAB_COLORS = {"summary": NAVY, "identity": "2F6DB5", "network": "1F8A70", "compute": "7B5EA7", "storage": "C77C0E",
              "platform": "5F6B7A"}
_TAB_OF = {**dict.fromkeys(TECH_ORDER[:4], "identity"), **dict.fromkeys(TECH_ORDER[4:8], "network"),
           **dict.fromkeys(TECH_ORDER[8:11], "compute"), "storage": "storage", "gke": "platform",
           "logging_monitoring": "platform"}
_FIXED_WIDTH = {"s.no": 7, "#": 6, "project": 22, "severity": 15, "status": 15, "result": 14, "comment": 72,
                "customer comment": 30, "detail": 62, "evidence": 56, "why it matters": 56, "recommendation": 56,
                "documentation": 24, "finding": 44, "resource / scope": 36, "location(s)": 30, "finding type": 26,
                "confidence": 13, "category": 14, "finding id": 18, "affected": 10, "cause": 28, "service": 22,
                "resources": 11, "checks run": 11, "assessed": 11, "findings": 10, "not assessed": 13,
                "not applicable": 14, "resources inventoried": 14, "resource assessments": 14, "check results": 11,
                "flagged results": 11}
_WRAP_HEADERS = {"comment", "detail", "evidence", "why it matters", "recommendation", "finding", "resource / scope",
                 "location(s)", "cause", "roles", "conditional roles", "unassessed roles", "escalation paths",
                 "sources / destinations", "protocols / ports", "applies to", "exposure", "service account"}
_BOX = Border(*(Side(style="thin", color=GRID),) * 4)


def _fill(color):
    return PatternFill(start_color=color, end_color=color, fill_type="solid")


# Style objects shared by every table cell: building one per cell dominated the time to write a large workbook.
_BODY_FONT = Font(name=FONT, size=10, color=INK)
_PLACEHOLDER_FONT = Font(name=FONT, size=10, color=MUTED, italic=True)
_BAND_FILL, _INPUT_FILL = _fill(BAND), _fill(INPUT)
_ALIGNMENTS = {(wrap, center): Alignment(vertical="top", wrap_text=wrap, horizontal="center" if center else "left")
               for wrap in (False, True) for center in (False, True)}


def _est_height(text, chars_per_line, line_pt=15.0, pad=5.0):
    lines = sum(max(1, -(-len(part) // chars_per_line)) for part in str(text).split("\n"))
    return line_pt * lines + pad


def _add_value_rules(ws, col, first, last, palette):
    """Conditional formatting, so colours follow the values if someone edits or re-sorts the sheet."""
    rng = f"{get_column_letter(col)}{first}:{get_column_letter(col)}{last + 500}"
    for value, (bg, fg) in palette.items():
        ws.conditional_formatting.add(rng, CellIsRule(operator="equal", formula=[f'"{value}"'], fill=_fill(bg),
                                                      font=Font(bold=True, color=fg)))


def _setup_page(ws, ncols, last_row, header_row=1, landscape=True, title_rows=True):
    ws.page_setup.orientation = "landscape" if landscape else "portrait"
    ws.page_setup.paperSize = ws.PAPERSIZE_A4
    ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = 1, 0
    ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
    ws.page_margins = PageMargins(left=0.4, right=0.4, top=0.85, bottom=0.75)
    ws.print_area = f"A1:{get_column_letter(ncols)}{max(last_row, 1)}"
    if title_rows:
        ws.print_title_rows = f"{header_row}:{header_row}"
    ws.oddHeader.left.text, ws.oddHeader.left.size = "GCP Security Assessment", 9
    ws.oddHeader.right.text, ws.oddHeader.right.size = "&A", 9
    ws.oddFooter.left.text, ws.oddFooter.left.size = f"gcp_audit.py v{__version__}", 8
    ws.oddFooter.center.text, ws.oddFooter.center.size = "Confidential", 8
    ws.oddFooter.right.text, ws.oddFooter.right.size = "Page &P of &N", 8


def _is_placeholder(ws, row, ncols):
    values = [ws.cell(row, c).value for c in range(1, ncols + 1)]
    return values[0] in ("No findings", NOT_SCANNED_TEXT) and all(v in (None, "") for v in values[1:])


def finish_table(ws, ncols, *, header_row=1, severity_col=None, status_cols=(), value_cols=None, tab=None,
                 centered=()):
    """Professional table presentation: header band, banding, borders, widths, wrapping, freeze panes, filter,
    conditional formatting and print setup. Never changes cell values."""
    last_row = ws.max_row
    headers = [str(ws.cell(header_row, c).value or "") for c in range(1, ncols + 1)]
    style_header(ws, header_row)
    widths, wrap = {}, set()
    for c, header in enumerate(headers, start=1):
        key = header.lower()
        sample = [ws.cell(r, c).value for r in range(header_row + 1, min(last_row, header_row + 300) + 1)]
        longest = max((len(str(v)) for v in sample if v is not None and not isinstance(v, datetime)), default=0)
        width = _FIXED_WIDTH.get(key) or max(11, min(40, max(len(header) + 4, longest + 2)))
        if key == "customer comment":
            width = 30
        widths[c] = width
        if key in _WRAP_HEADERS or width >= 38:
            wrap.add(c)
        ws.column_dimensions[get_column_letter(c)].width = width
    real = 0
    centered = {c + 1 for c in centered} | ({severity_col + 1} if severity_col is not None else set()) \
        | {s + 1 for s in status_cols}
    for r in range(header_row + 1, last_row + 1):
        placeholder = _is_placeholder(ws, r, ncols)
        real += 0 if placeholder else 1
        banded = (r - header_row) % 2 == 0 and not placeholder
        for c in range(1, ncols + 1):
            cell = ws.cell(r, c)
            cell.font = _PLACEHOLDER_FONT if placeholder else _BODY_FONT
            cell.border = _BOX
            if headers[c - 1].lower() == "customer comment" and not placeholder:
                cell.fill = _INPUT_FILL
            elif banded:
                cell.fill = _BAND_FILL
            cell.alignment = _ALIGNMENTS[(c in wrap, c in centered)]
            if isinstance(cell.value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
    ws.freeze_panes = ws.cell(header_row + 1, 1)
    if real:
        ws.auto_filter.ref = f"A{header_row}:{get_column_letter(ncols)}{last_row}"
    if severity_col is not None:
        _add_value_rules(ws, severity_col + 1, header_row + 1, last_row, SEVERITY_COLORS)
    for s in status_cols:
        _add_value_rules(ws, s + 1, header_row + 1, last_row, STATUS_COLORS)
    for col, palette in (value_cols or {}).items():
        _add_value_rules(ws, col + 1, header_row + 1, last_row, palette)
    ws.sheet_view.showGridLines = False
    ws.sheet_view.zoomScale = 90
    if tab:
        ws.sheet_properties.tabColor = tab
    _setup_page(ws, ncols, last_row, header_row)


# ----------------------------------------------------------------------
# Sheets
# ----------------------------------------------------------------------

def write_sheet(wb, title, headers, rows, layout=None, skipped=False, status_cols=None, tab=None, value_cols=None):
    """Write one technical sheet. Header on row 1, one row per resource, original columns unchanged."""
    ws = wb.create_sheet(title)

    ws.append(headers)

    if skipped:
        ws.append([NOT_SCANNED_TEXT])

    elif rows:

        for r in rows:

            r = list(r)

            # Skip comments for LOW severity PASS rows
            if layout and r[layout.severity] == Severity.LOW and r[layout.status] == Status.PASS:
                r[layout.comment] = ""

            ws.append([excel_safe(v) for v in r])

    else:
        ws.append(["No findings"])

    finish_table(ws, len(headers), severity_col=layout.severity if layout else None,
                 status_cols=(layout.status,) if layout else tuple(status_cols or ()),
                 value_cols=value_cols, tab=tab or (TAB_COLORS[_TAB_OF[layout.key]] if layout and layout.key in _TAB_OF else None))
    return ws


def write_other_services(wb, data, skipped=()):

    ws = wb.create_sheet("Other Services")

    def write_section(layout):

        ws.append([layout.title])
        ws.append(["-" * 60])

        ws.append(list(layout.headers))

        rows = data.get(layout.key, [])
        if layout.key in skipped:
            ws.append([NOT_SCANNED_TEXT])
        elif rows:
            for r in rows:
                ws.append([excel_safe(v) for v in r])
        else:
            ws.append(["No findings"])

        ws.append([])

    for layout in LAYOUTS.values():
        if layout.sheet is None:
            write_section(layout)

    # presentation: titles, headers, bordered rows; every section keeps its own table
    ncols = max(len(l.headers) for l in LAYOUTS.values() if l.sheet is None)
    for r in range(1, ws.max_row + 1):
        first = ws.cell(r, 1).value
        nxt = ws.cell(r + 1, 1).value if r < ws.max_row else None
        if isinstance(nxt, str) and nxt.startswith("---") and isinstance(first, str):
            ws.cell(r, 1).font = Font(name=FONT, bold=True, size=13, color=NAVY)
            ws.cell(r + 1, 1).font = Font(name=FONT, size=7, color=GRID)
            ws.row_dimensions[r].height = 24
            header_row = r + 2
            style_header(ws, header_row)
            last = header_row + 1
            while last <= ws.max_row and ws.cell(last, 1).value is not None:
                for c in range(1, ncols + 1):
                    cell = ws.cell(last, c)
                    cell.font = Font(name=FONT, size=10, color=INK)
                    cell.border = _BOX
                    cell.alignment = Alignment(vertical="top", wrap_text=True)
                    if (last - header_row) % 2 == 0:
                        cell.fill = _fill(BAND)
                last += 1
            sev_col = next((i for i, h in enumerate(ws[header_row], 1) if h.value == "Severity"), None)
            stat_col = next((i for i, h in enumerate(ws[header_row], 1) if h.value == "Status"), None)
            for col, palette in ((sev_col, SEVERITY_COLORS), (stat_col, STATUS_COLORS)):
                if col:
                    _add_value_rules(ws, col, header_row + 1, last - 1, palette)
    for c in range(1, ncols + 1):
        ws.column_dimensions[get_column_letter(c)].width = 16 if c != 3 else 30
    ws.column_dimensions["A"].width = 8
    ws.column_dimensions[get_column_letter(ncols)].width = 48
    ws.sheet_view.showGridLines = False
    ws.sheet_view.zoomScale = 90
    ws.sheet_properties.tabColor = TAB_COLORS["platform"]
    _setup_page(ws, ncols, ws.max_row, header_row=1, title_rows=False)


SUMMARY_NUMBER_COLS = (4, 5, 7, 8, 9, 10, 11)        # 1-based columns that hold counts


def write_summary_sheet(wb, rows, metrics=None):
    """Scan Summary: one row per project and service, then a service-level total and the counting rules.
    The totals and notes sit below the table, outside the filter range."""
    ws = write_sheet(wb, "Scan Summary", SUMMARY_HEADERS, rows, status_cols=(2,), tab=TAB_COLORS["summary"])
    table_last = ws.max_row
    for r in range(2, table_last + 1):
        for c in SUMMARY_NUMBER_COLS:
            ws.cell(r, c).alignment = Alignment(vertical="top", horizontal="center")
    width = len(SUMMARY_HEADERS)
    row = table_last + 2
    if rows:
        ws.cell(row, 1, "All services (service-level sum)")
        for c in SUMMARY_NUMBER_COLS:
            ws.cell(row, c, sum(r[c - 1] for r in rows))
        for c in range(1, width + 1):
            cell = ws.cell(row, c)
            cell.font, cell.fill, cell.border = Font(name=FONT, size=10, bold=True, color=INK), _fill(PALE), _BOX
            cell.alignment = Alignment(vertical="center", horizontal="center" if c in SUMMARY_NUMBER_COLS else "left")
        row += 1
    notes = ["Counting method. Service rows can overlap: a resource or issue can appear under more than one service, "
             "so the sum above can be higher than the unique project-wide counts. Nothing is removed from the technical sheets."]
    wanted = {"resources", "resource_assessments", "checks_run", "flagged_results"}
    headers = {"resources": "Resources Inventoried", "resource_assessments": "Resource Assessments",
               "checks_run": "Check Results", "flagged_results": "Flagged Results"}
    notes += [f"{headers[key]}: {meaning}" for key, _term, meaning in COUNT_DEFINITIONS if key in wanted]
    if metrics:
        notes.append(f"Unique project-wide totals for this scan (see Executive Summary): {metrics['resources']:,} unique "
                     f"resources inventoried, {metrics['findings_total']:,} unique findings.")
    for text in notes:
        ws.merge_cells(start_row=row, start_column=1, end_row=row, end_column=width)
        cell = ws.cell(row, 1, text)
        cell.font = Font(name=FONT, size=10, color=MUTED if not text.startswith("Counting") else INK,
                         bold=text.startswith("Counting"))
        cell.alignment = Alignment(wrap_text=True, vertical="top", indent=1)
        ws.row_dimensions[row].height = _est_height(text, 210)
        row += 1
    ws.print_area = f"A1:{get_column_letter(width)}{row - 1}"
    return ws


def write_findings_sheet(wb, register):
    ws = wb.create_sheet("Findings")
    ws.append(FINDINGS_HEADERS)
    if not register:
        ws.append(["No findings"])
    for r in register:
        ws.append([excel_safe(v) for v in (
            r["n"], r["severity"], r["status"], r["type"], r["confidence"], r["category"], r["id"], r["title"],
            r["project"], r["scope"], r["count"], r["resources"], r["detail"], r["evidence"], r["why"],
            r["recommendation"], "Google Cloud documentation" if r["docs"] else "", "")])
    finish_table(ws, len(FINDINGS_HEADERS), severity_col=1, status_cols=(2,), tab=TAB_COLORS["summary"],
                 value_cols={3: TYPE_COLORS, 4: CONFIDENCE_COLORS}, centered=(0, 4, 10))
    for row, r in enumerate(register, start=2):
        if r["docs"]:
            cell = ws.cell(row, 17)
            cell.hyperlink = r["docs"]
            cell.font = Font(name=FONT, size=10, color="0563C1", underline="single")
    ws.freeze_panes = ws.cell(2, 9)         # keep # ... Finding visible while scrolling right
    return ws


# ----------------------------------------------------------------------
# Executive Summary
# ----------------------------------------------------------------------

_LAST_COL = 13          # column M
PIE_COLORS = {"COMPLETE": "4CAF50", "PARTIAL": "F2B441", "ERROR": "D9480F", "SKIPPED": "8E7CC3", "NOT_SCANNED": "B0B8C4"}


def _band(ws, row, text, fill=BLUE):
    ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=_LAST_COL)
    c = ws.cell(row, 2, text)
    c.font, c.fill = Font(name=FONT, size=11, bold=True, color=WHITE), _fill(fill)
    c.alignment = Alignment(vertical="center", indent=1)
    ws.row_dimensions[row].height = 22


def _paragraph(ws, row, text, bullet=False, bold=False, color=INK, fill=None, chars=128):
    ws.merge_cells(start_row=row, start_column=2, end_row=row, end_column=_LAST_COL)
    c = ws.cell(row, 2, ("\u2022  " if bullet else "") + text)
    c.font = Font(name=FONT, size=10, bold=bold, color=color)
    c.alignment = Alignment(wrap_text=True, vertical="top", indent=1)
    if fill:
        for col in range(2, _LAST_COL + 1):
            ws.cell(row, col).fill = _fill(fill)
    ws.row_dimensions[row].height = _est_height(text, chars)


def _label(ws, row, col, text, fill=PALE, bold=True):
    c = ws.cell(row, col, text)
    c.font, c.fill, c.border = Font(name=FONT, size=10, bold=bold, color=INK), _fill(fill), _BOX
    c.alignment = Alignment(vertical="center", indent=1)
    return c


def _value(ws, row, col, value, number_format=None, bold=False, fill=None, color=INK, align="left"):
    c = ws.cell(row, col, value)
    c.font, c.border = Font(name=FONT, size=10, bold=bold, color=color), _BOX
    c.alignment = Alignment(horizontal=align, vertical="center")
    if number_format:
        c.number_format = number_format
    if fill:
        c.fill = _fill(fill)
    return c


def _bar_chart(ws, title, first, last, label_col, value_col, anchor, colors=None, horizontal=False,
               width=9.0, height=7.0):
    chart = BarChart()
    chart.type = "bar" if horizontal else "col"
    chart.title, chart.legend = title, None
    chart.add_data(Reference(ws, min_col=value_col, min_row=first, max_row=last), titles_from_data=False)
    chart.set_categories(Reference(ws, min_col=label_col, min_row=first, max_row=last))
    chart.x_axis.delete = chart.y_axis.delete = False
    chart.y_axis.majorGridlines = None
    chart.y_axis.numFmt = "0"
    chart.width, chart.height, chart.gapWidth = width, height, 60
    series = chart.series[0]
    series.graphicalProperties.solidFill = BLUE
    for i, color in enumerate(colors or []):
        point = DataPoint(idx=i)
        point.graphicalProperties.solidFill = color
        series.dPt.append(point)
    chart.dataLabels = DataLabelList()
    chart.dataLabels.showVal = True
    ws.add_chart(chart, anchor)
    return chart


def _pie_chart(ws, title, first, last, label_col, value_col, anchor, colors, width=7.4, height=7.0):
    chart = PieChart()
    chart.title = title
    chart.add_data(Reference(ws, min_col=value_col, min_row=first, max_row=last), titles_from_data=False)
    chart.set_categories(Reference(ws, min_col=label_col, min_row=first, max_row=last))
    chart.width, chart.height = width, height
    for i, color in enumerate(colors):
        point = DataPoint(idx=i)
        point.graphicalProperties.solidFill = color
        chart.series[0].dPt.append(point)
    chart.dataLabels = DataLabelList()
    chart.dataLabels.showVal = True
    chart.dataLabels.showPercent = chart.dataLabels.showCatName = chart.dataLabels.showSerName = False
    chart.dataLabels.showLeaderLines = False
    ws.add_chart(chart, anchor)
    return chart


def _write_count_section(ws, row, m):
    """Definitions of every number on the page, with the arithmetic that relates service-level to unique totals."""
    _band(ws, row, "HOW THE NUMBERS ARE COUNTED")
    row += 1
    _label(ws, row, 2, "Measure", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, row, 3, "Count", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    ws.merge_cells(start_row=row, start_column=4, end_row=row, end_column=_LAST_COL)
    _label(ws, row, 4, "Meaning", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    row += 1
    for key, term, meaning in COUNT_DEFINITIONS:
        _label(ws, row, 2, term)
        _value(ws, row, 3, m[key], "#,##0", align="center")
        ws.merge_cells(start_row=row, start_column=4, end_row=row, end_column=_LAST_COL)
        c = _value(ws, row, 4, meaning)
        c.alignment = Alignment(wrap_text=True, vertical="center", indent=1)
        for col in range(5, _LAST_COL + 1):
            ws.cell(row, col).border = _BOX
        ws.row_dimensions[row].height = _est_height(meaning, 92)
        row += 1
    row += 1
    for line in reconciliation_lines(m):
        _paragraph(ws, row, line, bullet=True)
        row += 1
    return row + 1


def write_executive_summary(wb, report):
    """The first sheet: scan overview, security posture, native charts and executive observations.
    Every figure is calculated from the scan results (the same data that fills the Findings sheet)."""
    ws = wb.create_sheet("Executive Summary")
    m, obs = report.metrics, report.observations
    ws.sheet_view.showGridLines = False
    ws.sheet_view.zoomScale = 90
    ws.sheet_properties.tabColor = TAB_COLORS["summary"]
    for col, width in {"A": 2, "B": 34, "C": 12, "D": 3, "E": 16, "F": 10, "G": 3, "H": 14, "I": 10, "J": 3,
                       "K": 16, "L": 14, "M": 10, "N": 2}.items():
        ws.column_dimensions[col].width = width

    ws.merge_cells("B2:M2")
    c = ws["B2"]
    c.value, c.font, c.fill = "GCP Security Assessment", Font(name=FONT, size=22, bold=True, color=WHITE), _fill(NAVY)
    c.alignment = Alignment(vertical="center", indent=1)
    ws.row_dimensions[2].height = 44
    ws.merge_cells("B3:M3")
    c = ws["B3"]
    c.value = f"Executive Summary   |   Generated {report.finished:%Y-%m-%d %H:%M} UTC   |   Scanner v{report.version}"
    c.font, c.fill = Font(name=FONT, size=10, color=WHITE), _fill(BLUE)
    c.alignment = Alignment(vertical="center", indent=1)
    ws.row_dimensions[3].height = 20

    # ---- scan overview -------------------------------------------------------
    _band(ws, 5, "SCAN OVERVIEW")
    projects = report.projects
    kv = ([("Project ID", projects[0]["id"]), ("Project name", projects[0]["name"] or "(not available)")]
          if len(projects) == 1 else [("Projects in scope", len(projects))])
    kv += [("Scan date and time (UTC)", report.finished.replace(tzinfo=None)), ("Scanner version", report.version),
           ("Scan status", m["completion"]), ("Services assessed", m["services_assessed"]),
           ("Services partially assessed or failed", m["services_partial_or_failed"]),
           ("Services not scanned", m["services_not_scanned"]), ("Unique resources inventoried", m["resources"]),
           ("Resource assessments", m["resource_assessments"]), ("Check results", m["checks_run"])]
    row = 6
    for label, value in kv:
        _label(ws, row, 2, label)
        ws.merge_cells(start_row=row, start_column=3, end_row=row, end_column=6)
        is_date = isinstance(value, datetime)
        fill = None
        if label == "Scan status":
            fill = (STATUS_COLORS["COMPLETE"] if m["complete"] else STATUS_COLORS["PARTIAL"])[0]
        _value(ws, row, 3, value, number_format="yyyy-mm-dd hh:mm" if is_date else ("#,##0" if isinstance(value, int) else None),
               bold=label == "Scan status", fill=fill, align="left")
        for col in range(4, 7):
            ws.cell(row, col).border = _BOX
        row += 1
    overview_end = row
    # projects table on the right
    ws.merge_cells(start_row=6, start_column=8, end_row=6, end_column=10)
    ws.merge_cells(start_row=6, start_column=11, end_row=6, end_column=13)
    _label(ws, 6, 8, "Project ID", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, 6, 11, "Project name", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    capacity = overview_end - 7
    shown = projects if len(projects) <= capacity else projects[:capacity - 1]
    for i, p in enumerate(shown):
        r = 7 + i
        ws.merge_cells(start_row=r, start_column=8, end_row=r, end_column=10)
        ws.merge_cells(start_row=r, start_column=11, end_row=r, end_column=13)
        _value(ws, r, 8, p["id"])
        _value(ws, r, 11, p["name"] or "(not available)")
    if len(projects) > len(shown):
        r = 7 + len(shown)
        ws.merge_cells(start_row=r, start_column=8, end_row=r, end_column=13)
        _value(ws, r, 8, f"+{len(projects) - len(shown)} more (see Scan Summary)", color=MUTED)

    # ---- security posture ----------------------------------------------------
    row = overview_end + 1
    _band(ws, row, "SECURITY POSTURE")
    row += 1
    _paragraph(ws, row, obs["posture"], bold=True, fill=PALE)
    row += 2
    top = row
    sev = m["by_severity"]
    _label(ws, row, 2, "Findings", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, row, 3, "Count", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, row + 1, 2, "Unique findings")
    _value(ws, row + 1, 3, m["findings_total"], "#,##0", bold=True, align="center")
    sev_first = row + 2
    for i, name in enumerate(SEVERITY_ORDER):
        bg, fg = SEVERITY_COLORS[name]
        _label(ws, sev_first + i, 2, name.capitalize(), fill=bg).font = Font(name=FONT, size=10, bold=True, color=fg)
        _value(ws, sev_first + i, 3, sev[name], "#,##0", align="center")
    sev_last = sev_first + len(SEVERITY_ORDER) - 1
    extras = [("Confirmed misconfigurations (FAIL)", m["confirmed"]), ("Warnings (potential risk / recommendation)", m["warnings"]),
              ("Unknown or incomplete check results", m["unassessed"]),
              ("Resources with a finding", m["affected_resources"])]
    for i, (label, value) in enumerate(extras):
        _label(ws, sev_last + 1 + i, 2, label)
        _value(ws, sev_last + 1 + i, 3, value, "#,##0", align="center")
    left_end = sev_last + len(extras)

    # findings by category (E:F)
    _label(ws, top, 5, "Category", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, top, 6, "Findings", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    cats = list(m["by_category"].items())
    for i, (name, n) in enumerate(cats):
        _value(ws, top + 1 + i, 5, name)
        _value(ws, top + 1 + i, 6, n, "#,##0", align="center")
    if not cats:
        _value(ws, top + 1, 5, "(none)", color=MUTED)
        _value(ws, top + 1, 6, 0, "#,##0", align="center")
    cat_first, cat_last = top + 1, top + max(len(cats), 1)

    # service scan status (H:I)
    _label(ws, top, 8, "Service scans", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, top, 9, "Count", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    statuses = list(m["service_status"].items())
    for i, (name, n) in enumerate(statuses):
        bg, fg = STATUS_COLORS[name]
        _label(ws, top + 1 + i, 8, name, fill=bg).font = Font(name=FONT, size=10, bold=True, color=fg)
        _value(ws, top + 1 + i, 9, n, "#,##0", align="center")
    stat_first, stat_last = top + 1, top + len(statuses)

    # finding type (K:M)
    ws.merge_cells(start_row=top, start_column=11, end_row=top, end_column=12)
    _label(ws, top, 11, "Finding type", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    _label(ws, top, 13, "Count", fill=NAVY).font = Font(name=FONT, size=10, bold=True, color=WHITE)
    for i, (name, n) in enumerate(m["by_type"].items()):
        ws.merge_cells(start_row=top + 1 + i, start_column=11, end_row=top + 1 + i, end_column=12)
        bg, fg = TYPE_COLORS[name]
        _label(ws, top + 1 + i, 11, name, fill=bg).font = Font(name=FONT, size=10, bold=True, color=fg)
        ws.cell(top + 1 + i, 12).border = _BOX
        _value(ws, top + 1 + i, 13, n, "#,##0", align="center")

    # ---- charts ---------------------------------------------------------------
    row = max(left_end, cat_last, stat_last, top + len(m["by_type"])) + 2
    _band(ws, row, "VISUAL SUMMARIES")
    chart_row = row + 1
    _bar_chart(ws, "Findings by severity", sev_first, sev_last, 2, 3, f"B{chart_row}",
               colors=[SEVERITY_COLORS[s][0] for s in SEVERITY_ORDER], width=8.9)
    _bar_chart(ws, "Findings by category", cat_first, cat_last, 5, 6, f"E{chart_row}", horizontal=True, width=10.1)
    _pie_chart(ws, "Assessment coverage (service scans)", stat_first, stat_last, 8, 9, f"K{chart_row}",
               [PIE_COLORS[s] for s, _ in statuses], width=7.3)
    row = chart_row + 15

    # ---- observations ---------------------------------------------------------
    _band(ws, row, "EXECUTIVE OBSERVATIONS")
    row += 1
    c = ws.cell(row, 2, "Priority observations")
    c.font = Font(name=FONT, size=11, bold=True, color=BLUE)
    ws.row_dimensions[row].height = 20
    row += 1
    for p in obs["priorities"]:
        _paragraph(ws, row, p["headline"], bold=True, fill=PALE)
        row += 1
        _paragraph(ws, row, p["body"])
        row += 1
    if not obs["priorities"]:
        _paragraph(ws, row, obs["priority_none"], bullet=True)
        row += 1
    _paragraph(ws, row, PRIORITY_METHOD, color=MUTED)
    row += 2
    for heading, key in (("Findings by area", "themes"), ("Important assessment limitations", "limitations"),
                         ("Areas requiring human review", "review")):
        c = ws.cell(row, 2, heading)
        c.font = Font(name=FONT, size=11, bold=True, color=BLUE)
        ws.row_dimensions[row].height = 20
        row += 1
        for text in obs[key]:
            _paragraph(ws, row, text, bullet=True)
            row += 1
        row += 1
    row = _write_count_section(ws, row, m)
    _paragraph(ws, row, "Method: findings come from read-only API reads of configuration. They are not penetration test "
                        "results, and a finding marked potential or hardening is not a confirmed vulnerability. "
                        "Counts on this page are calculated from the scan results when the workbook is generated. "
                        "'Unique findings' matches the rows of the Findings sheet.", color=MUTED)
    _setup_page(ws, _LAST_COL + 1, row, title_rows=False)
    return ws


def generate_excel(data, output, skipped=(), summary=None, report=None):
    """Write the workbook. With a `report` (built by build_report) it opens on an Executive Summary and includes a
    Findings register; without one the technical sheets are written exactly as before, with the new styling."""
    wb = Workbook()
    wb.remove(wb.active)

    if report is not None:
        write_executive_summary(wb, report)
    if summary is not None:
        write_summary_sheet(wb, summary, report.metrics if report is not None else None)
    if report is not None:
        write_findings_sheet(wb, report.register)

    for key in TECH_ORDER:
        layout = LAYOUTS[key]
        write_sheet(wb, layout.sheet, list(layout.headers), data.get(layout.key, []), layout,
                    skipped=layout.key in skipped)
    write_other_services(wb, data, skipped)

    wb.properties.title = "GCP Security Assessment"
    wb.properties.creator = f"gcp_audit.py v{__version__}"
    wb.active = 0
    wb.save(output)


# ======================================================================
# 13. CLI
# ======================================================================

def _csv(value):
    return [v.strip() for v in value.split(",") if v.strip()]


def build_parser():
    parser = argparse.ArgumentParser(
        description="Read-only GCP security audit. Writes an Excel report.")
    parser.add_argument("--output", default=DEFAULT_OUTPUT,
                        help=f"Excel report path (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--key-file", default=None,
                        help="Service account JSON key path (skips the interactive prompt)")
    parser.add_argument("--projects", type=_csv, default=None, metavar="ID[,ID...]",
                        help="Scan only these project IDs instead of every accessible project")
    parser.add_argument("--categories", type=_csv, default=None, metavar="KEY[,KEY...]",
                        help="Scan only these services: " + ", ".join(SERVICES))
    parser.add_argument("--workers", type=int, default=DEFAULT_PROJECT_WORKERS,
                        help=f"Projects scanned in parallel (default: {DEFAULT_PROJECT_WORKERS})")
    parser.add_argument("--service-workers", type=int, default=DEFAULT_SERVICE_WORKERS,
                        help=f"Services scanned in parallel per project (default: {DEFAULT_SERVICE_WORKERS})")
    parser.add_argument("--rate-limit", type=float, default=0.0, metavar="CALLS_PER_SEC",
                        help="Cap API calls per second across all threads (default: unlimited)")
    parser.add_argument("--allowed-domains", type=_csv, default=None, metavar="DOMAIN[,DOMAIN...]",
                        help="Identity domains treated as internal. Users, groups and domains outside "
                             "this list are flagged (personal Gmail accounts are always flagged)")
    parser.add_argument("--verbose", action="store_true", help="Show debug logging")
    return parser


def main(argv=None):

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.workers < 1 or args.service_workers < 1:
        parser.error("--workers and --service-workers must be at least 1")
    try:
        select_services(args.categories)
    except ValueError as exc:
        parser.error(str(exc))

    handler = logging.StreamHandler()
    handler.setFormatter(RedactingFormatter("%(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        handlers=[handler], force=True)
    set_rate_limit(args.rate_limit)
    SETTINGS.allowed_domains = tuple(d.lower().lstrip("@") for d in (args.allowed_domains or ()))
    _MEMO.clear()
    _stop.clear()

    credentials, crm = authenticate(args.key_file)

    print("\nFetching projects...\n")

    if args.projects:
        details = project_details(crm, args.projects)
    else:
        try:
            details = list_projects(crm)
        except Exception as exc:
            raise SystemExit("Could not list projects: " + issue_from_exception(exc).comment)
    projects = [p["id"] for p in details]

    skipped = set(SERVICES) - set(select_services(args.categories))
    started = _utcnow()

    scans = []
    interrupted = False
    executor = ThreadPoolExecutor(max_workers=args.workers)
    futures = [executor.submit(scan_project_detailed, p, credentials, args.service_workers, args.categories)
               for p in projects]
    try:
        for f in futures:
            scans.append(f.result())
    except KeyboardInterrupt:
        interrupted = True
        _stop.set()
        print("\nInterrupted. Writing a partial report from completed work...")
        for f in futures:
            f.cancel()
        scans = [f.result() for f in futures if f.done() and not f.cancelled() and f.exception() is None]
    finally:
        executor.shutdown(wait=not interrupted, cancel_futures=interrupted)

    print("\nGenerating Excel report...\n")

    final = aggregate(scans)
    report = build_report(scans, details, projects, started, _utcnow(), skipped, interrupted)
    generate_excel(final, args.output, skipped=skipped, summary=summary_rows(scans, projects), report=report)

    problems = sum(1 for s in scans for r in s.runs.values()
                   if r.outcome in (Outcome.ERROR, Outcome.PARTIAL))
    print("Audit complete" if not interrupted else "Audit interrupted (partial report)")
    print("Report:", args.output)
    if problems:
        print(f"{problems} service scan(s) failed or were incomplete; see the 'Scan Summary' sheet.")
    if interrupted:
        raise SystemExit(130)


if __name__ == "__main__":
    main()
