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

__version__ = "4.0.0"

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

    def has(self, key):
        """True once `key` has been requested (computed or failed)."""
        with self._lock:
            return key in self._entries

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
    verdict: str = ""                   # effective firewall verdict (ALLOWED, BLOCKED, ...), kept apart from status
    note: str = ""                      # supporting context for the Findings sheet (organization policy, effective
                                        # firewall verdict); never part of the technical sheet comment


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
    verdict: str = ""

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
    applies: Optional[Callable] = None       # fn(resource) -> bool; when it is False the check is not run at all


CHECKS: Dict[str, CheckDef] = {}


def register_check(*, id, name, category, subcategory, description, resource_types, severity,
                   evidence_requirements, remediation, why_it_matters="", confidence="HIGH",
                   compliance=None, mitre=(), advisory=False, applies=None):
    """Decorator that registers fn(resource) -> CheckResult as a security check."""
    def decorator(fn):
        if id in CHECKS:
            raise ValueError(f"duplicate check id {id}")
        CHECKS[id] = CheckDef(
            id=id, name=name, category=category, subcategory=subcategory,
            description=description, resource_types=tuple(resource_types), severity=severity,
            evaluate=fn, evidence_requirements=evidence_requirements, remediation=remediation,
            why_it_matters=why_it_matters, confidence=confidence,
            compliance=compliance or {}, mitre=tuple(mitre), advisory=advisory, applies=applies,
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
        if res.type in check.resource_types and (check.applies is None or check.applies(res)):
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
        why_it_matters=" ".join(x for x in (check.why_it_matters, result.context, result.note) if x),
        affected_resources=[res.id], evidence=[asdict(e) for e in result.evidence],
        recommendation=check.remediation, mitre_attack=list(check.mitre),
        confidence=result.confidence or check.confidence, project=res.project,
        comment=result.comment, finding_type=finding_type(check, result), location=res.location or "",
        resource_name=res.name, resource_type=res.type, docs_url=check.docs,
        group_key=str(res.properties.get(check.group_by, "")) if check.group_by else "",
        context=result.context,
        group_detail=str(res.properties.get("vpc_type", "")) if check.group_by else "",
        verdict=result.verdict,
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
    legacy_width: int = 0  # >0: columns after this many were appended later; audit_<key>() still returns this many


def _L(key, headers, sev, status, comment, sheet=None, title="", extra=False, legacy_width=0):
    return SheetLayout(key, tuple(headers), sev, status, comment, sheet, title, extra, legacy_width)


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
               "Severity", "Status", "Comment", "Customer Comment",
               # Phase 4 columns, appended after Customer Comment so the first 19 keep their positions
               "Autopilot", "Private Endpoint", "Authorized Networks", "Datapath", "Release Channel", "Legacy ABAC",
               "Client Certificate", "Binary Authorization", "Secrets Encryption", "Shielded Nodes",
               "Logging / Monitoring", "Security Posture", "Kubernetes-Level Controls"],
       15, 16, 17, sheet="GKE", legacy_width=19),
    _L("load_balancers", ["S.No", "Project", "Name", "Type", "IP", "Protocol", "Backend", "Region",
                          "Severity", "Status", "Comment", "Customer Comment"],
       8, 9, 10, sheet="Load Balancers"),
    _L("logging_monitoring", ["S.No", "Project", "Service", "Status", "Result", "Severity", "Comment",
                              "Customer Comment"], 5, 4, 6, sheet="Logging & Monitoring"),
    # Sections of the "Other Services" sheet
    _L("cloud_functions", ["S.No", "Project", "Name", "Region", "Severity", "Status", "Comment"],
       4, 5, 6, title="Cloud Functions"),
    _L("firewall_policies", ["S.No", "Project", "Policy", "Policy Type", "Rule", "Priority", "Action", "Sources",
                             "Protocols / Ports", "Applies To", "Effective Verdict", "Effective Detail", "Severity",
                             "Status", "Comment", "Customer Comment"], 12, 13, 14, sheet="Firewall Policies", extra=True),
    _L("cloud_sql", ["S.No", "Project", "Instance", "Region", "Database Version", "State", "Tier", "Public IP",
                     "Private IP", "SSL Mode", "Authorized Networks", "Backups", "Point-in-Time Recovery",
                     "Deletion Protection", "Encryption", "IAM Database Auth", "Severity", "Status", "Comment",
                     "Customer Comment"], 16, 17, 18, sheet="Cloud SQL", extra=True),
    _L("gke_node_pools", ["S.No", "Project", "Cluster", "Node Pool", "Location", "Version", "Image", "Service Account",
                          "OAuth Scopes", "Secure Boot", "Metadata Mode", "Auto-Upgrade", "Auto-Repair", "Severity",
                          "Status", "Comment", "Customer Comment"], 13, 14, 15, sheet="GKE Node Pools", extra=True),
    _L("org_policies", ["S.No", "Project", "Constraint", "Type", "Effective State", "Source", "Values",
                        "Constraint Default", "Severity", "Status", "Comment", "Customer Comment"],
       8, 9, 10, sheet="Org Policies", extra=True),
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
                          "Applies To", "Exposure", "Effective Verdict", "Effective Detail", "Severity", "Status",
                          "Comment", "Customer Comment"],
       16, 17, 18, sheet="Firewall Rules", extra=True),
    _L("subnets", ["S.No", "Project", "Network", "VPC Type", "Subnet", "Region", "CIDR", "Purpose",
                   "Private Google Access", "Flow Logs", "Severity", "Status", "Comment", "Customer Comment"],
       10, 11, 12, sheet="Subnets", extra=True),
    _L("disks", ["S.No", "Project", "Disk", "Zone", "Size (GB)", "Type", "State", "Attached To", "Encryption",
                 "Severity", "Status", "Comment", "Customer Comment"], 9, 10, 11, sheet="Disks", extra=True),
    _L("snapshots_images", ["S.No", "Project", "Name", "Kind", "Created", "Encryption", "Public", "Severity",
                            "Status", "Comment", "Customer Comment"], 7, 8, 9, sheet="Snapshots & Images", extra=True),
    # Phase 4: appended last so the existing Other Services sections keep their order
    _L("public_iam_sweep", ["S.No", "Project", "Resource", "Asset Type", "Role", "Principal", "Condition", "Notes",
                            "Severity", "Status", "Comment"], 8, 9, 10, title="Public IAM Sweep (Cloud Asset Inventory)",
       extra=True),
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

        part("networks", lambda: api_call(
            lambda: list(compute_v1.NetworksClient(credentials=credentials).list(project=project))))
        part("subnets", lambda: api_call(lambda: [
            (region.split("/")[-1], s)
            for region, resp in compute_v1.SubnetworksClient(credentials=credentials).aggregated_list(project=project)
            for s in resp.subnetworks]))
        part("firewalls", lambda: api_call(
            lambda: list(compute_v1.FirewallsClient(credentials=credentials).list(project=project))))
        part("routes", lambda: api_call(
            lambda: list(compute_v1.RoutesClient(credentials=credentials).list(project=project))))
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
        return api_call(lambda: [(zone, list(resp.instances)) for zone, resp in client.aggregated_list(project=project)
                                 if resp.instances])
    return _MEMO.get(("instances", id(credentials), project), load)


def _vm_summary(zone, inst):
    """What firewall matching needs to know about a VM."""
    return {"name": inst.name, "zone": zone.split("/")[-1], "status": inst.status,
            "state": vm_state_class(inst.status),
            "network_refs": {_net_ref(nic.network) for nic in inst.network_interfaces},
            "nics": [{"name": nic.name or f"nic{n}", "network_ref": _net_ref(nic.network),
                      "external": any(ac.nat_i_p for ac in nic.access_configs)}
                     for n, nic in enumerate(inst.network_interfaces)],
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
    eff = _effective_firewalls(project, credentials) if vms is not None and any(
        is_internet_ingress_allow(r) for r in rules) else None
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
            if eff is not None and is_internet_ingress_allow(rule):
                attach_rule_verdict(res, eff, rule, vms)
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
                if public_ips and vm["state"] == "running" and res.properties["internet_rules"]:
                    attach_vm_verdict(res, _effective_firewalls(project, credentials), vm,
                                      res.properties["internet_rules"])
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
    out = Collection()
    for b in _buckets(project, credentials):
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
    tail = (" This describes rule configuration; the effective firewall verdict (priority, deny rules and firewall "
            "policies) is reported separately. Reachability is not verified.")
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


_FIREWALL_NOTE = ("The result describes rule configuration and VM applicability. For running VMs with an external "
                  "IP, an effective verdict (rule priority, deny rules and hierarchical, system and network firewall "
                  "policies, as returned by instances.getEffectiveFirewalls) is reported next to it without changing "
                  "this result. Reachability is not verified.")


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


_REACHABILITY_NOTE = ("This describes rule configuration; the effective verdict, which takes rule priority, deny rules "
                      "and firewall policies into account, is reported separately. Reachability is not verified.")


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
# 8b. PHASE 4, INTEGRATION 1: Organization Policy, Cloud Asset Inventory, effective firewalls, Cloud SQL, GKE
# ======================================================================

def _buckets(project, credentials):
    """Buckets of the project, read once per scan (shared by the storage service and the Organization Policy triggers)."""
    def load():
        client = storage.Client(project=project, credentials=credentials)
        return api_call(lambda: list(client.list_buckets()))
    return _MEMO.get(("buckets", id(credentials), project), load)


# ---------------------------------------------------------------------------
# Effective Organization Policy
# ---------------------------------------------------------------------------
# projects/{project}/policies/{constraint}:getEffectivePolicy returns the policy after merging the hierarchy and
# evaluating conditions, so it carries no etag and no condition. It does not say which ancestor set a rule. The scanner
# may only see the project's effective result: it never names the originating policy, only whether the project itself
# carries a policy for the constraint (projects.policies.list).

ORG_CONSTRAINTS = (
    ("iam.disableServiceAccountKeyCreation", "boolean", "Disable service account key creation"),
    ("iam.allowedPolicyMemberDomains", "list", "Domain restricted sharing"),
    ("compute.requireOsLogin", "boolean", "Require OS Login"),
    ("compute.vmExternalIpAccess", "list", "Define allowed external IPs for VM instances"),
    ("storage.publicAccessPrevention", "boolean", "Enforce public access prevention"),
    ("compute.skipDefaultNetworkCreation", "boolean", "Skip default network creation"),
    ("iam.automaticIamGrantsForDefaultServiceAccounts", "boolean", "Disable automatic IAM grants for default service accounts"),
    ("sql.restrictPublicIp", "boolean", "Restrict public IP access on Cloud SQL instances"),
    ("compute.requireShieldedVm", "boolean", "Shielded VM"),
    ("compute.disableSerialPortAccess", "boolean", "Disable VM serial port access"),
    ("gcp.resourceLocations", "list", "Google Cloud Platform - Resource Location Restriction"),
)

# Which finding gets an explanatory note from which constraint (context only: nothing is suppressed).
ORG_CONTEXT = {
    "GCP-IAM-011": "iam.disableServiceAccountKeyCreation", "GCP-IAM-012": "iam.disableServiceAccountKeyCreation",
    "GCP-IAM-008": "iam.allowedPolicyMemberDomains", "GCP-STORAGE-008": "iam.allowedPolicyMemberDomains",
    "GCP-IAM-010": "iam.automaticIamGrantsForDefaultServiceAccounts",
    "GCP-COMPUTE-001": "compute.vmExternalIpAccess", "GCP-COMPUTE-004": "compute.requireShieldedVm",
    "GCP-COMPUTE-005": "compute.requireOsLogin", "GCP-COMPUTE-007": "compute.disableSerialPortAccess",
    "GCP-STORAGE-001": "storage.publicAccessPrevention", "GCP-STORAGE-002": "storage.publicAccessPrevention",
    "GCP-STORAGE-003": "storage.publicAccessPrevention", "GCP-NET-008": "compute.skipDefaultNetworkCreation",
    "GCP-SQL-001": "sql.restrictPublicIp", "GCP-SQL-002": "sql.restrictPublicIp",
}


class OrgState:
    ENFORCED = "ENFORCED"
    NOT_ENFORCED = "NOT_ENFORCED"
    ALLOW_ALL = "ALLOW_ALL"
    DENY_ALL = "DENY_ALL"
    RESTRICTED = "RESTRICTED"            # a list constraint with allowed or denied values
    UNSET = "UNSET"                      # no policy anywhere: the constraint default applies
    CONDITIONAL = "CONDITIONAL"          # rules still carry conditions, so no single answer is claimed
    RESET = "RESET"
    DENIED = "DENIED"                    # permission denied
    API_DISABLED = "API_DISABLED"
    UNSUPPORTED = "UNSUPPORTED"          # the constraint is not in the project's constraint list
    UNKNOWN = "UNKNOWN"                  # could not tell unset from unsupported, or another failure
    ASSESSED = (ENFORCED, NOT_ENFORCED, ALLOW_ALL, DENY_ALL, RESTRICTED, UNSET, CONDITIONAL, RESET)


def parse_effective_policy(kind, policy):
    """(state, values) from a GoogleCloudOrgpolicyV2Policy dict. Enforcement is claimed only for an enforcing rule.

    Proto3 JSON omits false booleans, so a boolean rule without `enforce` means not enforced. A dry-run spec is audit
    only and is ignored."""
    spec = (policy or {}).get("spec") or {}
    rules = spec.get("rules") or []
    if spec.get("reset"):
        return OrgState.RESET, []
    if not rules:
        return OrgState.UNSET, []
    if any(r.get("condition") for r in rules):
        return OrgState.CONDITIONAL, []
    if kind == "boolean":
        return (OrgState.ENFORCED if any(r.get("enforce") is True for r in rules) else OrgState.NOT_ENFORCED), []
    if any(r.get("denyAll") for r in rules):
        return OrgState.DENY_ALL, []
    if any(r.get("allowAll") for r in rules):
        return OrgState.ALLOW_ALL, []
    values = []
    for r in rules:
        v = r.get("values") or {}
        values += [f"allow:{x}" for x in v.get("allowedValues") or []] + \
                  [f"deny:{x}" for x in v.get("deniedValues") or []]
    return (OrgState.RESTRICTED, values) if values else (OrgState.UNSET, [])


def _org_states(project, credentials):
    """{"constraints": {name: info}, "api_disabled": exception or None}, read once per project. Never raises."""
    def load():
        org = build("orgpolicy", "v2", credentials=credentials)
        policies = org.projects().policies()
        known, constraints_issue = {}, None
        try:
            listing = org.projects().constraints()
            for c in paged_execute(listing, listing.list(parent=f"projects/{project}"), "constraints"):
                known[c.get("name", "").split("/")[-1]] = {"default": c.get("constraintDefault"),
                                                           "boolean": "booleanConstraint" in c}
        except Exception as exc:
            constraints_issue = issue_from_exception(exc, "constraints")
        local = None
        try:
            local = {p.get("name", "").split("/")[-1]
                     for p in paged_execute(policies, policies.list(parent=f"projects/{project}"), "policies")}
        except Exception as exc:
            log.debug("organization policy list unavailable for %s: %s", project, describe_error(exc))
        out, disabled = {}, None
        for constraint, kind, _label in ORG_CONSTRAINTS:
            default = (known.get(constraint) or {}).get("default")
            info = {"kind": kind, "state": OrgState.UNKNOWN, "values": [], "source": "Not determined", "issue": None,
                    "default": default or "", "default_enforced": kind == "boolean" and default == "DENY"}
            if disabled is not None:
                info.update(state=OrgState.API_DISABLED, issue=issue_from_exception(disabled, constraint))
                out[constraint] = info
                continue
            try:
                policy = api_call(policies.getEffectivePolicy(name=f"projects/{project}/policies/{constraint}").execute)
                info["state"], info["values"] = parse_effective_policy(kind, policy)
            except Exception as exc:
                issue = issue_from_exception(exc, constraint)
                info["issue"] = issue
                if issue.kind == ErrorKind.API_DISABLED:
                    disabled = exc
                    info["state"] = OrgState.API_DISABLED
                elif issue.kind in (ErrorKind.PERMISSION_DENIED, ErrorKind.AUTH):
                    info["state"] = OrgState.DENIED
                elif constraints_issue is None and constraint not in known:
                    info["state"], info["issue"] = OrgState.UNSUPPORTED, None
                elif issue.kind == ErrorKind.NOT_FOUND and constraints_issue is None:
                    info["state"], info["issue"] = OrgState.UNSET, None
                else:
                    info["state"] = OrgState.UNKNOWN
            if info["state"] in OrgState.ASSESSED:
                if local is None:
                    info["source"] = "Not determined"
                elif constraint in local:
                    info["source"] = "Set on this project"
                elif info["state"] == OrgState.UNSET:
                    info["source"] = "Not set (constraint default)"
                else:
                    info["source"] = "Inherited (the originating policy is not identified)"
            out[constraint] = info
        return {"constraints": out, "api_disabled": disabled}
    return _MEMO.get(("org", id(credentials), project), load)


def org_note(constraint, info):
    """One sentence about a constraint for a related finding, or '' when the state could not be established."""
    state, base = info["state"], f"Organization policy {constraint}"
    if state == OrgState.ENFORCED:
        return (f"{base} is enforced in the effective policy of this project. It governs new or changed resources "
                f"and does not show that this resource complies.")
    if state in (OrgState.NOT_ENFORCED, OrgState.UNSET):
        return f"{base} is not enforced in the effective policy of this project."
    if state == OrgState.ALLOW_ALL:
        return f"{base} allows all values in the effective policy of this project."
    if state == OrgState.DENY_ALL:
        return f"{base} denies all values in the effective policy of this project."
    if state == OrgState.RESTRICTED:
        return f"{base} restricts values in the effective policy of this project ({len(info['values'])} listed)."
    return ""


def _apply_org_context(results, project, credentials):
    """Attach organization policy notes to findings, only when the Organization Policies service is part of the scan.
    A note never changes a status, severity or technical comment."""
    if not _MEMO.has(("org_enabled", id(credentials), project)):
        return
    try:
        states = _org_states(project, credentials)["constraints"]
    except Exception:
        return
    for check, result in results:
        constraint = ORG_CONTEXT.get(check.id)
        if constraint and result.status in (Status.FAIL, Status.WARNING):
            note = org_note(constraint, states[constraint])
            if note:
                result.note = (result.note + " " if result.note else "") + note


def _org_triggers(project, credentials):
    """{constraint: (relevant exposure observed?, what was seen)}. None means the evidence could not be read."""
    out = {}

    def guard(constraint, fn):
        try:
            out[constraint] = fn()
        except Exception:
            out[constraint] = (None, "the related evidence could not be read")

    def keys():
        inv = _sa_inventory(project, credentials)
        if any(e["keys"] is None for e in inv):
            return None, "service account keys could not be read"
        n = sum(1 for e in inv for k in e["keys"] if k.get("keyType") == "USER_MANAGED")
        return n > 0, f"{n} user-managed service account key(s)"

    def external_ip():
        vms, _issue = _vm_summaries(project, credentials)
        if vms is None:
            return None, "the VM inventory could not be read"
        n = sum(1 for v in vms if v["external"])
        return n > 0, f"{n} VM(s) with an external IP"

    def buckets():
        n = sum(1 for b in _buckets(project, credentials) if b.iam_configuration.public_access_prevention != "enforced")
        return n > 0, f"{n} bucket(s) without bucket-level public access prevention"

    def domains():
        policy, _roles = _iam_analysis(project, credentials)
        members = {m for b in policy.get("bindings", []) for m in b.get("members", [])}
        n = sum(1 for m in members if classify_principal(m, project).code in ("public", "external"))
        return n > 0, f"{n} public or external principal(s) in the project IAM policy"

    def os_login():
        project_md, _issue = _project_flags(project, credentials)
        total = off = 0
        for _zone, group in _instances(project, credentials):
            for inst in group:
                probe = CloudResource(id="", type="compute_instance", name=inst.name, project=project,
                                      properties={"md": metadata_flags(inst.metadata), "project_md": project_md})
                flag = effective_flag(probe, "enable-oslogin")
                if flag is None:
                    return None, "the OS Login state of some VMs could not be established"
                total += 1
                off += 0 if flag else 1
        return off > 0, f"{off} of {total} VM(s) without OS Login"

    def sql_public():
        instances, _issue = _sql_instances(project, credentials)
        if instances is None:
            return None, "Cloud SQL instances could not be read"
        n = sum(1 for i in instances if i["public_ip"])
        return n > 0, f"{n} Cloud SQL instance(s) with a public IPv4 address"

    guard("iam.disableServiceAccountKeyCreation", keys)
    guard("compute.vmExternalIpAccess", external_ip)
    guard("storage.publicAccessPrevention", buckets)
    guard("iam.allowedPolicyMemberDomains", domains)
    guard("compute.requireOsLogin", os_login)
    guard("sql.restrictPublicIp", sql_public)
    return out


def collect_org_policies(project, credentials):
    """One row per constraint: the effective state, whether the project carries its own policy, and the values."""
    states = _org_states(project, credentials)
    if states["api_disabled"] is not None:
        raise states["api_disabled"]
    triggers = _org_triggers(project, credentials)
    out = Collection()
    for constraint, kind, label in ORG_CONSTRAINTS:
        info = states["constraints"][constraint]
        seen, text = triggers.get(constraint, (None, ""))
        res = _resource(project, "org_policy", constraint, "orgpolicy.projects.policies.getEffectivePolicy",
                        label=label, kind=kind, state=info["state"], origin=info["source"], values=info["values"],
                        default=info["default"], default_enforced=info["default_enforced"], trigger=seen,
                        trigger_text=text)
        if info["state"] in (OrgState.DENIED, OrgState.UNKNOWN) and info["issue"]:
            res.errors["state"] = info["issue"]
        out.resources.append(res)
    return out


def _org_hardening(res, why):
    p = res.properties
    issue = res.errors.get("state")
    if issue:
        return CheckResult(issue.status, issue.comment)
    state = p["state"]
    if state in (OrgState.UNSUPPORTED, OrgState.UNKNOWN):
        return CheckResult(Status.UNKNOWN, f"The effective policy of this constraint could not be established ({state})")
    if state == OrgState.ENFORCED or (state == OrgState.UNSET and p.get("default_enforced")):
        return CheckResult(Status.PASS)
    if p["kind"] == "list" and state in (OrgState.RESTRICTED, OrgState.DENY_ALL):
        return CheckResult(Status.PASS)          # the list constraint limits values (which values is not judged)
    if state in (OrgState.CONDITIONAL, OrgState.RESET):
        return CheckResult(Status.UNKNOWN, f"The effective state is {state}; enforcement cannot be stated")
    if p["trigger"] is None:
        return CheckResult(Status.UNKNOWN, f"Not enforced, but whether it is relevant could not be established "
                                           f"({p['trigger_text']})")
    if not p["trigger"]:
        return CheckResult(Status.NOT_APPLICABLE, f"Not enforced, but no related exposure was observed "
                                                  f"({p['trigger_text']})")
    return CheckResult(Status.WARNING, f"{why} The constraint is {state.lower().replace('_', ' ')} in the effective "
                                       f"policy of this project; observed: {p['trigger_text']}.",
                       evidence_for(res, "state", "origin", "values", "trigger_text"), severity=Severity.LOW,
                       confidence="HIGH", kind=FindingType.HARDENING)


def _org_check(cid, constraint, name, why_it_matters, remediation, why, subcategory):
    @register_check(
        id=cid, name=name, category="Organization Policy", subcategory=subcategory, resource_types=("org_policy",),
        severity=Severity.LOW, applies=lambda res, c=constraint: res.name == c,
        description=f"The effective organization policy {constraint} is not enforced while the project shows the "
                    "exposure this control is meant to prevent. Only the project's effective policy is read: folder and "
                    "organization policies are not, and an enforced policy governs new or changed resources, so it does "
                    "not prove that existing resources comply. This is a hardening recommendation, never a failure.",
        why_it_matters=why_it_matters,
        evidence_requirements="Effective policy from orgpolicy projects.policies.getEffectivePolicy, plus the related "
                              "resource inventory.",
        remediation=remediation)
    def check(res):
        return _org_hardening(res, why)
    return check


check_org_sa_keys = _org_check(
    "GCP-ORG-001", "iam.disableServiceAccountKeyCreation", "Service account key creation is not restricted by organization policy",
    "User-managed keys are long-lived credentials; the policy prevents new ones from being created.",
    "Enforce iam.disableServiceAccountKeyCreation where keyless authentication is possible, with exceptions where required.",
    "The project has user-managed service account keys and nothing prevents creating more.", "Credentials")
check_org_external_ip = _org_check(
    "GCP-ORG-002", "compute.vmExternalIpAccess", "VM external IP access is not restricted by organization policy",
    "Without the policy any VM in the project can be given an external IP address.",
    "Use compute.vmExternalIpAccess to allow external IPs only for named VMs.",
    "VMs with external IPs exist and any VM may be given one.", "Network Exposure")
check_org_pap = _org_check(
    "GCP-ORG-003", "storage.publicAccessPrevention", "Public access prevention is not enforced by organization policy",
    "Buckets without prevention can be made public by anyone who can edit their IAM policy.",
    "Enforce storage.publicAccessPrevention, or enforce public access prevention on each bucket.",
    "Buckets exist without bucket-level public access prevention.", "Public Access")
check_org_domains = _org_check(
    "GCP-ORG-004", "iam.allowedPolicyMemberDomains", "Domain restricted sharing is not set by organization policy",
    "Without domain restricted sharing, IAM policies can name identities from any domain, or the public.",
    "Set iam.allowedPolicyMemberDomains to your Cloud Identity or Workspace customer IDs.",
    "Public or external principals appear in the project IAM policy.", "Identity")
check_org_os_login = _org_check(
    "GCP-ORG-005", "compute.requireOsLogin", "OS Login is not required by organization policy",
    "The policy makes OS Login the default for new VMs and projects, keeping SSH access under IAM.",
    "Enforce compute.requireOsLogin and enable OS Login on existing VMs.",
    "VMs exist without OS Login.", "SSH Access")
check_org_sql_public = _org_check(
    "GCP-ORG-006", "sql.restrictPublicIp", "Public IP on Cloud SQL is not restricted by organization policy",
    "Without the policy any Cloud SQL instance in the project can be given a public IPv4 address.",
    "Enforce sql.restrictPublicIp and use private IP with the Cloud SQL Auth Proxy.",
    "Cloud SQL instances with a public IPv4 address exist.", "Network Exposure")


ORG_CONTEXT_ONLY = "Reported for context only: no finding is generated for this constraint"


def render_org_policy(i, r, sev, st, cm):
    p = r.properties
    if cm == INVENTORY_COMMENT:
        sev, st, cm = Severity.INFORMATIONAL, Status.NOT_APPLICABLE, ORG_CONTEXT_ONLY
    return [i, r.project, r.name, p["kind"], p["state"], p["origin"], ", ".join(p["values"]) or "-",
            p["default"] or "-", sev, st, cm, ""]


# ---------------------------------------------------------------------------
# Effective firewall evaluation
# ---------------------------------------------------------------------------
# instances.getEffectiveFirewalls (one call per network interface; networkInterface is required) returns the VPC firewall
# rules in `firewalls` and the firewall policies in `firewallPolicys`, each with a `type`. Google's current reference
# lists HIERARCHY, NETWORK, NETWORK_REGIONAL, SYSTEM_GLOBAL and SYSTEM_REGIONAL; it is the only read-only method that
# returns system policies, so the evaluation is only as complete as that response and every verdict says "per the
# policies the API returned". A policy type with no documented place in the evaluation order makes affected traffic
# UNCERTAIN, never ALLOWED or BLOCKED.
#
# Documented order (Google, "Evaluation order for firewall policies and rules"):
#   AFTER_CLASSIC_FIREWALL (default): hierarchical, regional system, VPC rules, global network, regional network
#   BEFORE_CLASSIC_FIREWALL:          hierarchical, regional system, global network, regional network, VPC rules
# then the implied ingress deny for a VM interface. This is configuration analysis, never a reachability test.

class Verdict:
    ALLOWED = "ALLOWED"
    BLOCKED = "BLOCKED"
    UNCERTAIN = "UNCERTAIN"
    NOT_EVALUATED = "NOT_EVALUATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


ALL_PROTOCOLS = ("tcp", "udp", "icmp", "sctp", "esp", "ah", "ipip")
BROAD_PREFIX = {4: 8, 6: 16}        # a public source range at least this wide counts as part of "the internet"
POLICY_TIERS = ("HIERARCHY", "SYSTEM_REGIONAL", "NETWORK", "NETWORK_REGIONAL")
_SRC_UNEVALUABLE = ("srcSecureTags", "srcAddressGroups", "srcFqdns", "srcRegionCodes", "srcThreatIntelligences",
                    "srcNetworks")
_DEST_UNEVALUABLE = ("destIpRanges", "destAddressGroups", "destFqdns", "destRegionCodes", "destThreatIntelligences")
EFFECTIVE_CHECKS = frozenset({"GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016",
                              "GCP-NET-017", "GCP-COMPUTE-001"})
EFFECTIVE_NOTE = ("Effective verdicts are evaluated from the rules and policies returned by "
                  "instances.getEffectiveFirewalls for running VMs with an external IP. They describe configuration, "
                  "not tested reachability.")


def firewall_tiers(order):
    """Evaluation tiers ('VPC' = VPC firewall rules) for a network's enforcement order; None if not recognised."""
    if order in (None, "", "AFTER_CLASSIC_FIREWALL"):
        return ["HIERARCHY", "SYSTEM_REGIONAL", "VPC", "NETWORK", "NETWORK_REGIONAL"]
    if order == "BEFORE_CLASSIC_FIREWALL":
        return ["HIERARCHY", "SYSTEM_REGIONAL", "NETWORK", "NETWORK_REGIONAL", "VPC"]
    return None


# ---- traffic sets: {protocol: [(low, high), ...]}; protocols without ports use (0, 0) ----

def _merge(ranges):
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def traffic_all():
    return {p: ([(0, 65535)] if p in ("tcp", "udp") else [(0, 0)]) for p in ALL_PROTOCOLS}


def traffic_from_entries(entries):
    """Traffic set for protocol/port entries ({'protocol', 'ports'} dicts). No ports means every port."""
    out = {}
    for e in entries:
        proto = str(e.get("protocol") or "").lower()
        proto = _PROTOCOL_NUMBERS.get(proto, proto)
        for p in (ALL_PROTOCOLS if proto in ("all", "") else (proto,)):
            ranges = (_port_ranges(e.get("ports") or []) or [(0, 65535)]) if p in ("tcp", "udp") else [(0, 0)]
            out[p] = _merge(out.get(p, []) + ranges)
    return out


def t_and(a, b):
    out = {}
    for proto, ra in a.items():
        hits = [(max(l1, l2), min(h1, h2)) for l1, h1 in ra for l2, h2 in b.get(proto, [])
                if max(l1, l2) <= min(h1, h2)]
        if hits:
            out[proto] = _merge(hits)
    return out


def t_or(a, b):
    out = {p: list(r) for p, r in a.items()}
    for proto, rb in b.items():
        out[proto] = _merge(out.get(proto, []) + list(rb))
    return out


def t_sub(a, b):
    out = {}
    for proto, ra in a.items():
        cur = list(ra)
        for lo2, hi2 in b.get(proto, []):
            nxt = []
            for lo, hi in cur:
                if hi2 < lo or lo2 > hi:
                    nxt.append((lo, hi))
                    continue
                if lo < lo2:
                    nxt.append((lo, lo2 - 1))
                if hi > hi2:
                    nxt.append((hi2 + 1, hi))
            cur = nxt
        if cur:
            out[proto] = _merge(cur)
    return out


def traffic_entries(traffic):
    """Traffic set back to protocol/port entries (for display and exposure classification)."""
    if traffic == traffic_all():
        return [{"protocol": "all", "ports": []}]
    out = []
    for proto, ranges in sorted(traffic.items()):
        ports = [] if proto not in ("tcp", "udp") or ranges == [(0, 65535)] else \
            [f"{lo}-{hi}" if lo != hi else str(lo) for lo, hi in ranges]
        out.append({"protocol": proto, "ports": ports})
    return out


def _ranges_cover(ranges, family):
    """full | partial | none | unknown: how much of the whole-internet source of an address family these ranges cover.
    Narrow public ranges (an office address) are not the internet and count as none."""
    import ipaddress
    if ("0.0.0.0/0" if family == 4 else "::/0") in ranges:
        return "full"
    partial = False
    for text in ranges:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return "unknown"
        if net.version != family or net.is_private or net.is_link_local or net.is_loopback:
            continue
        if net.prefixlen <= BROAD_PREFIX[family]:
            partial = True
    return "partial" if partial else "none"


def _rule_cover(rule, family):
    """full | partial | none | unknown: does the rule's source match the whole internet for this address family?"""
    if rule["unevaluable"]:
        return "unknown"
    nt, ranges = rule.get("network_type"), rule["ranges"]
    if nt in ("NON_INTERNET", "INTRA_VPC", "VPC_NETWORKS"):
        return "none" if not ranges else "unknown"
    if nt == "INTERNET":
        return "full" if not ranges else "unknown"
    if not ranges:
        return "none" if rule.get("internal_only") else "unknown"
    return _ranges_cover(ranges, family)


def _vpc_rules(response, nic):
    out = []
    for r in response.get("firewalls") or []:
        if r.get("disabled") or (r.get("direction") or "INGRESS") != "INGRESS":
            continue
        net_project, net = _net_ref(r.get("network"))
        props = {"network": net, "network_project": net_project, "target_tags": r.get("targetTags") or [],
                 "target_service_accounts": r.get("targetServiceAccounts") or []}
        if not rule_applies_to_vm(props, nic):
            continue

        def entries(items):
            return [{"protocol": str(a.get("IPProtocol") or "").lower(), "ports": a.get("ports") or []} for a in items or []]

        allowed, denied = entries(r.get("allowed")), entries(r.get("denied"))
        out.append({"tier": "VPC", "name": r.get("name") or "(unnamed)", "priority": int(r.get("priority", 1000)),
                    "action": "allow" if allowed else "deny", "traffic": traffic_from_entries(allowed or denied),
                    "ranges": r.get("sourceRanges") or [], "network_type": None, "unevaluable": False,
                    "internal_only": bool(r.get("sourceTags") or r.get("sourceServiceAccounts")), "policy": ""})
    return out


def _policy_rule_targets_nic(rule, nic):
    accounts = rule.get("targetServiceAccounts") or []
    if accounts and not set(accounts) & set(nic["sa_emails"]):
        return False
    networks = rule.get("targetResources") or []
    if networks:
        return any(_net_ref(n)[1] == nic["network_ref"][1] for n in networks)
    return True        # secure-tag targets are resolved by the API, which returns only rules that target this VM


def _policy_rules(policy, tier, nic):
    out = []
    for r in policy.get("rules") or []:
        if r.get("disabled") or (r.get("direction") or "INGRESS") != "INGRESS":
            continue
        if r.get("kind") == "compute#packetMirroringRule" or not _policy_rule_targets_nic(r, nic):
            continue
        match = r.get("match") or {}
        entries = [{"protocol": str(c.get("ipProtocol") or "").lower(), "ports": c.get("ports") or []}
                   for c in match.get("layer4Configs") or []]
        network_type = match.get("srcNetworkType")
        context = match.get("srcNetworkContext")
        if network_type in (None, "", "UNSPECIFIED"):
            network_type = None if context in (None, "", "UNSPECIFIED") else context
        unevaluable = (any(match.get(k) for k in _SRC_UNEVALUABLE + _DEST_UNEVALUABLE)
                       or (context not in (None, "", "UNSPECIFIED") and context != network_type))
        out.append({"tier": tier, "name": r.get("ruleName") or f"priority {r.get('priority')}",
                    "priority": int(r.get("priority", 0)), "action": str(r.get("action") or "").lower(),
                    "traffic": traffic_from_entries(entries) if entries else traffic_all(),
                    "ranges": match.get("srcIpRanges") or [], "network_type": network_type,
                    "unevaluable": unevaluable, "internal_only": False,
                    "policy": policy.get("shortName") or policy.get("displayName") or policy.get("name") or ""})
    return out


class _Walk:
    """Traffic state while walking the tiers for one address family."""

    def __init__(self):
        self.remaining = traffic_all()
        self.allowed, self.blocked, self.uncertain = {}, {}, {}
        self.taint_block, self.taint_allow = {}, {}      # earlier rules that might have blocked / allowed this traffic
        self.decisions, self.notes = [], []

    def clone(self):
        c = _Walk()
        for name in ("remaining", "allowed", "blocked", "uncertain", "taint_block", "taint_allow"):
            setattr(c, name, {p: list(r) for p, r in getattr(self, name).items()})
        c.decisions, c.notes = list(self.decisions), list(self.notes)
        return c


def _walk_rules(rules, state, family):
    """Apply rules (already in evaluation order) to the traffic that is still undecided."""
    for rule in rules:
        hit = t_and(rule["traffic"], state.remaining)
        cover = _rule_cover(rule, family)
        if not hit or cover == "none":
            continue
        label = f"{rule['tier']} {rule['policy'] + ' ' if rule['policy'] else ''}rule {rule['name']} (priority {rule['priority']})"
        action = rule["action"]
        if cover in ("partial", "unknown"):
            if cover == "unknown":
                state.notes.append(f"{label} could not be matched against an internet source")
            # A rule that matches only part of the internet (or cannot be matched) decides nothing for the whole
            # internet, but whatever a later rule decides about the same traffic is then uncertain.
            if action == "allow":
                state.taint_allow = t_or(state.taint_allow, hit)
            elif action == "deny":
                state.taint_block = t_or(state.taint_block, hit)
            elif action != "goto_next":
                state.taint_block = t_or(state.taint_block, hit)
                state.taint_allow = t_or(state.taint_allow, hit)
            continue
        if action == "goto_next":
            continue
        if action == "allow":
            state.allowed = t_or(state.allowed, t_sub(hit, state.taint_block))
            state.uncertain = t_or(state.uncertain, t_and(hit, state.taint_block))
            state.decisions.append(("allow", label, hit))
        elif action == "deny":
            state.blocked = t_or(state.blocked, t_sub(hit, state.taint_allow))
            state.uncertain = t_or(state.uncertain, t_and(hit, state.taint_allow))
            state.decisions.append(("deny", label, hit))
        else:                                    # apply_security_profile_group or an unknown action
            state.uncertain = t_or(state.uncertain, hit)
            state.notes.append(f"{label} hands the traffic to a security profile whose decision is not read")
            state.decisions.append(("profile", label, hit))
        state.remaining = t_sub(state.remaining, hit)


def _walk_tier(tier, rules, policies, state, family):
    if tier == "VPC":
        _walk_rules(sorted(rules, key=lambda r: (r["priority"], 0 if r["action"] == "deny" else 1)), state, family)
        return
    if len(policies) <= 1:
        for _prio, p in policies:
            _walk_rules(sorted(p, key=lambda r: r["priority"]), state, family)
        return
    prios = [prio for prio, _p in policies]
    if tier in ("SYSTEM_REGIONAL", "NETWORK_REGIONAL") and None not in prios and len(set(prios)) == len(prios):
        for _prio, p in sorted(policies, key=lambda x: x[0]):          # association priority: lower first
            _walk_rules(sorted(p, key=lambda r: r["priority"]), state, family)
        return
    # More than one policy in this tier and no established order between them (for hierarchical policies the response
    # does not say which is the organization and which a folder). Traffic one policy decides while the others pass it
    # on is decided either way; traffic they decide differently is uncertain.
    results = []
    for _prio, p in policies:
        s = state.clone()
        _walk_rules(sorted(p, key=lambda r: r["priority"]), s, family)
        results.append(s)
    new_allow, new_deny, new_unsure = {}, {}, {}
    for s in results:
        new_allow = t_or(new_allow, t_sub(s.allowed, state.allowed))
        new_deny = t_or(new_deny, t_sub(s.blocked, state.blocked))
        new_unsure = t_or(new_unsure, t_sub(s.uncertain, state.uncertain))
    only_allow = t_sub(new_allow, t_or(new_deny, new_unsure))
    only_deny = t_sub(new_deny, t_or(new_allow, new_unsure))
    everything = t_or(t_or(new_allow, new_deny), new_unsure)
    state.allowed, state.blocked = t_or(state.allowed, only_allow), t_or(state.blocked, only_deny)
    state.uncertain = t_or(state.uncertain, t_sub(everything, t_or(only_allow, only_deny)))
    state.remaining = t_sub(state.remaining, everything)
    for s in results:
        state.taint_block = t_or(state.taint_block, s.taint_block)
        state.taint_allow = t_or(state.taint_allow, s.taint_allow)
        state.decisions += [d for d in s.decisions if d not in state.decisions]
        state.notes += [n for n in s.notes if n not in state.notes]
    if t_sub(everything, t_or(only_allow, only_deny)):
        state.notes.append(f"{len(policies)} {tier} policies have no established order between them")


def evaluate_effective_ingress(response, order, nic, family):
    """Walk one interface's effective firewall response for the whole-internet source of an address family (4 or 6).

    Returns None when the network's enforcement order is not recognised, else a _Walk holding the traffic that is
    allowed, blocked or uncertain, the deciding rules and notes."""
    tiers = firewall_tiers(order)
    if tiers is None:
        return None
    state = _Walk()
    by_tier, unplaced = {t: [] for t in POLICY_TIERS}, []
    for policy in response.get("firewallPolicys") or []:
        kind = policy.get("type")
        rules = _policy_rules(policy, kind or "UNSPECIFIED", nic)
        if kind in by_tier:
            prio = policy.get("priority")
            by_tier[kind].append((prio if isinstance(prio, int) else None, rules))
        else:
            unplaced += rules
    for rule in unplaced:             # no documented position: whatever it could match is uncertain
        if rule["action"] == "goto_next":
            continue
        hit = t_and(rule["traffic"], state.remaining)
        if hit and _rule_cover(rule, family) != "none":
            state.taint_block, state.taint_allow = t_or(state.taint_block, hit), t_or(state.taint_allow, hit)
            state.notes.append(f"policy type {rule['tier']} has no documented place in the evaluation order")
    vpc = _vpc_rules(response, nic)
    for tier in tiers:
        _walk_tier(tier, vpc if tier == "VPC" else [], by_tier.get(tier, []), state, family)
    rest = state.remaining                                   # implied ingress deny for a VM interface
    state.blocked = t_or(state.blocked, t_sub(rest, state.taint_allow))
    state.uncertain = t_or(state.uncertain, t_and(rest, state.taint_allow))
    state.decisions.append(("deny", "the implied ingress deny", rest))
    state.remaining = {}
    return state


def _deciders(decisions, kinds, traffic, limit=3):
    seen = []
    for kind, label, hit in decisions:
        if kind in kinds and t_and(hit, traffic) and label not in seen:
            seen.append(label)
    return ", ".join(seen[:limit]) + (f" (+{len(seen) - limit} more)" if len(seen) > limit else "")


def nic_verdict(response, order, nic, traffic, families, expect=()):
    """(verdict, detail) for internet traffic opened by a configured rule, on one interface.

    `expect`: names of configured VPC rules that should be in the response. A missing one means the response and the
    configuration disagree, so the verdict is UNCERTAIN rather than a decision based on an incomplete picture."""
    returned = {r.get("name") for r in response.get("firewalls") or []}
    missing = [n for n in expect if n not in returned]
    verdicts, details = [], []
    for family in families:
        walk = evaluate_effective_ingress(response, order, nic, family)
        if walk is None:
            return Verdict.NOT_EVALUATED, f"the network firewall policy enforcement order {order!r} is not recognised"
        label = f"IPv{family}"
        notes = "; ".join(dict.fromkeys(walk.notes))
        if t_and(traffic, walk.allowed):
            verdicts.append(Verdict.ALLOWED)
            details.append(f"{label}: allowed by {_deciders(walk.decisions, ('allow',), traffic)}")
        elif t_and(traffic, walk.uncertain):
            verdicts.append(Verdict.UNCERTAIN)
            details.append(f"{label}: uncertain" + (f" ({notes})" if notes else ""))
        else:
            verdicts.append(Verdict.BLOCKED)
            details.append(f"{label}: blocked by {_deciders(walk.decisions, ('deny',), traffic)}")
    if missing and Verdict.ALLOWED not in verdicts:
        return Verdict.UNCERTAIN, (f"the effective response does not include configured rule(s) {', '.join(missing)}; "
                                   + "; ".join(details))
    for v in (Verdict.ALLOWED, Verdict.UNCERTAIN):
        if v in verdicts:
            return v, "; ".join(details)
    return (Verdict.BLOCKED if verdicts else Verdict.NOT_APPLICABLE), "; ".join(details)


def aggregate_verdicts(verdicts):
    for v in (Verdict.ALLOWED, Verdict.UNCERTAIN, Verdict.NOT_EVALUATED, Verdict.BLOCKED):
        if v in verdicts:
            return v
    return Verdict.NOT_APPLICABLE


def _effective_firewalls(project, credentials):
    """Effective firewall responses for every external-IP interface of a running VM, plus each network's enforcement
    order. Read once per project. Never raises: a failed read is recorded per interface."""
    def load():
        out = {"evals": {}, "orders": {}, "orders_issue": None, "vm_issue": None, "vms": None}
        vms, vm_issue = _vm_summaries(project, credentials)
        out["vms"], out["vm_issue"] = vms, vm_issue
        inv = _net_inventory(project, credentials)
        if inv["networks"] is None:
            out["orders_issue"] = inv["errors"].get("networks")
        else:
            out["orders"] = {n.name: (n.network_firewall_policy_enforcement_order or "") for n in inv["networks"]}
        targets = [(vm, nic) for vm in vms or [] if vm["state"] == "running" for nic in vm["nics"] if nic["external"]]
        if not targets:
            return out
        compute = build("compute", "v1", credentials=credentials)
        for vm, nic in targets:
            key = (vm["zone"], vm["name"], nic["name"])
            try:
                request = compute.instances().getEffectiveFirewalls(
                    project=project, zone=vm["zone"], instance=vm["name"], networkInterface=nic["name"])
                out["evals"][key] = {"response": api_call(request.execute), "issue": None}
            except Exception as exc:
                out["evals"][key] = {"response": None, "issue": issue_from_exception(exc, vm["name"])}
        return out
    return _MEMO.get(("effective_fw", id(credentials), project), load)


def _nic_context(vm, nic):
    return {"network_refs": {nic["network_ref"]}, "network_ref": nic["network_ref"], "tags": vm["tags"],
            "sa_emails": vm["sa_emails"], "vm": vm["name"], "nic": nic["name"]}


def effective_for_traffic(eff, vms, traffic, families, network=None, include=None, expect=()):
    """(verdict, detail, issue) for traffic opened to the internet, over the external-IP interfaces of the running VMs
    in `vms`. `network` = (name, project or None) limits interfaces; `include(nic context)` filters further."""
    if eff["vms"] is None:
        return Verdict.NOT_EVALUATED, "the VM inventory could not be read", eff["vm_issue"]
    if eff["orders_issue"] is not None:
        return (Verdict.NOT_EVALUATED, "the network list could not be read, so the enforcement order is unknown",
                eff["orders_issue"])
    verdicts, lines, first_issue = [], [], None
    for vm in vms:
        if vm["state"] != "running":
            continue
        for nic in vm["nics"]:
            if not nic["external"]:
                continue
            if network and not (nic["network_ref"][1] == network[0] and network[1] in (None, nic["network_ref"][0])):
                continue
            ctx = _nic_context(vm, nic)
            if include and not include(ctx):
                continue
            entry = eff["evals"].get((vm["zone"], vm["name"], nic["name"]))
            if entry is None or entry["issue"] is not None:
                issue = entry["issue"] if entry else CollectionIssue(
                    ErrorKind.OTHER, "effective firewalls were not read for this interface", vm["name"])
                first_issue = first_issue or issue
                verdicts.append(Verdict.NOT_EVALUATED)
                lines.append(f"{vm['name']}/{nic['name']}: NOT_EVALUATED ({issue.comment})")
                continue
            verdict, detail = nic_verdict(entry["response"], eff["orders"].get(nic["network_ref"][1], ""), ctx,
                                          traffic, families, expect)
            verdicts.append(verdict)
            lines.append(f"{vm['name']}/{nic['name']}: {verdict} ({detail})")
    if not verdicts:
        return Verdict.NOT_APPLICABLE, "no running VM with an external IP is affected", None
    counts = ", ".join(f"{v} {verdicts.count(v)}" for v in dict.fromkeys(verdicts))
    summary = (f"{len(verdicts)} interface(s) evaluated per the policies the API returned ({counts}): "
               + " | ".join(lines[:4]) + (f" | +{len(lines) - 4} more" if len(lines) > 4 else ""))
    return aggregate_verdicts(verdicts), summary, first_issue


def rule_families(ranges):
    return [f for f, text in ((4, "0.0.0.0/0"), (6, "::/0")) if text in ranges]


def attach_rule_verdict(res, eff, rule, vms):
    """Effective verdict of a configured internet-open VPC rule over the running external-IP VMs it applies to."""
    traffic = traffic_from_entries(rule["allowed"])
    applicable = [v for v in vms if rule_applies_to_vm(rule, v)]
    verdict, detail, issue = effective_for_traffic(
        eff, applicable, traffic, rule_families(rule["source_ranges"]),
        network=(rule["network"], rule["network_project"]), expect=(rule["name"],))
    res.properties["effective_verdict"], res.properties["effective_detail"] = verdict, detail
    if issue is not None:
        res.errors["effective_verdict"] = issue


def attach_vm_verdict(res, eff, vm, rules):
    """Effective verdict for a VM over the traffic behind its most serious configured exposure: the rules that open
    all or administrative ports if there are any (what GCP-COMPUTE-001 fails on), else application ports, else all."""
    for level in (("all", "admin"), ("custom",)):
        serious = [r for r in rules if exposure_class(r["allowed"]) in level]
        if serious:
            rules = serious
            break
    traffic, families = {}, set()
    for r in rules:
        traffic = t_or(traffic, traffic_from_entries(r["allowed"]))
        families.update(rule_families(r["source_ranges"]))
    verdict, detail, issue = effective_for_traffic(eff, [vm], traffic, sorted(families),
                                                   expect=tuple(r["name"] for r in rules))
    res.properties["effective_verdict"], res.properties["effective_detail"] = verdict, detail
    if issue is not None:
        res.errors["effective_verdict"] = issue


def collect_firewall_policies(project, credentials):
    """Firewall policy rules (hierarchical, system and network policies) that allow ingress from the whole internet, as
    returned by the effective firewall API for running VMs with an external IP. Policies that apply to no such VM are
    not visible to this method and are not listed."""
    eff = _effective_firewalls(project, credentials)
    out = Collection()
    if eff["vms"] is None:
        out.issues.append(eff["vm_issue"] or CollectionIssue(ErrorKind.OTHER, "The VM inventory was not available"))
        return out
    found, failures = {}, []
    for (zone, vm_name, nic_name), entry in eff["evals"].items():
        if entry["issue"] is not None:
            failures.append(entry["issue"])
            continue
        vm = next((v for v in eff["vms"] if v["name"] == vm_name and v["zone"] == zone), None)
        nic = next((n for n in (vm or {}).get("nics", []) if n["name"] == nic_name), None)
        if not vm or not nic:
            continue
        ctx = _nic_context(vm, nic)
        for policy in entry["response"].get("firewallPolicys") or []:
            tier = policy.get("type") or "UNSPECIFIED"
            for rule in _policy_rules(policy, tier, ctx):
                if rule["action"] != "allow" or all(_rule_cover(rule, f) != "full" for f in (4, 6)):
                    continue
                item = found.setdefault((tier, rule["policy"], rule["name"], rule["priority"]),
                                        {"rule": rule, "vms": {}, "pairs": set()})
                item["vms"][(vm["zone"], vm["name"])] = vm
                item["pairs"].add((vm["name"], nic_name))
    if failures:
        out.issues.append(CollectionIssue(failures[0].kind, f"{len(failures)} of {len(eff['evals'])} VM interface(s) "
                                                            f"could not be evaluated: {failures[0].message}"))
    for (tier, policy, name, priority), item in sorted(found.items(), key=lambda kv: tuple(map(str, kv[0]))):
        rule = item["rule"]
        families = [f for f in (4, 6) if _rule_cover(rule, f) == "full"]
        vms = list(item["vms"].values())
        verdict, detail, issue = effective_for_traffic(
            eff, vms, rule["traffic"], families, include=lambda ctx, pairs=item["pairs"]: (ctx["vm"], ctx["nic"]) in pairs)
        entries = traffic_entries(rule["traffic"])
        res = _resource(project, "firewall_policy_rule", f"{policy or tier}/{name}", "compute.instances.getEffectiveFirewalls",
                        policy=policy or "(unnamed)", policy_type=tier, rule=name, priority=priority,
                        sources=", ".join(rule["ranges"]) or (rule["network_type"] or "-"), entries=entries,
                        exposure="all" if allows_all_traffic(entries) else exposure_class(entries),
                        vms=sorted(v["name"] for v in vms), effective_verdict=verdict, effective_detail=detail)
        if issue is not None:
            res.errors["effective_verdict"] = issue
        out.resources.append(res)
    return out


@register_check(
    id="GCP-NET-017", name="Firewall policy rule allows internet ingress to administrative, database or all ports",
    category="Network", subcategory="Firewall Policies", resource_types=("firewall_policy_rule",),
    severity=Severity.HIGH, confidence="MEDIUM",
    description="A hierarchical, system or network firewall policy rule that applies to a running VM with an external IP "
                "allows ingress from 0.0.0.0/0 or ::/0 to all ports, SSH, RDP or a database or management port. Policy "
                "rules are seen only when they apply to such a VM, and only as far as the effective firewall API returns "
                "them. The effective verdict (whether a higher rule decides first) is reported separately. Reachability "
                "is not verified.",
    why_it_matters="Policy rules sit above or beside VPC rules and can open a VM to the internet without any VPC rule saying so.",
    evidence_requirements="Effective firewalls from compute instances.getEffectiveFirewalls for running VM interfaces "
                          "with an external IP.",
    remediation="Narrow the source ranges of the policy rule, or use Identity-Aware Proxy for administration.")
def check_policy_rule_internet(res):
    p = res.properties
    if p["exposure"] not in ("all", "admin"):
        return CheckResult(Status.PASS)
    severity = Severity.CRITICAL if p["exposure"] == "all" else Severity.HIGH
    what = "all ports" if p["exposure"] == "all" else "administrative or database ports"
    return CheckResult(
        Status.FAIL, f"{p['policy_type']} policy {p['policy']} rule {p['rule']} (priority {p['priority']}) allows "
                     f"internet ingress to {what}; it applies to running VM(s) with an external IP "
                     f"({_brief(p['vms'], 4)}). Effective reachability is not verified.",
        evidence_for(res, "policy_type", "policy", "rule", "priority", "sources", "entries", "vms"),
        confidence="MEDIUM", severity=severity)


def render_firewall_policy(i, r, sev, st, cm):
    p = r.properties
    return [i, r.project, p["policy"], p["policy_type"], p["rule"], p["priority"], "ALLOW", p["sources"],
            _format_entries(p["entries"]), _brief(p["vms"], 4), p["effective_verdict"], p["effective_detail"],
            sev, st, cm, ""]


def _apply_effective_context(check, res, result):
    """Carry the effective verdict next to a configured firewall finding, without changing its status or comment."""
    verdict = res.properties.get("effective_verdict")
    if verdict and check.id in EFFECTIVE_CHECKS and result.status in (Status.FAIL, Status.WARNING) and not result.verdict:
        result.verdict = verdict
        detail = res.properties.get("effective_detail") or ""
        result.note = (result.note + " " if result.note else "") + f"Effective firewall verdict: {verdict}. {detail}".strip()


# ---------------------------------------------------------------------------
# Cloud Asset Inventory: public IAM sweep (project scope)
# ---------------------------------------------------------------------------
# searchAllIamPolicies returns the IAM policy set directly on each resource inside the scope. Inherited policies are not
# expanded, so a project-scope sweep says nothing about folder or organization policies. Google documents IAM policy
# data as delayed by about 36 hours.

CAI_FRESHNESS = ("Cloud Asset Inventory IAM data can lag the live policy by about 36 hours (documented), so a binding "
                 "changed recently may not be reflected.")
CAI_SCOPE_NOTE = ("Project scope only: policies on folders or the organization, asset types Cloud Asset Inventory cannot "
                  "search, and resource types already assessed by a direct check are not covered. " + CAI_FRESHNESS)
# Asset types an existing direct check assesses from the live API: not reported again from the sweep.
CAI_COVERED_TYPES = {
    "cloudresourcemanager.googleapis.com/Project": "GCP-IAM-001",
    "storage.googleapis.com/Bucket": "GCP-STORAGE-001",
    "iam.googleapis.com/ServiceAccount": "GCP-IAM-014",
    "compute.googleapis.com/Snapshot": "GCP-COMPUTE-011",
    "compute.googleapis.com/Image": "GCP-COMPUTE-011",
    "run.googleapis.com/Service": "GCP-RUN-001",
}

# What a public grant of a role lets anyone do: control (administer, change IAM, read secrets, decrypt), data (read or
# write data), low (metadata, browsing or an intentionally public endpoint). Anything else is unknown.
PUBLIC_ROLE_CLASS = {
    "roles/owner": "control", "roles/editor": "control", "roles/secretmanager.secretAccessor": "control",
    "roles/cloudkms.cryptoKeyDecrypter": "control", "roles/cloudkms.cryptoKeyEncrypterDecrypter": "control",
    "roles/bigquery.dataOwner": "control", "roles/iam.serviceAccountTokenCreator": "control",
    "roles/iam.serviceAccountUser": "control",
    "roles/viewer": "data", "roles/bigquery.dataViewer": "data", "roles/bigquery.dataEditor": "data",
    "roles/bigquery.user": "data", "roles/bigquery.jobUser": "data", "roles/pubsub.subscriber": "data",
    "roles/pubsub.publisher": "data", "roles/pubsub.editor": "data", "roles/artifactregistry.reader": "data",
    "roles/artifactregistry.writer": "data", "roles/cloudfunctions.developer": "data",
    "roles/spanner.databaseReader": "data", "roles/spanner.databaseUser": "data",
    "roles/pubsub.viewer": "low", "roles/cloudfunctions.invoker": "low", "roles/cloudfunctions.viewer": "low",
    "roles/secretmanager.viewer": "low", "roles/bigquery.metadataViewer": "low", "roles/cloudkms.viewer": "low",
    "roles/cloudkms.publicKeyViewer": "low", "roles/browser": "low", "roles/run.invoker": "low",
}
_SECRET_PERMISSIONS = ("secretmanager.versions.access", "cloudkms.cryptoKeyVersions.useToDecrypt",
                       "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.actAs",
                       "iam.serviceAccountKeys.create", "iam.serviceAccounts.signBlob", "iam.serviceAccounts.signJwt")
_CONTROL_SUFFIXES = (".setIamPolicy", ".delete")
_DATA_SUFFIXES = (".getData", ".updateData", ".create", ".update", ".publish", ".consume", ".insert", ".write",
                  ".uploadArtifacts", ".downloadArtifacts", ".get", ".list")


def classify_permissions(permissions):
    """control | data | low for a custom role's permissions, or 'unknown' when they could not be read."""
    if not permissions:
        return "unknown"
    if any(p == "*" or p.endswith("*") or p in _SECRET_PERMISSIONS or p.endswith(_CONTROL_SUFFIXES) for p in permissions):
        return "control"
    if any(p.endswith(_DATA_SUFFIXES) for p in permissions):
        return "data"
    return "low"


def classify_public_role(role, permissions=None):
    """Role class for a public grant: from the table for predefined roles, 'control' for predefined administrator
    roles, by permissions for custom roles whose definition could be read, else 'unknown'."""
    if role in PUBLIC_ROLE_CLASS:
        return PUBLIC_ROLE_CLASS[role]
    if role.startswith("roles/") and role.lower().endswith(("admin", ".owner")):
        return "control"
    if role.startswith(("projects/", "organizations/")):
        return classify_permissions(permissions)
    return "unknown"


def collect_public_iam_sweep(project, credentials):
    """Public (allUsers / allAuthenticatedUsers) bindings from Cloud Asset Inventory for one project.

    One search per public principal, every page. Each binding is then checked client-side for an exact public
    principal, because the server matches text (including conditions), not principals."""
    searcher = build("cloudasset", "v1", credentials=credentials).v1()
    found, errors = {}, []
    for member in PUBLIC_PRINCIPALS:
        try:
            request = searcher.searchAllIamPolicies(scope=f"projects/{project}", query=f"policy:{member}", pageSize=500)
            for item in paged_execute(searcher, request, "results", next_method="searchAllIamPolicies_next"):
                resource, asset_type = item.get("resource", ""), item.get("assetType", "")
                for b in (item.get("policy") or {}).get("bindings") or []:
                    cond = b.get("condition") or {}
                    for m in b.get("members") or []:
                        if m in PUBLIC_PRINCIPALS:
                            found[(resource, b.get("role", ""), m, cond.get("title") or "", cond.get("expression") or "")] = \
                                (asset_type, bool(cond), cond)
        except Exception as exc:
            errors.append(exc)
    if len(errors) == len(PUBLIC_PRINCIPALS):
        raise errors[0]
    out = Collection()
    sweep = _resource(project, "cai_sweep", "public-iam-sweep", "cloudasset.assets.searchAllIamPolicies",
                      scope=f"projects/{project}", total=len(found), covered=0, reported=0, note=CAI_SCOPE_NOTE)
    out.resources.append(sweep)
    if errors:
        issue = issue_from_exception(errors[0], "public IAM sweep")
        sweep.errors["sweep"] = issue
    iam = None
    for key in sorted(found, key=lambda k: tuple(map(str, k))):
        resource, role, member, _title, _expr = key
        asset_type, conditional, cond = found[key]
        covered = CAI_COVERED_TYPES.get(asset_type)
        permissions, role_issue = None, None
        if not covered and role.startswith(("projects/", "organizations/")):
            iam = iam or build("iam", "v1", credentials=credentials)
            info = _MEMO.get(("role", id(credentials), role), lambda r=role, c=iam: _fetch_role(c, r))
            permissions, role_issue = info.permissions, info.issue
        res = _resource(project, "cai_public_binding", f"{resource}|{role}|{member}|{_title}",
                        "cloudasset.assets.searchAllIamPolicies", resource=resource, asset_type=asset_type, role=role,
                        member=member, conditional=conditional,
                        condition=cond.get("title") or ("Yes" if conditional else "No"),
                        condition_expression=cond.get("expression"), covered_by=covered,
                        role_class=None if covered else classify_public_role(role, permissions), role_issue=role_issue)
        out.resources.append(res)
        sweep.properties["covered" if covered else "reported"] += 1
    return out


def _cap_medium(severity):
    return severity if Severity.RANK[severity] <= Severity.RANK[Severity.MEDIUM] else Severity.MEDIUM


@register_check(
    id="GCP-IAM-017", name="Public principal in a resource IAM policy (Cloud Asset Inventory)",
    category="IAM", subcategory="Public Access", resource_types=("cai_public_binding", "cai_sweep"),
    severity=Severity.HIGH, confidence="MEDIUM",
    description="Cloud Asset Inventory (project scope) shows allUsers or allAuthenticatedUsers in the IAM policy of a "
                "resource whose type has no direct check. Types assessed directly (project, bucket, service account, "
                "snapshot, image, Cloud Run service) are left to those checks. Severity follows what the role allows: "
                "administrative, impersonation or secret-reading roles are Critical, known data roles are High; "
                "metadata-only or intentionally public roles and unknown or unreadable custom roles are at most Medium. "
                "A conditional binding is never treated as unconditional. " + CAI_SCOPE_NOTE,
    why_it_matters="Anyone on the internet (allUsers) or anyone with a Google account (allAuthenticatedUsers) can use "
                   "the role on that resource.",
    evidence_requirements="Cloud Asset Inventory searchAllIamPolicies (project scope) and, for custom roles, iam roles.get.",
    remediation="Remove the public principal from the resource's IAM policy unless public access is intended.")
def check_cai_public_binding(res):
    p = res.properties
    if res.type == "cai_sweep":
        issue = res.errors.get("sweep")
        if issue:
            return CheckResult(issue.status, f"The public IAM sweep is incomplete, so bindings may be missing: "
                                             f"{issue.comment}")
        if p["reported"]:
            return CheckResult(Status.NOT_APPLICABLE, f"{p['reported']} public binding(s) are reported individually")
        return CheckResult(Status.PASS)
    if p["covered_by"]:
        return CheckResult(Status.NOT_APPLICABLE, f"Assessed directly by {p['covered_by']}")
    cls, member, role = p["role_class"], p["member"], p["role"]
    who = "anyone on the internet" if member == "allUsers" else "anyone with a Google account"
    evidence = evidence_for(res, "resource", "asset_type", "role", "member", "condition", "condition_expression")
    base = f"{member} ({who}) holds {role} on {p['resource']}"
    stamp = " (Cloud Asset Inventory data, which can be about 36 hours old)"
    severity = {"control": Severity.CRITICAL, "data": Severity.HIGH}.get(cls, Severity.MEDIUM)
    if p["conditional"]:
        return CheckResult(Status.WARNING, f"{base} through conditional binding '{p['condition']}' (condition not "
                                           f"evaluated), so it is not established that access is open{stamp}",
                           evidence, confidence="MEDIUM", severity=_cap_medium(severity))
    if cls in ("control", "data"):
        what = "administer the resource, impersonate or read secrets" if cls == "control" else "read or write data"
        return CheckResult(Status.FAIL, f"{base}; the role lets them {what}{stamp}", evidence, confidence="MEDIUM",
                           severity=severity)
    if cls == "low":
        return CheckResult(Status.WARNING, f"{base}; the role is metadata-only or an intentionally public endpoint "
                                           f"role, so confirm it is meant to be public{stamp}", evidence,
                           confidence="MEDIUM", severity=Severity.MEDIUM)
    why = describe_unread_role(role, p["role_issue"]) if p["role_issue"] else \
        "what the role allows is not known to the scanner"
    return CheckResult(Status.WARNING, f"{base}; {why}, so the impact is not established{stamp}", evidence,
                       confidence="LOW", severity=Severity.MEDIUM)


def render_public_binding(i, r, sev, st, cm):
    p = r.properties
    if r.type == "cai_sweep":
        return [i, r.project, f"(sweep of {p['scope']})", "-", "-", "-", "-",
                f"{p['total']} public binding(s): {p['covered']} left to direct checks, {p['reported']} reported here",
                sev, st, cm, ""]
    return [i, r.project, p["resource"], p["asset_type"], p["role"], p["member"], p["condition"],
            p["covered_by"] or "-", sev, st, cm, ""]


# ---------------------------------------------------------------------------
# Cloud SQL (Cloud SQL Admin API v1: instances.list, flags.list)
# ---------------------------------------------------------------------------

SQL_SECURE_SSL_MODES = ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
# Database flags assessed, by engine. Values are compared case-insensitively ("on"/"off").
SQL_FLAG_CHECKS = {
    "local_infile": "MYSQL",
    "log_connections": "POSTGRES", "log_disconnections": "POSTGRES",
    "cross db ownership chaining": "SQLSERVER", "contained database authentication": "SQLSERVER",
}
SQL_IAM_FLAGS = {"MYSQL": "cloudsql_iam_authentication", "POSTGRES": "cloudsql.iam_authentication"}


def sql_engine(version):
    v = str(version or "").upper()
    for engine in ("MYSQL", "POSTGRES", "SQLSERVER"):
        if v.startswith(engine):
            return engine
    return "OTHER"


def _sql_flag_catalog(credentials, version):
    """{flag name} the Cloud SQL Admin API lists for a database version, or None if the list could not be read."""
    def load():
        try:
            sql = build("sqladmin", "v1", credentials=credentials)
            resp = api_call(sql.flags().list(databaseVersion=version).execute)
            return {f.get("name") for f in resp.get("items") or [] if f.get("name")}
        except Exception as exc:
            log.debug("flags.list unavailable for %s: %s", version, describe_error(exc))
            return None
    return _MEMO.get(("sql_flags", id(credentials), version), load)


def _sql_summary(item):
    settings = item.get("settings") or {}
    ipc = settings.get("ipConfiguration") or {}
    backup = settings.get("backupConfiguration") or {}
    ipv4 = ipc.get("ipv4Enabled")
    if ipv4 is None:
        ipv4 = any(a.get("type") == "PRIMARY" for a in item.get("ipAddresses") or []) if "ipAddresses" in item else None
    return {
        "name": item.get("name", ""), "region": item.get("region"), "version": item.get("databaseVersion", ""),
        "engine": sql_engine(item.get("databaseVersion")), "state": item.get("state", ""),
        "instance_type": item.get("instanceType", ""), "activation": settings.get("activationPolicy", ""),
        "tier": settings.get("tier", ""), "public_ip": ipv4,
        "private_network": ipc.get("privateNetwork") or "",
        "authorized_networks": [{"name": n.get("name", ""), "value": n.get("value", "")}
                                for n in ipc.get("authorizedNetworks") or []],
        "ssl_mode": ipc.get("sslMode"), "require_ssl": ipc.get("requireSsl"),
        "backups": backup.get("enabled") if "backupConfiguration" in settings else None,
        "binary_log": backup.get("binaryLogEnabled"), "pitr": backup.get("pointInTimeRecoveryEnabled"),
        "deletion_protection": settings.get("deletionProtectionEnabled"),
        "flags": {str(f.get("name", "")).lower(): str(f.get("value", "")) for f in settings.get("databaseFlags") or []},
        "cmek": (item.get("diskEncryptionConfiguration") or {}).get("kmsKeyName") or "",
        "addresses": [f"{a.get('type', '?')}:{a.get('ipAddress', '')}" for a in item.get("ipAddresses") or []],
    }


def _sql_instances_raw(project, credentials):
    """[instance summaries], read once per project (a failure is cached and re-raised)."""
    def load():
        sql = build("sqladmin", "v1", credentials=credentials)
        instances = sql.instances()
        return [_sql_summary(i) for i in paged_execute(instances, instances.list(project=project), "items")]
    return _MEMO.get(("sql", id(credentials), project), load)


def _sql_instances(project, credentials):
    """([instance summaries], issue). Never raises."""
    try:
        return _sql_instances_raw(project, credentials), None
    except Exception as exc:
        return None, issue_from_exception(exc, "Cloud SQL instances")


def collect_cloud_sql(project, credentials):
    instances = _sql_instances_raw(project, credentials)
    out = Collection()
    for s in instances:
        catalog = _sql_flag_catalog(credentials, s["version"]) if s["version"] else None
        props = {k: v for k, v in s.items() if k not in ("name", "region")}
        out.resources.append(_resource(project, "cloud_sql_instance", s["name"], "sqladmin.instances.list",
                                       location=s["region"], flag_catalog=catalog, **props))
    return out


def _sql_stopped(res):
    p = res.properties
    return p.get("activation") == "NEVER" or p.get("state") in ("SUSPENDED", "STOPPED")


def _sql_exposure(res, result):
    """A stopped instance accepts no connections until it is started: one step lower, with a note."""
    if _sql_stopped(res) and result.status in (Status.FAIL, Status.WARNING):
        result.severity = lower_severity(result.severity or Severity.MEDIUM, 1)
        result.context = "The instance is not running (activation policy NEVER or suspended); it accepts no " \
                         "connections until it is started."
    return result


def _is_replica(res):
    return "REPLICA" in str(res.properties.get("instance_type", "")).upper()


def _sql_check(cid, name, subcategory, severity, description, why, remediation, evidence="Cloud SQL instances from "
               "sqladmin instances.list."):
    return register_check(id=cid, name=name, category="Cloud SQL", subcategory=subcategory,
                          resource_types=("cloud_sql_instance",), severity=severity, description=description,
                          why_it_matters=why, evidence_requirements=evidence, remediation=remediation)


@_sql_check("GCP-SQL-001", "Cloud SQL instance has a public IPv4 address", "Network Exposure", Severity.MEDIUM,
            "The instance has a public IPv4 address (ipv4Enabled). Connections are only accepted from authorized "
            "networks or through the Cloud SQL Auth Proxy or connectors, so this is exposure, not open access.",
            "A public address puts the database endpoint on the internet, limited only by authorized networks and "
            "database authentication.",
            "Use private IP, or remove the public IP if nothing connects to it directly.")
def check_sql_public_ip(res):
    p = res.properties
    if p["public_ip"] is None:
        return CheckResult(Status.UNKNOWN, "The IP configuration was not returned")
    if not p["public_ip"]:
        return CheckResult(Status.PASS)
    nets = p["authorized_networks"]
    if nets:
        result = CheckResult(Status.WARNING, f"Public IPv4 enabled with {len(nets)} authorized network(s)",
                             evidence_for(res, "public_ip", "addresses", "authorized_networks"), severity=Severity.MEDIUM)
    else:
        result = CheckResult(Status.WARNING, "Public IPv4 enabled with no authorized networks: direct connections are "
                                             "refused, only the Cloud SQL Auth Proxy and connectors can connect",
                             evidence_for(res, "public_ip", "addresses"), severity=Severity.LOW,
                             kind=FindingType.OBSERVATION)
    return _sql_exposure(res, result)


def _broad(cidr):
    import ipaddress
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    if net.prefixlen == 0:
        return "any"
    return "broad" if not net.is_private and net.prefixlen <= BROAD_PREFIX[net.version] else "narrow"


@_sql_check("GCP-SQL-002", "Cloud SQL authorized network allows the whole internet or a very broad range",
            "Network Exposure", Severity.HIGH,
            "An authorized network of 0.0.0.0/0 (FAIL) or a public range of /8 or wider for IPv4 (WARNING) on an "
            "instance with a public IPv4 address. Database authentication still applies; reachability is not tested.",
            "Anyone in the range can attempt to connect to the database and try credentials.",
            "Replace broad authorized networks with the specific addresses that need access, or use the Cloud SQL Auth Proxy.")
def check_sql_authorized_networks(res):
    p = res.properties
    if p["public_ip"] is None:
        return CheckResult(Status.UNKNOWN, "The IP configuration was not returned")
    if not p["public_ip"]:
        return CheckResult(Status.NOT_APPLICABLE, "No public IPv4 address")
    kinds = {n["value"]: _broad(n["value"]) for n in p["authorized_networks"]}
    open_all = [v for v, k in kinds.items() if k == "any"]
    broad = [v for v, k in kinds.items() if k == "broad"]
    evidence = evidence_for(res, "authorized_networks")
    if open_all:
        return _sql_exposure(res, CheckResult(Status.FAIL, f"Authorized network {', '.join(open_all)} admits "
                                                           f"connections from any address", evidence,
                                              severity=Severity.HIGH))
    if broad:
        return _sql_exposure(res, CheckResult(Status.WARNING, f"Very broad authorized network(s): {', '.join(broad)}",
                                              evidence, severity=Severity.MEDIUM))
    if any(k is None for k in kinds.values()):
        return CheckResult(Status.UNKNOWN, "An authorized network value could not be parsed")
    return CheckResult(Status.PASS)


@_sql_check("GCP-SQL-003", "Cloud SQL does not require encrypted connections", "Transport Encryption", Severity.MEDIUM,
            "sslMode is ALLOW_UNENCRYPTED_AND_ENCRYPTED (or, with sslMode unset, requireSsl is not true), so direct "
            "connections may be unencrypted. The Cloud SQL Auth Proxy and connectors always encrypt.",
            "Unencrypted database connections expose credentials and data to anyone on the path.",
            "Set sslMode to ENCRYPTED_ONLY (or TRUSTED_CLIENT_CERTIFICATE_REQUIRED).")
def check_sql_ssl(res):
    p = res.properties
    mode, legacy = p["ssl_mode"], p["require_ssl"]
    evidence = evidence_for(res, "ssl_mode", "require_ssl")
    if mode in SQL_SECURE_SSL_MODES:
        if mode == "ENCRYPTED_ONLY" and legacy is True:
            return CheckResult(Status.UNKNOWN, "sslMode and requireSsl conflict; the effective setting cannot be stated")
        return CheckResult(Status.PASS)
    if mode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" and legacy is True:
        return CheckResult(Status.UNKNOWN, "sslMode and requireSsl conflict; the effective setting cannot be stated")
    if mode in (None, "", "SSL_MODE_UNSPECIFIED") and legacy is True:
        return CheckResult(Status.PASS)
    public = bool(p["public_ip"])
    text = (f"Unencrypted connections are allowed (sslMode={mode or 'unset'}, requireSsl={legacy})"
            + ("" if public else "; the instance has no public IP, so this concerns private network paths"))
    if public:
        return _sql_exposure(res, CheckResult(Status.WARNING, text, evidence, severity=Severity.MEDIUM,
                                              confidence="MEDIUM" if mode is None else "HIGH"))
    return CheckResult(Status.WARNING, text, evidence, severity=Severity.LOW, kind=FindingType.HARDENING,
                       confidence="MEDIUM" if mode is None else "HIGH")


def _sql_resilience(res, field, what, replica_na=True):
    p = res.properties
    if replica_na and _is_replica(res):
        return CheckResult(Status.NOT_APPLICABLE, "Read replica: configured on the primary instance")
    value = p[field]
    if value is None:
        return CheckResult(Status.UNKNOWN, f"{what} setting was not returned")
    if value:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, f"{what} is disabled", evidence_for(res, field), severity=Severity.LOW,
                       kind=FindingType.HARDENING)


@_sql_check("GCP-SQL-004", "Cloud SQL automated backups disabled", "Resilience", Severity.LOW,
            "settings.backupConfiguration.enabled is false. A resilience recommendation, not a vulnerability.",
            "Without automated backups, data lost to error, corruption or ransomware may not be recoverable.",
            "Enable automated backups with a retention that meets your recovery objectives.")
def check_sql_backups(res):
    return _sql_resilience(res, "backups", "Automated backup")


@_sql_check("GCP-SQL-005", "Cloud SQL point-in-time recovery disabled", "Resilience", Severity.LOW,
            "Point-in-time recovery is off: binary logging for MySQL, pointInTimeRecoveryEnabled for PostgreSQL and "
            "SQL Server. A resilience recommendation.",
            "Without point-in-time recovery only the last backup can be restored.",
            "Enable point-in-time recovery (binary logging on MySQL).")
def check_sql_pitr(res):
    p = res.properties
    if _is_replica(res):
        return CheckResult(Status.NOT_APPLICABLE, "Read replica: configured on the primary instance")
    if p["backups"] is False:
        return CheckResult(Status.NOT_APPLICABLE, "Automated backups are disabled (reported by GCP-SQL-004)")
    if p["engine"] == "MYSQL":
        return _sql_resilience(res, "binary_log", "Point-in-time recovery (binary logging)", replica_na=False)
    if p["engine"] in ("POSTGRES", "SQLSERVER"):
        return _sql_resilience(res, "pitr", "Point-in-time recovery", replica_na=False)
    return CheckResult(Status.NOT_APPLICABLE, "Not assessed for this engine")


@_sql_check("GCP-SQL-006", "Cloud SQL deletion protection disabled", "Resilience", Severity.LOW,
            "settings.deletionProtectionEnabled is not true. A resilience recommendation.",
            "Deletion protection prevents an instance from being deleted by mistake.",
            "Enable deletion protection on production instances.")
def check_sql_deletion_protection(res):
    p = res.properties
    if p["deletion_protection"] is True:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Deletion protection is not enabled", evidence_for(res, "deletion_protection"),
                       severity=Severity.LOW, kind=FindingType.HARDENING,
                       confidence="HIGH" if p["deletion_protection"] is False else "MEDIUM")


def _sql_flag(res, flag, engine, bad_value):
    """FAIL-free flag evaluation: WARNING when set to the risky value, UNKNOWN when not set (the API does not return
    defaults), NOT_APPLICABLE for another engine or when the engine's flag list does not have it."""
    p = res.properties
    if p["engine"] != engine:
        return None, CheckResult(Status.NOT_APPLICABLE, f"Applies to {engine.title()} only")
    catalog = p.get("flag_catalog")
    if catalog is not None and flag not in catalog:
        return None, CheckResult(Status.NOT_APPLICABLE, f"Flag {flag} is not available for {p['version']}")
    value = p["flags"].get(flag)
    if value is None:
        return None, CheckResult(Status.UNKNOWN, f"Flag {flag} is not set on the instance; its default is not returned "
                                                 f"by the API, so the effective value is not established")
    return value.strip().lower() == bad_value, None


@_sql_check("GCP-SQL-007", "MySQL local_infile is enabled", "Database Flags", Severity.MEDIUM,
            "The local_infile database flag is explicitly on. When the flag is not set the effective value is not "
            "returned and the result is UNKNOWN.",
            "local_infile lets clients load local files into the server, which can be abused to read files.",
            "Set local_infile to off unless the workload needs it.")
def check_sql_local_infile(res):
    bad, result = _sql_flag(res, "local_infile", "MYSQL", "on")
    if result:
        return result
    return CheckResult(Status.WARNING, "local_infile is on", evidence_for(res, "flags"), severity=Severity.MEDIUM) \
        if bad else CheckResult(Status.PASS)


@_sql_check("GCP-SQL-008", "PostgreSQL connection logging is disabled", "Database Flags", Severity.LOW,
            "log_connections or log_disconnections is explicitly off. Flags that are not set are UNKNOWN.",
            "Connection logs are needed to investigate who connected to the database and when.",
            "Set log_connections and log_disconnections to on.")
def check_sql_pg_logging(res):
    off, unknown = [], []
    for flag in ("log_connections", "log_disconnections"):
        bad, result = _sql_flag(res, flag, "POSTGRES", "off")
        if result:
            if result.status == Status.NOT_APPLICABLE:
                return result
            unknown.append(flag)
        elif bad:
            off.append(flag)
    if off:
        return CheckResult(Status.WARNING, f"{', '.join(off)} explicitly off", evidence_for(res, "flags"),
                           severity=Severity.LOW, kind=FindingType.HARDENING)
    if unknown:
        return CheckResult(Status.UNKNOWN, f"{', '.join(unknown)} not set on the instance; the effective value is not "
                                           f"returned by the API")
    return CheckResult(Status.PASS)


@_sql_check("GCP-SQL-009", "SQL Server risky database flags are enabled", "Database Flags", Severity.MEDIUM,
            "'cross db ownership chaining' or 'contained database authentication' is explicitly on. Flags that are "
            "not set are UNKNOWN.",
            "Both settings weaken the database permission boundary and are recommended off.",
            "Set cross db ownership chaining and contained database authentication to off.")
def check_sql_server_flags(res):
    on, unknown = [], []
    for flag in ("cross db ownership chaining", "contained database authentication"):
        bad, result = _sql_flag(res, flag, "SQLSERVER", "on")
        if result:
            if result.status == Status.NOT_APPLICABLE:
                return result
            unknown.append(flag)
        elif bad:
            on.append(flag)
    if on:
        return CheckResult(Status.WARNING, f"{', '.join(on)} explicitly on", evidence_for(res, "flags"),
                           severity=Severity.MEDIUM)
    if unknown:
        return CheckResult(Status.UNKNOWN, f"{', '.join(unknown)} not set on the instance; the effective value is not "
                                           f"returned by the API")
    return CheckResult(Status.PASS)


@_sql_check("GCP-SQL-010", "Cloud SQL IAM database authentication not enabled", "Identity", Severity.LOW,
            "The IAM database authentication flag (cloudsql_iam_authentication on MySQL, cloudsql.iam_authentication "
            "on PostgreSQL) is not on. A hardening recommendation; SQL Server is not applicable.",
            "IAM database authentication replaces long-lived database passwords with IAM identities.",
            "Enable IAM database authentication and create IAM database users.")
def check_sql_iam_auth(res):
    p = res.properties
    flag = SQL_IAM_FLAGS.get(p["engine"])
    if not flag:
        return CheckResult(Status.NOT_APPLICABLE, "IAM database authentication is not available for this engine")
    catalog = p.get("flag_catalog")
    if catalog is not None and flag not in catalog:
        return CheckResult(Status.NOT_APPLICABLE, f"Flag {flag} is not available for {p['version']}")
    if str(p["flags"].get(flag, "")).lower() == "on":
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, f"{flag} is not on", evidence_for(res, "flags"), severity=Severity.LOW,
                       kind=FindingType.HARDENING, confidence="MEDIUM")


@_sql_check("GCP-SQL-011", "Cloud SQL not encrypted with a customer-managed key", "Encryption", Severity.LOW,
            "No diskEncryptionConfiguration.kmsKeyName. Data is still encrypted at rest with Google-managed keys; "
            "a CMEK is a control recommendation where key ownership is required.",
            "A customer-managed key lets you control and revoke access to the data independently of Google.",
            "Use a Cloud KMS key for instances that hold data with key-ownership requirements.")
def check_sql_cmek(res):
    if res.properties["cmek"]:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, "Encrypted with a Google-managed key (no CMEK)", evidence_for(res, "cmek"),
                       severity=Severity.LOW, kind=FindingType.HARDENING)


def render_cloud_sql(i, r, sev, st, cm):
    p = r.properties

    def yn(v):
        return UNKNOWN if v is None else v
    pitr = p["binary_log"] if p["engine"] == "MYSQL" else p["pitr"]
    iam_flag = SQL_IAM_FLAGS.get(p["engine"])
    return [i, r.project, r.name, r.location or "-", p["version"], p["state"] or "-", p["tier"] or "-",
            yn(p["public_ip"]), "Yes" if p["private_network"] else "No", p["ssl_mode"] or (
                f"requireSsl={p['require_ssl']}" if p["require_ssl"] is not None else "unset"),
            ", ".join(n["value"] for n in p["authorized_networks"]) or "-", yn(p["backups"]), yn(pitr),
            yn(p["deletion_protection"]), "CMEK" if p["cmek"] else "Google-managed",
            (p["flags"].get(iam_flag, "not set") if iam_flag else "n/a"), sev, st, cm, ""]


# ---------------------------------------------------------------------------
# GKE (GKE API v1 control plane only: clusters.list, getServerConfig). Kubernetes RBAC, workloads, network policy
# objects and runtime state need the Kubernetes API and are not assessed.
# ---------------------------------------------------------------------------

GKE_NOT_ASSESSED = "Not assessed: needs the Kubernetes API (RBAC, workloads, NetworkPolicy objects, pod security)"
GKE_BROAD_SCOPES = (FULL_ACCESS_SCOPE,) + BROAD_SCOPES


def _enum(value):
    """Name of a proto enum value (or the value itself for plain strings), '' when unset."""
    if value is None:
        return ""
    name = getattr(value, "name", value)
    return "" if name in ("", 0) else str(name)


def _gke_clusters(project, credentials):
    """(clusters, missing zones), read once per project. ListClustersResponse.missing_zones lists zones whose clusters
    may be missing from the response."""
    def load():
        client = container_v1.ClusterManagerClient(credentials=credentials)
        resp = api_call(client.list_clusters, parent=f"projects/{project}/locations/-")
        return list(resp.clusters), list(getattr(resp, "missing_zones", None) or [])
    return _MEMO.get(("gke", id(credentials), project), load)


def _gke_server_config(project, credentials, location):
    """(valid master versions, valid node versions, {channel: valid versions}) or None if unreadable."""
    def load():
        try:
            client = container_v1.ClusterManagerClient(credentials=credentials)
            cfg = api_call(client.get_server_config, name=f"projects/{project}/locations/{location}")
        except Exception as exc:
            log.debug("server config unavailable for %s/%s: %s", project, location, describe_error(exc))
            return None
        channels = {_enum(c.channel): list(c.valid_versions) for c in getattr(cfg, "channels", None) or []}
        return list(cfg.valid_master_versions), list(cfg.valid_node_versions), channels
    return _MEMO.get(("gke_cfg", id(credentials), project, location), load)


def _minor(version):
    parts = str(version or "").split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 else ""


def _missing_zone_issue(missing):
    return CollectionIssue(ErrorKind.OTHER, f"The GKE API reported {len(missing)} zone(s) it could not read, so "
                                            f"clusters there may be missing: {', '.join(missing[:6])}")


def _cluster_props(c):
    g = lambda path: get_path(c, path)
    private_endpoint = g("private_cluster_config.enable_private_endpoint")
    man = g("master_authorized_networks_config")
    cidrs = [get_path(b, "cidr_block") for b in (get_path(man, "cidr_blocks") or [])]
    password = g("master_auth.password")
    username = g("master_auth.username")
    cert = g("master_auth.client_certificate")
    issue_cert = g("master_auth.client_certificate_config.issue_client_certificate")
    return dict(
        autopilot=bool(g("autopilot.enabled")), private_endpoint=private_endpoint,
        endpoint=g("endpoint") or "",
        authorized_networks=None if man is None else bool(get_path(man, "enabled")), authorized_cidrs=cidrs,
        network_policy_enabled=g("network_policy.enabled"), datapath=_enum(g("network_config.datapath_provider")),
        legacy_abac=g("legacy_abac.enabled"),
        basic_auth=None if g("master_auth") is None else bool(password or username),
        client_certificate=None if g("master_auth") is None else bool(cert or issue_cert),
        release_channel=_enum(g("release_channel.channel")),
        binary_authorization=_enum(g("binary_authorization.evaluation_mode")) or (
            "" if g("binary_authorization") is None else ("ENABLED" if g("binary_authorization.enabled") else "DISABLED")),
        secrets_encryption=_enum(g("database_encryption.state")), secrets_key=g("database_encryption.key_name") or "",
        shielded_nodes=g("shielded_nodes.enabled"),
        logging_service=g("logging_service") or "", monitoring_service=g("monitoring_service") or "",
        security_posture=_enum(g("security_posture_config.mode")),
        master_version=g("current_master_version") or "")


def collect_gke(project, credentials):
    clusters, missing = _gke_clusters(project, credentials)
    out = Collection()
    for c in clusters:
        res = _resource(
            project, "gke_cluster", c.name, "container.clusters.list", location=c.location,
            status=_enum(c.status) or str(c.status), nodes=c.current_node_count, version=c.current_master_version,
            private_nodes=get_path(c, "private_cluster_config.enable_private_nodes"),
            network_policy=get_path(c, "network_policy.enabled"),
            workload_pool=get_path(c, "workload_identity_config.workload_pool"), **_cluster_props(c))
        res.properties["server_config"] = _gke_server_config(project, credentials, c.location) if c.location else None
        out.resources.append(res)
    if missing:
        out.issues.append(_missing_zone_issue(missing))
    return out


def _pool_props(c, pool):
    cfg = get_path(pool, "config")
    sa = get_path(cfg, "service_account") or ""
    return dict(
        cluster=c.name, autopilot=bool(get_path(c, "autopilot.enabled")), pool=pool.name,
        version=get_path(pool, "version") or "", status=_enum(get_path(pool, "status")),
        service_account=sa or "default", default_sa=(not sa or sa == "default" or bool(_DEFAULT_COMPUTE_SA.match(sa))),
        scopes=list(get_path(cfg, "oauth_scopes") or []), image_type=str(get_path(cfg, "image_type") or ""),
        metadata_mode=_enum(get_path(cfg, "workload_metadata_config.mode")),
        workload_identity=bool(get_path(c, "workload_identity_config.workload_pool")),
        secure_boot=get_path(cfg, "shielded_instance_config.enable_secure_boot"),
        auto_upgrade=get_path(pool, "management.auto_upgrade"), auto_repair=get_path(pool, "management.auto_repair"))


def collect_gke_node_pools(project, credentials):
    clusters, missing = _gke_clusters(project, credentials)
    out = Collection()
    for c in clusters:
        for pool in get_path(c, "node_pools") or []:
            res = _resource(project, "gke_node_pool", f"{c.name}/{pool.name}", "container.clusters.list",
                            location=c.location, **_pool_props(c, pool))
            res.properties["server_config"] = _gke_server_config(project, credentials, c.location) if c.location else None
            out.resources.append(res)
    if missing:
        out.issues.append(_missing_zone_issue(missing))
    return out


def _gke_check(cid, name, subcategory, severity, rtype, description, why, remediation):
    return register_check(id=cid, name=name, category="GKE", subcategory=subcategory, resource_types=(rtype,),
                          severity=severity, description=description, why_it_matters=why,
                          evidence_requirements="Cluster configuration from container projects.locations.clusters.list.",
                          remediation=remediation)


def _gke_warn(text, res, fields, severity, kind=FindingType.HARDENING, confidence="HIGH"):
    return CheckResult(Status.WARNING, text, evidence_for(res, *fields), severity=severity, kind=kind,
                       confidence=confidence)


@_gke_check("GCP-GKE-001", "GKE control plane has a public endpoint", "Cluster Networking", Severity.LOW, "gke_cluster",
            "The private endpoint is not enabled, so the control plane is reachable at a public address. The API still "
            "requires authentication; this is a hardening recommendation.",
            "A public control-plane endpoint can be reached by anyone who has, or steals, cluster credentials.",
            "Enable the private endpoint, or restrict it with authorized networks (GCP-GKE-002).")
def check_gke_public_endpoint(res):
    v = res.properties["private_endpoint"]
    if v is None:
        return CheckResult(Status.UNKNOWN, "Private cluster configuration was not returned")
    return CheckResult(Status.PASS) if v else _gke_warn("The control plane has a public endpoint", res,
                                                        ("private_endpoint", "endpoint"), Severity.LOW)


@_gke_check("GCP-GKE-002", "GKE control plane is not restricted by authorized networks", "Cluster Networking",
            Severity.MEDIUM, "gke_cluster",
            "On a public endpoint, authorized networks are off (WARNING) or include 0.0.0.0/0 (FAIL, Medium: the API "
            "still requires authentication).",
            "Without authorized networks the control plane accepts connection attempts from any address.",
            "Enable master authorized networks with the address ranges administrators use.")
def check_gke_authorized_networks(res):
    p = res.properties
    if p["private_endpoint"]:
        return CheckResult(Status.NOT_APPLICABLE, "Private endpoint only")
    if p["authorized_networks"] is None:
        return CheckResult(Status.UNKNOWN, "Authorized networks configuration was not returned")
    if not p["authorized_networks"]:
        return _gke_warn("Authorized networks are not enabled on a public control-plane endpoint", res,
                         ("authorized_networks", "private_endpoint"), Severity.MEDIUM, kind=FindingType.POTENTIAL)
    if "0.0.0.0/0" in p["authorized_cidrs"]:
        return CheckResult(Status.FAIL, "Authorized networks include 0.0.0.0/0, which admits every address",
                           evidence_for(res, "authorized_cidrs"), severity=Severity.MEDIUM)
    return CheckResult(Status.PASS)


@_gke_check("GCP-GKE-003", "GKE network policy enforcement is not enabled", "Cluster Networking", Severity.MEDIUM,
            "gke_cluster", "Neither network policy enforcement nor GKE Dataplane V2 is enabled, so NetworkPolicy objects "
            "would not be enforced. Whether any NetworkPolicy objects exist needs the Kubernetes API and is not assessed.",
            "Without an enforcer every pod can reach every other pod.",
            "Enable GKE Dataplane V2 (or network policy enforcement) and define NetworkPolicies.")
def check_gke_network_policy(res):
    p = res.properties
    if p["autopilot"] or p["datapath"] == "ADVANCED_DATAPATH" or p["network_policy_enabled"]:
        return CheckResult(Status.PASS)
    if p["network_policy_enabled"] is None and not p["datapath"]:
        return CheckResult(Status.UNKNOWN, "Network policy configuration was not returned")
    return _gke_warn("No network policy enforcer (network policy off, Dataplane V2 not used)", res,
                     ("network_policy_enabled", "datapath"), Severity.MEDIUM)


@_gke_check("GCP-GKE-004", "GKE legacy ABAC is enabled", "Authentication", Severity.HIGH, "gke_cluster",
            "Legacy attribute-based access control is enabled, which grants broad static permissions outside RBAC.",
            "Legacy ABAC gives every authenticated user and service account in the cluster wide access.",
            "Disable legacy ABAC and use RBAC.")
def check_gke_abac(res):
    v = res.properties["legacy_abac"]
    if v is None:
        return CheckResult(Status.UNKNOWN, "Legacy ABAC setting was not returned")
    return CheckResult(Status.FAIL, "Legacy ABAC is enabled", evidence_for(res, "legacy_abac")) if v \
        else CheckResult(Status.PASS)


@_gke_check("GCP-GKE-005", "GKE legacy authentication is enabled", "Authentication", Severity.HIGH, "gke_cluster",
            "Basic authentication (a static username and password) is configured (FAIL), or a client certificate is "
            "issued (WARNING, Medium). Credential values are never stored.",
            "Static credentials do not expire and are not tied to an IAM identity.",
            "Remove basic authentication and client certificates; authenticate with IAM.")
def check_gke_legacy_auth(res):
    p = res.properties
    if p["basic_auth"] is None:
        return CheckResult(Status.UNKNOWN, "Master authentication settings were not returned")
    if p["basic_auth"]:
        return CheckResult(Status.FAIL, "Basic authentication is configured", evidence_for(res, "basic_auth"))
    if p["client_certificate"]:
        return _gke_warn("A client certificate is issued for the cluster", res, ("client_certificate",),
                         Severity.MEDIUM, kind=FindingType.POTENTIAL)
    return CheckResult(Status.PASS)


@_gke_check("GCP-GKE-006", "GKE Workload Identity is not configured", "Workload Identity", Severity.MEDIUM, "gke_cluster",
            "No workload pool is configured. Whether workloads actually use Workload Identity needs the Kubernetes API "
            "and is not assessed. Autopilot always enables it.",
            "Without Workload Identity, pods use the node's service account and can reach the metadata server.",
            "Enable Workload Identity and bind Kubernetes service accounts to dedicated IAM service accounts.")
def check_gke_workload_identity(res):
    p = res.properties
    if p["autopilot"]:
        return CheckResult(Status.NOT_APPLICABLE, "Autopilot cluster: always enabled")
    if p["workload_pool"] is None:
        return CheckResult(Status.UNKNOWN, "Workload Identity configuration was not returned")
    return CheckResult(Status.PASS) if p["workload_pool"] else _gke_warn(
        "Workload Identity is not configured", res, ("workload_pool",), Severity.MEDIUM)


def _pool_na(res):
    if res.properties["autopilot"]:
        return CheckResult(Status.NOT_APPLICABLE, "Autopilot: node configuration is managed by Google")
    return None


@_gke_check("GCP-GKE-007", "GKE node pool uses the default Compute Engine service account", "Workload Identity",
            Severity.MEDIUM, "gke_node_pool",
            "The node pool runs as the default Compute Engine service account, which typically holds the Editor role.",
            "Every pod that can reach the node's credentials inherits the default account's broad access.",
            "Create a minimal node service account (roles/container.defaultNodeServiceAccount) and use it for node pools.")
def check_gke_pool_default_sa(res):
    na = _pool_na(res)
    if na:
        return na
    return _gke_warn(f"Node pool runs as {res.properties['service_account']}", res, ("service_account",),
                     Severity.MEDIUM, kind=FindingType.POTENTIAL) if res.properties["default_sa"] else CheckResult(Status.PASS)


@_gke_check("GCP-GKE-008", "GKE node pool has broad OAuth scopes", "Workload Identity", Severity.MEDIUM, "gke_node_pool",
            "The node pool's OAuth scopes include cloud-platform or another broad scope. High only together with the "
            "default service account and without the GKE metadata server; never a failure on its own, because IAM "
            "still limits what the account can do.",
            "Broad scopes let the node's credentials use every API the service account is allowed to.",
            "Use the cloud-platform scope only with a minimal service account, or reduce the scopes.")
def check_gke_pool_scopes(res):
    na = _pool_na(res)
    if na:
        return na
    p = res.properties
    broad = [s for s in p["scopes"] if s in GKE_BROAD_SCOPES]
    if not broad:
        return CheckResult(Status.PASS)
    high = FULL_ACCESS_SCOPE in broad and p["default_sa"] and p["metadata_mode"] != "GKE_METADATA"
    return _gke_warn(f"Broad scope(s): {', '.join(s.rsplit('/', 1)[-1] for s in broad)}"
                     + (" with the default service account and without the GKE metadata server" if high else ""),
                     res, ("scopes", "service_account", "metadata_mode"),
                     Severity.HIGH if high else Severity.MEDIUM, kind=FindingType.POTENTIAL)


@_gke_check("GCP-GKE-009", "GKE Shielded GKE nodes disabled", "Node Security", Severity.LOW, "gke_cluster",
            "Shielded GKE nodes are not enabled on the cluster. A hardening recommendation.",
            "Shielded nodes give verifiable node identity and integrity, which makes node impersonation harder.",
            "Enable Shielded GKE nodes.")
def check_gke_shielded(res):
    p = res.properties
    if p["autopilot"]:
        return CheckResult(Status.NOT_APPLICABLE, "Autopilot: always enabled")
    if p["shielded_nodes"] is None:
        return CheckResult(Status.UNKNOWN, "Shielded nodes setting was not returned")
    return CheckResult(Status.PASS) if p["shielded_nodes"] else _gke_warn(
        "Shielded GKE nodes are disabled", res, ("shielded_nodes",), Severity.LOW)


@_gke_check("GCP-GKE-010", "GKE node pool does not use Container-Optimized OS", "Node Security", Severity.LOW,
            "gke_node_pool", "The node image is not COS (for example Ubuntu). Ubuntu is supported; this is a hardening "
            "recommendation. Windows node pools are not applicable.",
            "Container-Optimized OS has a smaller, locked-down footprint with automatic updates.",
            "Use the COS_CONTAINERD image unless the workload needs another.")
def check_gke_pool_image(res):
    na = _pool_na(res)
    if na:
        return na
    image = res.properties["image_type"].upper()
    if not image:
        return CheckResult(Status.UNKNOWN, "Node image type was not returned")
    if image.startswith("WINDOWS"):
        return CheckResult(Status.NOT_APPLICABLE, "Windows node pool")
    return CheckResult(Status.PASS) if image.startswith("COS") else _gke_warn(
        f"Node image is {image}", res, ("image_type",), Severity.LOW)


@_gke_check("GCP-GKE-011", "GKE node pool does not use the GKE metadata server", "Node Security", Severity.MEDIUM,
            "gke_node_pool", "workloadMetadataConfig.mode is GCE_METADATA, so pods can read the node's metadata and "
            "credentials. When the mode is not returned the result is UNKNOWN.",
            "The GKE metadata server hides node credentials and instance metadata from pods.",
            "Enable Workload Identity and set the node pool metadata mode to GKE_METADATA.")
def check_gke_pool_metadata(res):
    na = _pool_na(res)
    if na:
        return na
    mode = res.properties["metadata_mode"]
    if mode == "GKE_METADATA":
        return CheckResult(Status.PASS)
    if mode == "GCE_METADATA":
        return _gke_warn("Node pool exposes the Compute Engine metadata server to pods", res, ("metadata_mode",),
                         Severity.MEDIUM)
    return CheckResult(Status.UNKNOWN, "The node pool metadata mode was not returned")


@_gke_check("GCP-GKE-012", "GKE cluster is not enrolled in a release channel", "Lifecycle", Severity.LOW, "gke_cluster",
            "No release channel. A hardening recommendation.",
            "Release channels keep the control plane and nodes on supported, patched versions automatically.",
            "Enroll the cluster in the REGULAR or STABLE release channel.")
def check_gke_release_channel(res):
    channel = res.properties["release_channel"]
    if channel in ("RAPID", "REGULAR", "STABLE", "EXTENDED"):
        return CheckResult(Status.PASS)
    return _gke_warn("The cluster is not in a release channel", res, ("release_channel",), Severity.LOW)


@_gke_check("GCP-GKE-013", "GKE node auto-upgrade or auto-repair disabled", "Lifecycle", Severity.LOW, "gke_node_pool",
            "management.autoUpgrade or management.autoRepair is off on the node pool. A hardening recommendation.",
            "Without auto-upgrade nodes fall behind on security patches; without auto-repair failed nodes linger.",
            "Enable auto-upgrade and auto-repair on node pools.")
def check_gke_pool_management(res):
    na = _pool_na(res)
    if na:
        return na
    p = res.properties
    if p["auto_upgrade"] is None or p["auto_repair"] is None:
        return CheckResult(Status.UNKNOWN, "Node pool management settings were not returned")
    off = [n for n, v in (("auto-upgrade", p["auto_upgrade"]), ("auto-repair", p["auto_repair"])) if not v]
    return _gke_warn(f"{' and '.join(off)} disabled", res, ("auto_upgrade", "auto_repair"), Severity.LOW) if off \
        else CheckResult(Status.PASS)


@register_check(
    id="GCP-GKE-014", name="GKE version is no longer offered", category="GKE", subcategory="Lifecycle",
    resource_types=("gke_cluster", "gke_node_pool"), severity=Severity.MEDIUM, confidence="MEDIUM",
    description="The control-plane or node-pool minor version is not among the valid versions the GKE API offers for the "
                "location (getServerConfig). Versions are compared by minor version. When the server configuration "
                "cannot be read the result is UNKNOWN.",
    why_it_matters="A version GKE no longer offers is at or near the end of support and stops receiving security patches.",
    evidence_requirements="Cluster and node-pool versions; valid versions from container projects.locations.getServerConfig.",
    remediation="Upgrade the control plane and node pools to a supported version, ideally through a release channel.")
def check_gke_version(res):
    p = res.properties
    version = p["master_version"] if res.type == "gke_cluster" else p["version"]
    if not version:
        return CheckResult(Status.UNKNOWN, "The version was not returned")
    cfg = p.get("server_config")
    if cfg is None:
        return CheckResult(Status.UNKNOWN, "Valid versions could not be read (getServerConfig)")
    masters, nodes, channels = cfg
    valid = list(masters) + [v for vs in channels.values() for v in vs] + (list(nodes) if res.type == "gke_node_pool" else [])
    if not valid:
        return CheckResult(Status.UNKNOWN, "The server configuration listed no valid versions")
    if _minor(version) in {_minor(v) for v in valid}:
        return CheckResult(Status.PASS)
    return CheckResult(Status.WARNING, f"Version {version} (minor {_minor(version)}) is not among the versions GKE offers "
                                       f"for this location", evidence_for(res, "master_version" if res.type == "gke_cluster"
                                                                          else "version"),
                       severity=Severity.MEDIUM, kind=FindingType.POTENTIAL, confidence="MEDIUM")


@_gke_check("GCP-GKE-015", "GKE Binary Authorization is not enabled", "Supply Chain", Severity.LOW, "gke_cluster",
            "Binary Authorization evaluation is disabled. The policy content is not read. A hardening recommendation.",
            "Binary Authorization ensures only trusted, attested images are deployed.",
            "Enable Binary Authorization with a project policy.")
def check_gke_binauthz(res):
    mode = res.properties["binary_authorization"]
    if not mode:
        return CheckResult(Status.UNKNOWN, "Binary Authorization setting was not returned")
    if mode in ("DISABLED", "EVALUATION_MODE_UNSPECIFIED"):
        return _gke_warn("Binary Authorization is not enabled", res, ("binary_authorization",), Severity.LOW)
    return CheckResult(Status.PASS)


@_gke_check("GCP-GKE-016", "GKE secrets are not encrypted with a customer-managed key", "Encryption", Severity.LOW,
            "gke_cluster", "Application-layer secrets encryption (databaseEncryption) is not ENCRYPTED. Secrets are "
            "still encrypted at rest by default; this is a hardening recommendation.",
            "Application-layer encryption with a Cloud KMS key protects Kubernetes secrets in etcd with a key you control.",
            "Enable application-layer secrets encryption with a Cloud KMS key.")
def check_gke_secrets(res):
    state = res.properties["secrets_encryption"]
    if not state:
        return CheckResult(Status.UNKNOWN, "Secrets encryption setting was not returned")
    if state == "ENCRYPTED":
        return CheckResult(Status.PASS)
    return _gke_warn(f"Application-layer secrets encryption is {state}", res, ("secrets_encryption",), Severity.LOW)


@_gke_check("GCP-GKE-017", "GKE logging or monitoring is disabled", "Logging and Monitoring", Severity.MEDIUM,
            "gke_cluster", "The logging or monitoring service is 'none'. A hardening recommendation.",
            "Without cluster logs and metrics, incidents cannot be detected or investigated.",
            "Enable Cloud Logging and Cloud Monitoring for the cluster.")
def check_gke_logging(res):
    p = res.properties
    if not p["logging_service"] and not p["monitoring_service"]:
        return CheckResult(Status.UNKNOWN, "Logging and monitoring settings were not returned")
    off = [n for n, v in (("logging", p["logging_service"]), ("monitoring", p["monitoring_service"])) if v == "none"]
    return _gke_warn(f"Cluster {' and '.join(off)} disabled", res, ("logging_service", "monitoring_service"),
                     Severity.MEDIUM) if off else CheckResult(Status.PASS)


@_gke_check("GCP-GKE-018", "GKE security posture dashboard is disabled", "Security Posture", Severity.LOW, "gke_cluster",
            "securityPostureConfig.mode is DISABLED. A hardening recommendation.",
            "The security posture feature reports workload configuration and vulnerability issues.",
            "Enable the security posture (BASIC or ENTERPRISE).")
def check_gke_posture(res):
    mode = res.properties["security_posture"]
    if not mode or mode == "MODE_UNSPECIFIED":
        return CheckResult(Status.UNKNOWN, "Security posture setting was not returned")
    return _gke_warn("Security posture is disabled", res, ("security_posture",), Severity.LOW) if mode == "DISABLED" \
        else CheckResult(Status.PASS)


def _gke_extra_columns(p):
    def yn(v):
        return UNKNOWN if v is None else v
    return [yn(p["autopilot"]), yn(p["private_endpoint"]),
            UNKNOWN if p["authorized_networks"] is None else (", ".join(p["authorized_cidrs"]) or "Enabled (none listed)")
            if p["authorized_networks"] else "Disabled",
            p["datapath"] or UNKNOWN, p["release_channel"] or "None", yn(p["legacy_abac"]),
            yn(p["client_certificate"]), p["binary_authorization"] or UNKNOWN, p["secrets_encryption"] or UNKNOWN,
            yn(p["shielded_nodes"]), f"logging={p['logging_service'] or '?'}; monitoring={p['monitoring_service'] or '?'}",
            p["security_posture"] or UNKNOWN, GKE_NOT_ASSESSED]


def render_gke_node_pool(i, r, sev, st, cm):
    p = r.properties

    def yn(v):
        return UNKNOWN if v is None else v
    return [i, r.project, p["cluster"], p["pool"], r.location or "-", p["version"] or "-", p["image_type"] or "-",
            p["service_account"], ", ".join(s.rsplit("/", 1)[-1] for s in p["scopes"]) or "-",
            yn(p["secure_boot"]), p["metadata_mode"] or UNKNOWN, yn(p["auto_upgrade"]), yn(p["auto_repair"]),
            sev, st, cm, ""]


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
    # Phase 4, Integration 1
    "GCP-IAM-017": dict(docs=_G + "asset-inventory/docs/searching-iam-policies"),
    "GCP-NET-017": dict(docs=_G + "firewall/docs/firewall-policies-rule-eval-order"),
    "GCP-ORG-001": dict(docs=_G + "resource-manager/docs/organization-policy/restricting-service-accounts",
                        warning_kind=FindingType.HARDENING),
    "GCP-ORG-002": dict(docs=_G + "compute/docs/ip-addresses/configure-static-external-ip-address",
                        warning_kind=FindingType.HARDENING),
    "GCP-ORG-003": dict(docs=_G + "storage/docs/public-access-prevention", warning_kind=FindingType.HARDENING),
    "GCP-ORG-004": dict(docs=_G + "resource-manager/docs/organization-policy/restricting-domains",
                        warning_kind=FindingType.HARDENING),
    "GCP-ORG-005": dict(docs=_G + "compute/docs/oslogin/manage-oslogin-in-an-org", warning_kind=FindingType.HARDENING),
    "GCP-ORG-006": dict(docs=_G + "sql/docs/mysql/connection-org-policy", warning_kind=FindingType.HARDENING),
    "GCP-SQL-001": dict(docs=_G + "sql/docs/mysql/configure-ip"),
    "GCP-SQL-002": dict(docs=_G + "sql/docs/mysql/authorize-networks"),
    "GCP-SQL-003": dict(docs=_G + "sql/docs/mysql/configure-ssl-instance"),
    "GCP-SQL-004": dict(docs=_G + "sql/docs/mysql/backup-recovery/backups", warning_kind=FindingType.HARDENING),
    "GCP-SQL-005": dict(docs=_G + "sql/docs/mysql/backup-recovery/pitr", warning_kind=FindingType.HARDENING),
    "GCP-SQL-006": dict(docs=_G + "sql/docs/mysql/deletion-protection", warning_kind=FindingType.HARDENING),
    "GCP-SQL-007": dict(docs=_G + "sql/docs/mysql/flags"),
    "GCP-SQL-008": dict(docs=_G + "sql/docs/postgres/flags", warning_kind=FindingType.HARDENING),
    "GCP-SQL-009": dict(docs=_G + "sql/docs/sqlserver/flags"),
    "GCP-SQL-010": dict(docs=_G + "sql/docs/mysql/iam-authentication", warning_kind=FindingType.HARDENING),
    "GCP-SQL-011": dict(docs=_G + "sql/docs/mysql/cmek", warning_kind=FindingType.HARDENING),
    "GCP-GKE-001": dict(docs=_G + "kubernetes-engine/docs/concepts/network-isolation", warning_kind=FindingType.HARDENING),
    "GCP-GKE-002": dict(docs=_G + "kubernetes-engine/docs/how-to/authorized-networks"),
    "GCP-GKE-003": dict(docs=_G + "kubernetes-engine/docs/how-to/network-policy", warning_kind=FindingType.HARDENING),
    "GCP-GKE-004": dict(docs=_G + "kubernetes-engine/docs/how-to/hardening-your-cluster"),
    "GCP-GKE-005": dict(docs=_G + "kubernetes-engine/docs/how-to/hardening-your-cluster"),
    "GCP-GKE-006": dict(docs=_G + "kubernetes-engine/docs/how-to/workload-identity", warning_kind=FindingType.HARDENING),
    "GCP-GKE-007": dict(docs=_G + "kubernetes-engine/docs/how-to/service-accounts", group_by="cluster"),
    "GCP-GKE-008": dict(docs=_G + "kubernetes-engine/docs/how-to/access-scopes", group_by="cluster"),
    "GCP-GKE-009": dict(docs=_G + "kubernetes-engine/docs/how-to/shielded-gke-nodes", warning_kind=FindingType.HARDENING),
    "GCP-GKE-010": dict(docs=_G + "kubernetes-engine/docs/concepts/node-images", warning_kind=FindingType.HARDENING,
                        group_by="cluster"),
    "GCP-GKE-011": dict(docs=_G + "kubernetes-engine/docs/how-to/protecting-cluster-metadata",
                        warning_kind=FindingType.HARDENING, group_by="cluster"),
    "GCP-GKE-012": dict(docs=_G + "kubernetes-engine/docs/concepts/release-channels", warning_kind=FindingType.HARDENING),
    "GCP-GKE-013": dict(docs=_G + "kubernetes-engine/docs/how-to/node-auto-upgrades", warning_kind=FindingType.HARDENING,
                        group_by="cluster"),
    "GCP-GKE-014": dict(docs=_G + "kubernetes-engine/versioning"),
    "GCP-GKE-015": dict(docs=_G + "binary-authorization/docs/setting-up", warning_kind=FindingType.HARDENING),
    "GCP-GKE-016": dict(docs=_G + "kubernetes-engine/docs/how-to/encrypting-secrets", warning_kind=FindingType.HARDENING),
    "GCP-GKE-017": dict(docs=_G + "kubernetes-engine/docs/concepts/about-logs", warning_kind=FindingType.HARDENING),
    "GCP-GKE-018": dict(docs=_G + "kubernetes-engine/docs/concepts/about-security-posture-dashboard",
                        warning_kind=FindingType.HARDENING),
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
            _applies_to(r), _exposure_label(r), p.get("effective_verdict") or "-", p.get("effective_detail") or "-",
            sev, st, cm, ""]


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
            UNKNOWN if pool is None else bool(pool), p["nodes"], p["status"], sev, st, cm, ""] + _gke_extra_columns(p)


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
    ServiceSpec("gke", "GKE", collect_gke, render_gke,
                ("GCP-GKE-001", "GCP-GKE-002", "GCP-GKE-003", "GCP-GKE-004", "GCP-GKE-005", "GCP-GKE-006",
                 "GCP-GKE-009", "GCP-GKE-012", "GCP-GKE-014", "GCP-GKE-015", "GCP-GKE-016", "GCP-GKE-017",
                 "GCP-GKE-018")),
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
    # Phase 4, Integration 1: effective controls, Cloud SQL and GKE depth
    ServiceSpec("org_policies", "Org Policies", collect_org_policies, render_org_policy,
                tuple(f"GCP-ORG-00{n}" for n in range(1, 7))),
    ServiceSpec("public_iam_sweep", "Public IAM Sweep", collect_public_iam_sweep, render_public_binding,
                ("GCP-IAM-017",)),
    ServiceSpec("firewall_policies", "Firewall Policies", collect_firewall_policies, render_firewall_policy,
                ("GCP-NET-017",)),
    ServiceSpec("cloud_sql", "Cloud SQL", collect_cloud_sql, render_cloud_sql,
                tuple(f"GCP-SQL-{n:03d}" for n in range(1, 12))),
    ServiceSpec("gke_node_pools", "GKE Node Pools", collect_gke_node_pools, render_gke_node_pool,
                ("GCP-GKE-007", "GCP-GKE-008", "GCP-GKE-010", "GCP-GKE-011", "GCP-GKE-013", "GCP-GKE-014")),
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
            for c, r in results:
                _apply_effective_context(c, res, r)
            _apply_org_context(results, project, credentials)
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
    if "org_policies" in selected:          # organization policy notes are only added when that service runs
        _MEMO.get(("org_enabled", id(credentials), project), lambda: True)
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
        rows = run_service(SERVICES[key], project, credentials).rows
        width = LAYOUTS[key].legacy_width
        return [r[:width] if width and len(r) > width else r for r in rows]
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
    "monitoring_api": "API", "org_policy": "organization policy constraint", "cai_public_binding": "public IAM binding",
    "cai_sweep": "public IAM sweep", "firewall_policy_rule": "firewall policy rule",
    "cloud_sql_instance": "Cloud SQL instance", "gke_cluster": "GKE cluster", "gke_node_pool": "GKE node pool"}
GROUP_LABELS = {"network": "VPC", "cluster": "GKE cluster"}
# Pseudo-resources that describe policy entries or service state, not inventory.
NON_INVENTORY_TYPES = ("iam_binding", "iam_principal", "logging_api", "monitoring_api", "org_policy",
                       "cai_public_binding", "cai_sweep", "firewall_policy_rule")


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
                           "why": f.why_it_matters, "recommendation": f.recommendation, "docs": f.docs_url,
                           "verdict": f.verdict}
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
    "GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016", "GCP-RUN-001",
    "GCP-IAM-017", "GCP-NET-017", "GCP-SQL-002"})
OBSERVATION_LIMIT = 5

OBSERVATION_THEMES = {
    "public-buckets": dict(
        checks=("GCP-STORAGE-001", "GCP-STORAGE-002"),
        title="Cloud Storage buckets grant access to the public",
        why="Objects in these buckets may be readable or writable by anyone.",
        action="Remove public principals from the bucket policy or ACL and enforce public access prevention."),
    "internet-exposure": dict(
        checks=("GCP-NET-002", "GCP-NET-003", "GCP-NET-004", "GCP-NET-005", "GCP-NET-016", "GCP-COMPUTE-001",
                "GCP-NET-017"),
        title="Virtual machines are exposed to the internet through firewall rules or external IP addresses",
        why="Open administrative, database or all-port access on an internet-facing VM is a common way in. "
            "Reachability was not verified: the effective firewall verdict is configuration analysis of the rules and "
            "policies the API returned, not a connection test.",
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
    "public-resources": dict(
        checks=("GCP-IAM-017",),
        title="Other resources grant access to the public",
        why="A public IAM binding lets anyone (or any Google account) use the role on the resource. The data comes from "
            "Cloud Asset Inventory, which can be about 36 hours behind.",
        action="Remove allUsers and allAuthenticatedUsers from resource policies unless public access is intended."),
    "sql-exposure": dict(
        checks=("GCP-SQL-001", "GCP-SQL-002", "GCP-SQL-003", "GCP-SQL-007", "GCP-SQL-009"),
        title="Cloud SQL instances are exposed or accept weaker connections",
        why="A public database endpoint with broad authorized networks or unencrypted connections widens who can try "
            "to connect. Database authentication still applies.",
        action="Prefer private IP or the Cloud SQL Auth Proxy, narrow authorized networks and require encrypted connections."),
    "sql-hardening": dict(
        checks=("GCP-SQL-004", "GCP-SQL-005", "GCP-SQL-006", "GCP-SQL-008", "GCP-SQL-010", "GCP-SQL-011"),
        title="Cloud SQL instances lack recommended resilience and hardening settings",
        why="Backups, point-in-time recovery, deletion protection, logging and IAM authentication limit the impact of "
            "mistakes and attacks. They are recommendations, not vulnerabilities.",
        action="Enable backups, point-in-time recovery and deletion protection, and use IAM database authentication."),
    "gke-access": dict(
        checks=("GCP-GKE-001", "GCP-GKE-002", "GCP-GKE-004", "GCP-GKE-005"),
        title="GKE control planes are reachable broadly or allow legacy authentication",
        why="A broadly reachable control plane or static credentials make stolen or guessed credentials more useful.",
        action="Restrict the control plane with authorized networks or a private endpoint and remove legacy authentication."),
    "gke-identity": dict(
        checks=("GCP-GKE-006", "GCP-GKE-007", "GCP-GKE-008", "GCP-GKE-011"),
        title="GKE workloads may inherit broad node credentials",
        why="Without Workload Identity and the GKE metadata server, pods can use the node's service account and scopes.",
        action="Enable Workload Identity, use minimal node service accounts and the GKE metadata server."),
    "gke-hardening": dict(
        checks=("GCP-GKE-003", "GCP-GKE-009", "GCP-GKE-010", "GCP-GKE-012", "GCP-GKE-013", "GCP-GKE-014",
                "GCP-GKE-015", "GCP-GKE-016", "GCP-GKE-017", "GCP-GKE-018"),
        title="GKE clusters lack recommended hardening and lifecycle settings",
        why="Network policy enforcement, shielded nodes, release channels, supported versions and logging reduce the "
            "attack surface and keep clusters patched.",
        action="Enroll clusters in a release channel, enable auto-upgrade, shielded nodes and network policy enforcement."),
    "org-policy": dict(
        checks=tuple(f"GCP-ORG-00{n}" for n in range(1, 7)),
        title="Preventive organization policies are not enforced where related exposure exists",
        why="Organization policies stop risky configurations from being created. They do not fix existing resources.",
        action="Enforce the listed constraints at the organization or folder, with exceptions where needed."),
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
    # An effective verdict of BLOCKED (a higher rule denies the traffic) removes the exposure boost; the configured
    # finding keeps its status and severity.
    if row["status"] == Status.FAIL and row["id"] in EXPOSURE_CHECKS and row.get("verdict") != Verdict.BLOCKED:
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
    limitations.append("Firewall findings describe rule configuration and VM applicability. The effective verdict next "
                       "to them is evaluated from the rules and policies the effective firewall API returned for running "
                       "VMs with an external IP; it is configuration analysis, not tested reachability.")
    limitations.append("Only the project's effective organization policy for 11 constraints is read (not folder or "
                       "organization policies), Google Workspace controls are not assessed, and dormancy results from "
                       "Policy Analyzer are inferences from a bounded observation window.")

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
              "vpc", "firewall_rules", "firewall_policies", "subnets", "load_balancers",
              "compute", "disks", "snapshots_images", "storage", "cloud_sql", "gke", "gke_node_pools",
              "logging_monitoring", "org_policies")
TAB_COLORS = {"summary": NAVY, "identity": "2F6DB5", "network": "1F8A70", "compute": "7B5EA7", "storage": "C77C0E",
              "platform": "5F6B7A"}
_TAB_OF = {**dict.fromkeys(("iam", "iam_principals", "service_accounts", "service_account_keys", "org_policies"),
                            "identity"),
           **dict.fromkeys(("vpc", "firewall_rules", "firewall_policies", "subnets", "load_balancers"), "network"),
           **dict.fromkeys(("compute", "disks", "snapshots_images"), "compute"),
           **dict.fromkeys(("storage", "cloud_sql"), "storage"),
           **dict.fromkeys(("gke", "gke_node_pools", "logging_monitoring"), "platform")}
_FIXED_WIDTH = {"s.no": 7, "#": 6, "project": 22, "severity": 15, "status": 15, "result": 14, "comment": 72,
                "customer comment": 30, "detail": 62, "evidence": 56, "why it matters": 56, "recommendation": 56,
                "documentation": 24, "finding": 44, "resource / scope": 36, "location(s)": 30, "finding type": 26,
                "confidence": 13, "category": 14, "finding id": 18, "affected": 10, "cause": 28, "service": 22,
                "resources": 11, "checks run": 11, "assessed": 11, "findings": 10, "not assessed": 13,
                "not applicable": 14, "resources inventoried": 14, "resource assessments": 14, "check results": 11,
                "flagged results": 11}
_WRAP_HEADERS = {"comment", "detail", "evidence", "why it matters", "recommendation", "finding", "resource / scope",
                 "location(s)", "cause", "roles", "conditional roles", "unassessed roles", "escalation paths",
                 "sources / destinations", "protocols / ports", "applies to", "exposure", "service account",
                 "effective detail", "authorized networks", "oauth scopes", "values", "kubernetes-level controls"}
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
