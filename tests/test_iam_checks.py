"""Unit tests for the Phase 2 check evaluation logic (no API access)."""
from datetime import datetime, timezone

import pytest

NOW = datetime(2025, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def fixed_clock(scanner, monkeypatch):
    monkeypatch.setattr(scanner, "_utcnow", lambda: NOW)
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ())


def res(scanner, rtype, errors=None, project="proj-a", **props):
    r = scanner.CloudResource(id=f"gcp://{project}/{rtype}/x", type=rtype, name="x", project=project,
                              source="test", properties=props)
    r.errors = errors or {}
    return r


def principal(scanner, member, grants, perms=(), cperms=(), unreadable=(), errors=None, project="proj-a"):
    g = [{"role": r, "conditional": c, "condition": "t" if c else None} for r, c in grants]
    return res(scanner, "iam_principal", errors=errors, project=project, member=member,
               member_type=member.split(":")[0], grants=g, permissions=set(perms),
               conditional_permissions=set(cperms) - set(perms), unreadable_roles=list(unreadable))


def run(scanner, cid, r):
    return scanner.CHECKS[cid].evaluate(r)


def issue(scanner, kind="PERMISSION_DENIED"):
    return scanner.CollectionIssue(kind, "denied")


# ------------------------------------------------------------------ helpers

def test_escalation_paths_requires_actas_for_combinations(scanner):
    assert scanner.escalation_paths(["compute.instances.create"]).combinations == {}
    assert scanner.escalation_paths(["iam.serviceAccounts.actAs"]).combinations == {}
    p = scanner.escalation_paths(["iam.serviceAccounts.actAs", "compute.instances.create"])
    assert list(p.combinations.values()) == [["iam.serviceAccounts.actAs", "compute.instances.create"]]


def test_escalation_paths_direct_and_impersonation(scanner):
    p = scanner.escalation_paths(["iam.serviceAccountKeys.create", "iam.serviceAccounts.signJwt", "x.y.z"])
    assert list(p.direct.values()) == [["iam.serviceAccountKeys.create"]]
    assert p.impersonation == ["iam.serviceAccounts.signJwt"]


@pytest.mark.parametrize("value,expected", [
    ("2024-05-06T07:08:09Z", (2024, 5, 6, 7, 8, 9)),
    ("2024-05-06T07:08:09.123456789Z", (2024, 5, 6, 7, 8, 9)),
    ("2024-05-06T07:08:09+05:30", (2024, 5, 6, 1, 38, 9)),
    ("9999-12-31T23:59:59Z", (9999, 12, 31, 23, 59, 59)),
])
def test_parse_ts(scanner, value, expected):
    ts = scanner.parse_ts(value).astimezone(timezone.utc)
    assert (ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second) == expected


@pytest.mark.parametrize("bad", [None, "", "yesterday", "2024-13-45T00:00:00Z"])
def test_parse_ts_rejects_garbage(scanner, bad):
    assert scanner.parse_ts(bad) is None


@pytest.mark.parametrize("email,kind", [
    ("123456-compute@developer.gserviceaccount.com", "default_compute"),
    ("my-proj@appspot.gserviceaccount.com", "default_appengine"),
    ("service-123@gcp-sa-pubsub.iam.gserviceaccount.com", "google_agent"),
    ("service-123@compute-system.iam.gserviceaccount.com", "google_agent"),
    ("123@cloudservices.gserviceaccount.com", "google_agent"),
    ("app@proj-a.iam.gserviceaccount.com", "user_managed"),
    ("someone@example.com", "other"),
])
def test_sa_kind(scanner, email, kind):
    assert scanner.sa_kind(email) == kind


def test_domain_state(scanner, monkeypatch):
    s = scanner.domain_state
    assert s("user:a@gmail.com") == "consumer" and s("user:a@GoogleMail.com") == "consumer"
    assert s("user:a@example.com") == "not_assessed"
    assert s("serviceAccount:x@p.iam.gserviceaccount.com") == "n/a" and s("allUsers") == "n/a"
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("example.com",))
    assert s("user:a@example.com") == "allowed" and s("group:g@EXAMPLE.com") == "allowed"
    assert s("domain:example.com") == "allowed" and s("user:a@other.org") == "outside"
    assert s("user:a@gmail.com") == "consumer"                  # personal accounts are flagged even with an allow-list
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("gmail.com",))
    assert s("user:a@gmail.com") == "consumer"


# ------------------------------------------------------------------ GCP-IAM-002 (modified) / 003 / 004

def test_iam002_conditional_primitive_role_is_warning_not_fail(scanner):
    r = res(scanner, "iam_binding", member="user:a@example.com", role="roles/owner", has_condition=True,
            condition="expires", condition_expression="request.time < timestamp('2030-01-01T00:00:00Z')")
    out = run(scanner, "GCP-IAM-002", r)
    assert out.status == "WARNING" and out.confidence == "MEDIUM" and "condition not evaluated" in out.comment
    assert out.evidence[-1].attribute == "condition_expression" and "2030" in out.evidence[-1].value


def test_iam002_unconditional_unchanged(scanner):
    r = res(scanner, "iam_binding", member="user:a@example.com", role="roles/editor", has_condition=False)
    out = run(scanner, "GCP-IAM-002", r)
    assert (out.status, out.comment) == ("FAIL", "Privileged role assigned")


@pytest.mark.parametrize("kind,perms,expected", [
    ("predefined", None, "NOT_APPLICABLE"), ("primitive", None, "NOT_APPLICABLE"),
    ("custom", ["storage.objects.get"], "PASS"),
    ("custom", ["iam.serviceAccountKeys.create"], "WARNING"),
    ("custom", ["iam.serviceAccounts.getAccessToken"], "WARNING"),
    ("custom", ["storage.*"], "WARNING"),
    ("custom", None, "UNKNOWN"),
])
def test_iam003_custom_role(scanner, kind, perms, expected):
    r = res(scanner, "iam_binding", role_kind=kind, role_permissions=perms)
    assert run(scanner, "GCP-IAM-003", r).status == expected


def test_iam003_unreadable_custom_role_is_error_not_pass(scanner):
    r = res(scanner, "iam_binding", errors={"role_permissions": issue(scanner)}, role_kind="custom",
            role_permissions=None)
    out = run(scanner, "GCP-IAM-003", r)
    assert out.status == "ERROR" and "Permission denied" in out.comment


@pytest.mark.parametrize("member,expected", [
    ("deleted:user:old@example.com?uid=123", "WARNING"),
    ("deleted:serviceAccount:x@p.iam.gserviceaccount.com?uid=1", "WARNING"),
    ("user:a@example.com", "PASS"),
])
def test_iam004_deleted_principal(scanner, member, expected):
    assert run(scanner, "GCP-IAM-004", res(scanner, "iam_binding", member=member, role="roles/viewer")).status == expected


# ------------------------------------------------------------------ principal checks 005-007

@pytest.mark.parametrize("cid,perms,expected", [
    ("GCP-IAM-005", ["iam.serviceAccountKeys.create"], "WARNING"),
    ("GCP-IAM-005", ["resourcemanager.projects.setIamPolicy"], "WARNING"),
    ("GCP-IAM-005", ["storage.objects.get"], "PASS"),
    ("GCP-IAM-005", ["iam.serviceAccounts.getAccessToken"], "PASS"),          # impersonation is IAM-007
    ("GCP-IAM-006", ["iam.serviceAccounts.actAs", "compute.instances.create"], "WARNING"),
    ("GCP-IAM-006", ["iam.serviceAccounts.actAs"], "PASS"),
    ("GCP-IAM-006", ["compute.instances.create"], "PASS"),
    ("GCP-IAM-007", ["iam.serviceAccounts.signBlob"], "WARNING"),
    ("GCP-IAM-007", ["iam.serviceAccounts.actAs"], "PASS"),
])
def test_principal_path_checks(scanner, cid, perms, expected):
    r = principal(scanner, "user:a@example.com", [("roles/x", False)], perms)
    out = run(scanner, cid, r)
    assert out.status == expected
    if expected == "WARNING":
        assert out.confidence is None and out.evidence[0].attribute == "matched_permissions"


def test_conditional_only_path_is_medium_confidence(scanner):
    r = principal(scanner, "user:a@example.com", [("roles/x", True)], (), ["iam.serviceAccountKeys.create"])
    out = run(scanner, "GCP-IAM-005", r)
    assert out.status == "WARNING" and out.confidence == "MEDIUM" and "conditional" in out.comment


def test_unreadable_roles_never_pass(scanner):
    r = principal(scanner, "user:a@example.com", [("roles/broken", False)], unreadable=["roles/broken"],
                  errors={"permissions": issue(scanner)})
    for cid in ("GCP-IAM-005", "GCP-IAM-006", "GCP-IAM-007"):
        out = run(scanner, cid, r)
        assert out.status == "ERROR" and "roles/broken" in out.comment


def test_known_escalation_wins_over_unreadable_roles(scanner):
    r = principal(scanner, "user:a@example.com", [("roles/a", False), ("roles/broken", False)],
                  ["iam.serviceAccountKeys.create"], unreadable=["roles/broken"],
                  errors={"permissions": issue(scanner)})
    assert run(scanner, "GCP-IAM-005", r).status == "WARNING"


def test_api_disabled_role_read_is_skipped(scanner):
    r = principal(scanner, "user:a@example.com", [("roles/x", False)], unreadable=["roles/x"],
                  errors={"permissions": issue(scanner, "API_DISABLED")})
    assert run(scanner, "GCP-IAM-005", r).status == "SKIPPED"


# ------------------------------------------------------------------ 008 external principals

def test_iam008(scanner, monkeypatch):
    def check(member):
        return run(scanner, "GCP-IAM-008", principal(scanner, member, [("roles/viewer", False)]))
    assert check("user:a@gmail.com").status == "WARNING"
    assert check("user:a@example.com").status == "NOT_APPLICABLE"          # nothing to compare against
    assert check("serviceAccount:x@p.iam.gserviceaccount.com").status == "NOT_APPLICABLE"
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("example.com",))
    assert check("user:a@example.com").status == "PASS"
    out = check("group:g@other.org")
    assert out.status == "WARNING" and "other.org" in out.comment
    assert check("domain:other.org").status == "WARNING"
    assert check("allUsers").status == "NOT_APPLICABLE"


# ------------------------------------------------------------------ 009 cross-project service accounts

def test_iam009(scanner):
    other = "serviceAccount:ci@other-proj.iam.gserviceaccount.com"
    assert run(scanner, "GCP-IAM-009", principal(scanner, other, [("roles/editor", False)])).status == "WARNING"
    assert run(scanner, "GCP-IAM-009", principal(scanner, other, [("roles/x", False)],
                                                 ["iam.serviceAccountKeys.create"])).status == "WARNING"
    assert run(scanner, "GCP-IAM-009", principal(scanner, other, [("roles/x", False)],
                                                 ["storage.objects.get"])).status == "PASS"
    assert run(scanner, "GCP-IAM-009", principal(scanner, other, [("roles/x", False)], (),
                                                 ["iam.serviceAccounts.signJwt"])).confidence == "MEDIUM"
    broken = principal(scanner, other, [("roles/x", False)], unreadable=["roles/x"], errors={"permissions": issue(scanner)})
    assert run(scanner, "GCP-IAM-009", broken).status == "ERROR"
    na = ["serviceAccount:app@proj-a.iam.gserviceaccount.com",                 # same project
          "serviceAccount:service-1@gcp-sa-x.iam.gserviceaccount.com",         # Google-managed agent
          "serviceAccount:1-compute@developer.gserviceaccount.com",            # default SA
          "user:a@example.com"]
    for member in na:
        assert run(scanner, "GCP-IAM-009", principal(scanner, member, [("roles/editor", False)])).status == "NOT_APPLICABLE", member


# ------------------------------------------------------------------ 010 default service account Editor

def test_iam010(scanner):
    compute = "serviceAccount:123-compute@developer.gserviceaccount.com"
    appengine = "serviceAccount:proj-a@appspot.gserviceaccount.com"
    assert run(scanner, "GCP-IAM-010", principal(scanner, compute, [("roles/editor", False)])).status == "FAIL"
    assert run(scanner, "GCP-IAM-010", principal(scanner, appengine, [("roles/editor", False)])).status == "FAIL"
    cond = run(scanner, "GCP-IAM-010", principal(scanner, compute, [("roles/editor", True)]))
    assert cond.status == "WARNING" and cond.confidence == "MEDIUM"
    assert run(scanner, "GCP-IAM-010", principal(scanner, compute, [("roles/viewer", False)])).status == "PASS"
    assert run(scanner, "GCP-IAM-010", principal(scanner, "serviceAccount:a@proj-a.iam.gserviceaccount.com",
                                                 [("roles/editor", False)])).status == "NOT_APPLICABLE"
    assert run(scanner, "GCP-IAM-010", principal(scanner, "user:a@example.com", [("roles/editor", False)])).status == "NOT_APPLICABLE"


# ------------------------------------------------------------------ service account checks

def sa(scanner, errors=None, **props):
    base = dict(disabled=False, user_keys=0, google_keys=1, policy_members=[], activity_checked=True, activity=None)
    base.update(props)
    return res(scanner, "service_account", errors=errors, **base)


def test_iam011_user_managed_keys(scanner):
    assert run(scanner, "GCP-IAM-011", sa(scanner, user_keys=2)).status == "WARNING"
    assert run(scanner, "GCP-IAM-011", sa(scanner, user_keys=0)).status == "PASS"
    out = run(scanner, "GCP-IAM-011", sa(scanner, errors={"user_keys": issue(scanner)}, user_keys=None))
    assert out.status == "ERROR"                       # unreadable keys are never a PASS
    assert run(scanner, "GCP-IAM-011", sa(scanner, user_keys=None)).status == "UNKNOWN"


def key(scanner, errors=None, **props):
    base = dict(disabled=False, created="2024-06-01T00:00:00Z", expires="9999-12-31T23:59:59Z",
                activity_checked=True, activity=None)
    base.update(props)
    return res(scanner, "service_account_key", errors=errors, **base)


@pytest.mark.parametrize("props,expected", [
    (dict(created="2024-12-01T00:00:00Z"), "PASS"),                 # 31 days
    (dict(created="2024-10-03T00:00:00Z"), "PASS"),                 # exactly 90 days
    (dict(created="2024-10-02T00:00:00Z"), "FAIL"),                 # 91 days
    (dict(created="2020-01-01T00:00:00Z", disabled=True), "NOT_APPLICABLE"),
    (dict(created="2020-01-01T00:00:00Z", expires="2024-01-01T00:00:00Z"), "NOT_APPLICABLE"),
    (dict(created=None), "UNKNOWN"),
])
def test_iam012_key_age(scanner, props, expected):
    assert run(scanner, "GCP-IAM-012", key(scanner, **props)).status == expected


def test_iam012_threshold_is_configurable(scanner, monkeypatch):
    monkeypatch.setattr(scanner.SETTINGS, "key_max_age_days", 30)
    assert run(scanner, "GCP-IAM-012", key(scanner, created="2024-11-01T00:00:00Z")).status == "FAIL"


def rec(last=None, start="2024-06-01T07:00:00Z", end="2025-01-01T07:00:00Z"):
    return {"last": last, "start": start, "end": end}


@pytest.mark.parametrize("cid,make", [("GCP-IAM-013", key), ("GCP-IAM-016", sa)])
def test_inactivity_checks(scanner, cid, make):
    def go(**kw):
        return run(scanner, cid, make(scanner, **kw))
    assert go(activity=rec("2024-12-20T07:00:00Z")).status == "PASS"
    out = go(activity=rec("2024-01-02T07:00:00Z"))
    assert out.status == "WARNING" and "364 days ago" in out.comment
    out = go(activity=rec(None))                                      # nothing seen in a 214-day window
    assert out.status == "WARNING" and out.confidence == "MEDIUM"
    assert go(activity=rec(None, start="2024-12-01T07:00:00Z")).status == "UNKNOWN"   # window too short to judge
    assert go(activity=None).status == "UNKNOWN"                      # absent from results: do not infer
    assert go(activity_checked=False).status == "UNKNOWN"
    assert go(errors={"activity": issue(scanner)}).status == "ERROR"
    assert go(errors={"activity": issue(scanner, "API_DISABLED")}).status == "SKIPPED"
    assert go(disabled=True, activity=rec("2020-01-01T07:00:00Z")).status == "NOT_APPLICABLE"


@pytest.mark.parametrize("cid,make", [("GCP-IAM-013", key), ("GCP-IAM-016", sa)])
def test_inactivity_findings_are_qualified_and_never_a_confirmed_failure(scanner, cid, make):
    """Dormancy comes from Policy Analyzer's bounded window. It may be a potential risk, never a FAIL."""
    records = [rec("2000-01-01T07:00:00Z"), rec(None), rec(None, start="2010-01-01T07:00:00Z"), None,
               rec("2024-12-31T07:00:00Z")]
    seen = set()
    for record in records:
        out = run(scanner, cid, make(scanner, activity=record))
        seen.add(out.status)
        assert out.status != "FAIL"
        if out.status == "WARNING":
            assert "Policy Analyzer" in out.comment and scanner.CHECKS[cid].severity == "LOW"
            assert "not confirmed" in out.comment or "inferred" in out.comment
    assert "WARNING" in seen and "PASS" in seen
    assert "never as a confirmed issue" in scanner.CHECKS[cid].description


def test_inactivity_checks_are_advisory(scanner):
    assert scanner.CHECKS["GCP-IAM-013"].advisory and scanner.CHECKS["GCP-IAM-016"].advisory
    assert not scanner.CHECKS["GCP-IAM-011"].advisory


def test_key_expired_not_reported_unused(scanner):
    out = run(scanner, "GCP-IAM-013", key(scanner, expires="2024-01-01T00:00:00Z", activity=rec("2020-01-01T07:00:00Z")))
    assert out.status == "NOT_APPLICABLE"


def test_iam014_sa_policy_public(scanner):
    pub = [{"role": "roles/iam.serviceAccountUser", "member": "allAuthenticatedUsers", "conditional": False}]
    ok = [{"role": "roles/iam.serviceAccountUser", "member": "user:a@example.com", "conditional": False}]
    assert run(scanner, "GCP-IAM-014", sa(scanner, policy_members=pub)).status == "FAIL"
    assert run(scanner, "GCP-IAM-014", sa(scanner, policy_members=ok)).status == "PASS"
    assert run(scanner, "GCP-IAM-014", sa(scanner, policy_members=[])).status == "PASS"
    assert run(scanner, "GCP-IAM-014", sa(scanner, errors={"policy_members": issue(scanner)}, policy_members=None)).status == "ERROR"
    assert run(scanner, "GCP-IAM-014", sa(scanner, policy_members=None)).status == "UNKNOWN"


def test_iam015_external_impersonation(scanner, monkeypatch):
    def members(*pairs):
        return [{"role": r, "member": m, "conditional": False} for r, m in pairs]
    tc = "roles/iam.serviceAccountTokenCreator"
    assert run(scanner, "GCP-IAM-015", sa(scanner, policy_members=members((tc, "user:a@gmail.com")))).status == "WARNING"
    assert run(scanner, "GCP-IAM-015", sa(scanner, policy_members=members((tc, "user:a@example.com")))).status == "PASS"
    assert run(scanner, "GCP-IAM-015", sa(scanner, policy_members=members(("roles/viewer", "user:a@gmail.com")))).status == "PASS"
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("example.com",))
    out = run(scanner, "GCP-IAM-015", sa(scanner, policy_members=members((tc, "group:g@other.org"))))
    assert out.status == "WARNING" and "group:g@other.org" in out.comment
    assert run(scanner, "GCP-IAM-015", sa(scanner, errors={"policy_members": issue(scanner)}, policy_members=None)).status == "ERROR"


# ------------------------------------------------------------------ summarize with advisory checks

def test_row_with_a_finding_lists_the_checks_that_could_not_run(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    fail = scanner.summarize([(C["GCP-IAM-001"], R("FAIL", "Public IAM access")),
                              (C["GCP-IAM-002"], R("ERROR", "Permission denied: roles unreadable"))])
    assert fail == ("CRITICAL", "FAIL", "Public IAM access (not assessed: Permission denied: roles unreadable)")
    warn = scanner.summarize([(C["GCP-NET-001"], R("WARNING", "w")), (C["GCP-IAM-002"], R("SKIPPED", "API not enabled"))])
    assert warn == ("MEDIUM", "WARNING", "w (not assessed: API not enabled)")
    assert scanner.summarize([(C["GCP-IAM-001"], R("PASS")), (C["GCP-IAM-002"], R("ERROR", "e"))]) == \
        ("INFORMATIONAL", "ERROR", "e")                                   # nothing found: unchanged
    assert scanner.summarize([(C["GCP-IAM-001"], R("FAIL", "f")), (C["GCP-IAM-002"], R("UNKNOWN", "u"))])[2] == "f"


def test_advisory_gap_does_not_downgrade_row(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    results = [(C["GCP-IAM-011"], R("PASS")), (C["GCP-IAM-016"], R("ERROR", "activity unavailable"))]
    assert scanner.summarize(results) == ("LOW", "PASS", "")


def test_advisory_warning_still_counts(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    results = [(C["GCP-IAM-011"], R("PASS")), (C["GCP-IAM-016"], R("WARNING", "dormant"))]
    assert scanner.summarize(results) == ("LOW", "WARNING", "dormant")


def test_non_advisory_error_still_wins(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    results = [(C["GCP-IAM-011"], R("ERROR", "keys unreadable")), (C["GCP-IAM-016"], R("PASS"))]
    assert scanner.summarize(results)[1] == "ERROR"


def test_all_advisory_gaps_is_unknown(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    assert scanner.summarize([(C["GCP-IAM-016"], R("UNKNOWN", "x"))])[1] == "UNKNOWN"


def test_memo_computes_once_and_caches_failures(scanner):
    import threading
    memo, calls = scanner.Memo(), []

    def compute():
        calls.append(1)
        return "v"
    threads = [threading.Thread(target=lambda: memo.get("k", compute)) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert calls == [1]

    def boom():
        calls.append(2)
        raise ValueError("denied")
    for _ in range(3):
        with pytest.raises(ValueError):
            memo.get("bad", boom)
    assert calls.count(2) == 1
    memo.clear()
    assert memo.get("k", compute) == "v" and calls.count(1) == 2


def test_summarize_merges_all_comments_of_the_winning_status(scanner):
    C, R = scanner.CHECKS, scanner.CheckResult
    results = [(C["GCP-IAM-005"], R("WARNING", "can rewrite policy")),
               (C["GCP-IAM-009"], R("WARNING", "cross-project service account")),
               (C["GCP-IAM-008"], R("WARNING", "can rewrite policy"))]            # duplicates collapse
    sev, status, comment = scanner.summarize(results)
    assert (sev, status) == ("HIGH", "WARNING")                                   # highest severity among the warnings
    assert comment == "can rewrite policy; cross-project service account"
