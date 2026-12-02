"""Unit tests for the Compute Engine and Cloud Storage checks."""
import pytest

DEFAULT_SA = "123456-compute@developer.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"


def res(scanner, rtype, errors=None, project="proj-a", name="x", **props):
    r = scanner.CloudResource(id=f"gcp://{project}/{rtype}/{name}", type=rtype, name=name, project=project,
                              source="test", properties=props)
    r.errors = errors or {}
    return r


def run(scanner, cid, r):
    return scanner.CHECKS[cid].evaluate(r)


def issue(scanner, kind="PERMISSION_DENIED"):
    return scanner.CollectionIssue(kind, "denied")


def flags(**kw):
    base = {"enable-oslogin": None, "block-project-ssh-keys": None, "serial-port-enable": None,
            "ssh_key_count": 0, "startup_script": False}
    base.update({k.replace("_", "-") if k in ("enable_oslogin", "block_project_ssh_keys", "serial_port_enable") else k: v
                 for k, v in kw.items()})
    return base


def instance(scanner, md=None, project_md="unset", errors=None, **props):
    project_md = flags() if project_md == "unset" else project_md
    base = dict(sa_emails=["vm-sa@proj-a.iam.gserviceaccount.com"], sa_scopes=[], shielded={
        "secure_boot": True, "vtpm": True, "integrity": True}, can_ip_forward=False, public_ips=[],
        md=md or flags(), project_md=project_md)
    base.update(props)
    return res(scanner, "compute_instance", errors=errors, **base)


# ----------------------------------------------------------------------- service accounts

def test_default_service_account_attached(scanner):
    assert run(scanner, "GCP-COMPUTE-002", instance(scanner, sa_emails=[DEFAULT_SA])).status == "WARNING"
    assert run(scanner, "GCP-COMPUTE-002", instance(scanner)).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-002", instance(scanner, sa_emails=[])).status == "PASS"      # nothing attached


def test_default_service_account_with_full_scope(scanner):
    assert run(scanner, "GCP-COMPUTE-003", instance(scanner, sa_emails=[DEFAULT_SA], sa_scopes=[FULL])).status == "FAIL"
    assert run(scanner, "GCP-COMPUTE-003", instance(scanner, sa_emails=[DEFAULT_SA],
                                                    sa_scopes=["https://www.googleapis.com/auth/logging.write"])).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-003", instance(scanner, sa_scopes=[FULL])).status == "PASS"   # dedicated SA: recommended pattern


# ----------------------------------------------------------------------- shielded VM

@pytest.mark.parametrize("cfg,expected,text", [
    ({"secure_boot": True, "vtpm": True, "integrity": True}, "PASS", ""),
    ({"secure_boot": False, "vtpm": True, "integrity": True}, "WARNING", "Secure Boot"),
    ({"secure_boot": True, "vtpm": False, "integrity": True}, "FAIL", "vTPM"),
    ({"secure_boot": True, "vtpm": True, "integrity": False}, "FAIL", "integrity monitoring"),
    ({"secure_boot": False, "vtpm": False, "integrity": False}, "FAIL", "vTPM and integrity monitoring"),
    (None, "WARNING", "No Shielded VM configuration"),
])
def test_shielded_vm(scanner, cfg, expected, text):
    out = run(scanner, "GCP-COMPUTE-004", instance(scanner, shielded=cfg))
    assert out.status == expected and text in out.comment


# ----------------------------------------------------------------------- OS Login / SSH / serial port

def test_os_login_effective_value(scanner):
    check = lambda **kw: run(scanner, "GCP-COMPUTE-005", instance(scanner, **kw)).status    # noqa: E731
    assert check(md=flags(enable_oslogin=True)) == "PASS"
    assert check(md=flags(enable_oslogin=False), project_md=flags(enable_oslogin=True)) == "WARNING"   # instance wins
    assert check(md=flags(), project_md=flags(enable_oslogin=True)) == "PASS"                          # inherits project
    assert check(md=flags(), project_md=flags()) == "WARNING"                                          # unset everywhere
    assert check(md=flags(enable_oslogin=True), project_md=None) == "PASS"     # instance value needs no project data


def test_os_login_unreadable_project_metadata_is_never_a_pass(scanner):
    r = instance(scanner, project_md=None, errors={"project_metadata": issue(scanner)})
    out = run(scanner, "GCP-COMPUTE-005", r)
    assert out.status == "ERROR" and "Permission denied" in out.comment
    assert run(scanner, "GCP-COMPUTE-005", instance(scanner, project_md=None)).status == "UNKNOWN"
    skipped = instance(scanner, project_md=None, errors={"project_metadata": issue(scanner, "API_DISABLED")})
    assert run(scanner, "GCP-COMPUTE-005", skipped).status == "SKIPPED"


def test_project_wide_ssh_keys(scanner):
    keys = flags(ssh_key_count=3)
    out = run(scanner, "GCP-COMPUTE-006", instance(scanner, project_md=keys))
    assert out.status == "WARNING" and "3 project-wide SSH key(s)" in out.comment
    assert run(scanner, "GCP-COMPUTE-006", instance(scanner, project_md=flags())).status == "PASS"       # no project keys
    assert run(scanner, "GCP-COMPUTE-006", instance(scanner, md=flags(block_project_ssh_keys=True),
                                                    project_md=keys)).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-006", instance(scanner, project_md=flags(ssh_key_count=3, enable_oslogin=True))
               ).status == "NOT_APPLICABLE"
    assert run(scanner, "GCP-COMPUTE-006", instance(scanner, project_md=None)).status == "UNKNOWN"


def test_instance_ssh_keys(scanner):
    assert run(scanner, "GCP-COMPUTE-009", instance(scanner, md=flags(ssh_key_count=2))).status == "WARNING"
    assert run(scanner, "GCP-COMPUTE-009", instance(scanner)).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-009", instance(scanner, md=flags(ssh_key_count=2, enable_oslogin=True))
               ).status == "NOT_APPLICABLE"


def test_serial_port(scanner):
    assert run(scanner, "GCP-COMPUTE-007", instance(scanner, md=flags(serial_port_enable=True))).status == "FAIL"
    assert run(scanner, "GCP-COMPUTE-007", instance(scanner, project_md=flags(serial_port_enable=True))).status == "FAIL"
    assert run(scanner, "GCP-COMPUTE-007", instance(scanner, md=flags(serial_port_enable=False),
                                                    project_md=flags(serial_port_enable=True))).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-007", instance(scanner)).status == "PASS"
    assert run(scanner, "GCP-COMPUTE-007", instance(scanner, project_md=None,
                                                    errors={"project_metadata": issue(scanner)})).status == "ERROR"


def test_ip_forwarding(scanner):
    assert run(scanner, "GCP-COMPUTE-008", instance(scanner, can_ip_forward=True)).status == "WARNING"
    assert run(scanner, "GCP-COMPUTE-008", instance(scanner)).status == "PASS"


def test_metadata_flags_keep_no_values(scanner):
    from google.cloud import compute_v1 as gc
    md = gc.Metadata(items=[
        gc.Items(key="enable-oslogin", value="TRUE"), gc.Items(key="serial-port-enable", value="false"),
        gc.Items(key="ssh-keys", value="alice:ssh-rsa AAAASECRETKEY alice\nbob:ssh-rsa AAAASECRET2 bob\n\n"),
        gc.Items(key="startup-script", value="export PASSWORD=hunter2"),
        gc.Items(key="other", value="whatever")])
    out = scanner.metadata_flags(md)
    assert out == {"enable-oslogin": True, "block-project-ssh-keys": None, "serial-port-enable": False,
                   "ssh_key_count": 2, "startup_script": True}
    assert "SECRET" not in str(out) and "hunter2" not in str(out)


# ----------------------------------------------------------------------- disks, snapshots, images

@pytest.mark.parametrize("state,users,expected", [
    ("READY", [], "WARNING"), ("READY", ["vm1"], "PASS"), ("CREATING", [], "NOT_APPLICABLE"),
])
def test_unattached_disk(scanner, state, users, expected):
    assert run(scanner, "GCP-COMPUTE-010", res(scanner, "compute_disk", state=state, attached_to=users)).status == expected


@pytest.mark.parametrize("rtype", ["compute_snapshot", "compute_image"])
def test_public_snapshot_or_image(scanner, rtype):
    kind = "Snapshot" if rtype == "compute_snapshot" else "Image"
    out = run(scanner, "GCP-COMPUTE-011", res(scanner, rtype, kind=kind, public=True, iam_members=["allUsers"]))
    assert out.status == "FAIL" and kind in out.comment
    assert run(scanner, "GCP-COMPUTE-011", res(scanner, rtype, kind=kind, public=False, iam_members=[])).status == "PASS"
    denied = res(scanner, rtype, errors={"public": issue(scanner)}, kind=kind, public=None)
    assert run(scanner, "GCP-COMPUTE-011", denied).status == "ERROR"
    assert run(scanner, "GCP-COMPUTE-011", res(scanner, rtype, kind=kind, public=None)).status == "UNKNOWN"


# ----------------------------------------------------------------------- storage

def bucket(scanner, errors=None, **props):
    base = dict(uniform_access=True, public_access_prevention="enforced", versioning=True, retention_period=None,
                retention_locked=False, logging={"logBucket": "logs"}, iam_members=["user:a@example.com"],
                iam_bindings=[{"role": "roles/storage.admin", "member": "user:a@example.com", "conditional": False}],
                acl_entries=[], default_acl_entries=[])
    base.update(props)
    return res(scanner, "storage_bucket", errors=errors, **base)



def test_storage_public_iam_with_conditions(scanner):
    def public(conditional, role="roles/storage.objectViewer"):
        return bucket(scanner, public_access_prevention=None, iam_members=["allUsers"], iam_bindings=[
            {"role": role, "member": "allUsers", "conditional": conditional}])
    out = run(scanner, "GCP-STORAGE-001", public(False))
    assert out.status == "FAIL" and out.severity == "CRITICAL"
    assert "allUsers hold roles/storage.objectViewer (read objects)" in out.comment
    cond = run(scanner, "GCP-STORAGE-001", public(True))
    assert cond.status == "WARNING" and cond.confidence == "MEDIUM" and "condition not evaluated" in cond.comment
    assert "not established that the bucket is public" in cond.comment
    mixed = bucket(scanner, public_access_prevention=None, iam_members=["allUsers"], iam_bindings=[
        {"role": "roles/storage.objectViewer", "member": "allUsers", "conditional": True},
        {"role": "roles/storage.objectViewer", "member": "allUsers", "conditional": False}])
    assert run(scanner, "GCP-STORAGE-001", mixed).status == "FAIL"
    assert run(scanner, "GCP-STORAGE-001", bucket(scanner)).status == "PASS"


def test_storage_public_iam_depends_on_what_the_role_allows(scanner):
    def public(role):
        return bucket(scanner, public_access_prevention=None, iam_members=["allUsers"], iam_bindings=[
            {"role": role, "member": "allUsers", "conditional": False}])
    assert run(scanner, "GCP-STORAGE-001", public("roles/storage.admin")).severity == "CRITICAL"
    write_only = run(scanner, "GCP-STORAGE-001", public("roles/storage.objectCreator"))
    assert write_only.status == "FAIL" and write_only.severity == "HIGH" and "create objects (no read)" in write_only.comment
    custom = run(scanner, "GCP-STORAGE-001", public("projects/p/roles/mystery"))
    assert custom.status == "WARNING" and "permissions were not assessed" in custom.comment      # never assumes
    assert "so it is not established what the public can do" in custom.comment


def test_storage_public_binding_is_inactive_when_public_access_prevention_is_enforced(scanner):
    r = bucket(scanner, public_access_prevention="enforced", iam_members=["allUsers"], iam_bindings=[
        {"role": "roles/storage.objectViewer", "member": "allUsers", "conditional": False}])
    out = run(scanner, "GCP-STORAGE-001", r)
    assert out.status == "WARNING" and out.kind == "Hardening recommendation" and out.severity == "MEDIUM"
    assert "public access prevention is enforced" in out.comment and "remove it" in out.comment


def test_storage_public_legacy_members_only_evidence_still_fails(scanner):
    r = res(scanner, "storage_bucket", iam_members=["allUsers"])        # no roles, conditions or PAP known
    assert run(scanner, "GCP-STORAGE-001", r).status == "FAIL"


def test_storage_acl_public(scanner):
    fine = dict(uniform_access=False, public_access_prevention=None)
    bucket_acl = run(scanner, "GCP-STORAGE-002", bucket(scanner, **fine, acl_entries=[{"entity": "allUsers", "role": "READER"}]))
    assert bucket_acl.status == "FAIL" and bucket_acl.severity == "CRITICAL"
    assert "Bucket ACL grants READER to allUsers" in bucket_acl.comment
    out = run(scanner, "GCP-STORAGE-002", bucket(scanner, **fine, default_acl_entries=[
        {"entity": "allAuthenticatedUsers", "role": "READER"}]))
    assert out.status == "FAIL" and out.severity == "HIGH" and "on new objects" in out.comment     # future objects only
    assert run(scanner, "GCP-STORAGE-002", bucket(scanner, **fine, acl_entries=[
        {"entity": "project-owners-1", "role": "OWNER"}])).status == "PASS"
    assert run(scanner, "GCP-STORAGE-002", bucket(scanner)).status == "NOT_APPLICABLE"        # uniform access: ACLs off
    unreadable = bucket(scanner, errors={"acl_entries": issue(scanner)}, **fine, acl_entries=None)
    assert run(scanner, "GCP-STORAGE-002", unreadable).status == "ERROR"
    assert run(scanner, "GCP-STORAGE-002", bucket(scanner, **fine, acl_entries=None)).status == "UNKNOWN"
    seen = bucket(scanner, errors={"default_acl_entries": issue(scanner)}, **fine, default_acl_entries=None,
                  acl_entries=[{"entity": "allUsers", "role": "READER"}])
    assert run(scanner, "GCP-STORAGE-002", seen).status == "FAIL"                              # proven exposure still reported


def test_storage_acl_exposure_is_inactive_when_public_access_prevention_is_enforced(scanner):
    r = bucket(scanner, uniform_access=False, public_access_prevention="enforced",
               acl_entries=[{"entity": "allUsers", "role": "READER"}])
    out = run(scanner, "GCP-STORAGE-002", r)
    assert out.status == "WARNING" and out.kind == "Hardening recommendation" and "enforced" in out.comment


def test_iam_and_acl_exposure_are_assessed_separately(scanner):
    """A bucket can be clean in IAM and exposed through an ACL, and the reverse. Each check speaks for its own source."""
    acl_only = bucket(scanner, uniform_access=False, public_access_prevention=None,
                      acl_entries=[{"entity": "allUsers", "role": "READER"}])
    assert run(scanner, "GCP-STORAGE-001", acl_only).status == "PASS"
    assert run(scanner, "GCP-STORAGE-002", acl_only).status == "FAIL"
    iam_only = bucket(scanner, public_access_prevention=None, iam_members=["allUsers"], iam_bindings=[
        {"role": "roles/storage.objectViewer", "member": "allUsers", "conditional": False}])
    assert run(scanner, "GCP-STORAGE-001", iam_only).status == "FAIL"
    assert run(scanner, "GCP-STORAGE-002", iam_only).status == "NOT_APPLICABLE"


def test_storage_public_unreadable_policy_is_never_a_pass(scanner):
    r = bucket(scanner, errors={"iam_members": issue(scanner)}, iam_members=None, iam_bindings=None)
    assert run(scanner, "GCP-STORAGE-001", r).status == "ERROR"


@pytest.mark.parametrize("value,expected", [("enforced", "PASS"), ("inherited", "WARNING"), (None, "WARNING"),
                                            ("unspecified", "WARNING")])
def test_public_access_prevention(scanner, value, expected):
    out = run(scanner, "GCP-STORAGE-003", bucket(scanner, public_access_prevention=value))
    assert out.status == expected
    if expected == "WARNING":
        assert out.confidence is None and scanner.CHECKS["GCP-STORAGE-003"].confidence == "MEDIUM"
        assert "organization policy" in scanner.CHECKS["GCP-STORAGE-003"].description



@pytest.mark.parametrize("value,expected", [(True, "PASS"), (False, "WARNING"), (None, "UNKNOWN")])
def test_uniform_bucket_level_access(scanner, value, expected):
    out = run(scanner, "GCP-STORAGE-004", bucket(scanner, uniform_access=value))
    assert out.status == expected
    if value is False:         # hardening, not exposure: it must say so
        assert "does not make data public" in out.comment and out.severity == "LOW"


def test_disabled_uniform_access_is_medium_only_when_custom_acls_grant_access(scanner):
    r = bucket(scanner, uniform_access=False, acl_entries=[{"entity": "project-owners-1", "role": "OWNER"},
                                                           {"entity": "user-bob@example.com", "role": "READER"}])
    out = run(scanner, "GCP-STORAGE-004", r)
    assert out.severity == "MEDIUM" and "user-bob@example.com" in out.comment and "project-owners" not in out.comment


def test_public_access_prevention_is_a_low_hardening_item(scanner):
    out = run(scanner, "GCP-STORAGE-003", bucket(scanner, public_access_prevention=None))
    assert out.status == "WARNING" and out.severity == "LOW"
    assert "does not mean the data is public" in out.comment


def test_versioning_and_retention_are_resilience_recommendations(scanner):
    v = run(scanner, "GCP-STORAGE-005", bucket(scanner, versioning=False))
    assert "resilience recommendation" in v.comment and "not a security vulnerability by itself" in v.comment
    r = run(scanner, "GCP-STORAGE-006", bucket(scanner, retention_period=60, retention_locked=False))
    assert "resilience recommendation" in r.comment
    for cid in ("GCP-STORAGE-003", "GCP-STORAGE-004", "GCP-STORAGE-005", "GCP-STORAGE-006", "GCP-STORAGE-007"):
        assert scanner.CHECKS[cid].warning_kind == "Hardening recommendation", cid


@pytest.mark.parametrize("value,expected", [(True, "PASS"), (False, "WARNING"), (None, "UNKNOWN")])
def test_versioning(scanner, value, expected):
    assert run(scanner, "GCP-STORAGE-005", bucket(scanner, versioning=value)).status == expected


@pytest.mark.parametrize("period,locked,expected", [
    (None, False, "NOT_APPLICABLE"), (0, False, "NOT_APPLICABLE"), (3600, False, "WARNING"), (3600, True, "PASS"),
])
def test_retention(scanner, period, locked, expected):
    assert run(scanner, "GCP-STORAGE-006", bucket(scanner, retention_period=period, retention_locked=locked)).status == expected


def test_bucket_logging(scanner):
    assert run(scanner, "GCP-STORAGE-007", bucket(scanner)).status == "PASS"
    out = run(scanner, "GCP-STORAGE-007", bucket(scanner, logging=None))
    assert out.status == "WARNING" and "Data Access audit logs not evaluated" in out.comment


def test_bucket_external_identities(scanner, monkeypatch):
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ())
    check = lambda *members: run(scanner, "GCP-STORAGE-008", bucket(scanner, iam_members=list(members)))   # noqa: E731
    assert check("user:me@gmail.com").status == "WARNING"
    assert check("user:a@example.com").status == "NOT_APPLICABLE"          # nothing to compare against
    assert check("serviceAccount:x@p.iam.gserviceaccount.com").status == "NOT_APPLICABLE"
    monkeypatch.setattr(scanner.SETTINGS, "allowed_domains", ("example.com",))
    assert check("user:a@example.com", "serviceAccount:x@p.iam.gserviceaccount.com").status == "PASS"
    out = check("user:a@example.com", "group:g@other.org")
    assert out.status == "WARNING" and "group:g@other.org" in out.comment and "example.com" not in out.comment
    unreadable = bucket(scanner, errors={"iam_members": issue(scanner)}, iam_members=None, iam_bindings=None)
    assert run(scanner, "GCP-STORAGE-008", unreadable).status == "ERROR"
