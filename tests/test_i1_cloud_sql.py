"""Phase 4, Integration 1: Cloud SQL (sqladmin v1 instances.list and flags.list). Exposure, transport encryption,
resilience, engine-specific flags, identity and encryption. Unset flags are UNKNOWN, never assumed."""
import pytest

import fakes
import fixtures_i1 as f1
from fixtures_net import P, net_estate

CATS = ("--projects", P, "--categories", "cloud_sql")


def estate(instances, **kw):
    d = net_estate()
    d["discovery"].update(f1.sql_tables(instances, **kw))
    return d


def result(scanner, item, cid, catalog="auto"):
    s = scanner._sql_summary(item)
    if catalog == "auto":
        engine = s["engine"]
        catalog = set(f1.SQL_FLAG_CATALOG.get(engine, []))
    props = {k: v for k, v in s.items() if k not in ("name", "region")}
    res = scanner._resource(P, "cloud_sql_instance", s["name"], "test", location=s["region"], flag_catalog=catalog, **props)
    return scanner.CHECKS[cid].evaluate(res)


def st(r):
    return r.status, r.severity


# ====================================================================== exposure

def test_public_ip_with_authorized_networks_is_potential_medium(scanner):
    r = result(scanner, f1.sql_instance("a", networks=["203.0.113.0/24"]), "GCP-SQL-001")
    assert st(r) == ("WARNING", "MEDIUM") and r.kind is None


def test_public_ip_without_authorized_networks_is_an_observation(scanner):
    r = result(scanner, f1.sql_instance("a"), "GCP-SQL-001")
    assert st(r) == ("WARNING", "LOW") and r.kind == "Informational observation" and "Auth Proxy" in r.comment


def test_private_only_passes_and_missing_ip_config_is_unknown(scanner):
    assert result(scanner, f1.sql_instance("a", public=False), "GCP-SQL-001").status == "PASS"
    item = f1.sql_instance("a")
    del item["settings"]["ipConfiguration"]["ipv4Enabled"]
    del item["ipAddresses"]
    assert result(scanner, item, "GCP-SQL-001").status == "UNKNOWN"


def test_open_authorized_network_is_the_only_failure(scanner):
    assert st(result(scanner, f1.sql_instance("a", networks=["0.0.0.0/0"]), "GCP-SQL-002")) == ("FAIL", "HIGH")
    assert st(result(scanner, f1.sql_instance("a", networks=["8.0.0.0/7"]), "GCP-SQL-002")) == ("WARNING", "MEDIUM")
    assert result(scanner, f1.sql_instance("a", networks=["203.0.113.5/32"]), "GCP-SQL-002").status == "PASS"
    assert result(scanner, f1.sql_instance("a", networks=["10.0.0.0/8"]), "GCP-SQL-002").status == "PASS"
    assert result(scanner, f1.sql_instance("a", public=False, networks=["0.0.0.0/0"]), "GCP-SQL-002").status == "NOT_APPLICABLE"


def test_stopped_instance_is_one_step_lower_with_a_note(scanner):
    r = result(scanner, f1.sql_instance("a", networks=["0.0.0.0/0"], activation="NEVER"), "GCP-SQL-002")
    assert st(r) == ("FAIL", "MEDIUM") and "not running" in r.context


# ====================================================================== transport encryption

@pytest.mark.parametrize("mode,legacy,public,expected", [
    ("ENCRYPTED_ONLY", None, True, ("PASS", None)),
    ("TRUSTED_CLIENT_CERTIFICATE_REQUIRED", None, True, ("PASS", None)),
    ("ALLOW_UNENCRYPTED_AND_ENCRYPTED", None, True, ("WARNING", "MEDIUM")),
    ("ALLOW_UNENCRYPTED_AND_ENCRYPTED", None, False, ("WARNING", "LOW")),
    (None, True, True, ("PASS", None)),
    (None, None, True, ("WARNING", "MEDIUM")),
    ("ALLOW_UNENCRYPTED_AND_ENCRYPTED", True, True, ("UNKNOWN", None)),       # conflicting fields
])
def test_ssl_mode(scanner, mode, legacy, public, expected):
    r = result(scanner, f1.sql_instance("a", ssl_mode=mode, require_ssl=legacy, public=public), "GCP-SQL-003")
    assert st(r) == expected


# ====================================================================== resilience (hardening, never FAIL)

def test_backups_pitr_and_deletion_protection_are_low_hardening(scanner):
    for cid, kw in (("GCP-SQL-004", {"backups": False}), ("GCP-SQL-006", {"deletion_protection": False})):
        r = result(scanner, f1.sql_instance("a", **kw), cid)
        assert st(r) == ("WARNING", "LOW") and r.kind == "Hardening recommendation", cid
    assert st(result(scanner, f1.sql_instance("a", binary_log=False), "GCP-SQL-005")) == ("WARNING", "LOW")
    assert st(result(scanner, f1.sql_instance("p", "POSTGRES_15", pitr=False), "GCP-SQL-005")) == ("WARNING", "LOW")
    assert result(scanner, f1.sql_instance("p", "POSTGRES_15", pitr=True, binary_log=False), "GCP-SQL-005").status == "PASS"


def test_replicas_and_disabled_backups_make_pitr_not_applicable(scanner):
    replica = f1.sql_instance("r", backups=False, instance_type="READ_REPLICA_INSTANCE")
    assert result(scanner, replica, "GCP-SQL-004").status == "NOT_APPLICABLE"
    assert result(scanner, replica, "GCP-SQL-005").status == "NOT_APPLICABLE"
    assert result(scanner, f1.sql_instance("a", backups=False), "GCP-SQL-005").status == "NOT_APPLICABLE"


def test_missing_backup_configuration_is_unknown(scanner):
    item = f1.sql_instance("a")
    del item["settings"]["backupConfiguration"]
    assert result(scanner, item, "GCP-SQL-004").status == "UNKNOWN"


# ====================================================================== engine-specific flags

def test_mysql_local_infile(scanner):
    assert st(result(scanner, f1.sql_instance("a", flags={"local_infile": "on"}), "GCP-SQL-007")) == ("WARNING", "MEDIUM")
    assert result(scanner, f1.sql_instance("a", flags={"local_infile": "off"}), "GCP-SQL-007").status == "PASS"
    assert result(scanner, f1.sql_instance("a"), "GCP-SQL-007").status == "UNKNOWN"                 # unset: not assumed
    assert result(scanner, f1.sql_instance("p", "POSTGRES_15"), "GCP-SQL-007").status == "NOT_APPLICABLE"


def test_postgres_connection_logging(scanner):
    pg = "POSTGRES_15"
    r = result(scanner, f1.sql_instance("p", pg, flags={"log_connections": "on", "log_disconnections": "off"}), "GCP-SQL-008")
    assert st(r) == ("WARNING", "LOW") and "log_disconnections" in r.comment
    assert result(scanner, f1.sql_instance("p", pg, flags={"log_connections": "on", "log_disconnections": "on"}),
                  "GCP-SQL-008").status == "PASS"
    assert result(scanner, f1.sql_instance("p", pg, flags={"log_connections": "on"}), "GCP-SQL-008").status == "UNKNOWN"
    assert result(scanner, f1.sql_instance("m"), "GCP-SQL-008").status == "NOT_APPLICABLE"            # MySQL


def test_sql_server_flags(scanner):
    ms = "SQLSERVER_2019_STANDARD"
    r = result(scanner, f1.sql_instance("s", ms, flags={"cross db ownership chaining": "on",
                                                        "contained database authentication": "off"}), "GCP-SQL-009")
    assert st(r) == ("WARNING", "MEDIUM") and "cross db ownership chaining" in r.comment
    assert result(scanner, f1.sql_instance("s", ms, flags={"cross db ownership chaining": "off",
                                                           "contained database authentication": "off"}),
                  "GCP-SQL-009").status == "PASS"
    assert result(scanner, f1.sql_instance("s", ms), "GCP-SQL-009").status == "UNKNOWN"


def test_flag_not_offered_for_the_version_is_not_applicable(scanner):
    r = result(scanner, f1.sql_instance("a", "MYSQL_5_7", flags={"local_infile": "on"}), "GCP-SQL-007", catalog={"other"})
    assert r.status == "NOT_APPLICABLE"
    # when flags.list could not be read the engine rule still applies (catalog None)
    assert result(scanner, f1.sql_instance("a", flags={"local_infile": "on"}), "GCP-SQL-007", catalog=None).status == "WARNING"


def test_iam_database_authentication(scanner):
    assert result(scanner, f1.sql_instance("p", "POSTGRES_15", flags={"cloudsql.iam_authentication": "on"}),
                  "GCP-SQL-010").status == "PASS"
    assert result(scanner, f1.sql_instance("m", flags={"cloudsql_iam_authentication": "on"}), "GCP-SQL-010").status == "PASS"
    r = result(scanner, f1.sql_instance("m"), "GCP-SQL-010")
    assert st(r) == ("WARNING", "LOW") and r.kind == "Hardening recommendation"
    assert result(scanner, f1.sql_instance("s", "SQLSERVER_2019_STANDARD"), "GCP-SQL-010").status == "NOT_APPLICABLE"


def test_cmek(scanner):
    assert result(scanner, f1.sql_instance("a", cmek="projects/p/locations/l/keyRings/r/cryptoKeys/k"),
                  "GCP-SQL-011").status == "PASS"
    assert st(result(scanner, f1.sql_instance("a"), "GCP-SQL-011")) == ("WARNING", "LOW")


def test_no_sql_check_fails_on_hardening_alone(scanner):
    weak = f1.sql_instance("a", public=False, backups=False, deletion_protection=False, ssl_mode=None)
    statuses = {cid: scanner.CHECKS[cid].evaluate(
        scanner._resource(P, "cloud_sql_instance", "a", "t", flag_catalog=None,
                          **{k: v for k, v in scanner._sql_summary(weak).items() if k not in ("name", "region")})).status
        for cid in scanner.SERVICES["cloud_sql"].checks}
    assert "FAIL" not in statuses.values()


# ====================================================================== end to end

def test_sheet_rows_and_findings(run_scan):
    d = estate([f1.sql_instance("orders", networks=["0.0.0.0/0"], flags={"local_infile": "on"}),
                f1.sql_instance("pg", "POSTGRES_15", public=False, private_network="prod",
                                flags={"log_connections": "on", "log_disconnections": "on",
                                       "cloudsql.iam_authentication": "on"},
                                cmek="projects/p/locations/l/keyRings/r/cryptoKeys/k")])
    sheets, calls = run_scan(d, *CATS)
    rows = {r["Instance"]: r for r in fakes.workbook_rows(sheets, "Cloud SQL")}
    assert sheets["Cloud SQL"][0] == ["S.No", "Project", "Instance", "Region", "Database Version", "State", "Tier",
                                      "Public IP", "Private IP", "SSL Mode", "Authorized Networks", "Backups",
                                      "Point-in-Time Recovery", "Deletion Protection", "Encryption", "IAM Database Auth",
                                      "Severity", "Status", "Comment", "Customer Comment"]
    assert (rows["orders"]["Severity"], rows["orders"]["Status"]) == ("HIGH", "FAIL")
    assert rows["orders"]["Authorized Networks"] == "0.0.0.0/0" and rows["orders"]["Public IP"] is True
    assert (rows["pg"]["Status"], rows["pg"]["Private IP"], rows["pg"]["Encryption"]) == ("PASS", "Yes", "CMEK")
    assert {k.rsplit(".", 1)[1] for k, _ in calls if k.startswith("sqladmin.")} == {"list"}


def test_pagination_reads_every_page(run_scan):
    pages = [{"items": [f1.sql_instance("a")], "nextPageToken": "t"}, {"items": [f1.sql_instance("b")]}]
    sheets, _ = run_scan(estate([], list_error=pages), *CATS)
    assert {r["Instance"] for r in fakes.workbook_rows(sheets, "Cloud SQL")} == {"a", "b"}


def test_api_disabled_is_skipped_and_denied_is_an_error(run_scan):
    sheets, _ = run_scan(estate([], list_error=f1.api_disabled("sqladmin.googleapis.com")), *CATS)
    assert {r[1]: r for r in fakes.summary_table(sheets)}["Cloud SQL"][2] == "SKIPPED"
    sheets, _ = run_scan(estate([], list_error=f1.forbidden("Permission 'cloudsql.instances.list' denied")), *CATS)
    row = {r[1]: r for r in fakes.summary_table(sheets)}["Cloud SQL"]
    assert row[2] == "ERROR" and "Permission denied" in row[11]


def test_unreadable_flag_list_falls_back_to_engine_rules(run_scan):
    d = estate([f1.sql_instance("a", flags={"local_infile": "on"})], flags_error=f1.forbidden())
    rows = {r["Instance"]: r for r in fakes.workbook_rows(run_scan(d, *CATS)[0], "Cloud SQL")}
    assert "local_infile is on" in rows["a"]["Comment"]


def test_empty_project_has_no_rows(run_scan):
    sheets, _ = run_scan(estate([]), *CATS)
    assert sheets["Cloud SQL"][1] == ["No findings"]
