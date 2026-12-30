"""Phase 3 end to end: mocked GCP -> collectors -> checks -> Excel (network, compute, storage)."""
import pytest

import fakes
import fixtures
from fixtures_net import (P, acl, bucket, disk, disks, firewall, forbidden, image_obj, instances, metadata, net_estate,
                          network, policy, project_info, route, sa, snapshot_obj, subnet, subnets, vm)
from google.cloud import compute_v1 as gc

NET = ("--projects", "proj-a", "--categories", "vpc,firewall_rules,subnets,load_balancers")
COMPUTE = ("--projects", "proj-a", "--categories", "compute,disks,snapshots_images")
STORAGE = ("--projects", "proj-a", "--categories", "storage")
DEFAULT_SA = "123456-compute@developer.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"


def by(sheet, col):
    return {r[col]: r for r in sheet[1:]}


@pytest.fixture
def spy(monkeypatch):
    """spy("SnapshotsClient", "get_iam_policy") -> list that records each call's request/arguments."""
    def install(client_name, method):
        calls = []
        original = fakes.make_cloud_fakes

        def patched(data):
            namespace = original(data)
            client_cls = getattr(namespace["compute_v1"], client_name)

            class Spy(client_cls):
                pass

            def wrapper(self, *args, **kwargs):
                calls.append((args, kwargs))
                return getattr(client_cls, method)(self, *args, **kwargs)
            setattr(Spy, method, wrapper)
            setattr(namespace["compute_v1"], client_name, Spy)
            return namespace
        monkeypatch.setattr(fakes, "make_cloud_fakes", patched)
        return calls
    return install


def one_project(**kw):
    """Estate data only for proj-a (proj-b stays empty)."""
    return net_estate(**{k: {P: v} for k, v in kw.items()})


# ======================================================================= firewall rules


FIREWALLS = [
    firewall("default-allow-ssh", allow=[("tcp", "22")], sources=["0.0.0.0/0"]),
    firewall("allow-rdp", allow=[("tcp", "3389")], sources=["0.0.0.0/0"], target_tags=["win"]),
    firewall("allow-everything", allow=[("all",)], sources=["0.0.0.0/0"]),
    firewall("allow-db", allow=[("tcp", "3306", "6379")], sources=["0.0.0.0/0"], target_tags=["db"], log=True),
    firewall("allow-web", allow=[("tcp", "80", "443")], sources=["0.0.0.0/0"], log=True),
    firewall("internal", allow=[("all",)], sources=["10.0.0.0/8"]),
    firewall("disabled-ssh", allow=[("tcp", "22")], sources=["0.0.0.0/0"], disabled=True),
    firewall("deny-ssh", deny=[("tcp", "22")], sources=["0.0.0.0/0"]),
    firewall("egress-all", direction="EGRESS", allow=[("all",)], dests=["0.0.0.0/0"]),
    firewall("port-range", allow=[("tcp", "20-25")], sources=["0.0.0.0/0"], log=True),
    firewall("numeric-ssh", allow=[("6", "22")], sources=["::/0"], log=True),
    firewall("udp-22", allow=[("udp", "22")], sources=["0.0.0.0/0"], log=True),
    firewall("iap-ssh", allow=[("tcp", "22")], sources=["35.235.240.0/20"]),
    firewall("ssh-stopped-vm", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_tags=["stopped"], log=True),
    firewall("ssh-nobody", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_tags=["nobody"], log=True),
]

# vm-ext: running, external IP, no tags | vm-win: running, external IP, tag win | vm-db: running, NO external IP,
# tag db | vm-off: TERMINATED, external IP, tag stopped
FIREWALL_VMS = instances(
    vm("vm-ext", public_ip="34.1.1.1"), vm("vm-win", public_ip="34.1.1.2", tags=["win"]),
    vm("vm-db", tags=["db"]), vm("vm-off", public_ip="34.1.1.3", tags=["stopped"], status="TERMINATED"))


def firewall_estate(rules=FIREWALLS):
    data = one_project(firewalls=rules)
    data["instances"] = {P: FIREWALL_VMS, "proj-b": []}
    return data


def test_firewall_sheet_layout_and_findings(run_scan):
    sheets, _ = run_scan(firewall_estate(), *NET)
    sheet = sheets["Firewall Rules"]
    assert sheet[0] == ["S.No", "Project", "Rule", "Network", "Direction", "Action", "Priority",
                        "Sources / Destinations", "Targets", "Protocols / Ports", "Logging", "Disabled",
                        "Applies To", "Exposure", "Effective Verdict", "Effective Detail", "Severity", "Status",
                        "Comment", "Customer Comment"]
    rows = by(sheet, 2)
    NETWORK, SRC, TGT, PORTS, APPLIES, EXPOSURE, SEV, STATUS, COMMENT = 3, 7, 8, 9, 12, 13, 16, 17, 18
    VERDICT, DETAIL = 14, 15

    ssh = rows["default-allow-ssh"]
    assert ssh[NETWORK] == "default" and ssh[SRC] == "0.0.0.0/0" and ssh[TGT] == "All instances" and ssh[PORTS] == "tcp:22"
    assert ssh[APPLIES].startswith("4 VM(s), 3 running: ")                        # every VM in the network
    assert ssh[EXPOSURE] == "Applies to a running VM with an external IP"
    assert ssh[SEV:STATUS + 1] == ["HIGH", "FAIL"] and "SSH (port 22) is open to the internet" in ssh[COMMENT]
    assert "Reachability is not verified" in ssh[COMMENT]                         # never claims reachability
    # This estate returns no effective firewall data, so the configured rules are missing from the effective response:
    # the verdict is UNCERTAIN (never BLOCKED by the implied deny) and the configured result is unchanged.
    assert ssh[VERDICT] == "UNCERTAIN" and "does not include configured rule(s) default-allow-ssh" in ssh[DETAIL]
    assert rows["allow-db"][VERDICT] == "NOT_APPLICABLE" and rows["internal"][VERDICT] == "-"

    rdp = rows["allow-rdp"]                                                         # target tag matches vm-win only
    assert rdp[TGT] == "tag:win" and rdp[APPLIES] == "1 VM(s), 1 running: vm-win"
    assert rdp[SEV:STATUS + 1] == ["HIGH", "FAIL"] and "RDP" in rdp[COMMENT] and "the rule targets win" in rdp[COMMENT]

    everything = rows["allow-everything"]
    assert everything[SEV:STATUS + 1] == ["CRITICAL", "FAIL"] and everything[PORTS] == "all"

    db = rows["allow-db"]                                                           # matches vm-db: running, NO external IP
    assert db[APPLIES] == "1 VM(s), 1 running: vm-db"
    assert db[EXPOSURE] == "Applies to VM(s), none running with an external IP"
    assert db[SEV:STATUS + 1] == ["MEDIUM", "WARNING"]                              # one step below HIGH: not exposed today
    assert "MySQL (3306)" in db[COMMENT] and "Redis (6379)" in db[COMMENT]

    off = rows["ssh-stopped-vm"]                                                    # matches only the TERMINATED VM
    assert off[APPLIES] == "1 VM(s), 0 running: vm-off"
    assert off[SEV:STATUS + 1] == ["MEDIUM", "WARNING"]

    nobody = rows["ssh-nobody"]                                                     # rule that applies to no VM at all
    assert nobody[APPLIES] == "No matching VM" and nobody[EXPOSURE] == "Permissive rule, no matching VM"
    assert nobody[SEV:STATUS + 1] == ["LOW", "WARNING"] and "no VM currently matches" in nobody[COMMENT]

    assert rows["allow-web"][STATUS] == "PASS" and rows["allow-web"][SEV] == "LOW"     # web ports are not a finding
    assert rows["internal"][STATUS] == "PASS" and rows["internal"][EXPOSURE] == "Not internet-open"
    assert rows["disabled-ssh"][STATUS] == "NOT_APPLICABLE" and rows["disabled-ssh"][11] is True
    assert rows["deny-ssh"][5] == "DENY" and rows["deny-ssh"][STATUS] == "NOT_APPLICABLE"
    egress = rows["egress-all"]
    assert egress[4] == "EGRESS" and egress[STATUS] == "WARNING" and "Explicit allow-all egress" in egress[COMMENT]

    rng = rows["port-range"]
    assert rng[STATUS] == "FAIL" and "SSH" in rng[COMMENT] and "FTP (21)" in rng[COMMENT] and "Telnet (23)" in rng[COMMENT]
    assert rows["numeric-ssh"][STATUS] == "FAIL" and rows["numeric-ssh"][PORTS] == "tcp:22"   # protocol 6 = tcp, IPv6 source
    assert rows["udp-22"][STATUS] == "PASS"
    assert rows["iap-ssh"][STATUS] == "PASS"



def test_internet_open_rule_without_logging_is_reported(run_scan):
    sheets, _ = run_scan(one_project(firewalls=[firewall("open-http", allow=[("tcp", "80")], sources=["0.0.0.0/0"])]), *NET)
    row = by(sheets["Firewall Rules"], 2)["open-http"]
    assert row[16:18] == ["LOW", "WARNING"] and "logging is disabled" in row[18]
    assert row[12].startswith("2 VM(s)") and row[13] == "Applies to a running VM with an external IP"



def test_firewall_list_failure_is_visible(run_scan):
    sheets, _ = run_scan(net_estate(firewalls={P: forbidden("no compute.firewalls.list")}), *NET)
    row = sheets["Firewall Rules"][1]
    assert row[17] == "ERROR" and "Permission denied" in row[18]
    assert "No findings" not in str(sheets["Firewall Rules"])
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "Firewall Rules")][2] == "ERROR"
    assert summary[(P, "Subnets")][2] == "COMPLETE"                      # other network services unaffected


def test_unreadable_vm_inventory_means_applicability_is_not_assessed(run_scan):
    data = firewall_estate([firewall("ssh", allow=[("tcp", "22")], sources=["0.0.0.0/0"])])
    data["instances"] = {P: forbidden("no compute.instances.list")}
    sheets, _ = run_scan(data, *NET)
    row = by(sheets["Firewall Rules"], 2)["ssh"]
    assert row[12] == "UNKNOWN" and row[13] == "Not assessed (VM inventory unavailable)"
    assert row[17] == "WARNING" and "could not be read, so it is unknown whether any VM matches" in row[18]
    assert row[16] == "MEDIUM"                                                     # never FAIL without applicability
    assert row[14] == "-"                                       # no effective evaluation without the VM inventory


# ======================================================================= networks, subnets, routes

def network_estate(**extra):
    nets = [network("default", auto=True), network("prod", peerings=[
        ("to-shared", "shared-svc", "hub", "ACTIVE", True, False), ("stale", P, "old", "INACTIVE", False, False)]),
        network("old-net", legacy=True)]
    subs = subnets(subnet("prod-a", "us-central1", "prod", "10.0.0.0/24", pga=True, flow=True),
                   subnet("prod-b", "us-central1", "prod", "10.0.1.0/24", pga=False, flow=False),
                   subnet("proxy", "us-central1", "prod", "10.9.0.0/23", purpose="REGIONAL_MANAGED_PROXY"),
                   subnet("def-sub", "us-central1", "default", "10.128.0.0/20", pga=False, flow=False))
    routes = [route("default-route-1", "0.0.0.0/0", "prod", gateway="projects/proj-a/global/gateways/default-internet-gateway"),
              route("via-appliance", "0.0.0.0/0", "prod", instance="projects/proj-a/zones/z/instances/fw-vm"),
              route("other-net", "0.0.0.0/0", "default", gateway="projects/proj-a/global/gateways/default-internet-gateway"),
              route("local", "10.0.0.0/8", "prod", ip="10.1.1.1")]
    data = one_project(networks=nets, subnets=subs, routes=routes,
                       firewalls=[firewall("a", network="prod", allow=[("tcp", "443")], sources=["10.0.0.0/8"]),
                                  firewall("b", network="prod", allow=[("tcp", "22")], sources=["10.0.0.0/8"]),
                                  firewall("c", network="default", allow=[("tcp", "22")], sources=["10.0.0.0/8"])])
    data.update(extra)
    return data


def test_vpc_sheet_keeps_legacy_columns_and_now_has_evidence(run_scan):
    sheets, _ = run_scan(network_estate(), *NET)
    sheet = sheets["VPC Networking"]
    assert sheet[0] == ["S.No", "Project", "Network", "Subnet", "Region", "CIDR", "Private Access", "Flow Logs",
                        "Firewall Count", "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 2)
    prod = rows["prod"]
    assert prod[3:9] == ["3 subnet(s)", "us-central1", "10.0.0.0/24, 10.0.1.0/24, 10.9.0.0/23", "1 of 2 enabled",
                         "1 of 2 enabled", 2]                      # the proxy-only subnet is not counted as assessable
    assert prod[10] == "WARNING"
    assert "shared-svc/hub" in prod[11] and "stale (INACTIVE)" in prod[11] and "via-appliance -> fw-vm" in prod[11]
    default = rows["default"]
    assert default[3:9] == ["1 subnet(s)", "us-central1", "10.128.0.0/20", "None enabled", "None enabled", 1]
    assert default[10:12] == ["WARNING", "Default network exists"]            # other-net's gateway route is not an override
    old = rows["old-net"]
    assert old[10] == "FAIL" and old[9] == "MEDIUM" and "Legacy network" in old[11]
    assert [r[0] for r in sheet[1:]] == [1, 2, 3]



def test_subnet_sheet(run_scan):
    sheets, _ = run_scan(network_estate(), *NET)
    sheet = sheets["Subnets"]
    assert sheet[0] == ["S.No", "Project", "Network", "VPC Type", "Subnet", "Region", "CIDR", "Purpose",
                        "Private Google Access", "Flow Logs", "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 4)
    assert rows["prod-a"][8:10] == ["Enabled", "Enabled"] and rows["prod-a"][11] == "PASS"
    assert rows["prod-a"][3] == "Custom VPC" and rows["def-sub"][3] == "Default VPC"
    bad = rows["prod-b"]
    assert bad[2] == "prod" and bad[5] == "us-central1" and bad[6] == "10.0.1.0/24"
    assert bad[8:10] == ["Disabled", "Disabled"] and bad[10:12] == ["MEDIUM", "FAIL"]
    assert "VPC Flow Logs are disabled" in bad[12] and "Private Google Access is disabled" not in bad[12]  # FAIL wins the row
    proxy = rows["proxy"]
    assert proxy[7] == "REGIONAL_MANAGED_PROXY" and proxy[8:10] == ["N/A", "N/A"] and proxy[11] == "NOT_APPLICABLE"



def test_subnet_read_failure_marks_vpc_row_unknown_not_clean(run_scan):
    data = network_estate(subnets={P: forbidden("no subnetworks.list")})
    sheets, _ = run_scan(data, *NET)
    prod = by(sheets["VPC Networking"], 2)["prod"]
    assert prod[3:8] == ["UNKNOWN"] * 5
    assert prod[8] == 2                                                         # firewalls were readable
    assert sheets["Subnets"][1][11] == "ERROR"
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "VPC")][2] == "PARTIAL"
    assert summary[(P, "Subnets")][2] == "ERROR"


def test_route_read_failure_is_error_on_network_row(run_scan):
    data = network_estate(routes={P: forbidden("no routes.list")})
    sheets, _ = run_scan(data, *NET)
    prod = by(sheets["VPC Networking"], 2)["prod"]
    assert prod[10] == "ERROR" and "Permission denied" in prod[11]


def test_network_list_failure_is_error_row(run_scan):
    sheets, _ = run_scan(network_estate(networks={P: forbidden("no networks.list")}), *NET)
    assert sheets["VPC Networking"][1][10] == "ERROR"



def test_one_failed_network_api_does_not_blank_the_others(run_scan):
    sheets, _ = run_scan(network_estate(firewalls={P: forbidden()}), *NET)
    prod = by(sheets["VPC Networking"], 2)["prod"]
    assert prod[8] == "UNKNOWN"                                                  # firewall count: unreadable
    assert prod[3] == "3 subnet(s)" and prod[6] == "1 of 2 enabled"              # subnets still read
    assert by(sheets["Subnets"], 4)["prod-b"][11] == "FAIL"


# ======================================================================= load balancers

def test_load_balancer_sheet_gets_ip_protocol_and_http_check(run_scan):
    rules = [("regions/us-central1", gc.ForwardingRulesScopedList(forwarding_rules=[
        gc.ForwardingRule(name="http-lb", load_balancing_scheme="EXTERNAL_MANAGED", I_p_address="34.0.0.1",
                          I_p_protocol="TCP", port_range="80-80", backend_service="",
                          target="https://x/compute/v1/projects/proj-a/global/targetHttpProxies/web"),
        gc.ForwardingRule(name="https-lb", load_balancing_scheme="EXTERNAL_MANAGED", I_p_address="34.0.0.2",
                          I_p_protocol="TCP", port_range="443-443",
                          target="https://x/compute/v1/projects/proj-a/global/targetHttpsProxies/web")]))]
    sheets, _ = run_scan(one_project(forwarding_rules=rules), *NET)
    rows = by(sheets["Load Balancers"], 2)
    assert rows["http-lb"][4:8] == ["34.0.0.1", "TCP", "-", "us-central1"]
    assert rows["http-lb"][8:11] == ["MEDIUM", "WARNING", "Externally accessible load balancer detected; "
                                     "External load balancer has a plain HTTP listener"]
    assert rows["https-lb"][4] == "34.0.0.2" and "plain HTTP" not in str(rows["https-lb"][10])


# ======================================================================= compute

def compute_estate(instances_list, project_md=None, **extra):
    data = net_estate()
    data["instances"] = {P: instances(*instances_list), "proj-b": []}
    if project_md is not None:
        data["project_info"] = {P: project_md}
    data.update(extra)
    return data



def test_compute_sheet_and_checks(run_scan):
    shielded_off = gc.ShieldedInstanceConfig(enable_secure_boot=False, enable_vtpm=False, enable_integrity_monitoring=False)
    vms = [
        vm("exposed", public_ip="34.1.1.1", tags=["exposed"]),
        vm("default-sa", service_accounts=sa(DEFAULT_SA, FULL)),
        vm("hardened", metadata=metadata(enable_oslogin="TRUE", block_project_ssh_keys="TRUE"),
           shielded_instance_config=gc.ShieldedInstanceConfig(enable_secure_boot=True, enable_vtpm=True,
                                                              enable_integrity_monitoring=True)),
        vm("weak-boot", shielded_instance_config=shielded_off),
        vm("forwarder", can_ip_forward=True),
        vm("serial", metadata=metadata(serial_port_enable="TRUE")),
        vm("keys", metadata=metadata(ssh_keys="alice:ssh-rsa AAAASECRET alice\nbob:ssh-rsa AAAASECRET2 bob")),
        vm("plain"),
    ]
    data = compute_estate(vms, project_md=project_info(ssh_keys="carol:ssh-rsa AAAASECRET3 carol"))
    data["firewalls"] = {P: [firewall("ssh-exposed", allow=[("tcp", "22")], sources=["0.0.0.0/0"],
                                      target_tags=["exposed"])]}
    sheets, _ = run_scan(data, *COMPUTE)
    sheet = sheets["Compute Engine"]
    assert sheet[0][7:14] == ["Public IP", "Service Account", "Shielded VM", "OS Login", "Deletion Protection",
                              "Creation Time", "SSH Keys"]
    rows = by(sheet, 2)
    row = lambda n: rows[n]                                                              # noqa: E731
    e = row("exposed")
    assert e[7] == "34.1.1.1" and e[14:16] == ["HIGH", "FAIL"]
    assert "internet-open firewall rule(s) expose administrative or database ports: ssh-exposed" in e[16]
    assert "exposed to the internet" not in e[16]                                       # no reachability claim
    d = row("default-sa")
    assert d[14:16] == ["HIGH", "FAIL"] and "cloud-platform scope" in d[16]
    assert d[8] == DEFAULT_SA
    h = row("hardened")
    assert h[9] == "SecureBoot=True, vTPM=True, IntegrityMonitoring=True" and h[10] == "Enabled"
    assert h[13] == "Instance keys: 0; project keys: blocked" and h[15] == "PASS"
    w = row("weak-boot")
    assert w[14:16] == ["MEDIUM", "FAIL"] and "vTPM and integrity monitoring disabled" in w[16]
    assert row("forwarder")[15] == "WARNING" and "IP forwarding is enabled" in row("forwarder")[16]
    assert row("serial")[15] == "FAIL" and "Serial port access is enabled" in row("serial")[16]
    k = row("keys")
    assert k[13] == "Instance keys: 2; project keys: 1" and k[10] == "Disabled"
    assert "2 SSH key(s) stored in instance metadata" in k[16] and "1 project-wide SSH key(s) apply" in k[16]
    assert "SECRET" not in str(sheets)                                                  # key material is never collected


def test_instance_without_shielded_config_is_a_warning_not_a_pass(run_scan):
    from google.cloud import compute_v1
    legacy_vm = compute_v1.Instance(name="old-image", id=7, machine_type="zones/z/machineTypes/e2-small",
                                    status="RUNNING", creation_timestamp="2020-01-01T00:00:00.000-00:00")
    sheets, _ = run_scan(compute_estate([legacy_vm]), *COMPUTE)
    row = by(sheets["Compute Engine"], 2)["old-image"]
    assert row[9] == "UNKNOWN" and row[15] == "WARNING" and "No Shielded VM configuration" in row[16]


def test_unreadable_project_metadata_is_not_treated_as_secure(run_scan):
    data = compute_estate([vm("v1")])
    data["project_info"] = {P: forbidden("no compute.projects.get")}
    sheets, _ = run_scan(data, *COMPUTE)
    row = by(sheets["Compute Engine"], 2)["v1"]
    assert row[10] == "UNKNOWN" and row[13].endswith("project keys: UNKNOWN")
    assert row[15] == "ERROR" and "Project metadata unavailable: Permission denied" in row[16]
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "Compute Engine")][2] == "PARTIAL"


def test_instance_level_oslogin_needs_no_project_data(run_scan):
    data = compute_estate([vm("login", metadata=metadata(enable_oslogin="TRUE", serial_port_enable="FALSE"))])
    data["project_info"] = {P: forbidden()}
    sheets, _ = run_scan(data, *COMPUTE)
    row = by(sheets["Compute Engine"], 2)["login"]
    assert row[10] == "Enabled"


def test_project_metadata_is_read_once_per_project(run_scan, spy):
    calls = spy("ProjectsClient", "get")
    run_scan(compute_estate([vm("a"), vm("b"), vm("c")]), *COMPUTE)
    assert len(calls) == 1 and calls[0][1] == {"project": P}


def test_disks_sheet(run_scan):
    data = one_project(disks=disks(
        disk("boot-1", users=["vm1"]), disk("orphan"), disk("cmek", users=["vm1"], cmek="projects/p/locations/l/keyRings/r/cryptoKeys/k"),
        disk("csek", users=["vm1"], csek=True), disk("busy", status="CREATING")))
    sheets, _ = run_scan(data, *COMPUTE)
    sheet = sheets["Disks"]
    assert sheet[0] == ["S.No", "Project", "Disk", "Zone", "Size (GB)", "Type", "State", "Attached To", "Encryption",
                        "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 2)
    assert rows["boot-1"][3:9] == ["us-central1-a", 10, "pd-balanced", "READY", "vm1", "Google-managed"]
    assert rows["boot-1"][10] == "PASS"
    assert rows["orphan"][7] == "None" and rows["orphan"][9:11] == ["LOW", "WARNING"]
    assert rows["cmek"][8] == "CMEK" and rows["cmek"][10] == "PASS"                     # CMEK/CSEK never flagged either way
    assert rows["csek"][8] == "Customer-supplied (CSEK)"
    assert rows["busy"][10] == "NOT_APPLICABLE"


def test_snapshots_and_images_sheet(run_scan):
    snaps = [snapshot_obj("public-snap"), snapshot_obj("private-snap"), snapshot_obj("denied-snap"),
             snapshot_obj("cmek-snap", cmek="projects/p/locations/l/keyRings/r/cryptoKeys/k")]
    imgs = [image_obj("public-image"), image_obj("private-image")]
    data = one_project(snapshots=snaps, images=imgs)
    data["snapshot_iam"] = {(P, "public-snap"): policy("allAuthenticatedUsers"),
                            (P, "private-snap"): policy("user:a@example.com"),
                            (P, "denied-snap"): forbidden("no snapshots.getIamPolicy"),
                            (P, "cmek-snap"): policy()}
    data["image_iam"] = {(P, "public-image"): policy("allUsers", "user:b@example.com"),
                         (P, "private-image"): policy("serviceAccount:x@p.iam.gserviceaccount.com")}
    sheets, _ = run_scan(data, *COMPUTE)
    sheet = sheets["Snapshots & Images"]
    assert sheet[0] == ["S.No", "Project", "Name", "Kind", "Created", "Encryption", "Public", "Severity", "Status",
                        "Comment", "Customer Comment"]
    rows = by(sheet, 2)
    assert rows["public-snap"][3] == "Snapshot" and rows["public-snap"][6] is True
    assert rows["public-snap"][7:10] == ["CRITICAL", "FAIL", "Snapshot is shared publicly"]
    assert rows["public-image"][3] == "Image" and rows["public-image"][7:10] == ["CRITICAL", "FAIL", "Image is shared publicly"]
    assert rows["private-snap"][6] is False and rows["private-snap"][8] == "PASS"
    assert rows["private-image"][8] == "PASS"
    assert rows["denied-snap"][6] == "UNKNOWN" and rows["denied-snap"][8] == "ERROR"      # unreadable is not "private"
    assert rows["cmek-snap"][5] == "CMEK"
    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "Snapshots & Images")][2] == "PARTIAL"


def test_snapshot_listing_failure_does_not_hide_images(run_scan):
    data = one_project(images=[image_obj("img")], snapshots=forbidden("no snapshots.list"))
    data["image_iam"] = {(P, "img"): policy("allUsers")}
    sheets, _ = run_scan(data, *COMPUTE)
    rows = sheets["Snapshots & Images"][1:]
    assert any(r[2] == "img" and r[8] == "FAIL" for r in rows)
    assert any("snapshots" in str(r[9]) and r[8] == "ERROR" for r in rows)


def test_snapshot_and_image_policies_are_requested_with_conditions_version(run_scan, spy):
    snapshot_calls = spy("SnapshotsClient", "get_iam_policy")
    run_scan(one_project(snapshots=[snapshot_obj("s")], images=[image_obj("i")]), *COMPUTE)
    assert [c[1]["request"].options_requested_policy_version for c in snapshot_calls] == [3]


# ======================================================================= storage

def storage_estate(buckets):
    return one_project(buckets=buckets)



BUCKETS = [
    bucket("clean", props={"retentionPolicy": {"retentionPeriod": "86400", "isLocked": True}}),
    bucket("public-iam", bindings={"roles/storage.objectViewer": ["allUsers"]}, props=fixtures.NO_PAP),
    bucket("public-acl", props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}},
           default_acl=acl("allUsers")),
    bucket("legacy", props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False},
                                                 "publicAccessPrevention": "inherited"},
                            "versioning": {"enabled": False}, "logging": None,
                            "retentionPolicy": {"retentionPeriod": "3600"}},
           acl=acl("project-owners-1", role="OWNER")),
    bucket("personal", bindings={"roles/storage.objectViewer": ["user:me@gmail.com"]}),
    bucket("denied", policy_error=forbidden("no getIamPolicy"), props={"logging": None}),
    bucket("acl-denied", props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}},
           acl_error=forbidden("no buckets.get")),
    bucket("stale-public", bindings={"roles/storage.objectViewer": ["allUsers"]}),   # public access prevention enforced
]



def test_storage_sheet(run_scan):
    sheets, _ = run_scan(storage_estate(BUCKETS), *STORAGE)
    sheet = sheets["Cloud Storage"]
    assert sheet[0] == ["S.No", "Project", "Bucket", "Location Type", "Location", "Created", "Class", "Public",
                        "Access", "Protection", "Retention", "Uniform Access", "Versioning", "Logging",
                        "Encryption", "Severity", "Status", "Comment", "Customer Comment"]
    rows = by(sheet, 2)

    clean = rows["clean"]
    assert clean[7:15] == [False, "Uniform", "enforced", "86400s (locked)", True, True, "access-logs", "Google-managed"]
    assert clean[15:17] == ["LOW", "PASS"]

    public = rows["public-iam"]                                                     # IAM exposure, role says what is possible
    assert public[7] is True and public[15:17] == ["CRITICAL", "FAIL"]
    assert public[17].startswith("Bucket allows public access: allUsers hold roles/storage.objectViewer (read objects)")

    acl_row = rows["public-acl"]                                                    # ACL exposure is a separate source
    assert acl_row[7] is True and acl_row[8] == "Fine-grained (ACL)"
    assert acl_row[15:17] == ["HIGH", "FAIL"]
    assert "Default object ACL grants READER to allUsers on new objects" in acl_row[17]
    assert "Uniform bucket-level access is disabled" not in acl_row[17]              # only the worst severity is shown

    legacy = rows["legacy"]                                                         # insecure configuration, NOT public
    assert legacy[10] == "3600s (unlocked)" and legacy[12] is False and legacy[13] == "Not configured"
    assert legacy[7] is False and legacy[15:17] == ["LOW", "WARNING"]
    assert "Uniform bucket-level access is disabled" in legacy[17] and "does not make data public" in legacy[17]

    stale = rows["stale-public"]                                                    # binding present, prevention enforced
    assert stale[15:17] == ["MEDIUM", "WARNING"] and "public access prevention is enforced" in stale[17]

    assert rows["personal"][16] == "WARNING" and rows["personal"][15] == "MEDIUM"
    assert "user:me@gmail.com" in rows["personal"][17]

    denied = rows["denied"]
    assert denied[7] == "UNKNOWN" and denied[16] == "ERROR" and "Permission denied" in denied[17]

    acl_denied = rows["acl-denied"]
    assert acl_denied[7] == "UNKNOWN"                                               # ACL unreadable: not "not public"
    assert acl_denied[16] == "ERROR" and "Permission denied" in acl_denied[17]

    summary = {(r[0], r[1]): r for r in fakes.summary_table(sheets)}
    assert summary[(P, "Cloud Storage")][2] == "PARTIAL"


def test_uniform_access_means_acls_are_not_read(run_scan):
    b = bucket("uniform")
    sheets, _ = run_scan(storage_estate([b]), *STORAGE)
    assert b._acl.loaded is False and b._default_object_acl.loaded is False
    assert by(sheets["Cloud Storage"], 2)["uniform"][16] == "PASS"


def test_fine_grained_bucket_reads_acls(run_scan):
    b = bucket("fine", props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False},
                                                   "publicAccessPrevention": "enforced"}})
    run_scan(storage_estate([b]), *STORAGE)
    assert b._acl.loaded is True and b._default_object_acl.loaded is True


def test_bucket_policy_is_read_with_conditions(run_scan):
    seen = []
    b = bucket("cond", bindings={"roles/storage.objectViewer": ["allUsers"]})
    original = b.get_iam_policy

    def spy(client=None, requested_policy_version=None, **kw):
        seen.append(requested_policy_version)
        policy_obj = original()
        policy_obj.bindings[0]["condition"] = {"title": "temp", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}
        return policy_obj
    b.get_iam_policy = spy
    sheets, _ = run_scan(storage_estate([b]), *STORAGE)
    row = by(sheets["Cloud Storage"], 2)["cond"]
    assert seen == [3]
    assert row[16] == "WARNING" and "conditional binding" in row[17]                 # potential, not confirmed
    assert row[7] is True


def test_allowed_domains_flag_applies_to_buckets(run_scan):
    sheets, _ = run_scan(storage_estate([bucket("ext", bindings={"roles/storage.admin": ["group:g@other.org", "user:a@example.com"]})]),
                         *STORAGE, "--allowed-domains", "example.com")
    row = by(sheets["Cloud Storage"], 2)["ext"]
    assert row[16] == "WARNING" and "group:g@other.org" in row[17]


# ======================================================================= cross-cutting


def test_summary_sheets_come_first_and_technical_sheets_are_grouped(run_scan):
    sheets, _ = run_scan(one_project(), "--projects", "proj-a")
    names = list(sheets)
    assert names[:3] == ["Executive Summary", "Scan Summary", "Findings"]
    assert names[3:] == ["IAM", "IAM Principals", "Service Accounts", "SA Keys", "VPC Networking", "Firewall Rules",
                         "Firewall Policies", "Subnets", "Load Balancers", "Compute Engine", "Disks", "Snapshots & Images",
                         "Cloud Storage", "Cloud SQL", "GKE", "GKE Node Pools", "Logging & Monitoring", "Org Policies",
                         "Other Services"]


def test_categories_can_exclude_phase3_sheets(run_scan):
    sheets, _ = run_scan(one_project(), "--projects", "proj-a", "--categories", "iam")
    for name in ("Firewall Rules", "Subnets", "Disks", "Snapshots & Images"):
        assert sheets[name][1] == ["Not scanned (excluded by --categories)"]


def test_every_new_row_fits_its_header(run_scan, scanner):
    data = network_estate(buckets={P: BUCKETS}, disks={P: disks(disk("d"))})
    sheets, _ = run_scan(data, "--projects", "proj-a")
    for key in ("firewall_rules", "subnets", "disks", "snapshots_images"):
        layout = scanner.LAYOUTS[key]
        for r in sheets[layout.sheet][1:]:
            assert len(r) <= len(layout.headers), (key, r)
        body = [r for r in sheets[layout.sheet][1:] if isinstance(r[0], int)]
        assert [r[0] for r in body] == list(range(1, len(body) + 1)), key


def test_no_secrets_reach_the_workbook(run_scan):
    vms = [vm("s", metadata=metadata(ssh_keys="alice:ssh-rsa AAAAPRIVATEKEYMATERIAL alice",
                                     startup_script="export DB_PASSWORD=hunter2"))]
    sheets, _ = run_scan(compute_estate(vms, project_md=project_info(ssh_keys="x:ssh-rsa AAAAPROJECTKEY x")), *COMPUTE)
    blob = str(sheets)
    for secret in ("PRIVATEKEYMATERIAL", "hunter2", "PROJECTKEY"):
        assert secret not in blob


def test_phase3_findings_carry_evidence(scanner, run_scan):
    run_scan(network_estate(), *NET)
    scan = scanner.scan_project_detailed(P, object(), categories=["firewall_rules", "subnets", "vpc"])
    assert scan.findings
    assert not [f.id for f in scan.findings if f.status in ("FAIL", "WARNING") and not f.evidence]
    assert all(f.recommendation and f.why_it_matters for f in scan.findings)
