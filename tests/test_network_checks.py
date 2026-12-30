"""Unit tests for the network checks (firewall rules, VPC networks, subnets, load balancers)."""
import pytest


def res(scanner, rtype, errors=None, project="proj-a", name="x", **props):
    r = scanner.CloudResource(id=f"gcp://{project}/{rtype}/{name}", type=rtype, name=name, project=project,
                              source="test", properties=props)
    r.errors = errors or {}
    return r


RUNNING_EXTERNAL = {"name": "web-1", "zone": "z", "status": "RUNNING", "state": "running", "external": True}


def rule(scanner, *, allow=(), direction="INGRESS", sources=("0.0.0.0/0",), dests=(), disabled=False,
         target_tags=(), logging=False, deny=(), vms="running_external"):
    """vms: a list of matching VM dicts, None (inventory unreadable), or the default of one running VM with an external IP."""
    def entries(specs):
        return [{"protocol": s[0], "ports": list(s[1:])} for s in specs]
    return res(scanner, "firewall_rule", direction=direction, disabled=disabled, allowed=entries(allow),
               denied=entries(deny), source_ranges=list(sources), destination_ranges=list(dests),
               target_tags=list(target_tags), target_service_accounts=[], source_tags=[],
               source_service_accounts=[], logging=logging, priority=1000, network="default",
               network_project="proj-a", action="ALLOW",
               matching_vms=[RUNNING_EXTERNAL] if vms == "running_external" else vms)


def status(scanner, cid, r):
    return scanner.CHECKS[cid].evaluate(r)


# ----------------------------------------------------------------------- port helpers

@pytest.mark.parametrize("entries,port,expected", [
    ([{"protocol": "tcp", "ports": ["22"]}], 22, True),
    ([{"protocol": "tcp", "ports": ["20-25"]}], 22, True),
    ([{"protocol": "tcp", "ports": ["23-25"]}], 22, False),
    ([{"protocol": "tcp", "ports": []}], 22, True),                # no port list = every TCP port
    ([{"protocol": "all", "ports": []}], 22, True),
    ([{"protocol": "udp", "ports": ["22"]}], 22, False),           # SSH is TCP
    ([{"protocol": "icmp", "ports": []}], 22, False),
    ([{"protocol": "tcp", "ports": ["junk", "22"]}], 22, True),
])
def test_tcp_port_open(scanner, entries, port, expected):
    assert scanner.tcp_port_open(entries, port) is expected


@pytest.mark.parametrize("entries,expected", [
    ([{"protocol": "all", "ports": []}], True),
    ([{"protocol": "tcp", "ports": []}], True),
    ([{"protocol": "udp", "ports": []}], True),
    ([{"protocol": "tcp", "ports": ["0-65535"]}], True),
    ([{"protocol": "tcp", "ports": ["1-65535"]}], True),
    ([{"protocol": "tcp", "ports": ["1-65534"]}], False),
    ([{"protocol": "tcp", "ports": ["80", "443"]}], False),
    ([{"protocol": "icmp", "ports": []}], False),
])
def test_allows_all_traffic(scanner, entries, expected):
    assert scanner.allows_all_traffic(entries) is expected


def test_explicit_ports_open_ignores_unrestricted_entries(scanner):
    found = scanner.explicit_ports_open([{"protocol": "tcp", "ports": ["3300-3310", "6379"]},
                                         {"protocol": "tcp", "ports": []}], scanner.SENSITIVE_PORTS)
    assert found == {3306: "MySQL", 6379: "Redis"}


def test_firewall_entries_names_numeric_protocols(scanner):
    from google.cloud import compute_v1 as gc
    out = scanner.firewall_entries([gc.Allowed(I_p_protocol="6", ports=["22"]), gc.Allowed(I_p_protocol="ICMP")])
    assert out == [{"protocol": "tcp", "ports": ["22"]}, {"protocol": "icmp", "ports": []}]


# ----------------------------------------------------------------------- GCP-NET-002 / 003


@pytest.mark.parametrize("cid,port", [("GCP-NET-002", "22"), ("GCP-NET-003", "3389")])
def test_ssh_and_rdp_exposure(scanner, cid, port):
    # permissive rule + a running VM with an external IP = confirmed misconfiguration (reachability still not verified)
    out = status(scanner, cid, rule(scanner, allow=[("tcp", port)]))
    assert out.status == "FAIL" and out.severity == "HIGH" and out.confidence == "MEDIUM"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], sources=("::/0",))).status == "FAIL"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", "1-65535")])).status == "FAIL"
    assert status(scanner, cid, rule(scanner, allow=[("all",)])).status == "FAIL"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], sources=("10.0.0.0/8",))).status == "PASS"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], sources=("35.235.240.0/20",))).status == "PASS"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", "8080")])).status == "PASS"
    assert status(scanner, cid, rule(scanner, allow=[("udp", port)])).status == "PASS"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], sources=())).status == "PASS"   # no internet source evidence


@pytest.mark.parametrize("cid,port", [("GCP-NET-002", "22"), ("GCP-NET-003", "3389")])
def test_ssh_and_rdp_not_applicable(scanner, cid, port):
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], disabled=True)).status == "NOT_APPLICABLE"
    assert status(scanner, cid, rule(scanner, deny=[("tcp", port)])).status == "NOT_APPLICABLE"
    assert status(scanner, cid, rule(scanner, allow=[("tcp", port)], direction="EGRESS")).status == "NOT_APPLICABLE"



def test_ssh_comment_says_what_the_rule_applies_to(scanner):
    out = status(scanner, "GCP-NET-002", rule(scanner, allow=[("tcp", "22")]))
    assert "the rule applies to all instances in the network" in out.comment and out.evidence
    assert "Reachability is not verified" in out.comment and "effective verdict" in out.comment
    out = status(scanner, "GCP-NET-002", rule(scanner, allow=[("tcp", "22")], target_tags=("bastion",)))
    assert "the rule targets bastion" in out.comment


# ----------------------------------------------------------------------- GCP-NET-004 / 005 / 006 / 007


def test_allow_all(scanner):
    out = status(scanner, "GCP-NET-004", rule(scanner, allow=[("all",)]))
    assert out.status == "FAIL" and out.severity == "CRITICAL"
    assert status(scanner, "GCP-NET-004", rule(scanner, allow=[("tcp",)])).status == "FAIL"
    assert status(scanner, "GCP-NET-004", rule(scanner, allow=[("tcp", "0-65535")])).status == "FAIL"
    assert status(scanner, "GCP-NET-004", rule(scanner, allow=[("tcp", "80", "443")])).status == "PASS"
    assert status(scanner, "GCP-NET-004", rule(scanner, allow=[("all",)], sources=("10.0.0.0/8",))).status == "PASS"
    assert status(scanner, "GCP-NET-004", rule(scanner, allow=[("all",)], disabled=True)).status == "NOT_APPLICABLE"



def test_sensitive_ports(scanner):
    out = status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "3306", "6379")]))
    assert out.status == "FAIL" and "MySQL (3306)" in out.comment and "Redis (6379)" in out.comment
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "3000-3400")])).status == "FAIL"
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "80", "443")])).status == "PASS"
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "22")])).status == "PASS"           # SSH has its own check
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "3306")], sources=("10.0.0.0/8",))).status == "PASS"
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("all",)])).status == "NOT_APPLICABLE"      # covered by NET-004
    assert status(scanner, "GCP-NET-005", rule(scanner, allow=[("tcp", "3306")], disabled=True)).status == "NOT_APPLICABLE"


def test_internet_rule_without_logging(scanner):
    assert status(scanner, "GCP-NET-006", rule(scanner, allow=[("tcp", "443")])).status == "WARNING"
    assert status(scanner, "GCP-NET-006", rule(scanner, allow=[("tcp", "443")], logging=True)).status == "PASS"
    assert status(scanner, "GCP-NET-006", rule(scanner, allow=[("tcp", "443")], sources=("10.0.0.0/8",))).status == "NOT_APPLICABLE"


def test_explicit_allow_all_egress(scanner):
    def egress(**kw):
        return rule(scanner, direction="EGRESS", sources=(), dests=kw.pop("dests", ("0.0.0.0/0",)), **kw)
    assert status(scanner, "GCP-NET-007", egress(allow=[("all",)])).status == "WARNING"
    assert status(scanner, "GCP-NET-007", egress(allow=[("tcp", "443")])).status == "PASS"
    assert status(scanner, "GCP-NET-007", egress(allow=[("all",)], dests=("10.0.0.0/8",))).status == "PASS"
    assert status(scanner, "GCP-NET-007", rule(scanner, allow=[("all",)])).status == "NOT_APPLICABLE"        # ingress rule


# ----------------------------------------------------------------------- networks

def net(scanner, errors=None, name="prod", **props):
    base = dict(legacy=False, auto_mode=False, peerings=[], internet_route_overrides=[])
    base.update(props)
    return res(scanner, "vpc_network", errors=errors, name=name, **base)


def test_default_network(scanner):
    assert status(scanner, "GCP-NET-008", net(scanner, name="default")).status == "WARNING"
    assert status(scanner, "GCP-NET-008", net(scanner, name="prod")).status == "PASS"


def test_legacy_network(scanner):
    assert status(scanner, "GCP-NET-009", net(scanner, legacy=True)).status == "FAIL"
    assert status(scanner, "GCP-NET-009", net(scanner)).status == "PASS"


def peering(project="other", state="ACTIVE", name="peer1"):
    return {"name": name, "peer_project": project, "peer_network": "net", "state": state,
            "export_custom_routes": False, "import_custom_routes": False}


def test_cross_project_peering(scanner):
    out = status(scanner, "GCP-NET-010", net(scanner, peerings=[peering("other")]))
    assert out.status == "WARNING" and "other/net" in out.comment
    assert status(scanner, "GCP-NET-010", net(scanner, peerings=[peering("proj-a")])).status == "PASS"
    assert status(scanner, "GCP-NET-010", net(scanner, peerings=[peering(None)])).status == "PASS"   # peer project unknown
    assert status(scanner, "GCP-NET-010", net(scanner)).status == "PASS"


def test_inactive_peering(scanner):
    assert status(scanner, "GCP-NET-011", net(scanner, peerings=[peering(state="INACTIVE")])).status == "WARNING"
    assert status(scanner, "GCP-NET-011", net(scanner, peerings=[peering(state="ACTIVE")])).status == "PASS"
    assert status(scanner, "GCP-NET-011", net(scanner)).status == "PASS"


def test_route_override_and_missing_evidence(scanner):
    found = [{"route": "to-appliance", "next_hop": "fw-vm", "priority": 100}]
    out = status(scanner, "GCP-NET-012", net(scanner, internet_route_overrides=found))
    assert out.status == "WARNING" and "to-appliance -> fw-vm" in out.comment
    assert status(scanner, "GCP-NET-012", net(scanner)).status == "PASS"
    denied = scanner.CollectionIssue("PERMISSION_DENIED", "no routes.list")
    out = status(scanner, "GCP-NET-012", net(scanner, errors={"internet_route_overrides": denied},
                                              internet_route_overrides=None))
    assert out.status == "ERROR"                          # an unreadable route table is never a PASS
    assert status(scanner, "GCP-NET-012", net(scanner, internet_route_overrides=None)).status == "UNKNOWN"


# ----------------------------------------------------------------------- subnets

def subnet_res(scanner, purpose="PRIVATE", **props):
    base = dict(flow_logs=False, private_google_access=False, purpose=purpose, network="n", cidr="10.0.0.0/24")
    base.update(props)
    return res(scanner, "vpc_subnet", **base)


@pytest.mark.parametrize("purpose,flow,expected", [
    ("PRIVATE", False, "FAIL"), ("PRIVATE", True, "PASS"), ("", False, "FAIL"),
    ("REGIONAL_MANAGED_PROXY", False, "NOT_APPLICABLE"), ("PRIVATE_SERVICE_CONNECT", False, "NOT_APPLICABLE"),
    ("GLOBAL_MANAGED_PROXY", False, "NOT_APPLICABLE"),
])
def test_flow_logs(scanner, purpose, flow, expected):
    assert status(scanner, "GCP-NET-013", subnet_res(scanner, purpose, flow_logs=flow)).status == expected


@pytest.mark.parametrize("purpose,pga,expected", [
    ("PRIVATE", False, "WARNING"), ("PRIVATE", True, "PASS"), ("REGIONAL_MANAGED_PROXY", False, "NOT_APPLICABLE"),
])
def test_private_google_access(scanner, purpose, pga, expected):
    assert status(scanner, "GCP-NET-014", subnet_res(scanner, purpose, private_google_access=pga)).status == expected


# ----------------------------------------------------------------------- load balancer HTTP

@pytest.mark.parametrize("scheme,target,expected", [
    ("EXTERNAL", "https://x/projects/p/global/targetHttpProxies/web", "WARNING"),
    ("EXTERNAL_MANAGED", "https://x/projects/p/global/targetHttpProxies/web", "WARNING"),
    ("EXTERNAL", "https://x/projects/p/global/targetHttpsProxies/web", "NOT_APPLICABLE"),
    ("EXTERNAL", "", "NOT_APPLICABLE"),
    ("INTERNAL_MANAGED", "https://x/projects/p/regions/r/targetHttpProxies/web", "NOT_APPLICABLE"),
])
def test_lb_plain_http(scanner, scheme, target, expected):
    r = res(scanner, "forwarding_rule", scheme=scheme, target=target, ip="1.2.3.4", port_range="80-80")
    assert status(scanner, "GCP-NET-015", r).status == expected
