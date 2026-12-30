"""Phase 4, Integration 1: effective firewall evaluation.

The evaluator follows Google's documented order ("Evaluation order for firewall policies and rules"):
AFTER_CLASSIC_FIREWALL (default): hierarchical, regional system, VPC rules, global network, regional network;
BEFORE_CLASSIC_FIREWALL: hierarchical, regional system, global network, regional network, VPC rules; then the implied
ingress deny. Configured findings never change; the verdict is reported next to them."""
import pytest

import fakes
import fixtures_i1 as f1
from fixtures_net import P, firewall, instances, net_estate, network, sa, vm

NET_URL = f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/default"
SSH = {"tcp": [(22, 22)]}
RDP = {"tcp": [(3389, 3389)]}
NIC = {"network_refs": {(P, "default")}, "network_ref": (P, "default"), "tags": ["web"],
       "sa_emails": ["app@proj-a.iam.gserviceaccount.com"], "vm": "vm", "nic": "nic0"}
AFTER, BEFORE = "AFTER_CLASSIC_FIREWALL", "BEFORE_CLASSIC_FIREWALL"


def vpc(name, priority=1000, allow=None, deny=None, src=("0.0.0.0/0",), tags=(), sas=(), disabled=False,
        direction="INGRESS", source_tags=()):
    rule = {"name": name, "network": NET_URL, "priority": priority, "direction": direction,
            "sourceRanges": list(src)}
    if allow:
        rule["allowed"] = [{"IPProtocol": p, **({"ports": list(ports)} if ports else {})} for p, ports in allow]
    if deny:
        rule["denied"] = [{"IPProtocol": p, **({"ports": list(ports)} if ports else {})} for p, ports in deny]
    if tags:
        rule["targetTags"] = list(tags)
    if sas:
        rule["targetServiceAccounts"] = list(sas)
    if source_tags:
        rule["sourceTags"] = list(source_tags)
    if disabled:
        rule["disabled"] = True
    return rule


def response(*vpc_rules, policies=()):
    return {"firewalls": list(vpc_rules), "firewallPolicys": list(policies)}


def verdict(scanner, resp, order=AFTER, traffic=SSH, families=(4,), expect=()):
    return scanner.nic_verdict(resp, order, NIC, traffic, list(families), expect)[0]


ALLOW_SSH = vpc("allow-ssh", allow=[("tcp", ["22"])])
DENY_SSH = vpc("deny-ssh", deny=[("tcp", ["22"])])
NP_DENY = f1.policy("gnp", "NETWORK", f1.prule(10, "deny"))
NP_ALLOW = f1.policy("gnp", "NETWORK", f1.prule(10, "allow"))


# ====================================================================== tier order: both enforcement orders

def test_tier_lists_match_the_documented_order(scanner):
    assert scanner.firewall_tiers(AFTER) == ["HIERARCHY", "SYSTEM_REGIONAL", "VPC", "NETWORK", "NETWORK_REGIONAL"]
    assert scanner.firewall_tiers(BEFORE) == ["HIERARCHY", "SYSTEM_REGIONAL", "NETWORK", "NETWORK_REGIONAL", "VPC"]
    assert scanner.firewall_tiers("") == scanner.firewall_tiers(None) == scanner.firewall_tiers(AFTER)
    assert scanner.firewall_tiers("SOMETHING_NEW") is None


@pytest.mark.parametrize("order,expected", [(AFTER, "ALLOWED"), (BEFORE, "BLOCKED")])
def test_vpc_allow_versus_global_network_policy_deny(scanner, order, expected):
    assert verdict(scanner, response(ALLOW_SSH, policies=[NP_DENY]), order) == expected


@pytest.mark.parametrize("order,expected", [(AFTER, "BLOCKED"), (BEFORE, "ALLOWED")])
def test_vpc_deny_versus_global_network_policy_allow(scanner, order, expected):
    assert verdict(scanner, response(DENY_SSH, policies=[NP_ALLOW]), order) == expected


@pytest.mark.parametrize("order", [AFTER, BEFORE])
def test_global_goto_next_continues_to_the_regional_network_policy(scanner, order):
    policies = [f1.policy("gnp", "NETWORK", f1.prule(10, "goto_next")),
                f1.policy("rnp", "NETWORK_REGIONAL", f1.prule(10, "deny"))]
    assert verdict(scanner, response(policies=policies), order) == "BLOCKED"
    # regional allow after a global goto_next
    policies[1] = f1.policy("rnp", "NETWORK_REGIONAL", f1.prule(10, "allow"))
    assert verdict(scanner, response(policies=policies), order) == "ALLOWED"


@pytest.mark.parametrize("order,expected", [(AFTER, "ALLOWED"), (BEFORE, "BLOCKED")])
def test_vpc_allow_versus_regional_network_policy_deny(scanner, order, expected):
    rnp = f1.policy("rnp", "NETWORK_REGIONAL", f1.prule(10, "deny"))
    assert verdict(scanner, response(ALLOW_SSH, policies=[rnp]), order) == expected


@pytest.mark.parametrize("order", [AFTER, BEFORE])
def test_regional_system_policy_deny_beats_a_vpc_allow(scanner, order):
    system = f1.policy("sys", "SYSTEM_REGIONAL", f1.prule(10, "deny"))
    assert verdict(scanner, response(ALLOW_SSH, policies=[system]), order) == "BLOCKED"


@pytest.mark.parametrize("order", [AFTER, BEFORE])
def test_regional_system_policy_allow_beats_network_and_vpc_denies(scanner, order):
    system = f1.policy("sys", "SYSTEM_REGIONAL", f1.prule(10, "allow"))
    assert verdict(scanner, response(DENY_SSH, policies=[system, NP_DENY]), order) == "ALLOWED"


@pytest.mark.parametrize("order", [AFTER, BEFORE])
def test_hierarchical_deny_beats_everything(scanner, order):
    h = f1.policy("org", "HIERARCHY", f1.prule(1, "deny"))
    system = f1.policy("sys", "SYSTEM_REGIONAL", f1.prule(10, "allow"))
    assert verdict(scanner, response(ALLOW_SSH, policies=[h, system, NP_ALLOW]), order) == "BLOCKED"


@pytest.mark.parametrize("order", [AFTER, BEFORE])
def test_hierarchical_goto_next_falls_through(scanner, order):
    h = f1.policy("org", "HIERARCHY", f1.prule(1, "goto_next"))
    assert verdict(scanner, response(ALLOW_SSH, policies=[h]), order) == "ALLOWED"
    assert verdict(scanner, response(policies=[h]), order) == "BLOCKED"            # then the implied deny


def test_hierarchical_allow_stops_evaluation(scanner):
    h = f1.policy("org", "HIERARCHY", f1.prule(1, "allow"))
    assert verdict(scanner, response(DENY_SSH, policies=[h, NP_DENY])) == "ALLOWED"


def test_unrecognised_enforcement_order_is_not_evaluated(scanner):
    v, detail = scanner.nic_verdict(response(ALLOW_SSH), "NEW_ORDER", NIC, SSH, [4])
    assert v == "NOT_EVALUATED" and "NEW_ORDER" in detail


# ====================================================================== rule semantics inside a tier

def test_vpc_deny_wins_at_equal_priority(scanner):
    assert verdict(scanner, response(ALLOW_SSH, DENY_SSH)) == "BLOCKED"


def test_vpc_lower_priority_number_wins(scanner):
    assert verdict(scanner, response(vpc("a", 100, allow=[("tcp", ["22"])]), vpc("d", 200, deny=[("tcp", ["22"])]))) == "ALLOWED"
    assert verdict(scanner, response(vpc("a", 300, allow=[("tcp", ["22"])]), vpc("d", 200, deny=[("tcp", ["22"])]))) == "BLOCKED"


def test_policy_rules_are_evaluated_by_rule_priority(scanner):
    p = f1.policy("gnp", "NETWORK", f1.prule(20, "allow"), f1.prule(10, "deny"))
    assert verdict(scanner, response(policies=[p])) == "BLOCKED"


def test_no_matching_rule_hits_the_implied_ingress_deny(scanner):
    v, detail = scanner.nic_verdict(response(), AFTER, NIC, SSH, [4])
    assert v == "BLOCKED" and "implied ingress deny" in detail


def test_disabled_and_egress_rules_are_ignored(scanner):
    resp = response(vpc("off", allow=[("tcp", ["22"])], disabled=True),
                    vpc("out", allow=[("tcp", ["22"])], direction="EGRESS"),
                    policies=[f1.policy("gnp", "NETWORK", f1.prule(1, "allow", disabled=True),
                                        f1.prule(2, "allow", direction="EGRESS"))])
    assert verdict(scanner, resp) == "BLOCKED"


def test_rules_that_do_not_target_the_vm_are_ignored(scanner):
    resp = response(vpc("other-tag", allow=[("tcp", ["22"])], tags=["db"]),
                    vpc("other-sa", allow=[("tcp", ["22"])], sas=["x@proj-a.iam.gserviceaccount.com"]),
                    policies=[f1.policy("gnp", "NETWORK", f1.prule(1, "allow", target_sas=["x@proj-a.iam.gserviceaccount.com"]),
                                        f1.prule(2, "allow", target_networks=["other-net"]))])
    assert verdict(scanner, resp) == "BLOCKED"
    tagged = response(vpc("web", allow=[("tcp", ["22"])], tags=["web"]))
    assert verdict(scanner, tagged) == "ALLOWED"


def test_internal_only_sources_never_match_the_internet(scanner):
    resp = response(vpc("from-tag", allow=[("tcp", ["22"])], src=(), source_tags=["bastion"]),
                    vpc("from-office", allow=[("tcp", ["22"])], src=("198.51.100.7/32",)),
                    vpc("from-private", allow=[("tcp", ["22"])], src=("10.0.0.0/8",)))
    assert verdict(scanner, resp) == "BLOCKED"


def test_port_residual_is_tracked(scanner):
    h = f1.policy("org", "HIERARCHY", f1.prule(1, "deny", l4=(("tcp", ("22",)),)))
    resp = response(vpc("all", allow=[("all", None)]), policies=[h])
    assert verdict(scanner, resp, traffic=SSH) == "BLOCKED"
    assert verdict(scanner, resp, traffic=RDP) == "ALLOWED"
    assert verdict(scanner, resp, traffic={"tcp": [(20, 25)]}) == "ALLOWED"            # 22 blocked, 20-21/23-25 allowed


def test_ipv6_is_evaluated_separately(scanner):
    v6_only = vpc("v6", allow=[("tcp", ["22"])], src=("::/0",))
    assert verdict(scanner, response(v6_only), families=(4,)) == "BLOCKED"
    assert verdict(scanner, response(v6_only), families=(6,)) == "ALLOWED"
    assert verdict(scanner, response(v6_only), families=(4, 6)) == "ALLOWED"


# ====================================================================== uncertainty

def test_security_profile_group_is_uncertain(scanner):
    p = f1.policy("gnp", "NETWORK", f1.prule(1, "apply_security_profile_group"))
    v, detail = scanner.nic_verdict(response(policies=[p]), AFTER, NIC, SSH, [4])
    assert v == "UNCERTAIN" and "security profile" in detail


def test_policy_type_without_a_documented_place_is_uncertain(scanner):
    p = f1.policy("sysg", "SYSTEM_GLOBAL", f1.prule(1, "deny"))
    v, detail = scanner.nic_verdict(response(ALLOW_SSH, policies=[p]), AFTER, NIC, SSH, [4])
    assert v == "UNCERTAIN" and "no documented place" in detail
    assert verdict(scanner, response(policies=[f1.policy("u", "UNSPECIFIED", f1.prule(1, "allow"))])) == "UNCERTAIN"


@pytest.mark.parametrize("extra", [{"srcFqdns": ["example.com"]}, {"srcRegionCodes": ["US"]},
                                   {"srcAddressGroups": ["projects/p/locations/global/addressGroups/g"]},
                                   {"srcThreatIntelligences": ["iplist-known-malicious-ips"]},
                                   {"srcSecureTags": [{"name": "tagValues/1", "state": "EFFECTIVE"}]}])
def test_unevaluable_matchers_make_the_decision_uncertain(scanner, extra):
    deny = f1.policy("org", "HIERARCHY", f1.prule(1, "deny", src=(), **extra))
    assert verdict(scanner, response(ALLOW_SSH, policies=[deny])) == "UNCERTAIN"
    allow = f1.policy("org", "HIERARCHY", f1.prule(1, "allow", src=(), **extra))
    assert verdict(scanner, response(policies=[allow])) == "UNCERTAIN"


def test_a_deny_that_covers_part_of_the_internet_leaves_a_later_allow_uncertain(scanner):
    partial = f1.policy("org", "HIERARCHY", f1.prule(1, "deny", src=("1.0.0.0/8",)))
    assert verdict(scanner, response(ALLOW_SSH, policies=[partial])) == "UNCERTAIN"


def test_internet_network_type_matches_the_internet(scanner):
    p = f1.policy("gnp", "NETWORK", f1.prule(1, "allow", src=(), srcNetworkType="INTERNET"))
    assert verdict(scanner, response(policies=[p])) == "ALLOWED"
    q = f1.policy("gnp", "NETWORK", f1.prule(1, "allow", src=(), srcNetworkType="INTRA_VPC"))
    assert verdict(scanner, response(policies=[q])) == "BLOCKED"


def test_unordered_hierarchical_policies_that_disagree_are_uncertain(scanner):
    org = f1.policy("org", "HIERARCHY", f1.prule(1, "allow"))
    folder = f1.policy("folder", "HIERARCHY", f1.prule(1, "deny"))
    v, detail = scanner.nic_verdict(response(policies=[org, folder]), AFTER, NIC, SSH, [4])
    assert v == "UNCERTAIN" and "no established order" in detail


def test_unordered_policies_where_one_passes_traffic_on_are_decided(scanner):
    org = f1.policy("org", "HIERARCHY", f1.prule(1, "goto_next"))
    folder = f1.policy("folder", "HIERARCHY", f1.prule(1, "deny"))
    assert verdict(scanner, response(ALLOW_SSH, policies=[org, folder])) == "BLOCKED"


def test_regional_policies_follow_association_priority(scanner):
    first = f1.policy("sys-a", "SYSTEM_REGIONAL", f1.prule(1, "deny"), priority=1)
    second = f1.policy("sys-b", "SYSTEM_REGIONAL", f1.prule(1, "allow"), priority=2)
    assert verdict(scanner, response(policies=[second, first])) == "BLOCKED"
    first["priority"], second["priority"] = 3, 2
    assert verdict(scanner, response(policies=[second, first])) == "ALLOWED"
    del first["priority"]
    assert verdict(scanner, response(policies=[second, first])) == "UNCERTAIN"       # order not established


def test_a_configured_rule_missing_from_the_response_makes_the_verdict_uncertain(scanner):
    v, detail = scanner.nic_verdict(response(), AFTER, NIC, SSH, [4], expect=("allow-ssh",))
    assert v == "UNCERTAIN" and "does not include configured rule(s) allow-ssh" in detail
    assert verdict(scanner, response(ALLOW_SSH), expect=("allow-ssh",)) == "ALLOWED"


def test_verdicts_aggregate_worst_first(scanner):
    agg = scanner.aggregate_verdicts
    assert agg(["BLOCKED", "ALLOWED"]) == "ALLOWED"
    assert agg(["BLOCKED", "UNCERTAIN"]) == "UNCERTAIN"
    assert agg(["BLOCKED", "NOT_EVALUATED"]) == "NOT_EVALUATED"
    assert agg(["BLOCKED"]) == "BLOCKED" and agg([]) == "NOT_APPLICABLE"


def test_traffic_set_arithmetic(scanner):
    a = scanner.traffic_from_entries([{"protocol": "tcp", "ports": ["20-30"]}])
    assert scanner.t_sub(a, SSH) == {"tcp": [(20, 21), (23, 30)]}
    assert scanner.t_and(a, SSH) == SSH and scanner.t_or(SSH, RDP) == {"tcp": [(22, 22), (3389, 3389)]}
    assert scanner.traffic_from_entries([{"protocol": "6", "ports": ["22"]}]) == SSH
    assert scanner.traffic_entries(scanner.traffic_all()) == [{"protocol": "all", "ports": []}]


# ====================================================================== end to end

CATS = ("--projects", P, "--categories", "compute,firewall_rules,firewall_policies")
APP_SA = "app@proj-a.iam.gserviceaccount.com"


def estate(policies=(), errors=None, order=None, per_vm=None, effective=True):
    d = net_estate()
    net = network("default")
    if order:
        net.network_firewall_policy_enforcement_order = order
    d["networks"] = {P: [net], "proj-b": []}
    d["firewalls"] = {P: [firewall("allow-ssh", allow=[("tcp", "22")], sources=["0.0.0.0/0"]),
                          firewall("allow-web", allow=[("tcp", "443")], sources=["0.0.0.0/0"])]}
    d["instances"] = {P: instances(vm("web", public_ip="34.0.0.1", service_accounts=sa(APP_SA)),
                                   vm("job", public_ip="34.0.0.2"),
                                   vm("off", public_ip="34.0.0.3", status="TERMINATED"),
                                   vm("private")), "proj-b": []}
    if effective:
        d["discovery"]["compute.instances.getEffectiveFirewalls"] = f1.effective_table(d, policies, per_vm, errors)
    return d


def rows(sheets, name, key=2):
    return {r[key]: r for r in sheets[name][1:]}


def test_effective_calls_are_made_per_external_interface_of_running_vms_only(run_scan):
    _, calls = run_scan(estate(), *CATS)
    made = [kw for key, kw in calls if key == "compute.instances.getEffectiveFirewalls"]
    assert sorted(kw["instance"] for kw in made) == ["job", "web"]
    assert all(kw["networkInterface"] == "nic0" and kw["project"] == P for kw in made)


def test_blocked_verdict_is_reported_next_to_an_unchanged_configured_fail(run_scan):
    deny = f1.policy("org", "HIERARCHY", f1.prule(1, "deny"))
    sheets, _ = run_scan(estate([deny]), *CATS)
    ssh = rows(sheets, "Firewall Rules")["allow-ssh"]
    assert ssh[16:18] == ["HIGH", "FAIL"]                                        # configured result unchanged
    assert ssh[14] == "BLOCKED" and "HIERARCHY org rule" in ssh[15]
    finding = next(r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-NET-002")
    assert finding["Status"] == "FAIL" and "Effective firewall verdict: BLOCKED" in finding["Why It Matters"]


def test_mixed_vms_aggregate_to_the_most_exposed_verdict(run_scan):
    deny_for_app = f1.policy("org", "HIERARCHY", f1.prule(1, "deny", target_sas=[APP_SA]))
    sheets, _ = run_scan(estate([deny_for_app]), *CATS)
    ssh = rows(sheets, "Firewall Rules")["allow-ssh"]
    assert ssh[14] == "ALLOWED" and "web/nic0: BLOCKED" in ssh[15] and "job/nic0: ALLOWED" in ssh[15]


@pytest.mark.parametrize("order,expected", [(AFTER, "ALLOWED"), (BEFORE, "BLOCKED")])
def test_network_enforcement_order_is_read_from_the_network(run_scan, order, expected):
    sheets, _ = run_scan(estate([NP_DENY], order=order), *CATS)
    assert rows(sheets, "Firewall Rules")["allow-ssh"][14] == expected


def test_failed_effective_read_keeps_the_finding_and_marks_the_services_partial(run_scan):
    denied = f1.forbidden("Required 'compute.instances.getEffectiveFirewalls' permission for 'projects/proj-a'")
    sheets, _ = run_scan(estate(errors={"web": denied, "job": denied}), *CATS)
    ssh = rows(sheets, "Firewall Rules")["allow-ssh"]
    assert ssh[16:18] == ["HIGH", "FAIL"] and ssh[14] == "NOT_EVALUATED" and "Permission denied" in ssh[15]
    summary = {r[1]: r for r in fakes.summary_table(sheets)}
    assert summary["Firewall Rules"][2] == "PARTIAL" and "Permission denied" in summary["Firewall Rules"][11]
    assert summary["Compute Engine"][2] == "PARTIAL"
    assert summary["Firewall Policies"][2] == "PARTIAL"


def test_one_failed_interface_is_not_evaluated_and_the_rest_still_decide(run_scan):
    sheets, _ = run_scan(estate(errors={"job": f1.http_error(503, "backend error")}), *CATS)
    ssh = rows(sheets, "Firewall Rules")["allow-ssh"]
    assert ssh[14] == "ALLOWED" and "job/nic0: NOT_EVALUATED" in ssh[15]


def test_unreadable_network_list_means_not_evaluated(run_scan):
    d = estate()
    d["networks"] = {P: f1.forbidden("no compute.networks.list")}
    sheets, _ = run_scan(d, *CATS)
    ssh = rows(sheets, "Firewall Rules")["allow-ssh"]
    assert ssh[14] == "NOT_EVALUATED" and "enforcement order is unknown" in ssh[15]
    assert {r[1]: r for r in fakes.summary_table(sheets)}["Firewall Rules"][2] == "PARTIAL"


def test_vm_finding_carries_its_own_verdict(run_scan):
    deny = f1.policy("org", "HIERARCHY", f1.prule(1, "deny"))
    sheets, _ = run_scan(estate([deny]), *CATS)
    vm_row = rows(sheets, "Compute Engine")["web"]
    assert vm_row[15] == "FAIL"                                                   # COMPUTE-001 unchanged
    finding = next(r for r in fakes.workbook_rows(sheets, "Findings")
                   if r["Finding ID"] == "GCP-COMPUTE-001" and "web" in r["Resource / Scope"])
    assert "Effective firewall verdict: BLOCKED" in finding["Why It Matters"]


def test_policy_rule_opening_admin_ports_is_a_finding_once_per_rule(run_scan):
    np = f1.policy("net-policy", "NETWORK", f1.prule(100, "allow", l4=(("tcp", ("22", "3389")),), name="admin-anywhere"),
                   f1.prule(200, "allow", l4=(("tcp", ("443",)),), name="https"),
                   f1.prule(300, "allow", src=("198.51.100.0/24",), name="office"),
                   f1.prule(400, "deny", name="deny-all"))
    sheets, _ = run_scan(estate([np]), *CATS)
    pol = rows(sheets, "Firewall Policies", key=4)
    assert set(pol) == {"admin-anywhere", "https"}                                # only allow rules from the whole internet
    admin = pol["admin-anywhere"]
    assert admin[3] == "NETWORK" and admin[9] == "job, web" and admin[12:14] == ["HIGH", "FAIL"]
    assert admin[10] in ("ALLOWED", "UNCERTAIN") and pol["https"][13] == "PASS"
    assert len([r for r in fakes.workbook_rows(sheets, "Findings") if r["Finding ID"] == "GCP-NET-017"]) == 1


def test_all_port_policy_rule_is_critical(run_scan):
    np = f1.policy("open", "HIERARCHY", f1.prule(1, "allow", l4=(("all", ()),), name="any"))
    sheets, _ = run_scan(estate([np]), *CATS)
    assert rows(sheets, "Firewall Policies", key=4)["any"][12:14] == ["CRITICAL", "FAIL"]


def test_no_external_vms_means_no_effective_calls_and_an_empty_policy_sheet(run_scan):
    d = estate()
    d["instances"] = {P: instances(vm("private")), "proj-b": []}
    sheets, calls = run_scan(d, *CATS)
    assert not [k for k, _ in calls if k.endswith("getEffectiveFirewalls")]
    assert sheets["Firewall Policies"][1] == ["No findings"]
    assert rows(sheets, "Firewall Rules")["allow-ssh"][14] == "NOT_APPLICABLE"


def test_blocked_verdict_removes_the_exposure_boost_only(scanner):
    row = {"severity": "HIGH", "type": "Confirmed misconfiguration", "confidence": "MEDIUM", "status": "FAIL",
           "id": "GCP-NET-002", "verdict": "ALLOWED"}
    allowed = scanner.priority_score(row)
    row["verdict"] = "BLOCKED"
    blocked = scanner.priority_score(row)
    row["verdict"] = "NOT_EVALUATED"
    assert allowed > blocked and scanner.priority_score(row) == allowed


def test_the_fake_rejects_a_call_without_the_required_interface(scanner):
    compute = fakes.real_service("compute", "v1")
    with pytest.raises(TypeError):
        compute.instances().getEffectiveFirewalls(project=P, zone="z", instance="i")
