"""Synthetic API data for Phase 4, Integration 1: effective firewalls, Organization Policy, Cloud Asset Inventory,
Cloud SQL and GKE. Responses are shaped like the real REST JSON (camelCase field names) or are real client-library
messages; no real project, principal or credential is used."""
import json

import httplib2
from google.cloud import compute_v1 as gc
from google.cloud import container_v1 as gk
from googleapiclient.errors import HttpError

P = "proj-a"


def http_error(status, message):
    return HttpError(httplib2.Response({"status": status}), json.dumps({"error": {"message": message}}).encode())


def forbidden(message="The caller does not have permission"):
    return http_error(403, message)


def api_disabled(api="orgpolicy.googleapis.com"):
    return http_error(403, f"{api} API has not been used in project 123456789012 before or it is disabled.")


# ---------------------------------------------------------------- effective firewalls

def fw_json(fw):
    """A compute_v1.Firewall as the REST API returns it."""
    return json.loads(gc.Firewall.to_json(fw))


def prule(priority, action="allow", src=("0.0.0.0/0",), l4=(("tcp", ("22",)),), direction="INGRESS", name=None,
          target_sas=(), target_networks=(), disabled=False, **match_extra):
    match = {"layer4Configs": [{"ipProtocol": proto, **({"ports": list(ports)} if ports else {})} for proto, ports in l4]}
    if src:
        match["srcIpRanges"] = list(src)
    match.update(match_extra)
    rule = {"kind": "compute#firewallPolicyRule", "priority": priority, "action": action, "direction": direction,
            "match": match}
    if name:
        rule["ruleName"] = name
    if target_sas:
        rule["targetServiceAccounts"] = list(target_sas)
    if target_networks:
        rule["targetResources"] = [f"https://www.googleapis.com/compute/v1/projects/{P}/global/networks/{n}"
                                   for n in target_networks]
    if disabled:
        rule["disabled"] = True
    return rule


def policy(name, ptype, *rules, priority=None):
    out = {"name": name, "shortName": name, "type": ptype, "rules": list(rules)}
    if priority is not None:
        out["priority"] = priority
    return out


def effective_table(data, policies=(), per_vm=None, errors=None, include_vpc=True):
    """Response function for compute.instances.getEffectiveFirewalls: the project's VPC rules plus policies.

    per_vm: {instance name: [policies]} added to that VM only; errors: {instance name: Exception}."""
    def respond(kw):
        if errors and kw["instance"] in errors:
            return errors[kw["instance"]]
        fws = [fw_json(f) for f in data.get("firewalls", {}).get(kw["project"], [])] if include_vpc else []
        return {"firewalls": fws, "firewallPolicys": list(policies) + list((per_vm or {}).get(kw["instance"], []))}
    return respond


# ---------------------------------------------------------------- organization policy

ORG_DEFAULT = {"spec": {}}


def org_tables(effective=None, local=(), constraints=None, list_error=None):
    effective = effective or {}

    def get(kw):
        name = kw["name"].split("/policies/")[1]
        value = effective.get(name, ORG_DEFAULT)
        return value

    names = constraints if constraints is not None else [
        "iam.disableServiceAccountKeyCreation", "iam.allowedPolicyMemberDomains", "compute.requireOsLogin",
        "compute.vmExternalIpAccess", "storage.publicAccessPrevention", "compute.skipDefaultNetworkCreation",
        "iam.automaticIamGrantsForDefaultServiceAccounts", "sql.restrictPublicIp", "compute.requireShieldedVm",
        "compute.disableSerialPortAccess", "gcp.resourceLocations"]
    lists = ("iam.allowedPolicyMemberDomains", "compute.vmExternalIpAccess", "gcp.resourceLocations")
    constraint_items = [{"name": f"projects/{P}/constraints/{n}", "constraintDefault": "ALLOW",
                         ("listConstraint" if n in lists else "booleanConstraint"): {}} for n in names]
    return {
        "orgpolicy.projects.policies.getEffectivePolicy": get,
        "orgpolicy.projects.policies.list": list_error or {"policies": [
            {"name": f"projects/123456789012/policies/{n}"} for n in local]},
        "orgpolicy.projects.constraints.list": {"constraints": constraint_items},
    }


def enforced():
    return {"spec": {"rules": [{"enforce": True}]}}


def not_enforced():
    return {"spec": {"rules": [{}]}}


def allowed_values(*values):
    return {"spec": {"rules": [{"values": {"allowedValues": list(values)}}]}}


# ---------------------------------------------------------------- Cloud Asset Inventory

def cai_result(resource, asset_type, role, *members, condition=None):
    binding = {"role": role, "members": list(members)}
    if condition:
        binding["condition"] = condition
    return {"resource": resource, "assetType": asset_type, "project": "projects/123456789012",
            "policy": {"bindings": [binding]}}


def cai_table(results, pages=1, errors=None):
    """Response function for cloudasset.v1.searchAllIamPolicies. The server matches text, so every result is returned
    for every query (the scanner must filter members itself). `pages` splits results across pages."""
    def respond(kw):
        member = kw["query"].split(":", 1)[1]
        if errors and member in errors:
            return errors[member]
        if pages <= 1:
            return {"results": list(results)}
        size = max(1, -(-len(results) // pages))
        return [{"results": results[i:i + size]} for i in range(0, len(results), size)] or [{"results": []}]
    return respond


# ---------------------------------------------------------------- Cloud SQL

def sql_instance(name, version="MYSQL_8_0", *, public=True, networks=(), ssl_mode="ENCRYPTED_ONLY", require_ssl=None,
                 backups=True, binary_log=True, pitr=True, deletion_protection=True, flags=None, cmek=None,
                 activation="ALWAYS", instance_type="CLOUD_SQL_INSTANCE", private_network=None, region="us-central1"):
    ipc = {"ipv4Enabled": public, "authorizedNetworks": [{"name": f"n{i}", "value": v} for i, v in enumerate(networks)]}
    if ssl_mode is not None:
        ipc["sslMode"] = ssl_mode
    if require_ssl is not None:
        ipc["requireSsl"] = require_ssl
    if private_network:
        ipc["privateNetwork"] = f"projects/{P}/global/networks/{private_network}"
    backup = {"enabled": backups, "binaryLogEnabled": binary_log, "pointInTimeRecoveryEnabled": pitr}
    item = {"name": name, "databaseVersion": version, "region": region, "state": "RUNNABLE",
            "instanceType": instance_type,
            "settings": {"tier": "db-custom-2-7680", "activationPolicy": activation, "ipConfiguration": ipc,
                         "backupConfiguration": backup, "deletionProtectionEnabled": deletion_protection,
                         "databaseFlags": [{"name": k, "value": v} for k, v in (flags or {}).items()]},
            "ipAddresses": ([{"type": "PRIMARY", "ipAddress": "203.0.113.10"}] if public else [])
            + ([{"type": "PRIVATE", "ipAddress": "10.20.0.5"}] if private_network else [])}
    if cmek:
        item["diskEncryptionConfiguration"] = {"kmsKeyName": cmek}
    return item


SQL_FLAG_CATALOG = {
    "MYSQL": ["local_infile", "cloudsql_iam_authentication", "general_log"],
    "POSTGRES": ["log_connections", "log_disconnections", "cloudsql.iam_authentication"],
    "SQLSERVER": ["cross db ownership chaining", "contained database authentication"],
}


def sql_tables(instances, flags_error=None, list_error=None):
    def flags(kw):
        if flags_error:
            return flags_error
        engine = next((e for e in SQL_FLAG_CATALOG if kw["databaseVersion"].startswith(e)), None)
        return {"items": [{"name": n} for n in SQL_FLAG_CATALOG.get(engine, [])]}
    return {"sqladmin.instances.list": list_error or {"items": list(instances)}, "sqladmin.flags.list": flags}


# ---------------------------------------------------------------- GKE

DEFAULT_SA = "123456789012-compute@developer.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"


def node_pool(name="default-pool", *, sa="", scopes=(FULL,), image="COS_CONTAINERD", metadata="GKE_METADATA",
              secure_boot=True, auto_upgrade=True, auto_repair=True, version="1.30.2-gke.1000"):
    return gk.NodePool(
        name=name, version=version,
        config=gk.NodeConfig(service_account=sa, oauth_scopes=list(scopes), image_type=image,
                             workload_metadata_config=gk.WorkloadMetadataConfig(mode=metadata) if metadata else None,
                             shielded_instance_config=gk.ShieldedInstanceConfig(enable_secure_boot=secure_boot)),
        management=gk.NodeManagement(auto_upgrade=auto_upgrade, auto_repair=auto_repair))


def cluster(name="prod-gke", *, location="us-central1", autopilot=False, private_endpoint=False,
            authorized=None, network_policy=False, datapath="ADVANCED_DATAPATH", abac=False, basic_auth=False,
            client_cert=False, channel="REGULAR", workload_pool="proj-a.svc.id.goog", shielded=True,
            binauthz="PROJECT_SINGLETON_POLICY_ENFORCE", secrets="ENCRYPTED", logging="logging.googleapis.com/kubernetes",
            monitoring="monitoring.googleapis.com/kubernetes", posture="BASIC", version="1.30.2-gke.1000", pools=None):
    """A real container_v1.Cluster. authorized=None: authorized networks off; a list: on with those CIDRs."""
    man = gk.MasterAuthorizedNetworksConfig(
        enabled=authorized is not None,
        cidr_blocks=[gk.MasterAuthorizedNetworksConfig.CidrBlock(cidr_block=c) for c in (authorized or [])])
    return gk.Cluster(
        name=name, location=location, status="RUNNING", current_node_count=3, current_master_version=version,
        autopilot=gk.Autopilot(enabled=autopilot),
        private_cluster_config=gk.PrivateClusterConfig(enable_private_nodes=True, enable_private_endpoint=private_endpoint),
        master_authorized_networks_config=man,
        network_policy=gk.NetworkPolicy(enabled=network_policy),
        network_config=gk.NetworkConfig(datapath_provider=datapath),
        legacy_abac=gk.LegacyAbac(enabled=abac),
        master_auth=gk.MasterAuth(username="admin" if basic_auth else "", password="x" * 16 if basic_auth else "",
                                  client_certificate_config=gk.ClientCertificateConfig(issue_client_certificate=client_cert)),
        release_channel=gk.ReleaseChannel(channel=channel) if channel else gk.ReleaseChannel(),
        workload_identity_config=gk.WorkloadIdentityConfig(workload_pool=workload_pool),
        shielded_nodes=gk.ShieldedNodes(enabled=shielded),
        binary_authorization=gk.BinaryAuthorization(evaluation_mode=binauthz),
        database_encryption=gk.DatabaseEncryption(state=secrets, key_name="projects/proj-a/locations/us/keyRings/r/cryptoKeys/k"
                                                  if secrets == "ENCRYPTED" else ""),
        logging_service=logging, monitoring_service=monitoring,
        security_posture_config=gk.SecurityPostureConfig(mode=posture),
        node_pools=pools if pools is not None else [node_pool()])


def server_config(*minors):
    versions = [f"{m}.5-gke.100" for m in minors]
    return gk.ServerConfig(valid_master_versions=versions, valid_node_versions=versions,
                           channels=[gk.ServerConfig.ReleaseChannelConfig(channel="REGULAR", valid_versions=versions)])
