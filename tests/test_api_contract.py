"""Contract tests: what the collectors read must exist in Google's real API definitions.

Two independent sources are used, both available offline:
  * the protobuf messages shipped with google-cloud-compute (what the collectors actually call), and
  * the discovery documents bundled with google-api-python-client (Google's published REST schemas).
A field name that exists in one and not the other, or in neither, fails here.
"""
import ast
import re
from pathlib import Path

import pytest
from google.cloud import compute_v1 as gc
from google.cloud import storage as real_storage

import fakes
import fixtures

SOURCE = (Path(__file__).resolve().parent.parent / "gcp_audit.py").read_text(encoding="utf-8")

# proto message -> (discovery schema, fields the scanner reads on it)
COMPUTE_READS = {
    "Network": ("Network", ["name", "I_pv4_range", "auto_create_subnetworks", "peerings", "routing_config"]),
    "NetworkPeering": ("NetworkPeering", ["name", "network", "state", "export_custom_routes", "import_custom_routes"]),
    "NetworkRoutingConfig": ("NetworkRoutingConfig", ["routing_mode"]),
    "Subnetwork": ("Subnetwork", ["name", "network", "ip_cidr_range", "purpose", "private_ip_google_access",
                                   "log_config", "enable_flow_logs", "region"]),
    "SubnetworkLogConfig": ("SubnetworkLogConfig", ["enable"]),
    "Firewall": ("Firewall", ["name", "network", "direction", "priority", "disabled", "allowed", "denied",
                              "source_ranges", "destination_ranges", "source_tags", "target_tags",
                              "source_service_accounts", "target_service_accounts", "log_config"]),
    "FirewallLogConfig": ("FirewallLogConfig", ["enable"]),
    "Route": ("Route", ["name", "dest_range", "network", "next_hop_gateway", "next_hop_instance", "next_hop_ip",
                        "next_hop_vpn_tunnel", "next_hop_ilb", "next_hop_peering", "priority"]),
    "Instance": ("Instance", ["name", "id", "machine_type", "status", "network_interfaces", "deletion_protection",
                              "creation_timestamp", "service_accounts", "shielded_instance_config",
                              "can_ip_forward", "metadata", "tags"]),
    "Tags": ("Tags", ["items"]),
    "NetworkInterface": ("NetworkInterface", ["access_configs", "network"]),
    "AccessConfig": ("AccessConfig", ["nat_i_p"]),
    "ServiceAccount": ("ServiceAccount", ["email", "scopes"]),
    "ShieldedInstanceConfig": ("ShieldedInstanceConfig", ["enable_secure_boot", "enable_vtpm", "enable_integrity_monitoring"]),
    "Metadata": ("Metadata", ["items"]),
    "Disk": ("Disk", ["name", "size_gb", "type_", "status", "users", "disk_encryption_key", "creation_timestamp"]),
    "CustomerEncryptionKey": ("CustomerEncryptionKey", ["kms_key_name", "sha256"]),
    "Snapshot": ("Snapshot", ["name", "creation_timestamp", "snapshot_encryption_key"]),
    "Image": ("Image", ["name", "creation_timestamp", "image_encryption_key"]),
    "Project": ("Project", ["common_instance_metadata"]),
    "Policy": ("Policy", ["bindings"]),
    "Binding": ("Binding", ["members", "role", "condition"]),
    "ForwardingRule": ("ForwardingRule", ["name", "load_balancing_scheme", "I_p_address", "I_p_protocol",
                                          "backend_service", "target", "port_range"]),
}


@pytest.fixture(scope="module")
def compute_schemas():
    return fakes.real_service("compute", "v1")._rootDesc["schemas"]


@pytest.mark.parametrize("message", sorted(COMPUTE_READS))
def test_compute_fields_exist_in_proto_and_discovery_schema(message, compute_schemas):
    schema_name, fields = COMPUTE_READS[message]
    proto = getattr(gc.types, message)
    descriptor = proto.pb().DESCRIPTOR.fields_by_name
    schema_props = compute_schemas[schema_name]["properties"]
    for name in fields:
        assert name in descriptor, f"{message}.{name} does not exist in google-cloud-compute"
        json_name = descriptor[name].json_name
        assert json_name in schema_props, f"{message}.{name} ({json_name}) is not in the discovery schema {schema_name}"


def test_firewall_entry_fields_match_discovery(compute_schemas):
    props = compute_schemas["Firewall"]["properties"]
    for list_field, message in (("allowed", gc.Allowed), ("denied", gc.Denied)):
        item_props = props[list_field]["items"]["properties"]
        for name in ("I_p_protocol", "ports"):
            assert message.pb().DESCRIPTOR.fields_by_name[name].json_name in item_props, (list_field, name)


def test_metadata_item_fields_match_discovery(compute_schemas):
    item_props = compute_schemas["Metadata"]["properties"]["items"]["items"]["properties"]
    for name in ("key", "value"):
        assert gc.Items.pb().DESCRIPTOR.fields_by_name[name].json_name in item_props


def test_iam_policy_request_fields_exist():
    for request in (gc.GetIamPolicySnapshotRequest, gc.GetIamPolicyImageRequest):
        assert {"project", "resource", "options_requested_policy_version"} <= set(request.pb().DESCRIPTOR.fields_by_name)


def test_every_compute_and_storage_name_the_scanner_uses_exists():
    """Any compute_v1.<X> / storage.<X> referenced in gcp_audit.py must exist in the real libraries."""
    tree = ast.parse(SOURCE)
    used = {(n.value.id, n.attr) for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in ("compute_v1", "storage")}
    assert ("compute_v1", "FirewallsClient") in used and ("storage", "Client") in used     # the scan actually works
    modules = {"compute_v1": gc, "storage": real_storage}
    missing = sorted(f"{m}.{a}" for m, a in used if not hasattr(modules[m], a))
    assert not missing, missing


def test_client_methods_the_scanner_calls_accept_the_arguments_it_passes():
    """The fakes bind every call against the real client signatures; prove that the binding is strict."""
    fakes_ns = fakes.make_cloud_fakes(fixtures.happy_data())["compute_v1"]
    with pytest.raises(TypeError):
        fakes_ns.FirewallsClient().list(proj="x")                        # misspelt argument
    with pytest.raises(TypeError):
        fakes_ns.ProjectsClient().get()                                  # missing required argument
    list(fakes_ns.FirewallsClient().list(project="proj-a"))


def test_project_fields_used_for_the_executive_summary_exist_in_the_resource_manager_schema():
    props = fakes.real_service("cloudresourcemanager", "v1")._rootDesc["schemas"]["Project"]["properties"]
    assert {"projectId", "name", "projectNumber", "lifecycleState"} <= set(props)


def test_project_lookup_call_matches_the_real_signature():
    """crm projects.get(projectId=...) is what names an explicitly requested project."""
    svc = fakes.make_build({})("cloudresourcemanager", "v1")
    svc.projects().get(projectId="proj-a")
    with pytest.raises(TypeError):
        svc.projects().get(project="proj-a")                                    # the real parameter is projectId


def test_organization_role_lookup_call_matches_the_real_signature():
    svc = fakes.make_build({})("iam", "v1")
    svc.organizations().roles().get(name="organizations/1/roles/r")
    svc.projects().roles().get(name="projects/p/roles/r")
    with pytest.raises(TypeError):
        svc.organizations().roles().get(role="organizations/1/roles/r")


# ----------------------------------------------------------------------------- Cloud Storage

@pytest.fixture(scope="module")
def bucket_schema():
    return fakes.real_service("storage", "v1")._rootDesc["schemas"]


def _check_keys(value, props, schemas, path):
    """Every key of an API-shaped dict must exist in the discovery schema (following $ref and arrays)."""
    for key, sub in value.items():
        assert key in props, f"{path}.{key} is not in the discovery schema"
        spec = props[key]
        if isinstance(sub, dict):
            spec = schemas[spec["$ref"]] if "$ref" in spec else spec
            if "properties" in spec:
                _check_keys(sub, spec["properties"], schemas, f"{path}.{key}")


def test_bucket_fixture_json_matches_the_storage_discovery_schema(bucket_schema):
    props = bucket_schema["Bucket"]["properties"]
    _check_keys(fixtures.BUCKET_PROPS, props, bucket_schema, "Bucket")
    extra = {"retentionPolicy": {"retentionPeriod": "3600", "isLocked": True},
             "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}, "publicAccessPrevention": "inherited"},
             "encryption": {"defaultKmsKeyName": "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
             "locationType": "multi-region"}
    _check_keys(extra, props, bucket_schema, "Bucket")


def test_acl_entries_have_the_fields_the_scanner_reads(bucket_schema):
    for schema in ("BucketAccessControl", "ObjectAccessControl"):
        assert {"entity", "role"} <= set(bucket_schema[schema]["properties"])
    assert {"acl", "defaultObjectAcl"} <= set(bucket_schema["Bucket"]["properties"])


def test_real_bucket_class_parses_fixture_json_the_way_the_collector_expects():
    b = fixtures._bucket("x", {}, props={"retentionPolicy": {"retentionPeriod": "3600", "isLocked": True},
                                         "locationType": "region"})
    cfg = b.iam_configuration
    assert cfg.uniform_bucket_level_access_enabled is True and cfg.public_access_prevention == "enforced"
    assert b.versioning_enabled is True and b.retention_period == 3600 and b.retention_policy_locked is True
    assert b.get_logging() == {"logBucket": "access-logs", "logObjectPrefix": "logs/"}
    assert b.location_type == "region" and b.storage_class == "STANDARD"
    assert re.match(r"2023-01-02 03:04:05", str(b.time_created))


def test_storage_client_calls_match_real_signatures():
    import inspect
    assert "requested_policy_version" in inspect.signature(real_storage.Bucket.get_iam_policy).parameters
    assert "reload" in dir(real_storage.acl.ACL)
    assert hasattr(real_storage.Bucket, "get_logging")


# ---------------------------------------------------------------- Cloud Run (v1 discovery document)

def _run_doc():
    import json
    import os
    import googleapiclient
    path = os.path.join(os.path.dirname(googleapiclient.__file__), "discovery_cache", "documents", "run.v1.json")
    return json.load(open(path, encoding="utf-8"))


def test_cloud_run_reads_exist_in_the_published_v1_schema():
    schemas = _run_doc()["schemas"]
    assert {"metadata", "status"} <= set(schemas["Service"]["properties"])
    assert {"name", "labels", "annotations"} <= set(schemas["ObjectMeta"]["properties"])
    assert "url" in schemas["ServiceStatus"]["properties"]
    assert {"bindings"} <= set(schemas["Policy"]["properties"])
    assert {"role", "members", "condition"} <= set(schemas["Binding"]["properties"])
    assert {"title", "expression"} <= set(schemas["Expr"]["properties"])


def test_cloud_run_invoker_policy_method_matches_what_the_collector_calls():
    doc = _run_doc()
    method = doc["resources"]["projects"]["resources"]["locations"]["resources"]["services"]["methods"]["getIamPolicy"]
    assert method["httpMethod"] == "GET"                                   # a read
    assert set(method["parameters"]) == {"resource", "options.requestedPolicyVersion"}
    assert method["scopes"]
    listing = doc["resources"]["namespaces"]["resources"]["services"]["methods"]["list"]
    assert listing["httpMethod"] == "GET"


def test_cloud_run_collector_only_uses_methods_that_exist_on_the_real_client():
    run = fakes.real_service("run", "v1")
    run.namespaces().services().list(parent="namespaces/p")
    run.projects().locations().services().getIamPolicy(
        resource="projects/p/locations/r/services/s", options_requestedPolicyVersion=3)
    with pytest.raises(TypeError):
        run.projects().locations().services().getIamPolicy(resource="x", body={"options": {}})
