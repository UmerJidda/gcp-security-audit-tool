"""Synthetic network, compute and storage estate for Phase 3 tests.

Compute objects are real google-cloud-compute messages and buckets are real storage.Bucket objects,
so a collector that reads a misspelled field fails here instead of reading as "missing".
No real project IDs, addresses or credentials.
"""
import httplib2
from google.cloud import compute_v1 as gc
from googleapiclient.errors import HttpError

import fixtures

P = "proj-a"


def url(project, kind, name):
    return f"https://www.googleapis.com/compute/v1/projects/{project}/global/{kind}/{name}"


def forbidden(message="The caller does not have permission"):
    return HttpError(httplib2.Response({"status": 403}), ('{"error":{"message":"%s"}}' % message).encode())


def entries(*specs, kind=gc.Allowed):
    """entries(("tcp", "22", "80-90"), ("icmp",)) -> [Allowed, ...] (kind=gc.Denied for deny rules)"""
    return [kind(I_p_protocol=s[0], ports=list(s[1:])) for s in specs]


def firewall(name, *, network="default", direction="INGRESS", allow=(), deny=(), sources=(), dests=(),
             target_tags=(), source_tags=(), target_sas=(), priority=1000, disabled=False, log=False, project=P):
    return gc.Firewall(
        name=name, network=url(project, "networks", network), direction=direction, priority=priority,
        allowed=entries(*allow), denied=entries(*deny, kind=gc.Denied), source_ranges=list(sources),
        destination_ranges=list(dests), target_tags=list(target_tags), source_tags=list(source_tags),
        target_service_accounts=list(target_sas), disabled=disabled, log_config=gc.FirewallLogConfig(enable=log))


def network(name, *, peerings=(), legacy=False, auto=False, project=P):
    return gc.Network(
        name=name, auto_create_subnetworks=auto, I_pv4_range="10.240.0.0/16" if legacy else "",
        routing_config=gc.NetworkRoutingConfig(routing_mode="REGIONAL"),
        peerings=[gc.NetworkPeering(name=n, network=url(pp, "networks", pn), state=state,
                                    export_custom_routes=export, import_custom_routes=imp)
                  for n, pp, pn, state, export, imp in peerings])


def subnet(name, region, net, cidr, *, purpose="PRIVATE", pga=False, flow=False, project=P):
    return gc.Subnetwork(
        name=name, network=url(project, "networks", net), ip_cidr_range=cidr, purpose=purpose,
        private_ip_google_access=pga, log_config=gc.SubnetworkLogConfig(enable=flow), region=region)


def subnets(*items, region="regions/us-central1"):
    return [(region, gc.SubnetworksScopedList(subnetworks=list(items)))]


def route(name, dest, net, *, gateway="", instance="", ip="", peering="", project=P):
    return gc.Route(name=name, dest_range=dest, network=url(project, "networks", net),
                    next_hop_gateway=gateway, next_hop_instance=instance, next_hop_ip=ip,
                    next_hop_peering=peering, priority=1000)


def metadata(**pairs):
    return gc.Metadata(items=[gc.Items(key=k.replace("_", "-"), value=v) for k, v in pairs.items()])


def project_info(**pairs):
    return gc.Project(common_instance_metadata=metadata(**pairs))


def disk(name, zone="us-central1-a", *, users=(), status="READY", cmek=None, csek=False):
    kwargs = {}
    if cmek:
        kwargs["disk_encryption_key"] = gc.CustomerEncryptionKey(kms_key_name=cmek)
    elif csek:
        kwargs["disk_encryption_key"] = gc.CustomerEncryptionKey(sha256="abc123")
    return gc.Disk(name=name, size_gb=10, type_=f"zones/{zone}/diskTypes/pd-balanced", status=status,
                   users=[f"zones/{zone}/instances/{u}" for u in users], creation_timestamp="2024-01-01T00:00:00.000-00:00",
                   **kwargs)


def disks(*items, zone="zones/us-central1-a"):
    return [(zone, gc.DisksScopedList(disks=list(items)))]


def snapshot_obj(name, cmek=None):
    kwargs = {"snapshot_encryption_key": gc.CustomerEncryptionKey(kms_key_name=cmek)} if cmek else {}
    return gc.Snapshot(name=name, creation_timestamp="2024-02-01T00:00:00.000-00:00", status="READY", **kwargs)


def image_obj(name, cmek=None):
    kwargs = {"image_encryption_key": gc.CustomerEncryptionKey(kms_key_name=cmek)} if cmek else {}
    return gc.Image(name=name, creation_timestamp="2024-02-01T00:00:00.000-00:00", status="READY", **kwargs)


def policy(*members, role="roles/compute.storageAdmin"):
    return gc.Policy(bindings=[gc.Binding(role=role, members=list(members))])


def vm(name, **extra):
    """An instance (default network, no tags unless given); extra fields go straight to compute_v1.Instance."""
    public = extra.pop("public_ip", None)
    return fixtures._instance(name, public, **extra)


def instances(*items, zone="zones/us-central1-a"):
    return [(zone, gc.InstancesScopedList(instances=list(items)))]


def sa(email="vm-sa@proj-a.iam.gserviceaccount.com", *scopes):
    return [gc.ServiceAccount(email=email, scopes=list(scopes))]


def bucket(name, *, bindings=None, props=None, **kw):
    return fixtures._bucket(name, bindings if bindings is not None else {"roles/storage.admin": ["user:alice@example.com"]},
                            props=props, **kw)


def net_estate(**overrides):
    """happy_data with the network/compute/storage evidence replaced by the given values (per project)."""
    d = fixtures.happy_data()
    for key, value in overrides.items():
        d[key] = value
    return d


def acl(*entities, role="READER"):
    return [{"entity": e, "role": role} for e in entities]
