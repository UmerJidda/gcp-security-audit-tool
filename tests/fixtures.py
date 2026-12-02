"""Synthetic GCP API data. No real project IDs, principals or credentials."""
from types import SimpleNamespace as NS

from google.cloud import compute_v1 as gc

import fakes

PROJECTS = ["proj-a", "proj-b"]

BUCKET_PROPS = {
    "location": "US", "storageClass": "STANDARD", "timeCreated": "2023-01-02T03:04:05.000Z",
    "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}, "publicAccessPrevention": "enforced"},
    "versioning": {"enabled": True},
    "logging": {"logBucket": "access-logs", "logObjectPrefix": "logs/"},
}


# Public access prevention not enforced (uniform access still on), so a public binding is effective.
NO_PAP = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}


def _bucket(name, members_by_role, props=None, **kw):
    """A real storage.Bucket: property parsing is the library's own, fed with API-shaped JSON."""
    merged = {**BUCKET_PROPS, **(props or {})}
    bindings = [{"role": r, "members": set(m)} for r, m in members_by_role.items()]
    return fakes.make_bucket(name, merged, bindings=bindings, **kw)


def _instance(name, public_ip=None, network="default", tags=(), project="proj-a", **extra):
    """A real compute_v1.Instance, on `network` with the given network tags."""
    access = [gc.AccessConfig(nat_i_p=public_ip)] if public_ip else []
    attrs = dict(
        name=name, id=1000 + len(name), machine_type="zones/us-central1-a/machineTypes/e2-small",
        status="RUNNING", tags=gc.Tags(items=list(tags)),
        network_interfaces=[gc.NetworkInterface(
            network=f"https://www.googleapis.com/compute/v1/projects/{project}/global/networks/{network}",
            access_configs=access)],
        deletion_protection=False, creation_timestamp="2023-05-06T07:08:09.000-07:00",
        service_accounts=[gc.ServiceAccount(email="vm-sa@proj-a.iam.gserviceaccount.com", scopes=[])],
        shielded_instance_config=gc.ShieldedInstanceConfig(
            enable_secure_boot=False, enable_vtpm=True, enable_integrity_monitoring=True),
    )
    attrs.update(extra)
    return gc.Instance(**attrs)


def _cluster(name, **extra):
    attrs = dict(
        name=name, location="us-central1", status="RUNNING", current_node_count=3,
        current_master_version="1.29.1-gke.100",
        private_cluster_config=NS(enable_private_nodes=True),
        network_policy=NS(enabled=True),
        workload_identity_config=NS(workload_pool="proj-a.svc.id.goog"),
    )
    attrs.update(extra)
    return NS(**attrs)


def _iam_policy(kw):
    res = kw["resource"]
    if res == "proj-a":
        return {"bindings": [
            {"role": "roles/owner", "members": ["user:alice@example.com"]},
            {"role": "roles/editor", "members": ["serviceAccount:ci@proj-a.iam.gserviceaccount.com"]},
            {"role": "roles/viewer", "members": ["group:auditors@example.com"]},
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
        ]}
    return {"bindings": [
        {"role": "roles/viewer", "members": ["user:bob@example.com"]},
        {"role": "roles/pubsub.viewer", "members": ["allAuthenticatedUsers"]},
        {"role": "roles/compute.viewer", "members": ["user:carol@example.com"],
         "condition": {"title": "temp", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}},
    ]}


def _services(kw):
    all_services = [
        {"config": {"name": "logging.googleapis.com"}, "state": "ENABLED"},
        {"config": {"name": "monitoring.googleapis.com"}, "state": "DISABLED"},
        {"config": {"name": "compute.googleapis.com"}, "state": "ENABLED"},
    ]
    if kw.get("parent") == "projects/proj-b":
        all_services[1]["state"] = "ENABLED"
    if kw.get("filter") == "state:ENABLED":
        all_services = [s for s in all_services if s["state"] == "ENABLED"]
    if kw.get("parent") == "projects/proj-b":
        # exercise pagination: two pages
        return [{"services": all_services[:1]}, {"services": all_services[1:]}]
    return {"services": all_services}


def happy_data():
    zone = "zones/us-central1-a"
    d = {
        "networks": {p: [gc.Network(name="default"), gc.Network(name="custom-net")] for p in PROJECTS},
        "instances": {
            "proj-a": [(zone, gc.InstancesScopedList(instances=[_instance("vm-public", "34.1.1.1"),
                                                                _instance("vm-private")])),
                       ("zones/us-east1-b", gc.InstancesScopedList(instances=[]))],
            "proj-b": [(zone, gc.InstancesScopedList(instances=[_instance("vm-b")]))],
        },
        "forwarding_rules": {
            "proj-a": [("regions/us-central1", gc.ForwardingRulesScopedList(forwarding_rules=[
                gc.ForwardingRule(name="lb-ext", load_balancing_scheme="EXTERNAL", I_p_address="35.2.2.2",
                                  I_p_protocol="TCP", backend_service="bs1"),
                gc.ForwardingRule(name="lb-int", load_balancing_scheme="INTERNAL", I_p_address="10.0.0.5",
                                  I_p_protocol="TCP", backend_service="bs2")]))],
            "proj-b": [],
        },
        "buckets": {
            "proj-a": [_bucket("a-public", {"roles/storage.objectViewer": ["allUsers"]}, props=NO_PAP),
                       _bucket("a-private", {"roles/storage.admin": ["user:alice@example.com"]})],
            "proj-b": [_bucket("b-authd", {"roles/storage.objectViewer": ["allAuthenticatedUsers"]}, props=NO_PAP)],
        },
        "clusters": {
            "proj-a": [_cluster("gke-1")],
            "proj-b": [_cluster("gke-open", private_cluster_config=NS(enable_private_nodes=False),
                                network_policy=NS(enabled=False),
                                workload_identity_config=NS(workload_pool=""))],
        },
        "datasets": {"proj-a": [NS(dataset_id="ds1")], "proj-b": []},
        "topics": {"proj-a": [NS(name="projects/proj-a/topics/t1")], "proj-b": []},
        "secrets": {"proj-a": [NS(name="projects/proj-a/secrets/s1")], "proj-b": []},
    }
    crm = "cloudresourcemanager."
    d["discovery"] = {
        crm + "projects.list": [
            {"projects": [{"projectId": "proj-a", "lifecycleState": "ACTIVE"},
                          {"projectId": "proj-gone", "lifecycleState": "DELETE_REQUESTED"}]},
            {"projects": [{"projectId": "proj-b", "lifecycleState": "ACTIVE"}]},
        ],
        crm + "projects.getIamPolicy": _iam_policy,
        "serviceusage.services.list": _services,
        "dns.managedZones.list": lambda kw: {"managedZones": [
            {"name": "zone1", "dnsName": "example.com."}]} if kw["project"] == "proj-a" else {},
        "cloudfunctions.projects.locations.functions.list": lambda kw: {"functions": [
            {"name": "projects/proj-a/locations/us-central1/functions/fn1"}]}
            if "proj-a" in kw["parent"] else {},
        "run.namespaces.services.list": lambda kw: {"items": [
            {"metadata": {"name": "svc-open", "labels": {"cloud.googleapis.com/location": "us-central1"},
                          "annotations": {"run.googleapis.com/ingress": "all"}},
             "status": {"url": "https://svc-open.a.run.app"}},
            {"metadata": {"name": "svc-internal", "labels": {"cloud.googleapis.com/location": "us-central1"},
                          "annotations": {"run.googleapis.com/ingress": "internal"}},
             "status": {"url": "https://svc-internal.a.run.app"}},
        ]} if kw["parent"] == "namespaces/proj-a" else {},
        "run.projects.locations.services.getIamPolicy": lambda kw: (
            {"bindings": [{"role": "roles/run.invoker", "members": ["allUsers"]}]}
            if kw["resource"].endswith("/svc-open") else {"bindings": []}),
        "artifactregistry.projects.locations.list": {"locations": [{"locationId": "us-central1"}]},
        "artifactregistry.projects.locations.repositories.list": lambda kw: {"repositories": [
            {"name": "projects/proj-a/locations/us-central1/repositories/repo1", "format": "DOCKER"}]}
            if "proj-a" in kw["parent"] else {},
        "cloudscheduler.projects.locations.list": {"locations": [{"locationId": "us-central1"}]},
        "cloudscheduler.projects.locations.jobs.list": lambda kw: {"jobs": [
            {"name": "projects/proj-a/locations/us-central1/jobs/job1", "schedule": "0 * * * *"}]}
            if "proj-a" in kw["parent"] else {},
        "cloudtasks.projects.locations.list": {"locations": [{"locationId": "us-central1"}]},
        "cloudtasks.projects.locations.queues.list": lambda kw: {"queues": [
            {"name": "projects/proj-a/locations/us-central1/queues/q1", "state": "RUNNING"}]}
            if "proj-a" in kw["parent"] else {},
    }
    return d
