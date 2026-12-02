"""Sanitized regression estate: configuration patterns from a real-project scan, with no real identity.

How this was made. The patterns below (which kinds of rule target which kinds of VM, a terminated VM with an open
rule, Google-managed agents holding Editor, conditional bindings, an unreadable organization role, a default VPC with
many subnets, public buckets with and without public access prevention, Cloud Run ingress without public invokers)
are the situations the scanner got wrong or reported ambiguously in the first live run. They are re-created here
from scratch with invented names, so no project ID, organization ID, user, service account, address or key from the
scanned environment exists in this file. Only the attributes that decide a detection result were kept.

Rules for editing this file: invented names only (proj-a, example.com, alice, vm-web-01, 123456789012 as the
placeholder number); no key material; the sanitization test in test_live_regression.py scans every fixture module.
"""
from google.cloud import compute_v1 as gc

import fixtures_iam as fi
import fixtures_net as fn

P = "proj-a"
NUMBER = "123456789012"
ORG_ROLE = f"organizations/{NUMBER}/roles/auditReader"
DEFAULT_SA = f"{NUMBER}-compute@developer.gserviceaccount.com"
AGENT = f"service-{NUMBER}@gcp-sa-pubsub.iam.gserviceaccount.com"
WORKER_SA = "worker@proj-a.iam.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"
REGIONS = ("us-central1", "europe-west1", "asia-east1", "us-east1")
NO_PAP = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}
CONDITION = {"title": "temporary-access", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"}


def _run(name, ingress="all"):
    return {"metadata": {"name": name, "labels": {"cloud.googleapis.com/location": "us-central1"},
                         "annotations": {"run.googleapis.com/ingress": ingress}},
            "status": {"url": f"https://{name}-abc123.a.run.app"}}


def regression_estate():
    bindings = [
        fi.binding("roles/owner", "user:alice@example.com"),
        fi.binding("roles/owner", "user:temp@example.com", condition=CONDITION),          # conditional binding
        fi.binding("roles/editor", f"serviceAccount:{AGENT}", f"serviceAccount:{DEFAULT_SA}"),
        fi.binding(ORG_ROLE, "group:secops@example.com"),                                # unreadable org role
        fi.binding("roles/viewer", "group:auditors@example.com"),
    ]
    d = fi.iam_estate(bindings, accounts=[fi.account(WORKER_SA), fi.account(DEFAULT_SA)],
                      keys={WORKER_SA: {"keys": []}, DEFAULT_SA: {"keys": []}},
                      sa_policies={WORKER_SA: {"bindings": []}, DEFAULT_SA: {"bindings": []}},
                      sa_activity={"activities": []}, key_activity={"activities": []})
    disc = d["discovery"]

    # ---- Cloud Run: ingress 'all' everywhere; only the invoker policy differs
    policies = {
        "svc-public": {"bindings": [fi.binding("roles/run.invoker", "allUsers")]},
        "svc-conditional": {"bindings": [fi.binding("roles/run.invoker", "allUsers", condition=CONDITION)]},
        "svc-private": {"bindings": [fi.binding("roles/run.invoker", f"serviceAccount:{WORKER_SA}")]},
        "svc-unreadable": fi.forbidden("Permission 'run.services.getIamPolicy' denied."),
    }
    disc["run.namespaces.services.list"] = {"items": [_run(n) for n in policies] + [_run("svc-internal", "internal")]}
    disc["run.projects.locations.services.getIamPolicy"] = (
        lambda kw: policies.get(kw["resource"].rsplit("/", 1)[1], {"bindings": []}))

    # ---- network: a default VPC with one subnet per region (no flow logs), a custom VPC with one
    default = [fn.subnet(f"default-{r}", f"regions/{r}", "default", f"10.{128 + i}.0.0/20", pga=True, flow=False)
               for i, r in enumerate(REGIONS)]
    custom = [fn.subnet("app-subnet", "regions/us-central1", "prod", "10.10.0.0/24", pga=True, flow=False)]
    d["networks"] = {P: [fn.network("default", auto=True), fn.network("prod")]}
    d["subnets"] = {P: [(f"regions/{r}", gc.SubnetworksScopedList(subnetworks=[s for s in default if s.name.endswith(r)]
                                                                  + (custom if r == "us-central1" else [])))
                        for r in REGIONS]}
    d["routes"] = {P: [fn.route("default-route", "0.0.0.0/0", "default",
                                gateway="projects/proj-a/global/gateways/default-internet-gateway")]}
    d["firewalls"] = {P: [
        fn.firewall("fw-ssh-any-target", allow=[("tcp", "22")], sources=["0.0.0.0/0"]),                 # all instances
        fn.firewall("fw-rdp-win-tag", allow=[("tcp", "3389")], sources=["0.0.0.0/0"], target_tags=["win"]),
        fn.firewall("fw-db-tag", network="prod", allow=[("tcp", "5432")], sources=["0.0.0.0/0"], target_tags=["db"]),
        fn.firewall("fw-ssh-by-sa", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_sas=[WORKER_SA]),
        fn.firewall("fw-ssh-no-match", allow=[("tcp", "22")], sources=["0.0.0.0/0"], target_tags=["ghost"]),
        fn.firewall("fw-web", allow=[("tcp", "80", "443")], sources=["0.0.0.0/0"], target_tags=["web"], log=True),
    ]}
    d["forwarding_rules"] = {P: []}

    # ---- compute: a running VM per exposure situation, a terminated VM and a private VM
    d["instances"] = {P: fn.instances(
        fn.vm("vm-web-01", public_ip="34.1.1.1", tags=["web"], service_accounts=fn.sa(DEFAULT_SA, FULL)),
        fn.vm("vm-job-01", public_ip="34.1.1.2", service_accounts=fn.sa(WORKER_SA, FULL)),
        fn.vm("vm-win-01", public_ip="34.1.1.3", tags=["win"], status="TERMINATED",
              service_accounts=fn.sa(DEFAULT_SA, FULL)),
        fn.vm("vm-db-01", network="prod", tags=["db"], service_accounts=fn.sa(WORKER_SA, FULL))), "proj-b": []}
    d["project_info"] = {P: fn.project_info()}
    d["disks"] = {P: []}
    d["snapshots"] = {P: []}
    d["images"] = {P: []}
    d["snapshot_iam"], d["image_iam"] = {}, {}

    # ---- storage: public without prevention, public with prevention enforced, legacy ACL mode, plain
    d["buckets"] = {P: [
        fn.bucket("bkt-public-open", bindings={"roles/storage.objectViewer": ["allUsers"]}, props=NO_PAP),
        fn.bucket("bkt-public-blocked", bindings={"roles/storage.objectViewer": ["allUsers"]}),   # PAP enforced
        fn.bucket("bkt-legacy-acl", props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}),
        fn.bucket("bkt-plain"),
    ]}
    return d
