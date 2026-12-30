"""A realistic but entirely synthetic GCP project, used for the sample workbook and the report tests.

Everything here is invented: project, principals, addresses, buckets and keys. It models the situations seen
when running the scanner on a real project (an organization-level custom role that cannot be read, Google-managed
service agents, firewall rules that match VMs and rules that match nothing, a terminated VM, a default VPC with
several subnets without flow logs, public and non-public buckets).
"""
from google.cloud import compute_v1 as gc

import fixtures_i1 as f1
import fixtures_iam as fi
import fixtures_net as fn

P = "proj-a"
PROJECT_NAME = "Sample Production Project (mock data)"
ORG_ROLE = "organizations/123456789012/roles/auditReader"
DEFAULT_SA = "123456789012-compute@developer.gserviceaccount.com"
AGENT = "service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com"
APP_SA = "app@proj-a.iam.gserviceaccount.com"
FULL = "https://www.googleapis.com/auth/cloud-platform"
REGIONS = ("us-central1", "europe-west1", "asia-east1", "us-east1")


def _subnet_scopes():
    default = [fn.subnet(f"default-{r}", f"regions/{r}", "default", f"10.{128 + i}.0.0/20", pga=True, flow=False)
               for i, r in enumerate(REGIONS)]
    prod = [fn.subnet("prod-app", "regions/us-central1", "prod", "10.10.0.0/24", pga=True, flow=True),
            fn.subnet("prod-db", "regions/us-central1", "prod", "10.10.1.0/24", pga=False, flow=False),
            fn.subnet("prod-proxy", "regions/us-central1", "prod", "10.10.9.0/24",
                      purpose="REGIONAL_MANAGED_PROXY")]
    out = []
    for r in REGIONS:
        items = [s for s in default if s.name == f"default-{r}"] + (prod if r == "us-central1" else [])
        out.append((f"regions/{r}", gc.SubnetworksScopedList(subnetworks=items)))
    return out


def sample_estate():
    bindings = [
        fi.binding("roles/owner", "user:alice@example.com"),
        fi.binding("roles/editor", f"serviceAccount:{DEFAULT_SA}", f"serviceAccount:{AGENT}"),
        fi.binding("roles/iam.serviceAccountTokenCreator", "group:ops@example.com"),
        fi.binding("roles/viewer", "user:contractor@gmail.com", "group:auditors@example.com"),
        fi.binding(ORG_ROLE, "group:secops@example.com"),
        fi.binding("projects/proj-a/roles/custom1", "user:dev@example.com"),
        fi.binding("roles/storage.objectViewer", "serviceAccount:" + APP_SA),
    ]
    keys = {APP_SA: {"keys": [fi.sa_key(APP_SA, "k1", "2023-01-01T00:00:00Z"),
                              fi.sa_key(APP_SA, "sys1", "2025-01-01T00:00:00Z", key_type="SYSTEM_MANAGED")]},
            DEFAULT_SA: {"keys": []}}
    d = fi.iam_estate(
        bindings, accounts=[fi.account(APP_SA, "Application"), fi.account(DEFAULT_SA)], keys=keys,
        sa_policies={APP_SA: {"bindings": []}, DEFAULT_SA: {"bindings": []}},
        sa_activity={"activities": [fi.activity(APP_SA, last="2024-01-02T07:00:00Z")]},
        key_activity={"activities": []})

    disc = d["discovery"]
    disc["cloudresourcemanager.projects.list"] = [{"projects": [
        {"projectId": P, "name": PROJECT_NAME, "projectNumber": "123456789012", "lifecycleState": "ACTIVE"}]}]
    disc["cloudresourcemanager.projects.get"] = {"projectId": P, "name": PROJECT_NAME, "projectNumber": "123456789012"}

    # ---- Cloud Run: ingress is reachability, the invoker policy decides who may call the service
    def run_service(name, ingress="all"):
        return {"metadata": {"name": name, "labels": {"cloud.googleapis.com/location": "us-central1"},
                             "annotations": {"run.googleapis.com/ingress": ingress}},
                "status": {"url": f"https://{name}-abc123.a.run.app"}}

    run_policies = {
        "public-api": {"bindings": [fi.binding("roles/run.invoker", "allUsers")]},
        "partner-api": {"bindings": [fi.binding(
            "roles/run.invoker", "allUsers",
            condition={"title": "partner-window", "expression": "request.time < timestamp('2030-01-01T00:00:00Z')"})]},
        "private-api": {"bindings": [fi.binding("roles/run.invoker", "serviceAccount:" + APP_SA)]},
        "locked-api": fi.forbidden("Permission 'run.services.getIamPolicy' denied on resource "
                                   "'projects/proj-a/locations/us-central1/services/locked-api' (or it may not exist)."),
    }
    disc["run.namespaces.services.list"] = {"items": [
        run_service("public-api"), run_service("partner-api"), run_service("private-api"),
        run_service("locked-api"), run_service("intranet-api", "internal")]}
    disc["run.projects.locations.services.getIamPolicy"] = (
        lambda kw: run_policies.get(kw["resource"].rsplit("/", 1)[1], {"bindings": []}))
    # ---- network
    d["networks"] = {P: [fn.network("default", auto=True),
                         fn.network("prod", peerings=[("to-shared", "shared-svc", "hub", "ACTIVE", True, False)])]}
    d["subnets"] = {P: _subnet_scopes()}
    d["routes"] = {P: [fn.route("default-route", "0.0.0.0/0", "default",
                                gateway="projects/proj-a/global/gateways/default-internet-gateway")]}
    d["firewalls"] = {P: [
        fn.firewall("default-allow-ssh", allow=[("tcp", "22")], sources=["0.0.0.0/0"]),
        fn.firewall("allow-rdp", allow=[("tcp", "3389")], sources=["0.0.0.0/0"], target_tags=["win"]),
        fn.firewall("allow-db-public", network="prod", target_tags=["db"], sources=["0.0.0.0/0"],
                    allow=[("tcp", "3306", "5432", "6379", "27017", "1883")]),
        fn.firewall("allow-web", allow=[("tcp", "80", "443")], sources=["0.0.0.0/0"], target_tags=["web"], log=True),
        fn.firewall("allow-custom-app", allow=[("tcp", "8080", "9000-9100")], sources=["0.0.0.0/0"],
                    target_tags=["web"], log=True),
        fn.firewall("legacy-open-all", network="prod", allow=[("all",)], sources=["0.0.0.0/0"],
                    target_tags=["retired"], log=True),
        fn.firewall("internal", allow=[("all",)], sources=["10.128.0.0/9"], log=True),
    ]}
    d["forwarding_rules"] = {P: [("regions/us-central1", gc.ForwardingRulesScopedList(forwarding_rules=[
        gc.ForwardingRule(name="web-lb", load_balancing_scheme="EXTERNAL_MANAGED", I_p_address="34.120.0.10",
                          I_p_protocol="TCP", port_range="80-80", backend_service="web-backend",
                          target="https://www.googleapis.com/compute/v1/projects/proj-a/global/targetHttpProxies/web")]))]}

    # ---- compute
    d["instances"] = {P: fn.instances(
        fn.vm("web-1", public_ip="34.1.1.1", tags=["web"], service_accounts=fn.sa(DEFAULT_SA, FULL)),
        fn.vm("bastion", public_ip="34.1.1.2", service_accounts=fn.sa("bastion@proj-a.iam.gserviceaccount.com", FULL),
              shielded_instance_config=gc.ShieldedInstanceConfig(
                  enable_secure_boot=True, enable_vtpm=True, enable_integrity_monitoring=True),
              metadata=fn.metadata(enable_oslogin="TRUE")),
        fn.vm("db-1", network="prod", tags=["db"], service_accounts=fn.sa(APP_SA, FULL)),
        fn.vm("win-1", public_ip="34.1.1.3", tags=["win"], status="TERMINATED",
              service_accounts=fn.sa(DEFAULT_SA, FULL)),
        fn.vm("worker-1", can_ip_forward=True, metadata=fn.metadata(serial_port_enable="TRUE"))), "proj-b": []}
    d["project_info"] = {P: fn.project_info(ssh_keys="carol:ssh-rsa AAAAEXAMPLEONLY carol")}
    d["disks"] = {P: fn.disks(fn.disk("web-1", users=["web-1"]), fn.disk("db-1", users=["db-1"], cmek="projects/proj-a/"
                                "locations/global/keyRings/r/cryptoKeys/k"), fn.disk("old-data-disk"))}
    d["snapshots"] = {P: [fn.snapshot_obj("nightly-web-1"), fn.snapshot_obj("shared-demo")]}
    d["snapshot_iam"] = {(P, "nightly-web-1"): fn.policy("user:alice@example.com"),
                         (P, "shared-demo"): fn.policy("allAuthenticatedUsers")}
    d["images"] = {P: [fn.image_obj("golden-image")]}
    d["image_iam"] = {(P, "golden-image"): fn.policy("serviceAccount:" + APP_SA)}

    # ---- storage
    fine = {"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}
    d["buckets"] = {P: [
        fn.bucket("app-data-prod"),
        fn.bucket("public-assets", bindings={"roles/storage.objectViewer": ["allUsers"]},
                  props={"iamConfiguration": {"uniformBucketLevelAccess": {"enabled": True}}}),
        fn.bucket("legacy-uploads", props={**fine, "versioning": {"enabled": False}},
                  default_acl=fn.acl("allUsers"), acl=fn.acl("project-owners-123456789012", role="OWNER")),
        fn.bucket("archive-2019", bindings={"roles/storage.objectViewer": ["allUsers"]}),
        fn.bucket("contractor-share", bindings={"roles/storage.objectViewer": ["user:contractor@gmail.com"]}),
        fn.bucket("scratch", props={"versioning": {"enabled": False}, "logging": None}),
        fn.bucket("unreadable-bucket", policy_error=fn.forbidden("no storage.buckets.getIamPolicy")),
    ]}
    add_integration1(d)
    return d


BASTION_SA = "bastion@proj-a.iam.gserviceaccount.com"


def add_integration1(d):
    """Phase 4 Integration 1 evidence: effective firewalls, organization policy, Cloud Asset Inventory, Cloud SQL, GKE."""
    disc = d["discovery"]
    # Effective firewalls: an organization (hierarchical) policy denies SSH from the internet to the bastion account,
    # and a global network policy allows RDP and SSH from the internet to every VM in the default network.
    hierarchy = f1.policy("org-baseline", "HIERARCHY",
                          f1.prule(100, "deny", l4=(("tcp", ("22",)),), name="deny-ssh-bastion", target_sas=[BASTION_SA]),
                          f1.prule(200, "goto_next", l4=(("all", ()),), name="delegate"))
    network = f1.policy("net-policy", "NETWORK",
                        f1.prule(1000, "allow", l4=(("tcp", ("22", "3389")),), name="allow-admin-anywhere"))
    disc["compute.instances.getEffectiveFirewalls"] = f1.effective_table(d, policies=[hierarchy, network])

    # Organization policy: key creation enforced, the rest as the project's effective policy shows them.
    disc.update(f1.org_tables(effective={
        "iam.disableServiceAccountKeyCreation": f1.enforced(),
        "storage.publicAccessPrevention": f1.not_enforced(),
        "compute.vmExternalIpAccess": {"spec": {"rules": [{"allowAll": True}]}},
        "gcp.resourceLocations": f1.allowed_values("in:us-locations", "in:eu-locations"),
        "compute.requireShieldedVm": f1.not_enforced(),
    }, local=["storage.publicAccessPrevention"]))

    # Cloud Asset Inventory: the bucket is assessed directly; the rest has no direct check.
    disc["cloudasset.v1.searchAllIamPolicies"] = f1.cai_table([
        f1.cai_result("//storage.googleapis.com/public-assets", "storage.googleapis.com/Bucket",
                      "roles/storage.objectViewer", "allUsers"),
        f1.cai_result("//bigquery.googleapis.com/projects/proj-a/datasets/open_stats", "bigquery.googleapis.com/Dataset",
                      "roles/bigquery.dataViewer", "allUsers"),
        f1.cai_result("//pubsub.googleapis.com/projects/proj-a/topics/status-feed", "pubsub.googleapis.com/Topic",
                      "roles/pubsub.viewer", "allAuthenticatedUsers"),
        f1.cai_result("//secretmanager.googleapis.com/projects/123456789012/secrets/demo-token",
                      "secretmanager.googleapis.com/Secret", "roles/secretmanager.secretAccessor", "allUsers",
                      condition={"title": "demo-window", "expression": "request.time < timestamp('2026-01-01T00:00:00Z')"}),
    ], pages=2)

    # Cloud SQL: one exposed MySQL instance, one private PostgreSQL instance, one stopped SQL Server instance.
    disc.update(f1.sql_tables([
        f1.sql_instance("orders-db", "MYSQL_8_0", networks=["0.0.0.0/0"], ssl_mode="ALLOW_UNENCRYPTED_AND_ENCRYPTED",
                        binary_log=False, deletion_protection=False, flags={"local_infile": "on"}),
        f1.sql_instance("analytics-pg", "POSTGRES_15", public=False, private_network="prod",
                        flags={"log_connections": "on", "log_disconnections": "off", "cloudsql.iam_authentication": "on"},
                        cmek="projects/proj-a/locations/us-central1/keyRings/sql/cryptoKeys/analytics"),
        f1.sql_instance("legacy-mssql", "SQLSERVER_2019_STANDARD", networks=["203.0.113.0/24"], activation="NEVER",
                        flags={"contained database authentication": "on"}),
    ]))

    # GKE: a standard cluster with weak node settings, and a private Autopilot cluster.
    d["clusters"] = {P: [
        f1.cluster("prod-gke", authorized=None, datapath="LEGACY_DATAPATH", network_policy=False, channel=None,
                   binauthz="DISABLED", secrets="DECRYPTED", posture="DISABLED", version="1.27.3-gke.100",
                   pools=[f1.node_pool("default-pool", sa=DEFAULT_SA, image="UBUNTU_CONTAINERD", metadata="GCE_METADATA",
                                       auto_repair=False, version="1.27.3-gke.100"),
                          f1.node_pool("batch-pool", sa="gke-nodes@proj-a.iam.gserviceaccount.com")]),
        f1.cluster("edge-autopilot", autopilot=True, private_endpoint=True, pools=[f1.node_pool("pool-1")]),
    ], "proj-b": []}
    d["gke_server_config"] = {"us-central1": f1.server_config("1.29", "1.30", "1.31")}
