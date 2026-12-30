"""Offline fakes for the GCP client libraries used by gcp_audit.py.

Nothing here talks to the network or needs credentials. The same fakes drive
both the original (baseline) scanner and the current one.
"""
import copy
import importlib.util
import inspect
import subprocess
import sys
import types
from pathlib import Path
from types import SimpleNamespace as NS

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- discovery fake

_REAL = {}


def real_service(api, version):
    """Google's real API surface, built offline from the discovery documents bundled with
    google-api-python-client. Used to reject calls the real API would not accept."""
    if (api, version) not in _REAL:
        from google.auth.credentials import AnonymousCredentials
        from googleapiclient.discovery import build as real_build
        _REAL[(api, version)] = real_build(api, version, credentials=AnonymousCredentials(),
                                           static_discovery=True)
    return _REAL[(api, version)]


class FakeNode:
    """Records a googleapiclient call chain; execute() looks the chain up.

    Response table key: "<api>.<resource>.<method>" e.g.
    "cloudresourcemanager.projects.getIamPolicy". A value may be:
      dict                 -> returned as is
      list                 -> pages (list_next advances through them)
      Exception instance   -> raised by execute()
      callable(kwargs)     -> evaluated with the request kwargs (may return any of the above)
    """

    def __init__(self, table, api, path=(), kwargs=None, page=0, calls=None, real=None):
        self._t, self._api, self._path = table, api, path
        self._kw, self._page, self._calls = kwargs or {}, page, calls
        self._real = real           # the same call chain on the real (offline) client

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        if name == "execute":
            return self._execute
        if name.endswith("_next"):          # list_next, query_next, ...
            return self._list_next

        def call(*args, **kw):
            # Raises AttributeError/TypeError if the real API has no such method or parameter.
            real = getattr(self._real, name)(*args, **kw) if self._real is not None else None
            return FakeNode(self._t, self._api, self._path + (name,), kw, 0, self._calls, real)

        return call

    @property
    def key(self):
        return self._api + "." + ".".join(self._path)

    def _resolve(self):
        val = self._t.get(self.key)
        if callable(val) and not isinstance(val, Exception):
            val = val(self._kw)
        return val

    def _execute(self, **_):
        if self._calls is not None:
            self._calls.append((self.key, dict(self._kw)))
        val = self._resolve()
        if isinstance(val, Exception):
            raise val
        if val is None:
            return {}
        if isinstance(val, list):
            return copy.deepcopy(val[self._page])
        return copy.deepcopy(val)

    def _list_next(self, request, response):
        val = request._resolve()
        if isinstance(val, list) and request._page + 1 < len(val):
            return FakeNode(self._t, self._api, request._path, request._kw,
                            request._page + 1, self._calls, request._real)
        return None


def make_build(table, calls=None, validate=True):
    """validate=False is only for unit tests that use a made-up API name."""
    def build(api, version, credentials=None, **kw):
        return FakeNode(table, api, (), None, 0, calls, real_service(api, version) if validate else None)
    return build


# ---------------------------------------------------------------- cloud client fakes

class FakeACL:
    """Stands in for storage ACL objects: reload() reads (or fails), iteration yields entries."""

    def __init__(self, entries=(), error=None):
        self.entries, self.error, self.loaded = list(entries), error, False

    def reload(self, *args, **kwargs):
        if self.error:
            raise self.error
        self.loaded = True

    def __iter__(self):
        return iter(self.entries)


def make_bucket(name, props=None, bindings=(), policy_error=None, acl=(), acl_error=None,
                default_acl=(), default_acl_error=None):
    """A real google.cloud.storage.Bucket (its property parsing is the library's own) whose network
    calls are replaced. `props` is the bucket resource in API JSON form."""
    from google.cloud import storage as real_storage

    class FakeBucket(real_storage.Bucket):
        def get_iam_policy(self, client=None, requested_policy_version=None, timeout=60, retry=None):
            if policy_error:
                raise policy_error
            return NS(bindings=[dict(b) for b in bindings])

    bucket = FakeBucket(client=None, name=name)
    bucket._properties.update(props or {})
    bucket._acl = FakeACL(acl, acl_error)
    bucket._default_object_acl = FakeACL(default_acl, default_acl_error)
    return bucket


def _bind(real_cls, method, **kwargs):
    """Reject a call whose arguments the real client method would not accept."""
    inspect.signature(getattr(real_cls, method)).bind(object(), **kwargs)


def _maybe_raise(value):
    if isinstance(value, Exception):
        raise value
    return value


def make_cloud_fakes(data):
    """data: dict of per-project fixtures (see fixtures.py)."""
    from google.cloud import compute_v1 as real_compute

    class Networks:
        def __init__(self, credentials=None): pass
        def list(self, project):
            _bind(real_compute.NetworksClient, "list", project=project)
            return iter(_maybe_raise(data["networks"].get(project, [])))

    class Firewalls:
        def __init__(self, credentials=None): pass
        def list(self, project):
            _bind(real_compute.FirewallsClient, "list", project=project)
            return iter(_maybe_raise(data.get("firewalls", {}).get(project, [])))

    class Subnetworks:
        def __init__(self, credentials=None): pass
        def aggregated_list(self, project):
            _bind(real_compute.SubnetworksClient, "aggregated_list", project=project)
            return iter(_maybe_raise(data.get("subnets", {}).get(project, [])))

    class Routes:
        def __init__(self, credentials=None): pass
        def list(self, project):
            _bind(real_compute.RoutesClient, "list", project=project)
            return iter(_maybe_raise(data.get("routes", {}).get(project, [])))

    class Disks:
        def __init__(self, credentials=None): pass
        def aggregated_list(self, project):
            _bind(real_compute.DisksClient, "aggregated_list", project=project)
            return iter(_maybe_raise(data.get("disks", {}).get(project, [])))

    class Snapshots:
        def __init__(self, credentials=None): pass
        def list(self, project):
            _bind(real_compute.SnapshotsClient, "list", project=project)
            return iter(_maybe_raise(data.get("snapshots", {}).get(project, [])))
        def get_iam_policy(self, request):
            _bind(real_compute.SnapshotsClient, "get_iam_policy", request=request)
            policy = data.get("snapshot_iam", {}).get((request.project, request.resource), real_compute.Policy())
            return _maybe_raise(policy)

    class Images:
        def __init__(self, credentials=None): pass
        def list(self, project):
            _bind(real_compute.ImagesClient, "list", project=project)
            return iter(_maybe_raise(data.get("images", {}).get(project, [])))
        def get_iam_policy(self, request):
            _bind(real_compute.ImagesClient, "get_iam_policy", request=request)
            policy = data.get("image_iam", {}).get((request.project, request.resource), real_compute.Policy())
            return _maybe_raise(policy)

    class Projects:
        def __init__(self, credentials=None): pass
        def get(self, project):
            _bind(real_compute.ProjectsClient, "get", project=project)
            return _maybe_raise(data.get("project_info", {}).get(project, real_compute.Project()))

    class Instances:
        def __init__(self, credentials=None): pass
        def aggregated_list(self, project):
            _bind(real_compute.InstancesClient, "aggregated_list", project=project)
            return iter(_maybe_raise(data["instances"].get(project, [])))

    class ForwardingRules:
        def __init__(self, credentials=None): pass
        def aggregated_list(self, project):
            _bind(real_compute.ForwardingRulesClient, "aggregated_list", project=project)
            return iter(_maybe_raise(data["forwarding_rules"].get(project, [])))

    class StorageClient:
        def __init__(self, project=None, credentials=None): self.project = project
        def list_buckets(self):
            v = data["buckets"].get(self.project, [])
            if isinstance(v, Exception):
                raise v
            return iter(v)

    from google.cloud import container_v1 as real_container

    class ClusterManager:
        def __init__(self, credentials=None): pass
        def list_clusters(self, parent=None, **kw):
            _bind(real_container.ClusterManagerClient, "list_clusters", parent=parent, **kw)
            project = parent.split("/")[1]
            v = data["clusters"].get(project, [])
            if isinstance(v, Exception):
                raise v
            return NS(clusters=v, missing_zones=list(data.get("gke_missing_zones", {}).get(project, [])))
        def get_server_config(self, name=None, **kw):
            _bind(real_container.ClusterManagerClient, "get_server_config", name=name, **kw)
            location = name.split("/")[-1]
            return _maybe_raise(data.get("gke_server_config", {}).get(location, real_container.ServerConfig()))

    class BigQuery:
        def __init__(self, project=None, credentials=None): self.project = project
        def list_datasets(self):
            v = data["datasets"].get(self.project, [])
            if isinstance(v, Exception):
                raise v
            return iter(v)

    class Publisher:
        def __init__(self, credentials=None): pass
        def list_topics(self, request=None):
            v = data["topics"].get(request["project"].split("/")[1], [])
            if isinstance(v, Exception):
                raise v
            return iter(v)

    class SecretManager:
        def __init__(self, credentials=None): pass
        def list_secrets(self, request=None):
            v = data["secrets"].get(request["parent"].split("/")[1], [])
            if isinstance(v, Exception):
                raise v
            return iter(v)

    return dict(
        compute_v1=NS(NetworksClient=Networks, InstancesClient=Instances,
                      ForwardingRulesClient=ForwardingRules, FirewallsClient=Firewalls,
                      SubnetworksClient=Subnetworks, RoutesClient=Routes, DisksClient=Disks,
                      SnapshotsClient=Snapshots, ImagesClient=Images, ProjectsClient=Projects,
                      GetIamPolicySnapshotRequest=real_compute.GetIamPolicySnapshotRequest,
                      GetIamPolicyImageRequest=real_compute.GetIamPolicyImageRequest),
        storage=NS(Client=StorageClient),
        container_v1=NS(ClusterManagerClient=ClusterManager),
        bigquery=NS(Client=BigQuery),
        pubsub_v1=NS(PublisherClient=Publisher),
        secretmanager=NS(SecretManagerServiceClient=SecretManager),
    )


class FakeCreds:
    @classmethod
    def from_service_account_file(cls, path, scopes=None):
        return cls()


def patch_module(mod, data, calls=None):
    """Replace every network-touching name in the scanner module with fakes."""
    mod.build = make_build(data["discovery"], calls)
    mod.service_account = NS(Credentials=FakeCreds)
    for name, fake in make_cloud_fakes(data).items():
        setattr(mod, name, fake)


# ---------------------------------------------------------------- module loading

def load_current():
    spec = importlib.util.spec_from_file_location("gcp_audit_under_test", ROOT / "gcp_audit.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_legacy():
    """Original scanner as committed in the first commit (git rev 588848e)."""
    src = subprocess.run(["git", "show", "588848e:gcp_audit.py"], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    mod = types.ModuleType("gcp_audit_legacy")
    exec(compile(src, "gcp_audit_legacy.py", "exec"), mod.__dict__)
    return mod


# ---------------------------------------------------------------- driver

def run_main(mod, data, out_path, argv_extra=(), key_prompt="fake-key.json", calls=None):
    """Drive main() the way a user does: prompt for key path, then scan."""
    import builtins
    patch_module(mod, data, calls)
    old_argv, old_input = sys.argv, builtins.input
    sys.argv = ["gcp_audit.py", "--output", str(out_path), *argv_extra]
    builtins.input = lambda prompt="": key_prompt
    try:
        mod.main()
    finally:
        sys.argv, builtins.input = old_argv, old_input


def workbook_structure(path):
    """sheet -> list of rows (as plain lists, trailing empty cells stripped)."""
    from openpyxl import load_workbook
    wb = load_workbook(path)
    out = {}
    for ws in wb.worksheets:
        rows = []
        for row in ws.iter_rows(values_only=True):
            row = list(row)
            while row and row[-1] in (None, ""):
                row.pop()
            rows.append(row)
        out[ws.title] = rows
    wb.close()
    return out


def summary_table(sheets):
    """Data rows of the 'Scan Summary' sheet. The service-level total and the counting notes sit below the table
    and are not data rows."""
    rows = []
    for row in sheets["Scan Summary"][1:]:
        if not row:
            break
        rows.append(row)
    return [r for r in rows if not str(r[0]).startswith("All services")]


def workbook_rows(sheets, name):
    """Data rows of a header-on-row-1 sheet as dicts (stops at the first empty row)."""
    rows = sheets[name]
    headers, out = rows[0], []
    for row in rows[1:]:
        if not row:
            break
        out.append({h: (row[i] if i < len(row) else None) for i, h in enumerate(headers)})
    return out
