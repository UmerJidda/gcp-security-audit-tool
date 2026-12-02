"""Synthetic identity/IAM estate for Phase 2 tests. No real principals, projects or credentials."""
import httplib2
from googleapiclient.errors import HttpError

import fixtures

OWNER = ["resourcemanager.projects.setIamPolicy", "iam.serviceAccountKeys.create",
         "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.actAs", "compute.instances.create",
         "storage.objects.get"]
EDITOR = ["iam.serviceAccountKeys.create", "iam.serviceAccounts.actAs", "compute.instances.create"]
VIEWER = ["resourcemanager.projects.get", "storage.objects.list"]
TOKEN_CREATOR = ["iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob",
                 "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation"]
SA_USER = ["iam.serviceAccounts.actAs", "iam.serviceAccounts.get"]
INSTANCE_ADMIN = ["compute.instances.create", "compute.instances.get"]
KEY_ADMIN = ["iam.serviceAccountKeys.create", "iam.serviceAccountKeys.list"]
SAFE = ["storage.objects.get"]

PREDEFINED = {
    "roles/owner": OWNER, "roles/editor": EDITOR, "roles/viewer": VIEWER,
    "roles/storage.objectViewer": SAFE, "roles/pubsub.viewer": ["pubsub.topics.get"],
    "roles/iam.serviceAccountTokenCreator": TOKEN_CREATOR, "roles/iam.serviceAccountUser": SA_USER,
    "roles/compute.instanceAdmin.v1": INSTANCE_ADMIN, "roles/iam.serviceAccountKeyAdmin": KEY_ADMIN,
}
CUSTOM = {
    "projects/proj-a/roles/custom1": ["iam.serviceAccountKeys.create", "storage.objects.get"],
    "projects/proj-a/roles/custom2": ["storage.objects.get"],
    "projects/proj-a/roles/wild": ["storage.*"],
}


def forbidden(message="The caller does not have permission"):
    return HttpError(httplib2.Response({"status": 403}),
                     ('{"error":{"message":"%s"}}' % message).encode())


def _role_get(kw):
    name = kw["name"]
    if name == "roles/broken":
        return forbidden("denied iam.roles.get")
    if name in PREDEFINED:
        return {"name": name, "includedPermissions": PREDEFINED[name]}
    return {}                                           # API returned no definition


def _custom_get(kw):
    name = kw["name"]
    return {"name": name, "includedPermissions": CUSTOM[name]} if name in CUSTOM else forbidden()


def _org_role_get(kw):
    """Organization-level custom roles are not readable with project-level access. The message is the one
    the IAM API returns."""
    name = kw["name"]
    return forbidden(f"Permission 'iam.roles.get' denied on resource '//iam.googleapis.com/{name}' "
                     "(or it may not exist).")


def binding(role, *members, condition=None):
    b = {"role": role, "members": list(members)}
    if condition:
        b["condition"] = condition
    return b


def sa_key(email, key_id, created, *, key_type="USER_MANAGED", expires="9999-12-31T23:59:59Z",
           disabled=False, project="proj-a"):
    k = {"name": f"projects/{project}/serviceAccounts/{email}/keys/{key_id}",
         "validAfterTime": created, "validBeforeTime": expires}
    if key_type:
        k["keyType"] = key_type
    if disabled:
        k["disabled"] = True
    return k


def activity(email, last=None, start="2024-06-01T07:00:00Z", end="2025-01-01T07:00:00Z", key_id=None,
             project="proj-a"):
    name = f"//iam.googleapis.com/projects/{project}/serviceAccounts/{email}" + (f"/keys/{key_id}" if key_id else "")
    body = {"fullResourceName": name, "observationPeriod": {"startTime": start, "endTime": end},
            "activity": {}}
    if last:
        body["activity"]["lastAuthenticatedTime"] = last
    return body


def iam_estate(bindings, accounts=(), keys=None, sa_policies=None, sa_activity=None, key_activity=None,
               projects=("proj-a",)):
    """happy_data plus identity fixtures. Role definitions are served by name."""
    d = fixtures.happy_data()
    disc = d["discovery"]
    disc["cloudresourcemanager.projects.getIamPolicy"] = (
        lambda kw: {"bindings": bindings} if kw["resource"] in projects else {})
    disc["iam.roles.get"] = _role_get
    disc["iam.projects.roles.get"] = _custom_get
    disc["iam.organizations.roles.get"] = _org_role_get
    disc["iam.projects.serviceAccounts.list"] = (
        lambda kw: ({"accounts": list(accounts)} if kw["name"].split("/")[1] in projects else {}))

    def email_of(kw):
        return (kw.get("name") or kw.get("resource")).split("/serviceAccounts/")[1].split("/")[0]

    disc["iam.projects.serviceAccounts.keys.list"] = lambda kw: (
        (keys or {}).get(email_of(kw), {"keys": []}) if not isinstance((keys or {}).get(email_of(kw)), Exception)
        else (keys or {})[email_of(kw)])
    disc["iam.projects.serviceAccounts.getIamPolicy"] = lambda kw: (sa_policies or {}).get(email_of(kw), {})
    disc["policyanalyzer.projects.locations.activityTypes.activities.query"] = lambda kw: (
        key_activity if kw["parent"].endswith("serviceAccountKeyLastAuthentication") else sa_activity) \
        if (key_activity is not None or sa_activity is not None) else {}
    return d


def account(email, display="", disabled=False, project="proj-a"):
    a = {"name": f"projects/{project}/serviceAccounts/{email}", "email": email, "displayName": display,
         "uniqueId": "1" + str(abs(hash(email)))[:8]}
    if disabled:
        a["disabled"] = True
    return a
