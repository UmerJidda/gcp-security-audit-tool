import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

from google.oauth2 import service_account
from googleapiclient.discovery import build

from google.cloud import compute_v1
from google.cloud import storage
from google.cloud import container_v1
from google.cloud import bigquery
from google.cloud import pubsub_v1
from google.cloud import secretmanager

from openpyxl import Workbook
from openpyxl.styles import Font

# ---------------- UTIL ----------------

def excel_safe(v):

    if isinstance(v,(dict,list,set)):
        return str(v)

    if isinstance(v,datetime):
        if v.tzinfo:
            return v.replace(tzinfo=None)

    return v


def style_header(ws):

    for c in ws[1]:
        c.font = Font(bold=True,size=13)


# ---------------- AUTH ----------------

def authenticate():

    key = input("Enter path to GCP Service Account JSON key: ").strip()

    credentials = service_account.Credentials.from_service_account_file(
        key,
        scopes=["https://www.googleapis.com/auth/cloud-platform"]
    )

    crm = build("cloudresourcemanager","v1",credentials=credentials)

    return credentials,crm


# ---------------- PROJECTS ----------------

def get_projects(crm):

    projects=[]

    req=crm.projects().list()

    while req:

        resp=req.execute()

        for p in resp.get("projects",[]):

            if p["lifecycleState"]=="ACTIVE":
                projects.append(p["projectId"])

        req=crm.projects().list_next(req,resp)

    return projects


# ---------------- IAM ----------------

def audit_iam(project,credentials):

    crm=build("cloudresourcemanager","v1",credentials=credentials)

    rows=[]
    i=1

    policy=crm.projects().getIamPolicy(resource=project,body={}).execute()

    for b in policy.get("bindings",[]):

        role=b["role"]

        for m in b["members"]:

            severity="LOW"
            status="PASS"
            comment=""

            if role in ["roles/owner","roles/editor"]:
                severity="HIGH"
                status="FAIL"
                comment="Privileged role assigned"

            if m in ["allUsers","allAuthenticatedUsers"]:
                severity="CRITICAL"
                status="FAIL"
                comment="Public IAM access"

            rows.append([
                i,project,m,m.split(":")[0],role,
                "Project","No",severity,status,comment,""
            ])

            i+=1

    return rows


# ---------------- VPC ----------------

def audit_vpc(project,credentials):

    rows=[]
    i=1

    client=compute_v1.NetworksClient(credentials=credentials)

    for n in client.list(project=project):

        rows.append([
            i,project,n.name,"-","-","-","-","-","-",
            "LOW","PASS","Review VPC",""
        ])

        i+=1

    return rows


# ---------------- COMPUTE ----------------

def audit_compute(project,credentials):

    rows=[]
    i=1

    client=compute_v1.InstancesClient(credentials=credentials)

    for zone,resp in client.aggregated_list(project=project):

        if not resp.instances:
            continue

        for inst in resp.instances:

            public_ip="-"

            for nic in inst.network_interfaces:
                if nic.access_configs:
                    public_ip=nic.access_configs[0].nat_i_p

            severity="LOW"
            status="PASS"
            comment=""

            if public_ip!="-":
                severity="HIGH"
                status="FAIL"
                comment="VM has a public IP and is exposed to the internet"

            rows.append([
                i,project,inst.name,inst.id,
                inst.machine_type.split("/")[-1],
                zone.split("/")[-1],
                inst.status,
                public_ip,
                "-",
                False,
                "-",
                inst.deletion_protection,
                inst.creation_timestamp,
                "-",
                severity,
                status,
                comment,
                ""
            ])

            i+=1

    return rows

# ---------------- LOAD BALANCERS ----------------

def audit_load_balancers(project, credentials):

    rows = []
    i = 1

    try:

        client = compute_v1.ForwardingRulesClient(credentials=credentials)

        for region, resp in client.aggregated_list(project=project):

            if not resp.forwarding_rules:
                continue

            for lb in resp.forwarding_rules:

                name = getattr(lb, "name", "-")
                scheme = getattr(lb, "load_balancing_scheme", "-")
                ip = getattr(lb, "ip_address", getattr(lb, "ipAddress", "-"))
                protocol = getattr(lb, "ip_protocol", getattr(lb, "IPProtocol", "-"))
                backend = getattr(lb, "backend_service", "-")

                severity = "LOW"
                status = "PASS"
                comment = ""

                if scheme == "EXTERNAL":
                    severity = "MEDIUM"
                    comment = "Externally accessible load balancer detected"

                rows.append([
                    i,
                    project,
                    name,
                    scheme,
                    ip,
                    protocol,
                    backend,
                    region.split("/")[-1],
                    severity,
                    status,
                    comment,
                    ""
                ])

                i += 1

    except Exception as e:
        print("Load Balancer scan error:", project, e)

    return rows

# ---------------- STORAGE ----------------

def audit_storage(project,credentials):

    rows=[]
    i=1

    client=storage.Client(project=project,credentials=credentials)

    for b in client.list_buckets():

        severity="LOW"
        status="PASS"
        comment=""

        try:

            policy=b.get_iam_policy()

            for bind in policy.bindings:
                if "allUsers" in bind["members"]:
                    severity="CRITICAL"
                    status="FAIL"
                    comment="Bucket allows public access"

        except:
            pass

        rows.append([
            i,project,b.name,"-",b.location,b.time_created,
            b.storage_class,False,"IAM","-","-",
            False,False,"-","-",severity,status,comment,""
        ])

        i+=1

    return rows


# ---------------- GKE ----------------

def audit_gke(project,credentials):

    rows=[]
    i=1

    client=container_v1.ClusterManagerClient(credentials=credentials)

    parent=f"projects/{project}/locations/-"

    try:

        clusters=client.list_clusters(parent=parent)

        for c in clusters.clusters:

            rows.append([
                i,project,c.name,c.location,c.status,
                "-",c.current_node_count,"-","-",
                c.current_master_version,
                False,False,"-",
                c.current_node_count,c.status,
                "LOW","PASS","Cluster review",""
            ])

            i+=1

    except:
        pass

    return rows


# ---------------- BIGQUERY ----------------

def audit_bigquery(project,credentials):

    rows=[]
    i=1

    client=bigquery.Client(project=project,credentials=credentials)

    for d in client.list_datasets():

        rows.append([
        i,
        project,
        d.dataset_id,
        getattr(d, "location", "-"),
        "LOW",
        "PASS",
        "Dataset review",
        ""
    ])

        i+=1

    return rows


# ---------------- PUBSUB ----------------

def audit_pubsub(project,credentials):

    rows=[]
    i=1

    client=pubsub_v1.PublisherClient(credentials=credentials)

    path=f"projects/{project}"

    for t in client.list_topics(request={"project":path}):

        rows.append([
            i,project,t.name.split("/")[-1],
            "LOW","PASS","Topic review",""
        ])

        i+=1

    return rows


# ---------------- SECRET MANAGER ----------------

def audit_secret(project,credentials):

    rows=[]
    i=1

    client=secretmanager.SecretManagerServiceClient(credentials=credentials)

    parent=f"projects/{project}"

    for s in client.list_secrets(request={"parent":parent}):

        rows.append([
            i,project,s.name.split("/")[-1],
            "LOW","PASS","Secret review",""
        ])

        i+=1

    return rows


# ---------------- DNS ----------------

def audit_dns(project,credentials):

    rows=[]
    i=1

    dns=build("dns","v1",credentials=credentials)

    try:

        resp=dns.managedZones().list(project=project).execute()

        for z in resp.get("managedZones",[]):

            rows.append([
                i,project,z["name"],z["dnsName"],
                "LOW","PASS","DNS review",""
            ])

            i+=1

    except:
        pass

    return rows

# ---------------- LOGGING & MONITORING ----------------

def audit_logging_monitoring(project, credentials):

    rows = []
    i = 1

    try:

        serviceusage = build("serviceusage", "v1", credentials=credentials)

        services = serviceusage.services().list(
            parent=f"projects/{project}"
        ).execute()

        logging_enabled = False
        monitoring_enabled = False

        for s in services.get("services", []):

            name = s["config"]["name"]

            if name == "logging.googleapis.com":
                logging_enabled = True

            if name == "monitoring.googleapis.com":
                monitoring_enabled = True

        rows.append([
            i,
            project,
            "Cloud Logging",
            "Enabled" if logging_enabled else "Disabled",
            "PASS" if logging_enabled else "FAIL",
            "LOW",
            "Logging service status",
            ""
        ])

        i += 1

        rows.append([
            i,
            project,
            "Cloud Monitoring",
            "Enabled" if monitoring_enabled else "Disabled",
            "PASS" if monitoring_enabled else "FAIL",
            "LOW",
            "Monitoring service status",
            ""
        ])

    except Exception as e:

        print("Logging/Monitoring scan error:", project, e)

    return rows

# ---------------- CLOUD FUNCTIONS ----------------

def audit_cloud_functions(project, credentials):

    rows = []
    i = 1

    try:
        cf = build("cloudfunctions", "v1", credentials=credentials)

        resp = cf.projects().locations().functions().list(
            parent=f"projects/{project}/locations/-"
        ).execute()

        for f in resp.get("functions", []):

            rows.append([
                i,
                project,
                f["name"].split("/")[-1],
                f["region"],
                "LOW",
                "PASS",
                "Function review"
            ])

            i += 1

    except Exception as e:
        print("Cloud Functions scan error:", project, e)

    return rows

# ---------------- CLOUD RUN ----------------

def audit_cloud_run(project, credentials):

    rows = []
    i = 1

    try:

        run = build("run", "v1", credentials=credentials)

        services = run.namespaces().services().list(
            parent=f"namespaces/{project}"
        ).execute()

        for s in services.get("items", []):

            name = s["metadata"]["name"]
            url = s.get("status", {}).get("url", "-")

            severity = "LOW"
            status = "PASS"
            comment = ""

            annotations = s.get("metadata", {}).get("annotations", {})

            if annotations.get("run.googleapis.com/ingress") == "all":
                severity = "HIGH"
                status = "FAIL"
                comment = "Cloud Run service allows public ingress"

            rows.append([
                i,
                project,
                name,
                url,
                severity,
                status,
                comment
            ])

            i += 1

    except Exception as e:

        print("Cloud Run scan error:", project, e)

    return rows

# ---------------- ARTIFACT REGISTRY ----------------

def audit_artifact_registry(project, credentials):

    rows = []
    i = 1

    try:

        ar = build("artifactregistry", "v1", credentials=credentials)

        locations = ar.projects().locations().list(
            name=f"projects/{project}"
        ).execute()

        for loc in locations.get("locations", []):

            region = loc["locationId"]

            try:

                resp = ar.projects().locations().repositories().list(
                    parent=f"projects/{project}/locations/{region}"
                ).execute()

                for r in resp.get("repositories", []):

                    rows.append([
                        i,
                        project,
                        r["name"].split("/")[-1],
                        r.get("format", "-"),
                        region,
                        "LOW",
                        "PASS",
                        "Repository review"
                    ])

                    i += 1

            except:
                pass

    except Exception as e:

        print("Artifact Registry scan error:", project, e)

    return rows

# ---------------- CLOUD SCHEDULER ----------------

def audit_scheduler(project, credentials):

    rows = []
    i = 1

    try:

        scheduler = build("cloudscheduler", "v1", credentials=credentials)

        locations = scheduler.projects().locations().list(
            name=f"projects/{project}"
        ).execute()

        for loc in locations.get("locations", []):

            region = loc["locationId"]

            try:

                resp = scheduler.projects().locations().jobs().list(
                    parent=f"projects/{project}/locations/{region}"
                ).execute()

                for j in resp.get("jobs", []):

                    rows.append([
                        i,
                        project,
                        j["name"].split("/")[-1],
                        region,
                        j.get("schedule", "-"),
                        "LOW",
                        "PASS",
                        "Scheduler job review"
                    ])

                    i += 1

            except:
                pass

    except Exception as e:

        print("Scheduler scan error:", project, e)

    return rows


# ---------------- CLOUD TASKS ----------------

def audit_tasks(project, credentials):

    rows = []
    i = 1

    try:

        tasks = build("cloudtasks", "v2", credentials=credentials)

        locations = tasks.projects().locations().list(
            name=f"projects/{project}"
        ).execute()

        for loc in locations.get("locations", []):

            region = loc["locationId"]

            try:

                resp = tasks.projects().locations().queues().list(
                    parent=f"projects/{project}/locations/{region}"
                ).execute()

                for q in resp.get("queues", []):

                    rows.append([
                        i,
                        project,
                        q["name"].split("/")[-1],
                        region,
                        q.get("state", "-"),
                        "LOW",
                        "PASS",
                        "Queue review"
                    ])

                    i += 1

            except:
                pass

    except Exception as e:

        print("Cloud Tasks scan error:", project, e)

    return rows

# ---------------- SCAN ----------------

def scan_project(project, credentials):

    print("Auditing:", project)

    scanners = {
        "iam": audit_iam,
        "compute": audit_compute,
        "vpc": audit_vpc,
        "storage": audit_storage,
        "gke": audit_gke,
        "load_balancers": audit_load_balancers,
        "logging_monitoring": audit_logging_monitoring,
        "cloud_functions": audit_cloud_functions,
        "cloud_run": audit_cloud_run,
        "bigquery": audit_bigquery,
        "pubsub": audit_pubsub,
        "secret": audit_secret,
        "artifact": audit_artifact_registry,
        "dns": audit_dns,
        "scheduler": audit_scheduler,
        "tasks": audit_tasks
    }

    results = {}

    with ThreadPoolExecutor(max_workers=6) as executor:

        future_map = {
            executor.submit(func, project, credentials): name
            for name, func in scanners.items()
        }

        for future in future_map:

            name = future_map[future]

            try:
                results[name] = future.result()
            except Exception as e:
                print(f"{name} scan error:", project, e)
                results[name] = []

    return results

# ---------------- EXCEL WRITER ----------------

def write_sheet(wb, title, headers, rows):

    ws = wb.create_sheet(title)

    ws.append(headers)
    style_header(ws)

    if rows:

        for r in rows:

            r = list(r)

            severity = r[-3]

            # Skip comments for LOW severity findings
            if severity == "LOW":
                r[-2] = ""

            ws.append([excel_safe(v) for v in r])

    else:
        ws.append(["No findings"])

# ---------------- OTHER SERVICES LAYOUT ----------------

def write_other_services(wb, data):

    ws = wb.create_sheet("Other Services")

    def write_section(title, headers, rows):

        ws.append([title])
        ws.append(["-"*60])

        ws.append(headers)

        if rows:
            for r in rows:
                ws.append([excel_safe(v) for v in r])
        else:
            ws.append(["No findings"])

        ws.append([])

    write_section(
        "Cloud Functions",
        ["S.No","Project","Name","Region","Severity","Status","Comment"],
        data.get("cloud_functions",[])
    )

    write_section(
        "Cloud Run",
        ["S.No","Project","Service","URL","Severity","Status","Comment"],
        data.get("cloud_run",[])
    )

    write_section(
        "BigQuery",
        ["S.No","Project","Dataset","Region","Severity","Status","Comment"],
        data.get("bigquery",[])
    )

    write_section(
        "Pub/Sub",
        ["S.No","Project","Topic","Severity","Status","Comment"],
        data.get("pubsub",[])
    )

    write_section(
        "Secret Manager",
        ["S.No","Project","Secret","Severity","Status","Comment"],
        data.get("secret",[])
    )

    write_section(
        "Artifact Registry",
        ["S.No","Project","Repository","Format","Severity","Status","Comment"],
        data.get("artifact",[])
    )

    write_section(
        "Cloud DNS",
        ["S.No","Project","Zone","DNS Name","Severity","Status","Comment"],
        data.get("dns",[])
    )

    write_section(
        "Scheduler",
        ["S.No","Project","Job","Schedule","Severity","Status","Comment"],
        data.get("scheduler",[])
    )

    write_section(
        "Cloud Tasks",
        ["S.No","Project","Queue","State","Severity","Status","Comment"],
        data.get("tasks",[])
    )
    
# ---------------- GENERATE REPORT ----------------

def generate_excel(data,output):

    wb=Workbook()
    wb.remove(wb.active)

    write_sheet(
        wb,"IAM",
        ["S.No","Project","Principal","Member Type","Role","Scope","Condition","Severity","Status","Comment","Customer Comment"],
        data["iam"]
    )

    write_sheet(
        wb,"Compute Engine",
        ["S.No","Project","Instance Name","Instance ID","Machine Type","Zone","Status","Public IP","Service Account","Shielded VM","OS Login","Deletion Protection","Creation Time","SSH Keys","Severity","Status","Comment","Customer Comment"],
        data["compute"]
    )

    write_sheet(
        wb,"VPC Networking",
        ["S.No","Project","Network","Subnet","Region","CIDR","Private Access","Flow Logs","Firewall Count","Severity","Status","Comment","Customer Comment"],
        data["vpc"]
    )

    write_sheet(
        wb,"Cloud Storage",
        ["S.No","Project","Bucket","Location Type","Location","Created","Class","Public","Access","Protection","Retention","Uniform Access","Versioning","Logging","Encryption","Severity","Status","Comment","Customer Comment"],
        data["storage"]
    )

    write_sheet(
        wb,"GKE",
        ["S.No","Project","Cluster Name","Location","Status","Fleet","Nodes","vCPU","Memory","Version","Private","Network Policy","Workload Identity","Node Count","Cluster Status","Severity","Status","Comment","Customer Comment"],
        data["gke"]
    )
    
    write_sheet(
    wb,
    "Load Balancers",
    ["S.No","Project","Name","Type","IP","Protocol","Backend","Region","Severity","Status","Comment","Customer Comment"],
    data["load_balancers"]
    )

    write_sheet(
    wb,
    "Logging & Monitoring",
    ["S.No","Project","Service","Status","Result","Severity","Comment","Customer Comment"],
    data["logging_monitoring"]
    )

    write_other_services(wb,data)

    wb.save(output)


# ---------------- MAIN ----------------

def main():

    parser=argparse.ArgumentParser()
    parser.add_argument("--output",default="gcp_security_audit.xlsx")

    args=parser.parse_args()

    credentials,crm=authenticate()

    print("\nFetching projects...\n")

    projects=get_projects(crm)

    final={
        "iam": [],
        "compute": [],
        "vpc": [],
        "storage": [],
        "gke": [],
        "load_balancers": [],
        "logging_monitoring": [],

        "cloud_functions": [],
        "cloud_run": [],
        "bigquery": [],
        "pubsub": [],
        "secret": [],
        "artifact": [],
        "dns": [],
        "scheduler": [],
        "tasks": []
    }

    with ThreadPoolExecutor(max_workers=10) as executor:

        futures=[executor.submit(scan_project,p,credentials) for p in projects]

        for f in futures:

            r=f.result()

            for k in final:
                final[k]+=r.get(k,[])

    print("\nGenerating Excel report...\n")

    generate_excel(final,args.output)

    print("Audit complete")
    print("Report:",args.output)


if __name__=="__main__":
    main()