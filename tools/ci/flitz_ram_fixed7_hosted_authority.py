"""Read-only, same-push Actions authority; no artifact content or provider calls."""
import hashlib
import http.client
import io
import json
import math
import os
import re
import ssl
import time
import urllib.parse

REPO = "strmt7/FlitzRAM"
REPO_ID = 1519938174
OWNER_ID = 28989754
PARENT = "f73355c0c9d02c902708dc1844c9bb186b6883d1"
NATIVE = ".github/workflows/flitz-coverage.yml"
PILOT = ".github/workflows/flitz-ram-clang-containment-stock-metadata.yml"
API_HOST = "api.github.com"
API = "/repos/" + REPO
CAP = 4 * 1024 * 1024
LOG_CAP = 4 * 1024 * 1024
ARTIFACT_CAP = 128 * 1024 * 1024
TOTAL_ARCHIVE_CAP = 512 * 1024 * 1024
LEAF_CAP = 1024
DIR_CAP = 96  # includes the root
PART_CAP = 8
PART_BYTES = 96
TREE_BODY_CAP = 128 * 1024
HEAD = re.compile(r"[0-9a-f]{40}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\Z")
STAMP = re.compile(rb"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z ")
GU = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# Exact public GitHub /meta domains.actions 2027-01-02T13:20:08Z,
# raw extent181699 SHA25635909e234003dc1dbcc693dc54403ddb36c44cfe37034eca4bc2f59ae171379e;
# the 140 selected names alone are not authorization (official TLS 302 required).
PUBLISHED_LOG_HOSTS = frozenset(f"productionresultssa{i}.blob.core.windows.net"
                                for i in (*range(0,20),*range(30,50),*range(100,200)))
LOG_PATH = re.compile(r"/actions-results/" + GU + r"/workflow-job-run-" + GU + r"/logs/job/job-logs\.txt\Z")
SAS_FIELDS = frozenset(("sv", "sr", "sp", "se", "st", "sig", "spr", "skoid", "sktid",
                        "skt", "ske", "sks", "skv", "sip", "rscc", "rscd", "rsce", "rscl", "rsct"))
IMAGES = ("20261214.36.1", "20261220.41.1")
PILOT_JOB = "RAM fixed7 original Clang object-only map"
PILOT_PRODUCER = "Compile seven complete original objects and export actual empty mappings"
PILOT_RETAIN = "Retain same-event compiler map receipt only (no object or profile)"
NATIVE_PRODUCER = "Produce fresh scoped LLVM coverage and actual test evidence"
NATIVE_VERIFY = "Verify scoped native summaries and stable unique source-line report"
NATIVE_RETAIN = "Retain only validated coverage and scoped scalar evidence"
SUMMARY_RENDER = "Render deduplicated same-run measured native coverage"
SUMMARY_RETAIN = "Retain the complete independently revalidatable ordinary line union"


class Refusal(ValueError):
    """Finite safe refusal; never contains response data or a signed URL."""


class Unknown(RuntimeError):
    """Ambiguous retirement; caller must stop without ordinary HOLD or successor."""


def need(ok, label):
    if not ok:
        raise Refusal(label)


def integer(value, cap=2**53):
    return type(value) is int and 0 < value < cap


def ident(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and value != "0"*len(value)


def exact(value, keys, label):
    need(type(value) is dict and set(value) == set(keys), label)


def duplicate_free(rows):
    out = {}
    for key, value in rows:
        need(key not in out, "json-duplicate")
        out[key] = value
    return out


def parse_int(value):
    need(len(value) <= 21, "json-integer-bound")
    n = int(value)
    need(-(2**63) <= n < 2**64, "json-integer-bound")
    return n


def no_number(_):
    raise Refusal("json-float-refused")


def parse_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "json-extent")
    try:
        return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=duplicate_free,
                          parse_int=parse_int, parse_float=no_number, parse_constant=no_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise Refusal("json-invalid") from None


def signed_log_target(value):
    # GitHub's documented Actions log storage family, not arbitrary Azure hosts.
    # A provider layout change is an unqualified new route, never a fallback.
    need(type(value) is str and 0 < len(value) <= 4096 and
         all(33 <= ord(c) <= 126 for c in value) and "\\" not in value, "log-location-shape")
    try:
        url = urllib.parse.urlsplit(value)
        need(url.scheme == "https" and url.netloc == url.hostname and
             url.username is None and url.password is None and url.port is None and
             url.fragment == "" and url.netloc in PUBLISHED_LOG_HOSTS and
             LOG_PATH.fullmatch(url.path) is not None and url.query, "log-location-scope")
        rows = urllib.parse.parse_qsl(url.query, keep_blank_values=False, strict_parsing=True,
                                      encoding="ascii", errors="strict", max_num_fields=24)
        fields = duplicate_free(rows)
        need(set(fields) <= SAS_FIELDS and {"sv","sr","sp","se","sig"} <= set(fields)
             and fields["sr"] == "b" and fields["sp"] == "r"
             and ("spr" not in fields or fields["spr"] == "https")
             and all(0 < len(v) <= 1024 and all(32 <= ord(ch) <= 126 for ch in v) for v in fields.values()),
             "log-location-sas")
        return url.netloc, url.path + "?" + url.query
    except (ValueError, UnicodeError):
        raise Refusal("log-location-invalid") from None


def header_values(response, name):
    values=response.headers.get_all(name) or []
    need(type(values) is list and len(values)<=1 and all(type(v) is str for v in values),
         "http-singleton-header")
    return values


def http_framing(response, cap, allow_empty):
    encoding=header_values(response,"Content-Encoding")
    length=header_values(response,"Content-Length")
    transfer=header_values(response,"Transfer-Encoding")
    need(encoding in ([],["identity"]), "http-content-encoding")
    need(not (length and transfer) and (bool(length) or transfer==["chunked"]),
         "http-ambiguous-framing")
    if length:
        need(re.fullmatch(r"(?:0|[1-9][0-9]{0,9})",length[0]) is not None
             and (allow_empty or int(length[0])>0) and int(length[0])<=cap
             and response.chunked is False and type(response.length) is int
             and response.length==int(length[0]),"http-content-length")
        return int(length[0])
    need(transfer==["chunked"] and response.chunked is True and response.length is None,
         "http-transfer-encoding")
    return None


def remaining(deadline, clock):
    now=clock()
    need(type(now) in (float,int) and abs(now)<=2**53 and math.isfinite(now) and
         type(deadline) in (float,int) and abs(deadline)<=2**53 and math.isfinite(deadline) and now<deadline,
         "http-deadline")
    return deadline-now


def bounded_body(response, cap, deadline, clock=time.monotonic, *, allow_empty=False):
    length=http_framing(response,cap,allow_empty)
    data = bytearray()
    while True:
        remaining(deadline,clock)
        request=min(65536,cap+1-len(data))
        block = response.read(request)
        need(type(block) is bytes and len(block) <= request, "http-read-shape")
        if not block:
            break
        data.extend(block)
        need(len(data) <= cap, "http-body-cap")
    remaining(deadline,clock)
    need(response.isclosed() is True and (allow_empty or data) and
         (length is None or len(data)==length),"http-body-final")
    return bytes(data)

def api_target(path):
    need(type(path) is str and len(path) <= 1024 and path.startswith(API + "/")
         and all(33 <= ord(c) <= 126 for c in path) and "\\" not in path
         and "#" not in path and "://" not in path and ".." not in path,
         "api-target")
    tail=path[len(API):]
    number=r"[1-9][0-9]{0,15}"
    sha=r"[0-9a-f]{40}"
    patterns=(r"/git/commits/"+sha,r"/git/trees/"+sha+r"\?recursive=1",
              r"/actions/runs/"+number,
              r"/actions/workflows/"+re.escape(PILOT.rsplit("/",1)[1])+r"/runs\?head_sha="+sha+r"&event=push&branch=main&per_page=2",
              r"/actions/runs/"+number+r"/attempts/1/jobs\?per_page=100&page=1",
              r"/actions/runs/"+number+r"/artifacts\?per_page=100&page=1",
              r"/actions/runs/"+number+r"/artifacts\?name=flitz-ram-fixed7-zero-"+number+r"-1&per_page=2&page=1",
              r"/actions/jobs/"+number+r"/logs")
    need(any(re.fullmatch(pattern,tail) is not None for pattern in patterns),"api-target-role")
    return path


def tls_admitted(context):
    # Caller constructs this context from independently admitted same-event
    # stock TLS/CA evidence. No default CA or permissive fallback.
    need(not any(k.casefold()=="sslkeylogfile" for k in os.environ),
         "tls-keylog-environment")
    need(not any(k.casefold() in ("http_proxy","https_proxy","all_proxy","no_proxy")
                 for k in os.environ),"direct-proxy-environment")
    need(type(context) is ssl.SSLContext and context.check_hostname is True and
         context.verify_mode==ssl.CERT_REQUIRED and context.keylog_filename is None and
         context.minimum_version>=ssl.TLSVersion.TLSv1_2,"tls-context")


def storage_headers():
    return {"Accept":"text/plain","User-Agent":"FlitzRAM-coverage-authority",
            "Accept-Encoding":"identity","Connection":"close"}


def transport_role(host,path,headers,status,cap):
    need(type(host) is type(path) is str and type(headers) is dict and
         all(type(k) is type(v) is str for k,v in headers.items()) and
         type(status) is int and type(cap) is int and cap==CAP,"http-request-shape")
    if host==API_HOST:
        need(api_target(path)==path,"http-api-path")
        log=path.endswith("/logs")
        auth=headers.get("Authorization")
        need(type(auth) is str and auth.startswith("Bearer ") and
             headers==api_headers(auth[7:]) and status==(302 if log else 200),
             "http-api-role")
    else:
        need(host in PUBLISHED_LOG_HOSTS and signed_log_target("https://"+host+path)==(host,path)
             and headers==storage_headers() and status==200,"http-storage-role")


def get_response(host, path, headers, status, cap, context, campaign_deadline,
                 clock=time.monotonic):
    # Role admission BEFORE constructing any connection. The absolute
    # campaign deadline and independent outer hard wall are distinct from
    # socket inactivity timeout, which alone cannot bound DNS/scheduler stalls.
    transport_role(host,path,headers,status,cap)
    tls_admitted(context)
    remaining(campaign_deadline,clock)
    deadline=min(campaign_deadline,clock()+30.0)
    connection = None
    response = None
    try:
        connection = http.client.HTTPSConnection(host, timeout=min(5.0,remaining(deadline,clock)), context=context)
        connection.request("GET", path, headers=headers)
        remaining(deadline,clock)
        response = connection.getresponse()
        need(type(response.status) is int and response.status == status,"http-status")
        need(type(response.headers.defects) is list and not response.headers.defects,
             "http-header-defects")
        remaining(deadline,clock)
        if status == 302:
            links = header_values(response,"Location")
            need(len(links) == 1, "log-location-count")
            result = signed_log_target(links[0])
            need(bounded_body(response,0,deadline,clock,allow_empty=True)==b"",
                 "log-redirect-body")
        else:
            need(not header_values(response,"Location"),"http-unexpected-location")
            result = bounded_body(response, cap, deadline, clock)
        return result
    except Refusal:
        raise
    except (OSError, ValueError, http.client.HTTPException):
        raise Refusal("http-transport") from None
    finally:
        if response is not None:
            try: response.close()
            except BaseException: raise Unknown("http-response-retirement-unknown") from None
        if connection is not None:
            try: connection.close()
            except BaseException: raise Unknown("http-connection-retirement-unknown") from None

def api_headers(token):
    need(type(token) is str and 1 <= len(token) <= 512 and
         re.fullmatch(r"[A-Za-z0-9_]+", token) is not None, "api-token-shape")
    return {"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
            "X-GitHub-Api-Version":"2022-11-28","User-Agent":"FlitzRAM-coverage-authority",
            "Accept-Encoding":"identity","Connection":"close"}


def api_json(token, path, context, deadline, clock=time.monotonic):
    return parse_json(get_response(API_HOST,api_target(path),api_headers(token),200,CAP,
                                   context,deadline,clock))


def official_job_log(token, job, request=get_response, *, context=None, deadline=None,
                     clock=time.monotonic):
    need(integer(job), "log-job")
    target = api_target(API+"/actions/jobs/"+str(job)+"/logs")
    destination = request(API_HOST,target,api_headers(token),302,LOG_CAP,context,deadline,clock)
    need(type(destination) is tuple and len(destination)==2 and all(type(x) is str for x in destination),
         "log-location-tuple")
    host,path=destination
    need(signed_log_target("https://"+host+path)==destination,"log-location-rejoin")
    # No Authorization, Cookie, Referer, GitHub token, API header or user
    # destination at storage; there is no further redirect.
    return request(host,path,storage_headers(),200,LOG_CAP,context,deadline,clock)

def lines(raw, prefixes):
    need(type(raw) is bytes and 0 < len(raw) <= LOG_CAP and b"\0" not in raw
         and raw.endswith(b"\n"), "log-body-shape")
    rows = []
    # The complete downloaded log remains only in bounded process memory.
    # Ignore code echoes and other rows; only timestamp-stripped direct lines
    # with a selected literal marker prefix are admitted.
    stream=io.BytesIO(raw)
    while True:
        row=stream.readline(65537)
        if row==b"":break
        need(len(row)<=65536 and row.endswith(b"\n"),"log-line-bound")
        row=row[:-1]
        m = STAMP.match(row)
        if m is None:
            continue
        value = row[m.end():].removesuffix(b"\r")
        if not value.startswith(prefixes):
            continue
        need(0 < len(value) <= 512 and all(32 <= b <= 126 for b in value), "log-marker-shape")
        rows.append(value.decode("ascii"))
        need(len(rows) <= 20, "log-marker-count")
    return rows


def fixed7_markers(raw, variants):
    need(type(variants) in (tuple,list) and len(variants)==7 and
         all(type(v) is str and LABEL.fullmatch(v) for v in variants) and len(set(variants))==7,
         "pilot-variant-roster")
    marks = lines(raw, (b"Image Version: ",b"COVERAGE_STOCK ",b"RAM_FIXED7_ZERO_OBJECT ",
                        b"RAM_FIXED7_ZERO_BASELINE ",b"RAM_FIXED7_ZERO_CARRIER "))
    image = [x[len("Image Version: "):] for x in marks if x.startswith("Image Version: ")]
    stock = [x for x in marks if x.startswith("COVERAGE_STOCK ")]
    objects = [x for x in marks if x.startswith("RAM_FIXED7_ZERO_OBJECT ")]
    terminal = [x for x in marks if x.startswith("RAM_FIXED7_ZERO_BASELINE ")]
    carrier = [x for x in marks if x.startswith("RAM_FIXED7_ZERO_CARRIER ")]
    need(len(image)==1 and image[0] in IMAGES and
         stock == ["COVERAGE_STOCK role="+p+" state=PASS observed=22.1.2"
                   for p in ("cc","cxx","cov","profdata","clang")] and len(objects)==7
         and len(terminal)==1 and carrier==["RAM_FIXED7_ZERO_CARRIER PASS captureClosed=YES sourceClosed=YES artifact=receipt-only"],
         "pilot-log-roster")
    for variant, mark in zip(variants,objects,strict=True):
        need(re.fullmatch(r"RAM_FIXED7_ZERO_OBJECT id="+re.escape(variant)+
                          r" dependencies=(?:[1-9]|1[0-2]) mapped=(?:[0-9]|1[0-2]) native=NO runtime=NO",mark)
             is not None, "pilot-object-marker")
    m = re.fullmatch(r"RAM_FIXED7_ZERO_BASELINE PASS objects=7 scope=12 whole=229 mapped=(?:[0-9]|1[0-2])"
                     r" lines=(?:0|[1-9][0-9]{0,6}) hits=0 execution=NO provider=NO receipt=([0-9a-f]{64})",terminal[0])
    need(m is not None and ident(m.group(1),SHA), "pilot-terminal-marker")
    need(marks==image_marker(image)+stock+objects+terminal+carrier,"pilot-marker-order")
    return {"image":image[0],"stockMarkers":stock,"objectMarkers":objects,
            "terminalMarker":terminal[0],"carrierMarker":carrier[0],"receiptSHA256":m.group(1)}


def image_marker(rows):
    return ["Image Version: "+x for x in rows]


def durable_marker(raw):
    marks=lines(raw,(b"COVERAGE_ORDINARY_DURABLE ",))
    need(len(marks)==1,"durable-marker-count")
    m=re.fullmatch(r"COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt=([0-9a-f]{64}) provider=NO whole=NO",marks[0])
    need(m is not None and ident(m.group(1),SHA),"durable-marker")
    return {"terminalMarker":marks[0],"receiptSHA256":m.group(1)}


def repository(row):
    need(type(row) is dict and type(row.get("id")) is int and row["id"]==REPO_ID
         and row.get("full_name")==REPO and row.get("private") is False,"official-repository")


def actor(row):
    need(type(row) is dict and row.get("login")=="strmt7" and
         type(row.get("id")) is int and row["id"]==OWNER_ID,"official-actor")


def run_identity(row, head, path, run, terminal):
    need(type(row) is dict and integer(run) and type(row.get("id")) is int and row["id"]==run
         and ident(head,HEAD) and row.get("head_sha")==head and row.get("head_branch")=="main"
         and row.get("path")==path and row.get("event")=="push"
         and type(row.get("run_attempt")) is int and row["run_attempt"]==1,
         "official-run")
    repository(row.get("repository"))
    repository(row.get("head_repository"))
    actor(row.get("actor"))
    actor(row.get("triggering_actor"))
    if terminal:
        need(row.get("status")=="completed" and row.get("conclusion")=="success","pilot-not-terminal-success")
    else:
        need(row.get("status")=="in_progress" and row.get("conclusion") is None,"ordinary-not-live")
    return run


def select_pilot_run(document, head, ordinary_run):
    need(type(document) is dict and type(document.get("total_count")) is int
         and document["total_count"]==1 and type(document.get("workflow_runs")) is list
         and len(document["workflow_runs"])==1,"pilot-run-single")
    row=document["workflow_runs"][0]
    need(type(row) is dict and integer(row.get("id")) and row["id"]!=ordinary_run,"pilot-run-distinct")
    return run_identity(row,head,PILOT,row["id"],True)


def jobs(document, head, run, expected_count):
    need(type(document) is dict and type(document.get("total_count")) is int
         and document["total_count"]==expected_count and type(document.get("jobs")) is list
         and len(document["jobs"])==expected_count,"official-job-count")
    by_name={};seen=set()
    for row in document["jobs"]:
        need(type(row) is dict and integer(row.get("id")) and row["id"] not in seen
             and type(row.get("name")) is str and 0<len(row["name"])<=256 and row["name"] not in by_name
             and row.get("head_sha")==head and type(row.get("run_id")) is int and row["run_id"]==run,
             "official-job-identity")
        seen.add(row["id"]);by_name[row["name"]]=row
    return by_name


def successful_steps(job, selected):
    need(type(job) is dict and job.get("status")=="completed" and job.get("conclusion")=="success"
         and type(job.get("steps")) is list and 0<len(job["steps"])<=80,"official-job-success")
    by_number={};names=set()
    for step in job["steps"]:
        need(type(step) is dict and integer(step.get("number"),256) and step["number"] not in by_number
             and type(step.get("name")) is str and 0<len(step["name"])<=512,"official-step-shape")
        by_number[step["number"]]=step
        if step["name"] in names:
            need(step["name"] not in selected.values(),"official-selected-step-duplicate")
        names.add(step["name"])
    for number,name in selected.items():
        step=by_number.get(number)
        need(type(step) is dict and step["name"]==name and step.get("status")=="completed"
             and step.get("conclusion")=="success","official-selected-step")
    return job["id"]


def select_native_jobs(document, head, run, enabled):
    need(type(enabled) is list and len(enabled)==43 and
         all(type(v) is str and LABEL.fullmatch(v) for v in enabled) and
         len(set(enabled))==43,"native-lane-roster")
    rows=jobs(document,head,run,89)
    build_names={"build ("+lane+", ubuntu-26.04)" for lane in enabled}
    upload_names={"upload ("+lane+", ubuntu-26.04)" for lane in enabled}
    need(set(rows)==build_names|upload_names|{"plan","summarize","verify-fixed7-ordinary-absent-only"},
         "native-job-roster")
    successful_steps(rows["plan"],{5:"Validate neutral coverage producer and validator controls",
                                    6:"Select explicitly admitted coverage lanes"})
    summary=successful_steps(rows["summarize"],{8:SUMMARY_RENDER,9:SUMMARY_RETAIN})
    builds=[]
    for lane in enabled:
        job=successful_steps(rows["build ("+lane+", ubuntu-26.04)"],
                             {5:NATIVE_PRODUCER,6:NATIVE_VERIFY,7:NATIVE_RETAIN})
        builds.append({"lane":lane,"job":job,"producerConclusion":"success","artifactConclusion":"success"})
    return summary,builds


def select_pilot_job(document,head,run):
    rows=jobs(document,head,run,3)
    need(set(rows)=={PILOT_JOB,"observe-containment-stock",
                     "RAM GNU14.2 stock and invented zero neutral (no original build)"}, "pilot-job-roster")
    return successful_steps(rows[PILOT_JOB],{3:PILOT_PRODUCER,4:PILOT_RETAIN})


def artifact(document, head, run, name, cap):
    need(type(document) is dict and type(document.get("total_count")) is int and document["total_count"]==1
         and type(document.get("artifacts")) is list and len(document["artifacts"])==1,"artifact-single")
    row=document["artifacts"][0]
    need(type(row) is dict and integer(row.get("id")) and row.get("name")==name
         and row.get("expired") is False and integer(row.get("size_in_bytes"),cap+1)
         and type(row.get("digest")) is str and row["digest"].startswith("sha256:")
         and ident(row["digest"][7:],SHA),"artifact-identity")
    p=row.get("workflow_run")
    need(type(p) is dict and type(p.get("id")) is int and p["id"]==run and p.get("head_sha")==head
         and p.get("head_branch")=="main" and type(p.get("repository_id")) is int
         and type(p.get("head_repository_id")) is int and p["repository_id"]==p["head_repository_id"]==REPO_ID,
         "artifact-run")
    return {"name":name,"id":row["id"],"bytes":row["size_in_bytes"],"sha256":row["digest"][7:]}


def official_leaf_map(document, tree):
    need(type(document) is dict and document.get("sha")==tree and ident(tree,HEAD)
         and document.get("truncated") is False and type(document.get("tree")) is list
         and 0<len(document["tree"])<=LEAF_CAP+DIR_CAP-1,"official-tree")
    leaves={};dirs={}
    for row in document["tree"]:
        need(type(row) is dict and type(row.get("path")) is str and len(row["path"])<=512
             and re.fullmatch(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*",row["path"])
             and 1<=len(row["path"].split("/"))<=PART_CAP and
             all(p not in (".","..") and len(p)<=PART_BYTES for p in row["path"].split("/"))
             and row["path"] not in leaves and row["path"] not in dirs
             and ident(row.get("sha"),HEAD),"official-tree-row")
        if row.get("mode")=="100644" and row.get("type")=="blob":
            n=row.get("size")
            need(type(n) is int and 0<n<=16*1024*1024,"official-blob-extent")
            leaves[row["path"]]=[row["sha"],n]
        else:
            need(row.get("mode")=="040000" and row.get("type")=="tree","official-tree-mode")
            dirs[row["path"]]=row["sha"]
        need(len(leaves)<=LEAF_CAP and len(dirs)<DIR_CAP,"official-tree-role-cap")
    # Reconstruct every child tree and final Git SHA-1 address from modes,
    # paths, and raw object IDs. SHA-1 here is an address, not a security primitive.
    parents={}
    for path in sorted(set(leaves)|set(dirs)):
        parent,_,name=path.rpartition("/")
        need(parent=="" or parent in dirs,"official-parent-roster")
        parents.setdefault(parent,[]).append((name,path,path in dirs))
    need(set(parents)==set(dirs)|{""},"official-dir-complete")
    for path in sorted(parents,key=lambda x:(x.count("/")+bool(x),x),reverse=True):
        pieces=[(b"40000 " if isdir else b"100644 ")+name.encode("ascii")+b"\0"+
                bytes.fromhex(dirs[child] if isdir else leaves[child][0])
                for name,child,isdir in sorted(parents[path],key=lambda x:x[0]+("/" if x[2] else ""))]
        need(sum(map(len,pieces))<=TREE_BODY_CAP,"official-tree-group-cap")
        body=b"".join(pieces)
        framed=b"tree "+str(len(body)).encode("ascii")+b"\0"+body
        need(hashlib.sha1(framed,usedforsecurity=False).hexdigest()==(dirs[path] if path else tree),
             "official-tree-address")
    return dict(sorted(leaves.items()))


def select_ordinary_artifacts(document,head,run,enabled):
    need(type(document) is dict and type(document.get("total_count")) is int
         and document["total_count"]==44 and type(document.get("artifacts")) is list
         and len(document["artifacts"])==44,"ordinary-artifact-count")
    names={}
    for row in document["artifacts"]:
        need(type(row) is dict and type(row.get("name")) is str and row["name"] not in names,
             "ordinary-artifact-name")
        names[row["name"]]=row
    # Retain exact ordinary artifact name construction already used by the
    # source-bound ordinary summary. The caller supplies lane/name pairs,
    # after joining the current full reviewed plan, not untrusted log data.
    need(type(enabled) is list and len(enabled)==43 and
         all(type(x) is tuple and len(x)==2 and all(type(v) is str for v in x) for x in enabled),
         "ordinary-artifact-lanes")
    durable_name=f"flitz-ram-ordinary-line-union-{run}-1"
    expected={name for _,name in enabled}
    need(len(expected)==43 and durable_name not in expected and set(names)==expected|{durable_name},
         "ordinary-artifact-roster")
    out=[];seen=set();hashes=set();total=0
    for lane,name in enabled+[("DURABLE",durable_name)]:
        row=artifact({"total_count":1,"artifacts":[names[name]]},head,run,name,
                     64*1024*1024 if lane=="DURABLE" else ARTIFACT_CAP)
        need(row["id"] not in seen and row["sha256"] not in hashes,"ordinary-artifact-distinct")
        seen.add(row["id"]);hashes.add(row["sha256"]);total+=row["bytes"]
        need(total<=TOTAL_ARCHIVE_CAP,"ordinary-artifact-total")
        row["lane"]=lane;out.append(row)
    return out[:-1],out[-1]


def commit_identity(document,head,tree):
    need(type(document) is dict and document.get("sha")==head and ident(head,HEAD)
         and type(document.get("tree")) is dict and document["tree"].get("sha")==tree and ident(tree,HEAD)
         and type(document.get("parents")) is list and len(document["parents"])==1
         and type(document["parents"][0]) is dict and document["parents"][0].get("sha")==PARENT,
         "official-commit-parent-tree")


def collect(token,head,tree,ordinary_run,enabled,variants,artifact_names,
            get_json=None,get_log=None,clock=time.monotonic,*,context=None):
    """Only finite actual GETs, no raw persistence, no polling or archive body.

    Caller first rejoined exact live checkout and source roles. Injected
    transports are used only by the invented neutral controls.
    """
    need(ident(head,HEAD) and ident(tree,HEAD) and head!=PARENT and integer(ordinary_run)
         and type(enabled) is list and len(enabled)==43 and
         all(type(v) is str and LABEL.fullmatch(v) for v in enabled) and len(set(enabled))==43
         and type(variants) in (tuple,list) and len(variants)==7 and
         all(type(v) is str and LABEL.fullmatch(v) for v in variants) and len(set(variants))==7
         and type(artifact_names) is list and len(artifact_names)==43 and
         all(type(row) is tuple and len(row)==2 and all(type(v) is str for v in row)
             for row in artifact_names),"collect-identity")
    need(artifact_names==[(lane,f"flitz-coverage-{lane}-{ordinary_run}-1") for lane in enabled],
         "collect-artifact-lanes")
    api_headers(token)
    injected=get_json is not None or get_log is not None
    need(not injected or (callable(get_json) and callable(get_log) and context is None),
         "collect-injected-transport")
    if not injected:tls_admitted(context)
    start=clock()
    need(type(start) in (float,int) and abs(start)<=2**53 and math.isfinite(start),"authority-campaign-deadline")
    deadline=start+180.0
    def live_time():
        now=clock()
        need(type(now) in (float,int) and abs(now)<=2**53 and math.isfinite(now) and start<=now<deadline,
             "authority-campaign-deadline")
    def json_call(path):
        live_time()
        target=api_target(path)
        result=get_json(token,target) if injected else api_json(token,target,context,deadline,clock)
        live_time()
        return result
    def log_call(job):
        live_time()
        result=get_log(token,job) if injected else official_job_log(
            token,job,context=context,deadline=deadline,clock=clock)
        live_time()
        return result
    commit_identity(json_call(API+"/git/commits/"+head),head,tree)
    native=official_leaf_map(json_call(API+"/git/trees/"+tree+"?recursive=1"),tree)
    run_identity(json_call(API+"/actions/runs/"+str(ordinary_run)),head,NATIVE,ordinary_run,False)
    summary,build_rows=select_native_jobs(json_call(API+"/actions/runs/"+str(ordinary_run)+
                                                   "/attempts/1/jobs?per_page=100&page=1"),head,ordinary_run,enabled)
    ord_rows,durable=select_ordinary_artifacts(json_call(API+"/actions/runs/"+str(ordinary_run)+
                                                        "/artifacts?per_page=100&page=1"),head,ordinary_run,artifact_names)
    listed=json_call(API+"/actions/workflows/"+PILOT.rsplit("/",1)[1]+"/runs?head_sha="+head+
                    "&event=push&branch=main&per_page=2")
    fixed=select_pilot_run(listed,head,ordinary_run)
    job=select_pilot_job(json_call(API+"/actions/runs/"+str(fixed)+
                       "/attempts/1/jobs?per_page=100&page=1"),head,fixed)
    need(job not in {summary,*(r["job"] for r in build_rows)},"collect-distinct-job")
    name=f"flitz-ram-fixed7-zero-{fixed}-1"
    pilot=artifact(json_call(API+"/actions/runs/"+str(fixed)+"/artifacts?name="+name+
                            "&per_page=2&page=1"),head,fixed,name,16*1024*1024)
    seen=ord_rows+[durable,pilot]
    need(len(seen)==45 and len({r["id"] for r in seen})==45 and len({r["sha256"] for r in seen})==45
         and sum(r["bytes"] for r in seen)<=TOTAL_ARCHIVE_CAP,"collect-artifact-total")
    # Exactly two independently selected immutable successful job logs,
    # bounded typed rows only. Neither log nor signed URL is returned.
    pmarks=fixed7_markers(log_call(job),variants)
    dmark=durable_marker(log_call(summary))
    return {"schema":"flitzram-hosted-fixed7-ordinary-authority-v1",
            "identity":{"repo":REPO,"repoId":REPO_ID,"head":head,"tree":tree,"parent":PARENT,
                        "event":"push","ref":"refs/heads/main","ordinaryRun":ordinary_run,"fixed7Run":fixed,
                        "attempt":1,"fixed7Job":job,"image":pmarks["image"]},
            "nativeTree":native,"buildRows":build_rows,"summaryJob":summary,
            "ordinaryArtifacts":ord_rows,"durableArtifact":durable,"pilotArtifact":pilot,
            "pilotMarkers":pmarks,"durableMarker":dmark,
            "rawLogsPersisted":False,"providerUploaded":False,"artifactBodiesRead":False}
