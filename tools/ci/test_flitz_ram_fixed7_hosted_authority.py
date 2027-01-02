"""Invented controls for the read-only, same-push metadata/log authority."""
import copy
import hashlib
import os
import ssl
import unittest
from unittest.mock import patch

import flitz_ram_fixed7_hosted_authority as a


def repo():
    return {"id":a.REPO_ID,"full_name":a.REPO,"private":False}


def run(run_id,head,path,terminal):
    return {"id":run_id,"head_sha":head,"head_branch":"main","path":path,"event":"push",
            "run_attempt":1,"repository":repo(),"head_repository":repo(),"actor":{"login":"strmt7","id":a.OWNER_ID},
            "triggering_actor":{"login":"strmt7","id":a.OWNER_ID},"status":"completed" if terminal else "in_progress",
            "conclusion":"success" if terminal else None}


def job(job_id,name,head,run_id,steps=None):
    return {"id":job_id,"name":name,"head_sha":head,"run_id":run_id,"status":"completed","conclusion":"success",
            "steps":[{"number":n,"name":s,"status":"completed","conclusion":"success"}
                     for n,s in (steps or {}).items()]}


def artifact(i,name,head,rid):
    return {"id":i,"name":name,"expired":False,"size_in_bytes":400+i,
            "digest":"sha256:"+hashlib.sha256(str(i).encode()).hexdigest(),
            "workflow_run":{"id":rid,"head_sha":head,"head_branch":"main",
                            "repository_id":a.REPO_ID,"head_repository_id":a.REPO_ID}}


def timestamped(rows):
    return "".join("2027-01-02T12:00:00.1234567Z "+s+"\n" for s in rows).encode("ascii")


def pilot_lines(variants):
    return ["Image Version: "+a.IMAGES[1]]+[
        "COVERAGE_STOCK role="+p+" state=PASS observed=22.1.2"
        for p in ("cc","cxx","cov","profdata","clang")]+[
        "RAM_FIXED7_ZERO_OBJECT id="+p+" dependencies=2 mapped=1 native=NO runtime=NO"
        for p in variants]+[
        "RAM_FIXED7_ZERO_BASELINE PASS objects=7 scope=12 whole=229 mapped=7 lines=7 hits=0 execution=NO provider=NO receipt="+"d"*64,
        "RAM_FIXED7_ZERO_CARRIER PASS captureClosed=YES sourceClosed=YES artifact=receipt-only"]


def tree_address(body):
    return hashlib.sha1(b"tree "+str(len(body)).encode()+b"\0"+body,usedforsecurity=False).hexdigest()


def tree_fixture():
    ident="a"*40
    child=tree_address(b"100644 z.hpp\0"+bytes.fromhex(ident))
    tree=tree_address(b"40000 src\0"+bytes.fromhex(child)+b"100644 top.py\0"+bytes.fromhex(ident))
    doc={"sha":tree,"truncated":False,"tree":[
        {"path":"src","mode":"040000","type":"tree","sha":child},
        {"path":"src/z.hpp","mode":"100644","type":"blob","sha":ident,"size":12},
        {"path":"top.py","mode":"100644","type":"blob","sha":ident,"size":5}]}
    return tree,doc


def fixture():
    head="e"*40;tree,nt=tree_fixture();native=11;fixed=12
    lanes=[f"linux-x{i:02}" for i in range(43)]
    variants=[f"fixed7-{i}" for i in range(7)]
    art_names=[(lane,f"flitz-coverage-{lane}-{native}-1") for lane in lanes]
    summary=99;fixedjob=200
    native_jobs=[job(1000,"plan",head,native,{5:"Validate neutral coverage producer and validator controls",
                                            6:"Select explicitly admitted coverage lanes"}),
                 job(summary,"summarize",head,native,{8:a.SUMMARY_RENDER,9:a.SUMMARY_RETAIN}),
                 job(1001,"verify-fixed7-ordinary-absent-only",head,native)]
    for i,lane in enumerate(lanes):
        native_jobs.extend([job(100+i,"build ("+lane+", ubuntu-26.04)",head,native,
                                {5:a.NATIVE_PRODUCER,6:a.NATIVE_VERIFY,7:a.NATIVE_RETAIN}),
                            job(300+i,"upload ("+lane+", ubuntu-26.04)",head,native)])
    native_arts=[artifact(500+i,name,head,native) for i,(_,name) in enumerate(art_names)]
    native_arts.append(artifact(600,f"flitz-ram-ordinary-line-union-{native}-1",head,native))
    pname=f"flitz-ram-fixed7-zero-{fixed}-1"
    fixed_jobs=[job(fixedjob,a.PILOT_JOB,head,fixed,{3:a.PILOT_PRODUCER,4:a.PILOT_RETAIN}),
                job(201,"observe-containment-stock",head,fixed),
                job(202,"RAM GNU14.2 stock and invented zero neutral (no original build)",head,fixed)]
    rows={
      a.API+"/git/commits/"+head:{"sha":head,"tree":{"sha":tree},"parents":[{"sha":a.PARENT}]},
      a.API+"/git/trees/"+tree+"?recursive=1":nt,
      a.API+"/actions/runs/11":run(native,head,a.NATIVE,False),
      a.API+"/actions/runs/11/attempts/1/jobs?per_page=100&page=1":{"total_count":89,"jobs":native_jobs},
      a.API+"/actions/runs/11/artifacts?per_page=100&page=1":{"total_count":44,"artifacts":native_arts},
      a.API+"/actions/workflows/"+a.PILOT.rsplit("/",1)[1]+"/runs?head_sha="+head+
       "&event=push&branch=main&per_page=2":{"total_count":1,"workflow_runs":[run(fixed,head,a.PILOT,True)]},
      a.API+"/actions/runs/12/attempts/1/jobs?per_page=100&page=1":{"total_count":3,"jobs":fixed_jobs},
      a.API+"/actions/runs/12/artifacts?name="+pname+"&per_page=2&page=1":{"total_count":1,
                                                                         "artifacts":[artifact(601,pname,head,fixed)]}}
    logs={fixedjob:timestamped(pilot_lines(variants)),summary:timestamped([
        "COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt="+"f"*64+" provider=NO whole=NO"])}
    return head,tree,native,lanes,variants,art_names,rows,logs


def signed():
    uuid="abcdef01-2345-6789-abcd-ef0123456789"
    return ("https://productionresultssa100.blob.core.windows.net/actions-results/"+uuid+
            "/workflow-job-run-"+uuid+"/logs/job/job-logs.txt?sv=2026-01-01&sr=b&sp=r&se=2027-01-02T00%3A00%3A00Z&sig=invented")


class Headers:
    def __init__(self, rows):
        self.rows=list(rows.items()) if type(rows) is dict else list(rows)
        self.defects=[]
    def get_all(self,key):
        return [v for k,v in self.rows if k.casefold()==key.casefold()] or None


class Reader:
    def __init__(self, blocks,headers=None):
        self.blocks=list(blocks);self.reads=0;self.closed=False
        if headers is None:headers={"Transfer-Encoding":"chunked"}
        self.headers=Headers(headers)
        raw=self.headers.get_all("Content-Length")
        self.length=int(raw[0]) if raw and raw[0].isdigit() else None
        self.chunked=self.headers.get_all("Transfer-Encoding")==["chunked"]
    def read(self,n):
        self.reads+=1
        if not self.blocks:self.closed=True;return b""
        block=self.blocks.pop(0)
        if len(block)>n:
            self.blocks.insert(0,block[n:]);block=block[:n]
        return block
    def isclosed(self):
        return self.closed


def context():
    c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.minimum_version=ssl.TLSVersion.TLSv1_2
    return c


class TestHostedAuthority(unittest.TestCase):
    def all_collect(self,f):
        head,tree,native,lanes,variants,names,rows,logs=f
        calls=[]
        def get_json(token,target):
            self.assertEqual(token,"invented_token");a.api_target(target);self.assertNotIn(target,calls)
            calls.append(target);return rows[target]
        def get_log(token,i):
            self.assertEqual(token,"invented_token");self.assertNotIn(i,calls)
            calls.append(i);return logs[i]
        with patch.object(a.http.client,"HTTPSConnection",side_effect=AssertionError("network unexpected")):
            return a.collect("invented_token",head,tree,native,lanes,variants,names,get_json,get_log),calls

    def test_complete_source_and_45_artifact_composition(self):
        f=fixture();out,calls=self.all_collect(f)
        self.assertEqual(len(calls),10)
        self.assertEqual(calls[-2:],[200,99])
        self.assertEqual(len(out["ordinaryArtifacts"]),43)
        self.assertEqual(out["identity"]["fixed7Run"],12)
        self.assertEqual(out["identity"]["ordinaryRun"],11)
        self.assertIs(out["rawLogsPersisted"],False)
        self.assertIs(out["artifactBodiesRead"],False)
        self.assertIs(out["providerUploaded"],False)

    def test_known_not_terminal_no_log_or_retry(self):
        f=fixture();key=next(k for k in f[6] if "/workflows/" in k)
        f[6][key]["workflow_runs"][0].update(status="queued",conclusion=None)
        calls=[]
        def get_json(token,target):calls.append(target);return f[6][target]
        def get_log(*args):raise AssertionError("unexpected log")
        with self.assertRaisesRegex(a.Refusal,"pilot-not-terminal-success"):
            a.collect("invented_token",*f[:6],get_json=get_json,get_log=get_log)
        self.assertEqual(len(calls),6)
        self.assertEqual(len(set(calls)),6)

    def test_duplicate_pilot_run_refused(self):
        f=fixture();key=next(k for k in f[6] if "/workflows/" in k)
        doc=f[6][key];doc["total_count"]=2;doc["workflow_runs"]*=2
        with self.assertRaisesRegex(a.Refusal,"pilot-run-single"):
            self.all_collect(f)

    def test_other_repository_or_actor(self):
        h="a"*40
        for key in ("repository","head_repository","actor","triggering_actor"):
            doc=run(12,h,a.PILOT,True)
            doc[key]["full_name" if "repository" in key else "login"]="foreign"
            with self.assertRaises(a.Refusal):a.run_identity(doc,h,a.PILOT,12,True)

    def test_wrong_attempt_head_and_path(self):
        h="a"*40
        for field,value in (("run_attempt",True),("run_attempt",2),("head_sha","b"*40),("path",a.NATIVE),
                            ("head_branch","dev"),("event","workflow_dispatch")):
            row=run(12,h,a.PILOT,True);row[field]=value
            with self.assertRaises(a.Refusal):a.run_identity(row,h,a.PILOT,12,True)

    def test_missing_native_build_and_foreign_lane(self):
        f=fixture();key=next(k for k in f[6] if "/11/attempts/" in k)
        for action in ("missing","foreign"):
            q=copy.deepcopy(f);d=q[6][key]
            if action=="missing":d["jobs"].pop()
            else:d["jobs"][-2]["name"]="build (foreign, ubuntu-26.04)"
            with self.assertRaises(a.Refusal):self.all_collect(q)

    def test_wrong_selected_step(self):
        f=fixture();key=next(k for k in f[6] if "/12/attempts/" in k)
        for change in ({"conclusion":"failure"},{"number":9},{"name":"Other"}):
            q=copy.deepcopy(f);q[6][key]["jobs"][0]["steps"][0].update(change)
            with self.assertRaisesRegex(a.Refusal,"official-selected-step"):self.all_collect(q)

    def test_missing_artifact_wrong_head_and_duplicate_id(self):
        f=fixture();key=next(k for k in f[6] if "/11/artifacts" in k)
        for change in ("missing","foreign","id"):
            q=copy.deepcopy(f);r=q[6][key]["artifacts"]
            if change=="missing":r.pop()
            elif change=="foreign":r[0]["workflow_run"]["head_sha"]="a"*40
            else:r[1]["id"]=r[0]["id"]
            with self.assertRaises(a.Refusal):self.all_collect(q)

    def test_official_tree_exact(self):
        tree,d=tree_fixture()
        self.assertEqual(a.official_leaf_map(d,tree),{"src/z.hpp":["a"*40,12],"top.py":["a"*40,5]})

    def test_official_tree_leaf_or_directory_drift(self):
        tree,d=tree_fixture()
        for i in range(3):
            q=copy.deepcopy(d);q["tree"][i]["sha"]="c"*40
            with self.assertRaisesRegex(a.Refusal,"official-tree-address"):a.official_leaf_map(q,tree)

    def test_official_tree_path_and_mode_refusals(self):
        tree,d=tree_fixture()
        for change in ({"path":"../outside"},{"mode":"120000"},{"size":True},{"size":2**50}):
            q=copy.deepcopy(d);q["tree"][1].update(change)
            with self.assertRaises(a.Refusal):a.official_leaf_map(q,tree)

    def test_log_marker_source_echo_not_credited(self):
        variants=[f"fixed7-{i}" for i in range(7)]
        rows=pilot_lines(variants)
        raw=timestamped(["print("+repr(rows[-2])+")"]+rows)
        got=a.fixed7_markers(raw,variants)
        self.assertEqual(got["receiptSHA256"],"d"*64)
        self.assertEqual(got["image"],a.IMAGES[1])
        self.assertEqual(len(got["objectMarkers"]),7)

    def test_log_marker_missing_duplicate_reordered_and_bad_terminal(self):
        variants=[f"fixed7-{i}" for i in range(7)]
        rows=pilot_lines(variants)
        candidates=[rows[:-1],rows+[rows[-1]],rows[:6]+[rows[7],rows[6]]+rows[8:],
                    rows[:-2]+[rows[-2].replace("hits=0","hits=1"),rows[-1]]]
        for r in candidates:
            with self.assertRaises(a.Refusal):a.fixed7_markers(timestamped(r),variants)

    def test_durable_marker_exact_only(self):
        row="COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt="+"f"*64+" provider=NO whole=NO"
        self.assertEqual(a.durable_marker(timestamped([row]))["receiptSHA256"],"f"*64)
        for r in ([row,row],[row.replace("43","42")],["print("+repr(row)+")"]):
            with self.assertRaises(a.Refusal):a.durable_marker(timestamped(r))

    def test_signed_url_only_approved_host_path_query(self):
        url=signed();host,path=a.signed_log_target(url)
        self.assertEqual("https://"+host+path,url)
        for bad in (url.replace("https:","http:"),url.replace("productionresultssa100","other"),
                    url.replace(".blob.core.windows.net",".blob.core.windows.net.evil.example"),
                    url.replace("https://","https://user@"),url.replace("job-logs.txt","../job-logs.txt"),
                    url.replace("sp=r","sp=rw"),url+"&sig=duplicate",url+"&extra=unknown",url+"#fragment"):
            with self.assertRaises(a.Refusal):a.signed_log_target(bad)

    def test_redirect_authorization_never_forwarded(self):
        calls=[]
        def req(host,path,headers,status,cap,ctx,deadline,clock):
            calls.append((host,path,dict(headers),status,cap))
            if len(calls)==1:return a.signed_log_target(signed())
            return b"known invented raw log\n"
        self.assertEqual(a.official_job_log("invented_token",12,req),b"known invented raw log\n")
        self.assertEqual(len(calls),2)
        self.assertEqual(calls[0][0],a.API_HOST)
        self.assertIn("Authorization",calls[0][2])
        self.assertNotIn("Authorization",calls[1][2])
        self.assertNotIn("X-GitHub-Api-Version",calls[1][2])
        self.assertEqual(calls[1][3],200)

    def test_redirect_foreign_no_successor_request(self):
        calls=[]
        def req(host,path,headers,status,cap,ctx,deadline,clock):
            calls.append(host)
            return "evil.example","/wrong"
        with self.assertRaises(a.Refusal):a.official_job_log("invented_token",12,req)
        self.assertEqual(calls,[a.API_HOST])

    def test_campaign_deadline_before_any_contact(self):
        f=fixture();clocks=iter((0.0,181.0))
        def forbidden(*args):raise AssertionError("contacted")
        with self.assertRaisesRegex(a.Refusal,"authority-campaign-deadline"):
            a.collect("invented_token",*f[:6],get_json=forbidden,get_log=forbidden,clock=lambda:next(clocks))

    def test_raw_log_line_bound(self):
        with self.assertRaisesRegex(a.Refusal,"log-line-bound"):
            a.lines(b"x"*65537+b"\n",(b"COVERAGE_ORDINARY_DURABLE ",))

    def test_api_unapproved_role(self):
        for path in (a.API+"/actions/runs/12/rerun",a.API+"/actions/jobs/12/logs?extra=1",
                     a.API+"/issues",a.API+"/../other"):
            with self.assertRaises(a.Refusal):a.api_target(path)

    def test_bounded_body_exact_and_cap(self):
        r=Reader([b"abc",b"de"],{"Content-Length":"5"})
        self.assertEqual(a.bounded_body(r,5,20,lambda:0),b"abcde")
        with self.assertRaisesRegex(a.Refusal,"http-body-cap"):
            a.bounded_body(Reader([b"abc",b"def"]),5,20,lambda:0)

    def test_body_length_deadline_and_encoding(self):
        for headers in ({"Content-Length":"7"},{"Content-Length":"0"},{"Content-Encoding":"gzip","Transfer-Encoding":"chunked"}):
            with self.assertRaises(a.Refusal):a.bounded_body(Reader([b"abc"],headers),5,20,lambda:0)
        r=Reader([b"abc"])
        with self.assertRaisesRegex(a.Refusal,"http-deadline"):a.bounded_body(r,5,20,lambda:30)
        self.assertEqual(r.reads,0)

    def test_json_duplicate_float_and_bool_are_distinct(self):
        self.assertEqual(a.parse_json(b'{"x":true}'),{"x":True})
        self.assertFalse(a.integer(True))
        for raw in (b'{"x":1,"x":2}',b'{"x":1.0}',b'{"x":NaN}',b'{"x":9999999999999999999999}'):
            with self.assertRaises(a.Refusal):a.parse_json(raw)

    def test_exact_published_hosts_not_wildcard(self):
        for i in (0,19,30,49,100,199):
            self.assertEqual(a.signed_log_target(signed().replace("ssa100","ssa"+str(i)))[0],
                             f"productionresultssa{i}.blob.core.windows.net")
        for i in (20,29,50,99,200,999):
            with self.assertRaises(a.Refusal):
                a.signed_log_target(signed().replace("ssa100","ssa"+str(i)))

    def test_actor_numeric_identity_before_acceptance(self):
        for key in ("actor","triggering_actor"):
            for value in (True,28989755,None):
                doc=run(12,"a"*40,a.PILOT,True);doc[key]["id"]=value
                with self.assertRaisesRegex(a.Refusal,"official-actor"):
                    a.run_identity(doc,"a"*40,a.PILOT,12,True)

    def test_invalid_full_roster_no_contact(self):
        for kind in ("lane-type","lane-duplicate","variant-type","variant-duplicate","name","token"):
            h,t,n,l,v,names,_,_=fixture();token="invented_token"
            if kind=="lane-type":l[-1]={}
            if kind=="lane-duplicate":l[-1]=l[0]
            if kind=="variant-type":v[-1]=[]
            if kind=="variant-duplicate":v[-1]=v[0]
            if kind=="name":names[-1]=(l[-1],"wrong")
            if kind=="token":token="bad\nvalue"
            def forbidden(*args):raise AssertionError("contacted")
            with self.assertRaises(a.Refusal):
                a.collect(token,h,t,n,l,v,names,get_json=forbidden,get_log=forbidden)

    def test_transport_role_before_connection(self):
        api=a.API+"/actions/jobs/12/logs"
        storage_host,storage_path=a.signed_log_target(signed())
        api_h=a.api_headers("invented_token");store_h=a.storage_headers()
        adverse=((a.API_HOST,api,api_h,200),(a.API_HOST,api,store_h,302),
                 ("evil.example",storage_path,store_h,200),
                 (storage_host,storage_path,api_h,200),
                 (storage_host,storage_path,{**store_h,"Cookie":"x"},200),
                 (storage_host,storage_path,store_h,302))
        with patch.object(a.http.client,"HTTPSConnection",side_effect=AssertionError("contacted")):
            for host,path,headers,status in adverse:
                with self.assertRaises(a.Refusal):
                    a.get_response(host,path,headers,status,a.CAP,None,10,lambda:0)

    def test_explicit_tls_and_proxy_environment_no_contact(self):
        path=a.API+"/git/commits/"+"a"*40
        with patch.object(a.http.client,"HTTPSConnection",side_effect=AssertionError("contacted")):
            with patch.object(a.os,"environ",{}):
                c=context();a.tls_admitted(c)
                with self.assertRaisesRegex(a.Refusal,"tls-context"):
                    a.get_response(a.API_HOST,path,a.api_headers("invented_token"),200,a.CAP,None,10,lambda:0)
                c.check_hostname=False
                with self.assertRaisesRegex(a.Refusal,"tls-context"):
                    a.tls_admitted(c)
            for name in ("SSLKEYLOGFILE","https_proxy","HTTPS_PROXY","NO_PROXY","ALL_PROXY","http_proxy"):
                with patch.object(a.os,"environ",{name:"invented"}),self.assertRaises(a.Refusal):
                    a.get_response(a.API_HOST,path,a.api_headers("invented_token"),200,a.CAP,None,10,lambda:0)

    def test_ambiguous_framing_refuses_before_read(self):
        for headers in ([("Content-Length","3"),("Content-Length","3")],
                        [("Content-Length","3"),("Transfer-Encoding","chunked")],
                        [("Transfer-Encoding","chunked"),("Transfer-Encoding","chunked")],
                        [("Transfer-Encoding","gzip, chunked")],
                        [("Content-Encoding","identity"),("Content-Encoding","identity"),("Content-Length","3")],[]):
            r=Reader([b"abc"],headers)
            with self.assertRaises(a.Refusal):a.bounded_body(r,5,20,lambda:0)
            self.assertEqual(r.reads,0)

    def test_deadline_before_transport_and_shared_campaign_bound(self):
        path=a.API+"/git/commits/"+"a"*40
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",side_effect=AssertionError("contacted")):
            with self.assertRaisesRegex(a.Refusal,"http-deadline"):
                a.get_response(a.API_HOST,path,a.api_headers("invented_token"),200,a.CAP,context(),10,lambda:10)
        calls=[]
        def req(host,path,headers,status,cap,ctx,deadline,clock):
            calls.append((ctx,deadline,clock))
            return a.signed_log_target(signed()) if status==302 else b"x"
        c=context();clock=lambda:5
        self.assertEqual(a.official_job_log("invented_token",12,req,context=c,deadline=18,clock=clock),b"x")
        self.assertEqual(calls,[(c,18,clock),(c,18,clock)])

    def test_marker_role_counts_bounded(self):
        variants=[f"fixed7-{i}" for i in range(7)];rows=pilot_lines(variants)
        for index,change in ((6,("mapped=1","mapped=13")),(6,("dependencies=2","dependencies=13")),
                             (13,("mapped=7","mapped=13"))):
            q=list(rows);q[index]=q[index].replace(*change)
            with self.assertRaises(a.Refusal):a.fixed7_markers(timestamped(q),variants)

    def test_official_tree_component_and_directory_bound(self):
        tree,d=tree_fixture()
        q=copy.deepcopy(d);q["tree"][1]["path"]="a/"*8+"b"
        with self.assertRaises(a.Refusal):a.official_leaf_map(q,tree)
        q=copy.deepcopy(d);q["tree"][1]["path"]="a"*97
        with self.assertRaises(a.Refusal):a.official_leaf_map(q,tree)
        q=copy.deepcopy(d);q["tree"]=[{"path":f"d{i}","mode":"040000","type":"tree","sha":"a"*40} for i in range(a.DIR_CAP)]
        with self.assertRaisesRegex(a.Refusal,"official-tree-role-cap"):a.official_leaf_map(q,tree)

    def test_exact_application_framing_and_transport_positive(self):
        class Response(Reader):
            status=200
            def close(self):self.closed=True
        class Connection:
            def __init__(self,r):
                self.r=r;self.requests=[];self.closed=False
            def request(self,method,path,headers):
                self.requests.append((method,path,headers))
            def getresponse(self):return self.r
            def close(self):self.closed=True
        c=context();path=a.API+"/git/commits/"+"a"*40
        response=Response([b"abc"],{"Content-Length":"3"});conn=Connection(response)
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",return_value=conn) as ctor:
            self.assertEqual(a.get_response(a.API_HOST,path,a.api_headers("invented_token"),200,a.CAP,c,10,lambda:0),b"abc")
            ctor.assert_called_once_with(a.API_HOST,timeout=5.0,context=c)
        self.assertEqual(conn.requests,[("GET",path,a.api_headers("invented_token"))])
        self.assertTrue(conn.closed and response.closed)
        response=Response([],{"Content-Length":"0","Location":signed()});response.status=302
        conn=Connection(response)
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",return_value=conn):
            self.assertEqual(a.get_response(a.API_HOST,a.API+"/actions/jobs/12/logs",
                             a.api_headers("invented_token"),302,a.CAP,c,10,lambda:0),
                             a.signed_log_target(signed()))
        self.assertTrue(conn.closed and response.closed)

    def test_unexpected_response_close_stops_and_nonempty_redirect_refused(self):
        class Response(Reader):
            status=302
            def close(self):self.closed=True
        class Connection:
            def __init__(self,r,fail=False):self.r=r;self.fail=fail;self.closed=False
            def request(self,*args,**kwargs):pass
            def getresponse(self):return self.r
            def close(self):
                self.closed=True
                if self.fail:raise OSError("invented closure failure")
        h=a.api_headers("invented_token");p=a.API+"/actions/jobs/12/logs";c=context()
        response=Response([b"x"],{"Content-Length":"1","Location":signed()});conn=Connection(response)
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",return_value=conn):
            with self.assertRaises(a.Refusal):a.get_response(a.API_HOST,p,h,302,a.CAP,c,10,lambda:0)
        self.assertEqual(response.reads,0)
        self.assertTrue(conn.closed)
        response=Response([],{"Content-Length":"0","Location":signed()});conn=Connection(response,True)
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",return_value=conn):
            with self.assertRaisesRegex(a.Unknown,"http-connection-retirement-unknown"):
                a.get_response(a.API_HOST,p,h,302,a.CAP,c,10,lambda:0)

    def test_malformed_header_defect_before_read_or_redirect(self):
        class Response(Reader):
            status=302
            def close(self):self.closed=True
        class Connection:
            def __init__(self,r):self.r=r;self.closed=False
            def request(self,*args,**kwargs):pass
            def getresponse(self):return self.r
            def close(self):self.closed=True
        r=Response([],{"Content-Length":"0","Location":signed()})
        r.headers.defects=[object()];conn=Connection(r)
        with patch.object(a.os,"environ",{}),patch.object(a.http.client,"HTTPSConnection",return_value=conn) as ctor:
            with patch.object(a,"signed_log_target",side_effect=AssertionError("redirect successor")):
                with self.assertRaisesRegex(a.Refusal,"http-header-defects"):
                    a.get_response(a.API_HOST,a.API+"/actions/jobs/12/logs",
                                   a.api_headers("invented_token"),302,a.CAP,context(),10,lambda:0)
            self.assertEqual(ctor.call_count,1)
        self.assertEqual(r.reads,0)
        self.assertTrue(conn.closed and r.closed)


if __name__ == "__main__":
    unittest.main()
