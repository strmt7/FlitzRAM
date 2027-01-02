"""Invented metadata controls only; no project or supplier execution."""
import copy
import unittest

import flitz_python_hosted_normalized_union as normal
import flitz_python_measured_existing as core
import flitz_ram_hosted_measured_authority as adapter


def fixture():
    body=b"x=1\n";paths=["m.py","tools/ci/test_extra.py"]+[x[0] for x in adapter.DIRECT.values()]
    inventory=[{"path":p,"class":"maintained" if p=="m.py" else "test",
                "role":"MAINTAINED" if p=="m.py" else "ENTRY","pin4":normal.pin4(body),
                "physical_lines":1} for p in sorted(paths)]
    wf=["# invented"]*674;slots=[]
    for sid,(p,n,job,line) in adapter.DIRECT.items():
        cmd="python -B "+p;wf[line-1]=("run: "+cmd if job=="summary" else cmd)
        slots.append({"slot_id":sid,"entry_path":p,"entry_pin4":normal.pin4(body),"kind":"UNITTEST_SCRIPT",
                      "source_route_id":"tools-ci","expected_registered":n,"expected_skipped":0,
                      "tests":["Example.test_"+str(i).zfill(3) for i in range(n)],"source_dependencies":["m.py"],
                      "ordinary_job":job,"ordinary_line":line,"ordinary_command":cmd,
                      "fixture_mode":"INVENTED_PRIVATE_TMP_ONLY_ORIGINAL_WHOLE_SCRIPT"})
    slots.append({"slot_id":"separate-001","entry_path":"tools/ci/test_extra.py","entry_pin4":normal.pin4(body),
                  "kind":"EXTERNAL_CONSUMER","source_route_id":"other","expected_registered":None,
                  "expected_skipped":None,"tests":[],"source_dependencies":[],"ordinary_job":None,
                  "ordinary_line":None,"ordinary_command":None,"fixture_mode":"NOT_ADMITTED"})
    slots.sort(key=lambda x:x["slot_id"]);workflow=("\n".join(wf)+"\n").encode()
    event={"repo":"FlitzRAM","repository_id":"1519938174","head":"1"*40,"tree":"2"*40,"run_id":"91","run_attempt":"1"}
    t={"schema":adapter.TEMPLATE,"repo":adapter.REPO,"head":event["head"],"tree":event["tree"],
       "native_pin4":normal.pin4(b"invented-native"),"manifest_pin4":normal.pin4(b"invented-manifest"),
       "workflow":".github/workflows/flitz-coverage.yml","workflow_pin4":normal.pin4(workflow),
       "inventory":inventory,"slots":slots,"neutral_fixture_pin4":normal.pin4(normal.wire(adapter.neutral_fixture(normal))),
       "source_scope":"CURRENT_COMPLETE_TRACKED_PYTHON_WITH_EXPLICIT_SEPARATE_SLOTS"}
    auth={"schema":adapter.STATIC_AUTH,"repo":"FlitzRAM","head":event["head"],"tree":event["tree"],
          "scope":"CURRENT_TRACKED_PYTHON","authority_kind":"EXACT_REVIEWED_CURRENT_ROLE_MANIFEST",
          "native_pin4":t["native_pin4"],"tool":adapter.expected_tool(normal),"roles":[{k:v[k] for k in ("path","class","pin4","physical_lines")} for v in inventory],"metadata_only":[]}
    b={"schema":adapter.STATIC_REPORT,"repo":"FlitzRAM","head":event["head"],"tree":event["tree"],
       "scope":"CURRENT_TRACKED_PYTHON","authority_sha256":normal.digest(normal.wire(auth)),"native_pin4":t["native_pin4"],"tool":adapter.expected_tool(normal),
       "files":[{**x,"statements":[1],"possible_branch_arcs":[],"reporter_no_branch":[],"reporter_exempt_at_empty_data":[],
                 "state":"MAPPED_STATIC","observed_statement_hits":[],"observed_branch_arcs":[],"trace_measured":False} for x in auth["roles"]],
       "metadata_only":[],"complete_classified_tracked_python_inventory":True,"complete_maintained_test_python_static_mapping":True,
       "complete_all_tracked_python_static_mapping":True,"tracked_python_roles":len(inventory),"mapped_maintained_test_roles":len(inventory),
       "metadata_only_nonmaintained_roles":0,"neutral_only_controls":0,"source_execution":False,"source_import":False,"test_execution":False,
       "profile":False,"provider":False,"native_scope":False,"whole_project_coverage":False,
       "totals":{c:{"roles":n,"mapped_roles":n,"no_executable_roles":0,"statements":n,"possible_branch_arcs":0,
                     "reporter_exempt_at_empty_data":0,"observed_statement_hits":0,"observed_branch_arcs":0} for c,n in (("maintained",1),("test",4))}}
    lcov=b"invented-static-lcov-data-not-provider"
    qual={"bundle_sha256":adapter.BUNDLE_SHA,"gh_sha256":adapter.STOCK["/usr/bin/gh"]["sha256"],"provenance_sha256":adapter.PROVENANCE_SHA,
          "publisher_commit":adapter.PUBLISHER,"verified_attestation":True,"wheel_sha256":normal.WHEEL_PIN4[1]}
    sr={"schema":adapter.STATIC_RECEIPT,"identity":event,"image":adapter.IMAGE,"tool":adapter.expected_tool(normal),
        "qualification":qual,"producer_stock":adapter.STOCK,"manifest_pin4":t["manifest_pin4"],"native_pin4":t["native_pin4"],
        "neutral_pin4":normal.pin4(b"invented-static-neutral"),"neutral_controls":22,"environment_controls":6,"bounds_controls":10,
        "totals":b["totals"],"complete_maintained_test_mapping":True,"scope":"STATIC_NO_TARGET_EXECUTION",
        "source_execution":False,"test_execution":False,"accepted_profiles":0,"provider":False,"whole_project_coverage":False}
    actor=normal.pin4(b"invented-runtime-neutral-actor");neutral=adapter.neutral_expected(normal,event,actor)
    rr={"schema":adapter.RUNTIME,"event":event,"image":adapter.IMAGE,"python":adapter.PYTHON,"stock":adapter.STOCK,
        "wheel_pin4":normal.WHEEL_PIN4,"supplier_qualification":qual,"neutral_actor_pin4":actor,
        "neutral_fixture_pin4":t["neutral_fixture_pin4"],"neutral_natural_rc":0,"neutral_group_closed":True,
        "source_closed":True,"profile":False,"provider":False}
    return {"template":t,"workflow":workflow,"event":event,"auth":auth,"base":b,"lcov":lcov,
            "static_receipt":sr,"runtime":rr,"neutral":neutral,"actor":actor}


def fixture36():
    d=fixture()
    d["runtime"].update(schema=adapter.RUNTIME36,image=adapter.IMAGE36,stock=copy.deepcopy(adapter.STOCK36),
                        supplier_identity_mode=adapter.SUPPLIER36,
                        tls36={"schema":adapter.TLS36,"ca_bytes":adapter.CA36[0],"ca_sha256":adapter.CA36[1],
                               "resolver_kind":"stub","service_uid":989,"service_gid":989,
                               "resolver_uid":989,"resolver_gid":989,"resolver_mode":0o644,
                               "resolver_nlink":1,"resolver_bytes":31,
                               "held_root_roles":13,"closed_root_roles":13,"before_after_rejoin":True,
                               "proxy_used":False,"gh_contact":False})
    return d


def run(d):
    t=d["template"];auth=d["auth"];b=d["base"];sr=d["static_receipt"];rr=d["runtime"];n=d["neutral"]
    tb,ab,bb,nb=map(normal.wire,(t,auth,b,n));sr.update(authority_pin4=normal.pin4(ab),baseline_pin4=normal.pin4(bb),lcov_pin4=normal.pin4(d["lcov"]))
    sb=normal.wire(sr);rr.update(static_receipt_pin4=normal.pin4(sb),neutral_observation_pin4=normal.pin4(nb));rb=normal.wire(rr)
    return adapter.admit(normal,tb,normal.pin4(tb),d["workflow"],d["event"],sb,ab,bb,d["lcov"],normal.pin4(sb),rb,normal.pin4(rb),nb,d["actor"])


class AuthorityControls(unittest.TestCase):
    def test_exact_three_whole_routes_and_separate_entry(self):
        d=fixture();v=run(d);p=v["plan"]
        self.assertEqual(len(p["inventory"]),5);self.assertEqual(len(p["slots"]),4)
        self.assertEqual(sum(s["expected_registered"] or 0 for s in p["slots"]),93)
        self.assertEqual(p["identity"]["python"],adapter.PYTHON)
        for sid in adapter.DIRECT:
            raw=v["contracts"][sid]
            c=core.direct_contract(normal,p,v["reviewed"],raw,normal.pin4(raw))
            self.assertEqual(c["source_contract_pin4"],normal.pin4(v["source_contracts"][sid]))
        self.assertEqual(p["slots"][-1]["kind"],"EXTERNAL_CONSUMER")
        normalized={"schema":normal.BASELINE,"identity":p["identity"],"plan_sha256":normal.digest(normal.wire(p)),
                    "files":[dict(x,statements=[1],branch_arcs=[],no_branch=[]) for x in p["inventory"]]}
        self.assertTrue(core.static_parity(normal,p,v["reviewed"],normalized,v["static_baseline_raw"],v["static_baseline_pin4"]))

    def test_whole_method_omission_refused(self):
        d=fixture();d["template"]["slots"][0]["tests"].pop()
        with self.assertRaises(ValueError):run(d)

    def test_ordinary_command_or_line_drift_refused(self):
        for key,value in (("ordinary_command","python -B other.py"),("ordinary_line",30)):
            d=fixture();d["template"]["slots"][0][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_missing_separate_entry_refused(self):
        d=fixture();d["template"]["slots"].pop()
        with self.assertRaises(ValueError):run(d)

    def test_static_source_authority_omission_refused(self):
        d=fixture();d["auth"]["roles"].pop()
        with self.assertRaises(ValueError):run(d)

    def test_wrong_event_or_stock_refused(self):
        for action in ("event","stock"):
            d=fixture()
            if action=="event":d["static_receipt"]["identity"]=dict(d["event"],head="3"*40)
            else:d["static_receipt"]["producer_stock"]=copy.deepcopy(adapter.STOCK);d["static_receipt"]["producer_stock"]["/usr/bin/python3.14"]["bytes"]+=1
            with self.assertRaises(ValueError):run(d)

    def test_runtime_same_event_and_wheel_required(self):
        for key,value in (("python","cpython-3.15.3"),("image","20261214.36.1"),("wheel_pin4",normal.pin4(b"alternate"))):
            d=fixture();d["runtime"][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_runtime_group_close_and_no_fake_profile_required(self):
        for key,value in (("neutral_group_closed",False),("neutral_natural_rc",1),("profile",True)):
            d=fixture();d["runtime"][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_neutral_true_branch_and_sticky_guard_required(self):
        for action in ("arc","denied","missing"):
            d=fixture()
            if action=="arc":d["neutral"]["sample_observed_arcs"]=[[2,4]]
            elif action=="denied":d["neutral"]["trace_guard"]["denied"]=1
            else:d["neutral"]["sample_missing"]=[]
            with self.assertRaises(ValueError):run(d)

    def test_static_metadata_only_and_wheel_proof_refused(self):
        for action in ("extra","supplier"):
            d=fixture()
            if action=="extra":d["auth"]["metadata_only"]=[{"path":"other.py"}]
            else:d["static_receipt"]["qualification"]=dict(d["static_receipt"]["qualification"],verified_attestation=False)
            with self.assertRaises(ValueError):run(d)

    def test_neutral_memory_owner_pair_and_retirement_required(self):
        for key,value in (("opens",1),("handles",True),("retired",1),("active",True),
                          ("pending",True),("disk_profile",True),("denied",1)):
            d=fixture();d["neutral"]["memory_guard"][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_exact_profile36_same_event_supplier_bytes_only(self):
        d=fixture36()
        v=run(d);self.assertEqual(v["plan"]["identity"]["python"],adapter.PYTHON)
        self.assertEqual(v["plan"]["identity"]["runner_image"],adapter.IMAGE36)

    def test_profile36_alternate_runtime_stock_refused(self):
        for key,value in (("image",adapter.IMAGE),("schema",adapter.RUNTIME),
                          ("supplier_identity_mode","ATTESTATION_REEXECUTED"),
                          ("stock",adapter.STOCK),("wheel_pin4",normal.pin4(b"alternate"))):
            d=fixture36();d["runtime"][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_profile36_exact_supplier_receipt_refused(self):
        for key,value in (("bundle_sha256","a"*64),("provenance_sha256","b"*64),
                          ("gh_sha256","c"*64),("verified_attestation",False)):
            d=fixture36()
            # Even coordinated falsification of both supplied metadata objects is refused.
            d["static_receipt"]["qualification"]=dict(d["static_receipt"]["qualification"],**{key:value})
            d["runtime"]["supplier_qualification"]=dict(d["static_receipt"]["qualification"])
            with self.assertRaises(ValueError):run(d)

    def test_profile36_tls_exact_shape_and_retirement_refused(self):
        for key,value in (("schema","foreign"),("schema","flitz-hosted-CP3144-measured-profile36-TLS-wheel-bytes-v1"),
                          ("ca_bytes",True),("ca_bytes",1),("ca_sha256","a"*64),
                          ("resolver_kind","foreign"),("resolver_kind","uplink"),
                          ("service_uid",True),("service_gid",0),
                          ("resolver_uid",0),("resolver_gid",0),("resolver_uid",True),
                          ("resolver_mode",0o664),("resolver_mode",True),("resolver_nlink",2),
                          ("resolver_nlink",True),("resolver_bytes",0),("resolver_bytes",65537),
                          ("resolver_bytes",True),("held_root_roles",12),
                          ("closed_root_roles",True),("closed_root_roles",12),
                          ("before_after_rejoin",False),("proxy_used",True),("gh_contact",True)):
            d=fixture36();d["runtime"]["tls36"][key]=value
            with self.assertRaises(ValueError):run(d)
        for action in ("extra","missing"):
            d=fixture36()
            if action=="extra":d["runtime"]["tls36"]["unapproved"]="no"
            else:d["runtime"]["tls36"].pop("gh_contact")
            with self.assertRaises(ValueError):run(d)

    def test_profile36_cannot_reuse_other_event_neutral_or_source(self):
        for key,value in (("event",dict(fixture36()["event"],run_id="92")),
                          ("neutral_group_closed",False),("source_closed",False),
                          ("profile",True),("neutral_natural_rc",1)):
            d=fixture36();d["runtime"][key]=value
            with self.assertRaises(ValueError):run(d)

    def test_profile36_exact_image_propagates_through_plan_and_union(self):
        def invented_union_inputs(d):
            v=run(d);p=v["plan"];review=v["reviewed"]
            base={"schema":normal.BASELINE,"identity":p["identity"],"plan_sha256":normal.digest(normal.wire(p)),
                  "files":[dict(x,statements=[1],branch_arcs=[],no_branch=[]) for x in p["inventory"]]}
            self.assertTrue(core.static_parity(normal,p,review,base,v["static_baseline_raw"],v["static_baseline_pin4"]))
            slots=normal.validate_plan(p,review);sid=sorted(adapter.DIRECT)[0];slot=slots[sid]
            rows=[]
            for x in base["files"]:
                hit=x["path"]=="m.py";arcs=[[-1,1],[1,-1]] if hit else []
                rows.append({"path":x["path"],"class":x["class"],"sha256":x["pin4"][1],"statements":[1],
                             "excluded":[],"trace":[1] if hit else [],"statement_trace":[1] if hit else [],
                             "hit":[1] if hit else [],"missing":[] if hit else [1],"raw_arcs":arcs,"normalized_arcs":arcs,
                             "explicit_zero_hit":not hit,"trace_measured":hit,"branch_reporter_no_branch":[],
                             "branch_executed_arcs":[],"branch_missing_arcs":[],"branch_exempt_arcs":[],"branch_stats":[]})
            obs=normal.wire({"schema":normal.OBSERVATION,"identity":p["identity"],"plan_sha256":normal.digest(normal.wire(p)),
                             "baseline_sha256":normal.digest(normal.wire(base)),"slot_id":sid,"files":rows})
            counts=dict.fromkeys(normal.COUNTS,0);counts.update(registered=slot["expected_registered"],
                          started=slot["expected_registered"],passed=slot["expected_registered"])
            proof=normal.wire({"schema":normal.PROOF,"identity":p["identity"],"slot_id":sid,"entry_path":slot["entry_path"],
                               "entry_contract_pin4":slot["entry_contract_pin4"],"fixture_contract_pin4":slot["fixture_contract_pin4"],
                               "natural_rc":0,"group_closed":True,"source_closed":True,"fixture_closed":True,"complete_entry":True,
                               "counts":counts,"marker":None,"observation_pin4":normal.pin4(obs),"provider":False})
            records={sid:normal.compact_profile(p,base,review,obs,proof,normal.pin4(proof))}
            for other in set(slots)-{sid}:
                if other in adapter.DIRECT:
                    records[other]=normal.nonprofile_record(p,base,review,other,"UNAVAILABLE","NOT_RUN",None)
                else:
                    records[other]=normal.nonprofile_record(p,base,review,other,"UNTRACED_SEPARATE_OWNER_NOT_RUN","SEPARATE_OWNER_NOT_RUN",None)
            report=normal.merge_profiles(p,base,review,records,{k:normal.pin4(raw) for k,raw in records.items()})
            return v,p,review,base,sid,records,obs,proof,report
        a=invented_union_inputs(fixture());b=invented_union_inputs(fixture36())
        for data,image in ((a,adapter.IMAGE),(b,adapter.IMAGE36)):
            v,p,review,base,sid,records,obs,proof,report=data
            for value in (p,review,base,report,normal.parse(records[sid],normal.MAX_RECORD_BYTES)):
                self.assertEqual(value["identity"]["runner_image"],image)
            for raw in (v["contracts"][sid],v["source_contracts"][sid],v["fixtures"][sid]):
                self.assertEqual(normal.parse(raw,normal.MAX_RECORD_BYTES)["identity"]["runner_image"],image)
            self.assertEqual(report["accepted_profiles"],1)
            self.assertFalse(report["provider"])
        v,p,review,base,sid,records,obs,proof,report=b
        # The invented set is fully valid when each record has its own image.
        # A foreign receipt, baseline, direct contract or compact shard cannot cross.
        other=a[0]["contracts"][sid]
        with self.assertRaises(ValueError):core.direct_contract(normal,p,review,other,normal.pin4(other))
        with self.assertRaises(ValueError):normal.validate_baseline(p,a[3],review)
        with self.assertRaises(ValueError):normal.compact_profile(p,base,review,a[6],a[7],normal.pin4(a[7]))
        mixed=dict(records);mixed[sid]=a[5][sid]
        with self.assertRaises(ValueError):normal.merge_profiles(p,base,review,mixed,{k:normal.pin4(raw) for k,raw in mixed.items()})


def upload_fixture():
    # Entire invented 98/69 roster and typed same-event normalized records.
    # No test, external file, wheel, SQLite, provider or supplier executes.
    import flitz_python_static_coverage as prod
    d=fixture();t=d["template"];auth=d["auth"];b=d["base"]
    body=b"x=1\n";pin=normal.pin4(body)
    for i in range(97):
        t["inventory"].append({"path":"invented/maintained_"+str(i).zfill(3)+".py","class":"maintained","role":"MAINTAINED","pin4":pin,"physical_lines":1})
    for i in range(65):
        p="invented/test_"+str(i).zfill(3)+".py"
        t["inventory"].append({"path":p,"class":"test","role":"ENTRY","pin4":pin,"physical_lines":1})
        t["slots"].append({"slot_id":"separate-invented-"+str(i).zfill(3),"entry_path":p,"entry_pin4":pin,
                           "kind":"EXTERNAL_CONSUMER","source_route_id":"other","expected_registered":None,
                           "expected_skipped":None,"tests":[],"source_dependencies":[],"ordinary_job":None,
                           "ordinary_line":None,"ordinary_command":None,"fixture_mode":"NOT_ADMITTED"})
    t["inventory"].sort(key=lambda r:r["path"]);t["slots"].sort(key=lambda r:r["slot_id"])
    auth["roles"]=[{k:v[k] for k in ("path","class","pin4","physical_lines")} for v in t["inventory"]]
    b["authority_sha256"]=normal.digest(normal.wire(auth))
    b["files"]=[{**x,"statements":[1],"possible_branch_arcs":[[1,-1],[1,1]] if x["path"]=="m.py" else [],
                 "reporter_no_branch":[],"reporter_exempt_at_empty_data":[],"state":"MAPPED_STATIC",
                 "observed_statement_hits":[],"observed_branch_arcs":[],"trace_measured":False} for x in auth["roles"]]
    b["tracked_python_roles"]=b["mapped_maintained_test_roles"]=167
    b["totals"]={c:{"roles":n,"mapped_roles":n,"no_executable_roles":0,"statements":n,
                     "possible_branch_arcs":2 if c=="maintained" else 0,"reporter_exempt_at_empty_data":0,
                     "observed_statement_hits":0,"observed_branch_arcs":0} for c,n in (("maintained",98),("test",69))}
    d["static_receipt"]["totals"]=b["totals"]
    d["lcov"]=prod.render(auth,b)
    v=run(d);p=v["plan"];review=v["reviewed"]
    base={"schema":normal.BASELINE,"identity":p["identity"],"plan_sha256":normal.digest(normal.wire(p)),
          "files":[{**x,"statements":s["statements"],"branch_arcs":s["possible_branch_arcs"],"no_branch":s["reporter_no_branch"]}
                   for x,s in zip(p["inventory"],b["files"],strict=True)]}
    slots,lc,bc=normal.validate_baseline(p,base,review)
    mi=next(i for i,x in enumerate(base["files"]) if x["path"]=="m.py")
    lo=sum(len(x["statements"]) for x in base["files"][:mi]);bo=sum(len(x["branch_arcs"]) for x in base["files"][:mi])
    records={};parents={};processes={};actor_names=("flitz_python_coverage_projection.py","flitz_python_hosted_normalized_union.py",
         "flitz_python_measured_existing.py","flitz_python_static_analyzer.py","flitz_python_unittest_ledger.py",
         "flitz_ram_hosted_measured_authority.py","flitz_ram_hosted_measured_child_entry.py","flitz_ram_hosted_measured_runtime.py")
    actors={k:normal.pin4(("invented "+k).encode("ascii")) for k in actor_names}
    actors["flitz_ram_hosted_measured_runtime.py"]=d["actor"]
    parent_pin=normal.pin4(b"invented parent");review_pin=normal.pin4(b"invented review")
    def process(slot, result, snap=None):
        # Independent invented marker reconstruction; do not call the
        # admission function under test to mint the expected capture.
        effects=18 if slot=="neutral" else 0;links=2 if slot=="ordinary-coverage-validator" else 0
        marker=(f"FLITZ_HOSTED_MEASURED_CHILD_COMPLETE bytes={result[0]} sha256={result[1]} memory=RETIRED trace=CLOSED no_sqlite_file=YES effects_controls={effects} fixture_controls=35 fixture_links={links}\n").encode("ascii")
        if slot=="ordinary-coverage-producer":
            prefix=b"".join(b"COVERAGE_GRAPH_DIAGNOSTIC "+normal.wire({"artifact_count":1,"source_roles":["excluded.cpp"],
                 "status":label,"target_sha256":normal.digest(b"excluded")}) for label in
                 ("nondefault-registered-target","default-artifact-missing","nondefault-artifact-present"))
            marker=prefix+marker
        c={"memAvailableKiB":6*1024*1024,"freeDiskBytes":2*1024*1024*1024,"load1":0.0}
        x={"natural_rc":0,"group_closed":True,"captures_closed":True,"source_closed":True,"fixture_closed":True,
           "argv_pin4":normal.pin4(b"invented argv"),"argv_shape":list(adapter.MEASURED_ARGV_SHAPE),
           "capture_pins":[normal.pin4(marker),normal.pin4(b"")],"capacity_before":dict(c),"capacity_after":dict(c),
           "elapsed_seconds":0.1,"no_sqlite_file":True,"diagnostic_count":13 if slot=="neutral" else 524 if slot=="ordinary-coverage-validator" else 19,
           "diagnostic_last_stage":"RESULT_PUBLISHED","diagnostic_pipe_closed":True,"diagnostic_only":True,
           "result_pin4":result,"effect_controls":18 if slot=="neutral" else 0,"fixture_link_controls":35,
           "private_fixture_links":2 if slot=="ordinary-coverage-validator" else 0}
        if snap is not None:x["validator_parent_full_source_snapshot_pin4"]=snap
        return x
    for ordinal,(sid,slot) in enumerate(sorted(slots.items())):
        if sid not in adapter.DIRECT:
            records[sid]=normal.nonprofile_record(p,base,review,sid,"UNTRACED_SEPARATE_OWNER_NOT_RUN","SEPARATE_OWNER_NOT_RUN",None);continue
        n=slot["expected_registered"];counts=dict.fromkeys(normal.COUNTS,0);counts.update(registered=n,started=n,passed=n)
        obs=normal.pin4(("invented observation "+sid).encode("ascii"))
        proof={"schema":normal.PROOF,"identity":p["identity"],"slot_id":sid,"entry_path":slot["entry_path"],
               "entry_contract_pin4":slot["entry_contract_pin4"],"fixture_contract_pin4":slot["fixture_contract_pin4"],
               "natural_rc":0,"group_closed":True,"source_closed":True,"fixture_closed":True,"complete_entry":True,
               "counts":counts,"marker":None,"observation_pin4":obs,"provider":False}
        rec=normal.header(p,base,sid,"PROFILE")
        rec.update(proof=proof,proof_pin4=normal.pin4(normal.wire(proof)),statement_hits=normal.bitmap({lo},lc),
                   branch_observed=normal.bitmap({bo+(ordinal%2)},bc),trace_measured=normal.bitmap({mi},len(base["files"])))
        records[sid]=normal.wire(rec)
        source_slot=next(row for row in t["slots"] if row["slot_id"]==sid)
        cases=[{"entry_path":source_slot["entry_path"],"id_sha256":q,"started":True,"state":"PASS","detail_sha256":None}
               for q in sorted(normal.digest(("__main__."+m).encode("ascii")) for m in source_slot["tests"])]
        parents[sid]={"case_ledger_sha256":normal.digest(normal.wire(cases)),
                      "normalized_observation_pin4":obs,"parent_proof_pin4":rec["proof_pin4"]}
        snap=normal.pin4(b"invented full snapshot") if sid=="ordinary-coverage-validator" else None
        if snap:
            parents[sid].update(validator_child_source_mark_snapshot_pin4=snap,validator_parent_full_source_snapshot_pin4=snap)
        processes[sid]=process(sid,normal.pin4(("invented closed result "+sid).encode("ascii")),snap)
    record_pins={k:normal.pin4(raw) for k,raw in records.items()}
    report=normal.merge_profiles(p,base,review,records,record_pins)
    obs={x["path"]:{"hit":x["hit"],"arcs":x["branch_observed"]} for x in report["files"] if x["class"]=="maintained"}
    mlcov=prod.canonical_lcov([x for x in b["files"] if x["class"]=="maintained"],obs)
    static_data={"authority.json":normal.wire(auth),"baseline.json":normal.wire(b),"coverage.lcov":d["lcov"],
                 "coverage.receipt.json":normal.wire(d["static_receipt"])}
    measured={"coverage.lcov":mlcov,"normalized.baseline.json":normal.wire(base),"normalized.report.json":normal.wire(report),
              "compact.records.json":normal.wire({k:normal.parse(raw,normal.MAX_RECORD_BYTES) for k,raw in records.items()}),
              "runtime.json":normal.wire(d["runtime"]),"neutral.json":normal.wire(d["neutral"]),"template.json":normal.wire(t),
              "plan.json":normal.wire(p),"reviewed.json":normal.wire(review)}
    parent="3"*40
    receipt={"schema":adapter.MEASURED_RECEIPT,"event":d["event"],"parent":parent,"manifest_pin4":t["manifest_pin4"],
             "native_pin4":t["native_pin4"],"route_review_pin4":review_pin,"actor_pins":actors,"parent_source_pin4":parent_pin,
             "static_receipt_pin4":normal.pin4(static_data["coverage.receipt.json"]),"static_baseline_pin4":normal.pin4(static_data["baseline.json"]),
             "runtime_qualification_pin4":normal.pin4(measured["runtime.json"]),"neutral_process":process("neutral",normal.pin4(measured["neutral.json"])),
             "route_processes":processes,"parent_proofs":parents,"record_pins":record_pins,"artifact_pins":{n:normal.pin4(raw) for n,raw in measured.items()},
             "maintained_totals":report["totals_by_source_class"]["maintained"],"test_totals":report["totals_by_source_class"]["test"],
             "complete_slot_roster":69,"accepted_profiles":3,"runtime_image":adapter.IMAGE,"whole_project_coverage":False,
             "disk_profile":False,"provider":False,**adapter.MEASURED_CONTROLS}
    measured["measured.receipt.json"]=normal.wire(receipt)
    return (normal,prod,normal.wire(t),d["workflow"],d["event"],parent,auth,t["manifest_pin4"],actors,parent_pin,review_pin,static_data,measured)


class ProviderAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.args=upload_fixture()

    def update_receipt(self,change):
        measured=self.args[-1];r=adapter.parse_measured_receipt(normal,measured["measured.receipt.json"])
        change(r);measured["measured.receipt.json"]=normal.wire(r)

    def update_member(self,name,change):
        measured=self.args[-1];r=normal.parse(measured[name],normal.MAX_DOCUMENT_BYTES)
        change(r);measured[name]=normal.wire(r)
        self.update_receipt(lambda x:x["artifact_pins"].update({name:normal.pin4(measured[name])}))

    def test_complete_invented_union_provider_admission(self):
        lcov,r=adapter.measured_provider_data(*self.args)
        self.assertEqual(lcov,self.args[-1]["coverage.lcov"])
        self.assertEqual(r["maintained_totals"]["files"],98)
        self.assertEqual(r["maintained_totals"]["zero_file_hits"],94)
        self.assertEqual(r["maintained_totals"]["hit"],1)
        self.assertEqual(r["tests_passed"],93)
        self.assertTrue(r["same_static_geometry"])
        self.assertFalse(r["provider"])

    def test_unknown_natural_refused(self):
        self.update_receipt(lambda r:r["route_processes"]["ordinary-coverage-validator"].update(natural_rc=79))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_boolean_counts_refused(self):
        self.update_receipt(lambda r:r["route_processes"]["ordinary-coverage-summary"].update(private_fixture_links=False))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_validator_snapshot_mismatch_refused(self):
        self.update_receipt(lambda r:r["parent_proofs"]["ordinary-coverage-validator"].update(validator_child_source_mark_snapshot_pin4=normal.pin4(b"foreign")))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_wrong_runtime_identity_refused(self):
        self.update_receipt(lambda r:r.update(runtime_image=adapter.IMAGE36))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_extra_or_missing_member_refused(self):
        self.args[-1]["opaque.profile"]=b"not a profile"
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_repaired_report_geometry_refused(self):
        self.update_member("normalized.report.json",lambda r:r["files"][0]["statements"].clear())
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_repaired_static_lcov_not_authorized(self):
        self.args[-2]["coverage.lcov"]=b"fake"
        self.update_receipt(lambda r:r.update(static_receipt_pin4=normal.pin4(self.args[-2]["coverage.receipt.json"])))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_repaired_measured_lcov_not_authorized(self):
        self.args[-1]["coverage.lcov"]=b"fake"
        self.update_receipt(lambda r:r["artifact_pins"].update({"coverage.lcov":normal.pin4(b"fake")}))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_missing_slot_refused_even_repaired_receipt(self):
        self.update_member("compact.records.json",lambda r:r.pop("separate-001"))
        self.update_receipt(lambda r:r["record_pins"].pop("separate-001"))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_missing_zero_denominator_role_refused(self):
        self.update_member("normalized.baseline.json",lambda r:r["files"].pop())
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_arbitrary_positive_stdout_pin_refused(self):
        def change(r):
            r["route_processes"]["ordinary-coverage-producer"]["capture_pins"][0]=normal.pin4(b"arbitrary positive stdout")
        self.update_receipt(change)
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_wrong_case_ledger_digest_refused(self):
        self.update_receipt(lambda r:r["parent_proofs"]["ordinary-coverage-validator"].update(case_ledger_sha256=normal.digest(b"foreign cases")))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_actor_roster_substitution_refused(self):
        actors=self.args[8];wrong=actors.pop("flitz_python_unittest_ledger.py");actors["foreign.py"]=wrong
        self.update_receipt(lambda r:r.update(actor_pins=actors))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def test_empty_actor_pin_refused(self):
        actors=self.args[8];actors["flitz_python_unittest_ledger.py"]=normal.pin4(b"")
        self.update_receipt(lambda r:r.update(actor_pins=actors))
        with self.assertRaises(ValueError):adapter.measured_provider_data(*self.args)

    def receipt(self):
        return adapter.parse_measured_receipt(normal,self.args[-1]["measured.receipt.json"])

    def test_measured_receipt_float_roster_round_trip(self):
        raw=self.args[-1]["measured.receipt.json"];r=self.receipt()
        owners=[r["neutral_process"],*r["route_processes"].values()]
        self.assertEqual(len(owners),4)
        for p in owners:
            self.assertIs(type(p["elapsed_seconds"]),float)
            self.assertIs(type(p["capacity_before"]["load1"]),float)
            self.assertIs(type(p["capacity_after"]["load1"]),float)
            p["elapsed_seconds"]=600.0;p["capacity_before"]["load1"]=2.0;p["capacity_after"]["load1"]=0.0
        self.assertEqual(normal.wire(self.receipt()),raw)
        amended=normal.wire(r)
        self.assertEqual(normal.wire(adapter.parse_measured_receipt(normal,amended)),amended)

    def test_measured_receipt_float_outside_exact_path_refused(self):
        for amend in (lambda r:r.update(extra=1.0),
                      lambda r:r["event"].update(run_id=1.0),
                      lambda r:r["actor_pins"]["flitz_python_unittest_ledger.py"].__setitem__(0,1.0),
                      lambda r:r["neutral_process"]["capacity_before"].update(extra=1.0),
                      lambda r:r["route_processes"]["ordinary-coverage-validator"].update(extra={"load1":1.0})):
            r=self.receipt();amend(r)
            with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,normal.wire(r))

    def test_measured_receipt_float_wrong_type_refused(self):
        for value in (True,1,None,"0.0"):
            for field in ("elapsed_seconds","load1"):
                r=self.receipt();p=r["neutral_process"]
                if field=="elapsed_seconds":p[field]=value
                else:p["capacity_after"][field]=value
                with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,normal.wire(r))

    def test_measured_receipt_float_bounds_nonfinite_and_noncanonical_refused(self):
        raw=self.args[-1]["measured.receipt.json"]
        for old,new in ((b'"elapsed_seconds":0.1',b'"elapsed_seconds":600.1'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":-0.1'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":-0.0'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":1e309'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":NaN'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":1e-1'),
                        (b'"elapsed_seconds":0.1',b'"elapsed_seconds":0.1'+b'0'*64),
                        (b'"load1":0.0',b'"load1":2.1')):
            self.assertIn(old,raw);bad=raw.replace(old,new,1)
            with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,bad)
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,raw+b" ")

    def test_measured_receipt_missing_location_or_route_refused(self):
        for amend in (lambda r:r["neutral_process"].pop("elapsed_seconds"),
                      lambda r:r["route_processes"]["ordinary-coverage-summary"]["capacity_after"].pop("load1"),
                      lambda r:r["route_processes"].pop("ordinary-coverage-producer"),
                      lambda r:r["route_processes"].update(foreign=r["neutral_process"])):
            r=self.receipt();amend(r)
            with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,normal.wire(r))

    def test_measured_receipt_duplicate_size_and_shape_bounds_refused(self):
        raw=self.args[-1]["measured.receipt.json"]
        old=b'"elapsed_seconds":0.1';self.assertIn(old,raw)
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,raw.replace(old,old+b","+old,1))
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,b"x"*(adapter.MEASURED_RECEIPT_MAX_BYTES+1))
        r=self.receipt();r["foreign"]=[0]*65537
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,normal.wire(r))
        r=self.receipt();nested=0
        for _ in range(34):nested=[nested]
        r["foreign"]=nested
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,normal.wire(r))

    def test_measured_receipt_does_not_change_normalized_wire(self):
        raw=self.args[-1]["measured.receipt.json"]
        with self.assertRaises(ValueError):normal.parse(raw,normal.MAX_DOCUMENT_BYTES)
        baseline=self.args[-1]["normalized.baseline.json"]
        self.assertEqual(normal.wire(normal.parse(baseline,normal.MAX_DOCUMENT_BYTES)),baseline)
        with self.assertRaises(ValueError):adapter.parse_measured_receipt(normal,baseline)


    def provider_fixture(self):
        lcov,r=adapter.measured_provider_data(*self.args)
        test_pin=normal.pin4(b"invented verifier tests")
        # Independent invented counts match the exact prospective owner.
        r.update(verifier_test_pin4=test_pin,invented_controls=32,owner_metadata_controls=26,
                 diagnostic_metadata_controls=8,provider_intake_controls=7)
        return (*self.args[:11],test_pin,self.args[-2],
                {"coverage.lcov":lcov,"provider-admission.json":normal.wire(r)})

    def amend_admission(self,args,change):
        d=args[-1]
        r=normal.parse(d["provider-admission.json"],normal.MAX_DOCUMENT_BYTES)
        change(r);d["provider-admission.json"]=normal.wire(r)

    def test_provider_exact_same_event_complete_geometry(self):
        a=self.provider_fixture();lcov,r=adapter.provider_upload_data(*a)
        self.assertEqual(lcov,a[-1]["coverage.lcov"])
        self.assertEqual(r["maintained_totals"]["files"],98)
        self.assertEqual(r["maintained_totals"]["hit"],1)
        self.assertEqual(r["maintained_totals"]["branches_observed_arcs"],2)
        self.assertEqual(r["test_totals"]["files"],69)
        self.assertFalse(r["provider"])

    def test_provider_event_parent_and_immutable_source_refused(self):
        for amend in (lambda r:r["event"].update(run_id="998"),
                      lambda r:r.update(parent="4"*40),
                      lambda r:r.update(native_pin4=normal.pin4(b"alien native")),
                      lambda r:r.update(verifier_parent_pin4=normal.pin4(b"alien parent")),
                      lambda r:r.update(verifier_test_pin4=normal.pin4(b"alien tests")),
                      lambda r:r.update(route_review_pin4=normal.pin4(b"alien review")),
                      lambda r:r.update(manifest_pin4=normal.pin4(b"alien manifest"))):
            a=self.provider_fixture();self.amend_admission(a,amend)
            with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_authority_receipt_and_source_states_refused(self):
        for amend in (lambda r:r.update(runtime_image="foreign"),
                      lambda r:r.update(runtime_qualification_pin4=normal.pin4(b"")),
                      lambda r:r.update(measured_receipt_pin4=normal.pin4(b"")),
                      lambda r:r.update(source_closed=False),
                      lambda r:r.update(normalized_union_revalidated=False),
                      lambda r:r.update(provider=True),
                      lambda r:r.update(test_rerun=True),
                      lambda r:r.update(invented_controls=31),
                      lambda r:r.update(provider_intake_controls=True),
                      lambda r:r.update(unreviewed=True)):
            a=self.provider_fixture();self.amend_admission(a,amend)
            with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_missing_or_duplicate_zero_geometry_refused(self):
        for mode in ("missing","duplicate"):
            a=self.provider_fixture();d=a[-1]
            first,rest=d["coverage.lcov"].split(b"end_of_record\n",1)
            raw=rest if mode=="missing" else first+b"end_of_record\n"+d["coverage.lcov"]
            d["coverage.lcov"]=raw
            self.amend_admission(a,lambda r:r.update(lcov_pin4=normal.pin4(raw)))
            with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_changed_da_identity_refused_even_repaired_pin(self):
        a=self.provider_fixture();d=a[-1]
        raw=d["coverage.lcov"].replace(b"DA:1,0\n",b"DA:2,0\n",1)
        self.assertNotEqual(raw,d["coverage.lcov"]);d["coverage.lcov"]=raw
        self.amend_admission(a,lambda r:r.update(lcov_pin4=normal.pin4(raw)))
        with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_changed_arc_ordinal_refused_even_repaired_pin(self):
        a=self.provider_fixture();d=a[-1]
        raw=d["coverage.lcov"].replace(b"BRDA:1,0,1,",b"BRDA:1,0,2,",1)
        self.assertNotEqual(raw,d["coverage.lcov"]);d["coverage.lcov"]=raw
        self.amend_admission(a,lambda r:r.update(lcov_pin4=normal.pin4(raw)))
        with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_changed_hit_mismatch_refused_even_repaired_pin(self):
        a=self.provider_fixture();d=a[-1]
        base=normal.parse(a[-2]["baseline.json"],normal.MAX_DOCUMENT_BYTES)
        rows=[x for x in base["files"] if x["class"]=="maintained"]
        obs,_=a[1].verify_lcov(rows,d["coverage.lcov"])
        another=next(x for x in obs if not obs[x]["hit"]);obs[another]["hit"]=[1]
        raw=a[1].canonical_lcov(rows,obs);self.assertNotEqual(raw,d["coverage.lcov"]);d["coverage.lcov"]=raw
        self.amend_admission(a,lambda r:r.update(lcov_pin4=normal.pin4(raw)))
        with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_static_zero_and_receipt_rejoin_required(self):
        a=self.provider_fixture();d=a[-2];d["coverage.lcov"]=a[-1]["coverage.lcov"]
        self.amend_admission(a,lambda r:r.update(static_lcov_pin4=normal.pin4(d["coverage.lcov"])))
        with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_full_typed_totals_and_test_denominator_required(self):
        for amend in (lambda r:r["maintained_totals"].update(hit=True),
                      lambda r:r["maintained_totals"].update(branches_missing=-1),
                      lambda r:r["maintained_totals"].update(zero_file_hits=98),
                      lambda r:r["test_totals"].update(files=65),
                      lambda r:r["test_totals"].update(lines=65),
                      lambda r:r["test_totals"].update(extra=0)):
            a=self.provider_fixture();self.amend_admission(a,amend)
            with self.assertRaises(ValueError):adapter.provider_upload_data(*a)

    def test_provider_partial_arcs_not_counted_as_observed_exemption(self):
        # Invented one origin, one observed arc, one exempt but unobserved.
        rows=[{"path":"sample.py","statements":[1],"possible_branch_arcs":[[1,-1],[1,1]],
               "reporter_no_branch":[1]}]
        totals={"files":1,"lines":1,"hit":1,"missed":0,"branches":2,"branches_observed_arcs":1,
                "branches_reporter_exempt":1,"branches_supplier_hit":2,"branches_missing":0,"zero_file_hits":0}
        observed={"sample.py":{"hit":[1],"arcs":[[1,-1]]}}
        adapter.provider_totals(normal,rows,totals,observed)
        for amend in ({"branches_observed_arcs":2,"branches_reporter_exempt":0},
                      {"branches_observed_arcs":0,"branches_reporter_exempt":2}):
            with self.assertRaises(ValueError):adapter.provider_totals(normal,rows,{**totals,**amend},observed)


if __name__=="__main__":
    unittest.main()
