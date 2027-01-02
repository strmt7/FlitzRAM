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
        self.assertEqual(sum(s["expected_registered"] or 0 for s in p["slots"]),87)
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


if __name__=="__main__":
    unittest.main()
