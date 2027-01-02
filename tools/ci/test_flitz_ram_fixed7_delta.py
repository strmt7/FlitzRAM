"""Invented data-only tests; no project, compiler, artifact API or upload."""
import base64
import copy
import io
import struct
import unittest
import zipfile
import zlib
from unittest.mock import patch
from contextlib import ExitStack

import flitz_ram_fixed7_delta as v


def event():
    return {"repo":v.REPO,"repoId":v.REPO_ID,"head":"a"*40,"tree":"b"*40,"parent":"c"*40,
            "event":"push","ref":"refs/heads/main","ordinaryRun":11,"fixed7Run":12,
            "attempt":1,"fixed7Job":13,"image":v.IMAGES[0]}


def fixture():
    # Complete invented roster, not current product source/evidence.
    cpp_paths = [f"src/p{i:03}.hpp" for i in range(v.CPP_MAINTAINED_ROLES)]
    paths = sorted(cpp_paths+list(v.SHADER_ROLES))
    bodies = {p:b"a\nb\nc\n" for p in paths}
    roster = {}
    inv = {}
    for p in paths:
        pin = v.pin4(bodies[p])
        roster[p] = [pin[2],pin[0]]
        inv[p] = {"path":p,"class":"maintained","language":"native","git":pin[2],
                  "bytes":pin[0],"native_bytes":pin[0],"lines":3,"sha256":pin[1]}
    selected = cpp_paths[:12]
    roles = {p:{"class":"maintained","pin4":v.pin4(bodies[p])} for p in selected}
    donors = {p:{"class":"config","pin4":v.pin4(b"x\n")}
              for p in ("tools/a.txt","tools/b.txt")}
    helpers = {p:v.pin4(b"x\n") for p in ("tools/x.py","tools/y.py","tools/z.py")}
    source = {p:bodies[p] for p in selected}
    for p in (*donors,*helpers):
        source[p] = b"x\n"
        pin = v.pin4(source[p])
        roster[p] = [pin[2],pin[0]]
    variants = []
    for i in range(7):
        deps = [selected[i]]
        if i < 5:
            deps.append(selected[i+7])
        variants.append({"ordinal":i,"id":f"test-{i}","tu":deps[0],
                         "expectedLexicalClosure":deps,"originalTarget":f"target-{i}",
                         "originalObject":f"O{i}.o","defines":[],"includeDirs":[],"lexicalEdges":[]})
    plan = {"schema":v.PLAN_SCHEMA,"repo":v.REPO,"toolVersion":"22.1.2",
            "stockOptLane":"linux-adaptive-context-frame","instrumentFlags":["-fprofile-instr-generate","-fcoverage-mapping"],
            "strictFlags":["-Wall"],"roles":roles,"maintained":selected,"donors":donors,
            "helpers":helpers,"scopePaths":sorted(source),"variants":variants,
            "scopeIndexPin4":v.pin4(b"index"),"scopeTreePin4":v.pin4(b"tree")}
    raw = v.wire(plan)
    stock = {"schema":"flitz-hosted-native-stock-closure-v1","imageLabel":event()["image"],
             "toolchainProfile":plan["stockOptLane"],"preflightComplete":True,
             "finalFullRejoin":True,"sourceRejoin":True,"knownChildrenClosed":True,
             "roles":[{"role":p,"version":"22.1.2","binaryBytes":125,"binarySHA256":"d"*64}
                      for p in v.STOCK_ROLES]}
    def child(stdout):
        return {"naturalRC":0,"groupClosed":True,"stdout":stdout,"stderr":v.EMPTY.copy(),
                "capacityBefore":{"disk":2*1024**3,"memKiB":4*1024**2,"load":0.41}}
    docs = []
    for i,row in enumerate(variants):
        deps = row["expectedLexicalClosure"]
        p = deps[0]
        values = [1,3] if i in (0,1) else []
        ids = {p:values} if values else {}
        docs.append({**{k:row[k] for k in ("id","tu","originalTarget","originalObject")},
                     "objectPin4":v.pin4(b"O"*64),"dependencyPin4":v.pin4(b"dep"),
                     "actualDependencies":deps.copy(),"rawCanonicalDependencies":deps.copy(),
                     "compile":child(v.EMPTY.copy()),
                     "export":child(v.pin4(b"export") if ids else v.EMPTY.copy()),
                     "compilerMappedMaintained":{p:len(x) for p,x in ids.items()},
                     "variantMappedLineIDs":ids,"variantBranchRows":{q:[[1,0,0,0],[1,0,1,None]] for q in ids},
                     "rawRecordCount":len(ids),"exportState":"COMPILER_SOURCE_RECORDS" if ids else "NO_COMPILER_SOURCE_RECORDS"})
    maintained = []
    for p in paths:
        lines = [1,3] if p in selected[:2] else []
        maintained.append({"path":p,"git":inv[p]["git"],"extent":inv[p]["bytes"],
                           "sourceSHA256":inv[p]["sha256"],"physicalLines":3,"lines":lines,
                           "state":"MAPPED_ZERO_BASELINE" if lines else "COMPILED_NO_EXECUTABLE_MAPPING_OBSERVED"
                           if p in selected else "UNMEASURED_NOT_IN_FIXED7_SCOPE"})
    doc = {"schema":v.ACTUAL_SCHEMA,"stockClosure":stock,"repo":v.REPO,
           "head":event()["head"],"parent":event()["parent"],"roles":12,"objectVariants":7,
           "objects":docs,"maintained":maintained,"wholeMaintainedNative":v.WHOLE_MAINTAINED_ROLES,
           "objectOnly":True,"noLink":True,"noRuntime":True,"noProviderUpload":True,
           "noFabricatedZero":True,"wholeExecutableDenominatorComplete":False,
           "branchIdentity":"PER_ORIGINAL_OBJECT_VARIANT_ONLY","mappedFiles":2,"mappedLines":4}
    return raw, plan, roster, source, inv, doc


def archive(raw, names=("baseline-receipt.json",)):
    output = io.BytesIO()
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name in names:
            z.writestr(name,raw)
    return output.getvalue()


def metadata(doc,plan,raw,zipraw,actor,plan_raw):
    e=event()
    return {"repoId":e["repoId"],"head":e["head"],"tree":e["tree"],"parent":e["parent"],
            "event":e["event"],"ref":e["ref"],"run":e["fixed7Run"],"attempt":1,"job":e["fixed7Job"],
            "workflowPath":v.PILOT_PATH,"workflowPin4":v.pin4(b"workflow"),"actorPin4":v.pin4(actor),
            "planPin4":v.pin4(plan_raw),"image":e["image"],"jobConclusion":"success",
            "producerConclusion":"success","uploadConclusion":"success","artifactId":14,
            "artifactName":"flitz-ram-fixed7-zero-12-1","archiveBytes":len(zipraw),
            "archiveSHA256":v.digest(zipraw),"expired":False,"receiptPin4":v.pin4(raw),
            "terminalMarker":"RAM_FIXED7_ZERO_BASELINE PASS objects=7 scope=12 whole="+str(v.WHOLE_MAINTAINED_ROLES)+" mapped=2 lines=4 hits=0 execution=NO provider=NO receipt="+v.digest(raw),
            "carrierMarker":"RAM_FIXED7_ZERO_CARRIER PASS captureClosed=YES sourceClosed=YES artifact=receipt-only",
            "stockMarkers":[f"COVERAGE_STOCK role={p} state=PASS observed=22.1.2" for p in ("cc","cxx","cov","profdata","clang")],
            "objectMarkers":[f"RAM_FIXED7_ZERO_OBJECT id={row['id']} dependencies={len(row['expectedLexicalClosure'])} mapped={len(ob['variantMappedLineIDs'])} native=NO runtime=NO"
                             for row,ob in zip(plan["variants"],doc["objects"],strict=True)]}


class Fixed7Controls(unittest.TestCase):
    def setUp(self):
        self.plan_raw,self.plan,self.roster,self.source,self.inv,self.doc = fixture()

    def receipt(self,doc=None):
        raw=v.wire(self.doc if doc is None else doc)
        return v.verify_receipt(raw,v.pin4(raw),event(),self.plan,self.inv)

    def source_check(self):
        whole={p:self.roster[p] for p in self.inv}
        with patch.object(v,"PLAN_PIN",v.pin4(self.plan_raw)),patch.object(v,"WHOLE_NATIVE_PIN",v.pin4(v.wire(whole))):
            return v.source_contract(self.plan_raw,self.roster,self.source,self.inv)

    def verify_archive(self, names=("baseline-receipt.json",), mutation=None):
        raw=v.wire(self.doc)
        z=archive(raw,names)
        actor=b"invented actor\n"
        info=metadata(self.doc,self.plan,raw,z,actor,self.plan_raw)
        if mutation:
            mutation(info)
        with patch.object(v,"PLAN_PIN",v.pin4(self.plan_raw)),patch.object(v,"ACTOR_PIN",v.pin4(actor)):
            return v.verify_pilot_archive(event(),info,z,v.pin4(b"workflow"),actor,self.plan_raw),info

    def test_exact_source_roster(self):
        self.assertEqual(self.source_check(),self.plan)

    def test_wrong_role_native(self):
        p=self.plan["maintained"][0]
        self.roster[p][0]="f"*40
        with self.assertRaisesRegex(v.Refusal,"whole-maintained-identity"):
            self.source_check()

    def test_source_body_mutation(self):
        p=self.plan["maintained"][0]
        self.source[p]=b"z\nb\nc\n"
        with self.assertRaisesRegex(v.Refusal,"pin-equality"):
            self.source_check()

    def test_distinct_exact_event(self):
        self.assertEqual(v.ordinary_event(event())["run"],11)

    def test_same_run_falsely_claimed(self):
        e=event();e["fixed7Run"]=e["ordinaryRun"]
        with self.assertRaisesRegex(v.Refusal,"event-identity"):
            v.event_identity(e)

    def test_boolean_attempt_refused(self):
        e=event();e["attempt"]=True
        with self.assertRaisesRegex(v.Refusal,"event-identity"):
            v.event_identity(e)

    def test_seven_receipt_and_full_roster(self):
        d,un,compiled=self.receipt()
        self.assertEqual(len(d["maintained"]),v.WHOLE_MAINTAINED_ROLES)
        self.assertEqual(len(compiled),12)
        self.assertEqual(un,{p:{1,3} for p in self.plan["maintained"][:2]})

    def test_wrong_role_source_identity(self):
        self.doc["maintained"][-1]["sourceSHA256"]="f"*64
        with self.assertRaisesRegex(v.Refusal,"receipt-role-join"):
            self.receipt()

    def test_unmapped_role_fake_zero(self):
        self.doc["maintained"][-1]["lines"]=[1]
        with self.assertRaisesRegex(v.Refusal,"receipt-role-join"):
            self.receipt()

    def test_object_order(self):
        self.doc["objects"][0],self.doc["objects"][1]=self.doc["objects"][1],self.doc["objects"][0]
        with self.assertRaisesRegex(v.Refusal,"object-identity"):
            self.receipt()

    def test_mmd_alias_not_reviewed(self):
        self.doc["objects"][0]["rawCanonicalDependencies"][1]="src/./p007.hpp"
        with self.assertRaisesRegex(v.Refusal,"object-dependencies"):
            self.receipt()

    def test_numeric_boolean_natural_refused(self):
        self.doc["objects"][0]["compile"]["naturalRC"]=False
        with self.assertRaisesRegex(v.Refusal,"child-known-zero"):
            self.receipt()

    def test_unknown_group_refused(self):
        self.doc["objects"][0]["export"]["groupClosed"]=False
        with self.assertRaisesRegex(v.Refusal,"child-known-zero"):
            self.receipt()

    def test_wrong_image(self):
        self.doc["stockClosure"]["imageLabel"]=v.IMAGES[1]
        with self.assertRaisesRegex(v.Refusal,"stock-identity"):
            self.receipt()

    def test_stock_alias_divergence(self):
        self.doc["stockClosure"]["roles"][0]["binarySHA256"]="e"*64
        with self.assertRaisesRegex(v.Refusal,"stock-alias"):
            self.receipt()

    def test_branch_positive_refused(self):
        p=self.plan["maintained"][0]
        self.doc["objects"][0]["variantBranchRows"][p][0][3]=1
        with self.assertRaisesRegex(v.Refusal,"object-branch-zero"):
            self.receipt()

    def test_branch_duplicate_refused(self):
        p=self.plan["maintained"][0]
        self.doc["objects"][0]["variantBranchRows"][p][1]=[1,0,0,0]
        with self.assertRaisesRegex(v.Refusal,"object-branch-identity"):
            self.receipt()

    def test_no_record_contradiction(self):
        self.doc["objects"][0]["export"]["stdout"]=v.EMPTY.copy()
        with self.assertRaisesRegex(v.Refusal,"object-no-records"):
            self.receipt()

    def test_bad_line_size(self):
        p=self.plan["maintained"][0]
        self.doc["objects"][0]["variantMappedLineIDs"][p]=[1,4]
        with self.assertRaisesRegex(v.Refusal,"mapped-line-ids"):
            self.receipt()

    def test_receipt_totals_not_trusted(self):
        self.doc["mappedLines"]=5
        with self.assertRaisesRegex(v.Refusal,"receipt-map-totals"):
            self.receipt()

    def test_archive_sole_member_and_all_markers(self):
        raw,info=self.verify_archive()
        self.assertEqual(raw,v.wire(self.doc))
        v.verify_markers(info,self.plan,self.doc)

    def test_archive_extra_file(self):
        with self.assertRaisesRegex(v.Refusal,"pilot-archive-roster"):
            self.verify_archive(("baseline-receipt.json","unexpected.txt"))

    def test_foreign_event_archive(self):
        with self.assertRaisesRegex(v.Refusal,"pilot-metadata-identity"):
            self.verify_archive(mutation=lambda x:x.update(run=event()["ordinaryRun"]))

    def test_bad_archive_digest(self):
        with self.assertRaisesRegex(v.Refusal,"pilot-archive-pin"):
            self.verify_archive(mutation=lambda x:x.update(archiveSHA256="0"*64))

    def test_bad_terminal_marker(self):
        _,info=self.verify_archive()
        info["terminalMarker"]=info["terminalMarker"].replace("lines=4","lines=5")
        with self.assertRaisesRegex(v.Refusal,"pilot-marker-join"):
            v.verify_markers(info,self.plan,self.doc)

    def test_ordinary_overlap_preserves_all_original_data(self):
        _,mapping,compiled=self.receipt()
        p,q=self.plan["maintained"][:2]
        ordinary={p:{1:9,2:0}}
        before=copy.deepcopy(ordinary)
        out,rows,summary=v.delta_and_render(ordinary,{p},{p},mapping,compiled,self.inv,set(self.plan["roles"]))
        self.assertEqual(ordinary,before)
        self.assertEqual(out,(f"SF:{q}\nDA:1,0\nDA:3,0\nLF:2\nLH:0\nend_of_record\n").encode())
        self.assertEqual(len(rows),v.WHOLE_MAINTAINED_ROLES)
        self.assertEqual(summary["ordinaryPositiveLines"],1)
        self.assertEqual(summary["supplementLines"],2)

    def test_empty_delta_never_upload(self):
        _,mapping,compiled=self.receipt()
        p,q=self.plan["maintained"][:2]
        out,rows,summary=v.delta_and_render({p:{2:0},q:{2:7}},{p,q},{p,q},mapping,compiled,self.inv,set(self.plan["roles"]))
        self.assertEqual(out,b"")
        self.assertTrue(summary["emptyDeltaSkipUpload"])
        self.assertEqual(len(rows),v.WHOLE_MAINTAINED_ROLES)

    def test_incomplete_ordinary_lane_refused(self):
        expected=v.ordinary_event(event())
        ctx={"repo":v.REPO,"head":expected["head"],"run":11,"attempt":1,"repo_id":v.REPO_ID,"build":"success"}
        with self.assertRaisesRegex(v.Refusal,"ordinary-complete"):
            v.complete_ordinary(expected,ctx,["lane-0"],{},self.inv)


    def test_exact_embedding_and_no_ambiguous_duplicate(self):
        actor=b"invented actor\n"
        def b64(b):
            return base64.b64encode(zlib.compress(b)).decode()
        a=b64(actor)
        lines="      FLITZ_FIXED7_ACTOR_Z1: '"+a[:8]+"'\n"+"      FLITZ_FIXED7_ACTOR_Z2: '"+a[8:]+"'\n"+\
              "      FLITZ_FIXED7_PLAN_Z: '"+b64(self.plan_raw)+"'\n"
        raw=lines.encode()
        def verify(body):
            expected=v.pin4(body)
            tree={v.PILOT_PATH: [expected[2], expected[0]]}
            return v.verify_pilot_source(tree,body,expected,actor,self.plan_raw)
        with patch.object(v,"PLAN_PIN",v.pin4(self.plan_raw)),patch.object(v,"ACTOR_PIN",v.pin4(actor)):
            self.assertIsNone(verify(raw))
            with self.assertRaisesRegex(v.Refusal,"pilot-embedded-roster"):
                verify(raw+lines.splitlines(keepends=True)[0].encode())

    def test_compressed_trailer_refused(self):
        data=b"invented\n"
        packed=base64.b64encode(zlib.compress(data)+b"extra").decode()
        with self.assertRaisesRegex(v.Refusal,"pilot-embedded-zlib"):
            v.inflate_selected(packed,v.pin4(data),1000)

    def test_all_ordinary_job_authority_and_missing_row(self):
        e=event()
        enabled=list(v.ORDINARY_ENABLED)
        ordinary_pin=v.pin4(b"ordinary-workflow")
        info={"repoId":v.REPO_ID,"head":e["head"],"tree":e["tree"],"parent":e["parent"],"event":"push",
              "ref":e["ref"],"run":11,"attempt":1,"workflowPath":v.NATIVE_PATH,
              "workflowPin4":ordinary_pin,"jobConclusion":"success","summaryConclusion":"success",
              "indexSHA256":"e"*64,
              "buildRows":[{"lane":lane,"job":i+100,"producerConclusion":"success","artifactConclusion":"success"}
                           for i,lane in enumerate(enabled)]}
        self.assertIsNone(v.verify_ordinary_context_authority(e,info,enabled,"e"*64,ordinary_pin))
        info["buildRows"].pop()
        with self.assertRaisesRegex(v.Refusal,"ordinary-authority-complete"):
            v.verify_ordinary_context_authority(e,info,enabled,"e"*64,ordinary_pin)

    def test_exact_repo_and_nonzero_event_identity(self):
        for key, bad in (("repoId",37),("repoId",True),("head","0"*40),
                         ("tree","0"*40),("parent","0"*40),("ordinaryRun",2**53),
                         ("fixed7Job",2**53)):
            e=event();e[key]=bad
            with self.subTest(key=key,bad=bad), self.assertRaisesRegex(v.Refusal,"event-identity"):
                v.event_identity(e)
        for i in (1,2,3):
            p=v.pin4(b"invented body");p[i]="0"*len(p[i])
            with self.assertRaisesRegex(v.Refusal,"pin-shape"):
                v.pin_shape(p)
        with self.assertRaisesRegex(v.Refusal,"native-shape"):
            v.exact_native(["0"*40,1])

    def test_receipt_finite_load_and_exact_numeric_path(self):
        self.assertEqual(v.decode_json(v.wire(self.doc)),self.doc)
        for key in ("compile","export"):
            obj=copy.deepcopy(self.doc);obj["objects"][0][key]["capacityBefore"]["load"]=8.0
            self.assertEqual(self.receipt(obj)[0]["objects"][0][key]["capacityBefore"]["load"],8.0)
            obj["objects"][0][key]["capacityBefore"]["load"]=True
            with self.assertRaisesRegex(v.Refusal,"child-capacity"):
                self.receipt(obj)
        obj=copy.deepcopy(self.doc);obj["objects"][0]["rawRecordCount"]=1.0
        with self.assertRaisesRegex(v.Refusal,"document-float-path"):
            self.receipt(obj)
        for raw, reason in ((b'{"x":18446744073709551616}\n',"document-integer"),
                            (b'{"x":123456789012345678901}\n',"document-integer"),
                            (b'{"x":-1}\n',"document-integer"),
                            (b'{"x":1e309}\n',"document-float"),
                            (b'{"x":NaN}\n',"document-nonfinite"),
                            (b'{"x":1,"x":1}\n',"document-duplicate"),
                            (b'{"x":0.41}\n',"document-float-path")):
            with self.subTest(raw=raw), self.assertRaisesRegex(v.Refusal,reason):
                v.decode_json(raw)

    def _full_fixture(self):
        # Invented archive bytes only. The existing summary's exact real
        # wire/manifest/decode/unpack run unchanged; only verify_bundle's
        # independently verified data result is replaced by a checked stub.
        import flitz_coverage_summary as ordinary
        e=event()
        enabled=list(v.ORDINARY_ENABLED)
        disabled=list(v.ORDINARY_DISABLED)
        groups=set(v.ORDINARY_GROUPS)
        self.assertEqual((len(enabled),len(disabled),len(groups)),(43,1,6))
        ctx={"repo":v.REPO,"head":e["head"],"run":e["ordinaryRun"],
             "attempt":1,"repo_id":v.REPO_ID,"build":"success"}
        actor=b"invented fixed7 actor\n"
        enc=lambda raw:base64.b64encode(zlib.compress(raw)).decode("ascii")
        actor_text=enc(actor)
        pilot_workflow=("      FLITZ_FIXED7_ACTOR_Z1: '"+actor_text[:8]+"'\n"
                        "      FLITZ_FIXED7_ACTOR_Z2: '"+actor_text[8:]+"'\n"
                        "      FLITZ_FIXED7_PLAN_Z: '"+enc(self.plan_raw)+"'\n").encode("ascii")
        ordinary_workflow=b"invented ordinary workflow\n"
        config_raw=b"invented config\n"
        helpers={p:("invented "+p+"\n").encode("ascii") for p in v.ORDINARY_HELPER_PINS}
        tree=copy.deepcopy(self.roster)
        for p,body in {**helpers,v.PILOT_PATH:pilot_workflow,v.NATIVE_PATH:ordinary_workflow,
                       v.ORDINARY_CONFIG_PATH:config_raw}.items():
            pin=v.pin4(body);tree[p]=[pin[2],pin[0]]
        whole={p:tree[p] for p in self.inv}
        e["tree"]=v.native_tree_address(tree)
        binding=v.live_source_binding(e,tree,ordinary_workflow,pilot_workflow)
        raw=v.wire(self.doc);pilot_zip=archive(raw)
        pilot_meta=metadata(self.doc,self.plan,raw,pilot_zip,actor,self.plan_raw)
        pilot_meta["workflowPin4"]=v.pin4(pilot_workflow)
        pilot_meta["tree"]=e["tree"]
        inventory=self.inv
        group_universe={"invented":"not a real compiler universe"}
        refs=[];archives=[];expected_members={};verified={}
        p=self.plan["maintained"][0]
        all_paths=sorted(set(self.inv)-set(v.SHADER_ROLES))
        for i,lane in enumerate(enabled):
            members={k:(lane+":"+k).encode("ascii") for k in ordinary.CAPS}
            expected_members[lane]=members
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w") as z:
                for k,body in members.items():
                    info=zipfile.ZipInfo(k,date_time=(2020,1,1,0,0,0))
                    info.external_attr=0o100400<<16
                    info.compress_type=zipfile.ZIP_STORED
                    z.writestr(info,body)
            body=buf.getvalue();archives.append(body)
            refs.append({"lane":lane,"id":1000+i,"bytes":len(body),"sha256":v.digest(body)})
            own=all_paths[12+i]
            verified[lane]={"data":{p:{1:i+1,2:0},own:{2:1,3:0}},
                            "compiled":{p,own},"mapped":{p,own},"passed":1,"skipped":0}
        config_hash=v.digest(config_raw)
        index=ordinary.wire(ordinary.manifest(ctx,config_hash,enabled,disabled,refs))
        authority={"repoId":v.REPO_ID,"head":e["head"],"tree":e["tree"],"parent":e["parent"],
                   "event":"push","ref":"refs/heads/main","run":e["ordinaryRun"],"attempt":1,
                   "workflowPath":v.NATIVE_PATH,"workflowPin4":v.pin4(ordinary_workflow),
                   "jobConclusion":"success","summaryConclusion":"success","indexSHA256":v.digest(index),
                   "buildRows":[{"lane":lane,"job":i+100,"producerConclusion":"success",
                                 "artifactConclusion":"success"} for i,lane in enumerate(enabled)]}
        calls=[]
        def checked(c,h,lane,inv,maintained,bundle,universe):
            self.assertIs(c,ctx);self.assertEqual(h,config_hash)
            self.assertIn(lane,expected_members);self.assertNotIn(lane,calls)
            self.assertIs(inv,inventory);self.assertIs(maintained,inventory)
            self.assertEqual(bundle,expected_members[lane])
            if lane in groups:self.assertIs(universe,group_universe)
            else:self.assertIsNone(universe)
            calls.append(lane)
            return verified[lane]
        pins={"PLAN_PIN":v.pin4(self.plan_raw),"ACTOR_PIN":v.pin4(actor),
              "WHOLE_NATIVE_PIN":v.pin4(v.wire(whole)),
              "ORDINARY_CONFIG_PIN":v.pin4(config_raw),
              "ORDINARY_HELPER_PINS":{p:v.pin4(body) for p,body in helpers.items()}}
        args={"event":e,"context":ctx,"config_hash":config_hash,"enabled":enabled,"disabled":disabled,
              "inv":inventory,"maintained":inventory,"group_lanes":groups,"group_universe":group_universe,
              "index_raw":index,"index_sha":v.digest(index),"ordinary_archives":archives,
              "plan_raw":self.plan_raw,"native_tree":tree,"source_bodies":self.source,
              "pilot_metadata":pilot_meta,"pilot_archive":pilot_zip,
              "actual_workflow_pin":v.pin4(pilot_workflow),"source_actor_raw":actor,
              "pilot_workflow_raw":pilot_workflow,"ordinary_workflow_raw":ordinary_workflow,
              "ordinary_helper_bodies":helpers,"ordinary_metadata":authority,
              "ordinary_config_raw":config_raw,"source_binding":binding}
        return {"args":args,"pins":pins,"ordinary":ordinary,"checked":checked,
                "calls":calls,"verified":verified,"refs":refs}

    def _compose(self, f):
        with ExitStack() as stack:
            for name,pin in f["pins"].items():
                stack.enter_context(patch.object(v,name,pin))
            stack.enter_context(patch.object(f["ordinary"],"verify_bundle",side_effect=f["checked"]))
            return v.verify_same_push(**f["args"])

    def test_complete_43_full_same_push_positive_composition(self):
        f=self._full_fixture()
        before=copy.deepcopy(f["verified"])
        result=self._compose(f)
        self.assertEqual(f["calls"],list(v.ORDINARY_ENABLED))
        self.assertEqual(f["verified"],before)
        p,q=self.plan["maintained"][:2]
        data,compiled,mapped=v.complete_ordinary(
            v.ordinary_event(event()),f["args"]["context"],list(v.ORDINARY_ENABLED),before,self.inv)
        self.assertEqual(data[p],{1:43,2:0})
        self.assertEqual((len(compiled),len(mapped),len(data)),(44,44,44))
        self.assertNotIn(q,data)
        self.assertEqual(result["report"],(f"SF:{q}\nDA:1,0\nDA:3,0\nLF:2\nLH:0\nend_of_record\n").encode())
        self.assertEqual(len(result["rows"]),v.WHOLE_MAINTAINED_ROLES)
        self.assertEqual(result["summary"]["cppMaintainedRoles"],225)
        self.assertEqual(result["summary"]["hlslMaintainedRoles"],4)
        self.assertEqual(result["summary"]["ordinaryLines"],88)
        self.assertEqual(result["summary"]["ordinaryPositiveLines"],44)
        self.assertEqual(result["summary"]["supplementLines"],2)
        self.assertIs(result["runtimeExecution"],False)
        self.assertIs(result["providerUploaded"],False)
        self.assertIs(result["rawLLVMExportIndependentlyReparsed"],False)

    def test_complete_43_archive_missing_duplicate_foreign(self):
        for kind,reason in (("missing","ordinary-archive-roster"),
                            ("duplicate","ordinary-archive-duplicate"),
                            ("foreign","ordinary-archive-pin")):
            f=self._full_fixture();archives=f["args"]["ordinary_archives"]
            if kind=="missing":f["args"]["ordinary_archives"]=archives[:-1]
            elif kind=="duplicate":archives[-1]=archives[0]
            else:archives[-1]+=b"foreign"
            with self.subTest(kind=kind), self.assertRaisesRegex(v.Refusal,reason):
                self._compose(f)
            self.assertEqual(len(f["calls"]),0 if kind=="missing" else 42)

    def test_complete_43_exact_config_and_group_roster(self):
        for key,bad,reason in (("ordinary_config_raw",b"foreign config\n","pin-equality"),
                               ("config_hash","f"*64,"ordinary-config-hash"),
                               ("disabled",[],"ordinary-reviewed-roster"),
                               ("group_lanes",set(),"ordinary-reviewed-roster"),
                               ("enabled",list(v.ORDINARY_ENABLED[:-1]),"ordinary-authority-complete")):
            f=self._full_fixture();f["args"][key]=bad
            with self.subTest(key=key), self.assertRaisesRegex(v.Refusal,reason):
                self._compose(f)
            self.assertEqual(f["calls"],[])

    def test_complete_43_distinct_global_job_and_artifact_ids(self):
        f=self._full_fixture()
        f["args"]["ordinary_metadata"]["buildRows"][0]["job"]=event()["fixed7Job"]
        with self.assertRaisesRegex(v.Refusal,"ordinary-authority-row"):
            self._compose(f)
        self.assertEqual(f["calls"],[])
        f=self._full_fixture();a=f["args"]
        f["refs"][0]["id"]=a["pilot_metadata"]["artifactId"]
        raw=f["ordinary"].wire(f["ordinary"].manifest(a["context"],a["config_hash"],
             a["enabled"],a["disabled"],f["refs"]))
        a["index_raw"]=raw;a["index_sha"]=v.digest(raw)
        a["ordinary_metadata"]["indexSHA256"]=a["index_sha"]
        with self.assertRaisesRegex(v.Refusal,"ordinary-index-complete"):
            self._compose(f)
        self.assertEqual(f["calls"],[])


    def test_all_four_hlsl_roles_explicit_unassessed_no_shader_da(self):
        doc,mapping,compiled=self.receipt()
        by={row["path"]:row for row in doc["maintained"]}
        self.assertEqual(len(by),229)
        for shader in v.SHADER_ROLES:
            self.assertEqual(by[shader]["state"],"UNMEASURED_NOT_IN_FIXED7_SCOPE")
            self.assertEqual(by[shader]["lines"],[])
        p=self.plan["maintained"][0]
        report,rows,totals=v.delta_and_render({p:{2:1}},{p},{p},mapping,compiled,self.inv,set(self.plan["roles"]))
        by={row["path"]:row for row in rows}
        self.assertEqual(len(by),229)
        for shader in v.SHADER_ROLES:
            self.assertEqual(by[shader]["state"],"MAINTAINED_HLSL_SHADER_UNASSESSED_BY_CPU_ROUTES")
            self.assertEqual(by[shader]["languageRole"],"maintained-hlsl-shader")
            self.assertEqual(by[shader]["fixed7ActualMappedLines"],[])
            self.assertEqual(by[shader]["supplementLines"],0)
            self.assertNotIn(("SF:"+shader+"\n").encode(),report)
        self.assertEqual((totals["cppMaintainedRoles"],totals["hlslMaintainedRoles"]),(225,4))
        self.assertIs(totals["shaderExecutableMappingAssessed"],False)

    def test_shader_receipt_or_ordinary_native_da_never_gets_fake_credit(self):
        shader=v.SHADER_ROLES[0]
        doc=copy.deepcopy(self.doc);row=next(r for r in doc["maintained"] if r["path"]==shader)
        row["lines"]=[1];row["state"]="MAPPED_ZERO_BASELINE"
        with self.assertRaisesRegex(v.Refusal,"receipt-role-join"):
            self.receipt(doc)
        _,mapping,compiled=self.receipt()
        with self.assertRaisesRegex(v.Refusal,"shader-unassessed"):
            v.delta_and_render({shader:{1:1}},{shader},{shader},mapping,compiled,self.inv,set(self.plan["roles"]))
        # An absent shader cannot be synthesized from a renamed/unclassified row.
        shader_row=self.inv.pop(shader)
        try:
            with self.assertRaisesRegex(v.Refusal,"whole-native-roster"):
                self.source_check()
        finally:self.inv[shader]=shader_row


    def _durable_fixture(self):
        # Invented data-only 43-lane projection, not a genuine current archive.
        f=self._full_fixture()
        args=f["args"];e=args["event"];tree=args["native_tree"];inv=args["inv"]
        for p,row in inv.items():
            row.update(native_sha256=row["sha256"],normalization="raw",git_attributes={})
        for lane,row in f["verified"].items():
            row["discrepancies"]=0
            if lane in args["group_lanes"]:
                row["groups"]=1
        rows=[{"path":p,"mode":"100644","git":value[0],
               "language":inv[p]["language"] if p in inv else None,
               "class":inv[p]["class"] if p in inv else "suffix-exempt"} for p,value in sorted(tree.items())]
        tree_raw=b"".join((r["mode"]+" blob "+r["git"]+"\t"+r["path"]+"\0").encode("ascii") for r in rows)
        index_raw=b"".join((r["mode"]+" "+r["git"]+" 0\t"+r["path"]+"\0").encode("ascii") for r in rows)
        universe={"schema":"flitz-tracked-source-universe-v1","head":e["head"],"tree":e["tree"],
                  "tree_roster_sha256":v.digest(tree_raw),"index_roster_sha256":v.digest(index_raw),
                  "tracked":len(rows),"classified":len(inv),"suffix_exempt":len(rows)-len(inv),
                  "rows":rows,"all_tracked_head_index_exact":True}
        # Preserve the original callback's exact object identity.
        args["group_universe"].clear();args["group_universe"].update(universe)
        universe=args["group_universe"]
        push={"ref":e["ref"],"before":e["parent"],"after":e["head"],
              "forced":False,"created":False,"deleted":False,
              "repository":{"id":v.REPO_ID,"full_name":v.REPO,"private":False}}
        self.assertEqual(args["source_binding"]["trackedPin4"],
            v.pin4(v.wire({r["path"]:[r["mode"],r["git"]] for r in rows})))
        members=f["ordinary"].durable_ordinary_union(args["context"],args["config_hash"],args["enabled"],
            args["disabled"],inv,args["maintained"],f["verified"],args["index_raw"],args["index_sha"],universe,push)
        metadata={"repoId":v.REPO_ID,"head":e["head"],"tree":e["tree"],"parent":e["parent"],
                  "event":"push","ref":"refs/heads/main","run":e["ordinaryRun"],"attempt":1,
                  "workflowPath":v.NATIVE_PATH,"workflowPin4":args["source_binding"]["ordinaryWorkflowPin4"],
                  "summaryJob":999,"summaryConclusion":"success","renderConclusion":"success",
                  "retainConclusion":"success","artifactId":9999,
                  "artifactName":f"flitz-ram-ordinary-line-union-{e['ordinaryRun']}-1",
                  "expired":False,"indexSHA256":args["index_sha"]}
        receipt=v.digest(members["ordinary-line-union.receipt.json"])
        metadata["receiptSHA256"]=receipt
        metadata["terminalMarker"]="COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt="+receipt+" provider=NO whole=NO"
        args["durable_join"]={"metadata":metadata,"archive":b"","universe":universe,"push":push}
        f["durable_members"]=members
        self._pack_durable(f,list(members.items()))
        return f

    def _pack_durable(self,f,rows):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            for name,body in rows:
                info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0))
                info.external_attr=0o100400<<16
                info.compress_type=zipfile.ZIP_STORED
                z.writestr(info,body)
        self._set_durable_zip(f,buf.getvalue())

    def _set_durable_zip(self,f,body):
        join=f["args"]["durable_join"]
        join["archive"]=body
        join["metadata"]["archiveBytes"]=len(body)
        join["metadata"]["archiveSHA256"]=v.digest(body)

    def test_durable_full43_four_members_independent_rejoin(self):
        f=self._durable_fixture()
        before=copy.deepcopy(f["verified"])
        result=self._compose(f)
        self.assertEqual(f["calls"],list(v.ORDINARY_ENABLED))
        self.assertEqual(f["verified"],before)
        self.assertIs(result["durableOrdinaryIndependentRejoin"],True)
        self.assertEqual(result["durableOrdinaryPin4"],{k:v.pin4(raw) for k,raw in f["durable_members"].items()})
        self.assertEqual(result["summary"]["ordinaryLines"],88)
        self.assertEqual(result["summary"]["ordinaryPositiveLines"],44)
        self.assertEqual(result["summary"]["supplementLines"],2)
        self.assertIs(result["providerUploaded"],False)
        self.assertIs(result["runtimeExecution"],False)

    def test_legacy_non_durable_composition_is_explicitly_unqualified(self):
        f=self._full_fixture();result=self._compose(f)
        self.assertIs(result["durableOrdinaryIndependentRejoin"],False)
        self.assertIsNone(result["durableOrdinaryPin4"])
        self.assertIs(result["providerUploaded"],False)

    def test_durable_missing_extra_or_duplicate_member(self):
        # Each archive has an independently repinned valid outer digest, so
        # rejection is exact roster/layout, not merely the previous ZIP hash.
        for kind in ("missing","extra","duplicate"):
            f=self._durable_fixture();rows=list(f["durable_members"].items())
            if kind=="missing":rows=rows[:-1]
            elif kind=="extra":rows.append(("foreign.json",b"{}\n"))
            else:rows[-1]=rows[0]
            if kind=="duplicate":
                import warnings
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    self._pack_durable(f,rows)
                self.assertEqual(len(caught),1)
                self.assertIs(caught[0].category,UserWarning)
                self.assertIn("Duplicate name",str(caught[0].message))
            else:self._pack_durable(f,rows)
            with self.subTest(kind=kind), self.assertRaisesRegex(v.Refusal,"durable-archive-(?:layout|roster)"):
                self._compose(f)
            self.assertEqual(f["calls"],[])

    def test_durable_distinct_summary_job_and_artifact(self):
        for key,bad in (("summaryJob",event()["fixed7Job"]),("summaryJob",100),
                        ("artifactId",14),("artifactId",1000)):
            f=self._durable_fixture();f["args"]["durable_join"]["metadata"][key]=bad
            with self.subTest(key=key,bad=bad), self.assertRaisesRegex(v.Refusal,"durable-distinct-job-artifact|ordinary-index-complete"):
                self._compose(f)
            self.assertEqual(f["calls"],[])

    def test_durable_cross_event_and_marker_refusal(self):
        for key,bad in (("run",event()["fixed7Run"]),("head","f"*40),("tree","e"*40),
                        ("parent","d"*40),("terminalMarker","not an exact marker"),("retainConclusion","skipped")):
            f=self._durable_fixture();f["args"]["durable_join"]["metadata"][key]=bad
            with self.subTest(key=key), self.assertRaisesRegex(v.Refusal,"durable-authority-identity"):
                self._compose(f)
            self.assertEqual(f["calls"],[])

    def test_durable_mutated_union_valid_outer_pin_refused(self):
        f=self._durable_fixture();members=dict(f["durable_members"])
        doc=v.decode_json(members["ordinary-line-union.json"])
        target=next(r for r in doc["rows"] if r["lines"])
        target["lines"][0][1]+=1
        members["ordinary-line-union.json"]=v.wire(doc)
        self._pack_durable(f,list(members.items()))
        with self.assertRaisesRegex(v.Refusal,"durable-independent-byte-rejoin"):
            self._compose(f)
        self.assertEqual(f["calls"],list(v.ORDINARY_ENABLED))

    def test_durable_forged_receipt_and_matching_marker_refused(self):
        f=self._durable_fixture();members=dict(f["durable_members"])
        members["ordinary-line-union.receipt.json"]=b"{}\n"
        receipt=v.digest(members["ordinary-line-union.receipt.json"])
        m=f["args"]["durable_join"]["metadata"]
        m["receiptSHA256"]=receipt
        m["terminalMarker"]="COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt="+receipt+" provider=NO whole=NO"
        self._pack_durable(f,list(members.items()))
        with self.assertRaisesRegex(v.Refusal,"durable-independent-byte-rejoin"):
            self._compose(f)
        self.assertEqual(f["calls"],list(v.ORDINARY_ENABLED))

    def test_durable_full_tracked_authority_refuses_missing_row(self):
        f=self._durable_fixture();universe=f["args"]["durable_join"]["universe"]
        universe["rows"].pop()
        with self.assertRaisesRegex(v.Refusal,"durable-tracked-roster"):
            self._compose(f)
        self.assertEqual(f["calls"],[])

    def test_durable_push_false_is_exact_bool(self):
        f=self._durable_fixture();f["args"]["durable_join"]["push"]["forced"]=0
        with self.assertRaisesRegex(v.Refusal,"durable-push-event"):
            self._compose(f)
        self.assertEqual(f["calls"],[])

    def test_durable_group_universe_mismatch_refused(self):
        f=self._durable_fixture();u=copy.deepcopy(f["args"]["durable_join"]["universe"])
        u["index_roster_sha256"]="f"*64
        f["args"]["durable_join"]["universe"]=u
        with self.assertRaisesRegex(v.Refusal,"durable-group-universe"):
            self._compose(f)
        self.assertEqual(f["calls"],[])

    def test_durable_zip_trailer_even_with_valid_outer_pin_refused(self):
        f=self._durable_fixture();archive=f["args"]["durable_join"]["archive"]
        self._set_durable_zip(f,archive+b"foreign")
        with self.assertRaisesRegex(v.Refusal,"durable-archive-layout"):
            self._compose(f)
        self.assertEqual(f["calls"],[])


    def test_durable_raw_tree_roster_digest_refused(self):
        f=self._durable_fixture();u=f["args"]["durable_join"]["universe"]
        u["tree_roster_sha256"]="f"*64
        with self.assertRaisesRegex(v.Refusal,"durable-raw-tree-index"):
            self._compose(f)
        self.assertEqual(f["calls"],[])

    def test_durable_raw_index_roster_digest_refused(self):
        f=self._durable_fixture();u=f["args"]["durable_join"]["universe"]
        u["index_roster_sha256"]="f"*64
        with self.assertRaisesRegex(v.Refusal,"durable-raw-tree-index"):
            self._compose(f)
        self.assertEqual(f["calls"],[])


    def _physical_fixture(self, signed=False, extra=False, deflated=False):
        # Invented exact members. Nonseekable output exercises the signed
        # 32-bit data descriptor path used by hosted artifact transport.
        class NonSeekable(io.BytesIO):
            def seek(self,*args):
                raise io.UnsupportedOperation("invented no seek")
            def seekable(self):
                return False
        buf=NonSeekable() if signed else io.BytesIO()
        members={name:(name+"\n").encode("ascii") for name in v.DURABLE_MEMBERS}
        with zipfile.ZipFile(buf,"w") as z:
            for i,(name,body) in enumerate(members.items()):
                info=zipfile.ZipInfo(name,date_time=(2020,1,1,0,0,0))
                info.external_attr=0o100400<<16
                info.compress_type=zipfile.ZIP_DEFLATED if signed or deflated else zipfile.ZIP_STORED
                if extra and i==0:
                    info.extra=struct.pack("<HHQQ",1,16,len(body),len(body))
                z.writestr(info,body)
        return buf.getvalue(),members

    def test_durable_physical_signed32_descriptor_positive(self):
        raw,members=self._physical_fixture(signed=True)
        physical=v.durable_zip_physical(raw)
        self.assertEqual(len(physical),4)
        self.assertTrue(all(row[1]&8 and row[2]==zipfile.ZIP_DEFLATED for row in physical.values()))
        self.assertEqual(v.unpack_durable(raw),members)

    def test_durable_physical_zip64_extra_explicit_refusal(self):
        raw,_=self._physical_fixture(extra=True)
        # Standard ZIP writer accepted the extra for a tiny file; strict
        # protocol refuses the extra even without a sentinel size.
        with self.assertRaisesRegex(v.Refusal,"durable-central-grammar"):
            v.unpack_durable(raw)

    def test_durable_physical_local_extra_without_central_refused(self):
        raw,_=self._physical_fixture();bad=bytearray(raw)
        struct.pack_into("<H",bad,28,4)
        with self.assertRaisesRegex(v.Refusal,"durable-local-grammar"):
            v.unpack_durable(bytes(bad))

    def test_durable_physical_central_extra_only_refused(self):
        raw,_=self._physical_fixture();bad=bytearray(raw)
        cd=struct.unpack_from("<I",raw,len(raw)-22+16)[0]
        struct.pack_into("<H",bad,cd+30,4)
        with self.assertRaisesRegex(v.Refusal,"durable-central-grammar"):
            v.unpack_durable(bytes(bad))

    def test_durable_physical_signed_descriptor_magic_refused(self):
        raw,_=self._physical_fixture(signed=True);bad=bytearray(raw)
        records=v.durable_zip_physical(raw)
        name,row=min(records.items(),key=lambda item:item[1][0])
        end=row[0]+30+len(name)+row[4]
        self.assertEqual(raw[end:end+4],b"PK\x07\x08")
        bad[end:end+4]=b"NOPE"
        with self.assertRaisesRegex(v.Refusal,"durable-descriptor"):
            v.unpack_durable(bytes(bad))

    def test_durable_physical_local_name_mismatch_refused(self):
        raw,_=self._physical_fixture();bad=bytearray(raw)
        bad[30]=ord("X")
        with self.assertRaisesRegex(v.Refusal,"durable-local-grammar"):
            v.unpack_durable(bytes(bad))

    def test_durable_physical_gap_with_repaired_offsets_refused(self):
        raw,_=self._physical_fixture();records=v.durable_zip_physical(raw)
        first,row=min(records.items(),key=lambda item:item[1][0])
        end=row[0]+30+len(first)+row[4]
        cd=struct.unpack_from("<I",raw,len(raw)-22+16)[0]
        bad=bytearray(raw[:end]+b"\0"+raw[end:])
        pos=cd+1
        for _ in v.DURABLE_MEMBERS:
            n=struct.unpack_from("<H",bad,pos+28)[0]
            offset=struct.unpack_from("<I",bad,pos+42)[0]
            if offset>=end:
                struct.pack_into("<I",bad,pos+42,offset+1)
            pos+=46+n
        struct.pack_into("<I",bad,len(bad)-22+16,cd+1)
        with self.assertRaisesRegex(v.Refusal,"durable-local-contiguous"):
            v.unpack_durable(bytes(bad))

    def test_durable_physical_prefix_refused(self):
        raw,_=self._physical_fixture()
        with self.assertRaisesRegex(v.Refusal,"durable-archive-layout"):
            v.unpack_durable(b"prefix"+raw)

    def _repin_first_deflate(self, raw, mutate, size=None, crc=None):
        # Invented seekable archive: alter only one packed/member geometry
        # and rejoin all physical offsets so body-stream validation is tested.
        records=v.durable_zip_physical(raw)
        name,row=min(records.items(),key=lambda item:item[1][0])
        offset,flags,method,old_crc,packed,old_size,_=row
        self.assertEqual(offset,0)
        self.assertEqual(method,zipfile.ZIP_DEFLATED)
        self.assertEqual(flags&8,0)
        start=offset+30+len(name)
        end=start+packed
        original=raw[start:end]
        replacement=mutate(original)
        self.assertGreater(len(replacement),0)
        size=old_size if size is None else size
        crc=old_crc if crc is None else crc
        delta=len(replacement)-packed
        cd=struct.unpack_from("<I",raw,len(raw)-22+16)[0]
        bad=bytearray(raw[:start]+replacement+raw[end:])
        struct.pack_into("<III",bad,offset+14,crc,len(replacement),size)
        pos=cd+delta
        found=0
        for _ in v.DURABLE_MEMBERS:
            n=struct.unpack_from("<H",bad,pos+28)[0]
            loc=struct.unpack_from("<I",bad,pos+42)[0]
            if loc==offset:
                found+=1
                struct.pack_into("<III",bad,pos+16,crc,len(replacement),size)
            elif loc>=end:
                struct.pack_into("<I",bad,pos+42,loc+delta)
            pos+=46+n
        self.assertEqual(found,1)
        struct.pack_into("<I",bad,len(bad)-22+16,cd+delta)
        rebuilt=bytes(bad)
        self.assertEqual(len(v.durable_zip_physical(rebuilt)),4)
        return rebuilt

    def test_durable_raw_seekable_deflate_exact_positive(self):
        raw,members=self._physical_fixture(deflated=True)
        physical=v.durable_zip_physical(raw)
        self.assertTrue(all(not row[1]&8 and row[2]==zipfile.ZIP_DEFLATED
                            for row in physical.values()))
        self.assertEqual(v.unpack_durable(raw),members)

    def test_durable_raw_deflate_tail_inside_repinned_extent_refused(self):
        raw,_=self._physical_fixture(deflated=True)
        bad=self._repin_first_deflate(raw,lambda packed:packed+b"\x00TAIL")
        # A ZIP parser can accept the valid first stream and ignore trailing
        # packed bytes; the strict raw reader must reject the entire member.
        with self.assertRaisesRegex(v.Refusal,"durable-member-deflate"):
            v.unpack_durable(bad)

    def test_durable_raw_deflate_truncated_stream_repinned_refused(self):
        raw,_=self._physical_fixture(deflated=True)
        bad=self._repin_first_deflate(raw,lambda packed:packed[:-1])
        with self.assertRaisesRegex(v.Refusal,"durable-member-deflate"):
            v.unpack_durable(bad)

    def test_durable_raw_deflate_overexpanded_prefix_crc_repinned_refused(self):
        raw,members=self._physical_fixture(deflated=True)
        body=members[v.DURABLE_MEMBERS[0]]
        prefix=body[:-1]
        bad=self._repin_first_deflate(raw,lambda packed:packed,
                                     len(prefix),zlib.crc32(prefix)&0xffffffff)
        with self.assertRaisesRegex(v.Refusal,"durable-member-deflate"):
            v.unpack_durable(bad)



    def test_live_binding_rejects_replaced_workflow_or_tree(self):
        for kind in ("ordinary","pilot","tree","tracked","parent"):
            f=self._full_fixture()
            args=f["args"]
            if kind=="ordinary":
                args["ordinary_workflow_raw"]+=b"drift\n"
            elif kind=="pilot":
                args["pilot_workflow_raw"]+=b"drift\n"
            elif kind=="tree":
                path=next(iter(args["native_tree"]))
                args["native_tree"][path]=["f"*40,args["native_tree"][path][1]]
            elif kind=="tracked":
                args["source_binding"]["trackedPin4"]=v.pin4(b"foreign")
            else:
                args["source_binding"]["parent"]="d"*40
            with self.subTest(kind=kind),self.assertRaisesRegex(v.Refusal,"live-native-tree-address|live-workflow-source-role|live-binding-source"):
                self._compose(f)
            self.assertEqual(f["calls"],[])

    def test_live_native_file_directory_collision_and_unknown_path(self):
        for bad in ({"src":["a"*40,1],"src/z.hpp":["b"*40,2]},
                    {"src/../z.hpp":["b"*40,2]}):
            with self.assertRaises(v.Refusal):
                v.native_tree_address(bad)


    def test_live_native_mixed_key_typed_before_sort(self):
        with self.assertRaisesRegex(v.Refusal,"path"):
            v.native_tree_address({"src/a.hpp":["a"*40,1],1:["b"*40,2]})

    def test_live_native_component_and_leaf_bounds(self):
        for path in ("/".join(["a"]*(v.LIVE_COMPONENT_CAP+1)),"x"*(v.LIVE_COMPONENT_BYTES+1)):
            with self.assertRaisesRegex(v.Refusal,"live-native-component-bound"):
                v.native_tree_address({path:["a"*40,1]})
        too_many={f"f{i}.hpp":["a"*40,1] for i in range(v.LIVE_LEAF_CAP+1)}
        with self.assertRaisesRegex(v.Refusal,"live-native-roster"):
            v.native_tree_address(too_many)

    def test_live_native_directory_cap(self):
        at_cap={f"d{i}/f.hpp":["a"*40,1] for i in range(v.LIVE_DIRECTORY_CAP-1)}
        self.assertTrue(v.hex_identity(v.native_tree_address(at_cap),v.HEAD))
        at_cap[f"d{v.LIVE_DIRECTORY_CAP}/f.hpp"]=["a"*40,1]
        with self.assertRaisesRegex(v.Refusal,"live-native-directory-cap"):
            v.native_tree_address(at_cap)

    def test_live_binding_invalid_pin_precedes_tree_contact(self):
        f=self._full_fixture();args=f["args"]
        for role in ("ordinaryWorkflowPin4","pilotWorkflowPin4","trackedPin4"):
            bad=copy.deepcopy(args["source_binding"])
            bad[role][0]=True
            with patch.object(v,"native_tree_address",side_effect=AssertionError("unexpected tree contact")):
                with self.assertRaisesRegex(v.Refusal,"pin-shape"):
                    v.require_live_binding(args["event"],args["native_tree"],args["ordinary_workflow_raw"],
                                           args["pilot_workflow_raw"],bad)

if __name__ == "__main__":
    unittest.main()
