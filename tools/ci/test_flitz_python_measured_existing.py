"""Invented controls for the shared ordinary direct measurement source.
No product, supplier wheel, profile, or provider execution.
"""
import copy
import types
import hashlib
import unittest
from pathlib import Path
from unittest import mock

import flitz_python_hosted_normalized_union as normal
import flitz_python_unittest_ledger as ledger
import flitz_python_measured_existing as core


def fixture(embedded=False):
    identity={"repo":"strmt7/FlitzRAM","head":"1"*40,"tree":"2"*40,"run_id":91,"run_attempt":1,
              "runner_image":"20261220.41.1","python":"cpython-3.14.4","wheel_pin4":normal.WHEEL_PIN4,
              "mode":normal.MODE,"tool_qualification_sha256":"3"*64}
    bodies={"m.py":b"x=1\nif x: pass\n\n","test_m.py":b"x=1\n"}
    roles=[{"path":p,"class":"maintained" if p=="m.py" else "test",
            "role":"MAINTAINED" if p=="m.py" else "ENTRY","pin4":normal.pin4(v),
            "physical_lines":len(v.splitlines())} for p,v in sorted(bodies.items())]
    entry="m.py" if embedded else "test_m.py"
    doc={"schema":"flitz-hosted-existing-ordinary-direct-script-contract-v1","identity":identity,
         "slot_id":"ordinary-m001","entry":entry,"entry_pin4":next(x["pin4"] for x in roles if x["path"]==entry),
         "argv":["--self-test"] if embedded else [],"tests":["Example.test_a","Example.test_b"],
         "expected_skipped":0,"workflow":".github/workflows/ci.yml","workflow_pin4":normal.pin4(b"invented-workflow"),
         "ordinary_command":"python3 "+entry,"ordinary_job":"ordinary","ordinary_line":42,
         "source_dependencies":[] if embedded else ["m.py"],
         "source_contract_pin4":normal.pin4(b"invented-source-contract")}
    raw=normal.wire(doc)
    slot={"slot_id":"ordinary-m001","entry_path":entry,"helper_paths":[],
          "kind":"EMBEDDED_UNITTEST_SELFTEST" if embedded else "UNITTEST_SCRIPT","source_route_id":"ordinary",
          "entry_contract_pin4":normal.pin4(raw),"fixture_contract_pin4":normal.pin4(b"invented-fixture"),
          "expected_registered":2,"expected_skipped":0,"expected_custom_checks":None,"expected_marker_sha256":None}
    slots=[slot]
    if embedded:
        slots.append(dict(slot,slot_id="ordinary-m002",entry_path="test_m.py",kind="EXTERNAL_CONSUMER",
                          expected_registered=None,expected_skipped=None))
    plan={"schema":normal.PLAN,"identity":identity,"inventory":roles,"slots":slots}
    reviewed=dict(plan,schema=normal.AUTHORITY)
    files=[]
    for row in roles:
        files.append(dict(row,statements=[1,2] if row["path"]=="m.py" else [1],
                          branch_arcs=[[2,-1],[2,3]] if row["path"]=="m.py" else [],no_branch=[]))
    baseline={"schema":normal.BASELINE,"identity":identity,"plan_sha256":normal.digest(normal.wire(plan)),"files":files}
    static={k:v for k,v in (("schema","flitz-hosted-python-static-denominator-observed-v1"),("repo","FlitzRAM"),("head",identity["head"]),("tree",identity["tree"]),
                            ("scope","CURRENT_TRACKED_PYTHON"),("authority_sha256","4"*64),
                            ("native_pin4",normal.pin4(b"invented-native")),("neutral_only_controls",0),
                            ("complete_classified_tracked_python_inventory",True),("complete_maintained_test_python_static_mapping",True),
                            ("complete_all_tracked_python_static_mapping",True),("metadata_only",[]),
                            ("metadata_only_nonmaintained_roles",0),("tracked_python_roles",len(files)),
                            ("mapped_maintained_test_roles",len(files)))}
    static["tool"]={"name":"coverage.py","python":"CPython 3.14.4","version":"7.18.1",
                    "wheel_bytes":normal.WHEEL_PIN4[0],"wheel_sha256":normal.WHEEL_PIN4[1],
                    "branch_semantics":"COVERAGE_7_18_1_REPORTER_TRANSLATED_ARCS"}
    static.update({k:False for k in ("source_execution","source_import","test_execution","profile","provider","native_scope","whole_project_coverage")})
    static["files"]=[{**{k:r[k] for k in ("path","class","pin4","physical_lines","statements")},
                      "possible_branch_arcs":r["branch_arcs"],"reporter_no_branch":r["no_branch"],
                      "reporter_exempt_at_empty_data":[],"state":"MAPPED_STATIC",
                      "observed_statement_hits":[],"observed_branch_arcs":[],"trace_measured":False} for r in files]
    static["totals"]={c:{"roles":1,"mapped_roles":1,"no_executable_roles":0,
                         "statements":2 if c=="maintained" else 1,
                         "possible_branch_arcs":2 if c=="maintained" else 0,
                         "reporter_exempt_at_empty_data":0,"observed_statement_hits":0,"observed_branch_arcs":0}
                      for c in ("maintained","test")}
    return plan,reviewed,doc,baseline,static,bodies


class OrdinaryCoreControls(unittest.TestCase):
    def contract(self, plan, reviewed, doc, approved=None):
        raw=normal.wire(doc)
        return core.direct_contract(normal,plan,reviewed,raw,approved or normal.pin4(raw))

    def test_exact_whole_direct_contract(self):
        plan,reviewed,doc,_,_,_=fixture()
        self.assertEqual(self.contract(plan,reviewed,doc),doc)

    def test_maintained_embedded_selftest_not_reclassified(self):
        plan,reviewed,doc,_,_,_=fixture(True)
        self.assertEqual(self.contract(plan,reviewed,doc),doc)
        self.assertEqual(plan["inventory"][0]["class"],"maintained")

    def test_forged_contract_pin_refused(self):
        plan,reviewed,doc,_,_,_=fixture()
        with self.assertRaises(ValueError):
            self.contract(plan,reviewed,doc,normal.pin4(b"wrong"))

    def test_new_supplied_route_not_existing_authority(self):
        plan,reviewed,doc,_,_,_=fixture()
        with self.assertRaises(ValueError):
            self.contract(plan,reviewed,dict(doc,tests=["Example.test_a"]))

    def test_extra_argv_and_workflow_escape_refused(self):
        plan,reviewed,doc,_,_,_=fixture()
        for change in ({"argv":["-k","a"]},{"workflow":".github/workflows/../outside.yml"}):
            y=dict(doc,**change);z=copy.deepcopy(plan);z["slots"][0]["entry_contract_pin4"]=normal.pin4(normal.wire(y))
            with self.assertRaises(ValueError):
                self.contract(z,dict(z,schema=normal.AUTHORITY),y)

    def parity(self, plan, reviewed, baseline, static):
        raw=normal.wire(static)
        return core.static_parity(normal,plan,reviewed,baseline,raw,normal.pin4(raw))

    def test_full_same_current_static_geometry(self):
        plan,reviewed,_,baseline,static,_=fixture()
        self.assertTrue(self.parity(plan,reviewed,baseline,static))

    def test_missing_role_changed_arc_or_stale_commit_refused(self):
        plan,reviewed,_,baseline,static,_=fixture()
        for change in ("missing","arc","head"):
            x=copy.deepcopy(static)
            if change=="missing":x["files"].pop()
            elif change=="arc":x["files"][0]["possible_branch_arcs"][0][1]=-2
            else:x["head"]="4"*40
            with self.assertRaises(ValueError):
                self.parity(plan,reviewed,baseline,x)

    def test_static_only_cannot_carry_observed_credit(self):
        plan,reviewed,_,baseline,static,_=fixture()
        for change in ("test_execution","hit","measured"):
            x=copy.deepcopy(static)
            if change=="test_execution":x["test_execution"]=True
            elif change=="hit":x["files"][0]["observed_statement_hits"]=[1]
            else:x["files"][0]["trace_measured"]=True
            with self.assertRaises(ValueError):
                self.parity(plan,reviewed,baseline,x)

    def test_source_join_exact_bytes_and_marks(self):
        plan,_,_,_,_,bodies=fixture();source=Path("/source")
        inventory={r["path"]:{"bytes":r["pin4"][0],"sha256":r["pin4"][1],"class":r["class"],
                               "physical_lines":r["physical_lines"]} for r in plan["inventory"]}
        marks={p:(i,2,3) for i,p in enumerate(bodies)}
        class Invented:
            ROOT=source
            def held(self,path,size,sha,keep,limit):
                body=bodies[path.name]
                return hashlib.sha256(body).hexdigest(),body,marks[path.name]
        analyser=Invented()
        core.source_joins(normal,plan,analyser,source,inventory,marks)
        bad=dict(marks);bad["m.py"]=(9,2,3)
        with self.assertRaises(ValueError):
            core.source_joins(normal,plan,analyser,source,inventory,bad)

    def test_whole_direct_ledger_callbacks_and_omission_refusal(self):
        # Invented suite callbacks only. Actual normal runpy+wheel qualification
        # on the named runtime is a separate protected child, not this control.
        class Example(unittest.TestCase):
            def test_a(self):pass
            def test_b(self):pass
        Example.__module__="__main__";Example.__qualname__="Example"
        route={"entry":"test_m.py","argv":[],"tests":["Example.test_a","Example.test_b"],"expected_skipped":0}
        def runner(names):
            def invented(path,run_name):
                self.assertEqual(run_name,"__main__")
                result=unittest.TextTestRunner().run(unittest.TestSuite(Example(n) for n in names))
                raise SystemExit(0 if result.wasSuccessful() else 1)
            return invented
        original=unittest.TextTestRunner
        with mock.patch.object(core.Path,"cwd",return_value=Path("/source")), mock.patch.object(core.runpy,"run_path",runner(("test_a","test_b"))):
            rc,record=core.run_exact_script(Path("/source"),route,ledger)
        self.assertEqual(rc,0)
        self.assertEqual(record["counts"]["passed"],2)
        with mock.patch.object(core.Path,"cwd",return_value=Path("/source")), mock.patch.object(core.runpy,"run_path",runner(("test_a",))):
            with self.assertRaises(ValueError):
                core.run_exact_script(Path("/source"),route,ledger)
        self.assertIs(unittest.TextTestRunner,original)


    def test_dependency_unknown_or_entry_duplicate_refused(self):
        plan,reviewed,doc,_,_,_=fixture()
        for deps in (["other.py"],["test_m.py"],["m.py","m.py"]):
            y=dict(doc,source_dependencies=deps);z=copy.deepcopy(plan);z["slots"][0]["entry_contract_pin4"]=normal.pin4(normal.wire(y))
            with self.assertRaises(ValueError):
                self.contract(z,dict(z,schema=normal.AUTHORITY),y)

    def test_final_source_import_snapshot_is_exact_and_safe(self):
        source=Path("/source");_,_,doc,_,_,_=fixture()
        mod=types.ModuleType("invented_good");mod.__file__="/source/m.py"
        bad=types.ModuleType("invented_bad");bad.__file__="/source/not_allowed.py"
        with mock.patch.dict(core.sys.modules,{"invented_good":mod}):
            self.assertEqual(core.source_import_snapshot(source,doc),["m.py"])
            with mock.patch.dict(core.sys.modules,{"invented_bad":bad}):
                with self.assertRaises(ValueError):core.source_import_snapshot(source,doc)

    def test_explicit_metadata_only_mismatch_refused(self):
        plan,reviewed,_,baseline,static,_=fixture()
        for key,value in (("metadata_only",["other.py"]),("complete_all_tracked_python_static_mapping",False),("tracked_python_roles",3)):
            x=dict(static,**{key:value})
            with self.assertRaises(ValueError):self.parity(plan,reviewed,baseline,x)


    def test_hosted_static_current_schema_runtime_and_tool_exact(self):
        plan,reviewed,_,baseline,static,_=fixture()
        for key,value in (("schema","flitz-whole-python-static-denominator-observed-v1"),
                          ("scope","INVENTED_NEUTRAL"),("neutral_only_controls",1)):
            with self.assertRaises(ValueError):
                self.parity(plan,reviewed,baseline,dict(static,**{key:value}))
        for key,value in (("python","CPython 3.13.5"),("version","7.18.0"),("wheel_bytes",1)):
            bad=copy.deepcopy(static);bad["tool"][key]=value
            with self.assertRaises(ValueError):self.parity(plan,reviewed,baseline,bad)
        other=copy.deepcopy(plan);other["identity"]["python"]="cpython-3.15.3"
        b=copy.deepcopy(baseline);b["identity"]=other["identity"];b["plan_sha256"]=normal.digest(normal.wire(other))
        with self.assertRaises(ValueError):self.parity(other,dict(other,schema=normal.AUTHORITY),b,static)

    def test_static_boolean_line_and_totals_refused(self):
        plan,reviewed,_,baseline,static,_=fixture()
        bad=copy.deepcopy(static);bad["files"][0]["statements"][0]=True
        with self.assertRaises(ValueError):self.parity(plan,reviewed,baseline,bad)
        bad=copy.deepcopy(static);bad["totals"]["test"]["roles"]=True
        with self.assertRaises(ValueError):self.parity(plan,reviewed,baseline,bad)

    def test_static_exemptions_and_explicit_empty_scope(self):
        plan,reviewed,_,baseline,static,_=fixture()
        b=copy.deepcopy(baseline);s=copy.deepcopy(static)
        b["files"][0]["no_branch"]=[2];s["files"][0]["reporter_no_branch"]=[2]
        s["files"][0]["reporter_exempt_at_empty_data"]=[[2,-1],[2,3]]
        s["totals"]["maintained"]["reporter_exempt_at_empty_data"]=2
        self.assertTrue(self.parity(plan,reviewed,b,s))
        bad=copy.deepcopy(s);bad["files"][0]["reporter_exempt_at_empty_data"]=[]
        with self.assertRaises(ValueError):self.parity(plan,reviewed,b,bad)
        b=copy.deepcopy(baseline);s=copy.deepcopy(static)
        b["files"][1]["statements"]=[];s["files"][1]["statements"]=[];s["files"][1]["state"]="NO_EXECUTABLE_STATEMENTS"
        s["totals"]["test"].update(mapped_roles=0,no_executable_roles=1,statements=0)
        self.assertTrue(self.parity(plan,reviewed,b,s))

    def test_trace_transition_exact_supplier_code_and_phase(self):
        start,retire,foreign=object(),object(),object()
        self.assertEqual(core.trace_transition("sys.settrace","START",start,start,retire),"START")
        self.assertEqual(core.trace_transition("sys.settrace","STOP",retire,start,retire),"RETIRE")
        for phase,caller in (("RUN",start),("RUN",retire),("START",foreign),("STOP",foreign),("STOP",start),("READY",start),("CLOSED",retire)):
            self.assertEqual(core.trace_transition("sys.settrace",phase,caller,start,retire),"DENY")
        for event in ("sys.setprofile","sys.addaudithook"):
            self.assertEqual(core.trace_transition(event,"RUN",start,start,retire),"DENY")
        self.assertEqual(core.trace_transition("sys._getframe","RUN",foreign,start,retire),"OTHER")

    def test_reviewed_exec_path_exact_and_foreign(self):
        s=Path("/source");a={"m.py","test_m.py"}
        self.assertTrue(core.reviewed_exec_path("/source/m.py",s,a))
        self.assertTrue(core.reviewed_exec_path("/stdlib.py",s,a))
        self.assertTrue(core.reviewed_exec_path("/source-other/neutral.py",s,a))
        for bad in ("/source","/source/other.py","/source/../source/m.py",None):
            self.assertFalse(core.reviewed_exec_path(bad,s,a))

    def test_trace_concurrency_denial_sticky_even_if_caught(self):
        # Invented object state, no audit-hook install, no thread or actual trace.
        guard=object.__new__(core.TraceCustody);guard.denied=0
        for _ in range(2):
            with self.assertRaises(core.MeasureUnknown):guard.block()
        self.assertEqual(guard.denied,2)


    def test_exact_native_thread_start_audit_names_sticky_without_launch(self):
        # Direct invented audit callback events only. CPython 3.14.4 emits
        # these before native thread birth (including already-cached aliases).
        guard=object.__new__(core.TraceCustody);guard.denied=0
        guard.start_code=object();guard.retire_code=object()
        for phase in ("READY","START","RUN","STOP","CLOSED"):
            guard.phase=phase
            for event in ("_thread.start_new_thread","_thread.start_joinable_thread"):
                self.assertEqual(core.trace_transition(event,phase,object(),guard.start_code,guard.retire_code),"DENY")
                with self.assertRaises(core.MeasureUnknown):guard.audit(event,())
        self.assertEqual(guard.denied,10)


    def test_exact_memory_uri_and_foreign_disk_refusal(self):
        uri="file:coverage-12345678-1234-4abc-8abc-123456789abc?mode=memory&cache=shared"
        self.assertTrue(core.memory_uri_allowed(uri,uri,True))
        for bad in (":memory:", "/out/.coverage", uri+"x", uri.replace("4abc","3abc"), uri.replace("8abc","7abc")):
            self.assertFalse(core.memory_uri_allowed(bad,uri,True))
            self.assertFalse(core.memory_uri_allowed(bad,bad,True))
        self.assertFalse(core.memory_uri_allowed(uri,uri,1))

    def memory_invented(self,fail=False):
        uri="file:coverage-12345678-1234-4abc-8abc-123456789abc?mode=memory&cache=shared"
        class Handle: pass
        class DB:
            def __init__(self):
                self.filename=uri;self.no_disk=True;self.read_only=False;self.con=None;self.nest=0
            def _connect(self,m,first=True,second=True):
                if first:m.audit("sqlite3.connect",(uri,))
                h=Handle()
                if second:m.audit("sqlite3.connect/handle",(h,))
                if first and second:self.con=h
        class Data:
            def __init__(self):
                self._filename=uri;self._no_disk=True;self._dbs={};self.calls=0
            def measured_files(self):return set()
            def close(self,force=False):
                self.calls+=1
                if not force or fail:raise OSError("invented-close")
                for db in self._dbs.values():db.con=None
                self._dbs={}
        class Coverage:
            def __init__(self):
                self._data=Data();self._no_disk=True;self._started=False
            def get_data(self):return self._data
        class Never:
            def exists(self):return False
            def is_symlink(self):return False
        m=object.__new__(core.MemoryCustody)
        m.package=types.SimpleNamespace(Coverage=Coverage,CoverageData=Data);m.never_path=Never()
        m.active=None;m.used=set();m.retired=m.denied=m.probes=0;m.unknown=False;m.installed=True
        m.dbtype=DB;m.connect_code=DB._connect.__code__;m.handle_type=Handle;m.tid=core.threading.get_ident()
        m.pending=m.db=m.handle=None;m.opens=m.handles=0
        return m,Coverage(),uri

    def test_memory_owner_exact_open_and_retire_then_reuse_refused(self):
        m,c,uri=self.memory_invented();self.assertIs(m.register(c),c._data)
        db=m.dbtype();c._data._dbs[m.tid]=db;db._connect(m)
        self.assertEqual(m.opens,m.handles);self.assertEqual(m.handles,1);self.assertIs(m.handle,db.con)
        m.retire(c);m.complete(1);self.assertEqual(c._data.calls,1);self.assertIsNone(db.con)
        with self.assertRaises(core.MeasureUnknown):m.register(c)
        self.assertTrue(m.unknown)

    def test_memory_foreign_audit_and_failed_close_sticky(self):
        m,c,uri=self.memory_invented();m.register(c)
        with self.assertRaises(core.MeasureUnknown):m.audit("sqlite3.connect",("/unexpected.db",))
        self.assertTrue(m.unknown);self.assertEqual(m.denied,1)
        m,c,uri=self.memory_invented(True);m.register(c)
        with self.assertRaisesRegex(core.MeasureUnknown,"retirement-ambiguous"):m.retire(c)
        self.assertTrue(m.unknown);self.assertIsNotNone(m.active);self.assertEqual(m.retired,0)
        with self.assertRaises(core.MeasureUnknown):m.register(c)

    def test_memory_direct_same_uri_and_unpaired_handle_refused(self):
        m,c,uri=self.memory_invented();m.register(c)
        with self.assertRaises(core.MeasureUnknown):m.audit("sqlite3.connect",(uri,))
        self.assertTrue(m.unknown);self.assertEqual(m.opens,0)
        m,c,uri=self.memory_invented();m.register(c)
        db=m.dbtype();c._data._dbs[m.tid]=db
        with self.assertRaises(core.MeasureUnknown):db._connect(m,first=False)
        self.assertTrue(m.unknown);self.assertEqual(m.handles,0)

    def test_memory_missing_handle_sticky_before_close(self):
        m,c,uri=self.memory_invented();m.register(c)
        db=m.dbtype();c._data._dbs[m.tid]=db;db._connect(m,second=False)
        self.assertEqual(m.opens,1);self.assertEqual(m.handles,0);self.assertIsNotNone(m.pending)
        with self.assertRaises(core.MeasureUnknown):m.retire(c)
        self.assertTrue(m.unknown);self.assertEqual(c._data.calls,0);self.assertIsNotNone(m.active)


if __name__=="__main__":
    unittest.main()
