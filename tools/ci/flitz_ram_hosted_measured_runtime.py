"""Exact CPython 3.14.4 supplemental measured child operations.

The separate same-event owner stages and independently admits the signed
coverage.py wheel, source modules, runtime and fixed route. This child
never acquires or installs suppliers, emits SQLite/profile files, contacts
providers, or authorizes arbitrary source execution. One fresh process per
neutral or ordinary whole script; no successor on ambiguous trace/memory.
"""
import math
import os
import resource
import sys
import threading
from pathlib import Path


def need(ok):
    if ok is not True:
        raise ValueError("measured-child-contract")


def no_trace():
    return (sys.gettrace() is None and sys.getprofile() is None and
            threading.gettrace() is None and threading.getprofile() is None and
            threading.active_count()==1 and threading.enumerate()==[threading.main_thread()])


def memory_scalar(memory):
    return {"registered":len(memory.used),"opens":memory.opens,"handles":memory.handles,
            "retired":memory.retired,"denied":memory.denied,"active":memory.active is not None,
            "pending":memory.pending is not None,"disk_profile":memory.never_path.exists()}


def hard_unknown():
    # Pinned coverage.py _atexit can otherwise retry an ambiguous close.
    # No cleanup, normal exception unwinding, source/profile result or successor.
    try:
        print("FLITZ_HOSTED_MEASURED_CHILD_UNKNOWN no_successor=YES",flush=True)
    finally:
        os._exit(79)


def guarded(core,body,memory,guard_state):
    try:
        return body()
    except BaseException as exc:
        trace=guard_state[0]
        if (isinstance(exc,core.MeasureUnknown) or memory.unknown or memory.active is not None or
                memory.pending is not None or memory.db is not None or memory.handle is not None or
                (trace is not None and trace.phase!="CLOSED") or not no_trace()):
            hard_unknown()
        raise


def prepare(core,analyser,package,source,wheel,output):
    need(sys.implementation.name=="cpython" and sys.version_info[:3]==(3,14,4) and
         sys.executable=="/usr/bin/python3.14" and sys.platform=="linux" and
         sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0 and
         not any(k.startswith(("COVERAGE_","ACTIONS_ID_TOKEN_REQUEST_")) or
                 k in ("GH_TOKEN","GITHUB_TOKEN","CODECOV_TOKEN") for k in os.environ))
    need(type(source) is type(wheel) is type(output) is type(Path("/")) and source.is_absolute() and
         wheel.is_absolute() and output.is_absolute() and Path.cwd()==source and
         source.resolve(strict=True)==source and wheel.resolve(strict=True)==wheel and output.resolve(strict=True)==output and
         source!=output and source not in output.parents and output not in source.parents and no_trace())
    need(analyser.ROOT==source and analyser.WHEEL==wheel and not any(output.iterdir()))
    memory=core.MemoryCustody(package,wheel,output)
    memory.install()
    return memory


def runtime_neutral(normal,core,adapter,analyser,ledger,package,source,wheel,output,event,actor_pin,progress):
    """Actual invented two-role runtime/trace/memory/whole-case qualification."""
    need(normal.pin_ok(actor_pin))
    fixture=adapter.neutral_fixture(normal)
    refs=[{**r,"role":"MAINTAINED" if r["class"]=="maintained" else "ENTRY"} for r in fixture["source"]]
    inventory={r["path"]:{**r,"bytes":r["pin4"][0],"sha256":r["pin4"][1]} for r in refs}
    need(tuple(inventory)==("sample.py","test_sample.py"))
    memory=prepare(core,analyser,package,source,wheel,output);trace=[None]
    progress("D")
    def run():
        before=analyser.source_check(inventory)
        need(not any(n in sys.modules for n in ("sample","test_sample")))
        progress("E")
        cov=core.configured_coverage(package,source,memory)
        data=memory.check(cov);data.add_arcs({})
        need(data.measured_files()==set())
        rows=analyser.analyse(cov,inventory,before[1])
        need(len(rows)==2)
        baseline=[]
        for ref,row in zip(refs,rows):
            need(row["trace_measured"] is False and row["explicit_zero_hit"] is True)
            arcs=sorted({tuple(a) for a in row["branch_missing_arcs"]+row["branch_exempt_arcs"]})
            base={**ref,"statements":row["statements"],"branch_arcs":[list(a) for a in arcs],
                  "no_branch":row["branch_reporter_no_branch"]}
            need(normal.verify_row(base,row)==(set(),set(),False));baseline.append(base)
        need(analyser.source_check(inventory)==before)
        memory.retire(cov);need(memory.retired==memory.opens==memory.handles==1)
        progress("F")
        cov=core.configured_coverage(package,source,memory)
        guard=core.TraceCustody(source,{"sample.py","test_sample.py"},wheel);trace[0]=guard
        progress("G")
        guard.install();cov.start();guard.begin_script()
        progress("H")
        try:
            natural,case=core.run_exact_script(source,{"entry":"test_sample.py","argv":[],
                   "tests":["Example.test_true"],"expected_skipped":0},ledger)
        finally:
            guard.prepare_stop();cov.stop();guard.finish()
        need(natural==0 and case["state"]=="PASS" and guard.phase=="CLOSED" and no_trace())
        progress("I")
        progress("J")
        rows=analyser.analyse(cov,inventory,before[1]);need(len(rows)==2)
        for base,row in zip(baseline,rows):normal.verify_row(base,row)
        sample=rows[0];need(sample["path"]=="sample.py" and sample["trace_measured"] is True)
        need(core.source_import_snapshot(source,{"entry":"test_sample.py","source_dependencies":["sample.py"]})==["sample.py"])
        need(analyser.source_check(inventory)==before)
        memory.retire(cov);memory.complete(2)
        progress("K")
        scalar=memory_scalar(memory);need(memory.opens==memory.handles==memory.retired==2)
        result={"schema":adapter.NEUTRAL,"event":event,"actor_pin4":actor_pin,
                "fixture_pin4":normal.pin4(normal.wire(fixture)),"source_roles_closed":len(before[1]),
                "ledger_counts":case["counts"],"sample_statements":sample["statements"],
                "sample_hits":sample["hit"],"sample_missing":sample["missing"],
                "sample_possible_arcs":baseline[0]["branch_arcs"],
                "sample_observed_arcs":sample["branch_executed_arcs"],"sample_missing_arcs":sample["branch_missing_arcs"],
                "sample_exempt_arcs":sample["branch_exempt_arcs"],
                "trace_guard":{"starts":guard.starts,"retires":guard.retires,"denied":guard.denied,
                               "single_thread_closed":guard.single_thread() and no_trace()},
                "memory_guard":scalar,"intended_exit":natural,"actual_project":False,"profile":False,"provider":False}
        need(normal.wire(result)==normal.wire(adapter.neutral_expected(normal,event,actor_pin)) and
             not any(output.iterdir()))
        return normal.wire(result)
    return guarded(core,run,memory,trace)


def cpu_bucket(user,system):
    # Finite, coarse diagnostic only; no resource-cap change or result evidence.
    need(type(user) in (float,int) and type(system) in (float,int) and
         math.isfinite(user) and math.isfinite(system) and user>=0 and system>=0)
    total=user+system;need(math.isfinite(total))
    return str(sum(total>=v for v in (90.0,120.0,140.0,160.0,170.0,175.0,178.0,180.0)))


def cpu_bucket_controls():
    good=((0,0,"0"),(89.999,0,"0"),(80,10,"1"),(120,0,"2"),(140,0,"3"),(160,0,"4"),
          (170,0,"5"),(175,0,"6"),(178,0,"7"),(180,0,"8"),(179.9,0.2,"8"))
    need(all(cpu_bucket(a,b)==c for a,b,c in good))
    bad=((True,0),(0,False),(-1,0),(0,-1),(float("nan"),0),(0,float("inf")),(1e308,1e308))
    for a,b in bad:
        try:cpu_bucket(a,b)
        except (ValueError,TypeError,OverflowError):pass
        else:raise ValueError("cpu-bucket-control")
    return len(good)+len(bad)


def validator_mark_tuple(value):
    return type(value) is tuple and len(value)==9 and all(type(x) is int and x>=0 for x in value)


def validator_snapshot_pin(normal,snapshot,paths,expected_count):
    # This is a typed identity of observed marks, not a content hash.
    # Actual validator calls require all161 exact ordered source paths.
    need(type(expected_count) is int and 1<=expected_count<=167 and type(paths) is list and
         len(paths)==expected_count and all(type(p) is str and 0<len(p)<=512 and p.endswith(".py") and
         all(part not in ("",".","..") for part in p.split("/")) for p in paths) and
         paths==sorted(set(paths)) and type(snapshot) is tuple and len(snapshot)==2)
    root,marks=snapshot
    need(validator_mark_tuple(root) and type(marks) is dict and list(marks)==paths and
         all(validator_mark_tuple(marks[p]) for p in paths))
    return normal.pin4(normal.wire({"schema":"flitz-RAM-validator-source-mark-snapshot-v1",
                                    "root":list(root),"roles":[[p,list(marks[p])] for p in paths]}))


def validator_snapshot_controls(normal):
    # Invented scalar marks only, no source path/contact/profile.
    paths=["a.py","z.py"];root=tuple(range(1,10));a=tuple(range(11,20));b=tuple(range(21,30))
    marks={"a.py":a,"z.py":b};original=(root,marks)
    first=validator_snapshot_pin(normal,original,paths,2)
    need(first==validator_snapshot_pin(normal,(tuple(root),dict(marks)),list(paths),2))
    other={**marks,"z.py":(*b[:-1],b[-1]+1)}
    need(first!=validator_snapshot_pin(normal,(root,other),paths,2))
    need(first!=validator_snapshot_pin(normal,((*root[:-1],root[-1]+1),marks),paths,2))
    bad=((original,paths,True),(original,paths,0),(original,paths,162),(original,paths,3),
         (original,list(reversed(paths)),2),(original,["a.py","a.py"],2),(original,["a.py","../z.py"],2),
         (list(original),paths,2),((list(root),marks),paths,2),((root[:-1],marks),paths,2),
         (((True,*root[1:]),marks),paths,2),(((-1,*root[1:]),marks),paths,2),
         ((root,list(marks.items())),paths,2),((root,{"a.py":a}),paths,2),
         ((root,{**marks,"extra.py":b}),paths,2),((root,{"z.py":b,"a.py":a}),paths,2),
         ((root,{**marks,"z.py":(True,*b[1:])}),paths,2),
         ((root,{**marks,"z.py":(-1,*b[1:])}),paths,2),
         ((root,{**marks,"z.py":b[:-1]}),paths,2),
         ((root,{**marks,"z.py":list(b)}),paths,2))
    for args in bad:
        try:validator_snapshot_pin(normal,*args)
        except (ValueError,TypeError):pass
        else:raise ValueError("validator-snapshot-control")
    return 3+len(bad)


def validator_mark_role(analyser,path,row,original):
    # Same pre-body metadata predicates as held(), plus ORIGINAL mark before
    # resolve/repeat path contact, but deliberately NO open,
    # read, digest or content claim. The independent parent performs the
    # complete raw source_check again after the known direct group closes.
    extent=row["bytes"];expected=row["sha256"]
    analyser.need(validator_mark_tuple(original) and type(extent) is int and 0<=extent<=16*1024*1024 and
                  type(expected) is str and analyser.HASH.fullmatch(expected) is not None)
    ancestors=analyser.ancestors(path);st=path.lstat();mark=analyser.mark(st)
    analyser.need(analyser.stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==extent and mark==original)
    analyser.need(path.resolve(strict=True)==path and st.st_uid==os.geteuid() and
                  analyser.stat.S_IMODE(st.st_mode)==0o400 and analyser.mark(path.lstat())==mark and
                  analyser.ancestors(path)==ancestors)
    return mark


def validator_mark_role_controls(analyser):
    # Invented metadata-only path object. A held/body attempt fails the
    # positive control rather than silently granting a mocked digest.
    class Meta:
        def __init__(self,mode=None,nlink=1,uid=None,extent=4,ctime=7):
            self.st_dev=1;self.st_ino=2;self.st_mode=analyser.stat.S_IFREG|0o400 if mode is None else mode
            self.st_nlink=nlink;self.st_uid=os.geteuid() if uid is None else uid;self.st_gid=0
            self.st_size=extent;self.st_ctime_ns=ctime;self.st_mtime_ns=8
    class Node:
        def __init__(self,first,last,canonical=True,forbid_resolve=False):
            self.rows=(first,last);self.calls=0;self.canonical=canonical;self.forbid_resolve=forbid_resolve
        def lstat(self):
            need(self.calls<len(self.rows));row=self.rows[self.calls];self.calls+=1;return row
        def resolve(self,strict):
            if self.forbid_resolve:raise AssertionError("original-mark-drift-resolve-contact")
            need(strict is True);return self if self.canonical else object()
    class Owner:
        stat=analyser.stat;HASH=analyser.HASH;need=staticmethod(analyser.need);mark=staticmethod(analyser.mark)
        def __init__(self,stable=True):self.stable=stable;self.calls=0
        def ancestors(self,path):
            self.calls+=1;return ("invented",1 if self.stable or self.calls==1 else 2)
        def held(self,*args,**kwargs):raise AssertionError("mark-only-body-contact")
    row={"bytes":4,"sha256":"a"*64};m=Meta()
    node=Node(m,m);owner=Owner()
    original=analyser.mark(m)
    need(validator_mark_role(owner,node,row,original)==original and node.calls==owner.calls==2)
    bad=((Node(m,m),{**row,"bytes":True},Owner()),
         (Node(m,m),{**row,"bytes":-1},Owner()),
         (Node(m,m),{**row,"bytes":16*1024*1024+1},Owner()),
         (Node(m,m),{**row,"sha256":"bad"},Owner()),
         (Node(Meta(mode=analyser.stat.S_IFLNK|0o400),m),row,Owner()),
         (Node(Meta(nlink=2),m),row,Owner()),
         (Node(Meta(uid=os.geteuid()+1),m),row,Owner()),
         (Node(Meta(mode=analyser.stat.S_IFREG|0o600),m),row,Owner()),
         (Node(Meta(extent=5),m),row,Owner()),
         (Node(m,m,False),row,Owner()),
         (Node(m,Meta(ctime=9)),row,Owner()),
         (Node(m,m),row,Owner(False)))
    for path,item,own in bad:
        try:validator_mark_role(own,path,item,original)
        except (ValueError,TypeError):pass
        else:raise ValueError("validator-mark-role-control")
    # Changed original mark must refuse after the very first lstat, without
    # resolving or repeating the path. Malformed original never contacts it.
    node=Node(m,m,forbid_resolve=True);owner=Owner()
    try:validator_mark_role(owner,node,row,analyser.mark(Meta(ctime=9)))
    except ValueError:need(node.calls==1 and owner.calls==1)
    else:raise ValueError("validator-original-mark-refusal")
    node=Node(m,m,forbid_resolve=True);owner=Owner()
    try:validator_mark_role(owner,node,row,(*original[:-1],True))
    except ValueError:need(node.calls==owner.calls==0)
    else:raise ValueError("validator-original-mark-type-refusal")
    return 3+len(bad)


def validator_source_mark_check(analyser,inventory,before,progress):
    # Complete marks/roster immediately after memory retirement. This does
    # NOT replace the parent's independent raw post-close source_check.
    need(type(inventory) is dict and len(inventory)==167 and list(inventory)==sorted(inventory) and
         type(before) is tuple and len(before)==2 and list(before[1])==list(inventory))
    rootmark = analyser.directory(analyser.ROOT, True)
    need(rootmark==before[0])
    progress("W")
    expected_dirs = {analyser.ROOT}
    for path in inventory:
        q = analyser.ROOT / path
        expected_dirs.update(x for x in q.parents if x.is_relative_to(analyser.ROOT))
    found_files = set()
    found_dirs = {analyser.ROOT}
    todo = [analyser.ROOT]
    while todo:
        current = todo.pop()
        analyser.directory(current, True)
        for q in current.iterdir():
            analyser.need(len(found_files) + len(found_dirs) <= analyser.MAX_NATIVE_ROWS and q.is_relative_to(analyser.ROOT))
            st = q.lstat()
            if analyser.stat.S_ISDIR(st.st_mode):
                analyser.need(q in expected_dirs and q not in found_dirs)
                found_dirs.add(q)
                todo.append(q)
            else:
                analyser.need(analyser.stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                role = q.relative_to(analyser.ROOT).as_posix()
                analyser.need(role in inventory and role not in found_files)
                found_files.add(role)
    analyser.need(found_files == set(inventory) and found_dirs == expected_dirs and analyser.directory(analyser.ROOT, True) == rootmark)
    progress("X")
    marks = {}
    for path, row in inventory.items():
        progress("a")
        stamp = validator_mark_role(analyser,analyser.ROOT/path,row,before[1][path])
        progress("b")
        analyser.need(stamp==before[1][path])
        marks[path] = stamp
        progress("c")
    analyser.need(analyser.directory(analyser.ROOT,True)==rootmark and (rootmark,marks)==before)
    progress("Y")
    return rootmark, marks


def measured_route(normal,core,analyser,ledger,package,source,wheel,output,admission,slot,progress):
    """One exact admitted current whole script; no parent proof or compact union here."""
    need(type(admission) is dict and slot in admission["contracts"])
    plan=admission["plan"];reviewed=admission["reviewed"];contract=admission["contracts"][slot]
    route=core.direct_contract(normal,plan,reviewed,contract,normal.pin4(contract))
    need(route["slot_id"]==slot)
    diagnostic=slot=="ordinary-coverage-validator"
    if diagnostic:
        need(cpu_bucket_controls()==18 and validator_snapshot_controls(normal)==23 and validator_mark_role_controls(analyser)==15)
    inv={r["path"]:{**r,"bytes":r["pin4"][0],"sha256":r["pin4"][1]} for r in plan["inventory"]}
    memory=prepare(core,analyser,package,source,wheel,output);trace=[None]
    progress("D")
    def run():
        before=analyser.source_check(inv)
        progress("E")
        baseline=core.normalized_static(normal,plan,reviewed,package,analyser,source,inv,before[1],wheel,memory)
        need(memory.retired==memory.opens==memory.handles==1)
        progress("F")
        progress("G")
        result=core.measure_one(normal,plan,reviewed,baseline,package,analyser,ledger,source,inv,before[1],wheel,
                 contract,normal.pin4(contract),admission["static_baseline_raw"],admission["static_baseline_pin4"],memory)
        memory.complete(2)
        progress("K")
        progress("N")
        if diagnostic:
            usage=resource.getrusage(resource.RUSAGE_SELF)
            progress(cpu_bucket(usage.ru_utime,usage.ru_stime))
            after=validator_source_mark_check(analyser,inv,before,progress)
        else:
            after=analyser.source_check(inv)
        progress("T")
        need(after==before)
        if diagnostic:snapshot=validator_snapshot_pin(normal,after,list(inv),167)
        progress("U")
        need(no_trace())
        progress("V")
        need(not any(output.iterdir()))
        progress("O")
        if result["natural_rc"]:
            need(result["observation"] is None)
            progress("P")
            if diagnostic:
                return {"natural_rc":result["natural_rc"],"ledger":result["ledger"],"observation":None,
                        "memory_guard":memory_scalar(memory),"validator_source_mark_snapshot_pin4":snapshot}
            return {"natural_rc":result["natural_rc"],"ledger":result["ledger"],"observation":None,
                    "memory_guard":memory_scalar(memory)}
        need(memory.opens==memory.handles==memory.retired==2 and result["observation"] is not None)
        progress("P")
        # This is only a candidate, not an accepted observation. The parent
        # must independently full-read the same source after known closure
        # and verify this exact canonical mark snapshot before acceptance.
        if diagnostic:
            return {"natural_rc":0,"ledger":result["ledger"],"observation":result["observation"],
                    "normalized_baseline":baseline,"memory_guard":memory_scalar(memory),
                    "final_source_import_snapshot":result["final_source_import_snapshot"],
                    "validator_source_mark_snapshot_pin4":snapshot}
        return {"natural_rc":0,"ledger":result["ledger"],"observation":result["observation"],
                "normalized_baseline":baseline,"memory_guard":memory_scalar(memory),
                "final_source_import_snapshot":result["final_source_import_snapshot"]}
    return guarded(core,run,memory,trace)
