"""Invented controls for the hosted Fixed7 independent owner; no real host or archive."""
import copy
import hashlib
import os
import stat
import unittest
from pathlib import Path
from unittest.mock import patch
import flitz_ram_fixed7_hosted_owner as o


def package_fixture():
    return b"\n\n".join(("Package: "+name+"\nArchitecture: "+
        ("all" if name=="ca-certificates" else "amd64")+"\nStatus: install ok installed\nVersion: "+version+
        "\nDescription: invented\n continuation").encode() for name,version in o.ROLE_PACKAGES.items())+b"\n"


def marks():
    return (os.makedev(8,1),123,stat.S_IFREG|0o644,0,0,1,7,10,11)


def source_native_fixture():
    maintained=[f"src/p{i:03}.hpp" for i in range(225)]+[f"src/s{i}.hlsl" for i in range(4)]
    py_m=[f"tools/p{i:03}.py" for i in range(98)]
    py_t=[f"tools/test_{i:03}.py" for i in range(69)]
    rows=[];native={};inv={}
    for path in sorted(maintained+py_m+py_t+["README.md"]):
        kind="maintained" if path in maintained or path in py_m else "test" if path in py_t else "suffix-exempt"
        language="native" if path in maintained else "python" if path in py_m+py_t else None
        pin=o.pin4(path.encode())
        native[path]=[pin[2],len(path)]
        rows.append({"path":path,"mode":"100644","git":pin[2],"language":language,"class":kind})
        if language is not None:
            inv[path]={"path":path,"git":pin[2],"class":kind,"language":language,"native_bytes":len(path)}
    event={"head":"a"*40,"tree":"b"*40}
    universe={"head":event["head"],"tree":event["tree"],"all_tracked_head_index_exact":True,
              "rows":rows,"tracked":len(rows),"classified":len(inv),"suffix_exempt":1}
    role_map={"repo":"FlitzRAM","metadata_only":[],"roles":[{"path":p,"class":
              "maintained" if p in py_m else "test"} for p in sorted(py_m+py_t)]}
    return native,universe,inv,{p:inv[p] for p in maintained},event,role_map


def authority_fixture():
    run=11;fixed=12
    event={"repo":o.REPO,"repoId":o.REPO_ID,"head":"a"*40,"tree":"b"*40,"parent":o.NEXT_PARENT,
           "event":"push","ref":"refs/heads/main","ordinaryRun":run,"fixed7Run":fixed,"attempt":1,
           "fixed7Job":201,"image":o.PROFILE_IMAGE}
    def row(i,name,lane=None):
        d={"name":name,"id":i,"bytes":100+i,"sha256":hashlib.sha256(str(i).encode()).hexdigest()}
        if lane is not None:d["lane"]=lane
        return d
    lanes=[f"linux-x{i:02}" for i in range(43)]
    ordinary=[row(1000+i,f"flitz-coverage-{lane}-{run}-1",lane) for i,lane in enumerate(lanes)]
    durable=row(1043,"flitz-ram-ordinary-line-union-11-1","DURABLE")
    pilot=row(1044,"flitz-ram-fixed7-zero-12-1")
    a={"schema":"flitzram-hosted-fixed7-ordinary-authority-v1","identity":event,"nativeTree":{},
       "buildRows":[{"lane":lane,"job":301+i,"producerConclusion":"success","artifactConclusion":"success"} for i,lane in enumerate(lanes)],
       "summaryJob":202,"ordinaryArtifacts":ordinary,"durableArtifact":durable,"pilotArtifact":pilot,
       "pilotMarkers":{},"durableMarker":{},"rawLogsPersisted":False,"providerUploaded":False,"artifactBodiesRead":False}
    return a,{"head":event["head"],"run":run,"attempt":1},event["tree"]


class HostedOwnerControls(unittest.TestCase):
    def test_exact_package_status_and_wrong_version(self):
        raw=package_fixture();got=o.installed_package_rows(raw)
        self.assertEqual(len(got),len(o.ROLE_PACKAGES))
        for name,version in o.ROLE_PACKAGES.items():self.assertEqual(got[name][1],version)
        with self.assertRaises(o.Refusal):
            o.installed_package_rows(raw.replace(o.CA_VERSION.encode(),b"old"))

    def test_package_critical_case_duplicate_and_continuation(self):
        raw=package_fixture()
        for bad in (raw.replace(b"Architecture: amd64",b"Architecture: amd64\narchitecture: amd64",1),
                    raw.replace(b"Status: install ok installed",b"Status: install ok installed\n other",1),
                    raw.replace(b"Version:",b"Version:\x00",1)):
            with self.assertRaises(o.Refusal):o.installed_package_rows(bad)

    def test_package_conffiles_canonical_multiline(self):
        raw=package_fixture();baseline=o.installed_package_rows(raw)
        rows=(b"Conffiles:\n /etc/one "+b"a"*32+b"\n /etc/two words "+b"b"*32+b" obsolete\n"+
              b" /etc/three "+b"c"*32+b" remove-on-upgrade\n"+
              b" /etc/four "+b"d"*32+b" obsolete remove-on-upgrade\n")
        self.assertEqual(o.installed_package_rows(raw.replace(b"Description:",rows+b"Description:",1)),baseline)
        self.assertEqual(o.installed_package_rows(raw+rows),baseline)

    def test_package_conffiles_header_and_complete_rows(self):
        raw=package_fixture();row=b" /etc/one "+b"a"*32+b"\n"
        for fragment,reason in (
            (b"Conffiles:\n","stock-package-conffile-empty"),
            (b"Conffiles: \n"+row,"stock-package-conffile-header"),
            (b"Conffiles: inline\n"+row,"stock-package-conffile-header"),
            (b"conffiles:\n"+row,"stock-package-conffile-header"),
            (b"Conffiles:\n"+row+b"conffiles:\n"+row,"stock-package-field-duplicate"),
            (b"Conffiles:\n"+row+row,"stock-package-conffile-duplicate"),
        ):
            with self.assertRaisesRegex(o.Refusal,reason):
                o.installed_package_rows(raw.replace(b"Description:",fragment+b"Description:",1))

    def test_package_conffiles_bad_continuations_and_other_fields(self):
        raw=package_fixture();good=b" /etc/one "+b"a"*32
        for line in (b"\t/etc/one "+b"a"*32,b" / "+b"a"*32,
                     b" relative "+b"a"*32,b" /etc/one "+b"a"*31,
                     b" /etc/one "+b"A"*32,good+b" foreign",good+b" remove-on-upgrade obsolete",b" "):
            with self.assertRaisesRegex(o.Refusal,"stock-package-conffile-row"):
                o.installed_package_rows(raw.replace(b"Description:",b"Conffiles:\n"+line+b"\nDescription:",1))
        for bad,reason in (
            (raw.replace(b"Version: ",b"Version:",1),"stock-package-field-value"),
            (raw.replace(b"Description:",b"Invented:\nDescription:",1),"stock-package-field-value"),
            (raw.replace(b"Description:",b"Bad Field: value\nDescription:",1),"stock-package-field-name"),
        ):
            with self.assertRaisesRegex(o.Refusal,reason):o.installed_package_rows(bad)

    def test_package_md5_strict_rows(self):
        digest=b"a"*32;raw=digest+b"  usr/bin/git\n"
        self.assertEqual(o.package_md5_rows(raw),{"usr/bin/git":"a"*32})
        for bad in (raw+raw,digest+b"  ../git\n",raw.replace(b"  ",b"\t"),raw[:-1]):
            with self.assertRaises(o.Refusal):o.package_md5_rows(bad)

    def test_local_service_unique_not_root_or_other(self):
        p=b"root:x:0:0:root:/root:/bin/sh\nsystemd-resolve:x:989:989:a:/nonexistent:/usr/sbin/nologin\n"
        g=b"root:x:0:\nsystemd-resolve:x:989:\n"
        self.assertEqual(o.local_service_identity(p,g),(989,989))
        for bad in (p.replace(b":989:989:",b":0:0:"),p.replace(b":989:989:",b":988:989:"),
                    p+b"foreign:x:989:989:a:/x:/x\n"):
            with self.assertRaises(o.Refusal):o.local_service_identity(bad,g)

    def test_stock_shape_nonwrite_and_link_scope(self):
        m=marks();self.assertIsNone(o.stock_shape(m,False,{(0,0)},10))
        self.assertEqual(o.STOCK_EXEC_SHA,{o.STOCK_CP:"be9a2a5eada8c89c1c399fdfb8397179e877c20d8db0739c802f726d4d0e69fd",
            o.STOCK_GIT:"8fb7c4c2a0e5ec847626098c2a375ff01d6a9e5f81352e3ae56f30b41ec850cd"})
        for path,sha in o.STOCK_EXEC_SHA.items():
            self.assertTrue(o.exact_stock_exec(path,sha))
            with self.assertRaisesRegex(o.Refusal,"stock-exact-reviewed-executable"):
                o.exact_stock_exec(path,"a"*64)
        with self.assertRaises(o.Refusal):o.exact_stock_exec(Path("/foreign"),"a"*64)
        self.assertIsNone(o.stock_shape(m[:5]+(2,)+m[6:],False,{(0,0)},10,True))
        for bad in (m[:2]+(stat.S_IFREG|0o666,)+m[3:],m[:3]+(7,7)+m[5:],
                    m[:5]+(2,)+m[6:]):
            with self.assertRaises(o.Refusal):o.stock_shape(bad,False,{(0,0)},10)

    def test_mapped_runtime_identity_and_alternate(self):
        m=marks();path="/usr/lib/tiny.so";raw=b"1000-2000 r-xp 00000000 08:01 123 "+path.encode()+b"\n"
        self.assertTrue(o.mapped_stock(raw,{path:m}))
        for bad in (raw.replace(b"123",b"124"),raw.replace(b"r-xp",b"r--p"),
                    raw+b"3000-4000 r-xp 00000000 08:01 123 /other/tiny.so\n",
                    raw.replace(path.encode(),path.encode()+b" (deleted)")):
            with self.assertRaises(o.Refusal):o.mapped_stock(bad,{path:m})

    def test_git_config_exact_allowlist(self):
        raw=(b'[core]\n\trepositoryformatversion = 0\n\tbare = false\n'
             b'[remote "origin"]\n\turl = https://github.com/strmt7/FlitzRAM\n')
        self.assertTrue(o.checkout_config(raw))
        for bad in (raw+b'[include]\n\tpath = /evil\n',raw.replace(b"bare = false",b"bare = true"),
                    raw+b'[core]\n\tattributesFile = /evil\n',raw+b'[core]\n\tbare = false\n'):
            with self.assertRaises(o.Refusal):o.checkout_config(bad)

    def test_git_exact_command_roles_no_arbitrary(self):
        git=str(o.STOCK_GIT);h="a"*40
        self.assertEqual(o.git_argv_role([git,"rev-parse","HEAD"],h,None),"HEAD")
        self.assertEqual(o.git_argv_role([git,"ls-tree","-r","--full-tree","-z",h],h,None),"TREE_ROWS")
        cmd=[git,"check-attr","--cached","-z","--stdin","text","eol"]
        self.assertEqual(o.git_argv_role(cmd,h,b"a.hpp\0b.py\0"),"ATTRS")
        for argv,raw in (([git,"fetch"],None),([git,"ls-tree","-r","--full-tree","-z","b"*40],None),
                         (cmd,b"a.hpp\0a.hpp\0"),(cmd,b"../outside\0"),(cmd,b"b.py\0a.hpp\0"),
                         (["git","rev-parse","HEAD"],None)):
            with self.assertRaises(o.Refusal):o.git_argv_role(argv,h,raw)

    def test_complete_live_source_geometry_and_omissions(self):
        f=source_native_fixture();rows=o.exact_source_inventory(*f)
        self.assertEqual(len(rows),397)
        for tag in ("python","shader","other","size"):
            q=copy.deepcopy(f)
            if tag=="python":q[5]["roles"].pop()
            elif tag=="shader":q[3].pop("src/s0.hlsl")
            elif tag=="other":q[1]["rows"].pop(0)
            else:q[0]["src/p000.hpp"][1]+=1
            with self.assertRaises(o.Refusal):o.exact_source_inventory(*q)

    def test_authority_complete_45_and_distinct(self):
        f=authority_fixture();self.assertEqual(len(o.validate_authority(*f)),45)
        for tag in ("missing","duplicateID","duplicateDigest","wrongParent","wrongRun","wrongLane"):
            q=copy.deepcopy(f);a=q[0]
            if tag=="missing":a["ordinaryArtifacts"].pop()
            elif tag=="duplicateID":a["pilotArtifact"]["id"]=a["ordinaryArtifacts"][0]["id"]
            elif tag=="duplicateDigest":a["pilotArtifact"]["sha256"]=a["ordinaryArtifacts"][0]["sha256"]
            elif tag=="wrongParent":a["identity"]["parent"]="c"*40
            elif tag=="wrongRun":a["identity"]["fixed7Run"]=11
            else:a["ordinaryArtifacts"][-1]["lane"]="foreign"
            with self.assertRaises(o.Refusal):o.validate_authority(*q)

    def test_raw_archive_identity_before_parser(self):
        raw=b"known";row={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
        self.assertIs(o.archive_exact_raw(raw,row),raw)
        with self.assertRaises(o.Refusal):o.archive_exact_raw(b"other",row)

    def test_event_exact_positive_and_wrong_identity(self):
        data={"before":o.NEXT_PARENT,"after":"a"*40,"ref":"refs/heads/main","forced":False,
              "created":False,"deleted":False,"repository":{"id":o.REPO_ID,"full_name":o.REPO,
              "private":False,"owner":{"id":28989754}},"sender":{"login":"strmt7","id":28989754}}
        self.assertEqual(o.event_document(o.wire(data),"a"*40),data)
        for key,value in (("forced",True),("before","b"*40),("after","b"*40),("deleted",True)):
            q=copy.deepcopy(data);q[key]=value
            with self.assertRaises(o.Refusal):o.event_document(o.wire(q),"a"*40)

    def test_capacity_load_only_wait_and_unchanged_thresholds(self):
        mem=6*1024*1024;disk=2*1024**3;state={"t":0.0,"samples":0,"pauses":0}
        def sample():
            state["samples"]+=1
            if state["samples"]>2:raise AssertionError("extra sample")
            return mem,disk,2.1 if state["samples"]==1 else 2.0
        def pause(seconds):
            self.assertEqual(seconds,5);state["pauses"]+=1;state["t"]+=seconds
        self.assertEqual(o.capacity_wait(sample,lambda:state["t"],pause),1)
        self.assertEqual(state["samples"],2);self.assertEqual(state["pauses"],1)
        for bad in ((mem-1,disk,2.1),(mem,disk-1,2.1),(mem,disk,float("nan"))):
            with self.assertRaises(o.Refusal):
                o.capacity_wait(lambda:bad,lambda:0.0,lambda _:self.fail("unexpected wait"))

    def test_capacity_exact_deadline_refusal_no_extra_sample(self):
        state={"t":0.0,"n":0}
        def sample():
            state["n"]+=1
            if state["n"]>1:raise AssertionError("extra sample")
            return 6*1024*1024,2*1024**3,3.0
        def pause(seconds):
            self.assertEqual(seconds,5);state["t"]=31.0
        with self.assertRaises(o.Refusal):o.capacity_wait(sample,lambda:state["t"],pause)
        self.assertEqual(state["n"],1)

    def test_maps_exact_known_close(self):
        original=(1,2,3);trace=[];parts=iter((b"map",b""))
        def named():
            trace.append("named");return original
        def opener():
            trace.append("open");return 7
        def held(fd):
            self.assertEqual(fd,7);trace.append("held");return original
        def reader(fd,cap):
            self.assertEqual(fd,7);self.assertEqual(cap,65536)
            trace.append("read");return next(parts)
        def closer(fd):
            self.assertEqual(fd,7);trace.append("close")
        self.assertEqual(o.read_maps_once(original,named,opener,held,reader,closer),b"map")
        self.assertEqual(trace,["named","open","named","held","read","named","held","read",
                                "named","held","close","named"])

    def test_maps_preopen_original_name_precedes_contact(self):
        def forbidden(*args):
            self.fail("unexpected successor")
        with self.assertRaises(o.Refusal):
            o.read_maps_once((1,2,3),lambda:(1,9,3),forbidden,forbidden,forbidden,forbidden)

    def test_maps_wrong_held_mark_refuses_before_read(self):
        original=(1,2,3);trace=[]
        def named():
            trace.append("named");return original
        def opener():
            trace.append("open");return 7
        def held(fd):
            self.assertEqual(fd,7);trace.append("held");return (1,9,3)
        def reader(*args):
            trace.append("unexpected-read");self.fail("unexpected body")
        def closer(fd):
            self.assertEqual(fd,7);trace.append("close")
        with self.assertRaises(o.Unknown):
            o.read_maps_once(original,named,opener,held,reader,closer)
        self.assertEqual(trace,["named","open","named","held","close"])

    def test_maps_open_and_read_uncertainty_no_successor(self):
        original=(1,2,3)
        for failure in ("open","read","oversized"):
            with self.subTest(failure=failure):
                trace=[]
                def named():
                    trace.append("named");return original
                def opener():
                    trace.append("open")
                    if failure=="open":raise OSError("invented open")
                    return 7
                def held(fd):
                    self.assertEqual(fd,7);trace.append("held");return original
                def reader(fd,cap):
                    self.assertEqual(fd,7);trace.append("read")
                    if failure=="read":raise OSError("invented read")
                    return b"x"*(cap+1)
                def closer(fd):
                    self.assertEqual(fd,7);trace.append("close")
                with self.assertRaises(o.Unknown):
                    o.read_maps_once(original,named,opener,held,reader,closer)
                self.assertEqual(trace,["named","open"] if failure=="open" else
                                 ["named","open","named","held","read","close"])

    def test_maps_close_error_never_retry_or_postclose_contact(self):
        original=(1,2,3);trace=[]
        def named():
            trace.append("named");return original
        def opener():
            trace.append("open");return 7
        def held(fd):
            self.assertEqual(fd,7);trace.append("held");return original
        def reader(fd,cap):
            self.assertEqual(fd,7);trace.append("read");return b""
        def closer(fd):
            self.assertEqual(fd,7);trace.append("close");raise OSError("invented close")
        with self.assertRaises(o.Unknown):
            o.read_maps_once(original,named,opener,held,reader,closer)
        self.assertEqual(trace,["named","open","named","held","read","named","held","close"])

    def test_maps_postclose_name_drift_sticky_unknown(self):
        original=(1,2,3);trace=[];closed=False
        def named():
            trace.append("named");return (1,9,3) if closed else original
        def opener():
            trace.append("open");return 7
        def held(fd):
            self.assertEqual(fd,7);trace.append("held");return original
        def reader(fd,cap):
            self.assertEqual(fd,7);trace.append("read");return b""
        def closer(fd):
            nonlocal closed
            self.assertEqual(fd,7);self.assertFalse(closed);trace.append("close");closed=True
        with self.assertRaises(o.Unknown):
            o.read_maps_once(original,named,opener,held,reader,closer)
        self.assertEqual(trace,["named","open","named","held","read","named","held","close","named"])

    def _final_absent_fixture(self,empty=False):
        maintained={p:{"git":("b" if p.endswith(".hlsl") else "a")*40,"lines":8} for p in
                    [f"src/p{i:03}.hpp" for i in range(225)]+[f"src/s{i}.hlsl" for i in range(4)]}
        shaders=tuple(p for p in sorted(maintained) if p.endswith(".hlsl"))
        rows=[]
        for path,inv in sorted(maintained.items()):
            shader=path in shaders
            row={"path":path,"nativeGit1":inv["git"],
                 "languageRole":"maintained-hlsl-shader" if shader else "maintained-cpp-source-or-header",
                 "state":"MAINTAINED_HLSL_SHADER_UNASSESSED_BY_CPU_ROUTES" if shader else
                         "OUTSIDE_FIXED7_CLANG22_COHORT_UNMEASURED",
                 "ordinaryCompiled":False,"ordinaryMapped":False,
                 "ordinaryDA":0,"fixed7ActualMappedLines":[],"supplementLines":0}
            if path=="src/p000.hpp":
                row.update(ordinaryCompiled=True,ordinaryMapped=True,ordinaryDA=2,
                           fixed7ActualMappedLines=[2],state="ORDINARY_DA_PRESERVED")
            if path=="src/p001.hpp" and not empty:
                row.update(fixed7ActualMappedLines=[1,3],supplementLines=2,
                           state="FIXED7_CLANG22_ACTUAL_ZERO_ABSENT_ORDINARY_DA")
            rows.append(row)
        summary={"ordinaryFiles":1,"ordinaryLines":2,"ordinaryPositiveLines":1,
                 "fixed7MappedFiles":1 if empty else 2,"fixed7MappedLines":1 if empty else 3,
                 "supplementFiles":0 if empty else 1,"supplementLines":0 if empty else 2,
                 "supplementObservedHits":0,"separateCompilerGeometry":True,"branchesUploaded":False,
                 "functionsUploaded":False,"emptyDeltaSkipUpload":empty,"maintainedRosterCount":229,
                 "cppMaintainedRoles":225,"hlslMaintainedRoles":4,"shaderExecutableMappingAssessed":False,
                 "shaderSupplementLines":0}
        report=b"" if empty else b"SF:src/p001.hpp\nDA:1,0\nDA:3,0\nLF:2\nLH:0\nend_of_record\n"
        return rows,summary,report,maintained,shaders

    def test_exact_independent_absent_geometry_positive(self):
        rows,summary,report,maintained,shaders=self._final_absent_fixture()
        self.assertEqual(o.final_absent_geometry(rows,summary,report,maintained,shaders),report)
        self.assertEqual(summary["supplementLines"],2)
        self.assertEqual(summary["ordinaryLines"],2)

    def test_forged_summary_same_report_refused_before_publish(self):
        rows,summary,report,maintained,shaders=self._final_absent_fixture()
        for key,value in (("supplementFiles",2),("supplementLines",3),("supplementFiles",True),
                          ("supplementObservedHits",1),("separateCompilerGeometry",False),
                          ("branchesUploaded",True),("functionsUploaded",True),("hlslMaintainedRoles",3),
                          ("cppMaintainedRoles",226),("shaderExecutableMappingAssessed",True),
                          ("shaderSupplementLines",1),("emptyDeltaSkipUpload",True),
                          ("ordinaryLines",3),("fixed7MappedLines",4)):
            with self.subTest(key=key):
                altered={**summary,key:value}
                with self.assertRaises(o.Refusal):
                    o.final_absent_geometry(rows,altered,report,maintained,shaders)

    def test_nonempty_mapping_requires_exact_absent_rows_and_empty_delta(self):
        rows,summary,report,maintained,shaders=self._final_absent_fixture(empty=True)
        self.assertEqual(o.final_absent_geometry(rows,summary,report,maintained,shaders),b"")
        self.assertTrue(summary["emptyDeltaSkipUpload"])
        with self.assertRaises(o.Refusal):
            o.final_absent_geometry(rows,{**summary,"supplementLines":1},report,maintained,shaders)
        bad=copy.deepcopy(rows);bad[1]["fixed7ActualMappedLines"]=[1]
        with self.assertRaises(o.Refusal):
            o.final_absent_geometry(bad,summary,report,maintained,shaders)
        bad=copy.deepcopy(rows);shader=next(r for r in bad if r["path"] in shaders)
        shader["fixed7ActualMappedLines"]=[1]
        with self.assertRaises(o.Refusal):
            o.final_absent_geometry(bad,summary,report,maintained,shaders)


if __name__=="__main__":
    unittest.main()
