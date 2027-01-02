"""RAM supplemental CPython 3.14.4 current-event measured authority.

Source-only adapter. Every event owner must independently hold the exact
reviewed template, full current native/source manifest, current static
producer artifact and fresh measured runtime neutral proof. This module
does not fetch data, run tests, install suppliers, upload or ship profiles.
"""
import json
import re

REPO = "strmt7/FlitzRAM"
IMAGE = "20261220.41.1"
IMAGE36 = "20261214.36.1"
PYTHON = "cpython-3.14.4"
STATIC_AUTH = "flitz-hosted-python-static-denominator-authority-v1"
STATIC_REPORT = "flitz-hosted-python-static-denominator-observed-v1"
STATIC_RECEIPT = "flitz-hosted-python-static-LCOV-receipt-v1"
TEMPLATE = "flitz-RAM-hosted-CP3144-supplemental-ordinary-authority-template-v1"
NEUTRAL = "flitz-hosted-CP3144-supplemental-runtime-neutral-observation-v1"
RUNTIME = "flitz-hosted-CP3144-supplemental-runtime-qualification-v1"
RUNTIME36 = "flitz-hosted-CP3144-supplemental-runtime-qualification-same-event-supplier-bytes-v2"
TLS36 = "flitz-hosted-CP3144-measured-profile36-TLS-wheel-bytes-stub-v2"
SUPPLIER36 = "SAME_EVENT_STATIC_ATTESTED_IMMUTABLE_WHEEL_BYTES_ONLY"
DIRECT = {
    "ordinary-coverage-producer": ("tools/ci/test_flitz_coverage_produce.py",46,"plan",31),
    "ordinary-coverage-validator": ("tools/ci/test_flitz_coverage_validate.py",29,"plan",32),
    "ordinary-coverage-summary": ("tools/ci/test_flitz_coverage_summary.py",18,"summary",674),
}
STOCK = {
    "/usr/bin/python3.14":{"bytes":7468968,"sha256":"be9a2a5eada8c89c1c399fdfb8397179e877c20d8db0739c802f726d4d0e69fd"},
    "/usr/bin/git":{"bytes":4771424,"sha256":"8fb7c4c2a0e5ec847626098c2a375ff01d6a9e5f81352e3ae56f30b41ec850cd"},
    "/usr/bin/gh":{"bytes":41722016,"sha256":"2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba"},
}
STOCK36 = {p: dict(STOCK[p]) for p in ("/usr/bin/python3.14", "/usr/bin/git")}
CA36 = (167431, "27d413297de224e5934b43bc8232649295c8987ba71679f0259de8c665790698")
PUBLISHER = "5e23de7c3db27eaead6e140f96b8f6e6d4a3c6c7"
PROVENANCE_SHA = "41f335e60dedd7393f93475ecd35e1f7e43686d70b5aed2dd1d04fd7c109f07b"
BUNDLE_SHA = "f42d4c053a30b70c02c9310eae28fba9b2445cb215746cfbf403e7821e5c9cbd"
SAMPLE = b"def choose(flag):\n    if flag:\n        return 1\n    return 0\n"
SAMPLE_TEST = (b"import unittest\nfrom sample import choose\n"
               b"class Example(unittest.TestCase):\n"
               b"    def test_true(self):\n        self.assertEqual(choose(True),1)\n"
               b"if __name__ == '__main__':\n    unittest.main()\n")


def need(ok):
    if ok is not True:
        raise ValueError("RAM-supplemental-measured-authority-hold")


def exact_fields(value, names):
    need(type(value) is dict and set(value) == set(names.split()))


def same(normal,a,b):
    return normal.wire(a)==normal.wire(b)


def pinned(normal,raw,approved,cap):
    need(type(raw) is bytes and 0<len(raw)<=cap and normal.pin_ok(approved) and
         normal.pin4(raw)==approved)
    return normal.parse(raw,cap)


def expected_tool(normal):
    return {"name":"coverage.py","python":"CPython 3.14.4","version":"7.18.1",
            "wheel_bytes":normal.WHEEL_PIN4[0],"wheel_sha256":normal.WHEEL_PIN4[1],
            "branch_semantics":"COVERAGE_7_18_1_REPORTER_TRANSLATED_ARCS"}


def neutral_fixture(normal):
    return {"schema":"flitz-hosted-CP3144-runtime-neutral-fixture-v1",
            "source":[{"path":"sample.py","class":"maintained","pin4":normal.pin4(SAMPLE),"physical_lines":4},
                      {"path":"test_sample.py","class":"test","pin4":normal.pin4(SAMPLE_TEST),"physical_lines":7}],
            "entry":"test_sample.py","tests":["Example.test_true"],"argv":[],
            "invented_only":True,"profile":False,"project":False,"provider":False}


def neutral_expected(normal,event,actor_pin):
    n=neutral_fixture(normal)
    return {"schema":NEUTRAL,"event":event,"actor_pin4":actor_pin,
            "fixture_pin4":normal.pin4(normal.wire(n)),"source_roles_closed":2,
            "ledger_counts":{"registered":1,"started":1,"passed":1,"skipped":0,"failed":0,"error":0,
                             "expected_failure":0,"unexpected_success":0,"not_run":0},
            "sample_statements":[1,2,3,4],"sample_hits":[1,2,3],"sample_missing":[4],
            "sample_possible_arcs":[[2,3],[2,4]],"sample_observed_arcs":[[2,3]],
            "sample_missing_arcs":[[2,4]],"sample_exempt_arcs":[],
            "trace_guard":{"starts":1,"retires":1,"denied":0,"single_thread_closed":True},
            "memory_guard":{"registered":2,"opens":2,"handles":2,"retired":2,"denied":0,"active":False,
                            "pending":False,"disk_profile":False},
            "intended_exit":0,"actual_project":False,"profile":False,"provider":False}


def event_identity(event,template):
    exact_fields(event,"repo repository_id head tree run_id run_attempt")
    need(event["repo"]=="FlitzRAM" and event["repository_id"]=="1519938174" and
         event["head"]==template["head"] and event["tree"]==template["tree"] and
         type(event["run_id"]) is str and re.fullmatch(r"[1-9][0-9]{0,18}",event["run_id"]) is not None and
         event["run_attempt"]=="1")


def verify_template(normal,template_raw,approved_template,workflow_raw):
    t=pinned(normal,template_raw,approved_template,normal.MAX_DOCUMENT_BYTES)
    exact_fields(t,"schema repo head tree native_pin4 manifest_pin4 workflow workflow_pin4 inventory slots neutral_fixture_pin4 source_scope")
    need(t["schema"]==TEMPLATE and t["repo"]==REPO and normal.oid_ok(t["head"]) and normal.oid_ok(t["tree"]) and
         normal.pin_ok(t["native_pin4"]) and normal.pin_ok(t["manifest_pin4"]) and
         t["workflow"]==".github/workflows/flitz-coverage.yml" and normal.pin_ok(t["workflow_pin4"]) and
         type(workflow_raw) is bytes and len(workflow_raw)<=2*1024*1024 and normal.pin4(workflow_raw)==t["workflow_pin4"] and
         t["source_scope"]=="CURRENT_COMPLETE_TRACKED_PYTHON_WITH_EXPLICIT_SEPARATE_SLOTS" and
         t["neutral_fixture_pin4"]==normal.pin4(normal.wire(neutral_fixture(normal))))
    roles=normal.validate_inventory(t["inventory"])
    need(type(t["slots"]) is list and 3<=len(t["slots"])<=normal.MAX_SLOTS)
    need([x["slot_id"] for x in t["slots"]]==sorted({x["slot_id"] for x in t["slots"]}))
    need({x["entry_path"] for x in t["slots"]}=={p for p,v in roles.items() if v["role"]=="ENTRY"} and
         len(t["slots"])==len({x["entry_path"] for x in t["slots"]}) and not any(v["role"]=="HELPER" for v in roles.values()))
    by_id={s["slot_id"]:s for s in t["slots"]};need(set(DIRECT)<=set(by_id))
    lines=workflow_raw.decode("utf-8","strict").splitlines()
    for slot in t["slots"]:
        exact_fields(slot,"slot_id entry_path entry_pin4 kind source_route_id expected_registered expected_skipped tests source_dependencies ordinary_job ordinary_line ordinary_command fixture_mode")
        p=slot["entry_path"];sid=slot["slot_id"]
        need(type(sid) is str and normal.ID.fullmatch(sid) is not None and p in roles and
             slot["entry_pin4"]==roles[p]["pin4"] and normal.ID.fullmatch(slot["source_route_id"]) is not None)
        if sid in DIRECT:
            entry,count,job,line=DIRECT[sid];cmd="python -B "+entry
            need(p==entry and slot["kind"]=="UNITTEST_SCRIPT" and type(slot["expected_registered"]) is int and
                 slot["expected_registered"]==count and type(slot["expected_skipped"]) is int and slot["expected_skipped"]==0 and
                 slot["ordinary_job"]==job and type(slot["ordinary_line"]) is int and slot["ordinary_line"]==line and
                 slot["ordinary_command"]==cmd and 0<line<=len(lines) and
                 lines[line-1].strip()==("run: "+cmd if job=="summary" else cmd) and
                 slot["fixture_mode"]=="INVENTED_PRIVATE_TMP_ONLY_ORIGINAL_WHOLE_SCRIPT")
            deps=slot["source_dependencies"];tests=slot["tests"]
            need(type(deps) is list and deps==sorted(set(deps)) and all(x in roles and x!=p for x in deps) and
                 type(tests) is list and tests==sorted(set(tests)) and len(tests)==count and
                 all(type(x) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\.test_[A-Za-z0-9_]+",x) is not None for x in tests))
        else:
            need(slot["kind"] in normal.SEPARATE and slot["expected_registered"] is slot["expected_skipped"] is
                 slot["ordinary_job"] is slot["ordinary_line"] is slot["ordinary_command"] is None and
                 slot["tests"]==slot["source_dependencies"]==[] and slot["fixture_mode"]=="NOT_ADMITTED")
    return t


def verify_static(normal,t,event,receipt_raw,authority_raw,baseline_raw,lcov_raw,approved_receipt):
    event_identity(event,t)
    r=pinned(normal,receipt_raw,approved_receipt,normal.MAX_DOCUMENT_BYTES)
    exact_fields(r,"schema identity image tool qualification producer_stock manifest_pin4 native_pin4 authority_pin4 baseline_pin4 lcov_pin4 neutral_pin4 neutral_controls environment_controls bounds_controls totals complete_maintained_test_mapping scope source_execution test_execution accepted_profiles provider whole_project_coverage")
    need(r["schema"]==STATIC_RECEIPT and same(normal,r["identity"],event) and r["image"]==IMAGE and
         same(normal,r["tool"],expected_tool(normal)) and same(normal,r["producer_stock"],STOCK) and
         r["manifest_pin4"]==t["manifest_pin4"] and r["native_pin4"]==t["native_pin4"] and
         r["scope"]=="STATIC_NO_TARGET_EXECUTION" and r["complete_maintained_test_mapping"] is True and
         r["provider"] is r["source_execution"] is r["test_execution"] is r["whole_project_coverage"] is False and
         type(r["accepted_profiles"]) is int and r["accepted_profiles"]==0 and
         r["neutral_controls"]==32 and r["environment_controls"]==6 and r["bounds_controls"]==10 and
         all(type(r[k]) is int for k in ("neutral_controls","environment_controls","bounds_controls")) and
         normal.pin_ok(r["neutral_pin4"]))
    qual=r["qualification"]
    exact_fields(qual,"bundle_sha256 gh_sha256 provenance_sha256 publisher_commit verified_attestation wheel_sha256")
    need(qual["verified_attestation"] is True and qual["publisher_commit"]==PUBLISHER and
         qual["wheel_sha256"]==normal.WHEEL_PIN4[1] and qual["gh_sha256"]==STOCK["/usr/bin/gh"]["sha256"] and
         qual["bundle_sha256"]==BUNDLE_SHA and qual["provenance_sha256"]==PROVENANCE_SHA)
    auth=pinned(normal,authority_raw,r["authority_pin4"],normal.MAX_DOCUMENT_BYTES)
    b=pinned(normal,baseline_raw,r["baseline_pin4"],normal.MAX_DOCUMENT_BYTES)
    need(type(lcov_raw) is bytes and 0<len(lcov_raw)<=normal.MAX_DOCUMENT_BYTES and normal.pin4(lcov_raw)==r["lcov_pin4"])
    exact_fields(auth,"schema repo head tree scope authority_kind native_pin4 tool roles metadata_only")
    need(auth["schema"]==STATIC_AUTH and auth["repo"]=="FlitzRAM" and auth["head"]==t["head"] and auth["tree"]==t["tree"] and
         auth["scope"]=="CURRENT_TRACKED_PYTHON" and auth["authority_kind"]=="EXACT_REVIEWED_CURRENT_ROLE_MANIFEST" and
         auth["native_pin4"]==t["native_pin4"] and same(normal,auth["tool"],expected_tool(normal)) and auth["metadata_only"]==[])
    # The observed static authority is independent of the reviewed route template.
    need(same(normal,auth["roles"],[{k:v[k] for k in ("path","class","pin4","physical_lines")} for v in t["inventory"]]))
    need(b["schema"]==STATIC_REPORT and b["head"]==t["head"] and b["tree"]==t["tree"] and
         b["authority_sha256"]==normal.digest(authority_raw) and b["native_pin4"]==t["native_pin4"] and
         same(normal,b["tool"],expected_tool(normal)) and same(normal,b["totals"],r["totals"]))
    return r,auth,b


def runtime_stock(image):
    if image == IMAGE:
        return STOCK
    if image == IMAGE36:
        return STOCK36
    raise ValueError("measured-image-profile")


def verify_tls36(proof):
    exact_fields(proof,"schema ca_bytes ca_sha256 resolver_kind service_uid service_gid resolver_uid resolver_gid resolver_mode resolver_nlink resolver_bytes held_root_roles closed_root_roles before_after_rejoin proxy_used gh_contact")
    need(proof["schema"] == TLS36 and type(proof["ca_bytes"]) is int and proof["ca_bytes"] == CA36[0] and
         proof["ca_sha256"] == CA36[1] and proof["resolver_kind"] == "stub" and
         type(proof["service_uid"]) is type(proof["service_gid"]) is int and
         proof["service_uid"] == proof["service_gid"] == 989 and
         type(proof["resolver_uid"]) is type(proof["resolver_gid"]) is int and
         proof["resolver_uid"] == proof["service_uid"] and proof["resolver_gid"] == proof["service_gid"] and
         type(proof["resolver_mode"]) is type(proof["resolver_nlink"]) is type(proof["resolver_bytes"]) is int and
         proof["resolver_mode"] == 0o644 and proof["resolver_nlink"] == 1 and 0 < proof["resolver_bytes"] <= 65536 and
         type(proof["held_root_roles"]) is type(proof["closed_root_roles"]) is int and
         proof["held_root_roles"] == proof["closed_root_roles"] == 13 and
         proof["before_after_rejoin"] is True and proof["proxy_used"] is proof["gh_contact"] is False)
    return proof


def verify_runtime(normal,t,event,static_receipt_raw,static_receipt,runtime_raw,approved_runtime,neutral_raw,approved_neutral_actor):
    r=pinned(normal,runtime_raw,approved_runtime,normal.MAX_RECORD_BYTES)
    base="schema event image python stock wheel_pin4 supplier_qualification static_receipt_pin4 neutral_observation_pin4 neutral_actor_pin4 neutral_fixture_pin4 neutral_natural_rc neutral_group_closed source_closed profile provider"
    if r.get("schema") == RUNTIME36:
        exact_fields(r,base+" supplier_identity_mode tls36")
        need(r["image"] == IMAGE36 and r["supplier_identity_mode"] == SUPPLIER36)
        verify_tls36(r["tls36"])
    else:
        exact_fields(r,base)
        need(r["schema"] == RUNTIME and r["image"] == IMAGE)
    need(same(normal,r["event"],event) and r["python"]==PYTHON and
         same(normal,r["stock"],runtime_stock(r["image"])) and same(normal,r["wheel_pin4"],normal.WHEEL_PIN4) and
         same(normal,r["supplier_qualification"],static_receipt["qualification"]) and
         r["static_receipt_pin4"]==normal.pin4(static_receipt_raw) and
         normal.pin_ok(approved_neutral_actor) and r["neutral_actor_pin4"]==approved_neutral_actor and
         r["neutral_fixture_pin4"]==t["neutral_fixture_pin4"] and type(r["neutral_natural_rc"]) is int and
         r["neutral_natural_rc"]==0 and r["neutral_group_closed"] is r["source_closed"] is True and
         r["profile"] is r["provider"] is False)
    n=pinned(normal,neutral_raw,r["neutral_observation_pin4"],normal.MAX_RECORD_BYTES)
    need(same(normal,n,neutral_expected(normal,event,approved_neutral_actor)))
    return r


def _construct(normal,t,event,auth,runtime,runtime_raw):
    event_identity(event,t)
    need(type(runtime) is dict and same(normal,runtime["event"],event) and normal.wire(runtime)==runtime_raw and
         ((runtime["schema"]==RUNTIME and runtime["image"]==IMAGE) or
          (runtime["schema"]==RUNTIME36 and runtime["image"]==IMAGE36)))
    identity={"repo":REPO,"head":t["head"],"tree":t["tree"],"run_id":int(event["run_id"]),"run_attempt":1,
              "runner_image":runtime["image"],"python":PYTHON,"wheel_pin4":normal.WHEEL_PIN4,"mode":normal.MODE,
              "tool_qualification_sha256":normal.digest(runtime_raw)}
    normal.identity(identity);roles=normal.validate_inventory(t["inventory"])
    need(same(normal,auth["roles"],[{k:v[k] for k in ("path","class","pin4","physical_lines")} for v in t["inventory"]]))
    rows=[];contracts={};fixture_contracts={};source_contracts={}
    for s in t["slots"]:
        sid=s["slot_id"];entry=s["entry_path"];base={"schema":"flitz-RAM-hosted-supplemental-entry-source-closure-v1",
             "identity":identity,"slot_id":sid,"entry":{"path":entry,"pin4":roles[entry]["pin4"]},
             "dependencies":[{"path":p,"pin4":roles[p]["pin4"]} for p in s["source_dependencies"]]}
        source_raw=normal.wire(base);source_contracts[sid]=source_raw
        fixture_raw=normal.wire({"schema":"flitz-RAM-hosted-supplemental-private-fixture-contract-v1",
             "identity":identity,"slot_id":sid,"mode":s["fixture_mode"],"external_fixture_roles":[],
             "child_process_credit":False,"provider":False})
        fixture_contracts[sid]=fixture_raw
        if sid in DIRECT:
            doc={"schema":"flitz-hosted-existing-ordinary-direct-script-contract-v1","identity":identity,
                 "slot_id":sid,"entry":entry,"entry_pin4":roles[entry]["pin4"],"argv":[],"tests":s["tests"],
                 "expected_skipped":s["expected_skipped"],"workflow":t["workflow"],"workflow_pin4":t["workflow_pin4"],
                 "ordinary_command":s["ordinary_command"],"ordinary_job":s["ordinary_job"],"ordinary_line":s["ordinary_line"],
                 "source_contract_pin4":normal.pin4(source_raw),"source_dependencies":s["source_dependencies"]}
        else:
            doc={"schema":"flitz-RAM-hosted-supplemental-explicit-separate-entry-v1","identity":identity,
                 "slot_id":sid,"entry":entry,"entry_pin4":roles[entry]["pin4"],"reason":"SEPARATE_OWNER_NOT_ADMITTED",
                 "source_contract_pin4":normal.pin4(source_raw),"source_route_id":s["source_route_id"]}
        contract=normal.wire(doc);contracts[sid]=contract
        rows.append({"slot_id":sid,"entry_path":entry,"helper_paths":[],"kind":s["kind"],
                     "source_route_id":s["source_route_id"],"entry_contract_pin4":normal.pin4(contract),
                     "fixture_contract_pin4":normal.pin4(fixture_raw),"expected_registered":s["expected_registered"],
                     "expected_skipped":s["expected_skipped"],"expected_custom_checks":None,"expected_marker_sha256":None})
    # Two independent source witnesses: reviewed template role classification,
    # and same-event static producer's complete actual tracked authority.
    plan_rows=[{**a,"role":roles[a["path"]]["role"]} for a in auth["roles"]]
    plan={"schema":normal.PLAN,"identity":identity,"inventory":plan_rows,"slots":rows}
    reviewed={"schema":normal.AUTHORITY,"identity":identity,"inventory":t["inventory"],"slots":rows}
    normal.validate_plan(plan,reviewed)
    need(sum(s["expected_registered"] or 0 for s in rows)==93 and len(rows)==len(t["slots"]) and
         {s["slot_id"] for s in rows if s["kind"] in normal.SUPPORT}==set(DIRECT))
    return plan,reviewed,contracts,fixture_contracts,source_contracts


def admit(normal,template_raw,approved_template,workflow_raw,event,
          static_receipt_raw,static_authority_raw,static_baseline_raw,static_lcov_raw,approved_static_receipt,
          runtime_raw,approved_runtime,neutral_raw,approved_neutral_actor):
    # Independently held immutable references are supplied by the exact hosted
    # parent; none of these documents are minted from a test result supplied
    # by the measured child. No target execution until complete current source,
    # same-event static and distinct runtime neutral closure all agree.
    t=verify_template(normal,template_raw,approved_template,workflow_raw)
    receipt,auth,baseline=verify_static(normal,t,event,static_receipt_raw,static_authority_raw,
                                         static_baseline_raw,static_lcov_raw,approved_static_receipt)
    runtime=verify_runtime(normal,t,event,static_receipt_raw,receipt,runtime_raw,approved_runtime,
                           neutral_raw,approved_neutral_actor)
    plan,reviewed,contracts,fixtures,sources=_construct(normal,t,event,auth,runtime,runtime_raw)
    return {"plan":plan,"reviewed":reviewed,"contracts":contracts,"fixtures":fixtures,
            "source_contracts":sources,"static_baseline_pin4":receipt["baseline_pin4"],
            "static_baseline_raw":static_baseline_raw,"runtime_qualification_pin4":approved_runtime}


# Independent same-event data-only provider admission. The existing common
# normalized union remains the sole bitmap/proof/partition implementation.
# A distinct no-OIDC owner independently holds the current source, exact
# template and both successful same-run artifact directories.
MEASURED_ARTIFACTS=("compact.records.json","coverage.lcov","measured.receipt.json","neutral.json",
                    "normalized.baseline.json","normalized.report.json","plan.json","reviewed.json","runtime.json","template.json")
STATIC_ARTIFACTS=("authority.json","baseline.json","coverage.lcov","coverage.receipt.json")
MEASURED_RECEIPT="flitz-RAM-hosted-CP3144-measured-same-event-normalized-receipt-v1"
VERIFIED_UPLOAD="flitz-RAM-hosted-CP3144-measured-provider-admission-v1"
MEASURED_CONTROLS={
    "progress_controls":20,"progress_terminal_controls":16,"validator_scan_progress_controls":27,
    "validator_cpu_bucket_controls":18,"validator_snapshot_controls_each":23,"validator_mark_role_controls":15,
    "validator_snapshot_binding_controls":15,"validator_mark_progress_labels_controls":6,
    "ledger_auxiliary_controls":15,"bootstrap_import_controls":5,"postchild_gate_controls":6,
    "parent_proof_controls":12,"child_stdout_controls":22,"fixture_link_count_controls":14,
    "child_fixture_link_controls":35,"profile36_tls_controls":44,"profile36_ancestor_controls":4,
    "profile36_retirement_controls":5,"intake_capacity_controls":29,
}
MEASURED_ACTOR_NAMES=["flitz_python_coverage_projection.py","flitz_python_hosted_normalized_union.py","flitz_python_measured_existing.py","flitz_python_static_analyzer.py","flitz_python_unittest_ledger.py","flitz_ram_hosted_measured_authority.py","flitz_ram_hosted_measured_child_entry.py","flitz_ram_hosted_measured_runtime.py"]
MEASURED_ARGV_SHAPE=["/usr/bin/python3.14","-I","-S","-B","{actor}/flitz_ram_hosted_measured_child_entry.py",
                     "{stage}","{wheel}","{contextBytes}","{contextSha256}","{parentProgressFd}"]
PROCESS_KEYS=("natural_rc group_closed captures_closed source_closed fixture_closed argv_pin4 argv_shape capture_pins "
              "capacity_before capacity_after elapsed_seconds no_sqlite_file diagnostic_count diagnostic_last_stage "
              "diagnostic_pipe_closed diagnostic_only result_pin4 effect_controls fixture_link_controls private_fixture_links")


def measured_stdout(normal,slot,result_pin):
    need(type(slot) is str and (slot=="neutral" or slot in DIRECT) and normal.pin_ok(result_pin) and result_pin[0]>0)
    effects=18 if slot=="neutral" else 0
    links=2 if slot=="ordinary-coverage-validator" else 0
    marker=(f"FLITZ_HOSTED_MEASURED_CHILD_COMPLETE bytes={result_pin[0]} sha256={result_pin[1]} memory=RETIRED trace=CLOSED no_sqlite_file=YES effects_controls={effects} fixture_controls=35 fixture_links={links}\n").encode("ascii")
    if slot!="ordinary-coverage-producer":
        return marker
    prefix=b"".join(b"COVERAGE_GRAPH_DIAGNOSTIC "+normal.wire({"artifact_count":1,"source_roles":["excluded.cpp"],
            "status":status,"target_sha256":normal.digest(b"excluded")})
            for status in ("nondefault-registered-target","default-artifact-missing","nondefault-artifact-present"))
    need(normal.pin4(prefix)==[601,"44a584c2d71c2f8707c5ecba2127a692aae190a28e0cfd6345342a9c0586aed0",
                               "857a6223cae0ec4635966c7cc3c8a468aeeb4deb","d3ad628e232569831ac2ad2443aa3b044d7291bbddac123d286e5b86f91f5db9"])
    return prefix+marker


def measured_case_ledger(normal,slot,review_slot):
    need(type(slot) is str and slot in DIRECT and type(review_slot) is dict and review_slot["slot_id"]==slot and
         review_slot["entry_path"]==DIRECT[slot][0] and type(review_slot["tests"]) is list and
         len(review_slot["tests"])==DIRECT[slot][1] and all(type(x) is str and x.isascii() for x in review_slot["tests"]))
    ids=sorted({normal.digest(("__main__."+m).encode("ascii")) for m in review_slot["tests"]})
    need(len(ids)==DIRECT[slot][1])
    rows=[{"entry_path":review_slot["entry_path"],"id_sha256":x,"started":True,"state":"PASS","detail_sha256":None} for x in ids]
    return normal.digest(normal.wire(rows))


# The normalized-plan/profile wire deliberately rejects every float. The
# separate process receipt has exactly twelve observed finite float fields;
# those are not profile/coverage geometry and have their own bounded grammar.
MEASURED_RECEIPT_MAX_BYTES=1024*1024


def parse_measured_receipt(normal,raw):
    need(type(raw)is bytes and 0<len(raw)<=MEASURED_RECEIPT_MAX_BYTES)
    def pairs(items):
        value={}
        for k,v in items:
            need(type(k)is str and k not in value);value[k]=v
        return value
    def number(token):
        need(len(token)<=64 and not token.startswith("-"))
        value=float(token)
        need(0.0<=value<=600.0)
        return value
    def constant(_):
        raise ValueError("measured-receipt-nonfinite")
    try:
        receipt=json.loads(raw,object_pairs_hook=pairs,parse_float=number,parse_constant=constant)
    except (UnicodeError,RecursionError):
        raise ValueError("measured-receipt-json") from None
    need(type(receipt)is dict and receipt.get("schema")==MEASURED_RECEIPT and
         type(receipt.get("neutral_process"))is dict and type(receipt.get("route_processes"))is dict and
         set(receipt["route_processes"])==set(DIRECT) and
         all(type(x)is dict for x in receipt["route_processes"].values()))
    owners=[("neutral_process",),*(("route_processes",slot) for slot in sorted(DIRECT))]
    expected={}
    for owner in owners:
        expected[owner+("elapsed_seconds",)]=600.0
        for stage in ("capacity_before","capacity_after"):
            expected[owner+(stage,"load1")]=2.0
    need(len(expected)==12)
    pending=[((),receipt)];visited=0
    while pending:
        path,value=pending.pop();visited+=1
        need(visited<=65536 and len(path)<=32)
        if path in expected:
            need(type(value)is float and 0.0<=value<=expected.pop(path))
        elif type(value)is float:
            need(False)
        if type(value)is dict:
            need(len(value)<=65536-visited-len(pending))
            pending.extend((path+(k,),v) for k,v in value.items())
        elif type(value)is list:
            need(len(value)<=65536-visited-len(pending))
            pending.extend((path+(i,),v) for i,v in enumerate(value))
    need(not expected and normal.wire(receipt)==raw)
    return receipt


def measured_process_admission(normal,slot,p,expected_result=None,expected_snapshot=None):
    need(slot=="neutral" or slot in DIRECT)
    validator=slot=="ordinary-coverage-validator"
    exact_fields(p,PROCESS_KEYS+(" validator_parent_full_source_snapshot_pin4" if validator else ""))
    need(type(p["natural_rc"]) is int and p["natural_rc"]==0 and
         all(p[k] is True for k in ("group_closed","captures_closed","source_closed","fixture_closed",
                                    "no_sqlite_file","diagnostic_pipe_closed","diagnostic_only")) and
         same(normal,p["argv_shape"],MEASURED_ARGV_SHAPE) and normal.pin_ok(p["argv_pin4"]) and
         type(p["capture_pins"]) is list and len(p["capture_pins"])==2 and all(normal.pin_ok(x) for x in p["capture_pins"]) and
         p["capture_pins"][0][0]>0 and p["capture_pins"][1]==normal.pin4(b"") and
         type(p["elapsed_seconds"]) is float and 0<=p["elapsed_seconds"]<=600 and
         type(p["diagnostic_count"]) is int and p["diagnostic_count"]==(13 if slot=="neutral" else 524 if validator else 19) and
         p["diagnostic_last_stage"]=="RESULT_PUBLISHED" and
         type(p["effect_controls"]) is type(p["fixture_link_controls"]) is type(p["private_fixture_links"]) is int and
         p["effect_controls"]==(18 if slot=="neutral" else 0) and p["fixture_link_controls"]==35 and p["private_fixture_links"]==(2 if validator else 0) and
         normal.pin_ok(p["result_pin4"]) and p["result_pin4"][0]>0 and
         p["capture_pins"][0]==normal.pin4(measured_stdout(normal,slot,p["result_pin4"])))
    for c in (p["capacity_before"],p["capacity_after"]):
        exact_fields(c,"memAvailableKiB freeDiskBytes load1")
        need(type(c["memAvailableKiB"]) is type(c["freeDiskBytes"]) is int and c["memAvailableKiB"]>=6*1024*1024 and
             c["freeDiskBytes"]>=2*1024*1024*1024 and type(c["load1"]) is float and 0<=c["load1"]<=2)
    if slot=="neutral":
        need(normal.pin_ok(expected_result) and p["result_pin4"]==expected_result)
    else:
        need(expected_result is None)
    if validator:
        need(normal.pin_ok(expected_snapshot) and expected_snapshot[0]>0 and p["validator_parent_full_source_snapshot_pin4"]==expected_snapshot)
    else:
        need(expected_snapshot is None)


def measured_parent_admission(normal,slot,process,proof_info,record,review_slot):
    validator=slot=="ordinary-coverage-validator"
    exact_fields(proof_info,"case_ledger_sha256 normalized_observation_pin4 parent_proof_pin4"+
                 (" validator_child_source_mark_snapshot_pin4 validator_parent_full_source_snapshot_pin4" if validator else ""))
    need(type(record) is dict and record["state"]=="PROFILE" and record["slot_id"]==slot and
         proof_info["case_ledger_sha256"]==measured_case_ledger(normal,slot,review_slot) and
         normal.pin_ok(proof_info["normalized_observation_pin4"]) and
         proof_info["normalized_observation_pin4"][0]>0 and
         proof_info["normalized_observation_pin4"]==record["proof"]["observation_pin4"] and
         proof_info["parent_proof_pin4"]==record["proof_pin4"]==normal.pin4(normal.wire(record["proof"])))
    count=DIRECT[slot][1]; expected=dict.fromkeys(normal.COUNTS,0)
    expected.update(registered=count,started=count,passed=count)
    need(same(normal,record["proof"]["counts"],expected))
    snapshot=None
    if validator:
        snapshot=proof_info["validator_parent_full_source_snapshot_pin4"]
        need(snapshot==proof_info["validator_child_source_mark_snapshot_pin4"])
    measured_process_admission(normal,slot,process,expected_snapshot=snapshot)


def measured_provider_data(normal,prod,template_raw,workflow_raw,event,parent,authority,manifest_pin,
                           actor_pins,parent_source_pin,route_review_pin,static_data,measured_data):
    """Pure revalidation, with independently retained current source authority.

    This replays no test or profile and does not issue provider credentials.
    It recomputes the original plan, all three proven compact record unions
    and exact common renderer. The original source/capture proof is carried
    as typed receipt metadata, not reconstructed opaque child evidence.
    """
    need(type(static_data) is type(measured_data) is dict and set(static_data)==set(STATIC_ARTIFACTS) and
         set(measured_data)==set(MEASURED_ARTIFACTS) and
         all(type(x) is bytes and 0<len(x)<=normal.MAX_DOCUMENT_BYTES for x in (*static_data.values(),*measured_data.values())) and
         sum(map(len,measured_data.values()))<=32*1024*1024)
    t=normal.parse(template_raw,normal.MAX_DOCUMENT_BYTES)
    need(measured_data["template.json"]==template_raw and normal.pin_ok(manifest_pin) and t["manifest_pin4"]==manifest_pin and
         normal.oid_ok(parent) and parent!="0"*40 and parent!=event["head"] and
         type(actor_pins) is dict and set(actor_pins)==set(MEASURED_ACTOR_NAMES) and
         all(normal.pin_ok(x) and x[0]>0 for x in actor_pins.values()) and
         normal.pin_ok(parent_source_pin) and parent_source_pin[0]>0 and normal.pin_ok(route_review_pin) and route_review_pin[0]>0)
    rr=parse_measured_receipt(normal,measured_data["measured.receipt.json"])
    exact_fields(rr,"schema event parent static_receipt_pin4 static_baseline_pin4 native_pin4 manifest_pin4 route_review_pin4 actor_pins parent_source_pin4 runtime_qualification_pin4 neutral_process route_processes parent_proofs record_pins artifact_pins maintained_totals test_totals complete_slot_roster accepted_profiles runtime_image whole_project_coverage disk_profile provider "+" ".join(MEASURED_CONTROLS))
    need(rr["schema"]==MEASURED_RECEIPT and same(normal,rr["event"],event) and rr["parent"]==parent and
         rr["static_receipt_pin4"]==normal.pin4(static_data["coverage.receipt.json"]) and
         rr["static_baseline_pin4"]==normal.pin4(static_data["baseline.json"]) and rr["native_pin4"]==t["native_pin4"] and
         rr["manifest_pin4"]==manifest_pin and rr["route_review_pin4"]==route_review_pin and same(normal,rr["actor_pins"],actor_pins) and
         rr["parent_source_pin4"]==parent_source_pin and rr["runtime_qualification_pin4"]==normal.pin4(measured_data["runtime.json"]) and
         same(normal,rr["artifact_pins"],{n:normal.pin4(b) for n,b in measured_data.items() if n!="measured.receipt.json"}) and
         type(rr["complete_slot_roster"]) is type(rr["accepted_profiles"]) is int and rr["complete_slot_roster"]==69 and rr["accepted_profiles"]==3 and
         rr["whole_project_coverage"] is rr["disk_profile"] is rr["provider"] is False and
         all(type(rr[k]) is int and rr[k]==v for k,v in MEASURED_CONTROLS.items()))
    sr,auth,static=verify_static(normal,t,event,static_data["coverage.receipt.json"],static_data["authority.json"],
                               static_data["baseline.json"],static_data["coverage.lcov"],rr["static_receipt_pin4"])
    need(same(normal,auth,authority) and prod.verify_report(authority,static)==static["totals"] and
         prod.render(authority,static)==static_data["coverage.lcov"])
    admitted=admit(normal,template_raw,normal.pin4(template_raw),workflow_raw,event,static_data["coverage.receipt.json"],
                  static_data["authority.json"],static_data["baseline.json"],static_data["coverage.lcov"],
                  rr["static_receipt_pin4"],measured_data["runtime.json"],rr["runtime_qualification_pin4"],
                  measured_data["neutral.json"],actor_pins["flitz_ram_hosted_measured_runtime.py"])
    plan,review=admitted["plan"],admitted["reviewed"]
    need(normal.wire(plan)==measured_data["plan.json"] and normal.wire(review)==measured_data["reviewed.json"] and
         plan["identity"]["runner_image"]==rr["runtime_image"] and
         len(plan["inventory"])==len(static["files"])==167)
    files=[]
    for row,s in zip(plan["inventory"],static["files"],strict=True):
        need(same(normal,{k:row[k] for k in ("path","class","pin4","physical_lines")},{k:s[k] for k in ("path","class","pin4","physical_lines")}))
        files.append({**row,"statements":s["statements"],"branch_arcs":s["possible_branch_arcs"],"no_branch":s["reporter_no_branch"]})
    base={"schema":normal.BASELINE,"identity":plan["identity"],"plan_sha256":normal.digest(normal.wire(plan)),"files":files}
    need(normal.wire(base)==measured_data["normalized.baseline.json"])
    records=normal.parse(measured_data["compact.records.json"],normal.MAX_DOCUMENT_BYTES)
    slots=normal.validate_plan(plan,review)
    need(type(records) is dict and set(records)==set(slots)==set(rr["record_pins"]) and len(slots)==69 and
         set(rr["route_processes"])==set(rr["parent_proofs"])==set(DIRECT))
    measured_process_admission(normal,"neutral",rr["neutral_process"],normal.pin4(measured_data["neutral.json"]))
    reviewed_slots={x["slot_id"]:x for x in t["slots"]}
    need(set(reviewed_slots)==set(slots))
    for slot in sorted(slots):
        record=records[slot]
        if slot in DIRECT:
            measured_parent_admission(normal,slot,rr["route_processes"][slot],rr["parent_proofs"][slot],record,reviewed_slots[slot])
        else:
            need(type(record) is dict and record.get("state")=="UNTRACED_SEPARATE_OWNER_NOT_RUN")
    report=normal.merge_profiles(plan,base,review,{k:normal.wire(v) for k,v in records.items()},rr["record_pins"])
    need(normal.wire(report)==measured_data["normalized.report.json"] and report["accepted_profiles"]==3 and
         report["complete_supported_slots"] is True and report["complete_source_roster"]==167 and
         report["complete_slot_roster"]==69 and report["whole_entry_roster_profiled"] is report["whole_slot_roster_profiled"] is report["provider"] is False and
         same(normal,report["totals_by_source_class"],{"maintained":rr["maintained_totals"],"test":rr["test_totals"]}))
    maintained=[x for x in static["files"] if x["class"]=="maintained"]
    observed={x["path"]:{"hit":x["hit"],"arcs":x["branch_observed"]} for x in report["files"] if x["class"]=="maintained"}
    need(len(maintained)==len(observed)==98 and rr["maintained_totals"]["files"]==98 and rr["test_totals"]["files"]==69)
    lcov=prod.canonical_lcov(maintained,observed)
    projected,_=prod.verify_lcov(maintained,lcov)
    need(lcov==measured_data["coverage.lcov"] and same(normal,projected,observed))
    return lcov,{"schema":VERIFIED_UPLOAD,"event":event,"parent":parent,"manifest_pin4":manifest_pin,"native_pin4":t["native_pin4"],
                 "route_review_pin4":route_review_pin,"actor_pins":actor_pins,"verifier_parent_pin4":parent_source_pin,
                 "static_receipt_pin4":rr["static_receipt_pin4"],"measured_receipt_pin4":normal.pin4(measured_data["measured.receipt.json"]),
                 "static_lcov_pin4":normal.pin4(static_data["coverage.lcov"]),"lcov_pin4":normal.pin4(lcov),
                 "runtime_image":rr["runtime_image"],"runtime_qualification_pin4":rr["runtime_qualification_pin4"],
                 "maintained_totals":rr["maintained_totals"],"test_totals":rr["test_totals"],
                 "complete_source_roster":167,"complete_slot_roster":69,"accepted_profiles":3,"tests_passed":93,
                 "same_static_geometry":True,"normalized_union_revalidated":True,"source_closed":True,
                 "whole_project_coverage":False,"test_rerun":False,"disk_profile":False,"provider":False}


VERIFIED_ARTIFACTS=("coverage.lcov","provider-admission.json")
PROVIDER_INVENTED_CONTROLS=32
PROVIDER_INTAKE_CONTROLS=7
PROVIDER_TOTAL_FIELDS="files lines hit missed branches branches_observed_arcs branches_reporter_exempt branches_supplier_hit branches_missing zero_file_hits"


def positive_pin(normal,value):
    return normal.pin_ok(value) and value[0]>0 and all(set(v)!={"0"} for v in value[1:])


def provider_totals(normal,rows,totals,observed=None):
    """Exact static geometry; only the maintained LCOV supplies observed IDs."""
    exact_fields(totals,PROVIDER_TOTAL_FIELDS)
    need(all(type(v)is int and 0<=v<=normal.MAX_DOCUMENT_BYTES for v in totals.values()))
    line_count=sum(len(r["statements"]) for r in rows)
    branch_count=sum(len(r["possible_branch_arcs"]) for r in rows)
    max_exempt=sum(sum(a[0] in r["reporter_no_branch"] for a in r["possible_branch_arcs"]) for r in rows)
    need(totals["files"]==len(rows) and totals["lines"]==line_count and totals["branches"]==branch_count and
         totals["hit"]+totals["missed"]==line_count and
         totals["branches_observed_arcs"]+totals["branches_reporter_exempt"]==totals["branches_supplier_hit"] and
         totals["branches_supplier_hit"]+totals["branches_missing"]==branch_count and
         totals["branches_reporter_exempt"]<=max_exempt and
         0<=totals["zero_file_hits"]<=len(rows) and
         len(rows)-totals["zero_file_hits"]<=totals["hit"])
    if observed is not None:
        need(type(observed)is dict and set(observed)=={r["path"] for r in rows})
        hit=arcs=exempt=zero=0
        for row in rows:
            x=observed[row["path"]]
            exact_fields(x,"hit arcs")
            h=set(x["hit"]);a={tuple(v) for v in x["arcs"]};p={tuple(v) for v in row["possible_branch_arcs"]}
            need(h<=set(row["statements"]) and a<=p and {v[0] for v in a}<=h)
            hit+=len(h);arcs+=len(a);zero+=not h
            exempt+=sum(v[0] in row["reporter_no_branch"] for v in p-a)
        need((hit,arcs,exempt,zero)==(totals["hit"],totals["branches_observed_arcs"],
                                    totals["branches_reporter_exempt"],totals["zero_file_hits"]))


def provider_upload_data(normal,prod,template_raw,workflow_raw,event,parent,authority,manifest_pin,
                         actor_pins,parent_source_pin,route_review_pin,test_pin,static_data,verified_data):
    """Consumer of a current same-run independently retained admission only.

    The caller authenticates the exact successful verifier's artifact ID,
    download digest, source, direct parent and input custody. No supplier,
    measurement, normalized profile, test replay or provider call is made
    here. Both actual LCOVs must encode one identical complete maintained
    line/branch identity universe; the original static map has zero hits.
    """
    need(type(static_data)is type(verified_data)is dict and set(static_data)==set(STATIC_ARTIFACTS) and
         set(verified_data)==set(VERIFIED_ARTIFACTS) and
         all(type(x)is bytes and 0<len(x)<=normal.MAX_DOCUMENT_BYTES for x in (*static_data.values(),*verified_data.values())) and
         all(sum(map(len,d.values()))<=32*1024*1024 for d in (static_data,verified_data)))
    t=verify_template(normal,template_raw,normal.pin4(template_raw),workflow_raw);event_identity(event,t)
    need(normal.oid_ok(parent) and parent!="0"*40 and parent!=event["head"] and
         all(normal.oid_ok(event[k]) and event[k]!="0"*40 for k in ("head","tree")) and
         t["manifest_pin4"]==manifest_pin and len(t["inventory"])==167 and len(t["slots"])==69 and
         type(actor_pins)is dict and set(actor_pins)==set(MEASURED_ACTOR_NAMES) and
         all(positive_pin(normal,p) for p in (*actor_pins.values(),manifest_pin,t["native_pin4"],parent_source_pin,route_review_pin,test_pin)))
    r=normal.parse(verified_data["provider-admission.json"],normal.MAX_DOCUMENT_BYTES)
    exact_fields(r,"schema event parent manifest_pin4 native_pin4 route_review_pin4 actor_pins verifier_parent_pin4 static_receipt_pin4 measured_receipt_pin4 static_lcov_pin4 lcov_pin4 runtime_image runtime_qualification_pin4 maintained_totals test_totals complete_source_roster complete_slot_roster accepted_profiles tests_passed same_static_geometry normalized_union_revalidated source_closed whole_project_coverage test_rerun disk_profile provider verifier_test_pin4 invented_controls owner_metadata_controls diagnostic_metadata_controls provider_intake_controls")
    need(r["schema"]==VERIFIED_UPLOAD and same(normal,r["event"],event) and r["parent"]==parent and
         r["manifest_pin4"]==manifest_pin and r["native_pin4"]==t["native_pin4"] and
         r["route_review_pin4"]==route_review_pin and same(normal,r["actor_pins"],actor_pins) and
         r["verifier_parent_pin4"]==parent_source_pin and r["verifier_test_pin4"]==test_pin and
         r["runtime_image"] in (IMAGE,IMAGE36) and
         all(positive_pin(normal,r[k]) for k in ("measured_receipt_pin4","runtime_qualification_pin4")) and
         r["static_receipt_pin4"]==normal.pin4(static_data["coverage.receipt.json"]) and
         r["static_lcov_pin4"]==normal.pin4(static_data["coverage.lcov"]) and
         r["lcov_pin4"]==normal.pin4(verified_data["coverage.lcov"]) and
         all(type(r[k])is int and r[k]==v for k,v in {"complete_source_roster":167,"complete_slot_roster":69,
             "accepted_profiles":3,"tests_passed":93,"invented_controls":PROVIDER_INVENTED_CONTROLS,
             "owner_metadata_controls":26,"diagnostic_metadata_controls":8,"provider_intake_controls":PROVIDER_INTAKE_CONTROLS}.items()) and
         all(r[k] is True for k in ("same_static_geometry","normalized_union_revalidated","source_closed")) and
         all(r[k] is False for k in ("whole_project_coverage","test_rerun","disk_profile","provider")))
    _,auth,baseline=verify_static(normal,t,event,static_data["coverage.receipt.json"],static_data["authority.json"],
                                 static_data["baseline.json"],static_data["coverage.lcov"],r["static_receipt_pin4"])
    need(same(normal,auth,authority) and prod.verify_report(authority,baseline)==baseline["totals"] and
         prod.render(authority,baseline)==static_data["coverage.lcov"])
    maintained=[x for x in baseline["files"] if x["class"]=="maintained"]
    tests=[x for x in baseline["files"] if x["class"]=="test"]
    need(len(maintained)==98 and len(tests)==69)
    zero,_=prod.verify_lcov(maintained,static_data["coverage.lcov"])
    observed,_=prod.verify_lcov(maintained,verified_data["coverage.lcov"])
    need(all(not v["hit"] and not v["arcs"] for v in zero.values()) and set(zero)==set(observed) and
         prod.canonical_lcov(maintained,observed)==verified_data["coverage.lcov"])
    provider_totals(normal,maintained,r["maintained_totals"],observed)
    # Test totals remain prior independently verified metadata: validate
    # their full static denominator and conservation, never upload them.
    provider_totals(normal,tests,r["test_totals"])
    return verified_data["coverage.lcov"],r
