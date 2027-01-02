"""RAM supplemental CPython 3.14.4 current-event measured authority.

Source-only adapter. Every event owner must independently hold the exact
reviewed template, full current native/source manifest, current static
producer artifact and fresh measured runtime neutral proof. This module
does not fetch data, run tests, install suppliers, upload or ship profiles.
"""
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
    "ordinary-coverage-summary": ("tools/ci/test_flitz_coverage_summary.py",12,"summary",674),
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
         r["neutral_controls"]==22 and r["environment_controls"]==6 and r["bounds_controls"]==10 and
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
    need(sum(s["expected_registered"] or 0 for s in rows)==87 and len(rows)==len(t["slots"]) and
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
