"""Invented controls for same-run coverage summary; no network, Git or compiler launched."""

import copy
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

import flitz_coverage_summary as cs
from flitz_coverage_produce import wire

CTX = {
    "repo": "strmt7/FlitzRAM",
    "head": "a" * 40,
    "run": 51,
    "attempt": 2,
    "repo_id": 88,
    "build": "failure",
}
ALLOWED = {
    "src/a.cpp": {"lines": 4},
    "src/b.hpp": {"lines": 6},
}
FIRST = b"SF:src/a.cpp\nDA:1,2\nDA:2,0\nLF:2\nLH:1\nend_of_record\n"
SECOND = b"SF:src/a.cpp\nDA:1,1\nDA:2,5\nLF:2\nLH:2\nend_of_record\n"


def metadata(lane="one"):
    return {
        "total_count": 1,
        "artifacts": [
            {
                "name": cs.artifact_name(CTX, lane),
                "expired": False,
                "id": 101,
                "size_in_bytes": 100,
                "digest": "sha256:" + "b" * 64,
                "workflow_run": {
                    "id": CTX["run"],
                    "repository_id": CTX["repo_id"],
                    "head_repository_id": CTX["repo_id"],
                    "head_branch": "main",
                    "head_sha": CTX["head"],
                },
            }
        ],
    }


def zipped(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, body in files:
            archive.writestr(name, body)
    return stream.getvalue()


def bundle(lane, report):
    inv = {
        p: {"path": p, "class": "maintained", "language": "native", "lines": row["lines"]} for p, row in ALLOWED.items()
    }
    run = {"id": str(CTX["run"]), "attempt": CTX["attempt"], "job": "build"}
    identity = {"repo": "FlitzRAM", "head": CTX["head"], "lane": lane}
    profile = {"path": "merged.profdata", "bytes": 1, "sha256": "c" * 64}
    pin = {k: profile[k] for k in ("bytes", "sha256")}
    producer = identity | {
        "schema": "flitz-native-coverage-producer-v1",
        "state": "CAPTURE_COMPLETE",
        "config_sha256": "d" * 64,
        "scope_sha256": "e" * 64,
        "tools": {},
        "profdata": pin,
        "empty": pin,
        "observed": pin,
        "tests": {"registered": 2, "passed": 1, "skipped": 1},
        "upload": False,
        "actual_mount": False,
        "physical_gpu": False,
    }
    inventory = identity | {
        "schema": "flitz-coverage-source-inventory-v1",
        "run": run,
        "files": [inv[p] for p in sorted(inv)],
        "compiled_maintained_native": ["src/a.cpp"],
        "uncompiled_maintained_native": ["src/b.hpp"],
        "all_other_languages_and_platforms_not_counted": True,
    }
    data = cs.report_lines(report, inv)
    hits, lines = cs.fraction(data)
    totals = {
        "lines": lines,
        "lines_hit": hits,
        "branches": None,
        "branches_hit": None,
        "function_rows": 1,
        "function_rows_hit": 1,
    }
    receipt = identity | {
        "schema": "flitz-native-coverage-receipt-v2",
        "run": run,
        "producer_sha256": cs.digest(wire(producer)),
        "scope_sha256": producer["scope_sha256"],
        "compiler": {"id": "clang", "toolchain_sha256": cs.digest(wire(producer["tools"]))},
        "coverage_mode": "line-only-unique-da",
        "branches_uploaded": False,
        "counts_scoped_to_one_profile": True,
        "carryforward_allowed": False,
        "functions_uploaded": False,
        "upload_performed": False,
        "report_bytes": len(report),
        "report_sha256": cs.digest(report),
        "source_inventory_count": 2,
        "compiled_source_count": 1,
        "uncompiled_sources": ["src/b.hpp"],
        "profile_inputs": [profile],
        "profile_inputs_sha256": cs.digest(wire([profile])),
        "empty_bytes": 1,
        "empty_sha256": profile["sha256"],
        "measured_bytes": 1,
        "measured_sha256": profile["sha256"],
        "registered_tests": ["pass", "skip"],
        "passed_tests": ["pass"],
        "skipped_tests": ["skip"],
        "compiled_without_mapping": [],
        "mapped_without_uploaded_lines": [],
        "files": [{"path": "src/a.cpp", **totals}],
        "totals": totals,
        "summary_discrepancy_paths": [],
    }
    return inv, {
        "coverage.lcov": report,
        "coverage.receipt.json": wire(receipt),
        "coverage-inventory.json": wire(inventory),
        "producer.json": wire(producer),
    }


class SummaryControls(unittest.TestCase):
    def test_exact_native_artifact(self):
        value = cs.select_artifact(CTX, "one", metadata())
        self.assertEqual(value, {"lane": "one", "id": 101, "bytes": 100, "sha256": "b" * 64})
        self.assertIsNone(cs.select_artifact(CTX, "one", {"total_count": 0, "artifacts": []}))

    def test_artifact_refusals(self):
        for mutate in (
            lambda v: v.update(total_count=2),
            lambda v: v["artifacts"][0].update(name="other-run"),
            lambda v: v["artifacts"][0].update(expired=True),
            lambda v: v["artifacts"][0].update(id=True),
            lambda v: v["artifacts"][0].update(size_in_bytes=cs.ARCHIVE_CAP + 1),
            lambda v: v["artifacts"][0].update(digest="sha256:" + "b" * 40),
            lambda v: v["artifacts"][0]["workflow_run"].update(id=52),
            lambda v: v["artifacts"][0]["workflow_run"].update(head_sha="a" * 64),
            lambda v: v["artifacts"][0]["workflow_run"].update(head_repository_id=87),
        ):
            value = metadata()
            mutate(value)
            with self.assertRaises(cs.Refusal):
                cs.select_artifact(CTX, "one", value)

    def test_manifest_distinguishes_missing(self):
        row = cs.select_artifact(CTX, "one", metadata())
        result = cs.manifest(CTX, "c" * 64, ["one", "two"], ["unused"], [row])
        self.assertEqual(result["artifacts"], [row])
        with self.assertRaises(cs.Refusal):
            cs.manifest(CTX | {"build": "success"}, "c" * 64, ["one", "two"], [], [row])
        with self.assertRaises(cs.Refusal):
            cs.manifest(CTX, "c" * 64, ["one", "two"], [], [row, row | {"lane": "two"}])

    def test_zip_owned_four_exact_members(self):
        values = [(name, b"fixture") for name in cs.CAPS]
        self.assertEqual(cs.unpack(zipped(values)), dict(values))
        for bad in (
            zipped(values[:-1]),
            zipped(values[:-1] + [("../producer.json", b"x")]),
            zipped(values[:-1] + [("producer.json/sub", b"x")]),
            zipped(values) + b"trailing",
            b"PK\x05\x06" + b"\x00" * 18,
        ):
            with self.assertRaises(cs.Refusal):
                cs.unpack(bad)

    def test_archive_digest_and_distinct_paths(self):
        values = [(name, b"fixture") for name in cs.CAPS]
        raw = zipped(values)
        row = {"lane": "one", "id": 101, "bytes": len(raw), "sha256": cs.digest(raw)}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(strict=True)
            p = root / "archive.zip"
            p.write_bytes(raw)
            self.assertEqual(list(cs.raw_archives(root, [row])), [("one", dict(values))])
            with self.assertRaises(cs.Refusal):
                list(cs.raw_archives(root, [row | {"sha256": "b" * 64}]))
            (root / "second.zip").write_bytes(raw)
            with self.assertRaises(cs.Refusal):
                list(cs.raw_archives(root, [row]))

    def test_lcov_shape_and_cap(self):
        self.assertEqual(cs.report_lines(FIRST, ALLOWED), {"src/a.cpp": {1: 2, 2: 0}})
        for bad in (
            FIRST.replace(b"DA:2,0", b"DA:1,0"),
            FIRST.replace(b"DA:2,0", b"DA:5,0"),
            FIRST.replace(b"LH:1", b"LH:2"),
            FIRST.replace(b"src/a.cpp", b"unknown.cpp"),
            FIRST + FIRST,
            FIRST.replace(b"LF:2", b"BRF:2\nLF:2"),
            FIRST.replace(b"DA:1,2", b"DA:1,18446744073709551616"),
            FIRST[:-1],
        ):
            with self.assertRaises(cs.Refusal):
                cs.report_lines(bad, ALLOWED)

    def test_exact_receipt_and_dedup(self):
        inv, one = bundle("one", FIRST)
        _, two = bundle("two", SECOND)
        result = {
            "one": cs.verify_bundle(CTX, "d" * 64, "one", inv, inv, one),
            "two": cs.verify_bundle(CTX, "d" * 64, "two", inv, inv, two),
        }
        summary = cs.render(CTX, ["one", "three", "two"], ["unused"], inv, result).decode()
        self.assertIn("Deduplicated measured lines: **2/2 (100.00%)", summary)
        self.assertNotIn("3/4", summary)
        self.assertIn("NO VALIDATED ARTIFACT", summary)
        self.assertIn("Not enabled: unused", summary)
        self.assertIn("Provider upload and processing are not asserted", summary)
        self.assertEqual(cs.chart(2, 3).split()[1], "(66.66%)")

    def test_no_artifact_no_percentage(self):
        summary = cs.render(CTX, ["one"], [], ALLOWED, {}).decode()
        self.assertIn("not measured", summary)
        self.assertNotIn("0.00%", summary)

    def test_wrong_bundle_identity_and_counts(self):
        inv, original = bundle("one", FIRST)
        for file, mutate in (
            ("coverage.receipt.json", lambda o: o.update(head="a" * 64)),
            ("coverage.receipt.json", lambda o: o.update(lane="two")),
            ("coverage.receipt.json", lambda o: o["run"].update(attempt=1)),
            ("coverage.receipt.json", lambda o: o.update(report_sha256="b" * 64)),
            ("coverage.receipt.json", lambda o: o.update(upload_performed=True)),
            ("coverage.receipt.json", lambda o: o["totals"].update(lines_hit=2)),
            ("coverage-inventory.json", lambda o: o["files"][0].update(lines=9)),
            ("producer.json", lambda o: o.update(state="HOLD")),
        ):
            changed = copy.deepcopy(original)
            obj = cs.decode(changed[file], canonical=True)
            mutate(obj)
            changed[file] = wire(obj)
            with self.assertRaises(cs.Refusal):
                cs.verify_bundle(CTX, "d" * 64, "one", inv, inv, changed)

    def grouped_bundle(self, pairs=None):
        from test_flitz_coverage_validate import grouped_fixture, grouped_validated

        source = grouped_fixture() if pairs is None else grouped_fixture(pairs)
        scope, inventory, producer, payload, _, _ = source
        identity = {
            "repo": "FlitzRAM",
            "head": CTX["head"],
            "lane": "one",
            "run": {"id": str(CTX["run"]), "attempt": CTX["attempt"], "job": "build"},
        }
        for row in (scope, inventory, producer):
            row.update(identity)
        universe = inventory["tracked_source_universe"]
        universe["head"] = CTX["head"]
        producer["scope_sha256"] = cs.digest(wire(scope))
        producer["inventory_sha256"] = cs.digest(wire(inventory))
        producer["config_sha256"] = "d" * 64
        report, receipt = grouped_validated(scope, inventory, producer, payload)
        inv = {row["path"]: row for row in inventory["files"]}
        maintained = {p: row for p, row in inv.items() if row["class"] == "maintained"}
        artifact = {
            "coverage.lcov": report,
            "coverage.receipt.json": receipt,
            "coverage-inventory.json": wire(inventory),
            "producer.json": wire(producer),
        }
        return inv, maintained, artifact, universe

    def test_grouped_validated_pair_and_direct_mixing(self):
        from test_flitz_coverage_validate import BASE
        from test_flitz_coverage_validate import FIRST as GROUP_FIRST

        branch_only = b"SF:src/b.hpp\nBRDA:1,0,0,-\nBRDA:1,0,1,-\nBRF:2\nBRH:0\nLF:0\nLH:0\nend_of_record\n"
        zero_mapped = b"SF:src/b.hpp\nBRF:0\nBRH:0\nLF:0\nLH:0\nend_of_record\n"
        for pairs in (
            None,
            ((BASE, GROUP_FIRST), (b"", b"")),
            ((BASE, GROUP_FIRST), (branch_only, branch_only)),
            ((BASE, GROUP_FIRST), (zero_mapped, zero_mapped)),
        ):
            with self.subTest(pairs=pairs is not None, branch_only=pairs and bool(pairs[1][0])):
                inv, maintained, artifact, universe = self.grouped_bundle(pairs)
                grouped = cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, artifact, universe)
                receipt = cs.decode(artifact["coverage.receipt.json"], canonical=True)
                self.assertEqual(grouped["groups"], 2)
                self.assertEqual(cs.fraction(grouped["data"]), (receipt["totals"]["lines_hit"], 2))
                self.assertEqual(
                    grouped["mapped"], {"src/a.cpp", "src/b.hpp"} if pairs and pairs[1][0] else {"src/a.cpp"}
                )
                if pairs and pairs[1][0]:
                    self.assertEqual(receipt["mapped_without_uploaded_lines"], ["src/b.hpp"])
                    self.assertEqual(receipt["compiled_without_mapping"], [])
                    self.assertNotIn("src/b.hpp", grouped["data"])
                _, direct = bundle("two", SECOND)
                direct_inventory = cs.decode(direct["coverage-inventory.json"], canonical=True)
                direct_receipt = cs.decode(direct["coverage.receipt.json"], canonical=True)
                direct_inventory["files"] = [inv[p] for p in sorted(inv)]
                direct_inventory["uncompiled_maintained_native"] = ["src/b.hpp", "src/c.cpp"]
                direct_receipt["uncompiled_sources"] = ["src/b.hpp", "src/c.cpp"]
                direct_receipt["source_inventory_count"] = len(maintained)
                direct["coverage-inventory.json"] = wire(direct_inventory)
                direct["coverage.receipt.json"] = wire(direct_receipt)
                direct_result = cs.verify_bundle(CTX, "d" * 64, "two", inv, maintained, direct)
                summary = cs.render(
                    CTX, ["one", "two"], [], maintained, {"one": grouped, "two": direct_result}
                ).decode()
                self.assertIn("VALIDATED (2 binary groups)", summary)
                self.assertIn("Deduplicated measured lines: **2/2 (100.00%)", summary)
                self.assertNotIn("4/4", summary)
                self.assertIn("Provider upload and processing are not asserted", summary)

    def test_grouped_refusals(self):
        inv, maintained, artifact, universe = self.grouped_bundle()
        with self.assertRaises(cs.Refusal):
            cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, artifact)
        with self.assertRaises(cs.Refusal):
            cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, artifact, universe | {"tree": "a" * 40})
        for mutate in (
            lambda r: r.update(group_roster_sha256="b" * 64),
            lambda r: r.update(counts_scoped_to_one_profile=True),
            lambda r: r.update(test_attribution="PER_TEST"),
            lambda r: r.update(branches_uploaded=True),
            lambda r: r["totals"].update(branches=2),
            lambda r: r["groups"][0].update(build_id="a" * 40),
            lambda r: r["groups"][0].update(empty_records=True),
            lambda r: r["groups"][0]["native_and_detail_files"][0].update(summary_discrepancy=True),
            lambda r: r["groups"][0]["native_and_detail_files"][0]["empty_unique"].update(LH=1),
            lambda r: r["groups"][1]["native_and_detail_files"][0]["measured_unique"].update(LH=0),
            lambda r: r.update(compiled_without_mapping=[]),
            lambda r: r["files"][0].update(function_rows=2),
        ):
            changed = copy.deepcopy(artifact)
            obj = cs.decode(changed["coverage.receipt.json"], canonical=True)
            mutate(obj)
            changed["coverage.receipt.json"] = wire(obj)
            with self.assertRaises(cs.Refusal):
                cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, changed, universe)
        # Exact producer/inventory/report pins alone are not sufficient: they
        # must also join the independently retained groups and current source.
        for key, mutate in (
            ("producer.json", lambda o: o["groups"][0].update(source_whitelist=[])),
            ("coverage-inventory.json", lambda o: o["files"][0].update(lines=9)),
        ):
            changed = copy.deepcopy(artifact)
            obj = cs.decode(changed[key], canonical=True)
            mutate(obj)
            changed[key] = wire(obj)
            receipt = cs.decode(changed["coverage.receipt.json"], canonical=True)
            if key == "producer.json":
                receipt["producer_sha256"] = cs.digest(changed[key])
            else:
                producer = cs.decode(changed["producer.json"], canonical=True)
                producer["inventory_sha256"] = cs.digest(changed[key])
                changed["producer.json"] = wire(producer)
                receipt["producer_sha256"] = cs.digest(changed["producer.json"])
                receipt["inventory_sha256"] = cs.digest(changed[key])
            changed["coverage.receipt.json"] = wire(receipt)
            with self.assertRaises(cs.Refusal):
                cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, changed, universe)

    def test_grouped_native_pair_role_and_lcov_join_refusals(self):
        inv, maintained, artifact, universe = self.grouped_bundle()

        def rewrite_both(change):
            changed = copy.deepcopy(artifact)
            producer = cs.decode(changed["producer.json"], canonical=True)
            receipt = cs.decode(changed["coverage.receipt.json"], canonical=True)
            change(producer["groups"][0])
            change(receipt["groups"][0])
            changed["producer.json"] = wire(producer)
            receipt["producer_sha256"] = cs.digest(changed["producer.json"])
            changed["coverage.receipt.json"] = wire(receipt)
            return changed

        def maintained_row(group):
            return next(row for row in group["native_source_partition"] if row["class"] == "maintained")

        for mutation in (
            lambda g: g.pop("native_summary_empty"),
            lambda g: g["native_summary_empty"].update(path=g["native_summary_measured"]["path"]),
            lambda g: g["native_summary_empty"]["pin4"].__setitem__(0, 0),
            lambda g: g["native_source_partition"].append(copy.deepcopy(g["native_source_partition"][0])),
            lambda g: maintained_row(g).update(git="f" * 40),
            lambda g: maintained_row(g).update(language="python"),
            lambda g: maintained_row(g).update({"class": "test"}),
            lambda g: maintained_row(g)["empty"]["functions"].__setitem__(1, 1),
            lambda g: maintained_row(g)["measured"]["regions"].__setitem__(0, True),
            lambda g: maintained_row(g)["measured"]["lines"].__setitem__(1, 0),
            lambda g: g.update(mapped_maintained_sources=[]),
            lambda g: g.update(no_maintained_mapping=True),
        ):
            with self.assertRaises((cs.Refusal, cs.ValidatorRefusal)):
                cs.verify_bundle(CTX, "d" * 64, "one", inv, maintained, rewrite_both(mutation), universe)


    def durable_fixture(self):
        # Invented full source metadata and independently admitted result
        # shapes, not compiler output, a real artifact, or a provider result.
        names={"src/a.cpp":b"a\nb\nc\n","src/b.hpp":b"a\nb\nc\n",
               "src/shader.hlsl":b"shader\n","tests/t.cpp":b"test\n"}
        inv={}
        for p,body in names.items():
            n,h,g,_=cs.durable_pin(body)
            inv[p]={"path":p,"git":g,"class":"test" if p.startswith("tests/") else "maintained",
                    "language":"native","sha256":h,"bytes":n,"lines":body.count(b"\n"),
                    "git_attributes":{"text":"auto","eol":"lf"},"normalization":"raw",
                    "native_bytes":n,"native_sha256":h}
        maintained={p:r for p,r in inv.items() if r["class"]=="maintained"}
        ctx=dict(CTX,build="success",attempt=1,repo_id=1519938174)
        enabled=["one","two"];disabled=["off"]
        refs=[{"lane":lane,"id":100+i,"bytes":10+i,"sha256":str(i+1)*64}
              for i,lane in enumerate(enabled)]
        config_hash="d"*64
        index=wire(cs.manifest(ctx,config_hash,enabled,disabled,refs))
        results={"one":{"data":{"src/a.cpp":{1:2,2:0}},"compiled":{"src/a.cpp"},
                        "mapped":{"src/a.cpp"},"passed":1,"skipped":0,"discrepancies":0},
                 "two":{"data":{"src/a.cpp":{1:1,2:5},"src/b.hpp":{3:0}},
                        "compiled":{"src/a.cpp","src/b.hpp"},"mapped":{"src/a.cpp","src/b.hpp"},
                        "passed":2,"skipped":1,"discrepancies":1,"groups":2}}
        native=[{"path":p,"mode":"100644","git":r["git"],"language":r["language"],"class":r["class"]}
                for p,r in inv.items()]
        native.append({"path":"docs/info.md","mode":"100644","git":"1"*40,"language":None,"class":"suffix-exempt"})
        universe={"schema":"flitz-tracked-source-universe-v1","head":ctx["head"],"tree":"2"*40,
                  "tree_roster_sha256":"3"*64,"index_roster_sha256":"4"*64,"tracked":len(native),
                  "classified":len(inv),"suffix_exempt":1,"rows":sorted(native,key=lambda x:x["path"]),
                  "all_tracked_head_index_exact":True}
        event={"ref":"refs/heads/main","before":"5"*40,"after":ctx["head"],"forced":False,
               "created":False,"deleted":False,
               "repository":{"id":ctx["repo_id"],"full_name":ctx["repo"],"private":False}}
        return dict(ctx=ctx,config_hash=config_hash,enabled=enabled,disabled=disabled,inv=inv,
                    maintained=maintained,results=results,index_raw=index,index_sha=cs.digest(index),
                    universe=universe,event=event)

    def test_durable_union_complete_exact_overlap_and_shader_explicit(self):
        f=self.durable_fixture();before=copy.deepcopy(f["results"])
        raw=cs.durable_ordinary_union(**f)
        self.assertEqual(raw,cs.durable_ordinary_union(**f))
        self.assertEqual(f["results"],before)
        self.assertEqual(tuple(raw),cs.DURABLE_MEMBERS)
        self.assertEqual(raw["ordinary-index.json"],f["index_raw"])
        inv=cs.decode(raw["ordinary-source-inventory.json"],canonical=True)
        self.assertEqual(inv["roles"],[f["inv"][p] for p in sorted(f["inv"])])
        self.assertEqual(inv["trackedNativeUniverse"],f["universe"])
        self.assertEqual(inv["pushProvenance"]["pushBefore"],f["event"]["before"])
        self.assertFalse(inv["pushProvenance"]["directParentVerified"])
        u=cs.decode(raw["ordinary-line-union.json"],canonical=True)
        rows={r["path"]:r for r in u["rows"]}
        self.assertEqual((u["maintainedRoles"],u["compiledRoles"],u["mappedRoles"]),(3,2,2))
        self.assertEqual((u["observedLineIDs"],u["positiveLineIDs"]),(3,2))
        self.assertEqual(rows["src/a.cpp"]["lines"],[[1,2],[2,5]])
        self.assertEqual(rows["src/b.hpp"]["lines"],[[3,0]])
        self.assertEqual(rows["src/shader.hlsl"]["lines"],[])
        self.assertEqual(rows["src/shader.hlsl"]["languageRole"],"shader-source")
        self.assertEqual(rows["src/shader.hlsl"]["state"],"UNCOMPILED_IN_ORDINARY_SCOPES")
        self.assertIs(u["shaderExecutableCoverageAssessed"],False)
        proof=cs.decode(raw["ordinary-line-union.receipt.json"],canonical=True)
        self.assertEqual(proof["verifiedArtifactCount"],2)
        for key,name in (("indexPin4","ordinary-index.json"),("sourceInventoryPin4","ordinary-source-inventory.json"),
                         ("lineUnionPin4","ordinary-line-union.json")):
            self.assertEqual(proof[key],cs.durable_pin(raw[name]))
        self.assertEqual([x["artifact"]["lane"] for x in proof["lanes"]],["one","two"])
        self.assertIs(proof["providerEligible"],False)
        self.assertIs(proof["externalIndependentAdmissionRequired"],True)

    def test_durable_union_missing_lane_or_index_digest_refused(self):
        f=self.durable_fixture();f["results"].pop("two")
        with self.assertRaisesRegex(cs.Refusal,"durable-complete"):
            cs.durable_ordinary_union(**f)
        f=self.durable_fixture();f["index_sha"]="f"*64
        with self.assertRaisesRegex(cs.Refusal,"durable-index"):
            cs.durable_ordinary_union(**f)
        f=self.durable_fixture();f["ctx"]["build"]="failure"
        with self.assertRaisesRegex(cs.Refusal,"durable-current-context"):
            cs.durable_ordinary_union(**f)

    def test_durable_union_bad_source_or_detail_refused(self):
        for kind,reason in (("foreign","durable-lane-shape"),("bool","durable-lane-lines"),
                            ("outside","durable-lane-lines"),("negative","durable-lane-lines"),
                            ("source","durable-source-raw"),("omit","durable-maintained-roster")):
            f=self.durable_fixture();row=f["results"]["one"]
            if kind=="foreign":row["compiled"].add("foreign.cpp")
            elif kind=="bool":row["data"]["src/a.cpp"][1]=True
            elif kind=="outside":row["data"]["src/a.cpp"][4]=1
            elif kind=="negative":row["data"]["src/a.cpp"][1]=-1
            elif kind=="source":f["inv"]["src/a.cpp"]["native_sha256"]="f"*64
            else:f["maintained"].pop("src/shader.hlsl")
            with self.subTest(kind=kind), self.assertRaisesRegex(cs.Refusal,reason):
                cs.durable_ordinary_union(**f)

    def test_durable_union_identity_artifact_and_shader_da_refusals(self):
        for kind,reason in (("repo","durable-current-context"),("head","durable-current-context"),
                            ("bool","durable-current-context"),("idcap","durable-artifact-pin"),
                            ("zero","durable-artifact-pin"),("duplicate","manifest-role"),
                            ("shader","durable-shader-da-unassessed"),
                            ("forced","durable-push-provenance"),("old-universe","durable-native-universe"),
                            ("foreign-native","durable-native-role"),("exempt","durable-native-exempt")):
            f=self.durable_fixture()
            if kind=="repo":f["ctx"]["repo_id"]+=1
            elif kind=="head":f["ctx"]["head"]="0"*40
            elif kind=="bool":f["ctx"]["run"]=True
            elif kind=="forced":f["event"]["forced"]=True
            elif kind=="old-universe":f["universe"]["head"]="9"*40
            elif kind=="foreign-native":
                next(r for r in f["universe"]["rows"] if r["path"]=="src/a.cpp")["git"]="9"*40
            elif kind=="exempt":
                next(r for r in f["universe"]["rows"] if r["path"]=="docs/info.md")["language"]="native"
            elif kind=="shader":
                row=f["results"]["one"];path="src/shader.hlsl"
                row["compiled"].add(path);row["mapped"].add(path);row["data"][path]={1:0}
            else:
                index=cs.decode(f["index_raw"],canonical=True)
                if kind=="idcap":index["artifacts"][0]["id"]=2**53
                elif kind=="zero":index["artifacts"][0]["sha256"]="0"*64
                else:index["artifacts"][1]["id"]=index["artifacts"][0]["id"]
                f["index_raw"]=wire(index);f["index_sha"]=cs.digest(f["index_raw"])
            with self.subTest(kind=kind), self.assertRaisesRegex(cs.Refusal,reason):
                cs.durable_ordinary_union(**f)

    def test_durable_publication_roster_and_member_cap_before_io(self):
        root=Path("/runner/temp/flitz-coverage-summary")
        docs=cs.durable_ordinary_union(**self.durable_fixture())
        cs.durable_publication_input(root,docs)
        for directory in (Path("relative/flitz-coverage-summary"),root.parent/"other"):
            with self.assertRaisesRegex(cs.Refusal,"durable-output-root"):
                cs.durable_publication_input(directory,docs)
        for changed in ({k:v for k,v in docs.items() if k!=cs.DURABLE_MEMBERS[0]},
                        {**docs,"other.json":b"x"},dict(reversed(tuple(docs.items())))):
            with self.assertRaisesRegex(cs.Refusal,"durable-output-roster"):
                cs.durable_publication_input(root,changed)
        cap=cs.DURABLE_UNION_CAP
        try:
            cs.DURABLE_UNION_CAP=8
            with self.assertRaisesRegex(cs.Refusal,"durable-member-cap"):
                cs.durable_publication_input(root,docs)
        finally:
            cs.DURABLE_UNION_CAP=cap

    def test_durable_directory_policy_and_known_retirement_order(self):
        root=Path("/runner/temp/flitz-coverage-summary")
        owner=cs.DurableOutputOwner(root,cs.durable_ordinary_union(**self.durable_fixture()))
        mark=(1,2,0o40700,owner.uid,owner.uid,2,4096,7,8)
        owner.directory(mark,True)
        for mode,uid in ((0o40722,owner.uid),(0o44700,owner.uid),(0o100400,owner.uid),
                         (0o40700,owner.uid+123456)):
            changed=(*mark[:2],mode,uid,*mark[4:])
            with self.assertRaisesRegex(cs.Refusal,"durable-directory"):
                owner.directory(changed,True)
        for kind,order,reason in (("ok",["named","held","close","named"],None),
                                  ("named",["named"],"durable-close-named-before"),
                                  ("held",["named","held"],"durable-close-held-before"),
                                  ("close",["named","held","close"],"close-error"),
                                  ("post",["named","held","close","named"],"durable-close-named-after")):
            contacts=[];changed=(*mark[:-1],mark[-1]+1)
            def named():
                contacts.append("named")
                return changed if kind=="named" or (kind=="post" and "close" in contacts) else mark
            def held():
                contacts.append("held")
                return changed if kind=="held" else mark
            def closer():
                contacts.append("close")
                if kind=="close":raise OSError("close-error")
            with self.subTest(kind=kind):
                if reason is None:cs.durable_close(mark,named,held,closer)
                else:
                    with self.assertRaisesRegex(OSError if kind=="close" else cs.Refusal,reason):
                        cs.durable_close(mark,named,held,closer)
                self.assertEqual(contacts,order)


if __name__ == "__main__":
    unittest.main()
