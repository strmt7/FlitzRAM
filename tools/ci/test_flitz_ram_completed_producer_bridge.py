"""Original same-job bridge synthetic controls; no real source, OS or upload."""

import unittest
from pathlib import PurePosixPath

from tools.ci import flitz_automatic_scoped_sarif as G
from tools.ci import flitz_completed_producer_projection as P
from tools.ci import flitz_producer_custody as C
from tools.ci import flitz_ram_completed_producer_bridge as B
from tools.ci import test_flitz_completed_producer_projection as F
from tools.ci import test_flitz_producer_custody as U


def owner(index, dependency_raw, report_raw):
    unit = C.Unit(index, 0, 200)
    d = unit.begin_direct("dependency", (4, 5), 0, 30)
    U.complete_direct(d)
    unit.finish_direct(d, 11)
    held = unit.begin_held("dependency", (4, 5), C.identity(dependency_raw), 20, 50)
    mark = U.complete_held(held, dependency_raw, 20)
    unit.finish_held(held, mark, 25)
    unit.dependency_closure(C.identity(dependency_raw), 26, current_repeat=True, dependency_join=True)
    d = unit.begin_direct("analyzer", (4, 5), 30, 60)
    U.complete_direct(d, 30, b"synthetic typed diagnostic")
    unit.finish_direct(d, 41)
    held = unit.begin_held("report", (4, 5), C.identity(report_raw), 50, 80)
    mark = U.complete_held(held, report_raw, 50)
    unit.finish_held(held, mark, 55)
    return unit


def zero_report(f):
    doc = P.closed_json(f["raw"])
    run = doc["runs"][0]
    run["results"] = []
    run["artifacts"] = []
    run["tool"]["driver"]["rules"] = []
    f["raw"] = P.canonical(doc)
    f["joined"].update(
        producer_observed_findings=0,
        rules=0,
        artifacts=0,
        physical_locations=0,
        primary_counts=dict.fromkeys((*P.PROJECT_KINDS, *P.EXTERNAL_KINDS), 0),
        raw=P.identity(f["raw"]),
    )


def fixture(prefix="/bridge", run="7", *, zero=False):
    entries = []
    bodies, rights = {}, {}
    direct = []
    roots, compilers = None, None
    for i, source in enumerate(B.SOURCES):
        f, local_bodies = F.fixture(P.RAM, i, prefix)
        if zero:
            zero_report(f)
        bodies.update(local_bodies)
        rights.update(f["authority"])
        roots, compilers = f["roots"], f["compilers"]
        local = [source, *(path for path in G.RAM_DEPENDENCIES[source] if path != source)]
        direct.append({"source": source, "local_dependencies": local})
        base = f["row"]
        work = PurePosixPath(base["report"]).parent
        plan = {key: base[key] for key in ("source", "directory", "target", "report")}
        dep_target = f"flitz_clang_unit_{i:04d}"
        plan.update(
            ordinal=i,
            relative=source,
            object=str(work / "never-built.o"),
            work=str(work),
            stem=f"flitz_ram_unit_{i:04d}",
            dependency_target=dep_target,
            local=local,
            dependency_argv=[
                compilers["cxx"],
                *P.RAM_BASIS,
                "-M",
                "-MF",
                str(work / "dependencies.d"),
                "-MT",
                dep_target,
                base["source"],
            ],
            analysis_argv=base["argv"],
        )
        dep_raw = b"fixed deps"
        raw = f["raw"]
        entries.append(
            {
                "plan": plan,
                "dependency_raw": dep_raw,
                "dependency": f["receipt"],
                "joined": f["joined"],
                "report_raw": raw,
                "final_report_raw": raw,
                "owner": owner(i, dep_raw, raw),
                "finish_tick": 56,
                "geometry_join": True,
                # Invented positive authority only; never inferred from true OS state.
                "containment": "INDEPENDENTLY_QUALIFIED",
            }
        )
    # Match the current denominator geometry with wholly invented outside
    # bodies. Only exact selected12 are supplied to the bridge.
    all_rows = {
        path: (body, "CXX_TU" if path in B.SOURCES else "CXX_HEADER", "SELECTED_DIRECT")
        for path, body in bodies.items()
    }
    for i in range(205):
        all_rows[f"include/synthetic_outside_{i:04d}.hpp"] = (b"unassessed\n", "CXX_HEADER", "UNASSESSED")
    rows = []
    for path in sorted(all_rows):
        raw, kind, disposition = all_rows[path]
        rows.append(
            {
                "path": path,
                "mode": "100644",
                "kind": kind,
                "disposition": disposition,
                **P.identity(raw),
                "git_sha256": P.native(raw, 64),
            }
        )
    context = F.context(P.RAM, run=run)
    policy = {
        "schema": "FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R2",
        "git_object_format": "sha256",
        "basis": list(P.RAM_BASIS),
        "reference": {
            "head": context["head"],
            "tree": context["tree"],
            "existing_cpu_head": "e" * 64,
            "existing_cpu_run": 1,
            "existing_cpu_job": 2,
        },
        "conventional": [{key: row[key] for key in ("path", "mode", "kind", "disposition")} for row in rows],
        "direct_roles": direct,
        "scope": "invented fixture; outside roles unassessed",
    }
    policy_raw = P.canonical(policy)
    context["policy_sha256"] = P.sha(policy_raw)
    manifest = {
        "schema": "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2",
        "state": "OBSERVED_IMMUTABLE_MATERIAL_ONLY",
        "source": context["head"],
        "tree": context["tree"],
        "git_object_format": "sha256",
        "native_tree": {"synthetic": True},
        "commit": {**P.identity(b"synthetic commit"), "git_sha256": "a" * 64},
        "tree_rows_sha256": "b" * 64,
        "enrollment_sha256": context["policy_sha256"],
        "source_roles": rows,
        "source_bytes": sum(row["bytes"] for row in rows),
        "selected_roles": 12,
        "selected_bytes": sum(len(body) for body in bodies.values()),
        "unassessed_roles": 205,
        "selected_direct_units": 7,
        "direct_profile": [{**row, "basis": list(P.RAM_BASIS)} for row in direct],
        "cmake": "NO",
        "compile_database": "NO",
        "compiler": "NO",
        "analysis": "NO",
        "repository_coverage": "UNASSESSED",
    }
    material_raw = P.canonical(manifest)
    context["material_sha256"] = P.sha(material_raw)
    return dict(
        context=context,
        policy_raw=policy_raw,
        material_raw=material_raw,
        bodies=bodies,
        rights=rights,
        roots=roots,
        compilers=compilers,
        entries=entries,
        current_repeat=True,
    )


def edit_manifest(f, change):
    value = P.closed_json(f["material_raw"])
    change(value)
    f["material_raw"] = P.canonical(value)
    f["context"]["material_sha256"] = P.sha(f["material_raw"])


class TestRamCompletedBridge(unittest.TestCase):
    def refusal(self, f, reason):
        actor = B.Completion()
        with self.assertRaisesRegex(ValueError, reason):
            actor.finish(**f)
        self.assertEqual(actor.state, "HOLD")
        with self.assertRaisesRegex(B.Hold, "BRIDGE_ALREADY_CONSUMED"):
            actor.finish(**fixture())
        return actor

    def test_complete_ordered_seven_twelve_original_roles(self):
        f = fixture()
        actor = B.Completion()
        category, doc = actor.finish(**f)
        self.assertEqual(actor.state, "FINISHED")
        self.assertTrue(all(entry["owner"].phase == "FINISHED" for entry in f["entries"]))
        props = doc["runs"][0]["properties"]
        self.assertEqual(
            (
                props["selectedUnitCount"],
                props["publicDependencyRoles"],
                props["producerFindings"],
                props["firstPartyResults"],
                props["outsideSelectedFirstPartyScope"],
            ),
            (7, 12, 21, 14, 7),
        )
        self.assertEqual(props["repositoryCoverage"], "UNASSESSED")
        self.assertTrue(category.startswith(G.CATEGORY_PREFIX))
        self.assertEqual(len(doc["runs"][0]["results"]), 14)
        with self.assertRaisesRegex(B.Hold, "BRIDGE_ALREADY_CONSUMED"):
            actor.finish(**fixture())

    def test_zero_only_when_full_completed_reports(self):
        f = fixture(zero=True)
        _, doc = B.Completion().finish(**f)
        props = doc["runs"][0]["properties"]
        self.assertEqual(
            (
                props["selectedUnitCount"],
                props["publicDependencyRoles"],
                props["producerFindings"],
                props["firstPartyResults"],
                props["outsideSelectedFirstPartyScope"],
            ),
            (7, 12, 0, 0, 0),
        )
        f = fixture(zero=True)
        f["entries"].pop()
        self.refusal(f, "BRIDGE_COMPLETE_SEVEN")

    def test_stable_category_not_run_or_private_workspace(self):
        a, _ = B.Completion().finish(**fixture("/first", "7"))
        b, _ = B.Completion().finish(**fixture("/second", "8"))
        self.assertEqual(a, b)

    def test_external_containment_not_direct_only(self):
        for value in ("UNASSESSED", None, True):
            f = fixture()
            f["entries"][-1]["containment"] = value
            self.refusal(f, "BRIDGE_EXTERNAL_AUTHORITY")
            self.assertTrue(all(entry["owner"].phase == "FINAL_JOIN" for entry in f["entries"]))

    def test_current_repeat_and_geometry_hold_before_consumption(self):
        f = fixture()
        f["current_repeat"] = False
        self.refusal(f, "BRIDGE_CURRENT_REPEAT")
        f = fixture()
        f["entries"][-1]["geometry_join"] = False
        self.refusal(f, "BRIDGE_EXTERNAL_AUTHORITY")
        self.assertTrue(all(entry["owner"].phase == "FINAL_JOIN" for entry in f["entries"]))

    def test_cross_unit_owner_and_duplicate_ordinal(self):
        f = fixture()
        f["entries"][1]["owner"] = f["entries"][0]["owner"]
        self.refusal(f, "BRIDGE_UNIT_OWNER")
        f = fixture()
        f["entries"][1]["plan"]["ordinal"] = 0
        self.refusal(f, "BRIDGE_PLAN")

    def test_report_and_dependency_pin_repeats(self):
        f = fixture()
        f["entries"][0]["final_report_raw"] += b"x"
        self.refusal(f, "BRIDGE_REPORT_REPEAT")
        f = fixture()
        f["entries"][0]["dependency_raw"] += b"x"
        self.refusal(f, "BRIDGE_RAW_IDENTITY")
        f = fixture()
        f["entries"][0]["owner"] = owner(0, b"fixed deps", b"other report")
        self.refusal(f, "BRIDGE_HELD_OWNER")

    def test_original_rights_explicit_and_exact_current_body(self):
        source = B.SOURCES[0]
        f = fixture()
        del f["rights"][source]
        self.refusal(f, "BRIDGE_RIGHTS_ROSTER")
        f = fixture()
        f["rights"][source]["classification"] = "ORIGINAL_OUTSIDE_SCOPE"
        self.refusal(f, "BRIDGE_RIGHTS")
        f = fixture()
        f["rights"][source]["native"] = "0" * 64
        self.refusal(f, "BRIDGE_RIGHTS")
        f = fixture()
        f["bodies"][source] += b"x"
        self.refusal(f, "BRIDGE_BODY")

    def test_context_and_material_identity_refusal(self):
        f = fixture()
        f["policy_raw"] += b" "
        self.refusal(f, "BRIDGE_CONTEXT_PIN")
        f = fixture()
        edit_manifest(f, lambda m: m.update(source="e" * 64))
        self.refusal(f, "BRIDGE_MATERIAL")
        f = fixture()
        edit_manifest(f, lambda m: m.update(unassessed_roles=0))
        self.refusal(f, "BRIDGE_ROSTER")

    def test_material_receipt_and_source_total_exact_boundaries(self):
        # Invented extent-only records; the actual exact_material path calls
        # this same predicate before any parse or upstream authority check.
        self.assertEqual(B.MAX_MATERIAL, 256 * 1024)
        self.assertEqual(B.MAX_SOURCE, 2 * P.MIB)
        self.assertEqual(B.MAX_SOURCE_TOTAL, 6 * P.MIB)
        self.assertEqual(B.MAX_MATERIAL_ROLES, 768)
        for extent in (B.MAX_MATERIAL - 1, B.MAX_MATERIAL, B.MAX_MATERIAL + 1):
            with self.subTest(material_extent=extent):
                raw = b"x" * extent
                if extent <= B.MAX_MATERIAL:
                    self.assertIsNone(B.admit_material_extent(raw))
                else:
                    with self.assertRaisesRegex(B.Hold, "^BRIDGE_MATERIAL$"):
                        B.admit_material_extent(raw)
        # Reprice three existing invented UNASSESSED rows. Each exact SHA and
        # native identity is independently derived from own bounded ASCII bytes.
        # Only selected bodies are passed, as the real bridge contract requires.
        for extra in (0, 1):
            f = fixture()
            manifest = P.closed_json(f["material_raw"])
            candidates = [
                row for row in manifest["source_roles"] if row["disposition"] == "UNASSESSED"
            ][:3]
            self.assertEqual(len(candidates), 3)
            retained = manifest["source_bytes"] - sum(row["bytes"] for row in candidates)
            tail = B.MAX_SOURCE_TOTAL - 2 * B.MAX_SOURCE - retained
            self.assertTrue(0 < tail < B.MAX_SOURCE and tail + extra <= B.MAX_SOURCE)
            for row, size, byte in zip(
                candidates, (B.MAX_SOURCE, B.MAX_SOURCE, tail + extra), (b"A", b"B", b"C"), strict=True
            ):
                body = byte * size
                row.update(**P.identity(body), git_sha256=P.native(body, 64))
            manifest["source_bytes"] = sum(row["bytes"] for row in manifest["source_roles"])
            self.assertEqual(manifest["source_bytes"], B.MAX_SOURCE_TOTAL + extra)
            f["material_raw"] = P.canonical(manifest)
            f["context"]["material_sha256"] = P.sha(f["material_raw"])
            args = (f["context"], f["policy_raw"], f["material_raw"], f["bodies"], f["rights"])
            with self.subTest(source_total=manifest["source_bytes"]):
                if extra == 0:
                    direct = B.exact_material(*args)
                    self.assertEqual(tuple(row["source"] for row in direct), B.SOURCES)
                else:
                    with self.assertRaisesRegex(B.Hold, "^BRIDGE_SOURCE_CAP$"):
                        B.exact_material(*args)

    def test_exact_plan_report_and_dependency_command(self):
        f = fixture()
        f["entries"][0]["plan"]["dependency_argv"][1] = "-std=c++23"
        self.refusal(f, "BRIDGE_DEPENDENCY_ARGV")
        f = fixture()
        f["entries"][0]["plan"]["report"] += ".other"
        self.refusal(f, "BRIDGE_PLAN")
        f = fixture()
        f["entries"][0]["plan"]["analysis_argv"][1] = "-std=c++23"
        self.refusal(f, "RAM_COMMAND")

    def test_join_conflict_does_not_make_retry_or_upload(self):
        f = fixture()
        f["entries"][-1]["joined"]["index_order_conflicts"] = 1
        self.refusal(f, "JOIN")

    def test_primitive_dict_keys_before_equality_or_lookup(self):
        class KeyTrap:
            def __init__(self, key):
                self.key = key

            def __hash__(self):
                return hash(self.key)

            def __eq__(self, _):
                raise AssertionError("unclosed dictionary key comparison")

        def replaced(value, key):
            return {KeyTrap(key) if name == key else name: item for name, item in value.items()}

        with self.assertRaisesRegex(B.Hold, "BRIDGE_KEY_CONTROL"):
            B.fields({KeyTrap("role"): 1}, {"role"}, "BRIDGE_KEY_CONTROL")
        for field, key, reason in (
            ("context", "profile", "BRIDGE_CONTEXT"),
            ("roots", "source", "BRIDGE_ROOTS"),
            ("compilers", "cxx", "BRIDGE_COMPILER"),
        ):
            f = fixture()
            f[field] = replaced(f[field], key)
            self.refusal(f, reason)
        f = fixture()
        f["entries"][0] = replaced(f["entries"][0], "plan")
        self.refusal(f, "BRIDGE_ENTRY")
        for field, key, reason in (
            ("plan", "target", "BRIDGE_PLAN"),
            ("dependency", "raw", "BRIDGE_RAW_IDENTITY"),
            ("joined", "raw", "BRIDGE_RAW_IDENTITY"),
        ):
            f = fixture()
            entry = f["entries"][0]
            entry[field] = replaced(entry[field], key)
            self.refusal(f, reason)

    def test_closed_policy_and_primitive_owner(self):
        f = fixture()
        raw = f["policy_raw"].replace(b'{"basis":', b'{"schema":"bad","basis":', 1)
        f["policy_raw"] = raw
        f["context"]["policy_sha256"] = P.sha(raw)
        self.refusal(f, "REPORT_DUPLICATE")

        class ComparisonTrap:
            def __eq__(self, _):
                raise AssertionError("unclosed owner comparison")

        f = fixture()
        f["entries"][0]["owner"].ordinal = ComparisonTrap()
        self.refusal(f, "BRIDGE_UNIT_OWNER")


if __name__ == "__main__":
    unittest.main()
