"""Independent authored configured-plan controls. No CMake/Clang/process."""
from dataclasses import replace
import hashlib
import unittest

import clang_l0_dependency_report as dep
import fixed7_configure_receipt as cfg
import test_fixed7_configure_receipt as fixture
import ram_fixed7_configured_analysis_plan as model


REPORTS = "/private/fixed7/reports"
P = "research/adaptive_page/"
F = tuple(fixture.F)
TARGET_BY_SOURCE = {
    "adaptive_page_contract.cpp": "ram_fixed7_decoder",
    "gpu_compact_predecessor_contract.cpp": "ram_fixed7_transport",
    "link_peer.cpp": "ram_fixed7_decoder",
    "owned_adaptive_anchor_pool_contract.cpp": "ram_fixed7_owner",
    "owned_adaptive_arena_contract.cpp": "ram_fixed7_arena",
    "owned_adaptive_buffer_contract.cpp": "ram_fixed7_buffer",
    "owned_adaptive_page_contract.cpp": "ram_fixed7_owner",
}


def bundle():
    return fixture.Fixture().bundle()


def plan(value=None, reports=REPORTS):
    value = bundle() if value is None else value
    return model.qualified_plan(*value, reports)


def first_changed(graph, **fields):
    return replace(graph, units=(replace(graph.units[0], **fields), *graph.units[1:]))


class ConfiguredPlanTests(unittest.TestCase):
    def assertModelRefusal(self, reason, operation):
        with self.assertRaisesRegex(model.Refused, r"\A" + reason + r"\Z"):
            operation()

    def test_exact_seven_actual_shape_prospective_argv(self):
        raw_db, raw_index, replies, ctx = bundle()
        selected = plan((raw_db, raw_index, replies, ctx))
        self.assertIs(selected.execution_authority, False)
        self.assertIs(selected.selected_target_build, False)
        self.assertIs(selected.graph.analysis_authority, False)
        self.assertIs(selected.graph.configure_only, True)
        self.assertEqual(selected.context, ctx)
        self.assertEqual(selected.database, (len(raw_db), hashlib.sha256(raw_db).hexdigest()))
        self.assertEqual(selected.index, (len(raw_index), hashlib.sha256(raw_index).hexdigest()))
        self.assertEqual(selected.reply_roles, tuple((name, len(replies[name]), hashlib.sha256(replies[name]).hexdigest())
                                                      for name in sorted(replies)))
        self.assertEqual(len(selected.units), 7)
        self.assertEqual(len({unit.target for unit in selected.units}), 5)
        self.assertEqual(len({role for unit in selected.units for role in unit.local_roles}), 12)
        self.assertEqual(sum(len(unit.local_roles) for unit in selected.units), 23)
        for ordinal, (name, unit) in enumerate(zip(sorted(TARGET_BY_SOURCE), selected.units, strict=True)):
            target = TARGET_BY_SOURCE[name]
            work = REPORTS + "/unit-%04d" % ordinal
            source = fixture.SRC + "/" + P + name
            output = fixture.BLD + "/CMakeFiles/" + target + ".dir/" + P + name + ".o"
            label = "flitz_clang_unit_%04d" % ordinal
            self.assertEqual((unit.ordinal, unit.target, unit.relative, unit.source, unit.build_directory,
                              unit.original_object, unit.private_work),
                             (ordinal, target, P + name, source, fixture.BLD, output, work))
            self.assertEqual(unit.local_roles, tuple(P + value for value in fixture.EXPECTED_DEPS[name]))
            self.assertEqual(unit.flags, F)
            self.assertIsNotNone(dep.TARGET.fullmatch(label))
            self.assertEqual(dep.parse_dependencies((label + ": " + source + "\n").encode("ascii"), label), [source])
            self.assertEqual(unit.dependency_argv, (fixture.CXX, *F, "-M", "-MF", work + "/dependencies.d",
                                                    "-MT", label, source))
            self.assertEqual(unit.analysis_argv, (fixture.CXX, *F, "-fno-caret-diagnostics", "--analyze",
                                                  "-Xanalyzer", "-analyzer-output=sarif", "-o",
                                                  work + "/report.sarif", source))
            self.assertNotIn("-c", unit.dependency_argv)
            self.assertNotIn("-c", unit.analysis_argv)
            self.assertNotIn(output, unit.analysis_argv)
            self.assertNotIn(output, unit.dependency_argv)

    def test_retains_measured_flag_order_not_direct_basis(self):
        f = fixture.Fixture()
        rotated = tuple(fixture.F[1:] + fixture.F[:1])
        for row in f.database:
            row["command"] = row["command"].replace(" ".join(fixture.F), " ".join(rotated), 1)
        for target in f.targets.values():
            group = target["compileGroups"][0]
            group["compileCommandFragments"] = [{"fragment": " ".join(rotated)}]
        selected = plan(f.bundle())
        self.assertNotEqual(rotated, F)
        self.assertEqual(set(rotated), set(F))
        for unit in selected.units:
            self.assertEqual(unit.flags, rotated)
            self.assertEqual(unit.dependency_argv[1:7], rotated)
            self.assertEqual(unit.analysis_argv[1:7], rotated)

    def test_report_paths_are_private_distinct_canonical(self):
        for destination in ("/private/fixed7/source", "/private/fixed7/source/reports",
                            "/private/fixed7/build/reports", "/private/fixed7",
                            "/protected/llvm", "/protected/llvm/bin/clang++/child",
                            "/protected/llvm/lib/reports", "/protected/llvm/bin",
                            "/protected/cmake", "/protected/cmake/share/cmake-4.5",
                            "/protected/cmake/share/reports"):
            with self.subTest(destination=destination):
                self.assertModelRefusal("reports-overlap", lambda: plan(reports=destination))
        for destination in ("relative", "/private/../report", "/private/report space",
                            "/private/report/", "/private//report", "/private/report\0"):
            self.assertModelRefusal("reports-path", lambda: plan(reports=destination))
        for context in (replace(fixture.CTX, compiler="/protected/llvm/clang++"),
                        replace(fixture.CTX, cmake="/protected/cmake"),
                        replace(fixture.CTX, cmake_root="/protected/cmake/other"),
                        replace(fixture.CTX, compiler="/private/fixed7/bin/clang++")):
            self.assertModelRefusal("stock-root", lambda: model.reports_path(context, REPORTS))

    def test_raw_database_mutation_refuses_before_plan(self):
        for operation, reason in (
            (lambda row: row.update(directory="/foreign"), "db-directory"),
            (lambda row: row.update(file="/foreign.cpp"), "db-source"),
            (lambda row: row.update(output="foreign.o"), "db-output"),
            (lambda row: row.update(command=row["command"].replace(fixture.CXX, "/foreign/clang++", 1)),
             "db-compiler"),
            (lambda row: row.update(command=row["command"].replace("-O2", "-O3", 1)), "db-flags"),
            (lambda row: row.update(command=row["command"].replace(" -c ", " -E ", 1)), "db-command-tail"),
            (lambda row: row.update(command=row["command"] + ";true"), "db-command"),
        ):
            f = fixture.Fixture()
            operation(f.database[0])
            with self.assertRaisesRegex(cfg.Hold, r"\A" + reason + r"\Z"):
                plan(f.bundle())
        f = fixture.Fixture()
        f.database[-1] = dict(f.database[0])
        with self.assertRaisesRegex(cfg.Hold, r"\Adb-source\Z"):
            plan(f.bundle())
        f = fixture.Fixture()
        f.database.pop()
        with self.assertRaisesRegex(cfg.Hold, r"\Adb-count\Z"):
            plan(f.bundle())

    def test_old_graph_is_never_analyzer_authority(self):
        current = plan()
        for bad in (replace(current.graph, analysis_authority=True),
                    replace(current.graph, configure_only=False),
                    replace(current.graph, configure_only=1),
                    replace(current.graph, targets=current.graph.targets[::-1]),
                    replace(current.graph, shared_object="different.o"),
                    replace(current.graph, units=current.graph.units[:-1]),
                    replace(current.graph, units=list(current.graph.units))):
            self.assertModelRefusal("graph-scope",
                                   lambda: model._derive(bad, current.context, REPORTS))

    def test_forged_unit_role_flags_and_object_refused(self):
        current = plan()
        graph = current.graph
        for bad in (first_changed(graph, target="foreign"),
                    first_changed(graph, source=P + "foreign.cpp"),
                    first_changed(graph, output="foreign.o"),
                    first_changed(graph, local_roles=graph.units[0].local_roles[:-1]),
                    first_changed(graph, local_roles=list(graph.units[0].local_roles)),
                    replace(graph, units=graph.units[::-1])):
            self.assertModelRefusal("unit-source-closure", lambda: model._derive(bad, current.context, REPORTS))
        for bad in (first_changed(graph, flags=F[:-1]), first_changed(graph, flags=(*F[:-1], "-O2")),
                    first_changed(graph, flags=(*F[:-1], "-I/foreign")),
                    first_changed(graph, flags=list(F))):
            self.assertModelRefusal("unit-flags", lambda: model._derive(bad, current.context, REPORTS))

    def test_same_bytes_rejoin_and_changed_order_not_same_receipt(self):
        f = fixture.Fixture()
        current = f.bundle()
        selected = plan(current)
        self.assertEqual(model.rejoin(selected, *current, REPORTS), selected)
        f.database.reverse()
        modified = f.bundle()
        fresh = plan(modified)
        self.assertEqual(selected.units, fresh.units)
        self.assertNotEqual(selected.database, fresh.database)
        self.assertModelRefusal("repeat-metadata", lambda: model.rejoin(selected, *modified, REPORTS))
        self.assertModelRefusal("repeat-scope",
                               lambda: model.rejoin(replace(selected, execution_authority=True), *current, REPORTS))
        self.assertModelRefusal("repeat-scope",
                               lambda: model.rejoin(replace(selected, selected_target_build=True), *current, REPORTS))

    def test_work_and_output_roles_distinct(self):
        selected = plan()
        paths = []
        for unit in selected.units:
            paths.extend((unit.original_object, unit.private_work, unit.report, unit.dependency))
            self.assertEqual(unit.report, unit.private_work + "/report.sarif")
            self.assertEqual(unit.dependency, unit.private_work + "/dependencies.d")
        self.assertEqual(len(paths), 28)
        self.assertEqual(len(set(paths)), 28)


if __name__ == "__main__":
    unittest.main()
