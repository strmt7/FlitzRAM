"""Authored controls for the selected RAM direct runner; no Git, child or analyzer."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.ci import clang_known_calibration as calibration
from tools.ci import clang_l0_dependency_report as dep
from tools.ci import clang_ram_direct_analyzer as actor
from tools.ci import clang_ram_direct_material as material
from tools.ci import clang_ram_publisher_tools as publisher
from tools.ci.test_clang_ram_direct_material import git_fixture


class DirectRunnerTests(unittest.TestCase):
    def setUp(self):
        self.policy = Path(__file__).with_name("clang_ram_direct_enrollment.json").read_bytes()
        table = material.enrollment(self.policy)
        self.bodies = {row["path"]: b"// synthetic\n" for row in table["conventional"]}
        head, tree, commit, rows = git_fixture(self.bodies)
        self.manifest = material.observe_material(self.policy, head, commit, rows, self.bodies)
        self.selected = material.selected_material(self.manifest, self.policy, head, tree)
        self.clang = Path("/synthetic/llvm/bin/clang++")
        self.stage = Path("/synthetic/project")
        self.reports = Path("/synthetic/reports")

    def plan(self, manifest=None, selected=None, basis=None, stage=None):
        return actor.direct_plan(
            self.manifest if manifest is None else manifest,
            self.selected if selected is None else selected,
            material.BASIS if basis is None else basis,
            self.clang,
            self.stage if stage is None else stage,
            self.reports,
        )

    def test_exact_publisher_tuple_roster_and_measured_mismatch(self):
        expected = {
            calibration.LLVM[0]: calibration.LLVM[1:],
            calibration.LLVM_BUNDLE[0]: calibration.LLVM_BUNDLE[1:],
            calibration.GH[0]: calibration.GH[1:],
        }
        self.assertEqual(publisher.EXACT, expected)
        self.assertEqual(len(expected), 3)
        self.assertTrue(
            all(
                type(size) is int and size > 0 and len(sha) == 64 and all(ch in "0123456789abcdef" for ch in sha)
                for size, sha in publisher.EXACT.values()
            )
        )
        url, size, sha = calibration.LLVM_BUNDLE
        self.assertEqual(sha, "ef3e55f5b900357a85d9bc39f62096d9079079573d32b7ae25dbfebbff7dae09")
        malformed = "ef3e55f5b900357a85d9bc39f62096d9079573d32b7ae25dbfebbff7dae09"
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work).resolve(strict=True) / "bundle.jsonl"
            with (
                mock.patch.object(publisher.urllib.request, "build_opener") as opener,
                self.assertRaises(ValueError),
            ):
                publisher.download_with_retry(url, dest, size, malformed)
            opener.assert_not_called()
            self.assertFalse(dest.exists())

    def test_exact_seven_direct_commands_no_object_link_or_execution(self):
        rows = self.plan()
        self.assertEqual(len(rows), 7)
        self.assertEqual(len({row["report"] for row in rows}), 7)
        self.assertEqual(len({row["object"] for row in rows}), 7)
        self.assertEqual({name for row in rows for name in row["local"]}, set(self.selected))
        for index, row in enumerate(rows):
            prefix = [str(self.clang), *material.BASIS]
            self.assertEqual(row["ordinal"], index)
            self.assertEqual(
                row["dependency_argv"],
                [*prefix, "-M", "-MF", row["work"] + "/dependencies.d", "-MT", row["stem"], row["source"]],
            )
            self.assertEqual(
                row["analysis_argv"],
                [
                    *prefix,
                    "-fno-caret-diagnostics",
                    "--analyze",
                    "-Xanalyzer",
                    "-analyzer-output=sarif",
                    "-o",
                    row["report"],
                    row["source"],
                ],
            )
            self.assertNotIn(row["object"], row["analysis_argv"])
            self.assertNotIn(row["object"], row["dependency_argv"])

    def test_extra_flag_and_bad_stage_refused(self):
        for basis in (material.BASIS + ("-I/synthetic/other",), material.BASIS[:-1], material.BASIS[::-1]):
            with self.subTest(basis=basis), self.assertRaises(ValueError):
                self.plan(basis=basis)
        for stage in (Path("relative"), self.reports, self.reports / "source"):
            with self.subTest(stage=stage), self.assertRaises(ValueError):
                self.plan(stage=stage)

    def test_extra_missing_or_duplicate_source_closure_refused(self):
        for change in ("missing", "extra", "duplicate", "basis"):
            manifest = copy.deepcopy(self.manifest)
            if change == "missing":
                manifest["direct_profile"][0]["local_dependencies"].pop()
            elif change == "extra":
                manifest["direct_profile"][0]["local_dependencies"].append("foreign.hpp")
            elif change == "duplicate":
                manifest["direct_profile"][1] = manifest["direct_profile"][0]
            else:
                manifest["direct_profile"][0]["basis"] = ["-O3"]
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.plan(manifest=manifest)

    def local_receipt(self, unit):
        return {
            "source": unit["source"],
            "cwd": unit["directory"],
            "roles": {
                str(self.stage / name): {"kind": "project_selected" if name == unit["relative"] else "project_other"}
                for name in unit["local"]
            },
        }

    def test_selected_physical_local_dependency_set_parity(self):
        unit = self.plan()[0]
        receipt = self.local_receipt(unit)
        receipt["roles"]["/synthetic/llvm/include/known.h"] = {"kind": "llvm"}
        self.assertEqual(actor.exact_local_dependencies(receipt, unit, self.stage), sorted(unit["local"]))

    def test_missing_extra_local_or_context_refused(self):
        unit = self.plan()[0]
        for change in ("missing", "extra", "external", "wrong-source-kind", "cwd"):
            receipt = self.local_receipt(unit)
            if change == "missing":
                del receipt["roles"][str(self.stage / unit["local"][-1])]
            elif change == "extra":
                receipt["roles"][str(self.stage / "foreign.hpp")] = {"kind": "project_other"}
            elif change == "external":
                receipt["roles"]["/synthetic/external.hpp"] = {"kind": "project_other"}
            elif change == "wrong-source-kind":
                receipt["roles"][unit["source"]]["kind"] = "project_other"
            else:
                receipt["cwd"] = "/synthetic/other"
            with self.subTest(change=change), self.assertRaises(ValueError):
                actor.exact_local_dependencies(receipt, unit, self.stage)

    def typed_report(self, source, rule="core.NullDereference"):
        return {
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": rule,
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "file://" + source},
                                        "region": {"startLine": 2, "startColumn": 3},
                                    }
                                }
                            ],
                        }
                    ]
                }
            ]
        }

    def test_typed_route_exact_and_held_no_route(self):
        unit = self.plan()[0]
        joined = {
            "state": "OBSERVED_PRODUCER_LOCATION_JOIN",
            "primary_counts": {
                "project_selected": 1,
                "project_other": 0,
            },
        }
        self.assertEqual(
            actor.route_records(self.typed_report(unit["source"]), joined, unit, self.stage, self.selected, dep),
            [
                {
                    "unit": 0,
                    "result": 0,
                    "rule": "core.NullDereference",
                    "path": unit["relative"],
                    "line": 2,
                    "column": 3,
                }
            ],
        )
        joined["state"] = "HOLD_INDEX_ORDER_DISAGREEMENT"
        self.assertEqual(
            actor.route_records(self.typed_report(unit["source"]), joined, unit, self.stage, self.selected, dep), []
        )

    def test_unenrolled_or_untyped_route_refused(self):
        unit = self.plan()[0]
        joined = {
            "state": "OBSERVED_PRODUCER_LOCATION_JOIN",
            "primary_counts": {
                "project_selected": 1,
                "project_other": 0,
            },
        }
        for source, rule in ((str(self.stage / "foreign.hpp"), "core.NullDereference"), (unit["source"], "raw\nvalue")):
            with self.subTest(source=source, rule=rule), self.assertRaises(ValueError):
                actor.route_records(self.typed_report(source, rule), joined, unit, self.stage, self.selected, dep)

    def test_exact_source_attribute_fields_and_unsafe_filter_refused(self):
        names = ["research/adaptive_page/adaptive_page.hpp"]
        fields = ["set", "lf", "unspecified", "unspecified", "unspecified"]

        def raw(values):
            return (
                "\0".join(v for key, value in zip(actor.ATTRS, values, strict=True) for v in (names[0], key, value))
                + "\0"
            ).encode("ascii")

        self.assertEqual(actor.attributes(raw(fields), names)[names[0]]["eol"], "lf")
        for index in (2, 3, 4):
            wrong = fields.copy()
            wrong[index] = "set"
            with self.subTest(index=index), self.assertRaises(ValueError):
                actor.attributes(raw(wrong), names)

    def test_current_reviewed_module_and_policy_pins_exact(self):
        directory = Path(actor.__file__).resolve().parent
        for name in actor.MODULES:
            actor.pinned_module(None, directory, name)
        self.assertEqual((len(self.policy), actor.identity(self.policy)["sha256"]), actor.POLICY)


if __name__ == "__main__":
    unittest.main()
