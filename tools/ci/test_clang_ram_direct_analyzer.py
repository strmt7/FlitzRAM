"""Authored controls for the selected RAM direct runner; no Git, child or analyzer."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import tarfile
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

    def test_owner_pulse_exact_event_and_native_roster(self):
        tree = "1" * 64
        newer = "2" * 64
        author = "author Fixture <fixture@example.invalid> 1 +0000\n"
        committer = "committer Fixture <fixture@example.invalid> 1 +0000\n\n"
        previous = ("tree " + tree + "\n" + author + committer + "old\n").encode("ascii")
        before = calibration.pulse_native_commit(previous)

        def commit(parents):
            return (
                "tree " + newer + "\n" + "".join("parent " + p + "\n" for p in parents) + author + committer + "new\n"
            ).encode("ascii")

        current = commit([before])
        head = calibration.pulse_native_commit(current)
        paths = calibration.PULSE_PATHS
        diff = b"".join(p.encode("ascii") + b"\0" for p in paths)
        event = {
            "repository": {"full_name": calibration.PULSE_REPO, "private": False, "visibility": "public"},
            "ref": "refs/heads/main",
            "before": before,
            "after": head,
            "created": False,
            "deleted": False,
            "forced": False,
            "commits": [{"id": head, "distinct": True}],
            "head_commit": {"id": head, "distinct": True},
        }

        def encoded(value):
            return json.dumps(value, separators=(",", ":")).encode("ascii")

        self.assertEqual(
            calibration.pulse_event(encoded(event), head, before), {"head": head, "before": before, "commits": 1}
        )
        expected = {"head": head, "before": before, "tree": newer, "before_tree": tree, "changed": list(paths)}
        self.assertEqual(calibration.pulse_join(current, previous, head, before, tree, diff), expected)
        reordered = b"".join(p.encode("ascii") + b"\0" for p in reversed(paths))
        self.assertEqual(calibration.pulse_join(current, previous, head, before, tree, reordered), expected)
        for key, value in (
            ("repository", {"full_name": "other/repo", "private": False, "visibility": "public"}),
            ("repository", {"full_name": calibration.PULSE_REPO, "private": True, "visibility": "private"}),
            ("ref", "refs/heads/another"),
            ("before", "3" * 64),
            ("after", "3" * 64),
            ("created", True),
            ("deleted", True),
            ("forced", True),
            ("forced", 0),
            ("commits", []),
            ("commits", [event["commits"][0]] * 2),
            ("head_commit", {"id": head, "distinct": False}),
        ):
            with self.subTest(key=key), self.assertRaises(calibration.CalibrationHold):
                calibration.pulse_event(encoded({**event, key: value}), head, before)
        for raw in (b"", b"[]", b'{"a":1,"a":2}', b'{"a":NaN}', b"\xff"):
            with self.subTest(raw=raw), self.assertRaises(calibration.CalibrationHold):
                calibration.pulse_event(raw, head, before)
        for bad in (
            diff[:-1],
            diff + b"foreign.py\0",
            diff + paths[0].encode("ascii") + b"\0",
            diff[len(paths[0]) + 1 :],
            diff + b"\0",
        ):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.pulse_join(current, previous, head, before, tree, bad)
        for bad in (commit([before, "3" * 64]), commit(["3" * 64])):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.pulse_join(bad, previous, calibration.pulse_native_commit(bad), before, tree, diff)
        with self.assertRaises(calibration.CalibrationHold):
            calibration.pulse_join(current + b"x", previous, head, before, tree, diff)
        with self.assertRaises(calibration.CalibrationHold):
            calibration.pulse_join(current, previous, head, before, "3" * 64, diff)

    def test_owner_pulse_exact_push_context(self):
        head = "a" * 64
        env = {
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "Linux",
            "RUNNER_ARCH": "X64",
            "GITHUB_REPOSITORY": calibration.PULSE_REPO,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_ACTOR": "strmt7",
            "GITHUB_TRIGGERING_ACTOR": "strmt7",
            "GITHUB_JOB": "qualify-direct-cpu",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_WORKFLOW_REF": calibration.PULSE_REPO
            + "/.github/workflows/clang-ram-direct-command.yml@refs/heads/main",
            "FLITZ_CALIBRATION_PUBLIC": "public:false",
            "GITHUB_SHA": head,
            "GITHUB_WORKFLOW_SHA": head,
            "EXPECTED_HEAD": head,
        }
        self.assertTrue(calibration.pulse_context(env, head))
        # Exact one-shot binding is separate from the invented commit controls.
        self.assertEqual(calibration.PULSE_BEFORE, "ac4291c52ec644769c510cdb131d5a69134bf1dd7915de5d90d61eb259710976")
        self.assertEqual(
            calibration.PULSE_BEFORE_TREE, "a8fcda0cddf78ae9ff3b31575f01379ba4aa72f7da8374cce1a6a5f11c8ac51c"
        )
        self.assertEqual(
            calibration.PULSE_PATHS,
            (
                ".github/workflows/clang-ram-direct-command.yml",
                "tools/ci/clang_known_calibration.py",
                "tools/ci/clang_ram_direct_analyzer.py",
                "tools/ci/test_clang_ram_direct_analyzer.py",
            ),
        )
        parent = calibration.PULSE_BEFORE
        parent_env = {**env, "GITHUB_SHA": parent, "GITHUB_WORKFLOW_SHA": parent, "EXPECTED_HEAD": parent}
        with self.assertRaises(calibration.CalibrationHold):
            calibration.pulse_context(parent_env, parent)
        self.assertFalse(calibration.pulse_context({"GITHUB_EVENT_NAME": "workflow_dispatch"}, head))
        for key, value in (
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_ACTOR", "other"),
            ("GITHUB_TRIGGERING_ACTOR", "other"),
            ("GITHUB_JOB", "foreign"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("FLITZ_CALIBRATION_PUBLIC", "private:true"),
            ("GITHUB_WORKFLOW_SHA", "b" * 64),
            ("EXPECTED_HEAD", "b" * 64),
            ("GH_TOKEN", "synthetic"),
            ("GITHUB_TOKEN", "synthetic"),
        ):
            with self.subTest(key=key), self.assertRaises(calibration.CalibrationHold):
                calibration.pulse_context({**env, key: value}, head)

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
            self.assertEqual(row["stem"], f"flitz_ram_unit_{index:04d}")
            self.assertEqual(row["dependency_target"], f"flitz_clang_unit_{index:04d}")
            self.assertEqual(
                row["dependency_argv"],
                [*prefix, "-M", "-MF", row["work"] + "/dependencies.d", "-MT", row["dependency_target"], row["source"]],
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

    def test_dependency_target_joins_exact_shared_parser(self):
        for row in self.plan():
            target = row["dependency_target"]
            source = row["source"]
            fixture = (target + ": " + source + " research/adaptive_page/synthetic.hpp\n").encode("ascii")
            self.assertEqual(dep.parse_dependencies(fixture, target), [source, "research/adaptive_page/synthetic.hpp"])
            with self.assertRaises(ValueError):
                dep.parse_dependencies(fixture, row["stem"])
            with self.assertRaises(ValueError):
                dep.parse_dependencies(fixture.replace(target.encode(), row["stem"].encode(), 1), target)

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

    def test_exact_gh_extract_closed_predicates(self):
        prefix = "gh_2.108.0_linux_amd64"
        elf = bytearray(64)
        elf[:6] = b"\x7fELF\x02\x01"
        elf[18:20] = (62).to_bytes(2, "little")
        notice = b"authored synthetic notice only\n"

        def archive(path, entries):
            with tarfile.open(path, "w:gz") as out:
                for name, body, mode in entries:
                    row = tarfile.TarInfo(name)
                    row.size = len(body)
                    row.mode = mode
                    out.addfile(row, io.BytesIO(body))

        good = [(prefix + "/bin/gh", bytes(elf), 0o755), (prefix + "/LICENSE", notice, 0o644)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            selected = root / "good"
            selected.mkdir()
            source = root / "good.tar.gz"
            archive(source, good)
            actor_path, roles = calibration.extract_gh(publisher, source, selected)
            self.assertEqual(actor_path.read_bytes(), elf)
            self.assertEqual((selected / "gh-LICENSE").read_bytes(), notice)
            self.assertEqual(roles["gh"]["sha256"], hashlib.sha256(elf).hexdigest())
            self.assertEqual(calibration.CURRENT_GH_PREDICATE, "actor-elf")

            cases = (
                ("leading", [("/not-admitted", b"x", 0o644)], "archive-name-leading", "member-name"),
                ("duplicate", [*good, good[0]], "verifier-tar-role", "member-role"),
                ("mode", [(good[0][0], good[0][1], 0o4755), good[1]], "copy-mode", "member-copy"),
                ("missing", [good[0]], "verifier-role-census", "role-census"),
                ("elf", [(good[0][0], b"x" * 64, 0o755), good[1]], "verifier-elf64-x86", "actor-elf"),
            )
            for tag, rows, reason, predicate in cases:
                with self.subTest(tag=tag):
                    target = root / tag
                    target.mkdir()
                    candidate = root / (tag + ".tar.gz")
                    archive(candidate, rows)
                    with self.assertRaises(calibration.CalibrationHold) as held:
                        calibration.extract_gh(publisher, candidate, target)
                    marker = calibration.hold_marker("gh-extract", held.exception)
                    self.assertTrue(marker.endswith("reason=" + reason + " predicate=" + predicate))
                    self.assertNotIn(str(root), marker)

            for text, reason in (
                (None, "archive-name-type"),
                ("", "archive-name-extent"),
                ("p/../x", "archive-name-parent"),
                ("p/a:b", "archive-name-forbidden"),
            ):
                with self.subTest(reason=reason), self.assertRaises(publisher.PublisherArchiveHold) as held:
                    publisher.archive_name(text)
                self.assertEqual(held.exception.args, (reason,))
            for tag, data, size, mode, reason in (
                ("extent", b"x", -1, 0o644, "copy-extent"),
                ("read", b"", 1, 0o644, "copy-read"),
                ("tail", b"xx", 1, 0o644, "copy-tail"),
            ):
                with self.subTest(tag=tag), self.assertRaises(publisher.PublisherArchiveHold) as held:
                    publisher.copy_exact(io.BytesIO(data), root / ("direct-" + tag), size, mode)
                self.assertEqual(held.exception.args, (reason,))
            alias = root / "alias"
            alias.symlink_to(selected, target_is_directory=True)
            with self.assertRaises(publisher.PublisherArchiveHold) as held:
                publisher.copy_exact(io.BytesIO(b"x"), alias / "new", 1, 0o644)
            self.assertEqual(held.exception.args, ("copy-parent",))
            with (
                mock.patch.object(calibration.tarfile, "open", side_effect=ValueError("private synthetic detail")),
                self.assertRaises(ValueError) as held,
            ):
                calibration.extract_gh(publisher, source, selected)
            marker = calibration.hold_marker("gh-extract", held.exception)
            self.assertTrue(marker.endswith("reason=shape-or-stock-guard predicate=tar-open"))
            self.assertNotIn("private synthetic detail", marker)
            with (
                mock.patch.object(
                    publisher, "archive_name", side_effect=publisher.PublisherArchiveHold("private synthetic detail")
                ),
                self.assertRaises(calibration.CalibrationHold) as held,
            ):
                calibration.gh_stock_call(publisher, "member-name", prefix)
            self.assertNotIn("private synthetic detail", calibration.hold_marker("gh-extract", held.exception))

    def test_analysis_hold_marker_closed_predicate_and_ordinals(self):
        with (
            mock.patch.object(actor, "PHASE", "analysis"),
            mock.patch.object(actor, "ANALYSIS_PREDICATE", "unclassified"),
            mock.patch.object(actor, "ANALYSIS_UNIT", -1),
            mock.patch.object(actor, "ANALYSIS_DEPENDENCY", -1),
        ):
            self.assertEqual(len(actor.ANALYSIS_POINTS), len(set(actor.ANALYSIS_POINTS)))
            for point in actor.ANALYSIS_POINTS:
                actor.analysis_checkpoint(point, 6, 16383)
                marker = actor.analysis_hold_marker()
                self.assertTrue(marker.endswith(f"predicate={point} unit=6 dependency=16383"))
            actor.analysis_checkpoint("private synthetic detail", True, 16384)
            self.assertTrue(actor.analysis_hold_marker().endswith("predicate=unclassified unit=-1 dependency=-1"))
            with (
                mock.patch.object(dep, "parse_dependencies", side_effect=ValueError("private synthetic detail")),
                self.assertRaises(ValueError),
            ):
                actor.compiler_dependency(b"synthetic", "label", {"ordinal": 2}, {}, {}, {}, dep)
            marker = actor.analysis_hold_marker()
            self.assertTrue(marker.endswith("predicate=dependency-token-grammar unit=2 dependency=-1"))
            self.assertNotIn("private synthetic detail", marker)
            with mock.patch.object(actor, "PHASE", "calibration"):
                self.assertEqual(
                    actor.analysis_hold_marker(),
                    "CLANG_RAM_DIRECT_ANALYSIS state=HOLD phase=calibration repository_coverage=UNASSESSED",
                )

        with (
            mock.patch.object(actor, "PHASE", "material"),
            mock.patch.object(actor, "MATERIAL_PREDICATE", "unclassified"),
            mock.patch.object(actor, "MATERIAL_ORDINAL", -1),
        ):
            self.assertEqual(len(actor.MATERIAL_POINTS), len(set(actor.MATERIAL_POINTS)))
            for point in actor.MATERIAL_POINTS:
                actor.material_checkpoint(point, 322)
                self.assertTrue(actor.analysis_hold_marker().endswith(f"predicate={point} ordinal=322"))
            actor.material_checkpoint("private synthetic detail", True)
            self.assertTrue(actor.analysis_hold_marker().endswith("predicate=unclassified ordinal=-1"))
            actor.material_checkpoint("material-source-match", 329)
            self.assertTrue(actor.analysis_hold_marker().endswith("predicate=material-source-match ordinal=-1"))
            self.assertNotIn("private synthetic detail", actor.analysis_hold_marker())

        # Exact material receive and final repeat share the existing bound.
        self.assertEqual(calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX, material.MAX_MATERIAL_RECEIPT_BYTES)
        self.assertEqual(calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX, 256 * 1024)
        # Exercise the actual producer helper independently of valid material shape.
        empty_extent = len(material.canonical_json({"boundary": ""}))
        for extent in (
            material.MAX_MATERIAL_RECEIPT_BYTES - 1,
            material.MAX_MATERIAL_RECEIPT_BYTES,
            material.MAX_MATERIAL_RECEIPT_BYTES + 1,
        ):
            with self.subTest(producer_receipt_extent=extent):
                boundary = {"boundary": "x" * (extent - empty_extent)}
                candidate = material.canonical_json(boundary)
                self.assertEqual(len(candidate), extent)
                if extent <= material.MAX_MATERIAL_RECEIPT_BYTES:
                    self.assertEqual(actor.encode_material_receipt(material, boundary), candidate)
                else:
                    with self.assertRaisesRegex(ValueError, "^fixed RAM direct Clang admission$"):
                        actor.encode_material_receipt(material, boundary)
        with tempfile.TemporaryDirectory() as work:
            for extent in (
                65673,
                calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX,
                calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX + 1,
            ):
                leaf = Path(work).resolve() / f"material-{extent}.json"
                body = b"x" * extent
                leaf.write_bytes(body)
                with self.subTest(material_extent=extent):
                    with self.assertRaisesRegex(calibration.CalibrationHold, "^file extent$"):
                        calibration.exact(leaf, 64 * 1024)
                    if extent <= calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX:
                        identity = {"bytes": extent, "sha256": hashlib.sha256(body).hexdigest()}
                        self.assertEqual(calibration.exact(leaf, calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX), identity)
                        self.assertEqual(calibration.exact(leaf, calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX), identity)
                    else:
                        with self.assertRaisesRegex(calibration.CalibrationHold, "^file extent$"):
                            calibration.exact(leaf, calibration.RAM_DIRECT_MATERIAL_RECEIPT_MAX)
        marker = calibration.hold_marker("final-material-repeat", calibration.CalibrationHold("file extent"))
        self.assertTrue(marker.endswith("phase=final-material-repeat reason=file-extent"))

    def test_current_reviewed_module_and_policy_pins_exact(self):
        directory = Path(actor.__file__).resolve().parent
        for name in actor.MODULES:
            actor.pinned_module(None, directory, name)
        self.assertEqual((len(self.policy), actor.identity(self.policy)["sha256"]), actor.POLICY)


class Frontier0ProfileTests(unittest.TestCase):
    def manifest(self):
        # Invented receipt shape with the frozen public source pins. This
        # deliberately does not read or authenticate current source bodies.
        fields = ("path", "kind", "disposition", "mode", "bytes", "sha256", "git_sha256")
        return {"source_roles": [dict(zip(fields, row, strict=True)) for row in actor.FRONTIER0_PINS]}

    def plan(self, manifest=None, selected=None, basis=None, profile=None):
        value = self.manifest() if manifest is None else manifest
        chosen = actor.frontier0_selected(value) if selected is None else selected
        return actor.direct_plan(
            value,
            chosen,
            material.BASIS if basis is None else basis,
            Path("/synthetic/llvm/bin/clang++"),
            Path("/synthetic/project"),
            Path("/synthetic/reports"),
            profile=actor.PROFILE_FRONTIER0 if profile is None else profile,
        )

    def test_exact_frozen_scope_and_command_shape(self):
        value = self.manifest()
        selected = actor.frontier0_selected(value)
        self.assertEqual(len(selected), 28)
        self.assertEqual(sum(row["bytes"] for row in selected.values()), 471189)
        units = self.plan(value, selected)
        self.assertEqual(len(units), 7)
        self.assertEqual([row["relative"] for row in units], [source for source, _ in actor.FRONTIER0_LOCAL])
        self.assertTrue(all(row["target"] == "ram-direct-cpu-frontier0" for row in units))
        self.assertEqual({name for row in units for name in row["local"]}, set(selected))
        for row, (_, closure) in zip(units, actor.FRONTIER0_LOCAL, strict=True):
            self.assertEqual(row["local"], list(closure))
            self.assertEqual(row["dependency_argv"][1:7], list(material.BASIS))
            self.assertEqual(row["dependency_argv"][7:9], ["-M", "-MF"])
            self.assertEqual(
                row["analysis_argv"][7:11],
                ["-fno-caret-diagnostics", "--analyze", "-Xanalyzer", "-analyzer-output=sarif"],
            )

    def test_refuse_changed_missing_duplicate_or_mixed_scope(self):
        for kind in (
            "missing",
            "extra-duplicate",
            "changed-bytes",
            "changed-sha",
            "changed-native",
            "changed-mode",
            "changed-kind",
            "changed-disposition",
        ):
            value = self.manifest()
            rows = value["source_roles"]
            if kind == "missing":
                rows.pop()
            elif kind == "extra-duplicate":
                rows.append(dict(rows[0]))
            else:
                key = {
                    "changed-bytes": "bytes",
                    "changed-sha": "sha256",
                    "changed-native": "git_sha256",
                    "changed-mode": "mode",
                    "changed-kind": "kind",
                    "changed-disposition": "disposition",
                }[kind]
                rows[0][key] = 0 if key == "bytes" else "wrong"
            with self.assertRaises(ValueError):
                actor.frontier0_selected(value)
        value = self.manifest()
        selected = actor.frontier0_selected(value)
        changed = dict(selected)
        changed["wrong/path.cpp"] = changed.pop(next(iter(changed)))
        with self.assertRaises(ValueError):
            self.plan(value, changed)

    def test_frontier_never_uses_default_or_other_basis(self):
        with self.assertRaises(ValueError):
            self.plan(profile=actor.PROFILE_DIRECT)
        with self.assertRaises(ValueError):
            self.plan(profile="unknown")
        with self.assertRaises(ValueError):
            self.plan(basis=(*material.BASIS, "-I/synthetic/other"))
        # Historical default exact direct-seven fixtures remain separate.
        self.assertEqual(actor.selected_profile(actor.PROFILE_DIRECT), "ram-direct7-v1")

    def test_primitive_before_custom_comparison(self):
        class Tripwire:
            def __eq__(self, _):
                raise AssertionError("custom equality executed")

            def __iter__(self):
                raise AssertionError("custom iteration executed")

        bad = Tripwire()
        value = self.manifest()
        value["source_roles"][0]["bytes"] = bad
        with self.assertRaises(ValueError):
            actor.frontier0_selected(value)
        with self.assertRaises(ValueError):
            self.plan(basis=bad)
        with self.assertRaises(ValueError):
            self.plan(profile=bad)


class Planner1Tests(unittest.TestCase):
    @staticmethod
    def manifest():
        # Invented receipt rows from fixed already maintained source pins.
        # This does not read or authenticate current material.
        fields = ("path", "kind", "disposition", "mode", "bytes", "sha256", "git_sha256")
        return {"source_roles": [dict(zip(fields, row, strict=True)) for row in actor.PLANNER1_PINS]}

    def plan(self, manifest=None, selected=None, basis=None, reports=None):
        value = self.manifest() if manifest is None else manifest
        chosen = actor.planner1_selected(value) if selected is None else selected
        return actor.direct_plan(
            value,
            chosen,
            material.BASIS if basis is None else basis,
            Path("/synthetic/llvm/bin/clang++"),
            Path("/synthetic/project"),
            Path("/synthetic/reports") if reports is None else reports,
            profile=actor.PROFILE_PLANNER1,
        )

    def test_planner1_exact_five_role_and_one_command_shape(self):
        manifest = self.manifest()
        extra = {
            "path": "research/synthetic/other.hpp", "kind": "CXX_HEADER",
            "disposition": "UNASSESSED", "mode": "100644", "bytes": 1,
            "sha256": "a" * 64, "git_sha256": "b" * 64,
        }
        manifest["source_roles"].append(extra)
        selected = actor.planner1_selected(manifest)
        self.assertEqual(len(selected), 5)
        self.assertEqual(sum(r["bytes"] for r in selected.values()), 92185)
        self.assertEqual(set(selected), set(actor.PLANNER1_LOCAL))
        self.assertEqual(
            [r["path"] for r in selected.values() if r["disposition"] == "SELECTED_DIRECT"],
            ["research/adaptive_page/adaptive_page.hpp"],
        )
        self.assertEqual(sum(r["disposition"] == "UNASSESSED" for r in selected.values()), 4)
        self.assertTrue(actor.planner1_exact_selected(selected))
        unit, = self.plan(manifest, selected)
        source = "/synthetic/project/" + actor.PLANNER1_SOURCE
        work = "/synthetic/reports/flitz_ram_unit_0000"
        prefix = ["/synthetic/llvm/bin/clang++", *material.BASIS]
        self.assertEqual(unit["target"], "ram-lane-lag-planner1")
        self.assertEqual(unit["source"], source)
        self.assertEqual(unit["local"], list(actor.PLANNER1_LOCAL))
        self.assertEqual(unit["object"], work + "/never-built.o")
        self.assertEqual(
            unit["dependency_argv"], [*prefix, "-M", "-MF", work + "/dependencies.d",
                                      "-MT", "flitz_clang_unit_0000", source],
        )
        self.assertEqual(
            unit["analysis_argv"], [*prefix, "-fno-caret-diagnostics", "--analyze", "-Xanalyzer",
                                    "-analyzer-output=sarif", "-o", work + "/report.sarif", source],
        )
        self.assertEqual(actor.selected_profile(actor.PROFILE_DIRECT), "ram-direct7-v1")
        self.assertEqual(actor.selected_profile(actor.PROFILE_FRONTIER0), "ram-direct-frontier0-v1")
        self.assertEqual(actor.selected_profile(actor.PROFILE_PLANNER1), "ram-lane-lag-planner1-v1")

    def test_planner1_refuse_noncanonical_scope_wrong_pins_or_plan(self):
        values = (
            ("mode", "100755"), ("kind", "CXX_TU"), ("disposition", "UNASSESSED"),
            ("bytes", 0), ("bytes", True), ("sha256", "0" * 64), ("git_sha256", "0" * 64),
            ("path", "research/adaptive_page/./adaptive_page.hpp"),
            ("path", "research/adaptive_page/ADAPTIVE_PAGE.hpp"),
            ("path", "research\\adaptive_page\\adaptive_page.hpp"),
        )
        for field, altered in values:
            with self.subTest(field=field, altered=altered):
                manifest = self.manifest()
                manifest["source_roles"][0][field] = altered
                with self.assertRaises(ValueError):
                    actor.planner1_selected(manifest)
        for mutation in ("missing", "duplicate", "case-alias", "field"):
            manifest = self.manifest()
            rows = manifest["source_roles"]
            if mutation == "missing":
                rows.pop()
            elif mutation == "duplicate":
                rows.append(dict(rows[0]))
            elif mutation == "case-alias":
                rows.append(dict(rows[0], path=rows[0]["path"].upper()))
            else:
                rows[0]["extra"] = "unreviewed"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                actor.planner1_selected(manifest)
        manifest = self.manifest()
        selected = actor.planner1_selected(manifest)
        foreign = dict(selected)
        foreign["other/path.hpp"] = dict(next(iter(selected.values())), path="other/path.hpp")
        for changed in (foreign, {k: v for i, (k, v) in enumerate(selected.items()) if i != 0}):
            with self.assertRaises(ValueError):
                self.plan(manifest, changed)
        with self.assertRaises(ValueError):
            self.plan(basis=(*material.BASIS, "-I/synthetic/other"))
        with self.assertRaises(ValueError):
            self.plan(reports=Path("/synthetic/project/report"))
        with self.assertRaises(ValueError):
            actor.selected_profile("ram-lane-lag-planner2-v1")
        class Tripwire:
            def __eq__(self, _):
                raise AssertionError("custom equality executed")

            def __iter__(self):
                raise AssertionError("custom iteration executed")
        manifest = self.manifest()
        manifest["source_roles"][0]["bytes"] = Tripwire()
        with self.assertRaises(ValueError):
            actor.planner1_selected(manifest)
        with self.assertRaises(ValueError):
            self.plan(basis=Tripwire())


if __name__ == "__main__":
    unittest.main()
