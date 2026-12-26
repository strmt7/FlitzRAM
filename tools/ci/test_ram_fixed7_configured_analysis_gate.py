"""Fixed source-only public-push admission controls; no compiler or Git child."""

import copy
import hashlib
import json
import unittest

import ram_fixed7_configured_analysis_gate as pulse

HEAD = "1" * 64
OLD = pulse.BEFORE
NEW = "2" * 64


def event():
    row = {"id": HEAD, "distinct": True}
    return {
        "repository": {"full_name": pulse.REPO, "visibility": "public", "private": False,
                       "owner": {"login": "strmt7"}},
        "ref": "refs/heads/main", "before": OLD, "after": HEAD, "created": False,
        "deleted": False, "forced": False, "commits": [row], "head_commit": dict(row),
    }


def raw(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def environment():
    return {
        "GITHUB_EVENT_NAME": "push", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_REPOSITORY": pulse.REPO,
        "GITHUB_REF": "refs/heads/main", "GITHUB_ACTOR": "strmt7", "GITHUB_TRIGGERING_ACTOR": "strmt7",
        "GITHUB_JOB": "qualify-fixed7-configured-analysis", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_WORKFLOW_REF": pulse.REPO + "/" + pulse.WORKFLOW + "@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": HEAD, "EXPECTED_HEAD": HEAD, "REPOSITORY_PRIVATE": "false",
        "GITHUB_SHA": HEAD, "GITHUB_RUN_ID": "123456789",
    }


def native(kind, body):
    return hashlib.sha256(kind + b" " + str(len(body)).encode("ascii") + b"\0" + body).hexdigest()


def tree_row(mode, name, value):
    return mode + b" " + name + b"\0" + bytes.fromhex(value)


def commit(tree, parents):
    return (("tree " + tree + "\n") + "".join("parent " + parent + "\n" for parent in parents)
            + "author Neutral <neutral@example.invalid> 1 +0000\n"
            + "committer Neutral <neutral@example.invalid> 1 +0000\n\nsynthetic\n").encode("ascii")


def diff_fixture(bodies=None):
    rows = []
    for path, old in sorted(pulse.PATHS.items()):
        selected = native(b"blob", bodies[path]) if bodies is not None else NEW
        mode, action = ("000000", "A") if old == pulse.ZERO else ("100644", "M")
        rows.extend((f":{mode} 100644 {old} {selected} {action}".encode("ascii"), path.encode("ascii")))
    return b"\0".join(rows) + b"\0"


class PublicPushAdmissionTests(unittest.TestCase):
    def refused(self, fn, reason):
        with self.assertRaises(pulse.Hold) as captured:
            fn()
        self.assertEqual(str(captured.exception), reason)

    def test_exact_context(self):
        self.assertEqual(pulse.BEFORE, "0a1c93240a5c6c0b9af358e70381fd6f258204600653496cfb48342f69ee393d")
        self.assertEqual(pulse.BEFORE_TREE, "ca3184e20cb6f818288a0b213debeea6673551626043eb8322ea8d5609094b05")
        self.assertEqual(pulse.context(environment()), (HEAD, "123456789"))

    def test_ambient_context_rejections(self):
        for key in ("GITHUB_EVENT_NAME", "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNNER_OS", "RUNNER_ARCH",
                    "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR",
                    "GITHUB_JOB", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW_REF", "GITHUB_WORKFLOW_SHA",
                    "EXPECTED_HEAD", "REPOSITORY_PRIVATE"):
            with self.subTest(key=key):
                value = environment()
                value[key] = "foreign"
                self.refused(lambda: pulse.context(value), "context-fixed")
        for key in ("GH_TOKEN", "GITHUB_TOKEN"):
            with self.subTest(key=key):
                value = environment()
                value[key] = ""
                self.refused(lambda: pulse.context(value), "context-token")

    def test_head_and_run_rejections(self):
        for head in (pulse.ZERO, pulse.BEFORE, "a" * 40, "A" * 64):
            value = environment()
            value["GITHUB_SHA"] = head
            self.refused(lambda: pulse.context(value), "context-head")
        for run in ("0", "01", "x", "1" * 21):
            value = environment()
            value["GITHUB_RUN_ID"] = run
            self.refused(lambda: pulse.context(value), "context-run")

    def test_exact_event(self):
        value = event()
        value["before"] = NEW
        first = raw(value)
        variant = dict(reversed(list(value.items())))
        variant["irrelevant"] = {"flag": True}
        second = json.dumps(variant, indent=2, ensure_ascii=True).replace("\n", "\r\n").encode("ascii")
        expected = {"head": HEAD, "before": NEW,
                    "authority": "e4ab01ae8caa7c38f11a5acc79faf3966cf6d45b4d6cd37a716453323d2c1282"}
        self.assertNotEqual(hashlib.sha256(first).digest(), hashlib.sha256(second).digest())
        self.assertEqual(pulse.event_claim(first, HEAD, NEW), expected)
        self.assertEqual(pulse.event_claim(second, HEAD, NEW), expected)
        current = pulse.event_claim(raw(event()), HEAD, OLD)
        self.assertEqual((current["head"], current["before"]), (HEAD, OLD))
        self.assertNotEqual(current["authority"], expected["authority"])

    def test_event_rejections(self):
        for key in ("full_name", "visibility", "private", "owner"):
            value = event()
            value["repository"][key] = True
            self.refused(lambda: pulse.event_claim(raw(value), HEAD, OLD), "event-repository")
        for key in ("ref", "before", "after"):
            value = event()
            value[key] = "invalid"
            self.refused(lambda: pulse.event_claim(raw(value), HEAD, OLD), "event-transition")
        for key in ("created", "deleted", "forced"):
            value = event()
            value[key] = True
            self.refused(lambda: pulse.event_claim(raw(value), HEAD, OLD), "event-flags")
        for extra in ([], [event()["head_commit"], event()["head_commit"]]):
            value = event()
            value["commits"] = extra
            self.refused(lambda: pulse.event_claim(raw(value), HEAD, OLD), "event-singleton")
        value = event()
        value["head_commit"]["distinct"] = False
        self.refused(lambda: pulse.event_claim(raw(value), HEAD, OLD), "event-identity")

    def test_event_json_safety(self):
        for blob, reason in ((b'{"a":1,"a":2}', "event-duplicate"), (b'{"a":NaN}', "event-number"),
                             (b'{"a":1e10000}', "event-number"), (b"\xff", "event-json"),
                             (b"[" * 34 + b"0" + b"]" * 34, "event-tree"),
                             (b"", "event-extent"), (b" " * (pulse.CAP + 1), "event-extent")):
            self.refused(lambda: pulse.strict_json(blob), reason)

    def test_exact_native_and_header(self):
        self.assertEqual(pulse.native(b"blob", b"abc"), native(b"blob", b"abc"))
        payload = commit(HEAD, [OLD])
        self.assertEqual(pulse.native(b"commit", payload), native(b"commit", payload))
        self.assertEqual(pulse.commit_fields(payload), (HEAD, [OLD]))

    def test_commit_header_refusals(self):
        payload = commit(HEAD, [OLD])
        self.refused(lambda: pulse.commit_fields(payload.replace(b"tree ", b"trxx ", 1)), "commit-header")
        duplicate = payload.replace(b"\nparent", b"\ntree " + HEAD.encode() + b"\nparent", 1)
        self.refused(lambda: pulse.commit_fields(duplicate), "commit-header")
        misplaced = payload.replace(b"\n\n", b"\nparent " + OLD.encode() + b"\n\n", 1)
        self.refused(lambda: pulse.commit_fields(misplaced), "commit-parent")

    def test_tree_order_and_refusals(self):
        first = tree_row(b"100644", b"a", HEAD)
        second = tree_row(b"40000", b"b", NEW)
        self.assertEqual(pulse.tree_fields(first + second), 2)
        for payload, reason in ((second + first, "tree-order"), (first + first, "tree-row"),
                                (first[:-1], "tree-row"), (tree_row(b"160000", b"a", HEAD), "tree-row"),
                                (tree_row(b"100644", b"x/y", HEAD), "tree-row")):
            self.refused(lambda: pulse.tree_fields(payload), reason)

    def test_join_and_exact_native(self):
        old_tree = tree_row(b"100644", b"a", HEAD)
        new_tree = tree_row(b"100644", b"a", NEW)
        old_id = native(b"tree", old_tree)
        new_id = native(b"tree", new_tree)
        previous = commit(old_id, [])
        before = native(b"commit", previous)
        current = commit(new_id, [before])
        head = native(b"commit", current)
        self.assertEqual(pulse.join_commits(current, previous, new_tree, old_tree, head, before, old_id), new_id)
        self.refused(lambda: pulse.join_commits(current, previous, old_tree, old_tree, head, before, old_id),
                     "tree-native")
        self.refused(lambda: pulse.join_commits(current, previous, new_tree, old_tree, HEAD, before, old_id),
                     "commit-native")
        wrong = commit(new_id, [before, HEAD])
        self.refused(lambda: pulse.join_commits(wrong, previous, new_tree, old_tree, native(b"commit", wrong),
                                                before, old_id), "commit-link")

    def test_exact_diff(self):
        value = pulse.diff_rows(diff_fixture())
        self.assertEqual(set(value), set(pulse.PATHS))
        self.assertEqual(sum(row[2] == "A" for row in value.values()), 0)
        self.assertEqual(sum(row[2] == "M" for row in value.values()), 5)
        self.assertEqual(set(pulse.SOURCE_PATHS) - set(value), {
            ".gitattributes",
            ".github/workflows/flitz-ram-fixed7-configure-pulse.yml",
            "LICENSING.md",
            "research/adaptive_page/adaptive_page.hpp",
            "research/adaptive_page/adaptive_page_contract.cpp",
            "research/adaptive_page/gpu_compact_predecessor.hpp",
            "research/adaptive_page/gpu_compact_predecessor_contract.cpp",
            "research/adaptive_page/link_peer.cpp",
            "research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp",
            "research/adaptive_page/owned_adaptive_arena.hpp",
            "research/adaptive_page/owned_adaptive_arena_contract.cpp",
            "research/adaptive_page/owned_adaptive_buffer.hpp",
            "research/adaptive_page/owned_adaptive_buffer_contract.cpp",
            "research/adaptive_page/owned_adaptive_page.hpp",
            "research/adaptive_page/owned_adaptive_page_contract.cpp",
            "tools/ci/clang_known_calibration.py",
            "tools/ci/clang_l0_dependency_report.py",
            "tools/ci/clang_ram_direct_analyzer.py",
            "tools/ci/clang_ram_direct_enrollment.json",
            "tools/ci/clang_ram_direct_material.py",
            "tools/ci/clang_ram_publisher_tools.py",
            "tools/ci/clang_sarif_observation.py",
            "tools/ci/fixed7_configure_receipt.py",
            "tools/ci/ram_fixed7_configure/CMakeLists.txt",
            "tools/ci/ram_fixed7_configure_actor.py",
            "tools/ci/ram_fixed7_configured_analysis_plan.py",
            "tools/ci/ram_fixed7_public_pulse.py",
            "tools/ci/ram_fixed7_stock_transport.py",
            "tools/ci/test_fixed7_configure_receipt.py",
            "tools/ci/test_ram_fixed7_configured_analysis_plan.py",
            "tools/ci/test_ram_fixed7_public_pulse.py",
        })
        self.assertEqual(len(pulse.SOURCE_PATHS), 36)
        self.assertEqual(set(pulse.FIXED), set(pulse.SOURCE_PATHS) - {
            pulse.WORKFLOW, "tools/ci/ram_fixed7_configured_analysis_gate.py"})

    def test_diff_refusals(self):
        fixture = diff_fixture()
        self.refused(lambda: pulse.diff_rows(fixture[:-1]), "diff-extent")
        self.refused(lambda: pulse.diff_rows(fixture + b"a\0"), "diff-count")
        self.refused(lambda: pulse.diff_rows(fixture.replace(b"100644 ", b"100755 ", 1)), "diff-row")
        first, second = sorted(pulse.PATHS)[:2]
        first_name, second_name = first.encode("ascii") + b"\0", second.encode("ascii") + b"\0"
        self.refused(lambda: pulse.diff_rows(fixture.replace(first_name, b"foreign\0", 1)), "diff-path")
        self.refused(lambda: pulse.diff_rows(fixture.replace(first_name, second_name, 1)), "diff-identity")
        rows = fixture[:-1].split(b"\0")
        rows[2:4] = rows[:2]
        self.refused(lambda: pulse.diff_rows(b"\0".join(rows) + b"\0"), "diff-path")
        self.refused(lambda: pulse.diff_rows(fixture.replace(NEW.encode(), pulse.ZERO.encode(), 1)), "diff-identity")

    def test_exact_source_digest(self):
        bodies = {path: (path + "\n").encode("ascii") for path in pulse.SOURCE_PATHS}
        changed = pulse.diff_rows(diff_fixture(bodies))
        fixed = {path: (len(bodies[path]), hashlib.sha256(bodies[path]).hexdigest(), native(b"blob", bodies[path]))
                 for path in bodies if path not in pulse.PATHS}
        expected = "".join(f"{path}\t100644\t{len(bodies[path])}\t{hashlib.sha256(bodies[path]).hexdigest()}"
                           f"\t{native(b'blob', bodies[path])}\n" for path in sorted(bodies))
        self.assertEqual(pulse.source_receipt(bodies, changed, fixed),
                         hashlib.sha256(expected.encode("ascii")).hexdigest())

    def test_source_refusals(self):
        bodies = {path: (path + "\n").encode("ascii") for path in pulse.SOURCE_PATHS}
        changed = pulse.diff_rows(diff_fixture(bodies))
        fixed = {path: (len(bodies[path]), hashlib.sha256(bodies[path]).hexdigest(), native(b"blob", bodies[path]))
                 for path in bodies if path not in pulse.PATHS}
        first = sorted(pulse.PATHS)[0]
        short = copy.copy(bodies)
        del short[first]
        self.refused(lambda: pulse.source_receipt(short, changed, fixed), "source-roster")
        for body in (b"", b"bad\r\n", b"bad\0"):
            modified = bodies | {first: body}
            self.refused(lambda: pulse.source_receipt(modified, changed, fixed), "source-extent")
        self.refused(lambda: pulse.source_receipt(bodies | {first: b"bad\n"}, changed, fixed), "source-native")
        self.refused(lambda: pulse.source_receipt(bodies, changed, fixed | {first: (0, HEAD, HEAD)}), "source-pin")
        self.refused(lambda: pulse.source_receipt(bodies, changed, {}), "source-unchanged-pin")
        self.refused(lambda: pulse.source_receipt(bodies | {".gitattributes": b"bad\n"}, changed, fixed),
                     "source-native")


if __name__ == "__main__":
    unittest.main()
