"""Invented fixed-role metadata and reader controls; no real Git execution."""

import json
import os
import unittest

from flitz_store_preflight_source_adapter import (
    FIXED_ROLES,
    MAX_NATIVE,
    MAX_ROWS,
    REPOSITORY_IDS,
    WORKFLOW,
    Unknown,
    event_context,
    natural_status,
    parse_native,
    verify_committed,
)
from flitz_store_preflight_source_contract import ACTOR, HOST_TEST, PREFIX, PREFLIGHT, REPOS, TEST, Hold
from test_flitz_store_preflight_source_contract import pin, workflow


def source_fixture(repository, *, stale_shipping=False):
    """Use the exact fixed path roster with entirely invented source bodies."""
    commerce = tuple(path for path in FIXED_ROLES if not path.startswith(PREFIX))
    ci = set(FIXED_ROLES) - set(commerce) - {ACTOR, HOST_TEST}
    shared_paths = sorted(ci - {PREFLIGHT, TEST})[:18]
    shared = tuple(path.removeprefix(PREFIX) for path in shared_paths)
    support = tuple(path.removeprefix(PREFIX) for path in sorted(ci - set(shared_paths)))
    sources = {path: ("invented role " + path + "\n").encode() for path in FIXED_ROLES}
    rows = tuple((path, *pin(sources[path])) for path in shared_paths)
    total = sum(row[1] for row in rows)
    sources[PREFLIGHT] = (
        f'SHARED_ROLES = {rows!r}\ndef check():\n    need(policy_seen and total == {total}, "SHARED_TOTAL")\n'
    ).encode()
    sources[TEST] = f'def test(self):\n    self.assertEqual(value["sharedBytes"], {total})\n'.encode()
    shipping = {
        repo: {f"shipping/{repo.split('/')[1]}/role{i:02d}.txt": pin(f"invented {i}\n".encode()) for i in range(count)}
        for repo, count in REPOS.items()
    }
    # Literal JSON actor, but never execute the generated role.
    sources[ACTOR] = (
        f"ACTOR = {ACTOR!r}\nHOST_TEST = {HOST_TEST!r}\n"
        f"SHARED = tuple(sorted({shared!r}))\nSUPPORT = {support!r}\nCOMMERCE_SOURCE_ROLES = {commerce!r}\n"
        'ROLES = tuple(sorted({*("tools/ci/" + n for n in SHARED + SUPPORT), '
        "ACTOR, HOST_TEST, *COMMERCE_SOURCE_ROLES}))\n"
        f"SHIPPING_REVIEWED = json.loads({json.dumps(shipping)!r})\n"
        'def run():\n    need(result["sharedRoles"] == 18)\n'
        f'    need(result["sharedBytes"] == {total})\n'
    ).encode()
    pins = {path: pin(raw) for path, raw in sources.items()}
    totals = {repo: (len(roles), sum(p[0] for p in roles.values())) for repo, roles in shipping.items()}
    if stale_shipping:
        totals["strmt7/FlitzZip"] = (24, totals["strmt7/FlitzZip"][1] - 1)
    sources[WORKFLOW] = workflow(pins, totals)
    native = {path: ("100644", pin(raw)[2], len(raw)) for path, raw in sources.items()}
    native.update({path: ("100644", p[2], p[0]) for path, p in shipping[repository].items()})
    return sources, native


def metadata(native):
    return b"".join(
        f"{mode} blob {oid} {size:>7}\t{path}\0".encode() for path, (mode, oid, size) in sorted(native.items())
    )


class Reader:
    def __init__(self, sources):
        self.sources = sources
        self.calls = []

    def __call__(self, path, row):
        self.calls.append(path)
        # No shipping, arbitrary file, or source from a workflow-proposed
        # alternate path is present in this invented body reader.
        raw = self.sources[path]
        if len(raw) != row[2]:
            raise AssertionError("fixture extent")
        return raw


class StoreCommittedAdapterTests(unittest.TestCase):
    def assert_hold(self, reason, action, *args):
        with self.assertRaisesRegex(Hold, f"^{reason}$"):
            action(*args)

    def test_exact_fixed_roster_three_source_only_views(self):
        for repository, count in REPOS.items():
            sources, native = source_fixture(repository)
            reader = Reader(sources)
            result = verify_committed(repository, parse_native(metadata(native)), reader)
            self.assertEqual(reader.calls, [WORKFLOW, *FIXED_ROLES])
            self.assertEqual((result["sourcePins"], result["nativeShippingRows"]), (33, count))
            self.assertEqual(
                (result["state"], result["release"], result["title"]), ("SOURCE_CONSISTENCY_ONLY", "HOLD", "UNASSESSED")
            )

    def test_fixed_roster_refuses_workflow_directed_other_path_before_source_read(self):
        repo = "strmt7/FlitzZip"
        sources, native = source_fixture(repo)
        old = FIXED_ROLES[0]
        sources[WORKFLOW] = sources[WORKFLOW].replace(old.encode(), b"private/arbitrary.txt", 1)
        native[WORKFLOW] = ("100644", pin(sources[WORKFLOW])[2], len(sources[WORKFLOW]))
        native["private/arbitrary.txt"] = native[old]
        reader = Reader(sources)
        self.assert_hold("FIXED_PIN_ROSTER", verify_committed, repo, native, reader)
        self.assertEqual(reader.calls, [WORKFLOW])

    def test_all_native_source_pins_join_before_role_body_reads(self):
        repo = "strmt7/FlitzFS"
        sources, native = source_fixture(repo)
        last = FIXED_ROLES[-1]
        for change in (None, ("100755", native[last][1], native[last][2]), ("100644", "0" * 40, native[last][2])):
            altered = dict(native)
            if change is None:
                del altered[last]
            else:
                altered[last] = change
            reader = Reader(sources)
            self.assert_hold("CURRENT_NATIVE_PIN", verify_committed, repo, altered, reader)
            self.assertEqual(reader.calls, [WORKFLOW])

    def test_stale_actual_body_stops_before_successor(self):
        repo = "strmt7/FlitzRAM"
        sources, native = source_fixture(repo)
        path = FIXED_ROLES[1]
        raw = sources[path]
        sources[path] = bytes([raw[0] ^ 1]) + raw[1:]
        reader = Reader(sources)
        self.assert_hold("ROLE_BODY_PIN", verify_committed, repo, native, reader)
        self.assertEqual(reader.calls, [WORKFLOW, *FIXED_ROLES[:2]])

    def test_wrong_shipping_total_or_native_refuses_without_shipping_bodies(self):
        repo = "strmt7/FlitzRAM"
        sources, native = source_fixture(repo, stale_shipping=True)
        reader = Reader(sources)
        self.assert_hold("OUTER_SHIPPING_TOTAL", verify_committed, repo, native, reader)
        self.assertEqual(reader.calls, [WORKFLOW, *FIXED_ROLES])
        sources, native = source_fixture(repo)
        path = next(p for p in native if p.startswith("shipping/"))
        del native[path]
        reader = Reader(sources)
        self.assert_hold("CURRENT_NATIVE_PIN", verify_committed, repo, native, reader)
        self.assertEqual(reader.calls, [WORKFLOW, *FIXED_ROLES])

    def test_metadata_role_and_alias_refusals(self):
        good = b"100644 blob " + b"a" * 40 + b"       1\tfile.txt\0"
        self.assertEqual(parse_native(good), {"file.txt": ("100644", "a" * 40, 1)})
        link = b"160000 commit " + b"b" * 40 + b"       -\tmodule\0"
        self.assertEqual(parse_native(good + link), parse_native(good))
        for wire, reason in (
            (good + good, "NATIVE_ALIAS"),
            (good + good.replace(b"file.txt", b"FILE.txt"), "NATIVE_ALIAS"),
            (good[:-1], "NATIVE_WIRE"),
            (good.replace(b"file.txt", b"../file.txt"), "NATIVE_PATH"),
            (good.replace(b"file.txt", b"bad\\path"), "NATIVE_PATH"),
            (good.replace(b"100644 blob", b"040000 tree"), "NATIVE_ROLE"),
            (good.replace(b"       1", b"      -1"), "NATIVE_SIZE"),
            (good.replace(b"a" * 40, b"g" * 40), "NATIVE_ID"),
            (b"x" * (MAX_NATIVE + 1), "NATIVE_WIRE"),
            (b"".join(good.replace(b"file.txt", f"f{i}.txt".encode()) for i in range(MAX_ROWS + 1)), "NATIVE_COUNT"),
        ):
            self.assert_hold(reason, parse_native, wire)

    def test_workflow_native_role_precedes_any_read(self):
        repo = "strmt7/FlitzZip"
        sources, native = source_fixture(repo)
        del native[WORKFLOW]
        reader = Reader(sources)
        self.assert_hold("WORKFLOW_NATIVE", verify_committed, repo, native, reader)
        self.assertEqual(reader.calls, [])

    def test_event_current_native_rejects_wrong_repository_id_parent_and_attempt(self):
        repo = "strmt7/FlitzRAM"
        cwd = os.getcwd()
        env = {
            "GITHUB_REPOSITORY": repo,
            "GITHUB_REPOSITORY_ID": REPOSITORY_IDS[repo],
            "GITHUB_REPOSITORY_OWNER_ID": "28989754",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_WORKFLOW_SHA": "a" * 40,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_RUN_ATTEMPT": "1",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_WORKSPACE": cwd,
        }
        self.assertEqual(event_context(env, cwd), (repo, "a" * 40))
        for field, wrong in (
            ("GITHUB_REPOSITORY_ID", "1494726194"),
            ("GITHUB_REPOSITORY_OWNER_ID", "0"),
            ("GITHUB_SHA", "a" * 64),
            ("GITHUB_WORKFLOW_SHA", "b" * 40),
            ("GITHUB_REF", "refs/heads/stale"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("GITHUB_EVENT_NAME", "pull_request"),
        ):
            self.assert_hold("EVENT_CONTEXT", event_context, {**env, field: wrong}, cwd)
        self.assert_hold("WORKSPACE", event_context, {**env, "GITHUB_WORKSPACE": "/tmp"}, cwd)

    def test_only_natural_terminal_codes_can_reach_postjoin(self):
        valid_count = 0
        invalid_count = 0
        for rc in (0, 1, 78, 255):
            result = natural_status(rc)
            if type(result) is not int or result != rc:
                raise AssertionError("natural terminal status mismatch")
            valid_count += 1
        for invalid in (-9, -1, None, True, 256, "0"):
            try:
                natural_status(invalid)
            except Unknown as error:
                if type(error) is not Unknown or error.args != ("GIT_TERMINAL",):
                    raise AssertionError("terminal refusal mismatch") from None
                invalid_count += 1
            else:
                raise AssertionError("invalid terminal accepted")
        if (valid_count, invalid_count) != (4, 6):
            raise AssertionError("terminal test census mismatch")


if __name__ == "__main__":
    unittest.main()
