"""Synthetic static source consistency controls, never current native evidence."""

import copy
import json
import unittest

from flitz_store_preflight_source_contract import (
    ACTOR,
    BEGIN,
    END,
    HOST_TEST,
    PREFIX,
    PREFLIGHT,
    REPOS,
    STEP,
    TEST,
    Hold,
    check_contract,
    digest,
)


def pin(raw):
    # Invented native token, not a real Git object; actual caller supplies independently verified Git metadata.
    raw_digest = digest(raw)
    return [len(raw), raw_digest, raw_digest[:40], digest(b"blob " + str(len(raw)).encode() + b"\0" + raw)]


def workflow(pins, totals, release="HOLD"):
    body = (
        f"PINS = {pins!r}\n"
        f"shipping_expected = {totals!r}\n"
        'need((result["shippingRoles"], result["shippingBytes"]) == shipping_expected[result["repository"]])\n'
        f'need(result["shippingRelease"] == {release!r} and result["shippingTitle"] == "UNASSESSED")\n'
    )
    return (
        "jobs:\n  current-main-preflight:\n    steps:\n" + STEP + "\n        shell: bash\n        run: |\n"
        "          set -euo pipefail\n          umask 077\n"
        + BEGIN
        + "\n"
        + "".join("          " + line + "\n" for line in body.splitlines())
        + END
        + "\n"
        "  frozen-dormant:\n    steps:\n      - name: historical fixture\n        run: |\n          PINS = {}\n"
    ).encode()


def fixture(
    repository, *, core_delta=0, actor_delta=0, test_delta=0, shared_pin=False, shipping_delta=0, release="HOLD"
):
    shared = tuple(f"shared{i:02d}.py" for i in range(18))
    support = (PREFLIGHT.removeprefix(PREFIX), TEST.removeprefix(PREFIX), *(f"support{i}.py" for i in range(6)))
    commerce = tuple(f"include/fixture{i}.hpp" for i in range(5))
    paths = {PREFIX + n for n in shared + support} | {ACTOR, HOST_TEST} | set(commerce)
    sources = {p: ("invented role " + p + "\n").encode() for p in paths}
    rows = tuple((PREFIX + n, *pin(sources[PREFIX + n])) for n in shared)
    total = sum(row[1] for row in rows)
    if shared_pin:
        row = rows[0]
        rows = ((row[0], row[1], "0" * 64, *row[3:]), *rows[1:])
    sources[PREFLIGHT] = (
        f"SHARED_ROLES = {rows!r}\n"
        f'def check():\n    need(policy_seen and total == {total + core_delta}, "SHARED_TOTAL")\n'
    ).encode()
    sources[TEST] = (f'def test(self):\n    self.assertEqual(value["sharedBytes"], {total + test_delta})\n').encode()
    shipping = {
        repo: {
            f"shipping/{repo.split('/')[1]}/role{i:02d}.txt": pin(f"invented shipping {repo} {i}\n".encode())
            for i in range(count)
        }
        for repo, count in REPOS.items()
    }
    totals = {repo: (len(roles), sum(p[0] for p in roles.values())) for repo, roles in shipping.items()}
    sources[ACTOR] = (
        f"ACTOR = {ACTOR!r}\nHOST_TEST = {HOST_TEST!r}\n"
        f"SHARED = tuple(sorted({shared!r}))\nSUPPORT = {support!r}\nCOMMERCE_SOURCE_ROLES = {commerce!r}\n"
        'ROLES = tuple(sorted({*("tools/ci/" + n for n in SHARED + SUPPORT), '
        "ACTOR, HOST_TEST, *COMMERCE_SOURCE_ROLES}))\n"
        f"SHIPPING_REVIEWED = json.loads({json.dumps(shipping)!r})\n"
        'def run():\n    need(result["sharedRoles"] == 18)\n'
        f'    need(result["sharedBytes"] == {total + actor_delta})\n'
    ).encode()
    pins = {p: pin(sources[p]) for p in sorted(sources)}
    native = {p: ("100644", v[2], v[0]) for p, v in pins.items()}
    native.update({p: ("100644", v[2], v[0]) for p, v in shipping[repository].items()})
    totals["strmt7/FlitzZip"] = (24, totals["strmt7/FlitzZip"][1] + shipping_delta)
    return repository, workflow(pins, totals, release), sources, native


class StoreSourceContractTests(unittest.TestCase):
    def test_exact_three_current_source_only(self):
        for repository, count in REPOS.items():
            with self.subTest(repository=repository):
                result = check_contract(*fixture(repository))
                self.assertEqual(
                    (result["sourcePins"], result["sharedRoles"], result["nativeShippingRows"]), (33, 18, count)
                )
                self.assertEqual(
                    (result["state"], result["release"], result["title"]),
                    ("SOURCE_CONSISTENCY_ONLY", "HOLD", "UNASSESSED"),
                )

    def test_all_three_shared_totals_and_exact_pin(self):
        for changes, reason in (
            ({"core_delta": -1}, "CORE_SHARED_TOTAL"),
            ({"actor_delta": -1}, "ACTOR_SHARED_TOTAL"),
            ({"test_delta": -1}, "TEST_SHARED_TOTAL"),
            ({"shared_pin": True}, "CORE_SHARED_PIN"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(Hold, reason):
                check_contract(*fixture("strmt7/FlitzFS", **changes))

    def test_cross_repo_shipping_total_refuses_even_own_valid(self):
        with self.assertRaisesRegex(Hold, "OUTER_SHIPPING_TOTAL"):
            check_contract(*fixture("strmt7/FlitzRAM", shipping_delta=-1))

    def test_release_refusal(self):
        with self.assertRaisesRegex(Hold, "OUTER_RELEASE_HOLD"):
            check_contract(*fixture("strmt7/FlitzZip", release="READY"))

    def test_stale_outer_body_native_and_missing(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzFS")
        path = next(iter(bodies))
        altered = dict(bodies)
        altered[path] += b"changed"
        with self.assertRaisesRegex(Hold, "OUTER_BODY_PIN"):
            check_contract(repo, wf, altered, native)
        altered.pop(path)
        with self.assertRaisesRegex(Hold, "OUTER_PIN_ROSTER"):
            check_contract(repo, wf, altered, native)
        drift = dict(native)
        drift[path] = ("100644", "0" * 64, native[path][2])
        with self.assertRaisesRegex(Hold, "CURRENT_NATIVE_PIN"):
            check_contract(repo, wf, bodies, drift)

    def test_missing_shipping_native_refuses(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzRAM")
        drift = copy.copy(native)
        drift.pop(next(p for p in drift if p.startswith("shipping/")))
        with self.assertRaisesRegex(Hold, "CURRENT_NATIVE_PIN"):
            check_contract(repo, wf, bodies, drift)

    def test_duplicate_literal_and_assignment_refuse(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzZip")
        for drift, reason in (
            (wf.replace(b"PINS = {", b"PINS = {'tools/ci/shared00.py': [0], ", 1), "DUPLICATE_LITERAL_KEY"),
            (
                wf.replace(b"          shipping_expected =", b"          PINS = {}\n          shipping_expected =", 1),
                "ASSIGNMENT",
            ),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(Hold, reason):
                check_contract(repo, drift, bodies, native)

    def test_dormant_cannot_stand_in_for_active(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzFS")
        drift = wf.replace(STEP.encode(), b"      - name: absent active role", 1)
        with self.assertRaisesRegex(Hold, "ACTIVE_STEP"):
            check_contract(repo, drift, bodies, native)
        duplicate = wf.replace(b"          set -euo pipefail", STEP.encode() + b"\n          set -euo pipefail", 1)
        with self.assertRaisesRegex(Hold, "ACTIVE_STEP"):
            check_contract(repo, duplicate, bodies, native)

    def test_nonliteral_pin_and_workflow_cap(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzZip")
        drift = wf.replace(b"PINS = {", b"PINS = dict({", 1)
        drift = drift.replace(b"\n          shipping_expected", b")\n          shipping_expected", 1)
        with self.assertRaisesRegex(Hold, "LITERAL"):
            check_contract(repo, drift, bodies, native)
        with self.assertRaisesRegex(Hold, "WORKFLOW_SHAPE"):
            check_contract(repo, wf + b" " * 500000, bodies, native)

    def test_exact_existing_optional_observation_id_only(self):
        repo, wf, bodies, native = fixture("strmt7/FlitzZip")
        anchor = b"        shell: bash\n"
        approved = b"        id: observe_store_source\n"
        self.assertEqual(wf.count(anchor), 1)
        self.assertEqual(
            check_contract(repo, wf.replace(anchor, approved + anchor), bodies, native),
            check_contract(repo, wf, bodies, native),
        )
        for header in (
            b"        id: unreviewed\n" + anchor,
            approved + approved + anchor,
            anchor + b"        id: unreviewed\n",
        ):
            with self.subTest(header=header), self.assertRaisesRegex(Hold, "ACTIVE_HEREDOC"):
                check_contract(repo, wf.replace(anchor, header), bodies, native)


if __name__ == "__main__":
    unittest.main()
