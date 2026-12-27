"""Synthetic exact registry tests; no filesystem, Git, YAML runner or shell."""

import copy
import json
import unittest
from dataclasses import replace

import flitz_nested_source_consistency as gate
import flitz_nested_source_registry as registry

REPO = "strmt7/FlitzZip"
WF1 = ".github/workflows/actor-one.yml"
WF2 = ".github/workflows/actor-two.yml"
P1 = "tools/ci/nested_source_plans/actor_one.json"
P2 = "tools/ci/nested_source_plans/actor_two.json"
UNKNOWN = ".github/workflows/ordinary-lint.yml"
EXTERNAL = "tools/ci/public_fixture.py"


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def role(name, kind, body, **kwargs):
    length, digest = registry.pin(body)
    value = {
        "name": name, "kind": kind, "bytes": length, "sha256": digest,
        "parent": "", "marker": "", "marker_count": 0, "occurrence": 0,
        "content_indent": 0, "terminator": "", "base64_width": 0,
        "forbid_expression": True, "parents": [],
    }
    value.update(kwargs)
    return value


def synthetic(workflow, actor=b"print(1)\n", external=None):
    length, digest = registry.pin(actor)
    wrapper = b"verify " + str(length).encode() + b" " + digest.encode() + b"\n"
    if external is not None:
        count, digest = registry.pin(external)
        wrapper += b"external " + str(count).encode() + b" " + digest.encode() + b"\n"
    raw = (
        b"jobs:\n  observe:\n    env:\n      ACTOR: |2\n"
        + b"".join(b"        " + line for line in actor.splitlines(keepends=True))
        + b"    run: |\n"
        + b"".join(b"      " + line for line in wrapper.splitlines(keepends=True))
    )
    wrap_bytes, wrap_sha = registry.pin(wrapper)
    roles = [
        role("WORKFLOW", "ROOT", raw),
        role("ACTOR", "YAML_LITERAL", actor, parent="WORKFLOW", marker="      ACTOR: |2",
             marker_count=1, occurrence=1, content_indent=8),
        role("WRAPPER", "YAML_LITERAL", wrapper, parent="WORKFLOW", marker="    run: |",
             marker_count=1, occurrence=1, content_indent=6),
    ]
    sites = [
        {"type": "ROOT_ANCHOR", "parent": "WORKFLOW", "target": "WRAPPER",
         "root_sha256": registry.pin(raw)[1], "target_bytes": wrap_bytes, "target_sha256": wrap_sha,
         "marker": "    run: |", "occurrence": 1},
        {"type": "SITE", "parent": "WRAPPER", "target": "ACTOR", "kind": "PAIR",
         "prefix": "verify ", "suffix": "\n", "separator": " ", "count": 1},
    ]
    inputs = {"WORKFLOW": workflow}
    if external is not None:
        roles.append(role("EXTERNAL", "EXTERNAL", external))
        sites.append(
            {"type": "SITE", "parent": "WRAPPER", "target": "EXTERNAL", "kind": "PAIR",
             "prefix": "external ", "suffix": "\n", "separator": " ", "count": 1}
        )
        inputs["EXTERNAL"] = EXTERNAL
    return raw, {
        "schema": registry.PLAN_SCHEMA, "workflow": workflow, "roles": roles, "sites": sites, "inputs": inputs,
    }


def plan_entry(workflow, path, body):
    length, digest = registry.pin(body)
    return {"workflow": workflow, "plan": path, "bytes": length, "sha256": digest}


def approved(plans, *, workflows=None, repo=REPO):
    entries = [
        plan_entry(workflow, path, body) for workflow, path, body in plans
    ]
    raw = canonical({"schema": registry.REGISTRY_SCHEMA, "repository": repo, "plans": entries})
    pin = registry.pin(raw)
    expected = tuple(item["workflow"] for item in entries) if workflows is None else workflows
    return raw, registry.Approval(repo, *pin, expected), {path: body for _workflow, path, body in plans}


class NestedSourceRegistryTests(unittest.TestCase):
    def setUp(self):
        self.raw1, self.plan1 = synthetic(WF1)
        self.external = b"# exact synthetic external\n"
        self.raw2, self.plan2 = synthetic(WF2, b"print(2)\n", self.external)
        self.plans = [(WF1, P1, canonical(self.plan1)), (WF2, P2, canonical(self.plan2))]
        self.raw, self.approval, self.bodies = approved(self.plans)
        self.sources = {WF1: self.raw1, WF2: self.raw2, EXTERNAL: self.external}

    def check(self, changed, selected, source_paths, unregistered=0):
        result = registry.select(self.raw, self.approval, self.bodies, tuple(sorted(changed)))
        self.assertEqual((result.workflows, result.source_paths, result.unregistered_workflow_changes),
                         (selected, tuple(sorted(source_paths)), unregistered))
        source = {path: self.sources[path] for path in source_paths}
        receipt = registry.verify(self.raw, self.approval, self.bodies, tuple(sorted(changed)), source)
        self.assertEqual(receipt.validated_plans, len(selected))
        self.assertEqual(receipt.declared_plans, 2)
        self.assertEqual(receipt.unregistered_workflow_changes, unregistered)
        self.assertEqual(receipt.scope, "DECLARED_ONLY")
        self.assertEqual(receipt.authority, "EXTERNAL_PRECONDITION")
        self.assertEqual(receipt.status, "CONSISTENT_DECLARED_PLANS" if selected else "NOT_TRIGGERED_FOR_DECLARED_PLANS")
        return receipt

    def test_select_only_declared_changed_inputs(self):
        result = self.check((WF1,), (WF1,), (WF1,))
        self.assertEqual((result.source_roles, result.pin_sites), (3, 2))
        result = self.check((P2,), (WF2,), (WF2, EXTERNAL))
        self.assertEqual((result.source_roles, result.pin_sites), (4, 3))
        self.check((EXTERNAL,), (WF2,), (WF2, EXTERNAL))
        self.check((UNKNOWN, WF1), (WF1,), (WF1,), 1)

    def test_shared_changes_revalidate_all(self):
        for path in registry.SHARED_PATHS:
            result = self.check((path,), (WF1, WF2), (WF1, WF2, EXTERNAL))
            self.assertEqual((result.source_roles, result.pin_sites), (7, 5))

    def test_unrelated_and_unregistered_are_not_global_pass(self):
        self.check(("README.md",), (), ())
        self.check((UNKNOWN,), (), (), 1)
        self.check((), (), ())

    def test_current_body_and_exact_source_roster(self):
        for sources in ({}, {WF1: self.raw1, WF2: self.raw2}, {WF1: self.raw1 + b"\n"}):
            with self.assertRaises(gate.Refusal):
                registry.verify(self.raw, self.approval, self.bodies, (WF1,), sources)
        for sources in ({WF2: self.raw2}, {WF2: self.raw2, EXTERNAL: self.external + b"a"}):
            with self.assertRaises(gate.Refusal):
                registry.verify(self.raw, self.approval, self.bodies, (WF2,), sources)

    def test_stale_registry_and_plan_pins(self):
        with self.assertRaisesRegex(gate.Refusal, "REGISTRY_APPROVAL_PIN"):
            registry.select(self.raw, replace(self.approval, sha256="0" * 64), self.bodies, (WF1,))
        with self.assertRaisesRegex(gate.Refusal, "REGISTRY_PLAN_PIN"):
            registry.select(self.raw, self.approval, {**self.bodies, P1: self.bodies[P1] + b"\n"}, (WF1,))
        for wrong in ({P1: self.bodies[P1]}, {**self.bodies, "tools/extra.json": b"{}"}):
            with self.assertRaisesRegex(gate.Refusal, "REGISTRY_PLAN_ROSTER"):
                registry.select(self.raw, self.approval, wrong, (WF1,))

    def test_no_plan_removal_or_reordering(self):
        for plans, expected in (
            (self.plans[:1], (WF1, WF2)),
            (self.plans[::-1], (WF1, WF2)),
            ([self.plans[0], (WF2, P1, self.bodies[P2])], (WF1, WF2)),
        ):
            raw, approval, bodies = approved(plans, workflows=expected)
            with self.assertRaisesRegex(gate.Refusal, "REGISTRY_ENTRY_ROSTER"):
                registry.select(raw, approval, bodies, (WF1,))
        with self.assertRaisesRegex(gate.Refusal, "REGISTRY_APPROVAL"):
            registry.select(self.raw, replace(self.approval, workflows=(WF2, WF1)), self.bodies, (WF1,))

    def test_canonical_json_and_bounds(self):
        for body in (
            b"{}\n\n", b"{ }\n", b'{"a":1,"a":2}\n', b'{"a":NaN}\n', b'{"a":1.0}\n',
            b'{"a":"\\ud800"}\n', b'{"a":null}\n', b'{"a":' + b"[" * 13 + b"1" + b"]" * 13 + b"}\n",
            b'{"a":' + b"9" * 5000 + b"}\n", b"{}\r\n", b"\xff\n",
            b"x" * (registry.MAX_PLAN + 1),
        ):
            with self.subTest(extent=len(body)), self.assertRaises(gate.Refusal):
                registry.bounded_json(body, registry.MAX_PLAN)
        self.assertEqual(registry.bounded_json(b'{"a":["x",1,true]}\n', registry.MAX_PLAN), {"a": ["x", 1, True]})

    def test_no_unsafe_path_or_case_alias(self):
        for path in (
            "../x", "/x", "tools//x", "tools/.git/x", "tools/.GIT/x", "tools/NUL.txt",
            "tools/COM1", "tools/a.", "tools/a\\b", "tools/x y", "tools/x:stream", "tools/\x00x",
        ):
            with self.subTest(extent=len(path)), self.assertRaises(gate.Refusal):
                registry.safe_path(path)
        for changed in (
            (WF1, WF1), (WF2, WF1), (WF1.upper(), WF1), (WF1.upper(),),
        ):
            with self.assertRaises(gate.Refusal):
                registry.select(self.raw, self.approval, self.bodies, changed)

    def test_closed_plan_role_and_site_fields(self):
        invalid = []
        for field, value in (
            ("kind", "EXEC"), ("bytes", True), ("sha256", "0" * 63),
            ("marker", "bad\x00"), ("forbid_expression", 0), ("parents", ["ACTOR"]),
        ):
            plan = copy.deepcopy(self.plan1)
            plan["roles"][1][field] = value
            invalid.append(plan)
        plan = copy.deepcopy(self.plan1)
        plan["sites"][1]["type"] = "DYNAMIC_EVAL"
        invalid.append(plan)
        plan = copy.deepcopy(self.plan1)
        plan["roles"][1]["unknown"] = True
        invalid.append(plan)
        plan = copy.deepcopy(self.plan1)
        plan["inputs"]["WORKFLOW"] = P1
        invalid.append(plan)
        plan = copy.deepcopy(self.plan2)
        plan["inputs"]["EXTERNAL"] = P1
        invalid.append(plan)
        for plan in invalid:
            with self.assertRaises(gate.Refusal):
                registry.parse_plan(canonical(plan), plan["workflow"])

    def test_derived_pair_tuple_grammar_is_closed(self):
        parsed = registry.site(
            {"type": "PAIR_TUPLE", "parent": "WRAPPER", "targets": ["ACTOR", "EXTERNAL"],
             "prefix": "verify ", "suffix": "\n", "pair_separator": " ", "between": " | ", "count": 1}
        )
        self.assertEqual(type(parsed), gate.PairTuple)
        self.assertEqual(parsed.targets, ("ACTOR", "EXTERNAL"))
        with self.assertRaises(gate.Refusal):
            registry.site(
                {"type": "PAIR_TUPLE", "parent": "WRAPPER", "targets": ["A", "B", "C"],
                 "prefix": "verify ", "suffix": "\n", "pair_separator": " ", "between": " | ", "count": 1}
            )

    def test_repin_root_and_wrapper_does_not_hide_stale_actor_site(self):
        raw = self.raw1.replace(b"print(1)", b"print(2)")
        plan = json.loads(canonical(self.plan1))
        plan["roles"][0].update(bytes=registry.pin(raw)[0], sha256=registry.pin(raw)[1])
        selected_actor = b"print(2)\n"
        plan["roles"][1].update(bytes=registry.pin(selected_actor)[0], sha256=registry.pin(selected_actor)[1])
        plan["sites"][0]["root_sha256"] = registry.pin(raw)[1]
        registry_raw, approval, bodies = approved([(WF1, P1, canonical(plan))])
        with self.assertRaisesRegex(gate.Refusal, "SITE_PIN"):
            registry.verify(registry_raw, approval, bodies, (WF1,), {WF1: raw})


if __name__ == "__main__":
    unittest.main()
