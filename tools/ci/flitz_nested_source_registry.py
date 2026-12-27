"""Pure exact registry of independently reviewed nested-source plans.

No filesystem, Git, YAML runner, source authority or process invocation. An
outer current-source receipt must supply the approved registry and exact
tracked bodies. Unregistered workflows remain explicitly unassessed.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

import flitz_nested_source_consistency as gate

REGISTRY_SCHEMA = "FLITZ_NESTED_SOURCE_REGISTRY_R1"
PLAN_SCHEMA = "FLITZ_NESTED_SOURCE_PLAN_R1"
REGISTRY_PATH = "tools/ci/nested_source_plans/registry.json"
PLAN_PATH = re.compile(r"tools/ci/nested_source_plans/[a-z][a-z0-9_]{0,63}\.json")
WORKFLOW_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9._-]{1,128}\.ya?ml")
COMPONENT = re.compile(r"[A-Za-z0-9._+-]{1,128}")
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", re.IGNORECASE)
REPOSITORIES = frozenset(("strmt7/FlitzZip", "strmt7/FlitzFS", "strmt7/FlitzRAM"))
SHARED_PATHS = frozenset(
    (
        REGISTRY_PATH,
        "tools/ci/flitz_nested_source_consistency.py",
        "tools/ci/test_flitz_nested_source_consistency.py",
        "tools/ci/flitz_nested_source_registry.py",
        "tools/ci/test_flitz_nested_source_registry.py",
    )
)
MAX_REGISTRY = 64 * 1024
MAX_PLAN = 256 * 1024
MAX_METADATA = 2 * 1024 * 1024
MAX_PLANS = 32
MAX_CHANGES = 4096
MAX_NODES = 32768
MAX_DEPTH = 12


@dataclass(frozen=True)
class Approval:
    """Independent current-source policy pin, not a title or security grant."""

    repository: str
    extent: int
    sha256: str
    workflows: tuple[str, ...]


@dataclass(frozen=True)
class Entry:
    workflow: str
    plan: str
    extent: int
    sha256: str


@dataclass(frozen=True)
class Plan:
    workflow: str
    roles: tuple[gate.Role, ...]
    sites: tuple[gate.Site | gate.PairTuple | gate.RootAnchor, ...]
    inputs: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Selection:
    workflows: tuple[str, ...]
    source_paths: tuple[str, ...]
    unregistered_workflow_changes: int


@dataclass(frozen=True)
class Receipt:
    status: str
    declared_plans: int
    validated_plans: int
    unregistered_workflow_changes: int
    source_roles: int
    pin_sites: int
    scope: str = "DECLARED_ONLY"
    authority: str = "EXTERNAL_PRECONDITION"


def need(ok: bool, code: str) -> None:
    gate.need(ok, code)


def pin(raw: bytes) -> tuple[int, str]:
    return len(raw), hashlib.sha256(raw).hexdigest()


def exact_fields(value: object, fields: tuple[str, ...]) -> dict:
    need(type(value) is dict and value.keys() == set(fields), "REGISTRY_FIELDS")
    return value


def bounded_json(raw: bytes, limit: int) -> dict:
    need(type(raw) is bytes and 0 < len(raw) <= limit and raw.endswith(b"\n"), "REGISTRY_EXTENT")
    need(raw.isascii() and b"\r" not in raw and b"\0" not in raw, "REGISTRY_ASCII")
    depth = 0
    quoted = False
    escaped = False
    for value in raw:
        if quoted:
            if escaped:
                escaped = False
            elif value == 92:
                escaped = True
            elif value == 34:
                quoted = False
        elif value == 34:
            quoted = True
        elif value in (91, 123):
            depth += 1
            need(depth <= MAX_DEPTH, "REGISTRY_DEPTH")
        elif value in (93, 125):
            depth -= 1
            need(depth >= 0, "REGISTRY_DEPTH")
    need(depth == 0 and not quoted and not escaped, "REGISTRY_DEPTH")

    def pairs(rows):
        need(len(rows) <= gate.MAX_SITES, "REGISTRY_NODE_CAP")
        value = {}
        for key, item in rows:
            need(key.isascii() and all(32 <= ord(char) <= 126 for char in key), "REGISTRY_ASCII")
            need(key not in value, "REGISTRY_DUPLICATE_KEY")
            value[key] = item
        return value

    def reject_constant(_value):
        raise gate.Refusal("REGISTRY_CONSTANT")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)
        canonical = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except gate.Refusal:
        raise
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise gate.Refusal("REGISTRY_JSON") from None
    need(type(value) is dict and canonical.encode("ascii") + b"\n" == raw, "REGISTRY_CANONICAL")
    pending = [value]
    nodes = 0
    while pending:
        item = pending.pop()
        nodes += 1
        need(nodes <= MAX_NODES, "REGISTRY_NODE_CAP")
        if type(item) is dict:
            need(len(item) <= gate.MAX_SITES, "REGISTRY_NODE_CAP")
            pending.extend(item.values())
        elif type(item) is list:
            need(len(item) <= gate.MAX_SITES, "REGISTRY_NODE_CAP")
            pending.extend(item)
        else:
            need(type(item) in (str, int, bool), "REGISTRY_SCALAR")
            if type(item) is str:
                need(
                    item.isascii() and all(char in "\n\t" or 32 <= ord(char) <= 126 for char in item),
                    "REGISTRY_ASCII",
                )
    return value


def safe_path(value: object) -> str:
    need(
        type(value) is str
        and value.isascii()
        and 0 < len(value) <= 512
        and all(
            part not in ("", ".", "..")
            and part.casefold() != ".git"
            and not part.endswith(".")
            and COMPONENT.fullmatch(part)
            and DEVICE.fullmatch(part.split(".", 1)[0]) is None
            for part in value.split("/")
        ),
        "REGISTRY_PATH",
    )
    return value


def case_unique(paths: tuple[str, ...]) -> bool:
    return len({path.casefold() for path in paths}) == len(paths)


def workflow_path(value: object) -> str:
    path = safe_path(value)
    need(WORKFLOW_PATH.fullmatch(path) is not None, "REGISTRY_WORKFLOW")
    return path


def declared_plan_path(value: object) -> str:
    path = safe_path(value)
    need(path != REGISTRY_PATH and PLAN_PATH.fullmatch(path) is not None, "REGISTRY_PLAN_PATH")
    return path


def sha(value: object) -> str:
    need(type(value) is str and gate.SHA.fullmatch(value) is not None, "REGISTRY_DIGEST")
    return value


def extent(value: object, cap: int) -> int:
    need(type(value) is int and 0 < value <= cap, "REGISTRY_EXTENT")
    return value


def atom(value: object, cap: int = 512) -> bytes:
    need(
        type(value) is str
        and value.isascii()
        and len(value) <= cap
        and all(char in "\n\t" or 32 <= ord(char) <= 126 for char in value),
        "REGISTRY_LITERAL",
    )
    return value.encode("ascii")


def names(value: object, cap: int) -> tuple[str, ...]:
    need(type(value) is list and len(value) <= cap, "REGISTRY_ROLE_NAMES")
    for item in value:
        gate.name(item)
    return tuple(value)


def integer(value: object, cap: int) -> int:
    need(type(value) is int and 0 <= value <= cap, "REGISTRY_INTEGER")
    return value


def kind(cls, value):
    need(type(value) is str, "REGISTRY_KIND")
    try:
        return cls(value)
    except ValueError:
        raise gate.Refusal("REGISTRY_KIND") from None


def role(value: object) -> gate.Role:
    row = exact_fields(
        value,
        (
            "name", "kind", "bytes", "sha256", "parent", "marker", "marker_count",
            "occurrence", "content_indent", "terminator", "base64_width", "forbid_expression", "parents",
        ),
    )
    gate.name(row["name"])
    need(type(row["parent"]) is str and type(row["forbid_expression"]) is bool, "REGISTRY_ROLE_FIELDS")
    result = gate.Role(
        row["name"], kind(gate.Kind, row["kind"]), extent(row["bytes"], gate.MAX_ROLE), sha(row["sha256"]),
        parent=row["parent"], marker=atom(row["marker"]), marker_count=integer(row["marker_count"], gate.MAX_MARKERS),
        occurrence=integer(row["occurrence"], gate.MAX_MARKERS), content_indent=integer(row["content_indent"], 64),
        terminator=atom(row["terminator"]), base64_width=integer(row["base64_width"], 4096),
        forbid_expression=row["forbid_expression"], parents=names(row["parents"], 8),
    )
    gate.check_role(result)
    return result


def site(value: object) -> gate.Site | gate.PairTuple | gate.RootAnchor:
    need(type(value) is dict and type(value.get("type")) is str, "REGISTRY_SITE_TYPE")
    mode = value["type"]
    if mode == "SITE":
        row = exact_fields(value, ("type", "parent", "target", "kind", "prefix", "suffix", "separator", "count"))
        gate.name(row["parent"])
        gate.name(row["target"])
        return gate.Site(
            row["parent"], row["target"], kind(gate.SiteKind, row["kind"]), atom(row["prefix"]),
            atom(row["suffix"], 256), atom(row["separator"], 32), integer(row["count"], gate.MAX_MARKERS),
        )
    if mode == "PAIR_TUPLE":
        row = exact_fields(
            value, ("type", "parent", "targets", "prefix", "suffix", "pair_separator", "between", "count")
        )
        gate.name(row["parent"])
        return gate.PairTuple(
            row["parent"], names(row["targets"], 2), atom(row["prefix"]), atom(row["suffix"], 256),
            atom(row["pair_separator"], 32), atom(row["between"], 32), integer(row["count"], gate.MAX_MARKERS),
        )
    if mode == "ROOT_ANCHOR":
        row = exact_fields(
            value, ("type", "parent", "target", "root_sha256", "target_bytes", "target_sha256", "marker", "occurrence")
        )
        gate.name(row["parent"])
        gate.name(row["target"])
        return gate.RootAnchor(
            row["parent"], row["target"], sha(row["root_sha256"]), extent(row["target_bytes"], gate.MAX_ROLE),
            sha(row["target_sha256"]), atom(row["marker"]), integer(row["occurrence"], gate.MAX_MARKERS),
        )
    raise gate.Refusal("REGISTRY_SITE_TYPE")


def parse_plan(raw: bytes, expected_workflow: str) -> Plan:
    value = exact_fields(bounded_json(raw, MAX_PLAN), ("schema", "workflow", "roles", "sites", "inputs"))
    path = workflow_path(value["workflow"])
    need(value["schema"] == PLAN_SCHEMA and path == expected_workflow, "REGISTRY_PLAN_SCHEMA")
    need(type(value["roles"]) is list and 1 < len(value["roles"]) <= gate.MAX_ROLES, "REGISTRY_ROLES")
    need(type(value["sites"]) is list and 1 <= len(value["sites"]) <= gate.MAX_SITES, "REGISTRY_SITES")
    roles = tuple(role(item) for item in value["roles"])
    sites = tuple(site(item) for item in value["sites"])
    roots = tuple(item.name for item in roles if item.kind is gate.Kind.ROOT)
    external = {item.name for item in roles if item.kind is gate.Kind.EXTERNAL}
    need(
        roots == ("WORKFLOW",)
        and len({item.name for item in roles}) == len(roles)
        and type(value["inputs"]) is dict
        and value["inputs"].keys() == external | {"WORKFLOW"},
        "REGISTRY_INPUT_ROSTER",
    )
    inputs = tuple((name, safe_path(value["inputs"][name])) for name in sorted(value["inputs"]))
    need(
        dict(inputs)["WORKFLOW"] == path
        and case_unique(tuple(dict(inputs).values()))
        and all(value != REGISTRY_PATH and PLAN_PATH.fullmatch(value) is None for _name, value in inputs),
        "REGISTRY_INPUT_ROSTER",
    )
    return Plan(path, roles, sites, inputs)


def parse_registry(raw: bytes, approval: Approval) -> tuple[Entry, ...]:
    need(
        type(approval) is Approval
        and type(approval.repository) is str
        and approval.repository in REPOSITORIES
        and type(approval.workflows) is tuple
        and 1 <= len(approval.workflows) <= MAX_PLANS,
        "REGISTRY_APPROVAL",
    )
    need(
        type(raw) is bytes and len(raw) == extent(approval.extent, MAX_REGISTRY)
        and pin(raw) == (approval.extent, sha(approval.sha256)),
        "REGISTRY_APPROVAL_PIN",
    )
    expected = tuple(workflow_path(item) for item in approval.workflows)
    need(expected == tuple(sorted(set(expected))) and case_unique(expected), "REGISTRY_APPROVAL")
    value = exact_fields(bounded_json(raw, MAX_REGISTRY), ("schema", "repository", "plans"))
    need(
        value["schema"] == REGISTRY_SCHEMA
        and value["repository"] == approval.repository
        and type(value["plans"]) is list
        and 1 <= len(value["plans"]) <= MAX_PLANS,
        "REGISTRY_SCHEMA",
    )
    entries = []
    for item in value["plans"]:
        row = exact_fields(item, ("workflow", "plan", "bytes", "sha256"))
        entries.append(
            Entry(workflow_path(row["workflow"]), declared_plan_path(row["plan"]),
                  extent(row["bytes"], MAX_PLAN), sha(row["sha256"]))
        )
    need(
        tuple(item.workflow for item in entries) == expected
        and len({item.plan for item in entries}) == len(entries)
        and sum(item.extent for item in entries) <= MAX_METADATA,
        "REGISTRY_ENTRY_ROSTER",
    )
    return tuple(entries)


def prepare(
    registry: bytes, approval: Approval, plan_bodies: dict[str, bytes], changed: tuple[str, ...]
) -> tuple[tuple[Plan, ...], Selection]:
    entries = parse_registry(registry, approval)
    need(type(plan_bodies) is dict and plan_bodies.keys() == {item.plan for item in entries}, "REGISTRY_PLAN_ROSTER")
    need(type(changed) is tuple and len(changed) <= MAX_CHANGES, "REGISTRY_CHANGED_ROSTER")
    paths = tuple(safe_path(path) for path in changed)
    need(paths == tuple(sorted(set(paths))) and case_unique(paths), "REGISTRY_CHANGED_ROSTER")
    plans = []
    selected = []
    needed = set()
    changed_set = set(paths)
    all_selected = bool(changed_set & SHARED_PATHS)
    for entry in entries:
        raw = plan_bodies[entry.plan]
        need(type(raw) is bytes and len(raw) == entry.extent and pin(raw) == (entry.extent, entry.sha256), "REGISTRY_PLAN_PIN")
        plan = parse_plan(raw, entry.workflow)
        plans.append(plan)
        declared_inputs = set(dict(plan.inputs).values())
        if all_selected or entry.plan in changed_set or bool(declared_inputs & changed_set):
            selected.append(plan.workflow)
            needed.update(declared_inputs)
    all_inputs = tuple(sorted({path for plan in plans for path in dict(plan.inputs).values()}))
    need(case_unique(all_inputs), "REGISTRY_INPUT_ROSTER")
    all_paths = tuple(sorted(set(all_inputs) | changed_set | SHARED_PATHS | {entry.plan for entry in entries}))
    need(case_unique(all_paths), "REGISTRY_PATH_ALIAS")
    unregistered = sum(
        1 for path in paths if WORKFLOW_PATH.fullmatch(path) and path not in approval.workflows
    )
    return tuple(plans), Selection(tuple(selected), tuple(sorted(needed)), unregistered)


def select(
    registry: bytes, approval: Approval, plan_bodies: dict[str, bytes], changed: tuple[str, ...]
) -> Selection:
    """Information for a trusted outer current-source collector; no file reads."""
    return prepare(registry, approval, plan_bodies, changed)[1]


def verify(
    registry: bytes, approval: Approval, plan_bodies: dict[str, bytes],
    changed: tuple[str, ...], source_bodies: dict[str, bytes],
) -> Receipt:
    """Recompute selection and verify exact declared source bodies only."""
    plans, selection = prepare(registry, approval, plan_bodies, changed)
    need(
        type(source_bodies) is dict and source_bodies.keys() == set(selection.source_paths),
        "REGISTRY_SOURCE_ROSTER",
    )
    total = 0
    for value in source_bodies.values():
        need(type(value) is bytes and 0 < len(value) <= gate.MAX_ROLE, "REGISTRY_SOURCE_EXTENT")
        total += len(value)
        need(total <= gate.MAX_TOTAL, "REGISTRY_SOURCE_EXTENT")
    roles = sites = validated = 0
    for plan in plans:
        if plan.workflow in selection.workflows:
            result = gate.verify(plan.roles, plan.sites, {name: source_bodies[path] for name, path in plan.inputs})
            need(result.status == "CONSISTENT_DECLARED_SOURCE_PLAN", "REGISTRY_PLAN_HOLD")
            roles += result.roles
            sites += result.sites
            validated += 1
    need(validated == len(selection.workflows), "REGISTRY_VALIDATED_ROSTER")
    return Receipt(
        "CONSISTENT_DECLARED_PLANS" if validated else "NOT_TRIGGERED_FOR_DECLARED_PLANS",
        len(plans), validated, selection.unregistered_workflow_changes, roles, sites,
    )
