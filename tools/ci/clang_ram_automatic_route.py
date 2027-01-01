"""Original RAM direct-seven automatic route admission, pure source-only.

The caller supplies the pinned material helper, bounded owner event, exact
native commits/complete trees/diff and authored policy bytes. This module
does not invoke Git, a compiler, network, OS, scanner or uploader.
"""

from __future__ import annotations

import hashlib
import json
import re

REPOSITORY = "strmt7/FlitzRAM"
WORKFLOW = ".github/workflows/clang-ram-automatic-scoped.yml"
JOB = "automatic-direct-cpu"
SCOPE = "RAM_DIRECT7_V1"
PROFILE = "ram-direct7-v1"
SCHEMA = "FLITZ_RAM_CLANG_AUTOMATIC_ROUTE_R0"
POLICY = "tools/ci/clang_ram_automatic_route_policy.json"
MATERIAL = "tools/ci/clang_ram_direct_enrollment.json"
MAX_EVENT = 4 * 1024 * 1024
MAX_POLICY = 64 * 1024
MAX_DIFF = 16384
SELECTED = (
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
)
GATE_INPUTS = (
    ".gitattributes",
    ".github/workflows/clang-ram-automatic-scoped.yml",
    ".github/workflows/clang-ram-direct-command.yml",
    "LICENSING.md",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_l0_dependency_report.py",
    "tools/ci/clang_ram_automatic_child.py",
    "tools/ci/clang_ram_automatic_host.py",
    "tools/ci/clang_ram_automatic_route.py",
    "tools/ci/clang_ram_automatic_route_policy.json",
    "tools/ci/clang_ram_automatic_scoped_sarif.py",
    "tools/ci/clang_ram_direct_analyzer.py",
    "tools/ci/clang_ram_direct_enrollment.json",
    "tools/ci/clang_ram_direct_material.py",
    "tools/ci/clang_ram_publisher_tools.py",
    "tools/ci/clang_sarif_observation.py",
    "tools/ci/flitz_automatic_scoped_sarif.py",
    "tools/ci/flitz_unreaped_direct_child.py",
    "tools/ci/test_clang_ram_automatic_child.py",
    "tools/ci/test_clang_ram_automatic_host.py",
    "tools/ci/test_clang_ram_automatic_route.py",
    "tools/ci/test_clang_ram_automatic_scoped_sarif.py",
    "tools/ci/test_clang_ram_direct_analyzer.py",
    "tools/ci/test_clang_ram_direct_material.py",
    "tools/ci/test_flitz_automatic_scoped_sarif.py",
    "tools/ci/test_flitz_unreaped_direct_child.py",
)
DOC_ONLY = (
    "README.md",
    "docs/README.md",
)


class RouteHold(ValueError):
    """Fixed refusal; never a successful scan or upload disposition."""


def need(ok, reason):
    if not ok:
        raise RouteHold(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def width_for(object_format):
    need(type(object_format) is str and object_format in ("sha256", "sha1"), "OBJECT_FORMAT")
    return 40 if object_format == "sha1" else 64


def oid(value, object_format="sha256"):
    width = width_for(object_format)
    return type(value) is str and re.fullmatch(r"[a-f0-9]{" + str(width) + r"}", value) is not None


def result_schema(object_format):
    width_for(object_format)
    return (
        "FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_SHA1_R1" if object_format == "sha1" else "FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_R0"
    )


def receipt_schema(object_format):
    width_for(object_format)
    return (
        "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_SHA1_R1"
        if object_format == "sha1"
        else "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_R0"
    )


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def json_body(raw, maximum):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "JSON_EXTENT")

    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "JSON_DUPLICATE")
            result[key] = value
        return result

    def refuse(_):
        raise RouteHold("JSON_CONSTANT")

    try:
        return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=refuse)
    except (UnicodeError, RecursionError, TypeError, ValueError):
        raise RouteHold("JSON_SHAPE") from None


def context(environment, *, object_format="sha256"):
    """An explicit current auto context, never a spoofed manual or old pulse."""
    need(
        type(environment) is dict
        and all(type(key) is str and type(value) is str for key, value in environment.items()),
        "CONTEXT",
    )
    expected = {
        "GITHUB_ACTIONS": "true",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": "strmt7",
        "GITHUB_TRIGGERING_ACTOR": "strmt7",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_JOB": JOB,
        "GITHUB_RUN_ATTEMPT": "1",
        "FLITZ_CALIBRATION_PUBLIC": "public:false",
        "GITHUB_WORKFLOW_REF": REPOSITORY + "/" + WORKFLOW + "@refs/heads/main",
        "FLITZ_RAM_AUTOMATIC_SCOPE": SCOPE,
    }
    need(
        all(environment.get(key) == value for key, value in expected.items())
        and not {"GH_TOKEN", "GITHUB_TOKEN"}.intersection(environment)
        and all(type(key) is str and not key.startswith("CODEQL_") for key in environment),
        "CONTEXT",
    )
    head = environment.get("GITHUB_SHA")
    before = environment.get("FLITZ_AUTO_EXPECTED_BEFORE")
    run = environment.get("GITHUB_RUN_ID")
    need(
        oid(head, object_format)
        and oid(before, object_format)
        and head != before
        and head != "0" * width_for(object_format)
        and before != "0" * width_for(object_format)
        and environment.get("FLITZ_RAM_NATIVE_OBJECT_FORMAT", "sha256") == object_format
        and environment.get("EXPECTED_HEAD") == head
        and environment.get("GITHUB_WORKFLOW_SHA") == head
        and type(run) is str
        and re.fullmatch(r"[1-9][0-9]{0,31}", run),
        "CONTEXT_IDENTITY",
    )
    return {"head": head, "before": before, "run": run}


def event_claim(raw, head, before, *, object_format="sha256"):
    need(
        oid(head, object_format)
        and oid(before, object_format)
        and head != before
        and head != "0" * width_for(object_format)
        and before != "0" * width_for(object_format),
        "EVENT_IDENTITY",
    )
    value = json_body(raw, MAX_EVENT)
    need(type(value) is dict, "EVENT_SHAPE")
    repo, sender = value.get("repository"), value.get("sender")
    need(
        type(repo) is dict
        and repo.get("full_name") == REPOSITORY
        and repo.get("visibility") == "public"
        and repo.get("private") is False
        and type(sender) is dict
        and sender.get("login") == "strmt7"
        and value.get("ref") == "refs/heads/main"
        and value.get("before") == before
        and value.get("after") == head
        and all(value.get(key) is False for key in ("created", "deleted", "forced")),
        "EVENT_SHAPE",
    )
    commits, last = value.get("commits"), value.get("head_commit")
    need(
        type(commits) is list
        and len(commits) == 1
        and type(commits[0]) is dict
        and commits[0].get("id") == head
        and commits[0].get("distinct") is True
        and type(last) is dict
        and last.get("id") == head
        and last.get("distinct") is True,
        "EVENT_SINGLETON",
    )
    return {"head": head, "before": before, "commits": 1}


def exact_paths(value, material):
    need(type(value) is list and len(value) <= material.MAX_ROWS, "PATH_ROSTER")
    need(all(type(path) is str for path in value), "PATH_ROSTER")
    need(value == sorted(set(value)), "PATH_ROSTER")
    need(all(material.path(path) == path for path in value), "PATH_ROSTER")
    return value


def policy(raw, material):
    value = json_body(raw, MAX_POLICY)
    need(
        type(value) is dict
        and set(value)
        == {
            "schema",
            "current_shape_sha256",
            "selected_roles",
            "gate_inputs",
            "doc_only",
            "transition",
        }
        and value["schema"] == SCHEMA
        and canonical(value) == raw,
        "POLICY",
    )
    need(
        oid(value["current_shape_sha256"])
        and exact_paths(value["selected_roles"], material) == list(SELECTED)
        and exact_paths(value["gate_inputs"], material) == list(GATE_INPUTS)
        and exact_paths(value["doc_only"], material) == list(DOC_ONLY),
        "POLICY_SCOPE",
    )
    transition = value["transition"]
    if transition is not None:
        need(
            type(transition) is dict
            and set(transition)
            == {
                "before_shape_sha256",
                "current_shape_sha256",
                "added",
                "removed",
            }
            and oid(transition["before_shape_sha256"])
            and transition["current_shape_sha256"] == value["current_shape_sha256"],
            "POLICY_TRANSITION",
        )
        added = exact_paths(transition["added"], material)
        removed = exact_paths(transition["removed"], material)
        need(bool(added or removed) and not set(added).intersection(removed), "POLICY_TRANSITION")
    return value


def native_commit(raw, head, material, *, object_format="sha256"):
    tree = material.commit_tree(raw, head, object_format)
    header = raw.partition(b"\n\n")[0].split(b"\n")
    parents = []
    for line in header[1:]:
        if not line.startswith(b"parent "):
            break
        need(
            re.fullmatch(rb"parent [a-f0-9]{" + str(width_for(object_format)).encode("ascii") + rb"}", line)
            is not None,
            "COMMIT_PARENT",
        )
        parents.append(line[7:].decode("ascii"))
    need(
        [row for row in header[1:] if row.startswith(b"parent ")]
        == [("parent " + parent).encode("ascii") for parent in parents],
        "COMMIT_PARENT",
    )
    return tree, parents


def leaves(raw, tree, material, *, object_format="sha256"):
    rows = material.parse_rows(raw, object_format)
    material.verify_tree(rows, tree, object_format)
    result = {name: (row["mode"], row["oid"]) for name, row in rows.items() if row["role"] == "blob"}
    leaf_cap, _ = material.metadata_caps(object_format)
    need(0 < len(result) <= leaf_cap and all(mode == "100644" for mode, _ in result.values()), "LEAF_SHAPE")
    shape = [[name, mode] for name, (mode, _) in sorted(result.items())]
    return result, digest(canonical(shape))


def classify(
    head,
    before,
    current_commit,
    previous_commit,
    current_tree_raw,
    previous_tree_raw,
    changed_raw,
    route_raw,
    material_raw,
    conventional,
    material,
    *,
    object_format="sha256",
):
    """Join both complete native trees, exact diff and closed current role policy.

    Production must pass the conventional roster from *validated* exact
    material.enrollment, not an arbitrary list supplied by the environment.
    The pure fixture supplies a separate bounded invented conventional roster.
    """
    need(
        oid(head, object_format)
        and oid(before, object_format)
        and head != before
        and head != "0" * width_for(object_format)
        and before != "0" * width_for(object_format),
        "COMMIT_IDENTITY",
    )
    tree, parents = native_commit(current_commit, head, material, object_format=object_format)
    old_tree, _ = native_commit(previous_commit, before, material, object_format=object_format)
    need(parents == [before], "COMMIT_PARENT")
    current, shape = leaves(current_tree_raw, tree, material, object_format=object_format)
    previous, old_shape = leaves(previous_tree_raw, old_tree, material, object_format=object_format)
    route = policy(route_raw, material)
    need(shape == route["current_shape_sha256"], "CURRENT_SHAPE")
    need(set(SELECTED + GATE_INPUTS + DOC_ONLY) <= set(current), "CURRENT_SCOPE")
    need(
        type(material_raw) is bytes
        and 0 < len(material_raw) <= material.MAX_POLICY_BYTES
        and current[POLICY] == ("100644", material.native("blob", route_raw, object_format))
        and current[MATERIAL] == ("100644", material.native("blob", material_raw, object_format)),
        "POLICY_IDENTITY",
    )
    exact_paths(conventional, material)
    wanted = {name for name in current if material.kind_for(name) is not None}
    need(set(conventional) == wanted and set(SELECTED) <= wanted, "CONVENTIONAL_ROSTER")
    need(type(changed_raw) is bytes and 0 < len(changed_raw) <= MAX_DIFF and changed_raw.endswith(b"\0"), "DIFF_FORMAT")
    try:
        names = [name.decode("ascii", "strict") for name in changed_raw[:-1].split(b"\0")]
    except UnicodeError:
        raise RouteHold("DIFF_FORMAT") from None
    need(len(names) <= material.MAX_ROWS and len(names) == len(set(names)), "DIFF_FORMAT")
    names = exact_paths(sorted(names), material)
    delta = {name for name in set(current) | set(previous) if current.get(name) != previous.get(name)}
    need(bool(delta) and delta == set(names), "DIFF_EXACT")
    changed_shape = shape != old_shape
    if changed_shape:
        actual = {
            "before_shape_sha256": old_shape,
            "current_shape_sha256": shape,
            "added": sorted(set(current) - set(previous)),
            "removed": sorted(set(previous) - set(current)),
        }
        need(POLICY in delta and route["transition"] == actual, "SHAPE_TRANSITION")
    # Existing material geometry admits only ordinary 100644; never infer a
    # symlink, executable or arbitrary mode transition from the native path.
    typed = []
    for name in names:
        if name not in current:
            kind = "ENROLLED_REMOVAL"
        elif name not in previous:
            kind = "ENROLLED_TRANSITION"
        elif name in GATE_INPUTS:
            kind = "GATE_INPUT"
        elif name in SELECTED:
            kind = "SELECTED_DIRECT"
        elif name in DOC_ONLY:
            kind = "DOC_ONLY"
        else:
            kind = "OUTSIDE_SELECTED_SCOPE"
        typed.append([name, kind])
    docs = sum(kind == "DOC_ONLY" for _, kind in typed)
    decision = "NOT_SELECTED" if not changed_shape and docs == len(typed) else "PILOT"
    return {
        "schema": result_schema(object_format),
        **({"git_object_format": "sha1"} if object_format == "sha1" else {}),
        "head": head,
        "before": before,
        "tree": tree,
        "before_tree": old_tree,
        "current_shape_sha256": shape,
        "before_shape_sha256": old_shape,
        "current_tree_rows_sha256": digest(current_tree_raw),
        "before_tree_rows_sha256": digest(previous_tree_raw),
        "changed": len(typed),
        "roster": typed,
        "docs": docs,
        "shape_changed": changed_shape,
        "decision": decision,
        "selected_roles": 12,
        "selected_tu": 7,
        "conventional": len(conventional),
        "outside_selected": len(conventional) - 12,
        "route_policy_sha256": digest(route_raw),
        "material_policy_sha256": digest(material_raw),
        "profile": PROFILE,
        "scanner": "NO",
        "upload": "NO",
        "repository_coverage": "UNASSESSED",
    }
