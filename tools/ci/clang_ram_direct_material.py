"""Original FlitzRAM direct-command material admission, pure and source-only.

No compiler, CMake, process, filesystem or network action happens here.
A caller must establish the exact current public owner event and immutable
checkout, supply the native SHA-256 Git commit/tree/blob bytes, and retain
the same material identities across any subsequent qualified child.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

SCHEMA = "FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R2"
MANIFEST = "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2"
MANIFEST_SHA1 = "FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3"
BASIS = ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
MAX_TREE_BYTES = 512 * 1024
MAX_COMMIT_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 2 * 1024 * 1024
# All conventional immutable source bodies are charged to the fixed aggregate.
MAX_SOURCE_TOTAL = 6 * 1024 * 1024
# Native text row: mode/role prefix 12, OID64, tab1, path <=512, NUL1.
# 832 * (12 + 64 + 1 + 512 + 1) = 490880 < MAX_TREE_BYTES (512 KiB).
# Historical SHA256 caps and the bounded smaller path/diff lists stay unchanged.
MAX_ROWS = 768
MAX_NATIVE_ROWS = 832
# Current SHA1-only structural headroom: 896*(12+40+1+512+1)=507136.
# This fits the unchanged 512-KiB wire ceiling with 17152 bytes of margin.
MAX_ROWS_SHA1 = 832
MAX_NATIVE_ROWS_SHA1 = 896
MAX_POLICY_BYTES = 64 * 1024
# Canonical retained role/profile objects fit the admitted 64-KiB policy.
# At most 192 extra identity bytes for each of MAX_ROWS (768) source rows,
# 128 repeated basis bytes for each of seven direct roles and 4096 outer bytes:
# 65536 + 768*192 + 7*128 + 4096 = 217984 < 256 KiB.
# Conservative SHA1 bound: 65536 + 832*192 + 7*128 + 4096 = 230272.
# Neither structural count changes the exact 337 conventional source roles.
# The native row hard cap and exact enrolled census are separate predicates.
MAX_MATERIAL_RECEIPT_BYTES = 256 * 1024
MAX_PATH = 512
ITEM = re.compile(rb"(040000 tree|100644 blob) ([0-9a-f]{64})\t([^\x00]+)")
HEX = re.compile(r"[0-9a-f]{64}")
SEGMENT = re.compile(r"[A-Za-z0-9._+@=,-]{1,120}")
CPP = frozenset((".c", ".cc", ".cpp", ".cxx", ".c++"))
HEADER = frozenset((".h", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl", ".inc", ".ixx"))
SHADER = frozenset((".hlsl", ".hlsli"))


class MaterialHold(ValueError):
    """Fixed internal predicate; callers publish only normalized labels."""


def need(ok, reason):
    if not ok:
        raise MaterialHold(reason)


def format_width(object_format):
    need(type(object_format) is str and object_format in ("sha256", "sha1"), "native-object-format")
    return 40 if object_format == "sha1" else 64


def metadata_caps(object_format):
    """Return the leaf and recursive native row caps for an explicit object format."""
    if format_width(object_format) == 64:
        return MAX_ROWS, MAX_NATIVE_ROWS
    return MAX_ROWS_SHA1, MAX_NATIVE_ROWS_SHA1


def native_key(object_format):
    format_width(object_format)
    return "git_sha1" if object_format == "sha1" else "git_sha256"


def manifest_schema(object_format):
    format_width(object_format)
    return MANIFEST_SHA1 if object_format == "sha1" else MANIFEST


def is_oid(value, object_format="sha256"):
    width = format_width(object_format)
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(width) + r"}", value) is not None


def path(value):
    need(isinstance(value, str) and 0 < len(value) <= MAX_PATH and value.isascii(), "path-extent")
    parts = value.split("/")
    need(all(p not in (".", "..") and SEGMENT.fullmatch(p) for p in parts), "canonical-relative-path")
    need(PurePosixPath(value).as_posix() == value, "canonical-path")
    return value


def kind_for(name):
    suffix = PurePosixPath(path(name)).suffix.lower()
    if suffix in CPP:
        return "CXX_TU" if suffix != ".c" else "C_TU"
    if suffix in HEADER:
        return "CXX_HEADER"
    if suffix in SHADER:
        return "HLSL"
    return None


def native(kind, raw, object_format="sha256"):
    need(kind in ("commit", "tree", "blob") and type(raw) is bytes, "native-role")
    width = format_width(object_format)
    framed = kind.encode("ascii") + b" " + str(len(raw)).encode("ascii") + b"\x00" + raw
    # Native Git identifier only; independent raw SHA256 remains the integrity pin.
    return (hashlib.sha1(framed, usedforsecurity=False) if width == 40 else hashlib.sha256(framed)).hexdigest()


def identity(kind, raw, object_format="sha256"):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        native_key(object_format): native(kind, raw, object_format),
    }


def duplicate_free(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, "duplicate-json-key")
        out[key] = value
    return out


def refuse_constant(_):
    raise MaterialHold("nonfinite-json")


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def enrollment(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_POLICY_BYTES, "policy-extent")
    try:
        table = json.loads(
            raw.decode("utf-8", "strict"), object_pairs_hook=duplicate_free, parse_constant=refuse_constant
        )
    except (UnicodeError, ValueError, TypeError) as error:
        raise MaterialHold("policy-json") from error
    need(
        type(table) is dict
        and set(table)
        == {"schema", "git_object_format", "basis", "reference", "conventional", "direct_roles", "scope"},
        "policy-shape",
    )
    need(
        table["schema"] == SCHEMA
        and table["git_object_format"] == "sha256"
        and type(table["basis"]) is list
        and tuple(table["basis"]) == BASIS,
        "fixed-profile",
    )
    ref = table["reference"]
    need(
        type(ref) is dict
        and set(ref) == {"head", "tree", "existing_cpu_run", "existing_cpu_job", "existing_cpu_head"}
        and all(is_oid(ref[k]) for k in ("head", "tree", "existing_cpu_head"))
        and all(type(ref[k]) is int and ref[k] > 0 for k in ("existing_cpu_run", "existing_cpu_job")),
        "reference-shape",
    )
    need(type(table["scope"]) is str and 0 < len(table["scope"]) <= 512, "scope-shape")
    rows = table["conventional"]
    need(type(rows) is list and len(rows) == 337, "conventional-role-count")
    by_path = {}
    previous = ""
    for row in rows:
        need(type(row) is dict and set(row) == {"path", "mode", "kind", "disposition"}, "enrollment-row-shape")
        name = path(row["path"])
        need(name > previous and name not in by_path, "enrolled-order-unique")
        previous = name
        need(
            row["mode"] == "100644"
            and row["kind"] == kind_for(name)
            and row["kind"] is not None
            and row["disposition"] in ("SELECTED_DIRECT", "UNASSESSED"),
            "enrolled-kind",
        )
        by_path[name] = row
    need(
        sum(row["kind"] == "CXX_TU" for row in rows) == 155
        and sum(row["kind"] == "CXX_HEADER" for row in rows) == 178
        and sum(row["kind"] == "HLSL" for row in rows) == 4,
        "enrolled-kind-census",
    )
    selected = {name for name, row in by_path.items() if row["disposition"] == "SELECTED_DIRECT"}
    need(len(selected) == 12 and len(rows) - len(selected) == 325, "selected-material-count")
    direct = table["direct_roles"]
    need(type(direct) is list and len(direct) == 7, "direct-role-count")
    seen = set()
    union = set()
    prior = ""
    for row in direct:
        need(
            type(row) is dict
            and set(row) == {"source", "local_dependencies"}
            and type(row["local_dependencies"]) is list,
            "direct-row-shape",
        )
        src = path(row["source"])
        dep = [path(name) for name in row["local_dependencies"]]
        need(
            src > prior
            and src in selected
            and by_path[src]["kind"] == "CXX_TU"
            and src not in seen
            and 2 <= len(dep) <= 8
            and dep[0] == src
            and len(set(dep)) == len(dep)
            and set(dep) <= selected
            and all(by_path[name]["kind"] == "CXX_HEADER" for name in dep[1:]),
            "direct-role-closure",
        )
        prior = src
        seen.add(src)
        union.update(dep)
    need(
        union == selected and seen == {name for name in selected if by_path[name]["kind"] == "CXX_TU"},
        "whole-selected-closure",
    )
    return table


def commit_tree(raw, expected_head, object_format="sha256"):
    need(
        type(raw) is bytes
        and 0 < len(raw) <= MAX_COMMIT_BYTES
        and is_oid(expected_head, object_format)
        and native("commit", raw, object_format) == expected_head,
        "exact-native-commit",
    )
    need(b"\x00" not in raw and raw.startswith(b"tree "), "commit-header")
    line = raw.split(b"\n", 1)[0]
    need(
        re.fullmatch(rb"tree [0-9a-f]{" + str(format_width(object_format)).encode("ascii") + rb"}", line) is not None,
        "commit-tree-header",
    )
    head_end = raw.find(b"\n\n")
    need(
        head_end > 0 and sum(x.startswith(b"tree ") for x in raw[:head_end].split(b"\n")) == 1, "commit-tree-singleton"
    )
    return line[5:].decode("ascii")


def parse_rows(raw, object_format="sha256"):
    """Parse only NUL-terminated native git ls-tree -r -t -z --full-tree rows."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_TREE_BYTES and raw.endswith(b"\x00"), "tree-row-extent")
    # Refuse the bounded number of wire rows before allocating a split list.
    _, native_cap = metadata_caps(object_format)
    need(0 < raw.count(b"\x00") <= native_cap, "tree-row-count")
    entries = raw[:-1].split(b"\x00")
    rows = {}
    matcher = (
        ITEM
        if format_width(object_format) == 64
        else re.compile(rb"(040000 tree|100644 blob) ([0-9a-f]{40})\t([^\x00]+)")
    )
    for item in entries:
        match = matcher.fullmatch(item)
        need(match is not None, "tree-row-shape")
        try:
            name = path(match.group(3).decode("ascii", "strict"))
        except UnicodeError as error:
            raise MaterialHold("tree-row-path") from error
        need(name not in rows, "duplicate-native-path")
        mode, role = match.group(1).decode("ascii").split(" ")
        rows[name] = {"mode": mode, "role": role, "oid": match.group(2).decode("ascii")}
    return rows


def verify_tree(rows, expected_root, object_format="sha256"):
    """Reconstruct every canonical tree object with the explicitly selected native OID width."""
    _, native_cap = metadata_caps(object_format)
    need(
        type(rows) is dict and 0 < len(rows) <= native_cap and is_oid(expected_root, object_format), "tree-verify-shape"
    )
    children = defaultdict(list)
    directories = {""}
    for name, row in rows.items():
        path(name)
        need(
            type(row) is dict
            and set(row) == {"mode", "role", "oid"}
            and is_oid(row["oid"], object_format)
            and (row["mode"], row["role"]) in (("040000", "tree"), ("100644", "blob")),
            "tree-role",
        )
        parent, _, leaf = name.rpartition("/")
        if row["role"] == "tree":
            directories.add(name)
        children[parent].append((leaf, row))
    need(set(children) <= directories and all(children[d] for d in directories), "tree-parent-closure")
    for directory in sorted(directories, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        members = children[directory]
        members.sort(key=lambda x: (x[0] + ("/" if x[1]["role"] == "tree" else "")).encode("ascii"))
        body = bytearray()
        for leaf, row in members:
            mode = "40000" if row["role"] == "tree" else row["mode"]
            body.extend((mode + " " + leaf).encode("ascii") + b"\x00")
            body.extend(bytes.fromhex(row["oid"]))
        calculated = native("tree", bytes(body), object_format)
        wanted = expected_root if not directory else rows[directory]["oid"]
        need(calculated == wanted, "native-tree-identity")
    return {"root": expected_root, "rows": len(rows), "directories": len(directories)}


def observe_material(policy_raw, head, commit_raw, tree_raw, body_by_path, *, object_format="sha256"):
    """Observe exact current immutable material; bodies are caller-held bytes."""
    policy = enrollment(policy_raw)
    root = commit_tree(commit_raw, head, object_format)
    rows = parse_rows(tree_raw, object_format)
    geometry = verify_tree(rows, root, object_format)
    leaf_cap, _ = metadata_caps(object_format)
    need(sum(row["role"] == "blob" for row in rows.values()) <= leaf_cap, "tree-leaf-count")
    conventional = {name: row for name, row in rows.items() if row["role"] == "blob" and kind_for(name) is not None}
    want = {row["path"]: row for row in policy["conventional"]}
    need(set(conventional) == set(want), "current-conventional-roster-changed")
    need(type(body_by_path) is dict and set(body_by_path) == set(want), "current-body-roster")
    receipts = []
    total = 0
    selected_bytes = 0
    for name in sorted(want):
        raw = body_by_path[name]
        need(
            type(raw) is bytes and 0 < len(raw) <= MAX_SOURCE_BYTES and total + len(raw) <= MAX_SOURCE_TOTAL,
            "source-byte-bound",
        )
        need(b"\x00" not in raw and conventional[name]["mode"] == want[name]["mode"], "source-material-kind")
        try:
            raw.decode("utf-8", "strict")
        except UnicodeError as error:
            raise MaterialHold("source-utf8") from error
        record = identity("blob", raw, object_format)
        need(record[native_key(object_format)] == conventional[name]["oid"], "exact-native-source-blob")
        total += len(raw)
        if want[name]["disposition"] == "SELECTED_DIRECT":
            selected_bytes += len(raw)
        receipts.append({**want[name], **record})
    profile = [
        {"source": role["source"], "basis": list(BASIS), "local_dependencies": role["local_dependencies"]}
        for role in policy["direct_roles"]
    ]
    return {
        "schema": manifest_schema(object_format),
        "state": "OBSERVED_IMMUTABLE_MATERIAL_ONLY",
        "source": head,
        "tree": root,
        "git_object_format": object_format,
        "native_tree": geometry,
        "commit": identity("commit", commit_raw, object_format),
        "tree_rows_sha256": hashlib.sha256(tree_raw).hexdigest(),
        "enrollment_sha256": hashlib.sha256(policy_raw).hexdigest(),
        "source_roles": receipts,
        "source_bytes": total,
        "selected_roles": 12,
        "selected_bytes": selected_bytes,
        "unassessed_roles": 325,
        "selected_direct_units": 7,
        "direct_profile": profile,
        "cmake": "NO",
        "compile_database": "NO",
        "compiler": "NO",
        "analysis": "NO",
        "repository_coverage": "UNASSESSED",
    }


def verify_reobservation(previous_raw, current):
    """The consumer must freshly rebuild the manifest from its held current bytes."""
    need(
        type(previous_raw) is bytes
        and 0 < len(previous_raw) <= MAX_MATERIAL_RECEIPT_BYTES
        and type(current) is dict
        and previous_raw == canonical_json(current),
        "same-current-material-receipt",
    )
    return hashlib.sha256(previous_raw).hexdigest()


def selected_material(manifest, policy_raw, expected_head, expected_tree, *, object_format="sha256"):
    """Extract the approved profile only after exact current reobservation.

    This pure shape check is not a substitute for verify_reobservation from
    the immutable current commit, canonical native tree and held source bytes.
    """
    policy = enrollment(policy_raw)
    need(
        type(manifest) is dict
        and manifest.get("schema") == manifest_schema(object_format)
        and manifest.get("state") == "OBSERVED_IMMUTABLE_MATERIAL_ONLY"
        and manifest.get("source") == expected_head
        and is_oid(expected_head, object_format)
        and manifest.get("tree") == expected_tree
        and is_oid(expected_tree, object_format)
        and manifest.get("git_object_format") == object_format
        and manifest.get("enrollment_sha256") == hashlib.sha256(policy_raw).hexdigest()
        and manifest.get("selected_roles") == 12
        and manifest.get("unassessed_roles") == 325
        and manifest.get("selected_direct_units") == 7
        and manifest.get("compiler") == "NO"
        and manifest.get("analysis") == "NO",
        "selected-material-state",
    )
    rows = manifest.get("source_roles")
    need(type(rows) is list and len(rows) == 337, "selected-source-rows")
    approved = {row["path"]: row for row in policy["conventional"]}
    out = {}
    total = 0
    for row in rows:
        need(
            type(row) is dict
            and set(row) == {"path", "mode", "kind", "disposition", "bytes", "sha256", native_key(object_format)}
            and row.get("disposition") in ("SELECTED_DIRECT", "UNASSESSED")
            and is_oid(row.get(native_key(object_format)), object_format)
            and is_oid(row.get("sha256"))
            and type(row.get("bytes")) is int
            and 0 < row["bytes"] <= MAX_SOURCE_BYTES
            and total + row["bytes"] <= MAX_SOURCE_TOTAL,
            "selected-source-row",
        )
        name = path(row["path"])
        need(
            name not in out
            and approved.get(name) == {key: row[key] for key in ("path", "mode", "kind", "disposition")},
            "selected-source-enrollment",
        )
        out[name] = row
        total += row["bytes"]
    keep = {name: row for name, row in out.items() if row["disposition"] == "SELECTED_DIRECT"}
    expected_profile = [
        {"source": role["source"], "basis": list(BASIS), "local_dependencies": role["local_dependencies"]}
        for role in policy["direct_roles"]
    ]
    need(
        set(out) == set(approved)
        and total == manifest.get("source_bytes")
        and len(keep) == 12
        and sum(row["bytes"] for row in keep.values()) == manifest.get("selected_bytes")
        and manifest.get("direct_profile") == expected_profile,
        "selected-source-total-profile",
    )
    return keep
