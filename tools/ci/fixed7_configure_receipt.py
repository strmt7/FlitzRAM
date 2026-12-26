"""Original fixed-seven configure receipt model. No I/O or invocation authority."""

from dataclasses import dataclass
import hashlib
import json
import re

ROOT = "research/adaptive_page/"
PROJECT = "flitz_ram_fixed7"
VERSION = {"major": 2, "minor": 12}
CMAKE_VERSION = {
    "major": 4,
    "minor": 5,
    "patch": 2,
    "suffix": "",
    "string": "4.5.2",
    "isDirty": False,
}
FLAGS = ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
TARGETS = (
    ("ram_fixed7_arena", "EXECUTABLE", ("owned_adaptive_arena_contract.cpp",), True),
    ("ram_fixed7_buffer", "OBJECT_LIBRARY", ("owned_adaptive_buffer_contract.cpp",), False),
    ("ram_fixed7_decoder", "EXECUTABLE",
     ("adaptive_page_contract.cpp", "link_peer.cpp"), False),
    ("ram_fixed7_owner", "EXECUTABLE",
     ("owned_adaptive_page_contract.cpp", "owned_adaptive_anchor_pool_contract.cpp"), True),
    ("ram_fixed7_transport", "EXECUTABLE", ("gpu_compact_predecessor_contract.cpp",), False),
)
ROLE_LOCAL = {
    "adaptive_page_contract.cpp": ("adaptive_page_contract.cpp", "adaptive_page.hpp",),
    "gpu_compact_predecessor_contract.cpp": ("gpu_compact_predecessor_contract.cpp", "gpu_compact_predecessor.hpp", "owned_adaptive_page.hpp", "adaptive_page.hpp",),
    "link_peer.cpp": ("link_peer.cpp", "adaptive_page.hpp",),
    "owned_adaptive_anchor_pool_contract.cpp": ("owned_adaptive_anchor_pool_contract.cpp", "owned_adaptive_page.hpp", "adaptive_page.hpp",),
    "owned_adaptive_arena_contract.cpp": ("owned_adaptive_arena_contract.cpp", "owned_adaptive_arena.hpp", "owned_adaptive_buffer.hpp", "owned_adaptive_page.hpp", "adaptive_page.hpp",),
    "owned_adaptive_buffer_contract.cpp": ("owned_adaptive_buffer_contract.cpp", "owned_adaptive_buffer.hpp", "owned_adaptive_page.hpp", "adaptive_page.hpp",),
    "owned_adaptive_page_contract.cpp": ("owned_adaptive_page_contract.cpp", "owned_adaptive_page.hpp", "adaptive_page.hpp",),
}
NAMES = tuple(row[0] for row in TARGETS)
BUFFER = "ram_fixed7_buffer"
BUFFER_SOURCE = "owned_adaptive_buffer_contract.cpp"
MAX_DOCUMENT = 256 * 1024
MAX_REPLY_BYTES = 1024 * 1024
MAX_NODES = 8192
MAX_DEPTH = 24
SAFE_PATH = re.compile(r"/[A-Za-z0-9._+/-]{1,511}\Z", re.ASCII)
TOKEN = r'(?:[A-Za-z0-9._+/=\-]+|"[A-Za-z0-9._+/=\-]+")'
COMMAND = re.compile(r" *" + TOKEN + r"(?: +" + TOKEN + r")* *\Z", re.ASCII)


class Hold(ValueError):
    """Fixed typed first predicate. Never contains input data."""


def need(condition, reason):
    if not condition:
        raise Hold(reason)


@dataclass(frozen=True)
class Context:
    source: str
    build: str
    compiler: str
    cmake: str
    cmake_root: str


@dataclass(frozen=True)
class Unit:
    target: str
    source: str
    output: str
    # Metadata only; a separately authorized analysis route derives its own argv.
    flags: tuple[str, ...]
    local_roles: tuple[str, ...]


@dataclass(frozen=True)
class Receipt:
    units: tuple[Unit, ...]
    targets: tuple[str, ...]
    shared_object: str
    configure_only: bool = True
    analysis_authority: bool = False


def safe_absolute(value):
    return (
        type(value) is str
        and SAFE_PATH.fullmatch(value) is not None
        and all(part not in ("", ".", "..") for part in value[1:].split("/"))
    )


def inside(parent, child):
    return child == parent or child.startswith(parent + "/")


def context(value):
    need(type(value) is Context, "context-type")
    paths = (value.source, value.build, value.compiler, value.cmake, value.cmake_root)
    need(all(safe_absolute(path) for path in paths), "context-path")
    need(len(set(paths)) == len(paths), "context-path")
    need(
        not inside(value.source, value.build) and not inside(value.build, value.source),
        "context-root",
    )
    need(
        all(
            not inside(root, tool) and not inside(tool, root)
            for root in (value.source, value.build)
            for tool in (value.compiler, value.cmake, value.cmake_root)
        ),
        "context-stock",
    )
    need(value.compiler.rsplit("/", 1)[1] == "clang++", "context-stock")
    need(value.cmake.rsplit("/", 1)[1] == "cmake", "context-stock")
    return value


def exact_type(value, expected):
    # JSON bool must never compare equal to integer ordinal 0/1.
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return value.keys() == expected.keys() and all(
            exact_type(value[key], item) for key, item in expected.items()
        )
    if type(expected) is list:
        return len(value) == len(expected) and all(
            exact_type(left, right) for left, right in zip(value, expected)
        )
    return value == expected


def keys(value, required, optional=(), reason="schema"):
    need(type(value) is dict, reason)
    actual = set(value)
    need(set(required) <= actual <= set(required) | set(optional), reason)
    return value


def array(value, count, reason):
    need(type(value) is list and len(value) == count, reason)
    return value


def equal(value, expected, reason):
    need(exact_type(value, expected), reason)


def reject_number(_):
    raise Hold("json-number")


def integer(text):
    need(len(text) <= 10, "json-number")
    return int(text)


def pair_object(pairs):
    need(len(pairs) <= 128, "json-budget")
    result = {}
    for key, value in pairs:
        need(key not in result, "json-duplicate")
        result[key] = value
    return result


def document(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT, "json-extent")
    try:
        # Metadata is produced under the exact ASCII private-root profile.
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=pair_object,
            parse_int=integer,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except Hold:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise Hold("json-syntax") from None
    pending = [(value, 1)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        need(count <= MAX_NODES and depth <= MAX_DEPTH, "json-budget")
        if type(item) is dict:
            need(all(type(k) is str and 0 < len(k) <= 128 and
                     all(32 <= ord(ch) <= 126 for ch in k) for k in item), "json-budget")
            pending.extend((sub, depth + 1) for sub in item.values())
        elif type(item) is list:
            need(len(item) <= MAX_NODES, "json-budget")
            pending.extend((sub, depth + 1) for sub in item)
        elif type(item) is str:
            need(len(item) <= 4096 and all(32 <= ord(ch) <= 126 for ch in item),
                 "json-string")
        else:
            need(type(item) in (int, bool, type(None)), "json-number")
    return value


def absolute_source(ctx, name):
    return ctx.source + "/" + ROOT + name


def object_path(target, name):
    return "CMakeFiles/" + target + ".dir/" + ROOT + name + ".o"


def split_command(value):
    need(type(value) is str and 0 < len(value) <= 4096, "db-command")
    need(COMMAND.fullmatch(value) is not None, "db-command")
    return tuple(token.strip('"') for token in value.split())


def checked_flags(flags, reason):
    need(len(flags) == len(FLAGS) and set(flags) == set(FLAGS), reason)
    return tuple(flags)


def db_units(raw, ctx):
    direct = {absolute_source(ctx, name): (target, name)
              for target, _, names, _ in TARGETS for name in names}
    rows = array(document(raw), 7, "db-count")
    seen = set()
    units = []
    for row in rows:
        keys(row, ("directory", "command", "file", "output"), reason="db-schema")
        need(all(type(row[name]) is str for name in row), "db-schema")
        need(row["file"] in direct and row["file"] not in seen, "db-source")
        seen.add(row["file"])
        target, name = direct[row["file"]]
        output = object_path(target, name)
        equal(row["directory"], ctx.build, "db-directory")
        equal(row["output"], output, "db-output")
        tokens = split_command(row["command"])
        need(len(tokens) == 1 + len(FLAGS) + 4, "db-command")
        need(tokens[0] == ctx.compiler, "db-compiler")
        need(tokens[-4:] == ("-o", output, "-c", row["file"]), "db-command-tail")
        flags = checked_flags(tokens[1:-4], "db-flags")
        units.append(Unit(target, ROOT + name, output, flags,
                          tuple(ROOT + local for local in ROLE_LOCAL[name])))
    need(seen == set(direct), "db-source")
    return tuple(sorted(units, key=lambda row: row.source))


def target_id(name):
    # CMake 4.5.2 uses a 20-hex SHA3-256 suffix of the relative build dir.
    return name + "::@" + hashlib.sha3_256(b".").hexdigest()[:20]


def reply_name(prefix, raw):
    return prefix + "-" + hashlib.sha3_256(raw).hexdigest()[:20] + ".json"


def reply_document(replies, consumed, filename, prefix):
    need(type(filename) is str and len(filename) <= 140, "reply-name")
    need(filename in replies and filename not in consumed, "reply-join")
    raw = replies[filename]
    need(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT, "json-extent")
    equal(filename, reply_name(prefix, raw), "reply-content-name")
    consumed.add(filename)
    return document(raw)


def check_graph(value):
    """Non-authoritative location metadata; no path access follows from it."""
    keys(value, ("commands", "files", "nodes"), reason="backtrace-schema")
    commands = value["commands"]
    files = value["files"]
    nodes = value["nodes"]
    need(type(commands) is list and type(files) is list and type(nodes) is list,
         "backtrace-schema")
    need(len(commands) <= 32 and len(files) <= 32 and len(nodes) <= 128,
         "backtrace-schema")
    need(all(type(cmd) is str and 0 < len(cmd) <= 128 for cmd in commands),
         "backtrace-schema")
    # There is only one CMakeLists in this exact source project. No nested input.
    need(all(type(path) is str and path == "CMakeLists.txt" for path in files),
         "backtrace-file")
    for index, node in enumerate(nodes):
        keys(node, ("file",), ("line", "command", "parent"), "backtrace-schema")
        ordinal(node["file"], len(files), "backtrace-index")
        if "line" in node:
            need(type(node["line"]) is int and 1 <= node["line"] <= 1000,
                 "backtrace-index")
        if "command" in node:
            ordinal(node["command"], len(commands), "backtrace-index")
        if "parent" in node:
            ordinal(node["parent"], index, "backtrace-index")
    return len(nodes)


def ordinal(value, limit, reason):
    need(type(value) is int and 0 <= value < limit, reason)


def traces(value, count):
    if "backtrace" in value:
        ordinal(value["backtrace"], count, "backtrace-index")
    if "backtraces" in value:
        row = value["backtraces"]
        need(type(row) is list and 0 < len(row) <= 16, "backtrace-index")
        need(all(type(item) is int for item in row), "backtrace-index")
        need(len(set(row)) == len(row), "backtrace-index")
        for item in row:
            ordinal(item, count, "backtrace-index")


def refs(value, field, expected, graph_count, optional_empty=False):
    if field not in value:
        need(not expected or optional_empty, "target-dependency")
        return
    row = value[field]
    array(row, len(expected), "target-dependency")
    for entry, name in zip(row, expected):
        keys(entry, ("id",), ("backtrace",), "target-dependency")
        equal(entry["id"], target_id(name), "target-dependency")
        traces(entry, graph_count)


def compiled_fragments(value, count):
    need(type(value) is list and 1 <= len(value) <= 6, "target-flags")
    flags = []
    for row in value:
        keys(row, ("fragment",), ("backtrace",), "target-flags")
        traces(row, count)
        flags.extend(split_command(row["fragment"]))
    return checked_flags(tuple(flags), "target-flags")


def check_target(obj, target, kind, names, uses_buffer, ctx, units):
    required = ("codemodelVersion", "name", "type", "id", "paths",
                "artifacts", "sources", "compileGroups", "backtraceGraph", "sourceGroups")
    optional = ("backtrace", "nameOnDisk", "link", "dependencies", "objectDependencies",
                "orderDependencies")
    keys(obj, required, optional, "target-schema")
    equal(obj["codemodelVersion"], VERSION, "target-version")
    equal(obj["name"], target, "target-name")
    equal(obj["type"], kind, "target-kind")
    equal(obj["id"], target_id(target), "target-id")
    equal(obj["paths"], {"source": ".", "build": "."}, "target-path")
    graph_count = check_graph(obj["backtraceGraph"])
    traces(obj, graph_count)
    artifact = object_path(BUFFER, BUFFER_SOURCE) if kind == "OBJECT_LIBRARY" else target
    equal(obj["artifacts"], [{"path": artifact}], "target-artifact")
    if kind == "EXECUTABLE":
        equal(obj.get("nameOnDisk"), target, "target-artifact")
        # No link command is admitted. CMake may record the CXX link language.
        equal(obj.get("link"), {"language": "CXX"}, "target-link")
    else:
        need("nameOnDisk" not in obj and "link" not in obj, "target-link")
    expected = (BUFFER,) if uses_buffer else ()
    refs(obj, "dependencies", expected, graph_count)
    refs(obj, "objectDependencies", expected, graph_count)
    # CMake may additionally report its own order-only dependency; it can only
    # be the same object library, not another target or arbitrary generated path.
    refs(obj, "orderDependencies", expected, graph_count, optional_empty=True)

    sources = array(obj["sources"], len(names) + int(uses_buffer), "target-source-count")
    expected_paths = {ROOT + name for name in names}
    seen = set()
    compiled = []
    group_for = {}
    external_object = ctx.build + "/" + object_path(BUFFER, BUFFER_SOURCE)
    for index, source in enumerate(sources):
        keys(source, ("path", "sourceGroupIndex"),
             ("compileGroupIndex", "isGenerated", "backtrace", "backtraces"), "target-source")
        path = source["path"]
        need(type(path) is str and path not in seen, "target-source")
        seen.add(path)
        traces(source, graph_count)
        group_for[index] = source["sourceGroupIndex"]
        if path in expected_paths:
            need("isGenerated" not in source, "target-generated")
            equal(source.get("compileGroupIndex"), 0, "target-compile-index")
            compiled.append(index)
        else:
            need(uses_buffer and path == external_object, "target-source")
            equal(source.get("isGenerated"), True, "target-generated")
            need("compileGroupIndex" not in source, "target-compile-index")
    if uses_buffer:
        expected_paths.add(external_object)
    need(seen == expected_paths and len(compiled) == len(names), "target-source")

    groups = array(obj["sourceGroups"], 1 + int(uses_buffer), "target-source-group")
    represented = []
    group_names = set()
    for index, group in enumerate(groups):
        keys(group, ("name", "sourceIndexes"), reason="target-source-group")
        name, indexes = group["name"], group["sourceIndexes"]
        need(type(name) is str and name not in group_names, "target-source-group")
        group_names.add(name)
        expected_indexes = compiled if name == "Source Files" else [
            i for i in range(len(sources)) if i not in compiled
        ]
        need(name == "Source Files" or (uses_buffer and name == "Object Libraries"),
             "target-source-group")
        equal(indexes, expected_indexes, "target-source-group")
        for item in indexes:
            equal(group_for[item], index, "target-source-group")
        represented.extend(indexes)
    need(sorted(represented) == list(range(len(sources))), "target-source-group")

    group = array(obj["compileGroups"], 1, "target-compile-group")[0]
    keys(group, ("language", "sourceIndexes", "compileCommandFragments", "languageStandard"),
         reason="target-compile-group")
    equal(group["language"], "CXX", "target-language")
    equal(group["sourceIndexes"], compiled, "target-compile-index")
    standard = keys(group["languageStandard"], ("standard",), ("backtraces",),
                    "target-language")
    equal(standard["standard"], "20", "target-language")
    traces(standard, graph_count)
    flags = compiled_fragments(group["compileCommandFragments"], graph_count)
    actual_units = tuple(unit for unit in units if unit.target == target)
    equal(sorted(unit.source for unit in actual_units),
          sorted(ROOT + name for name in names), "graph-join")
    for unit in actual_units:
        need(unit.flags == flags, "graph-join-flags")


def qualified(raw_db, raw_index, replies, entrusted_context):
    """Join independently held metadata after a known configure-only process.

    Passing proves this closed source-graph model only. Caller must separately
    verify custody, stock and retirement; no scanner/build/link is authorized.
    """
    ctx = context(entrusted_context)
    need(type(replies) is dict and len(replies) == 7, "reply-count")
    need(all(type(name) is str and type(body) is bytes for name, body in replies.items()),
         "reply-schema")
    need(sum(len(body) for body in replies.values()) <= MAX_REPLY_BYTES, "reply-budget")
    units = db_units(raw_db, ctx)
    index = keys(document(raw_index), ("cmake", "objects", "reply"), reason="index-schema")
    info = keys(index["cmake"], ("version", "paths", "generator"), reason="index-schema")
    equal(info["version"], CMAKE_VERSION, "index-version")
    equal(info["generator"], {"name": "Unix Makefiles", "multiConfig": False},
          "index-generator")
    bin_dir = ctx.cmake.rsplit("/", 1)[0]
    equal(info["paths"], {"cmake": ctx.cmake, "ctest": bin_dir + "/ctest",
                          "cpack": bin_dir + "/cpack", "root": ctx.cmake_root},
          "index-stock")
    descriptor = array(index["objects"], 1, "index-objects")[0]
    keys(descriptor, ("kind", "version", "jsonFile"), reason="index-object")
    equal(descriptor["kind"], "codemodel", "index-object")
    equal(descriptor["version"], VERSION, "index-version")
    equal(index["reply"], {"codemodel-v2": descriptor}, "index-query")

    consumed = set()
    model = reply_document(replies, consumed, descriptor["jsonFile"], "codemodel-v2")
    keys(model, ("kind", "version", "paths", "configurations"), reason="model-schema")
    equal(model["kind"], "codemodel", "model-schema")
    equal(model["version"], VERSION, "model-version")
    equal(model["paths"], {"source": ctx.source, "build": ctx.build}, "model-path")
    conf = array(model["configurations"], 1, "model-config")[0]
    keys(conf, ("name", "targets", "abstractTargets", "directories", "projects"),
         reason="model-config")
    equal(conf["name"], "", "model-config")
    equal(conf["abstractTargets"], [], "model-targets")
    target_list = array(conf["targets"], 5, "model-targets")
    directory = array(conf["directories"], 1, "model-directory")[0]
    keys(directory, ("source", "build", "projectIndex", "targetIndexes", "jsonFile",
                     "minimumCMakeVersion"), reason="model-directory")
    equal(directory["source"], ".", "model-directory")
    equal(directory["build"], ".", "model-directory")
    equal(directory["projectIndex"], 0, "model-directory")
    equal(directory["targetIndexes"], list(range(5)), "model-directory")
    equal(directory["minimumCMakeVersion"], {"string": "3.28"}, "model-directory")
    directory_obj = reply_document(replies, consumed, directory["jsonFile"], "directory-.")
    keys(directory_obj, ("codemodelVersion", "paths", "installers", "backtraceGraph"),
         reason="model-directory")
    equal(directory_obj["codemodelVersion"], VERSION, "model-version")
    equal(directory_obj["paths"], {"source": ".", "build": "."}, "model-directory")
    equal(directory_obj["installers"], [], "model-installation")
    check_graph(directory_obj["backtraceGraph"])
    project = array(conf["projects"], 1, "model-project")[0]
    equal(project, {"name": PROJECT, "directoryIndexes": [0],
                    "targetIndexes": list(range(5))}, "model-project")

    for target_ref, (target, kind, names, uses_buffer) in zip(target_list, TARGETS):
        keys(target_ref, ("name", "id", "directoryIndex", "projectIndex", "jsonFile"),
             reason="model-target")
        equal(target_ref["name"], target, "model-target")
        equal(target_ref["id"], target_id(target), "model-target")
        equal(target_ref["directoryIndex"], 0, "model-target")
        equal(target_ref["projectIndex"], 0, "model-target")
        obj = reply_document(replies, consumed, target_ref["jsonFile"], "target-" + target)
        check_target(obj, target, kind, names, uses_buffer, ctx, units)
    need(consumed == set(replies), "reply-join")
    need(len(units) == 7 and sum(len(unit.local_roles) for unit in units) == 23
         and len({role for unit in units for role in unit.local_roles}) == 12,
         "graph-local")
    return Receipt(units, NAMES, object_path(BUFFER, BUFFER_SOURCE))
