"""Original opt-in receipt of two existing standalone CMake projects.

Pure metadata only. The caller must independently own exact source, stock,
private work roots, generated metadata bytes and known configure retirement.
No invocation, selected-target build/test, analysis, provider or installation.
Four GNU-only/generated-fixture CMake projects remain outside this route.
"""

from dataclasses import dataclass
import hashlib
import re

from fixed7_configure_receipt import (
    CMAKE_VERSION, VERSION, Hold, array, check_graph, document, equal,
    inside, keys, need, reply_document, safe_absolute, split_command,
    target_id, traces,
)

# Exact currently maintained source, not a new umbrella project.
SOURCE_PINS = (
    ("tests/aead/CMakeLists.txt", 1435,
     "2c17efac348731949d6d1d443ba38e54fbcb64967b01f29c6485ac3d3ca0109b",
     "f351dec360f7f63d2c88786c0378adffe7727ef17fce6f1feae901a66bca4777"),
    ("tests/commerce/CMakeLists.txt", 1427,
     "b26bc8eb36bbf825dd4af6ff816e8f0b4198fd0aa0d0e7c02979439a198d1b65",
     "9e30dda79f7a75a1d7942c32e345be5d762f3395a4a91ba97fa9ee42e1ee1b5a"),
    ("tests/aead_envelope_preflight_tests.cpp", 5910,
     "0fee1426b015164c46fca73527a92db25d2feed8228870bb505359d447171880",
     "810d1c8a434c3d3d964e4a316bcfe1fd07b0dd1f7dd4a6dfa9cdd0e393114c26"),
    ("include/flitz/research/aead_envelope_preflight.hpp", 4812,
     "bb3eb44d77753c7634a9b0946626bd9c18959cb09d617600c4397ea85e0b0dc2",
     "9316131aa11f3e614fe8638cf200ad46df416baf692b75d5578c6f8d3395b843"),
    ("tests/store_entitlement_gate_tests.cpp", 5624,
     "5f7015c4b0b10d015026d5ac080461604217d967e0a5b3ec0ae2c475556914bc",
     "945131662c57d2e6274d60563b1a324c3b0f40df93314fd02e7c8afedabe7374"),
    ("include/flitz/commerce/store_entitlement_gate.hpp", 6173,
     "161a2888969ef4161ba24d7944cfd01ae95143a56b5c6f26e4d88a43c502f168",
     "83e6056abe9c0ce03fbffa24b51b699a1a5f7e3dc03bb8b36342e1e6c62a8297"),
)
COMMON_FLAGS = ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic")
PROFILES = (
    ("aead", "FlitzAeadEnvelopePreflightControls",
     "flitz_aead_envelope_preflight_tests", "tests/aead",
     "tests/aead_envelope_preflight_tests.cpp",
     "include/flitz/research/aead_envelope_preflight.hpp",
     "include/flitz/research",
     COMMON_FLAGS + ("-Wconversion", "-Wshadow", "-Werror")),
    ("commerce", "FlitzStoreEntitlementControls",
     "flitz_store_entitlement_gate_tests", "tests/commerce",
     "tests/store_entitlement_gate_tests.cpp",
     "include/flitz/commerce/store_entitlement_gate.hpp",
     "include/flitz/commerce", COMMON_FLAGS + ("-Werror",)),
)
TOOLS = (
    "CMAKE_CXX_COMPILER", "CMAKE_MAKE_PROGRAM", "CMAKE_AR", "CMAKE_RANLIB",
    "CMAKE_CXX_COMPILER_AR", "CMAKE_CXX_COMPILER_RANLIB",
    "CMAKE_LINKER", "CMAKE_STRIP", "CMAKE_NM", "CMAKE_OBJDUMP",
    "CMAKE_OBJCOPY", "CMAKE_READELF", "CMAKE_ADDR2LINE",
)
FIND = (
    "CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH", "CMAKE_FIND_USE_CMAKE_SYSTEM_PATH",
    "CMAKE_FIND_USE_CMAKE_PATH", "CMAKE_FIND_USE_CMAKE_ENVIRONMENT_PATH",
    "CMAKE_FIND_USE_INSTALL_PREFIX", "CMAKE_FIND_USE_PACKAGE_ROOT_PATH",
    "CMAKE_FIND_USE_PACKAGE_REGISTRY", "CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY",
)
PROFILE_CACHE = (
    ("CMAKE_EXPORT_COMPILE_COMMANDS", "BOOL", "ON"),
    ("CMAKE_TRY_COMPILE_TARGET_TYPE", "STRING", "STATIC_LIBRARY"),
    ("CMAKE_BUILD_TYPE", "STRING", ""),
    ("CMAKE_CXX_FLAGS", "STRING", ""),
    ("CMAKE_UNITY_BUILD", "BOOL", "OFF"),
) + tuple((name, "BOOL", "OFF") for name in FIND)
FORBIDDEN = (
    "CMAKE_TOOLCHAIN_FILE", "CMAKE_PROJECT_INCLUDE", "CMAKE_PROJECT_INCLUDE_BEFORE",
    "CMAKE_PROJECT_TOP_LEVEL_INCLUDES", "CMAKE_CXX_COMPILER_LAUNCHER",
    "CMAKE_CXX_LINKER_LAUNCHER", "CMAKE_RULE_LAUNCH_COMPILE", "CMAKE_RULE_LAUNCH_LINK",
    "CMAKE_USER_MAKE_RULES_OVERRIDE", "CMAKE_USER_MAKE_RULES_OVERRIDE_CXX",
    "CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES", "CMAKE_SYSROOT", "CMAKE_CXX_COMPILER_TARGET",
    "CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN",
)
OPTIONAL_ABSENT = ("CMAKE_DLLTOOL", "CMAKE_TAPI", "CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS")
CACHE_LINE = re.compile(r"([A-Za-z0-9_.+-]+):([A-Z_]+)=(.*)\Z", re.ASCII)


@dataclass(frozen=True)
class Context:
    root: str
    builds: tuple[str, str]
    preload: str
    cmake: str
    cmake_share: str
    tools: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Unit:
    profile: str
    project: str
    target: str
    source: str
    header: str
    include: str
    output: str
    flags: tuple[str, ...]


@dataclass(frozen=True)
class Plan:
    profile: str
    source_dir: str
    build: str
    unit: Unit
    configure_argv: tuple[str, ...]


@dataclass(frozen=True)
class Receipt:
    units: tuple[Unit, Unit]
    targets: int = 2
    compile_db_entries: int = 2
    local_roles: int = 4
    local_occurrences: int = 4
    configure_only: bool = True
    analysis_authority: bool = False


def source_pins(bodies):
    need(type(bodies) is dict and len(bodies) == len(SOURCE_PINS), "source-roster")
    for path, extent, strong, native in SOURCE_PINS:
        need(path in bodies and type(bodies[path]) is bytes, "source-roster")
        body = bodies[path]
        need(len(body) == extent and hashlib.sha256(body).hexdigest() == strong,
             "source-pin")
        need(hashlib.sha256(b"blob " + str(extent).encode("ascii") + b"\0" + body).hexdigest()
             == native, "source-native")


def preload_body():
    # Literal set(... CACHE ...) only, as documented -C initial cache input.
    # This is emitted into one's exact private stage, never caller supplied code.
    return "".join(f'set({key} "{value}" CACHE {kind} "Fixed configure-only controls")\n'
                   for key, kind, value in PROFILE_CACHE).encode("ascii")


def disjoint(paths):
    return all(not inside(a, b) and not inside(b, a)
               for index, a in enumerate(paths) for b in paths[index + 1:])


def plans(ctx, exact_sources):
    source_pins(exact_sources)
    need(type(ctx) is Context and type(ctx.builds) is tuple and len(ctx.builds) == 2,
         "context-type")
    need(type(ctx.tools) is tuple and len(ctx.tools) == len(TOOLS)
         and all(type(pair) is tuple and len(pair) == 2 for pair in ctx.tools),
         "context-tools")
    need(tuple(row[0] for row in ctx.tools) == TOOLS, "context-tools")
    need(all(safe_absolute(row[1]) for row in ctx.tools), "context-tools")
    tools = dict(ctx.tools)
    paths = (ctx.root, *ctx.builds, ctx.preload, ctx.cmake, ctx.cmake_share)
    need(all(safe_absolute(path) for path in paths), "context-path")
    need(ctx.preload.endswith("/initial-cache.cmake"), "context-path")
    need(ctx.cmake.endswith("/bin/cmake"), "context-stock")
    cmake_root = ctx.cmake.removesuffix("/bin/cmake")
    compiler = tools["CMAKE_CXX_COMPILER"]
    need(compiler.endswith("/bin/clang++"), "context-stock")
    llvm_root = compiler.removesuffix("/bin/clang++")
    need(safe_absolute(cmake_root) and safe_absolute(llvm_root)
         and ctx.cmake_share == cmake_root + "/share/cmake-4.5", "context-stock")
    roots = (ctx.root, *ctx.builds, ctx.preload, cmake_root, llvm_root)
    need(disjoint((*roots, "/usr")), "context-root")
    for key, name in (("CMAKE_AR", "llvm-ar"), ("CMAKE_RANLIB", "llvm-ranlib"),
                      ("CMAKE_CXX_COMPILER_AR", "llvm-ar"),
                      ("CMAKE_CXX_COMPILER_RANLIB", "llvm-ranlib"),
                      ("CMAKE_LINKER", "ld.lld")):
        equal(tools[key], llvm_root + "/bin/" + name, "context-stock")
    for key, name in (("CMAKE_MAKE_PROGRAM", "make"), ("CMAKE_STRIP", "strip"),
                      ("CMAKE_NM", "nm"), ("CMAKE_OBJDUMP", "objdump"),
                      ("CMAKE_OBJCOPY", "objcopy"), ("CMAKE_READELF", "readelf"),
                      ("CMAKE_ADDR2LINE", "addr2line")):
        equal(tools[key], "/usr/bin/" + name, "context-stock")

    result = []
    for profile, build in zip(PROFILES, ctx.builds):
        tag, project, target, rel_dir, source, header, include, flags = profile
        source_dir = ctx.root + "/" + rel_dir
        absolute = ctx.root + "/" + source
        include_dir = ctx.root + "/" + include
        # Both selected sources are outside the standalone -S subtree and
        # outside the -B tree. CMake 4.5.2 LocalGenerator chooses the full path,
        # strips leading slash, and keeps .cpp before its .o extension.
        # Avoid path mangling/truncation by admitting a shorter total only.
        output = "CMakeFiles/" + target + ".dir/" + absolute[1:] + ".o"
        need(len(build + "/" + output) <= 240 and "+" not in absolute,
             "context-object-path")
        unit = Unit(tag, project, target, source, header, include, output, ())
        argv = (ctx.cmake, "-C", ctx.preload, "-S", source_dir, "-B", build,
                "-G", "Unix Makefiles") + tuple("-D" + key + "=" + value
                                              for key, value in ctx.tools)
        result.append(Plan(tag, source_dir, build, unit, argv))
    return tuple(result)


def cache_check(raw, ctx, plan):
    need(type(raw) is bytes and 0 < len(raw) <= 256 * 1024, "cache-extent")
    try:
        text = raw.decode("ascii")
    except UnicodeError:
        raise Hold("cache-text") from None
    need(text.endswith("\n") and "\r" not in text and "\0" not in text
         and all(ch == "\n" or 32 <= ord(ch) <= 126 for ch in text), "cache-text")
    values = {}
    for line in text.splitlines():
        if not line or line.startswith(("#", "//")):
            continue
        row = CACHE_LINE.fullmatch(line)
        need(row is not None, "cache-line")
        key, kind, value = row.groups()
        need(key not in values and len(values) < 2048, "cache-duplicate")
        values[key] = (kind, value)
    for key, expected in ctx.tools:
        need(key in values and values[key][0] in ("FILEPATH", "STRING", "UNINITIALIZED")
             and values[key][1] == expected, "cache-tool")
    for key, kind, expected in PROFILE_CACHE:
        equal(values.get(key), (kind, expected), "cache-profile")
    need(all(key not in values or values[key][1] == key + "-NOTFOUND"
             for key in OPTIONAL_ABSENT), "cache-optional-tool")
    project = plan.unit.project
    forbidden = set(FORBIDDEN) | {f"CMAKE_PROJECT_{project}_INCLUDE",
                                f"CMAKE_PROJECT_{project}_INCLUDE_BEFORE"}
    need(not forbidden.intersection(values)
         and not any(k.startswith("CMAKE_PROJECT_") and
                     k.endswith(("_INCLUDE", "_INCLUDE_BEFORE")) for k in values),
         "cache-injection")
    # Selected independent build directory, source and single config.
    for key, kind, expected in (
        ("CMAKE_HOME_DIRECTORY", "INTERNAL", plan.source_dir),
        ("CMAKE_CACHEFILE_DIR", "INTERNAL", plan.build),
        ("CMAKE_GENERATOR", "INTERNAL", "Unix Makefiles"),
        ("CMAKE_PROJECT_NAME", "STATIC", project),
        (project + "_SOURCE_DIR", "STATIC", plan.source_dir),
        (project + "_BINARY_DIR", "STATIC", plan.build),
    ):
        equal(values.get(key), (kind, expected), "cache-context")
    need("CMAKE_CONFIGURATION_TYPES" not in values, "cache-context")


def flags_checked(flags, expected, reason):
    need(type(flags) is tuple and len(flags) == len(expected)
         and set(flags) == set(expected), reason)
    return flags


def database(raw_db, ctx, plan, expected):
    unit = plan.unit
    row = array(document(raw_db), 1, "db-count")[0]
    keys(row, ("directory", "command", "file", "output"), reason="db-schema")
    full = ctx.root + "/" + unit.source
    equal(row["file"], full, "db-source")
    equal(row["directory"], plan.build, "db-directory")
    equal(row["output"], unit.output, "db-output")
    tokens = split_command(row["command"])
    include = "-I" + ctx.root + "/" + unit.include
    need(len(tokens) == 1 + 1 + len(expected) + 4, "db-command")
    equal(tokens[0], dict(ctx.tools)["CMAKE_CXX_COMPILER"], "db-compiler")
    equal(tokens[1], include, "db-include")
    equal(tokens[-4:], ("-o", unit.output, "-c", full), "db-tail")
    return flags_checked(tokens[2:-4], expected, "db-flags")


def target(obj, ctx, plan, flags):
    u = plan.unit
    keys(obj, ("codemodelVersion", "name", "type", "id", "paths", "artifacts",
               "sources", "compileGroups", "backtraceGraph", "sourceGroups",
               "nameOnDisk", "link"),
         ("backtrace", "dependencies", "objectDependencies", "orderDependencies"),
         "target-schema")
    for key, value in (("codemodelVersion", VERSION), ("name", u.target),
                       ("type", "EXECUTABLE"), ("id", target_id(u.target)),
                       ("paths", {"source": ".", "build": "."}),
                       ("artifacts", [{"path": u.target}]), ("nameOnDisk", u.target),
                       ("link", {"language": "CXX"})):
        equal(obj[key], value, "target-identity")
    count = check_graph(obj["backtraceGraph"])
    traces(obj, count)
    for field in ("dependencies", "objectDependencies", "orderDependencies"):
        if field in obj:
            equal(obj[field], [], "target-dependency")
    src = array(obj["sources"], 1, "target-source-count")[0]
    keys(src, ("path", "sourceGroupIndex", "compileGroupIndex"),
         ("backtrace", "backtraces"), "target-source")
    equal(src["path"], ctx.root + "/" + u.source, "target-source")
    equal(src["sourceGroupIndex"], 0, "target-source-group")
    equal(src["compileGroupIndex"], 0, "target-compile-index")
    traces(src, count)
    equal(obj["sourceGroups"], [{"name": "Source Files", "sourceIndexes": [0]}],
          "target-source-group")
    group = array(obj["compileGroups"], 1, "target-compile-group")[0]
    keys(group, ("language", "sourceIndexes", "compileCommandFragments",
                 "languageStandard", "includes"), reason="target-compile-group")
    equal(group["language"], "CXX", "target-language")
    equal(group["sourceIndexes"], [0], "target-compile-index")
    standard = keys(group["languageStandard"], ("standard",), ("backtraces",),
                    "target-language")
    equal(standard["standard"], "20", "target-language")
    traces(standard, count)
    inc = array(group["includes"], 1, "target-include")[0]
    keys(inc, ("path",), ("backtrace",), "target-include")
    equal(inc["path"], ctx.root + "/" + u.include, "target-include")
    traces(inc, count)
    fragments = group["compileCommandFragments"]
    need(type(fragments) is list and 1 <= len(fragments) <= len(flags),
         "target-flags")
    actual = []
    for fragment in fragments:
        keys(fragment, ("fragment",), ("backtrace",), "target-flags")
        traces(fragment, count)
        actual.extend(split_command(fragment["fragment"]))
    equal(tuple(actual), flags, "graph-join-flags")


def project_receipt(raw_db, raw_index, replies, cache, ctx, plan, expected):
    cache_check(cache, ctx, plan)
    flags = database(raw_db, ctx, plan, expected)
    need(type(replies) is dict and len(replies) == 3
         and all(type(name) is str and type(body) is bytes for name, body in replies.items()),
         "reply-roster")
    need(sum(len(body) for body in replies.values()) <= 1024 * 1024, "reply-budget")
    index = keys(document(raw_index), ("cmake", "objects", "reply"), reason="index-schema")
    info = keys(index["cmake"], ("version", "paths", "generator"), reason="index-schema")
    equal(info["version"], CMAKE_VERSION, "index-version")
    equal(info["generator"], {"name": "Unix Makefiles", "multiConfig": False},
          "index-generator")
    bin_dir = ctx.cmake.rsplit("/", 1)[0]
    equal(info["paths"], {"cmake": ctx.cmake, "ctest": bin_dir + "/ctest",
                          "cpack": bin_dir + "/cpack", "root": ctx.cmake_share},
          "index-stock")
    desc = array(index["objects"], 1, "index-objects")[0]
    keys(desc, ("kind", "version", "jsonFile"), reason="index-object")
    equal(desc["kind"], "codemodel", "index-object")
    equal(desc["version"], VERSION, "index-version")
    equal(index["reply"], {"codemodel-v2": desc}, "index-query")
    consumed = set()
    model = reply_document(replies, consumed, desc["jsonFile"], "codemodel-v2")
    keys(model, ("kind", "version", "paths", "configurations"), reason="model-schema")
    equal(model["kind"], "codemodel", "model-schema")
    equal(model["version"], VERSION, "model-version")
    equal(model["paths"], {"source": plan.source_dir, "build": plan.build}, "model-path")
    conf = array(model["configurations"], 1, "model-config")[0]
    keys(conf, ("name", "targets", "abstractTargets", "directories", "projects"),
         reason="model-config")
    equal(conf["name"], "", "model-config")
    equal(conf["abstractTargets"], [], "model-targets")
    d = array(conf["directories"], 1, "model-directory")[0]
    keys(d, ("source", "build", "projectIndex", "targetIndexes", "jsonFile",
             "minimumCMakeVersion"), reason="model-directory")
    for key, value in (("source", "."), ("build", "."), ("projectIndex", 0),
                       ("targetIndexes", [0]), ("minimumCMakeVersion", {"string": "3.22"})):
        equal(d[key], value, "model-directory")
    directory = reply_document(replies, consumed, d["jsonFile"], "directory-.")
    keys(directory, ("codemodelVersion", "paths", "installers", "backtraceGraph"),
         reason="model-directory")
    equal(directory["codemodelVersion"], VERSION, "model-version")
    equal(directory["paths"], {"source": ".", "build": "."}, "model-directory")
    equal(directory["installers"], [], "model-installation")
    check_graph(directory["backtraceGraph"])
    u = plan.unit
    equal(conf["projects"], [{"name": u.project, "directoryIndexes": [0],
                              "targetIndexes": [0]}], "model-project")
    t = array(conf["targets"], 1, "model-target")[0]
    keys(t, ("name", "id", "directoryIndex", "projectIndex", "jsonFile"),
         reason="model-target")
    for key, value in (("name", u.target), ("id", target_id(u.target)),
                       ("directoryIndex", 0), ("projectIndex", 0)):
        equal(t[key], value, "model-target")
    target(reply_document(replies, consumed, t["jsonFile"], "target-" + u.target),
           ctx, plan, flags)
    need(consumed == set(replies), "reply-join")
    return Unit(u.profile, u.project, u.target, u.source, u.header, u.include, u.output, flags)


def qualified(ctx, source_bodies, preload, cohorts):
    """Join both exact independent metadata collections. No I/O or authority."""
    selected = plans(ctx, source_bodies)
    need(type(preload) is bytes and preload == preload_body(), "preload-pin")
    need(type(cohorts) is tuple and len(cohorts) == len(selected), "cohort-count")
    result = []
    for plan, profile, cohort in zip(selected, PROFILES, cohorts):
        need(type(cohort) is tuple and len(cohort) == 4, "cohort-shape")
        result.append(project_receipt(*cohort, ctx, plan, profile[-1]))
    need(len({x.source for x in result}) == len({x.header for x in result}) == 2,
         "graph-local")
    return Receipt(tuple(result))
