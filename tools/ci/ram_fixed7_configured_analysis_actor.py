"""Original distinct one-shot fixed-seven configured analysis authority.

Historical configure-only metadata and direct source pulse are unchanged.
Current graph/stock/producer admission is separate; no build/upload/device.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

AUTHORITY = "EXACT_PRIOR_STOCK_CONFIGURED_ANALYSIS_ADMITTED"
ADMITTED = "EXACT_PRIOR_STOCK_CONFIGURED_ANALYSIS_ADMITTED"
MIB = 1024**2
GIB = 1024**3
HEAD = "0a1c93240a5c6c0b9af358e70381fd6f258204600653496cfb48342f69ee393d"
TREE = "ca3184e20cb6f818288a0b213debeea6673551626043eb8322ea8d5609094b05"
SOURCE_CAP = 512 * 1024
ROLE_CAP = 1024 * 1024
GATE = "tools/ci/ram_fixed7_configured_analysis_gate.py"
GATE_TEST = "tools/ci/test_ram_fixed7_configured_analysis_gate.py"
TRANSPORT = "tools/ci/ram_fixed7_stock_transport.py"
CALIBRATION = "tools/ci/clang_known_calibration.py"
OBSERVER = "tools/ci/fixed7_configure_receipt.py"
OBSERVER_TEST = "tools/ci/test_fixed7_configure_receipt.py"
CMAKE_SOURCE = "tools/ci/ram_fixed7_configure/CMakeLists.txt"
PLAN = "tools/ci/ram_fixed7_configured_analysis_plan.py"
PLAN_TEST = "tools/ci/test_ram_fixed7_configured_analysis_plan.py"
RUNNER = "tools/ci/ram_fixed7_configured_analysis_runner.py"
DIRECT_REF = "tools/ci/clang_ram_direct_analyzer.py"
MATERIAL = "tools/ci/clang_ram_direct_material.py"
POLICY = "tools/ci/clang_ram_direct_enrollment.json"
DEP = "tools/ci/clang_l0_dependency_report.py"
SARIF = "tools/ci/clang_sarif_observation.py"
SOURCE_PATHS = (
    ".gitattributes",
    ".github/workflows/flitz-ram-fixed7-configure-pulse.yml",
    ".github/workflows/flitz-ram-fixed7-configured-analysis-pulse.yml",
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
    "tools/ci/ram_fixed7_configured_analysis_actor.py",
    "tools/ci/ram_fixed7_configured_analysis_gate.py",
    "tools/ci/ram_fixed7_configured_analysis_plan.py",
    "tools/ci/ram_fixed7_configured_analysis_runner.py",
    "tools/ci/ram_fixed7_public_pulse.py",
    "tools/ci/ram_fixed7_stock_transport.py",
    "tools/ci/test_fixed7_configure_receipt.py",
    "tools/ci/test_ram_fixed7_configured_analysis_gate.py",
    "tools/ci/test_ram_fixed7_configured_analysis_plan.py",
    "tools/ci/test_ram_fixed7_public_pulse.py",
)
PROJECT_ROLES = (
    ("research/adaptive_page/adaptive_page.hpp", 12501, "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8", "e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9"),
    ("research/adaptive_page/adaptive_page_contract.cpp", 6146, "c12b30347086667cb6dd4eebdeffba3ebae98a5684bf3c4eb58397ac5831400d", "062dc3240341ffa1a24b0bf927a1a38389b0860a48c5e987aea4d428d7f2caa7"),
    ("research/adaptive_page/gpu_compact_predecessor.hpp", 9504, "9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f", "d9b82d28bd53d0c5718b2234b37c34ebc4162b8ee865f1679f8a85bed9bfb51f"),
    ("research/adaptive_page/gpu_compact_predecessor_contract.cpp", 10479, "245318b1308fedabf7588531c7d9e49597fb653791dbc8b5ab4447d5baca43b4", "3566ac0e0ced711684308f207cdf65bc2aa8b8817fc8dd67c26b1d157c56e7f1"),
    ("research/adaptive_page/link_peer.cpp", 354, "95ca9ee5c83db232ed96448e5bdc13bffd55463e0880a2caa8a2b43e760181c8", "5cbd05ff460b7fbe3ce4d2da5a07dce5b7b96192f35542a34155714957f0b255"),
    ("research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp", 23299, "6a03f2a5dc062558e0257a3d24ae24b484b14a244147d2431f2ecdfb811cb50a", "7fd34f46d4e54b85369ea56024a30f24e13c6faf43abd9f866df18e2df542c7b"),
    ("research/adaptive_page/owned_adaptive_arena.hpp", 13064, "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78", "d67ac631ffd10c3319004c95217249637b531a978c4609e20816f886a251cf79"),
    ("research/adaptive_page/owned_adaptive_arena_contract.cpp", 10746, "9da17e988c661e82418111678989efb270f7fc8170faa23a3c900e40ba5218ec", "0c6b7e1ffceb68b2fae4b55552b69bad557a924261a1602967f5785e21d12599"),
    ("research/adaptive_page/owned_adaptive_buffer.hpp", 13051, "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b", "cec30b6693aa1afd4bdfac9a5f2952f70fe691ffee2958fb72e45ea7f100f79d"),
    ("research/adaptive_page/owned_adaptive_buffer_contract.cpp", 9029, "daf375eff1d41d7ec796e9a675f2b03a36335aed279d5079cce3f3f01cbbb80d", "47a65edebd645b114cc4412a29f6f5af63a8420295acdc8286c4ae7ca56d6f27"),
    ("research/adaptive_page/owned_adaptive_page.hpp", 122892, "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd", "d1b07efc71f41c3245512486535a74951f7f872673ce01aba77ed7273775898e"),
    ("research/adaptive_page/owned_adaptive_page_contract.cpp", 73677, "213c8076e59fcbd07f765c466dbfc5f3ffec0df27d6cc3a591cefda689bb5c45", "902ede6c4b21e08e6c3d2c3fdb881cd0a8e89c5d5638c2c86d9983d39a92abd4"),
)
CONFIGURE_TOOLS = (
    "CMAKE_CXX_COMPILER", "CMAKE_MAKE_PROGRAM", "CMAKE_AR", "CMAKE_RANLIB",
    "CMAKE_CXX_COMPILER_AR", "CMAKE_CXX_COMPILER_RANLIB",
    "CMAKE_LINKER", "CMAKE_STRIP", "CMAKE_NM", "CMAKE_OBJDUMP",
    "CMAKE_OBJCOPY", "CMAKE_READELF", "CMAKE_ADDR2LINE",
)
SYSTEM_TOOLS = ("make", "strip", "nm", "objdump", "objcopy", "readelf", "addr2line", "ld", "as", "sh")
FIND_FLAGS = (
    "CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH", "CMAKE_FIND_USE_CMAKE_SYSTEM_PATH",
    "CMAKE_FIND_USE_CMAKE_PATH", "CMAKE_FIND_USE_CMAKE_ENVIRONMENT_PATH",
    "CMAKE_FIND_USE_INSTALL_PREFIX", "CMAKE_FIND_USE_PACKAGE_ROOT_PATH",
    "CMAKE_FIND_USE_PACKAGE_REGISTRY", "CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY",
)
CONFIGURE_FLAGS = (
    ("CMAKE_EXPORT_COMPILE_COMMANDS", "ON"),
    ("CMAKE_TRY_COMPILE_TARGET_TYPE", "STATIC_LIBRARY"),
    ("CMAKE_BUILD_TYPE", ""),
    ("CMAKE_CXX_FLAGS", ""),
    ("CMAKE_UNITY_BUILD", "OFF"),
) + tuple((name, "OFF") for name in FIND_FLAGS)
FORBIDDEN_CACHE = (
    "CMAKE_TOOLCHAIN_FILE", "CMAKE_PROJECT_INCLUDE", "CMAKE_PROJECT_INCLUDE_BEFORE",
    "CMAKE_PROJECT_TOP_LEVEL_INCLUDES", "CMAKE_PROJECT_flitz_ram_fixed7_INCLUDE",
    "CMAKE_PROJECT_flitz_ram_fixed7_INCLUDE_BEFORE", "CMAKE_CXX_COMPILER_LAUNCHER",
    "CMAKE_CXX_LINKER_LAUNCHER", "CMAKE_RULE_LAUNCH_COMPILE", "CMAKE_RULE_LAUNCH_LINK",
    "CMAKE_USER_MAKE_RULES_OVERRIDE", "CMAKE_USER_MAKE_RULES_OVERRIDE_CXX",
    "CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES", "CMAKE_SYSROOT", "CMAKE_CXX_COMPILER_TARGET",
    "CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN",
)
OPTIONAL_ABSENT = ("CMAKE_DLLTOOL", "CMAKE_TAPI", "CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS")
RECEIPT_FIELDS = ("schema", "run", "attempt", "head", "before", "tree", "before_tree",
                  "event_raw", "event_authority", "diff", "source")
HEX = re.compile(r"[a-f0-9]{64}\Z")
SAFE = re.compile(r"/[A-Za-z0-9._+/-]{1,511}\Z", re.ASCII)
REPLY_NAME = re.compile(r"[A-Za-z0-9_.-]{1,256}\.json\Z", re.ASCII)
CACHE_LINE = re.compile(r"([A-Za-z0-9_.+-]+):([A-Z_]+)=(.*)\Z", re.ASCII)
PHASE = "start"
DIRECT_STATE = "NOT_OBSERVED"
PURE_AUDIT_CLASS = "NONE"
OBSERVER_REASONS = frozenset((
    "backtrace-file",
    "backtrace-index",
    "backtrace-schema",
    "codemodel-v2",
    "context-path",
    "context-root",
    "context-stock",
    "context-type",
    "db-command",
    "db-command-tail",
    "db-compiler",
    "db-count",
    "db-directory",
    "db-flags",
    "db-output",
    "db-schema",
    "db-source",
    "graph-join",
    "graph-join-flags",
    "graph-local",
    "index-generator",
    "index-object",
    "index-objects",
    "index-query",
    "index-schema",
    "index-stock",
    "index-version",
    "json-budget",
    "json-duplicate",
    "json-extent",
    "json-number",
    "json-string",
    "json-syntax",
    "model-config",
    "model-directory",
    "model-installation",
    "model-path",
    "model-project",
    "model-schema",
    "model-target",
    "model-targets",
    "model-version",
    "reply-budget",
    "reply-content-name",
    "reply-count",
    "reply-join",
    "reply-name",
    "reply-schema",
    "target-",
    "target-artifact",
    "target-compile-group",
    "target-compile-index",
    "target-dependency",
    "target-flags",
    "target-generated",
    "target-id",
    "target-kind",
    "target-language",
    "target-link",
    "target-name",
    "target-path",
    "target-schema",
    "target-source",
    "target-source-count",
    "target-source-group",
    "target-version",
))
ACTOR_REASONS = frozenset((
    "actor-context",
    "actor-mode",
    "configured-material",
    "configured-current-repeat",
    "configured-plan",
    "configured-runner",
    "direct-group",
    "attestation-bundle",
    "attestation-online",
    "attestation-terminal",
    "attestation-token",
    "backtrace-file",
    "backtrace-index",
    "backtrace-schema",
    "cache-duplicate",
    "cache-extent",
    "cache-injection",
    "cache-line",
    "cache-optional-tool",
    "cache-profile",
    "cache-text",
    "cache-tool",
    "cmake-root",
    "codemodel-v2",
    "configure-context",
    "configure-direct",
    "configure-receipt",
    "configure-stderr",
    "configure-terminal",
    "configure-tools",
    "context-path",
    "context-root",
    "context-stock",
    "context-type",
    "db-command",
    "db-command-tail",
    "db-compiler",
    "db-count",
    "db-directory",
    "db-flags",
    "db-output",
    "db-schema",
    "db-source",
    "direct-context",
    "direct-unknown",
    "file-custody",
    "file-extent",
    "file-repeat",
    "final-repeat",
    "final-source-repeat",
    "final-stock-repeat",
    "fixed-runtime",
    "flitz-ram-fixed7-configure-",
    "graph-join",
    "graph-join-flags",
    "graph-local",
    "index-",
    "index-generator",
    "index-object",
    "index-objects",
    "index-query",
    "index-schema",
    "index-stock",
    "index-version",
    "json-budget",
    "json-duplicate",
    "json-extent",
    "json-number",
    "json-string",
    "json-syntax",
    "llvm-ar",
    "llvm-ranlib",
    "model-config",
    "model-directory",
    "model-installation",
    "model-path",
    "model-project",
    "model-schema",
    "model-target",
    "model-targets",
    "model-version",
    "observer-",
    "observer-schema",
    "private-path",
    "private-stage",
    "publisher-receipt",
    "publisher-transport",
    "pulse-context",
    "pulse-event",
    "pulse-event-path",
    "pulse-fields",
    "pulse-source",
    "pure-argv",
    "pure-audit",
    "pure-cache",
    "pure-cache-refusal",
    "pure-method-count",
    "pure-module",
    "pure-repeat",
    "pure-reply",
    "pure-reply-refusal",
    "pure-stock",
    "pure-stock-refusal",
    "pure-stderr",
    "pure-tests",
    "pure-token",
    "query-roster",
    "receipt-scope",
    "reply-budget",
    "reply-content-name",
    "reply-count",
    "reply-directory",
    "reply-extent",
    "reply-index",
    "reply-join",
    "reply-name",
    "reply-repeat",
    "reply-roster",
    "reply-schema",
    "root-authority",
    "root-custody",
    "root-path",
    "runtime-bundled-wheel",
    "runtime-custody",
    "runtime-path",
    "runtime-repeat",
    "selected-object-present",
    "selected-output-present",
    "source-admission",
    "source-extent",
    "source-gate",
    "source-import",
    "source-project",
    "source-roster",
    "stage-path",
    "stage-roster",
    "stage-source-repeat",
    "stage-write",
    "stock-extract",
    "stock-host",
    "stock-inventory",
    "stock-mark-file",
    "stock-mark-link",
    "stock-mark-owner",
    "stock-mark-path",
    "stock-mark-roster",
    "system-tool",
    "system-tool-path",
    "system-tool-protected",
    "target-",
    "target-artifact",
    "target-compile-group",
    "target-compile-index",
    "target-dependency",
    "target-flags",
    "target-generated",
    "target-id",
    "target-kind",
    "target-language",
    "target-link",
    "target-name",
    "target-path",
    "target-schema",
    "target-source",
    "target-source-count",
    "target-source-group",
    "target-version",
    "utf-8",
    "verifier-extract",
    "verifier-inventory",
    "work-deadline",
)) | {"observer-" + reason for reason in OBSERVER_REASONS}



class Hold(ValueError):
    """Fixed typed refusal; never raw provider values."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def native(body):
    return sha(b"blob " + str(len(body)).encode("ascii") + b"\0" + body)


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
            st.st_gid, st.st_size, st.st_ctime_ns, st.st_mtime_ns)


def safe(path):
    return (type(path) is str and SAFE.fullmatch(path) is not None
            and all(part not in ("", ".", "..") for part in path[1:].split("/")))


def rooted(value):
    need(safe(value), "root-path")
    path = Path(value)
    st = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISDIR(st.st_mode)
         and st.st_uid == os.geteuid() and not st.st_mode & 0o022, "root-custody")
    return path


def held(path, cap, single=True, owner=None, allow_empty=False):
    st = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode)
         and (not single or st.st_nlink == 1) and not st.st_mode & 0o7022
         and (owner is None or st.st_uid == owner)
         and (0 if allow_empty else 1) <= st.st_size <= cap, "file-custody")
    before = stamp(st)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        need(stamp(os.fstat(fd)) == before, "file-repeat")
        chunks = []
        left = st.st_size
        while left:
            body = os.read(fd, min(65536, left))
            need(bool(body), "file-extent")
            chunks.append(body)
            left -= len(body)
        need(os.read(fd, 1) == b"", "file-extent")
        body = b"".join(chunks)
        os.lseek(fd, 0, os.SEEK_SET)
        offset = 0
        while offset < len(body):
            part = os.read(fd, min(65536, len(body) - offset))
            need(bool(part) and part == body[offset:offset + len(part)], "file-repeat")
            offset += len(part)
        need(os.read(fd, 1) == b"" and stamp(os.fstat(fd)) == before
             and stamp(path.lstat()) == before, "file-repeat")
        return body, before
    finally:
        os.close(fd)


def runtime_pin():
    root = Path("/opt/hostedtoolcache/Python/3.15.3/x64")
    alias = Path(sys.executable)
    real = alias.resolve(strict=True)
    need(alias.parent == root / "bin" and alias.name in ("python", "python3", "python3.15")
         and real == root / "bin" / "python3.15", "runtime-path")
    body, mark = held(real, 32 * MIB, single=False)
    need(mark[4] in (0, os.geteuid()) and mark[5] in (0, os.getegid())
         and bool(mark[2] & 0o111), "runtime-custody")
    link = alias.lstat()
    need(link.st_uid in (0, os.geteuid()) and link.st_gid in (0, os.getegid())
         and (stat.S_ISLNK(link.st_mode) or stat.S_ISREG(link.st_mode)), "runtime-custody")
    wheel = root / "lib/python3.15/ensurepip/_bundled/pip-26.3-py3-none-any.whl"
    wheel_body, wheel_mark = held(wheel, 1950951)
    need(len(wheel_body) == 1950951
         and wheel_mark[4] in (0, os.geteuid()) and wheel_mark[5] in (0, os.getegid())
         and hashlib.sha1(b"blob 1950951\0" + wheel_body).hexdigest()
             == "9b9b4291019bbfad2a4df2d632613d4bddad2d24", "runtime-bundled-wheel")
    return len(body), sha(body), mark, stamp(link), len(wheel_body), sha(wheel_body), wheel_mark


def source_read(workspace):
    need(len(SOURCE_PATHS) == len(set(SOURCE_PATHS)) == 36, "source-roster")
    bodies, marks = {}, {}
    total = 0
    for name in SOURCE_PATHS:
        body, mark = held(workspace / name, SOURCE_CAP, owner=os.geteuid())
        total += len(body)
        need(total <= ROLE_CAP and b"\0" not in body and b"\r" not in body, "source-extent")
        bodies[name], marks[name] = body, mark
    return bodies, marks


def source_authority(bodies):
    need(set(bodies) == set(SOURCE_PATHS), "source-roster")
    rows = []
    for path in sorted(SOURCE_PATHS):
        raw = bodies[path]
        need(type(raw) is bytes and 0 < len(raw) <= SOURCE_CAP
             and b"\0" not in raw and b"\r" not in raw, "source-extent")
        rows.append(f"{path}\t100644\t{len(raw)}\t{sha(raw)}\t{native(raw)}\n")
    return sha("".join(rows).encode("ascii"))


def load_source(name, raw):
    need(name not in sys.modules and type(raw) is bytes and 0 < len(raw) <= SOURCE_CAP,
         "source-import")
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(raw, name + ".py", "exec", dont_inherit=True), module.__dict__)
    return module


def frozen_source_modules(raw):
    gate = load_source("ram_fixed7_configured_analysis_gate", raw[GATE])
    transport = load_source("ram_fixed7_stock_transport", raw[TRANSPORT])
    calibration = load_source("clang_known_calibration", raw[CALIBRATION])
    observer = load_source("fixed7_configure_receipt", raw[OBSERVER])
    material = load_source("clang_ram_direct_material", raw[MATERIAL])
    dep = load_source("clang_l0_dependency_report", raw[DEP])
    sarif = load_source("clang_sarif_observation", raw[SARIF])
    direct_ref = load_source("clang_ram_direct_analyzer", raw[DIRECT_REF])
    plan = load_source("ram_fixed7_configured_analysis_plan", raw[PLAN])
    runner = load_source("ram_fixed7_configured_analysis_runner", raw[RUNNER])
    need(set(gate.SOURCE_PATHS) == set(SOURCE_PATHS) and gate.BEFORE == HEAD
         and gate.BEFORE_TREE == TREE, "source-gate")
    for path, extent, digest, oid in PROJECT_ROLES:
        need((len(raw[path]), sha(raw[path]), native(raw[path])) == (extent, digest, oid),
             "source-project")
    return gate, transport, calibration, observer, plan, runner, direct_ref, material, dep, sarif


def write_fresh(path, body):
    need(type(body) is bytes and path.parent.resolve(strict=True) == path.parent
         and not os.path.lexists(path), "stage-path")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        cursor = 0
        while cursor < len(body):
            count = os.write(fd, body[cursor:])
            need(0 < count <= len(body) - cursor, "stage-write")
            cursor += count
        need(os.fstat(fd).st_size == len(body), "stage-write")
    finally:
        os.close(fd)


def stage_source(raw, source):
    source.mkdir(mode=0o700)
    for path, *_ in PROJECT_ROLES:
        role = source / path
        role.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_fresh(role, raw[path])
    write_fresh(source / "CMakeLists.txt", raw[CMAKE_SOURCE])
    return source_repeat(raw, source)


def source_repeat(raw, source):
    expected = {p for p, *_ in PROJECT_ROLES} | {"CMakeLists.txt"}
    actual, directories, pins = set(), set(), {}
    for directory, dirs, names in os.walk(source, followlinks=False):
        root = Path(directory)
        need(root.resolve(strict=True) == root and len(actual) + len(dirs) + len(names) <= 32,
             "stage-roster")
        need(all(not (root / name).is_symlink() for name in dirs + names), "stage-roster")
        for name in dirs:
            directories.add((root / name).relative_to(source).as_posix())
        for name in names:
            actual.add((root / name).relative_to(source).as_posix())
    need(actual == expected and directories == {"research", "research/adaptive_page"}, "stage-roster")
    for path in sorted(actual):
        body, stamp_value = held(source / path, SOURCE_CAP, owner=os.geteuid())
        want = raw[CMAKE_SOURCE] if path == "CMakeLists.txt" else raw[path]
        need(body == want and stat.S_IMODE(stamp_value[2]) == 0o400, "stage-source-repeat")
        pins[path] = stamp_value
    return pins


def system_tool(name):
    need(name in SYSTEM_TOOLS, "system-tool")
    alias = Path("/bin/sh" if name == "sh" else "/usr/bin/" + name)
    root = Path("/usr/bin")
    root_info = root.lstat()
    need(root.resolve(strict=True) == root and stat.S_ISDIR(root_info.st_mode)
         and root_info.st_uid == root_info.st_gid == 0 and not root_info.st_mode & 0o022,
         "system-tool-protected")
    alias_mark = alias.lstat()
    need(alias_mark.st_uid == alias_mark.st_gid == 0
         and (stat.S_ISLNK(alias_mark.st_mode) or stat.S_ISREG(alias_mark.st_mode)),
         "system-tool-protected")
    real = alias.resolve(strict=True)
    need(real.is_relative_to(Path("/usr/bin")) and real.parent == Path("/usr/bin"),
         "system-tool-path")
    raw, mark = held(real, 32 * MIB, single=False, owner=0)
    need(mark[5] == 0 and bool(mark[2] & 0o111) and not os.access(real, os.W_OK)
         and stamp(alias.lstat()) == stamp(alias_mark), "system-tool-protected")
    return str(alias), str(real), stamp(alias_mark), mark, len(raw), sha(raw)


def selected_marks(root, files):
    need(type(files) is dict and 0 < len(files) <= 100000, "stock-mark-roster")
    marks = {}
    for rel, item in sorted(files.items()):
        need(type(rel) is str and 0 < len(rel) <= 2048
             and not any(part in ("", ".", "..") for part in rel.split("/")), "stock-mark-path")
        path = root.joinpath(*rel.split("/"))
        info = path.lstat()
        need(path.parent.resolve(strict=True) == path.parent and info.st_uid == os.geteuid(), "stock-mark-owner")
        if "resolved" in item:
            need(stat.S_ISLNK(info.st_mode) and path.resolve(strict=True) == root / item["resolved"],
                 "stock-mark-link")
        else:
            need(stat.S_ISREG(info.st_mode) and path.resolve(strict=True) == path
                 and not info.st_mode & 0o7022 and info.st_size == item["bytes"], "stock-mark-file")
        marks[rel] = stamp(info)
    return marks


def checked_tools(llvm_root, llvm_files, cmake_root, cmake_files, calibration):
    ar = calibration.actor_path(llvm_root, "llvm-ar", llvm_files)
    ranlib = calibration.actor_path(llvm_root, "llvm-ranlib", llvm_files)
    clang = calibration.actor_path(llvm_root, "clang++", llvm_files)
    linker = calibration.actor_path(llvm_root, "ld.lld", llvm_files)
    cmake = calibration.actor_path(cmake_root, "cmake", cmake_files)
    # FileAPI records these aliases. Enroll their exact stock identities even
    # though this actor never invokes cpack or ctest.
    calibration.actor_path(cmake_root, "ctest", cmake_files)
    calibration.actor_path(cmake_root, "cpack", cmake_files)
    sys_tools = {name: system_tool(name) for name in SYSTEM_TOOLS}
    tools = dict(zip(CONFIGURE_TOOLS, (
        str(clang), sys_tools["make"][0], str(ar), str(ranlib), str(ar), str(ranlib),
        str(linker), sys_tools["strip"][0], sys_tools["nm"][0], sys_tools["objdump"][0],
        sys_tools["objcopy"][0], sys_tools["readelf"][0], sys_tools["addr2line"][0],
    ), strict=True))
    return str(cmake), tools, sys_tools


def configure_argv(cmake, source, build, tools):
    need(safe(cmake) and safe(source) and safe(build) and source != build
         and not source.startswith(build + "/") and not build.startswith(source + "/")
         and set(tools) == set(CONFIGURE_TOOLS)
         and all(safe(value) for value in tools.values()), "configure-context")
    need(tools["CMAKE_AR"] == tools["CMAKE_CXX_COMPILER_AR"]
         and tools["CMAKE_RANLIB"] == tools["CMAKE_CXX_COMPILER_RANLIB"]
         and tools["CMAKE_AR"].endswith("/llvm-ar")
         and tools["CMAKE_RANLIB"].endswith("/llvm-ranlib")
         and tools["CMAKE_CXX_COMPILER"].endswith("/clang++")
         and cmake.endswith("/cmake"), "configure-tools")
    args = [cmake, "-S", source, "-B", build, "-G", "Unix Makefiles"]
    args.extend("-D" + key + "=" + tools[key] for key in CONFIGURE_TOOLS)
    args.extend("-D" + key + "=" + value for key, value in CONFIGURE_FLAGS)
    return args


def cache_check(raw, tools):
    need(type(raw) is bytes and 0 < len(raw) <= SOURCE_CAP, "cache-extent")
    text = raw.decode("utf-8", "strict")
    need("\0" not in text and "\r" not in text, "cache-text")
    values = {}
    selected = set(CONFIGURE_TOOLS) | {k for k, _ in CONFIGURE_FLAGS} | set(OPTIONAL_ABSENT)
    selected |= set(FORBIDDEN_CACHE)
    for line in text.splitlines():
        if not line or line.startswith(("#", "//")):
            continue
        row = CACHE_LINE.fullmatch(line)
        need(row is not None, "cache-line")
        key, kind, value = row.groups()
        if key in selected:
            need(key not in values, "cache-duplicate")
            values[key] = (kind, value)
    for key in CONFIGURE_TOOLS:
        need(key in values and values[key][0] in ("FILEPATH", "STRING", "UNINITIALIZED")
             and values[key][1] == tools[key], "cache-tool")
    for key, value in CONFIGURE_FLAGS:
        need(key in values and values[key][0] in ("BOOL", "STRING", "UNINITIALIZED")
             and values[key][1] == value, "cache-profile")
    need(all(key not in values or values[key][1] == key + "-NOTFOUND"
             for key in OPTIONAL_ABSENT), "cache-optional-tool")
    need(not any(key in values for key in FORBIDDEN_CACHE), "cache-injection")


def reply_names(names):
    need(type(names) is tuple and len(names) == len(set(names)) == 8
         and all(type(name) is str and REPLY_NAME.fullmatch(name) is not None
                 and not name.startswith(".") for name in names), "reply-roster")
    indexes = tuple(name for name in names if name.startswith("index-"))
    need(len(indexes) == 1, "reply-index")
    return indexes[0], tuple(name for name in names if name != indexes[0])


def observe_config(build, source, compiler, cmake, cmake_root, tools, observer):
    reply = build / ".cmake" / "api" / "v1" / "reply"
    need(reply.resolve(strict=True) == reply and reply.is_dir(), "reply-directory")
    names = []
    with os.scandir(reply) as iterator:
        for entry in iterator:
            need(len(names) < 8, "reply-roster")
            names.append(entry.name)
    index_name, body_names = reply_names(tuple(sorted(names)))
    cache, cache_mark = held(build / "CMakeCache.txt", SOURCE_CAP, owner=os.geteuid())
    cache_check(cache, tools)
    db, db_mark = held(build / "compile_commands.json", 256 * 1024, owner=os.geteuid())
    index, index_mark = held(reply / index_name, 256 * 1024, owner=os.geteuid())
    bodies, marks = {}, {}
    total = 0
    for name in body_names:
        body, mark = held(reply / name, 256 * 1024, owner=os.geteuid())
        total += len(body)
        need(total <= MIB, "reply-extent")
        bodies[name], marks[name] = body, mark
    context = observer.Context(str(source), str(build), compiler, cmake, cmake_root)
    try:
        result = observer.qualified(db, index, bodies, context)
    except observer.Hold as error:
        reason = error.args[0] if len(error.args) == 1 else None
        need(type(reason) is str and reason in OBSERVER_REASONS, "observer-schema")
        raise Hold("observer-" + reason) from None
    need(result.configure_only is True and result.analysis_authority is False
         and len(result.units) == 7 and len(result.targets) == 5
         and len({path for role in result.units for path in role.local_roles}) == 12
         and sum(len(role.local_roles) for role in result.units) == 23, "receipt-scope")
    for role in result.units:
        need(not os.path.lexists(build / role.output), "selected-object-present")
    for name in result.targets:
        need(not os.path.lexists(build / name), "selected-output-present")
    need(held(build / "CMakeCache.txt", SOURCE_CAP, owner=os.geteuid()) == (cache, cache_mark)
         and held(build / "compile_commands.json", 256 * 1024, owner=os.geteuid()) == (db, db_mark)
         and held(reply / index_name, 256 * 1024, owner=os.geteuid()) == (index, index_mark),
         "reply-repeat")
    for name in body_names:
        need(held(reply / name, 256 * 1024, owner=os.geteuid()) == (bodies[name], marks[name]), "reply-repeat")
    with os.scandir(reply) as iterator:
        repeated = []
        for entry in iterator:
            need(len(repeated) < 8, "reply-repeat")
            repeated.append(entry.name)
    need(sorted(repeated) == sorted(names), "reply-repeat")
    summary = {
        "targets": len(result.targets), "compile_db": len(result.units),
        "local_roles": len({path for role in result.units for path in role.local_roles}),
        "local_occurrences": sum(len(role.local_roles) for role in result.units),
        "reply_roles": len(bodies) + 1, "reply_bytes": total + len(index),
        "compile_db_bytes": len(db), "compile_db_sha256": sha(db),
        "index_sha256": sha(index),
        "reply_digest": sha("".join(f"{name}\t{len(bodies[name])}\t{sha(bodies[name])}\n"
                                    for name in sorted(bodies)).encode("ascii")),
        "analysis_authority": False, "selected_target_build": False,
    }
    # The actual original private bytes and marks remain owned until all
    # separately admitted selected commands and final repeats complete.
    snapshot = (context, (cache, cache_mark), (db, db_mark), (index_name, index, index_mark),
                tuple((name, bodies[name], marks[name]) for name in sorted(bodies)))
    return summary, snapshot


def direct(argv, cwd, environment, deadline, cap_out, cap_err):
    """One bounded direct, dual natural EOF. Never kill or infer descendants."""
    global DIRECT_STATE
    need(DIRECT_STATE in ("NOT_OBSERVED", "KNOWN"), "direct-unknown")
    DIRECT_STATE = "NOT_OBSERVED"
    need(time.monotonic() < deadline and type(argv) is list and argv and safe(argv[0])
         and cwd.resolve(strict=True) == cwd, "direct-context")
    DIRECT_STATE = "UNKNOWN"
    proc = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            close_fds=True, start_new_session=True)
    result = [bytearray(), bytearray()]
    streams = (proc.stdout, proc.stderr)
    try:
        with selectors.DefaultSelector() as selector:
            for index, file in enumerate(streams):
                os.set_blocking(file.fileno(), False)
                selector.register(file, selectors.EVENT_READ, index)
            while selector.get_map() or proc.poll() is None:
                remaining = deadline - time.monotonic()
                need(remaining > 0, "direct-unknown")
                if not selector.get_map():
                    time.sleep(min(0.01, remaining))
                    continue
                for item, _ in selector.select(min(0.1, remaining)):
                    index = item.data
                    try:
                        body = os.read(item.fileobj.fileno(), 65536)
                    except BlockingIOError:
                        continue
                    if not body:
                        selector.unregister(item.fileobj)
                    else:
                        cap = cap_out if index == 0 else cap_err
                        need(len(body) <= cap - len(result[index]), "direct-unknown")
                        result[index].extend(body)
        rc = proc.wait(timeout=0)
        need(type(rc) is int and time.monotonic() <= deadline, "direct-unknown")
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise Hold("direct-group")
    finally:
        # Closing local pipes is not a child or process-tree retirement claim.
        for file in streams:
            file.close()
    DIRECT_STATE = "KNOWN"
    need(rc >= 0, "direct-unknown")
    return rc, bytes(result[0]), bytes(result[1])


# CMake v4.5.2 cmake::RunCheckForUnusedVariables and cmMessenger produce
# this one non-author diagnostic with sorted explicit CLI keys. This observer
# recognizes only its complete plain C-locale shape, never permits stderr.
UNUSED_CLI_HEADER = (
    b"CMake Warning (unused-cli):\n"
    b"  Manually-specified variables were not used by the project:\n\n"
)


def configure_stderr_class(error):
    # The direct observer has already bounded both complete streams. This is
    # a closed diagnostic classification, not a recovery or admission rule.
    names = tuple(sorted(CONFIGURE_TOOLS + tuple(key for key, _ in CONFIGURE_FLAGS)))
    prefix = UNUSED_CLI_HEADER
    suffix = b"\n\n\n"
    unknown = ("UNRECOGNIZED", 0, 0)
    if type(error) is not bytes or len(error) > 256 * 1024:
        return unknown
    if not error:
        return ("EMPTY", 0, 0)
    if not error.startswith(prefix) or not error.endswith(suffix):
        return unknown
    middle = error[len(prefix):-len(suffix)]
    if not middle:
        return unknown
    index = {b"    " + key.encode("ascii"): pos for pos, key in enumerate(names)}
    rows = middle.split(b"\n")
    if len(rows) > len(names):
        return unknown
    previous = -1
    mask = 0
    for row in rows:
        number = index.get(row, -1)
        if number <= previous:
            return unknown
        mask |= 1 << number
        previous = number
    return ("UNUSED_EXPLICIT_CACHE_VARIABLES", len(rows), mask)


def configure_stderr_receipt(output, error):
    category, count, mask = configure_stderr_class(error)
    return {
        "marker": "FLITZ_RAM_FIXED7_CONFIGURE_STDERR_DIAGNOSTIC_R4",
        "state": "HOLD", "class": category, "explicit_variable_count": count,
        "explicit_variable_mask": mask, "stdout_bytes": len(output),
        "stdout_sha256": sha(output), "stderr_bytes": len(error),
        "stderr_sha256": sha(error), "direct_natural": True, "dual_eof": True,
        "descendants": "UNASSESSED", "final_repeat": False,
        "configure_metadata": False, "selected_target_build": False,
        "analysis_authority": False, "successor": False,
    }


def pure_stderr_controls():
    # Fixed independent literals for actual producer formatting; controls do
    # not reconstruct a provider warning from any acquired user/platform data.
    names = tuple(sorted(CONFIGURE_TOOLS + tuple(key for key, _ in CONFIGURE_FLAGS)))
    lead = (
        b"CMake Warning (unused-cli):\n"
        b"  Manually-specified variables were not used by the project:\n\n"
    )
    tail = b"\n\n\n"
    one = lead + b"    CMAKE_ADDR2LINE" + tail
    two = lead + b"    CMAKE_ADDR2LINE\n    CMAKE_AR" + tail
    all_rows = lead + b"\n".join(b"    " + key.encode("ascii") for key in names) + tail
    need(len(names) == 26 and names[:2] == ("CMAKE_ADDR2LINE", "CMAKE_AR")
         and configure_stderr_class(b"") == ("EMPTY", 0, 0)
         and configure_stderr_class(one) == ("UNUSED_EXPLICIT_CACHE_VARIABLES", 1, 1)
         and configure_stderr_class(two) == ("UNUSED_EXPLICIT_CACHE_VARIABLES", 2, 3)
         and configure_stderr_class(all_rows) == ("UNUSED_EXPLICIT_CACHE_VARIABLES", 26, (1 << 26) - 1),
         "pure-stderr")
    malformed = (
        b"unclassified stderr\n",
        one.replace(b"(unused-cli)", b"(author)"),
        one.replace(b"\n", b"\r\n"),
        one[:-1],
        one + b"\n",
        lead + tail,
        lead + b"    CMAKE_UNKNOWN" + tail,
        lead + b"    CMAKE_ADDR2LINE\n    CMAKE_ADDR2LINE" + tail,
        lead + b"    CMAKE_AR\n    CMAKE_ADDR2LINE" + tail,
        one.replace(b"    CMAKE_ADDR2LINE", b"   CMAKE_ADDR2LINE"),
        one.replace(b"CMAKE_ADDR2LINE", b"CMAKE_ADDR2LINE=/private"),
        one + b"unexpected follow-up\n",
        one.replace(b"CMAKE_ADDR2LINE", b"CMAKE_ADDR2LINE\x00"),
        b"x" * (256 * 1024 + 1),
    )
    for item in malformed:
        need(configure_stderr_class(item) == ("UNRECOGNIZED", 0, 0), "pure-stderr")
    receipt = configure_stderr_receipt(b"synthetic\n", two)
    need(receipt["state"] == "HOLD" and receipt["class"] == "UNUSED_EXPLICIT_CACHE_VARIABLES"
         and receipt["explicit_variable_count"] == 2 and receipt["explicit_variable_mask"] == 3
         and receipt["stdout_bytes"] == 10 and receipt["stdout_sha256"] == sha(b"synthetic\n")
         and receipt["stderr_bytes"] == len(two) and receipt["stderr_sha256"] == sha(two)
         and receipt["direct_natural"] and receipt["dual_eof"]
         and not any(receipt[key] for key in (
             "final_repeat", "configure_metadata", "selected_target_build",
             "analysis_authority", "successor")), "pure-stderr")
    return {"stderr_positive": 4, "stderr_unrecognized": len(malformed), "stderr_receipt": 1}


def pure_controls(stock):
    rows = {
        "prefix/bin/clang++": ("file", 3, 0o755, ""),
        "prefix/bin/llvm-ar": ("file", 5, 0o755, ""),
        "prefix/bin/llvm-ranlib": ("sym", 0, 0o777, "llvm-ar"),
        "prefix/lib/libx.so": ("file", 7, 0o644, ""),
        "prefix/bin/extra": ("file", 11, 0o755, ""),
        "prefix/LICENSE.txt": ("file", 13, 0o644, ""),
    }
    selected, total = stock.publisher_selection(rows, "prefix", "llvm")
    need(selected == set(rows) - {"prefix/bin/extra", "prefix/LICENSE.txt"} and total == 15, "pure-stock")
    selected, total = stock.publisher_selection(rows, "prefix", "cmake")
    need(selected == set(rows) and total == 39, "pure-stock")
    bad = []
    for missing in ("prefix/bin/llvm-ar", "prefix/bin/llvm-ranlib"):
        value = dict(rows)
        del value[missing]
        bad.append(value)
    value = dict(rows)
    value["prefix/bin/llvm-ranlib"] = ("dir", 0, 0o755, "")
    bad.append(value)
    value = dict(rows)
    value["prefix/bin/llvm-ranlib"] = ("sym", 0, 0o777, "../../../other")
    bad.append(value)
    value = dict(rows)
    value["prefix/bin/llvm-ranlib"] = ("sym", 0, 0o777, "missing")
    bad.append(value)
    value = dict(rows)
    del value["prefix/bin/llvm-ranlib"]
    value["prefix/bin/other/llvm-ranlib"] = ("file", 1, 0o755, "")
    bad.append(value)
    for value in bad:
        try:
            stock.publisher_selection(value, "prefix", "llvm")
        except ValueError:
            pass
        else:
            raise Hold("pure-stock-refusal")
    tools = dict(zip(CONFIGURE_TOOLS, (
        "/tool/clang++", "/usr/bin/make", "/tool/llvm-ar", "/tool/llvm-ranlib",
        "/tool/llvm-ar", "/tool/llvm-ranlib", "/tool/ld.lld", "/usr/bin/strip", "/usr/bin/nm",
        "/usr/bin/objdump", "/usr/bin/objcopy", "/usr/bin/readelf", "/usr/bin/addr2line",
    ), strict=True))
    args = configure_argv("/tool/cmake", "/src", "/build", tools)
    need(args[:7] == ["/tool/cmake", "-S", "/src", "-B", "/build", "-G", "Unix Makefiles"]
         and len(args) == 7 + len(CONFIGURE_TOOLS) + len(CONFIGURE_FLAGS)
         and "--build" not in args and "--install" not in args, "pure-argv")
    lines = [f"{k}:FILEPATH={v}" for k, v in tools.items()]
    lines += [f"{k}:STRING={v}" for k, v in CONFIGURE_FLAGS]
    raw = ("\n".join(lines) + "\n").encode("ascii")
    cache_check(raw, tools)
    for variant, reason in (
        (raw + lines[0].encode("ascii") + b"\n", "cache-duplicate"),
        (raw.replace(b"/tool/llvm-ar", b"/foreign/ar", 1), "cache-tool"),
        (raw.replace(b"CMAKE_EXPORT_COMPILE_COMMANDS:STRING=ON", b"CMAKE_EXPORT_COMPILE_COMMANDS:STRING=OFF"), "cache-profile"),
        (raw + b"CMAKE_DLLTOOL:FILEPATH=/foreign/dlltool\n", "cache-optional-tool"),
        (raw + b"CMAKE_TOOLCHAIN_FILE:FILEPATH=/foreign/toolchain\n", "cache-injection"),
    ):
        try:
            cache_check(variant, tools)
        except Hold as error:
            need(str(error) == reason, "pure-cache")
        else:
            raise Hold("pure-cache-refusal")
    names = ("index-x.json",) + tuple(f"body-{i}.json" for i in range(7))
    need(reply_names(names) == (names[0], names[1:]), "pure-reply")
    for variant in (names[:-1], (*names[:-1], names[0]), (*names[:-1], "../x.json"),
                    (*names[:-1], "index-y.json")):
        try:
            reply_names(variant)
        except Hold:
            pass
        else:
            raise Hold("pure-reply-refusal")
    return {"stock_positive": 2, "stock_refused": len(bad), "argv_positive": 1,
            "cache_positive": 1, "cache_refused": 5, "reply_positive": 1, "reply_refused": 4,
            **pure_stderr_controls()}


def private_environment(home, work, path):
    return {"PATH": str(path), "HOME": str(home), "TMPDIR": str(work),
            "LANG": "C", "LC_ALL": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}


def source_and_event():
    workspace = rooted(os.environ["GITHUB_WORKSPACE"])
    temporary = rooted(os.environ["RUNNER_TEMP"])
    need(not workspace.is_relative_to(temporary) and not temporary.is_relative_to(workspace),
         "workspace")
    raw, marks = source_read(workspace)
    receipt = {key: os.environ["PULSE_" + key.upper()] for key in RECEIPT_FIELDS}
    need(receipt["before"] == HEAD and receipt["before_tree"] == TREE
         and receipt["attempt"] == "1" and all(HEX.fullmatch(receipt[k]) is not None
                                               for k in RECEIPT_FIELDS[3:]), "pulse-fields")
    need(receipt["source"] == source_authority(raw), "pulse-source")
    gate, stock, calibration, observer, plan, runner, direct_ref, material, dep, sarif = frozen_source_modules(raw)
    head, run = gate.context(os.environ)
    need((receipt["schema"], receipt["head"], receipt["run"]) == (gate.SCHEMA, head, run),
         "pulse-context")
    event = Path(os.environ["GITHUB_EVENT_PATH"])
    need(event.is_relative_to(temporary), "pulse-event-path")
    event_body, event_mark = held(event, 4 * MIB, owner=os.geteuid())
    authority = gate.event_claim(event_body, head, HEAD)["authority"]
    need(receipt["event_raw"] == sha(event_body) and receipt["event_authority"] == authority,
         "pulse-event")
    return (workspace, temporary, raw, marks, event, event_body, event_mark, gate, stock,
            calibration, observer, plan, runner, direct_ref, material, dep, sarif, receipt)


def configured_analysis(token):
    global PHASE
    PHASE = "authority"
    need(AUTHORITY == ADMITTED, "root-authority")
    need(type(token) is str and 0 < len(token) <= 4096 and "GITHUB_TOKEN" not in os.environ,
         "attestation-token")
    PHASE = "stock-host"
    py_runtime = runtime_pin()
    print(f"FLITZ_RAM_FIXED7_BUNDLED_WHEEL bytes={py_runtime[4]} sha256={py_runtime[5]} "
          "native_sha1=9b9b4291019bbfad2a4df2d632613d4bddad2d24 repeat=YES", flush=True)
    PHASE = "source-admission"
    (workspace, temporary, raw, marks, event, event_body, event_mark,
     gate, stock, calibration, observer, plan_model, runner, direct_ref, material, dep, sarif,
     admission) = source_and_event()
    stock.hosted()
    PHASE = "pure"
    pure = run_pure(raw, stock, runner)
    need(source_read(workspace) == (raw, marks)
         and held(event, 4 * MIB, owner=os.geteuid()) == (event_body, event_mark), "pure-repeat")
    need(runtime_pin() == py_runtime, "runtime-repeat")
    deadline = time.monotonic() + 3600
    work = Path(tempfile.mkdtemp(prefix="flitz-ram-fixed7-configured-analysis-", dir=temporary))
    need(work.resolve(strict=True) == work, "private-stage")
    home, scratch, path, source, build, cwd, gh_home, gh_tmp, git_home, git_tmp, reports = (
        work / name for name in ("home", "tmp", "path", "source", "build", "cwd", "gh-home", "gh-tmp",
                                 "git-home", "git-tmp", "reports"))
    for directory in (home, scratch, path, build, cwd, gh_home, gh_tmp, git_home, git_tmp, reports):
        directory.mkdir(mode=0o700)
    initial_source = stage_source(raw, source)
    query = build / ".cmake" / "api" / "v1" / "query" / "codemodel-v2"
    query.parent.mkdir(mode=0o700, parents=True)
    write_fresh(query, b"")
    query_pin = held(query, 1, owner=os.geteuid(), allow_empty=True)
    need(query_pin[0] == b"", "query")
    need(set(os.listdir(build)) == {".cmake"} and set(os.listdir(query.parent)) == {"codemodel-v2"},
         "query-roster")
    need(all(not os.listdir(directory) for directory in
             (path, home, scratch, cwd, gh_home, gh_tmp, git_home, git_tmp, reports)), "private-stage")
    # Fresh exact current conventional census before any stock acquisition.
    tracking = os.environ.get("RUNNER_TRACKING_ID")
    need(type(tracking) is str and 0 < len(tracking) <= 4096 and "\0" not in tracking,
         "configured-material")
    git_env = {"HOME": str(git_home), "TMPDIR": str(git_tmp), "PATH": "/usr/bin:/bin",
               "LC_ALL": "C", "LANG": "C", "RUNNER_TRACKING_ID": tracking,
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
               "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0",
               "GIT_NO_REPLACE_OBJECTS": "1", "GIT_OPTIONAL_LOCKS": "0"}

    def current_material():
        # Prior read-only Git transport only, its private temporary-file
        # default scoped to this exact actor and restored after reobservation.
        previous_tempdir = tempfile.tempdir
        tempfile.tempdir = str(git_tmp)
        try:
            return direct_ref.observe_current(workspace, admission["head"], git_env, raw[POLICY], material)
        finally:
            tempfile.tempdir = previous_tempdir

    PHASE = "configured-material"
    manifest, conventional_bodies = current_material()
    selection = material.selected_material(manifest, raw[POLICY], admission["head"], admission["tree"])
    project = {name: {"bytes": row["bytes"], "sha256": row["sha256"]} for name, row in selection.items()}
    expected_project = {name: {"bytes": extent, "sha256": digest}
                        for name, extent, digest, _ in PROJECT_ROLES}
    kinds = {kind: sum(row["kind"] == kind for row in manifest["source_roles"])
             for kind in ("CXX_TU", "CXX_HEADER", "HLSL")}
    need(len(conventional_bodies) == len(manifest["source_roles"]) == 60
         and kinds == {"CXX_TU": 31, "CXX_HEADER": 26, "HLSL": 3}
         and manifest["selected_roles"] == 12 and manifest["unassessed_roles"] == 48
         and manifest["selected_direct_units"] == 7 and project == expected_project
         and all(conventional_bodies[name] == raw[name] for name in project)
         and all(selection[name]["git_sha256"] == digest for name, _, _, digest in PROJECT_ROLES),
         "configured-material")
    material_raw = material.canonical_json(manifest)
    material_path = work / "material.json"
    write_fresh(material_path, material_raw)
    material_held = held(material_path, material.MAX_POLICY_BYTES, owner=os.geteuid())
    need(material_held[0] == material_raw and not os.listdir(git_tmp), "configured-material")
    print("FLITZ_RAM_CONFIGURED_MATERIAL roles=60 tu=31 headers=26 hlsl=3 selected_local=12 "
          "selected_tu=7 outside_local_roles=48 native_sha256=YES analyzer=NO", flush=True)
    # Only the four exact previously admitted publisher inputs. Each prior
    # download helper performs one transfer with narrow redirect and exact bytes.
    assets = (
        ("gh.tar.gz", calibration.GH), ("llvm.jsonl", calibration.LLVM_BUNDLE),
        (calibration.LLVM_NAME, calibration.LLVM),
        ("cmake.tar.gz", (stock.ARTIFACTS[("cmake", "linux")][1],
                         *stock.ARTIFACTS[("cmake", "linux")][2:])),
    )
    files = {}
    PHASE = "publisher-transport"
    for name, pin in assets:
        need(time.monotonic() < deadline, "work-deadline")
        actual, record = stock.download_with_retry(pin[0], work / name, pin[1], pin[2])
        need(actual == work / name and record == {"url": pin[0], "bytes": pin[1],
                                                "sha256": pin[2], "download_attempts": 1},
             "publisher-receipt")
        stock.exact_file(actual, pin[1:])
        files[name] = (actual, pin)
    PHASE = "verifier-extract"
    gh, gh_meta = calibration.extract_gh(stock, files["gh.tar.gz"][0], work)
    gh_pins = {name:held(work / name, 80 * MIB, owner=os.geteuid()) for name in ("gh", "gh-LICENSE")}
    need(all({"bytes":len(body), "sha256":sha(body)} == gh_meta[name]
             for name, (body, _) in gh_pins.items()), "verifier-inventory")
    # Existing prior exact CLI/attestation argument grammar only. Token is
    # present only in this isolated child environment, never CMake or compiler.
    gh_env = private_environment(gh_home, gh_tmp, "/usr/bin:/bin") | {
        "GH_TOKEN": token, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
        "GH_CONFIG_DIR": str(gh_home),
    }
    attested = []
    for bundle in (None, files["llvm.jsonl"][0]):
        PHASE = "attestation-online" if bundle is None else "attestation-bundle"
        need(time.monotonic() < deadline, "work-deadline")
        args = [str(x) for x in calibration.attestation_args(gh, files[calibration.LLVM_NAME][0], bundle)]
        rc, output, error = direct(args, work, gh_env, min(deadline, time.monotonic() + 180),
                                   16 * MIB, 16 * MIB)
        need(rc == 0, "attestation-terminal")
        calibration.verified_subject(output)
        attested.append({"stdout_bytes":len(output),"stdout_sha256":sha(output),
                         "stderr_bytes":len(error),"stderr_sha256":sha(error)})
    del gh_env, token
    PHASE = "stock-extract"
    llvm_root, llvm_meta = stock.extract_tar(files[calibration.LLVM_NAME][0], work / "llvm", "llvm")
    cmake_root, cmake_meta = stock.extract_tar(files["cmake.tar.gz"][0], work / "cmake", "cmake")
    PHASE = "stock-inventory"
    llvm_files = calibration.inventory(llvm_root, llvm_meta)
    cmake_files = calibration.inventory(cmake_root, cmake_meta)
    llvm_marks, cmake_marks = selected_marks(llvm_root, llvm_files), selected_marks(cmake_root, cmake_files)
    cmake, tools, systems = checked_tools(llvm_root, llvm_files, cmake_root, cmake_files, calibration)
    cmake_share = cmake_root / "share" / "cmake-4.5"
    need(cmake_share.resolve(strict=True) == cmake_share and cmake_share.is_dir(), "cmake-root")
    need(all(not os.listdir(directory) for directory in (path, home, scratch, cwd)), "private-path")
    configure = configure_argv(cmake, str(source), str(build), tools)
    # Fixed private empty PATH and exact explicit tools. CMake's own stock
    # compiler-ID/try-compile probes are permitted; selected targets are not.
    env = private_environment(home, scratch, path)
    PHASE = "configure-direct"
    rc, output, error = direct(configure, cwd, env, min(deadline, time.monotonic() + 180),
                               256 * 1024, 256 * 1024)
    need(rc == 0, "configure-terminal")
    if error:
        print(json.dumps(configure_stderr_receipt(output, error), sort_keys=True,
                         separators=(",", ":"), ensure_ascii=True), flush=True)
    need(not error, "configure-stderr")
    PHASE = "configure-receipt"
    observed, snapshot = observe_config(build, source, tools["CMAKE_CXX_COMPILER"], cmake,
                                        str(cmake_share), tools, observer)
    print("FLITZ_RAM_CONFIGURED_METADATA_OBSERVED targets=5 compile_db=7 local_roles=12 "
          "local_occurrences=23 reply_roles=8 configure_only=YES analysis_authority=NO "
          f"compile_db_sha256={observed['compile_db_sha256']} index_sha256={observed['index_sha256']}", flush=True)
    context, _cache, database, index_row, reply_rows = snapshot
    replies = {name: body for name, body, _ in reply_rows}
    PHASE = "configured-plan"
    plan = plan_model.qualified_plan(database[0], index_row[1], replies, context, str(reports))
    admitted_profile = [(role["source"], tuple(role["local_dependencies"])) for role in manifest["direct_profile"]]
    need(plan.graph.analysis_authority is False and plan.graph.configure_only is True
         and plan.execution_authority is False and plan.selected_target_build is False
         and sorted((unit.relative, unit.local_roles) for unit in plan.units) == sorted(admitted_profile),
         "configured-plan")
    aliases = {name: str(calibration.actor_path(llvm_root, name, llvm_files)) for name in ("clang", "clang++")}
    need(aliases["clang++"] == tools["CMAKE_CXX_COMPILER"], "configured-plan")

    def repeat_current():
        need(time.monotonic() < deadline and source_repeat(raw, source) == initial_source
             and source_read(workspace) == (raw, marks)
             and held(event, 4 * MIB, owner=os.geteuid()) == (event_body, event_mark)
             and held(query, 1, owner=os.geteuid(), allow_empty=True) == query_pin
             and held(material_path, material.MAX_POLICY_BYTES, owner=os.geteuid()) == material_held
             and not os.listdir(path) and not os.listdir(cwd), "configured-current-repeat")
        repeated_observed, repeated_snapshot = observe_config(build, source, tools["CMAKE_CXX_COMPILER"],
                                                              cmake, str(cmake_share), tools, observer)
        need(repeated_observed == observed and repeated_snapshot == snapshot, "configured-current-repeat")
        plan_model.rejoin(plan, database[0], index_row[1], replies, context, str(reports))
        for name, alias in aliases.items():
            value = calibration.actor_path(llvm_root, name, llvm_files)
            real = value.resolve(strict=True)
            need(str(value) == alias and stamp(value.lstat()) == llvm_marks["bin/" + name]
                 and stamp(real.lstat()) == llvm_marks[real.relative_to(llvm_root).as_posix()],
                 "configured-current-repeat")

    repeat_current()
    PHASE = "configured-analysis"
    analysis_env = {**env, "NO_COLOR": "1", "RUNNER_TRACKING_ID": tracking}
    try:
        analysis = runner.run_selected(plan, aliases, analysis_env, project, llvm_root, llvm_files,
                                       repeat_current, calibration, dep, sarif, direct_ref, deadline)
    except (runner.RunHold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            RecursionError, RuntimeError) as error:
        reason = error.args[0] if type(error) is runner.RunHold and len(error.args) == 1 else None
        predicate = reason if type(reason) is str and reason in runner.POINTS else "fixed-runtime"
        print(f"FLITZ_RAM_CONFIGURED_ANALYSIS_HOLD phase={runner.PHASE} ordinal={runner.ORDINAL} "
              f"predicate={predicate} direct={runner.DIRECT_STATE} successor=NO", flush=True)
        raise Hold("configured-runner") from None
    PHASE = "final-repeat"
    repeated_manifest, repeated_bodies = current_material()
    material.verify_reobservation(material_raw, repeated_manifest)
    need(repeated_manifest == manifest and repeated_bodies == conventional_bodies
         and held(material_path, material.MAX_POLICY_BYTES, owner=os.geteuid()) == material_held
         and not os.listdir(git_tmp), "configured-current-repeat")
    repeat_current()
    need(source_repeat(raw, source) == initial_source
         and source_read(workspace) == (raw, marks)
         and held(event, 4 * MIB, owner=os.geteuid()) == (event_body, event_mark)
         and held(query, 1, owner=os.geteuid(), allow_empty=True) == query_pin
         and not os.listdir(path) and not os.listdir(cwd), "final-source-repeat")
    need(calibration.inventory(llvm_root, llvm_meta) == llvm_files
         and calibration.inventory(cmake_root, cmake_meta) == cmake_files
         and selected_marks(llvm_root, llvm_files) == llvm_marks
         and selected_marks(cmake_root, cmake_files) == cmake_marks
         and all(held(work / name, 80 * MIB, owner=os.geteuid()) == item
                 for name, item in gh_pins.items())
         and {name:system_tool(name) for name in SYSTEM_TOOLS} == systems, "final-stock-repeat")
    for actual, pin in files.values():
        stock.exact_file(actual, pin[1:])
    need(time.monotonic() < deadline and runtime_pin() == py_runtime, "runtime-repeat")
    return {
        "marker":"FLITZ_RAM_FIXED7_CONFIGURED_ANALYSIS_R1", "state":"PASS",
        "pure_methods":29, "pure_controls":pure,
        "python_runtime_bytes":py_runtime[0],"python_runtime_sha256":py_runtime[1],
        "stock_release_assets":4, "llvm_selected_roles":len(llvm_files),
        "llvm_selected_bytes":llvm_meta["extracted_bytes"],
        "cmake_selected_roles":len(cmake_files), "cmake_selected_bytes":cmake_meta["extracted_bytes"],
        "system_tool_roles":len(systems),"attestation":attested,
        "configure_stdout_bytes":len(output),"configure_stdout_sha256":sha(output),
        "configure_stderr_bytes":len(error),"configure_stderr_sha256":sha(error),
        "direct_natural":True,"dual_eof":True,"descendants":"UNASSESSED",
        "source_stock_repeat":True,"metadata":observed,"analysis":analysis,
        "analysis_authority":"EXACT_CURRENT_CONFIGURED_SEVEN_ONLY",
        "current": {"source_roles":60,"translation_units":31,"headers":26,"hlsl":3,
                    "selected_local_roles":12,"unassessed_conventional_roles":48,
                    "selected_tu":7,"local_occurrences":23,"material":sha(material_raw)},
        "repository_coverage":"UNASSESSED","selected_target_build":False,"upload":False,
        "product":False,"device":False,"rights":"UNASSESSED",
    }


def run_pure(raw, stock, runner):
    # Stock modules and selected source modules are already held/loaded. The
    # Authored pure sources perform no file, process or network operations;
    # this positive/deny audit is observation, not an adversarial sandbox.
    active = True
    denied = []
    probe_count = 0

    def audit(event_name, _arguments):
        nonlocal probe_count
        global PURE_AUDIT_CLASS
        if active and event_name == "flitz.ram.configured.pure/1":
            need(type(_arguments) is tuple and len(_arguments) == 2
                 and type(_arguments[0]) is str and _arguments[0] == "fixed29"
                 and type(_arguments[1]) is int and _arguments[1] == 29
                 and probe_count == 0, "pure-audit")
            probe_count += 1
            return
        if active and (event_name == "open" or event_name.startswith((
                "socket.", "subprocess.", "ctypes.", "os.exec", "os.spawn", "os.fork",
                "os.posix_spawn"))
                or event_name in {
                    "os.system", "os.remove", "os.rename", "os.mkdir", "os.rmdir",
                    "os.chmod", "os.chown", "os.symlink", "os.link", "os.chdir",
                    "os.putenv", "os.unsetenv", "os.truncate", "os.listdir", "os.scandir",
                    "os.utime", "os.setxattr", "os.removexattr", "os.fchmod", "os.fchown",
                }):
            denied.append(event_name)
            if PURE_AUDIT_CLASS == "NONE":
                PURE_AUDIT_CLASS = (
                    "FILE_OPEN" if event_name == "open" else
                    "SOCKET" if event_name.startswith("socket.") else
                    "SUBPROCESS" if event_name.startswith(("subprocess.", "os.exec", "os.spawn", "os.fork", "os.posix_spawn")) else
                    "CTYPES" if event_name.startswith("ctypes.") else "FILESYSTEM_OR_ENVIRONMENT"
                )
            raise Hold("pure-audit")

    sys.addaudithook(audit)
    try:
        # Python may suppress an existing RuntimeError veto of addaudithook.
        # Require this exact hook to actually observe one fixed benign event.
        try:
            sys.audit("flitz.ram.configured.pure/1", "fixed29", 29)
        except (RuntimeError, ValueError):
            raise Hold("pure-audit") from None
        need(probe_count == 1 and not denied, "pure-audit")
        # Keep the stock copy module live for the three exact test sources.
        need(copy.__name__ == "copy", "pure-module")
        gate_tests = load_source("test_ram_fixed7_configured_analysis_gate", raw[GATE_TEST])
        observer_tests = load_source("test_fixed7_configure_receipt", raw[OBSERVER_TEST])
        plan_tests = load_source("test_ram_fixed7_configured_analysis_plan", raw[PLAN_TEST])
        suite = unittest.TestSuite()
        loader = unittest.TestLoader()
        suite.addTests(loader.loadTestsFromModule(gate_tests))
        suite.addTests(loader.loadTestsFromModule(observer_tests))
        suite.addTests(loader.loadTestsFromModule(plan_tests))
        need(suite.countTestCases() == 29, "pure-method-count")
        # TextTestRunner lazily initializes optional terminal color machinery on
        # CP315; the pure test authority requires no terminal presentation.
        result = unittest.TestResult()
        suite.run(result)
        need(result.wasSuccessful() and result.testsRun == 29 and not result.skipped
             and not result.expectedFailures and not result.unexpectedSuccesses
             and not result.failures and not result.errors and not denied, "pure-tests")
        controls = pure_controls(stock)
        controls["configured_runner"] = runner.synthetic_controls()
        need(probe_count == 1 and not denied, "pure-audit")
        controls["audit_probe"] = 1
        print("FLITZ_RAM_CONFIGURED_ANALYSIS_PURE methods=29 success=29 failures=0 errors=0 skipped=0 audit_denied=0 audit_probe=1",
              flush=True)
        return controls
    finally:
        active = False

def pure_stage():
    global PHASE
    PHASE = "pure"
    py_runtime = runtime_pin()
    workspace, _, raw, marks, event, body, event_mark, _, stock, _, _, _, runner, *_ = source_and_event()
    stock.hosted()
    controls = run_pure(raw, stock, runner)
    need(source_read(workspace) == (raw, marks)
         and held(event, 4 * MIB, owner=os.geteuid()) == (body, event_mark)
         and runtime_pin() == py_runtime, "pure-repeat")
    return {"marker":"FLITZ_RAM_CONFIGURED_ANALYSIS_PURE_R1","state":"PASS","methods":29,
            "controls":controls,"source_repeat":True,"publisher":False,"compiler":False,"scanner":False}


def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and sys.version_info[:3] == (3,15,3) and len(sys.argv) == 2, "actor-context")
    token = os.environ.pop("GH_TOKEN", None)
    if sys.argv[1] == "--pure":
        need(token is None and "GITHUB_TOKEN" not in os.environ, "pure-token")
        value = pure_stage()
    else:
        need(sys.argv[1] == "--configured-analysis", "actor-mode")
        value = configured_analysis(token)
    print(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, RecursionError) as error:
        # Own fixed reasons only. Provider exceptions and input values are not exported.
        candidate = error.args[0] if type(error) is Hold and len(error.args) == 1 else None
        reason = candidate if type(candidate) is str and candidate in ACTOR_REASONS else "fixed-runtime"
        print(f"FLITZ_RAM_CONFIGURED_ANALYSIS_R1_HOLD phase={PHASE} predicate={reason} direct={DIRECT_STATE} "
              f"pure_audit_class={PURE_AUDIT_CLASS} successor=NO",
              flush=True)
        raise SystemExit(78) from None
