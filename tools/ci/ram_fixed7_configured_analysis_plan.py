"""Original fixed-seven configured analysis-plan derivation, no execution.

The CMake observer's receipt stays configure_only=True and
analysis_authority=False. This module returns a closed prospective argv
plan only. A separate exact owner-push actor must admit current held
source, compiler, config metadata and producer custody before running
even one command. No file opens, processes, network or supplier access.
"""
from dataclasses import dataclass
import hashlib

import fixed7_configure_receipt as cfg


ROOT = "research/adaptive_page/"
FLAGS = ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
SPECS = (
    ("ram_fixed7_decoder", "adaptive_page_contract.cpp",
     ("adaptive_page_contract.cpp", "adaptive_page.hpp")),
    ("ram_fixed7_transport", "gpu_compact_predecessor_contract.cpp",
     ("gpu_compact_predecessor_contract.cpp", "gpu_compact_predecessor.hpp",
      "owned_adaptive_page.hpp", "adaptive_page.hpp")),
    ("ram_fixed7_decoder", "link_peer.cpp", ("link_peer.cpp", "adaptive_page.hpp")),
    ("ram_fixed7_owner", "owned_adaptive_anchor_pool_contract.cpp",
     ("owned_adaptive_anchor_pool_contract.cpp", "owned_adaptive_page.hpp", "adaptive_page.hpp")),
    ("ram_fixed7_arena", "owned_adaptive_arena_contract.cpp",
     ("owned_adaptive_arena_contract.cpp", "owned_adaptive_arena.hpp",
      "owned_adaptive_buffer.hpp", "owned_adaptive_page.hpp", "adaptive_page.hpp")),
    ("ram_fixed7_buffer", "owned_adaptive_buffer_contract.cpp",
     ("owned_adaptive_buffer_contract.cpp", "owned_adaptive_buffer.hpp",
      "owned_adaptive_page.hpp", "adaptive_page.hpp")),
    ("ram_fixed7_owner", "owned_adaptive_page_contract.cpp",
     ("owned_adaptive_page_contract.cpp", "owned_adaptive_page.hpp", "adaptive_page.hpp")),
)
TARGETS = (
    "ram_fixed7_arena", "ram_fixed7_buffer", "ram_fixed7_decoder",
    "ram_fixed7_owner", "ram_fixed7_transport",
)
SHARED_OBJECT = (
    "CMakeFiles/ram_fixed7_buffer.dir/research/adaptive_page/owned_adaptive_buffer_contract.cpp.o"
)


class Refused(ValueError):
    """Fixed typed prospective-plan refusal; never caller data."""


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


@dataclass(frozen=True)
class Unit:
    ordinal: int
    target: str
    relative: str
    source: str
    build_directory: str
    original_object: str
    private_work: str
    report: str
    dependency: str
    dependency_target: str
    flags: tuple[str, ...]
    local_roles: tuple[str, ...]
    dependency_argv: tuple[str, ...]
    analysis_argv: tuple[str, ...]


@dataclass(frozen=True)
class Plan:
    context: cfg.Context
    reports_root: str
    graph: cfg.Receipt
    database: tuple[int, str]
    index: tuple[int, str]
    reply_roles: tuple[tuple[str, int, str], ...]
    units: tuple[Unit, ...]
    execution_authority: bool = False
    selected_target_build: bool = False


def overlaps(a, b):
    return cfg.inside(a, b) or cfg.inside(b, a)


def reports_path(ctx, destination):
    need(cfg.safe_absolute(destination), "reports-path")
    # The actual stock actor resolves these exact package-relative binary
    # roles; reject the whole extracted roots, not just the executable files.
    llvm_suffix = "/bin/clang++"
    cmake_suffix = "/bin/cmake"
    need(ctx.compiler.endswith(llvm_suffix) and ctx.cmake.endswith(cmake_suffix), "stock-root")
    llvm_root = ctx.compiler[:-len(llvm_suffix)]
    cmake_root = ctx.cmake[:-len(cmake_suffix)]
    need(cfg.safe_absolute(llvm_root) and cfg.safe_absolute(cmake_root)
         and ctx.cmake_root == cmake_root + "/share/cmake-4.5"
         and not overlaps(llvm_root, cmake_root)
         and not any(overlaps(root, folder) for root in (llvm_root, cmake_root)
                     for folder in (ctx.source, ctx.build)), "stock-root")
    need(not any(overlaps(path, destination) for path in
                 (ctx.source, ctx.build, llvm_root, cmake_root)), "reports-overlap")


def _derive(graph, ctx, reports_root):
    # This helper rechecks the exact observer dataclasses and its already
    # validated typed tuple, not the CMake generated command string.
    need(type(graph) is cfg.Receipt and graph.configure_only is True
         and graph.analysis_authority is False and type(graph.units) is tuple
         and type(graph.targets) is tuple and all(type(target) is str for target in graph.targets)
         and graph.targets == TARGETS and type(graph.shared_object) is str
         and graph.shared_object == SHARED_OBJECT
         and len(graph.units) == len(SPECS) == 7, "graph-scope")
    reports_path(ctx, reports_root)
    units = []
    used = set()
    for ordinal, (value, (target, name, local)) in enumerate(zip(graph.units, SPECS, strict=True)):
        relative = ROOT + name
        original = "CMakeFiles/" + target + ".dir/" + relative + ".o"
        local_roles = tuple(ROOT + role for role in local)
        need(type(value) is cfg.Unit and type(value.target) is str and type(value.source) is str
             and type(value.output) is str and value.target == target and value.source == relative
             and value.output == original and type(value.local_roles) is tuple
             and value.local_roles == local_roles
             and all(type(role) is str for role in value.local_roles), "unit-source-closure")
        need(type(value.flags) is tuple and len(value.flags) == len(FLAGS)
             and all(type(flag) is str for flag in value.flags)
             and set(value.flags) == set(FLAGS), "unit-flags")
        source = ctx.source + "/" + relative
        original_object = ctx.build + "/" + original
        stem = f"unit-{ordinal:04d}"
        work = reports_root + "/" + stem
        report = work + "/report.sarif"
        dependency = work + "/dependencies.d"
        label = f"flitz_clang_unit_{ordinal:04d}"
        need(all(cfg.safe_absolute(path) for path in (source, original_object, work, report, dependency)),
             "unit-path")
        prefix = (ctx.compiler, *value.flags)
        dep_argv = (*prefix, "-M", "-MF", dependency, "-MT", label, source)
        analysis_argv = (*prefix, "-fno-caret-diagnostics", "--analyze", "-Xanalyzer",
                         "-analyzer-output=sarif", "-o", report, source)
        units.append(Unit(ordinal, target, relative, source, ctx.build, original_object, work,
                          report, dependency, label, value.flags, local_roles, dep_argv, analysis_argv))
        used.update(local_roles)
    result = tuple(units)
    need(len(used) == 12 and sum(len(value.local_roles) for value in result) == 23
         and len({value.relative for value in result}) == len({value.original_object for value in result})
         == len({value.private_work for value in result}) == len({value.report for value in result}) == 7
         and len({value.target for value in result}) == 5, "plan-roster")
    return result


def qualified_plan(raw_db, raw_index, replies, ctx, reports_root):
    # Caller supplies same-held exact bytes, not a deserialized claim of a
    # successful graph. This still does not establish actual file custody.
    graph = cfg.qualified(raw_db, raw_index, replies, ctx)
    units = _derive(graph, ctx, reports_root)
    return Plan(ctx, reports_root, graph, (len(raw_db), sha(raw_db)),
                (len(raw_index), sha(raw_index)),
                tuple((name, len(replies[name]), sha(replies[name])) for name in sorted(replies)), units)


def rejoin(plan, raw_db, raw_index, replies, ctx, reports_root):
    need(type(plan) is Plan and plan.execution_authority is False
         and plan.selected_target_build is False, "repeat-scope")
    fresh = qualified_plan(raw_db, raw_index, replies, ctx, reports_root)
    need(fresh == plan, "repeat-metadata")
    return fresh
