"""Original configured fixed-seven bounded analysis observer.

No operation is admitted by importing this module. The separate current
owner-push actor must establish the same-job graph and stock/role custody.
All paths/results below are private except bounded typed digests/locators.
No selected target build, upload, provider authority or whole-repo claim.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import selectors
import stat
import subprocess
import time
from pathlib import Path


MIB = 1024**2
GIB = 1024**3
STREAM_CAP = 16 * MIB
HEADER_CAP = 16 * MIB
DEP_CAP = 4 * MIB
DEPS_TOTAL = 128 * MIB
REPORT_TOTAL = 112 * MIB
MAX_ROUTES = 256
PROTECTED_ROOTS = (Path("/usr/include"), Path("/usr/lib/gcc/x86_64-linux-gnu"))
POINTS = frozenset((
    "runner-context", "runner-deadline", "direct-context", "direct-unknown", "direct-terminal",
    "direct-group", "role-path", "role-extent", "role-repeat", "role-write", "private-directory",
    "dependency-path", "dependency-pin", "dependency-system", "dependency-census",
    "dependency-join", "dependency-streams", "dependency-repeat", "report-census",
    "report-schema", "report-join", "report-repeat", "producer-text", "producer-version",
    "producer-calibration", "producer-reconcile", "selected-output-present", "selected-closure",
    "selected-reconcile", "route-bound", "current-repeat", "private-budget",
))
PHASE = "runner-context"
ORDINAL = -1
DIRECT_STATE = "NOT_OBSERVED"


class RunHold(ValueError):
    """Fixed typed reason only."""


def need(ok, reason):
    if not ok:
        raise RunHold(reason)


def checkpoint(phase, ordinal=-1):
    global PHASE, ORDINAL
    need(phase in POINTS and type(ordinal) is int and -1 <= ordinal <= 6, "runner-context")
    PHASE, ORDINAL = phase, ordinal


def pin(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def directory(path, empty=False):
    need(path.is_absolute() and path.resolve(strict=True) == path, "private-directory")
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
         and not info.st_mode & 0o077 and (not empty or not any(path.iterdir())),
         "private-directory")
    return stamp(info)


def read_role(path, cap, *, single=True, owner=None):
    need(path.is_absolute() and path.resolve(strict=True) == path, "role-path")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and (not single or info.st_nlink == 1)
         and (owner is None or info.st_uid == owner) and 0 <= info.st_size <= cap, "role-extent")
    initial = stamp(info)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        need(stamp(os.fstat(descriptor)) == initial, "role-repeat")
        bodies = []
        for _ in range(2):
            os.lseek(descriptor, 0, os.SEEK_SET)
            raw = bytearray()
            while len(raw) <= info.st_size:
                block = os.read(descriptor, min(65536, info.st_size + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            need(len(raw) == info.st_size and stamp(os.fstat(descriptor)) == initial
                 and stamp(path.lstat()) == initial, "role-repeat")
            bodies.append(bytes(raw))
        need(bodies[0] == bodies[1], "role-repeat")
        return bodies[0], initial
    finally:
        os.close(descriptor)


def write_role(path, body):
    need(type(body) is bytes and 0 < len(body) <= STREAM_CAP
         and path.parent.resolve(strict=True) == path.parent and not os.path.lexists(path), "role-write")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        view = memoryview(body)
        offset = 0
        while offset < len(view):
            count = os.write(descriptor, view[offset:offset + 65536])
            need(0 < count <= min(65536, len(view) - offset), "role-write")
            offset += count
        need(os.fstat(descriptor).st_size == len(body), "role-write")
    finally:
        os.close(descriptor)
    need(read_role(path, len(body), owner=os.geteuid())[0] == body, "role-repeat")


def child_cap():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (240, 240))
    resource.setrlimit(resource.RLIMIT_FSIZE, (STREAM_CAP, STREAM_CAP))
    resource.setrlimit(resource.RLIMIT_AS, (4 * GIB, 4 * GIB))


def terminal_receipt(rc, eof, before_deadline):
    return (type(rc) is int and -(2**31) <= rc < 2**31 and type(eof) is set
            and all(type(item) is int for item in eof) and eof == {0, 1} and before_deadline is True)


def single_thread():
    # The current controlled Linux process, not a census of unrelated tasks.
    # preexec_fn is only admitted while this exact process has one task.
    with os.scandir("/proc/self/task") as entries:
        first = next(entries, None)
        return first is not None and first.name == str(os.getpid()) and next(entries, None) is None


def direct(argv, cwd, env, compilers, deadline, cap_out=STREAM_CAP, cap_err=STREAM_CAP):
    """Bounded dual pipe EOF and exact current natural direct/group retirement.

    Never force or infer an escaped descendant. Unknown is sticky at the
    caller; closing local pipes does not prove child or provider cleanup.
    """
    global DIRECT_STATE
    need(DIRECT_STATE in ("NOT_OBSERVED", "KNOWN_DIRECT_GROUP"), "direct-unknown")
    DIRECT_STATE = "NOT_OBSERVED"
    need(type(argv) is tuple and 0 < len(argv) <= 64
         and all(type(value) is str and 0 < len(value) <= 4096 and "\0" not in value for value in argv)
         and argv[0] in compilers and Path(argv[0]).is_absolute()
         and cwd.resolve(strict=True) == cwd
         and set(env) == {"HOME", "TMPDIR", "PATH", "LC_ALL", "LANG", "TZ",
                          "PYTHONDONTWRITEBYTECODE", "NO_COLOR", "RUNNER_TRACKING_ID"}
         and env["LC_ALL"] == env["LANG"] == "C" and env["TZ"] == "UTC"
         and env["PYTHONDONTWRITEBYTECODE"] == env["NO_COLOR"] == "1"
         and type(env["RUNNER_TRACKING_ID"]) is str and 0 < len(env["RUNNER_TRACKING_ID"]) <= 4096
         and 0 < cap_out <= STREAM_CAP and 0 < cap_err <= STREAM_CAP, "direct-context")
    directory(Path(env["HOME"]))
    directory(Path(env["TMPDIR"]))
    directory(Path(env["PATH"]), empty=True)
    need(time.monotonic() < deadline, "runner-deadline")
    need(single_thread(), "direct-context")
    DIRECT_STATE = "UNKNOWN"
    process = subprocess.Popen(list(argv), executable=argv[0], cwd=cwd, env=env,
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, close_fds=True, start_new_session=True,
                               preexec_fn=child_cap)
    streams = (process.stdout, process.stderr)
    raw = (bytearray(), bytearray())
    eof = set()
    limits = (cap_out, cap_err)
    try:
        with selectors.DefaultSelector() as mux:
            for index, file in enumerate(streams):
                os.set_blocking(file.fileno(), False)
                mux.register(file, selectors.EVENT_READ, index)
            while mux.get_map() or process.poll() is None:
                remaining = deadline - time.monotonic()
                need(remaining > 0, "direct-unknown")
                if not mux.get_map():
                    time.sleep(min(remaining, 0.01))
                    continue
                for item, _ in mux.select(min(remaining, 0.1)):
                    index = item.data
                    try:
                        data = os.read(item.fileobj.fileno(), min(65536, limits[index] + 1 - len(raw[index])))
                    except BlockingIOError:
                        continue
                    if not data:
                        eof.add(index)
                        mux.unregister(item.fileobj)
                    else:
                        need(len(data) <= limits[index] - len(raw[index]), "direct-unknown")
                        raw[index].extend(data)
        rc = process.wait(timeout=0)
        need(terminal_receipt(rc, eof, time.monotonic() <= deadline), "direct-unknown")
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise RunHold("direct-group")
    finally:
        for file in streams:
            file.close()
    DIRECT_STATE = "KNOWN_DIRECT_GROUP"
    need(rc >= 0, "direct-terminal")
    return {"rc": rc, "retired": True, "reason": "natural",
            "stdout": pin(raw[0]), "stderr": pin(raw[1]),
            "dual_eof": True, "descendants": "UNASSESSED"}, bytes(raw[0]), bytes(raw[1])


def protected_file(path):
    # Only a compiler-observed current system-header role in either finite
    # standard root, never broad body acquisition from arbitrary paths.
    need(any(path.is_relative_to(root) for root in PROTECTED_ROOTS), "dependency-system")
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0
         and not info.st_mode & 0o7022 and not os.access(path, os.W_OK), "dependency-system")
    for parent in path.parents:
        item = parent.lstat()
        need(stat.S_ISDIR(item.st_mode) and item.st_uid == 0 and not item.st_mode & 0o022
             and not os.access(parent, os.W_OK), "dependency-system")


def dependency_roles(raw, unit, source_root, llvm_root, project, llvm, dep, previous):
    # Validate canonical selected role/stock scope before any actual body read.
    tokens = dep.parse_dependencies(raw, unit.dependency_target)
    roots = {"project": str(source_root), "llvm": str(llvm_root)}
    admitted_roots = (source_root, llvm_root, *PROTECTED_ROOTS)
    occurrences, roles, bodies, marks = [], {}, {}, {}
    total = 0
    global_total = sum(row[0]["bytes"] for row in previous.values())
    global_count = len(previous)
    need(global_count <= 32768 and global_total <= DEPS_TOTAL, "dependency-census")
    for token in tokens:
        requested = token if token.startswith("/") else unit.build_directory + "/" + token
        need(type(requested) is str and 0 < len(requested) <= 4096, "dependency-path")
        lexical = Path(os.path.normpath(requested))
        need(any(lexical.is_relative_to(root) for root in admitted_roots), "dependency-path")
        current = Path(requested).resolve(strict=True)
        need(any(current.is_relative_to(root) for root in admitted_roots), "dependency-path")
        name = str(current)
        if name not in roles:
            if current.is_relative_to(source_root):
                rel = current.relative_to(source_root).as_posix()
                need(rel in project and lexical == current, "dependency-pin")
                expected = project[rel]
                kind, owner, single = "project", os.geteuid(), True
            elif current.is_relative_to(llvm_root):
                rel = current.relative_to(llvm_root).as_posix()
                need(rel in llvm, "dependency-pin")
                expected = llvm[rel]
                kind, owner, single = "llvm", os.geteuid(), False
            else:
                protected_file(current)
                expected = None
                kind, owner, single = "system", 0, False
            # Apply extent caps before any next body acquisition. The held
            # read uses one EOF sentinel probe to refuse growth, not a new
            # accepted extent. Across units repeated exact roles do not charge
            # the unique cap twice, but remain bounded by this unit's cap.
            remaining = DEPS_TOTAL - total
            if name in previous:
                cap = min(HEADER_CAP, remaining, previous[name][0]["bytes"])
            else:
                need(global_count < 32768, "dependency-census")
                cap = min(HEADER_CAP, remaining, DEPS_TOTAL - global_total)
            body, mark = read_role(current, cap, single=single, owner=owner)
            identity = pin(body)
            need(expected is None or identity == expected, "dependency-pin")
            need(total <= DEPS_TOTAL - len(body), "dependency-census")
            if name in previous:
                need(previous[name] == (identity, mark, owner, single), "dependency-repeat")
            else:
                need(global_total <= DEPS_TOTAL - len(body), "dependency-census")
                global_total += len(body)
                global_count += 1
            total += len(body)
            roles[name] = {"kind": kind, "identity": identity}
            bodies[name], marks[name] = body, (mark, owner, single)
        occurrences.append({"token": token, "requested": requested, "resolved": name})
    receipt = dep.dependency_join(raw, unit.dependency_target, unit.source, unit.build_directory,
                                  roots, occurrences, roles, project, llvm)
    local = {Path(name).relative_to(source_root).as_posix() for name, row in receipt["roles"].items()
             if row["kind"] in ("project_selected", "project_other")}
    need(local == set(unit.local_roles) and receipt["source"] == unit.source
         and receipt["cwd"] == unit.build_directory and
         receipt["roles"][unit.source]["kind"] == "project_selected", "selected-closure")
    return receipt, bodies, marks, tuple(sorted(local))


def repeat_dependencies(bodies, marks):
    need(set(bodies) == set(marks), "dependency-repeat")
    for name, body in bodies.items():
        mark, owner, single = marks[name]
        need(read_role(Path(name), max(len(body), 1), single=single, owner=owner) == (body, mark),
             "dependency-repeat")


def run_child(argv, work, env, compilers, absolute_deadline, seconds, budget, reports):
    budget(reports, 3 * STREAM_CAP + 4 * MIB, Path(env["TMPDIR"]))
    need(time.monotonic() < absolute_deadline, "runner-deadline")
    result, output, error = direct(argv, work, env, compilers,
                                   min(absolute_deadline, time.monotonic() + seconds))
    budget(reports, 0, Path(env["TMPDIR"]))
    need(result["rc"] == 0 and result["retired"] and result["dual_eof"], "direct-terminal")
    return result, output, error

def retained_role(retained, path, body, mark, owner, single):
    name = str(path)
    value = (pin(body), mark, owner, single)
    need(name not in retained or retained[name] == value, "role-repeat")
    retained[name] = value


def repeat_retained(retained, cap=DEPS_TOTAL, maximum=32768):
    need(len(retained) <= maximum and sum(row[0]["bytes"] for row in retained.values()) <= cap,
         "dependency-census")
    for name, (identity, mark, owner, single) in retained.items():
        path = Path(name)
        if owner == 0:
            protected_file(path)
        body, actual = read_role(path, max(identity["bytes"], 1), single=single, owner=owner)
        need(pin(body) == identity and actual == mark, "dependency-repeat")


def fresh_absent(plan):
    need(all(not os.path.lexists(unit.original_object) for unit in plan.units)
         and all(not os.path.lexists(Path(plan.context.build) / target) for target in plan.graph.targets),
         "selected-output-present")


def reconcile(sarif, selected, terminal, reports, banner, expected, findings):
    observation = sarif.reconcile(
        {"state": "ADMISSION_CONSISTENCY_ONLY_NO_EXECUTION",
         "selected_units": expected, "rows": selected}, terminal, reports, banner)
    counts = observation["summary"]
    need(counts["selected"] == counts["attempted"] == counts["retired"]
         == counts["completed_reports"] == expected
         and counts["reported_findings"] == findings and counts["failed_or_held"] == 0,
         "selected-reconcile")
    return counts


def calibrate(root, aliases, env, repeat_current, deadline, budget, calibration, sarif):
    """Current same-job six exact authored fixtures; no inherited producer PASS."""
    checkpoint("producer-calibration")
    directory(root, empty=True)
    work = root / "calibration"
    work.mkdir(mode=0o700)
    directory(work, empty=True)
    commands, banners = [], {}
    compiler_roster = frozenset(aliases.values())
    need(set(aliases) == {"clang", "clang++"} and len(compiler_roster) == 2, "producer-version")
    for name in ("clang", "clang++"):
        checkpoint("producer-version")
        repeat_current()
        row, out, err = run_child((aliases[name], "--version"), work, env, compiler_roster,
                                  deadline, 30, budget, root)
        need(not err and 0 < len(out) <= 64 * 1024, "producer-version")
        banner = out.decode("utf-8", "strict").splitlines()[0]
        need(re.fullmatch(r"clang version 23\.1\.8(?: [\x20-\x7e]+)?", banner) is not None, "producer-version")
        banners[name] = banner
        commands.append(row)
        repeat_current()
    need(banners["clang"] == banners["clang++"], "producer-version")
    banner = banners["clang"]
    selected, terminal, reports, cases, retained = [], [], {}, [], {}
    need(len(calibration.CASES) == 6 and sum(row[3] is True for row in calibration.CASES) == 3,
         "producer-calibration")
    for ordinal, (name, body, standard, positive) in enumerate(calibration.CASES):
        checkpoint("producer-calibration", ordinal)
        repeat_current()
        source = work / name
        materials = calibration.known_material(work, name, body)
        need(type(materials) is dict and 1 <= len(materials) <= 3,
             "producer-calibration")
        for path, content in materials.items():
            value = Path(path)
            need(value.parent == work and not os.path.lexists(value), "role-write")
            write_role(value, content)
            observed, mark = read_role(value, len(content), owner=os.geteuid())
            need(observed == content, "role-repeat")
            retained_role(retained, value, observed, mark, os.geteuid(), True)
        compiler_name = "clang" if name.endswith(".c") else "clang++"
        report = work / f"case-{ordinal}.sarif"
        object_path = work / f"never-built-{ordinal}.o"
        need(not os.path.lexists(report) and not os.path.lexists(object_path), "selected-output-present")
        flags = ("-std=" + standard, "-Wall", "-Wextra", "-Wpedantic", "-O0", "-nostdinc")
        if compiler_name == "clang++":
            flags += ("-nostdinc++",)
        argv = (aliases[compiler_name], *flags, "-fno-caret-diagnostics", "--analyze",
                "-Xanalyzer", "-analyzer-output=sarif", str(source), "-o", str(report))
        process, out, err = run_child(argv, work, env, compiler_roster, deadline, 180, budget, root)
        commands.append(process)
        raw, mark = read_role(report, STREAM_CAP, owner=os.geteuid())
        counts = calibration.case_result(raw, sarif, banner, source, positive, materials)
        context = calibration.include_context(str(source), materials, set(materials), [])
        text = calibration.textminimal_join(raw, sarif, banner, out, err,
                                            {p: p for p in materials}, context)
        need(text["warning_headers"] == int(positive)
             and text["include_context_frames"] == (2 if name == calibration.KNOWN_NESTED_POSITIVE else 0)
             and text["include_context_chains"] == int(name == calibration.KNOWN_NESTED_POSITIVE)
             and not text["reused_include_context"], "producer-text")
        role = {"source": str(source), "target": "known-calibration",
                "object": str(object_path), "report": str(report)}
        selected.append(role)
        terminal.append({**role, "attempted": True, "retired": True, "rc": process["rc"],
                         "reason": process["reason"], "stdout": process["stdout"],
                         "stderr": process["stderr"], "raw": pin(raw)})
        reports[str(report)] = raw
        retained_role(retained, report, raw, mark, os.geteuid(), True)
        cases.append({"ordinal": ordinal, "positive": positive, "counts": counts,
                      "report": pin(raw), "textminimal": text})
        need(not os.path.lexists(object_path), "selected-output-present")
        repeat_retained(retained, 6 * STREAM_CAP + MIB, 16)
        repeat_current()
    checkpoint("producer-reconcile")
    counts = reconcile(sarif, selected, terminal, reports, banner, 6, 3)
    need(counts["reports_with_diagnostics"] == 3 and len(commands) == 8
         and sum(row["textminimal"]["warning_headers"] for row in cases) == 3
         and sum(row["textminimal"]["include_context_frames"] for row in cases) == 2,
         "producer-reconcile")
    expected = {Path(name).name for name in retained}
    need(len(expected) == 16 and {item.name for item in work.iterdir()} == expected,
         "producer-calibration")
    return banner, {"commands": commands, "cases": cases, "summary": counts}, retained


def route_summary(routes, selected):
    """Complete finite typed first-party locator grouping; no truncation/repair."""
    need(type(routes) is list and len(routes) <= MAX_ROUTES
         and type(selected) is set and len(selected) == 12, "route-bound")
    identities, grouped = set(), {}
    for route in routes:
        need(type(route) is dict and set(route) == {"unit", "result", "rule", "path", "line", "column"},
             "route-bound")
        unit, result = route["unit"], route["result"]
        line, column = route["line"], route["column"]
        rule, path = route["rule"], route["path"]
        need(type(unit) is int and 0 <= unit < 7 and type(result) is int and 0 <= result < 32768
             and type(rule) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", rule) is not None
             and type(path) is str and path in selected
             and type(line) is int and 1 <= line <= 2**31 - 1
             and type(column) is int and 1 <= column <= 2**31 - 1 and (unit, result) not in identities,
             "route-bound")
        identities.add((unit, result))
        grouped.setdefault((rule, path, line, column), []).append((unit, result))
    return [{"rule": rule, "path": path, "line": line, "column": column,
             "contributors": [list(value) for value in sorted(values)]}
            for (rule, path, line, column), values in sorted(grouped.items())]


def synthetic_controls():
    # Closed value/control model only; never perform file/process operations.
    terminal_cases = (
        (0, {0, 1}, True, True), (1, {0, 1}, True, True),
        (True, {0, 1}, True, False), (None, {0, 1}, True, False),
        (0, {0}, True, False), (0, {0, 1, 2}, True, False),
        (0, {0, 1}, False, False), (0, {0, 1}, 1, False),
        (0, {0, True}, True, False),
        (2**31, {0, 1}, True, False), (-2**31 - 1, {0, 1}, True, False),
    )
    need(all(terminal_receipt(rc, eof, timely) is accepted for rc, eof, timely, accepted in terminal_cases),
         "direct-terminal")
    selected = {f"research/adaptive_page/model-{n}.hpp" for n in range(12)}
    path = "research/adaptive_page/model-0.hpp"
    row = {"unit": 0, "result": 0, "rule": "core.NullDereference", "path": path, "line": 2, "column": 3}
    second = {**row, "unit": 1}
    third = {**row, "result": 1, "line": 4}
    want = [{"rule": row["rule"], "path": path, "line": 2, "column": 3,
             "contributors": [[0, 0], [1, 0]]},
            {"rule": row["rule"], "path": path, "line": 4, "column": 3, "contributors": [[0, 1]]}]
    need(route_summary([third, second, row], selected) == want and route_summary([], selected) == [],
         "route-bound")
    maximal = [{**row, "result": n} for n in range(MAX_ROUTES)]
    need(len(route_summary(maximal, selected)) == 1
         and len(route_summary(maximal, selected)[0]["contributors"]) == MAX_ROUTES, "route-bound")
    bad = ([row, row], [{**row, "path": "/x"}], [{**row, "path": "research/adaptive_page/outside.hpp"}],
           [{**row, "unit": 7}], [{**row, "unit": True}], [{**row, "result": -1}],
           [{**row, "result": 32768}], [{**row, "line": 0}], [{**row, "column": True}],
           [{**row, "rule": "bad rule"}], [{**row, "raw": "private"}], maximal + [second],
           [{k: v for k, v in row.items() if k != "column"}])
    for candidate in bad:
        try:
            route_summary(candidate, selected)
        except RunHold as error:
            need(error.args == ("route-bound",), "route-bound")
        else:
            raise RunHold("route-bound")
    return {"terminal_controls": len(terminal_cases), "route_positive": 3, "route_refused": len(bad)}


def run_selected(plan, aliases, env, project, llvm_root, llvm_files, repeat_current,
                 calibration, dep, sarif, direct_ref, absolute_deadline):
    """Separate exact current analysis route; plan alone never grants execution."""
    checkpoint("runner-context")
    source_root = Path(plan.context.source)
    build = Path(plan.context.build)
    reports = Path(plan.reports_root)
    need(os.geteuid() != 0 and plan.execution_authority is False and plan.selected_target_build is False
         and plan.graph.analysis_authority is False and plan.graph.configure_only is True
         and len(plan.units) == 7 and len(plan.graph.targets) == 5
         and len(project) == 12 and len({role for unit in plan.units for role in unit.local_roles}) == 12
         and set(project) == {role for unit in plan.units for role in unit.local_roles}
         and sum(len(unit.local_roles) for unit in plan.units) == 23
         and aliases["clang++"] == plan.context.compiler
         and all(unit.build_directory == str(build) for unit in plan.units), "runner-context")
    directory(source_root)
    directory(build)
    directory(reports, empty=True)
    fresh_absent(plan)
    now = time.monotonic()
    need(type(absolute_deadline) is float and now < absolute_deadline <= now + 3600,
         "runner-deadline")
    deadline = min(absolute_deadline, now + 40 * 60)
    budget = direct_ref.analysis_budget
    banner, producer, calibration_retained = calibrate(reports, aliases, env, repeat_current,
                                                        deadline, budget, calibration, sarif)
    compilers = frozenset((aliases["clang++"],))
    llvm = {name: row for name, row in llvm_files.items()
            if set(row) == {"bytes", "sha256"} and row["bytes"] <= HEADER_CAP}
    selected, terminal, raw_reports, unit_receipts, findings = [], [], {}, [], 0
    retained, dependency_retained, routes = {}, {}, []
    receipt_bytes = 0
    for ordinal, unit in enumerate(plan.units):
        checkpoint("current-repeat", ordinal)
        need(unit.ordinal == ordinal and unit.dependency_argv[0] == unit.analysis_argv[0] == aliases["clang++"],
             "runner-context")
        repeat_current()
        fresh_absent(plan)
        work = Path(unit.private_work)
        depfile = Path(unit.dependency)
        report = Path(unit.report)
        need(work.parent == reports and depfile.parent == report.parent == work
             and not os.path.lexists(work), "private-directory")
        work.mkdir(mode=0o700)
        directory(work, empty=True)
        checkpoint("dependency-streams", ordinal)
        dep_process, out, err = run_child(unit.dependency_argv, build, env, compilers,
                                          deadline, 90, budget, reports)
        need(not out and not err, "dependency-streams")
        raw, dmark = read_role(depfile, DEP_CAP, owner=os.geteuid())
        checkpoint("dependency-join", ordinal)
        dependency, bodies, marks, local = dependency_roles(raw, unit, source_root, llvm_root,
                                                            project, llvm, dep, dependency_retained)
        checkpoint("dependency-repeat", ordinal)
        repeat_dependencies(bodies, marks)
        for name, body in bodies.items():
            mark, owner, single = marks[name]
            retained_role(dependency_retained, name, body, mark, owner, single)
        need(sum(row[0]["bytes"] for row in dependency_retained.values()) <= DEPS_TOTAL
             and len(dependency_retained) <= 32768, "dependency-census")
        retained_role(retained, depfile, raw, dmark, os.geteuid(), True)
        repeat_current()
        fresh_absent(plan)
        need(not os.path.lexists(report), "report-census")
        checkpoint("report-schema", ordinal)
        process, out, err = run_child(unit.analysis_argv, build, env, compilers,
                                      deadline, 240, budget, reports)
        need(not out, "producer-text")
        report_body, rmark = read_role(report, STREAM_CAP, owner=os.geteuid())
        summary = sarif.report(report_body, banner)
        doc = direct_ref.strict_json(report_body)
        artifact_paths = [dep.file_uri(row["location"]["uri"]) for row in doc["runs"][0]["artifacts"]]
        need(len(artifact_paths) == len(set(artifact_paths)) == summary["artifacts"]
             and set(artifact_paths) <= set(bodies), "report-join")
        joined = dep.report_join(report_body, banner, dependency, {name: bodies[name] for name in artifact_paths},
                                 sarif.report)
        checkpoint("producer-text", ordinal)
        project_bodies = {name: body for name, body in bodies.items() if Path(name).is_relative_to(source_root)}
        context = calibration.include_context(unit.source, project_bodies, set(bodies), [str(source_root)])
        textual = calibration.textminimal_join(report_body, sarif, banner, out, err,
                                                {name: name for name in bodies}, context)
        need(textual["warning_headers"] == summary["findings"], "producer-text")
        checkpoint("report-repeat", ordinal)
        repeat_dependencies(bodies, marks)
        need(read_role(depfile, DEP_CAP, owner=os.geteuid()) == (raw, dmark)
             and read_role(report, STREAM_CAP, owner=os.geteuid()) == (report_body, rmark), "report-repeat")
        retained_role(retained, report, report_body, rmark, os.geteuid(), True)
        repeat_current()
        fresh_absent(plan)
        role = {"source": unit.source, "target": unit.target, "object": unit.original_object, "report": unit.report}
        selected.append(role)
        terminal.append({**role, "attempted": True, "retired": True, "rc": process["rc"],
                         "reason": process["reason"], "stdout": process["stdout"],
                         "stderr": process["stderr"], "raw": pin(report_body)})
        raw_reports[unit.report] = report_body
        row = {"ordinal": ordinal, "relative": unit.relative, "local": local,
               "dependency_process": dep_process, "analyzer_process": process,
               "dependency": dependency, "report": pin(report_body), "summary": summary,
               "joined": joined, "textminimal": textual, "diagnostic": pin(err)}
        detail = direct_ref.json_record(row, 8 * MIB)
        receipt_bytes += len(detail)
        need(receipt_bytes <= 56 * MIB, "report-census")
        budget(reports, len(detail), Path(env["TMPDIR"]))
        detail_path = work / "private-unit.json"
        write_role(detail_path, detail)
        detail_body, detail_mark = read_role(detail_path, 8 * MIB, owner=os.geteuid())
        need(detail_body == detail, "report-repeat")
        retained_role(retained, detail_path, detail_body, detail_mark, os.geteuid(), True)
        need({entry.name for entry in work.iterdir()} == {"dependencies.d", "report.sarif", "private-unit.json"},
             "report-census")
        unit_receipts.append({"ordinal": ordinal, "receipt": pin(detail), "report": pin(report_body),
                              "dependency": pin(raw)})
        findings += summary["findings"]
        # The typed producer HOLD is retained; no repair/truncation or later unit.
        print(f"FLITZ_RAM_CONFIGURED_ANALYSIS_UNIT ordinal={ordinal} state={joined['state']} "
              f"findings={summary['findings']} local_roles={len(local)}", flush=True)
        need(joined["state"] == "OBSERVED_PRODUCER_LOCATION_JOIN", "report-join")
        entries = direct_ref.route_records(doc, joined, {"ordinal": ordinal}, source_root, project, dep)
        need(len(entries) <= MAX_ROUTES - len(routes), "route-bound")
        routes.extend(entries)
        need(sum(len(body) for body in raw_reports.values()) <= REPORT_TOTAL
             and time.monotonic() < deadline, "report-census")
        del raw, bodies, marks, project_bodies, context, doc, report_body, detail, detail_body
    checkpoint("selected-reconcile")
    counts = reconcile(sarif, selected, terminal, raw_reports, banner, 7, findings)
    checkpoint("route-bound")
    grouped = route_summary(routes, set(project))
    need(len(routes) <= findings and len(unit_receipts) == 7, "selected-reconcile")
    checkpoint("dependency-repeat")
    repeat_retained(dependency_retained)
    repeat_retained(calibration_retained, 6 * STREAM_CAP + MIB, 16)
    repeat_retained(retained, REPORT_TOTAL + 7 * DEP_CAP + 56 * MIB, 21)
    repeat_current()
    fresh_absent(plan)
    need({path.name for path in reports.iterdir()} == {"calibration"} |
         {f"unit-{n:04d}" for n in range(7)}, "report-census")
    budget(reports, 0, Path(env["TMPDIR"]))
    need(time.monotonic() < deadline, "runner-deadline")
    return {"producer": producer, "summary": counts, "unit_receipts": unit_receipts,
            "reported_findings": findings, "project_route_occurrences": len(routes),
            "nonproject_or_unrouted": findings - len(routes), "unique_routes": len(grouped),
            "routes": grouped, "dependency_role_repeats": len(dependency_retained),
            "all_dependency_and_report_repeats": True, "selected_target_build": False,
            "descendants": "UNASSESSED", "upload": False}
