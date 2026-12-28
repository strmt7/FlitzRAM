"""Selected RAM direct CPU Clang observation on an exact public hosted owner run.

No CMake, compile database, product object, link, execution, GPU analysis,
raw artifact export or repository-clean inference. The current native SHA256
Git commit/tree and all 217 enrolled conventional roles are observed; seven
existing direct CPU TUs and their exact 12 local source roles only are selected.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.machinery
import json
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MIB = 1024**2
GIB = 1024**3
MAX_STREAM = 16 * MIB
MAX_ANALYSIS_PRIVATE = GIB
ANALYSIS_DISK_FLOOR = 4 * GIB
ANALYSIS_COMMAND_RESERVE = 3 * MAX_STREAM + 4 * MIB
MAX_PRIVATE_ENTRIES = 65536
MAX_ANALYSIS_RECEIPTS = 32 * MIB
GIT = Path("/usr/bin/git")
GCC_ROOTS = (Path("/usr/include"), Path("/usr/lib/gcc/x86_64-linux-gnu"))
ATTRS = ("text", "eol", "filter", "working-tree-encoding", "ident")
POLICY = (41297, "4d97623a65f33b766a91d0d8f7c6cfea2c2f4677752f2e7d6bda5066df39c507")
MODULES = {
    "clang_ram_direct_material": (15682, "ff61cb40956aa5329a85554eccc8c6cfcc9454024e61edb080701b9c0da130ab"),
    "clang_known_calibration": (58654, "e0c3a9cb6d1e1c5c0b32d4b6d347744a8cf0dd5f3fe68db20834f55c2d830f1b"),
    "clang_l0_dependency_report": (15773, "f8f8dbe7c028e17a797bfe94dddd46711f3413f295df543ea3faaa36490afdf7"),
    "clang_sarif_observation": (10511, "b2bd89cd7dda5cb2294a7b821b4ec428dbb076ce86161e970a321c4fded742d6"),
}
PHASE = "host"
ANALYSIS_POINTS = (
    "analysis-initialize",
    "analyzer-deadline",
    "analyzer-direct",
    "analyzer-exit",
    "analyzer-post-budget",
    "analyzer-pre-budget",
    "analyzer-retirement",
    "analyzer-stdout-empty",
    "dependency-admit",
    "dependency-cumulative-budget",
    "dependency-deadline",
    "dependency-direct",
    "dependency-exit",
    "dependency-file-read",
    "dependency-held-read",
    "dependency-held-repeat",
    "dependency-join",
    "dependency-llvm-pin",
    "dependency-local-closure",
    "dependency-post-budget",
    "dependency-pre-budget",
    "dependency-project-pin",
    "dependency-retirement",
    "dependency-stderr-empty",
    "dependency-stdout-empty",
    "dependency-system-guard",
    "dependency-token-grammar",
    "dependency-token-resolution",
    "diagnostic-aliases",
    "diagnostic-finding-count",
    "diagnostic-include-context",
    "diagnostic-textminimal-join",
    "final-dependency-file-repeat",
    "final-dependency-repeat",
    "final-unit-stage-repeat",
    "reconcile",
    "reconcile-counts",
    "sarif-artifact-uris",
    "sarif-dependency-join",
    "sarif-held-read",
    "sarif-json",
    "sarif-summary",
    "unexpected-object",
    "unit-directory",
    "unit-directory-create",
    "unit-private-write",
    "unit-receipt-budget",
    "unit-receipt-fields",
    "unit-receipt-serialize",
    "unit-receipt-total-deadline",
    "unit-route-records",
    "unit-stage-repeat-before-analyzer",
    "unit-stage-repeat-pre",
)
ANALYSIS_PREDICATE = "unclassified"
ANALYSIS_UNIT = -1
ANALYSIS_DEPENDENCY = -1


def analysis_checkpoint(predicate, unit=-1, item=-1):
    # Diagnostic state only, never a new admission/exception policy.
    # All public values are closed constants or bounded internal ordinals.
    global ANALYSIS_PREDICATE, ANALYSIS_UNIT, ANALYSIS_DEPENDENCY
    ANALYSIS_PREDICATE = predicate if type(predicate) is str and predicate in ANALYSIS_POINTS else "unclassified"
    ANALYSIS_UNIT = unit if type(unit) is int and 0 <= unit < 7 else -1
    ANALYSIS_DEPENDENCY = item if type(item) is int and 0 <= item < 16384 else -1


MATERIAL_POINTS = (
    "material-stock-git",
    "material-head",
    "material-object-format",
    "material-commit-read",
    "material-commit-tree",
    "material-tree-read",
    "material-tree-parse",
    "material-tree-verify",
    "material-policy",
    "material-roster",
    "material-attributes-read",
    "material-attributes-parse",
    "material-source-eol",
    "material-source-role",
    "material-source-native",
    "material-source-checkout",
    "material-source-match",
    "material-observe",
    "material-repeat",
    "material-select",
    "material-receipt-cap",
    "material-write",
    "material-file-repeat",
    "material-module-repeat",
    "material-policy-repeat",
    "material-previous-receipt",
    "material-reobservation",
)
MATERIAL_PREDICATE = "unclassified"
MATERIAL_ORDINAL = -1


def material_checkpoint(predicate, ordinal=-1):
    # Diagnostic only, closed labels and bounded internal policy row ordinal.
    global MATERIAL_PREDICATE, MATERIAL_ORDINAL
    MATERIAL_PREDICATE = predicate if type(predicate) is str and predicate in MATERIAL_POINTS else "unclassified"
    MATERIAL_ORDINAL = ordinal if type(ordinal) is int and 0 <= ordinal < 217 else -1


def analysis_hold_marker():
    marker = f"CLANG_RAM_DIRECT_ANALYSIS state=HOLD phase={PHASE} repository_coverage=UNASSESSED"
    if PHASE == "material":
        material_checkpoint(MATERIAL_PREDICATE, MATERIAL_ORDINAL)
        marker += f" predicate={MATERIAL_PREDICATE} ordinal={MATERIAL_ORDINAL}"
    if PHASE == "analysis":
        # Revalidate typed exports even if a caller changes diagnostic state.
        analysis_checkpoint(ANALYSIS_PREDICATE, ANALYSIS_UNIT, ANALYSIS_DEPENDENCY)
        marker += f" predicate={ANALYSIS_PREDICATE} unit={ANALYSIS_UNIT} dependency={ANALYSIS_DEPENDENCY}"
    return marker


def need(ok):
    if not ok:
        raise ValueError("fixed RAM direct Clang admission")


def identity(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_nlink,
        info.st_uid,
        info.st_gid,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def read_role(path, cap, *, single=True):
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink())
    prior = path.lstat()
    need(stat.S_ISREG(prior.st_mode) and (not single or prior.st_nlink == 1) and 0 <= prior.st_size <= cap)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(prior))
        raw = stream.read(prior.st_size + 1)
        need(stamp(os.fstat(stream.fileno())) == stamp(prior))
    need(len(raw) == prior.st_size and stamp(path.lstat()) == stamp(prior))
    return raw, stamp(prior)


def write(path, raw):
    need(path.parent.resolve(strict=True) == path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        need(stream.write(raw) == len(raw))


def json_record(value, maximum=MAX_STREAM):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
    need(len(raw) <= maximum)
    return raw


def save(path, value, maximum=MAX_STREAM):
    raw = json_record(value, maximum)
    write(path, raw)
    return identity(raw)


def closed_dir(path):
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink())
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o022 == 0)


def fixed_host_tool(path):
    need(path.resolve(strict=True) == path and path.is_file() and not path.is_symlink())
    info = path.lstat()
    need(info.st_uid == 0 and not info.st_mode & 0o7022 and info.st_mode & 0o111 and not os.access(path, os.W_OK))
    for parent in path.parents:
        need(not os.access(parent, os.W_OK))
    data, state = read_role(path, 256 * MIB)
    return identity(data), state


def child_cap():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (240, 240))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_STREAM, MAX_STREAM))


def direct(argv, cwd, env, location, timeout, *, stdin=None, cap=MAX_STREAM):
    need(location.parent.resolve(strict=True) == location.parent and not os.path.lexists(location))
    location.mkdir(mode=0o700)
    out, err = location / "stdout", location / "stderr"
    with out.open("xb") as stdout, err.open("xb") as stderr:
        proc = subprocess.Popen(
            list(map(str, argv)),
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
            stdout=stdout,
            stderr=stderr,
            close_fds=True,
            start_new_session=True,
            preexec_fn=child_cap,
        )
        try:
            proc.communicate(input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                save(location / "hold.json", {"state": "UNKNOWN_RETIREMENT"})
                raise ValueError("fixed process retirement HOLD") from None
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                save(location / "hold.json", {"state": "TIMEOUT_RETIRED_NO_SUCCESSOR"})
                raise ValueError("fixed process timeout HOLD") from None
            save(location / "hold.json", {"state": "UNKNOWN_RETIREMENT"})
            raise ValueError("fixed process retirement HOLD") from None
    try:
        os.killpg(proc.pid, 0)
    except ProcessLookupError:
        retired = True
    else:
        retired = False
    need(retired)
    body = read_role(out, cap)[0]
    diagnostic = read_role(err, cap)[0]
    row = {"rc": proc.returncode, "retired": retired, "stdout": identity(body), "stderr": identity(diagnostic)}
    save(location / "receipt.json", row)
    return row, body, diagnostic


def git_read(root, env, args, expected_cap, *, data=None):
    # The fixed trusted stock Git is never asked to apply a filter, write an object or contact a remote.
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (20, 20))
        resource.setrlimit(resource.RLIMIT_FSIZE, (max(expected_cap + 1, 1024), max(expected_cap + 1, 1024)))

    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        proc = subprocess.Popen(
            [str(GIT), "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=root,
            env=env,
            stdin=subprocess.DEVNULL if data is None else subprocess.PIPE,
            stdout=output,
            stderr=errors,
            start_new_session=True,
            close_fds=True,
            preexec_fn=limits,
        )
        try:
            proc.communicate(input=data, timeout=20)
        except subprocess.TimeoutExpired:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate(timeout=10)
            raise ValueError("fixed Git timeout HOLD") from None
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            retired = True
        else:
            retired = False
        need(retired and proc.returncode == 0)
        output.seek(0)
        errors.seek(0)
        raw = output.read(expected_cap + 1)
        need(len(raw) <= expected_cap and not errors.read(1))
        return raw


def attributes(raw, names):
    need(raw.endswith(b"\0"))
    parts = raw.split(b"\0")[:-1]
    need(len(parts) == len(names) * len(ATTRS) * 3)
    result = {}
    i = 0
    for name in names:
        values = {}
        for expected in ATTRS:
            file, field, value = (part.decode("utf-8") for part in parts[i : i + 3])
            i += 3
            need(file == name and field == expected)
            values[field] = value
        need(values["filter"] == values["working-tree-encoding"] == values["ident"] == "unspecified")
        need(
            values["text"] in ("set", "unset", "auto", "unspecified") and values["eol"] in ("lf", "crlf", "unspecified")
        )
        result[name] = values
    return result


def compiler_dependency(raw, label, unit, roots, project, llvm, dep):
    ordinal = unit.get("ordinal", -1)
    analysis_checkpoint("dependency-token-grammar", ordinal)
    tokens = dep.parse_dependencies(raw, label)
    occurrences, roles, bodies = [], {}, {}
    cwd = unit["directory"]
    for item_index, token in enumerate(tokens):
        analysis_checkpoint("dependency-token-resolution", ordinal, item_index)
        requested = token if token.startswith("/") else cwd + "/" + token
        path = Path(requested).resolve(strict=True)
        canonical = str(path)
        if canonical not in roles:
            analysis_checkpoint("dependency-held-read", ordinal, item_index)
            data, _ = read_role(path, 16 * MIB, single=False)
            pin = identity(data)
            if path.is_relative_to(Path(roots["project"])):
                relative = path.relative_to(Path(roots["project"])).as_posix()
                analysis_checkpoint("dependency-project-pin", ordinal, item_index)
                need(project.get(relative) == pin)
                kind = "project"
            elif path.is_relative_to(Path(roots["llvm"])):
                relative = path.relative_to(Path(roots["llvm"])).as_posix()
                analysis_checkpoint("dependency-llvm-pin", ordinal, item_index)
                need(llvm.get(relative) == pin)
                kind = "llvm"
            else:
                analysis_checkpoint("dependency-system-guard", ordinal, item_index)
                need(
                    any(path.is_relative_to(folder) for folder in GCC_ROOTS)
                    and path.stat().st_uid == 0
                    and not os.access(path, os.W_OK)
                    and not path.stat().st_mode & 0o7022
                )
                kind = "system"
            roles[canonical] = {"kind": kind, "identity": pin}
            bodies[canonical] = data
            analysis_checkpoint("dependency-cumulative-budget", ordinal, item_index)
            need(sum(len(body) for body in bodies.values()) <= 128 * MIB)
        occurrences.append({"token": token, "requested": requested, "resolved": canonical})
    analysis_checkpoint("dependency-join", ordinal)
    receipt = dep.dependency_join(raw, label, unit["source"], cwd, roots, occurrences, roles, project, llvm)
    return receipt, bodies


def check_dependencies(bodies):
    for name, previous in bodies.items():
        need(read_role(Path(name), max(len(previous), 1), single=False)[0] == previous)


def private_analysis_usage(root):
    # Private report/receipt filesystem only, not a hard full-machine quota.
    need(root.resolve(strict=True) == root and root.is_dir())
    total, entries = 0, 0
    for path in root.rglob("*"):
        entries += 1
        need(entries <= MAX_PRIVATE_ENTRIES and not path.is_symlink())
        info = path.lstat()
        need(
            info.st_uid == os.geteuid()
            and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        )
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
            need(0 <= total <= MAX_ANALYSIS_PRIVATE)
    return total, entries


def analysis_budget(root, reserve, temporary):
    total, entries = private_analysis_usage(root)
    temp_bytes, temp_entries = private_analysis_usage(temporary)
    total += temp_bytes
    entries += temp_entries
    need(
        type(reserve) is int
        and 0 <= reserve <= ANALYSIS_COMMAND_RESERVE
        and total + reserve <= MAX_ANALYSIS_PRIVATE
        and entries <= MAX_PRIVATE_ENTRIES
        and shutil.disk_usage(root).free >= ANALYSIS_DISK_FLOOR + reserve
        and shutil.disk_usage(temporary).free >= ANALYSIS_DISK_FLOOR + reserve
    )
    return total, entries


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result)
            result[key] = value
        return result

    def refuse(_):
        raise ValueError("fixed RAM direct Clang JSON value")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=refuse)


def pinned_module(module, source_dir, name):
    path = source_dir / (name + ".py")
    pin = MODULES[name]
    data, _ = read_role(path, pin[0])
    need((len(data), hashlib.sha256(data).hexdigest()) == pin)
    if module is not None:
        need(
            module.__file__ == str(path)
            and module.__spec__.origin == str(path)
            and type(module.__loader__) is importlib.machinery.SourceFileLoader
        )


def observe_current(source, head, env, policy_raw, material):
    deadline = time.monotonic() + 120
    material_checkpoint("material-stock-git")
    git_initial = fixed_host_tool(GIT)

    def read(args, cap, data=None):
        need(time.monotonic() < deadline)
        result = git_read(source, env, args, cap, data=data)
        need(time.monotonic() < deadline)
        return result

    material_checkpoint("material-head")
    need(read(["rev-parse", "--verify", "HEAD"], 128) == (head + "\n").encode("ascii"))
    material_checkpoint("material-object-format")
    need(read(["rev-parse", "--show-object-format=storage"], 32) == b"sha256\n")
    material_checkpoint("material-commit-read")
    commit_raw = read(["cat-file", "commit", head], material.MAX_COMMIT_BYTES)
    material_checkpoint("material-commit-tree")
    tree = material.commit_tree(commit_raw, head)
    material_checkpoint("material-tree-read")
    tree_raw = read(["ls-tree", "-r", "-t", "-z", "--full-tree", tree], material.MAX_TREE_BYTES)
    material_checkpoint("material-tree-parse")
    native = material.parse_rows(tree_raw)
    material_checkpoint("material-tree-verify")
    material.verify_tree(native, tree)
    material_checkpoint("material-policy")
    policy = material.enrollment(policy_raw)
    material_checkpoint("material-roster")
    names = [row["path"] for row in policy["conventional"]]
    need(
        {name for name, row in native.items() if row["role"] == "blob" and material.kind_for(name) is not None}
        == set(names)
    )
    material_checkpoint("material-attributes-read")
    attr_raw = read(
        ["check-attr", "-z", "--stdin", *ATTRS],
        128 * 1024,
        ("\0".join(names) + "\0").encode("ascii"),
    )
    material_checkpoint("material-attributes-parse")
    checked = attributes(attr_raw, names)
    bodies = {}
    total = 0
    for ordinal, name in enumerate(names):
        material_checkpoint("material-source-eol", ordinal)
        need(checked[name]["eol"] in ("lf", "unspecified"))
        material_checkpoint("material-source-role", ordinal)
        row = native[name]
        need(row["mode"] == "100644" and row["role"] == "blob")
        material_checkpoint("material-source-native", ordinal)
        raw = read(["cat-file", "blob", row["oid"]], material.MAX_SOURCE_BYTES)
        material_checkpoint("material-source-checkout", ordinal)
        actual, _ = read_role(source / name, material.MAX_SOURCE_BYTES)
        material_checkpoint("material-source-match", ordinal)
        need(raw == actual and len(raw) > 0 and total + len(raw) <= material.MAX_SOURCE_TOTAL)
        total += len(raw)
        bodies[name] = raw
    material_checkpoint("material-observe")
    result = material.observe_material(policy_raw, head, commit_raw, tree_raw, bodies)
    material_checkpoint("material-repeat")
    need(
        read(["rev-parse", "--verify", "HEAD"], 128) == (head + "\n").encode("ascii")
        and read(["ls-tree", "-r", "-t", "-z", "--full-tree", tree], material.MAX_TREE_BYTES) == tree_raw
        and fixed_host_tool(GIT) == git_initial
    )
    return result, bodies


def stage_material(stage, selected, bodies):
    need(not os.path.lexists(stage) and len(selected) == 12 and set(selected) <= set(bodies))
    stage.mkdir(mode=0o700)
    for name, row in sorted(selected.items()):
        raw = bodies[name]
        need(identity(raw) == {"bytes": row["bytes"], "sha256": row["sha256"]})
        target = stage / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write(target, raw)
    check_staged(stage, selected, bodies)


def check_staged(stage, selected, bodies):
    expected_dirs = set()
    for name in selected:
        parent = Path(name).parent
        while parent != Path("."):
            expected_dirs.add(parent.as_posix())
            parent = parent.parent
    seen_files, seen_dirs = set(), set()
    closed_dir(stage)
    for path in stage.rglob("*"):
        relative = path.relative_to(stage).as_posix()
        need(not path.is_symlink())
        if path.is_dir():
            closed_dir(path)
            seen_dirs.add(relative)
        else:
            need(relative in selected and path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o077)
            raw, _ = read_role(path, selected[relative]["bytes"])
            need(
                raw == bodies[relative]
                and identity(raw) == {"bytes": selected[relative]["bytes"], "sha256": selected[relative]["sha256"]}
            )
            seen_files.add(relative)
    need(seen_files == set(selected) and seen_dirs == expected_dirs)


def direct_plan(manifest, selected, basis, compiler, stage, reports):
    need(tuple(basis) == ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2"))
    need(
        isinstance(compiler, Path)
        and compiler.is_absolute()
        and isinstance(stage, Path)
        and stage.is_absolute()
        and isinstance(reports, Path)
        and reports.is_absolute()
        and not stage.is_relative_to(reports)
        and not reports.is_relative_to(stage)
        and len(selected) == 12
        and len(manifest["direct_profile"]) == 7
    )
    need(all(re.fullmatch(r"research/adaptive_page/[A-Za-z0-9._-]{1,120}", name) for name in selected))
    out = []
    used = set()
    for ordinal, row in enumerate(manifest["direct_profile"]):
        need(row["basis"] == list(basis) and row["source"] in selected)
        source = row["source"]
        local = row["local_dependencies"]
        need(
            selected[source]["kind"] == "CXX_TU"
            and type(local) is list
            and local[0] == source
            and 2 <= len(local) <= 8
            and len(local) == len(set(local))
            and set(local) <= set(selected)
            and all(selected[name]["kind"] == "CXX_HEADER" for name in local[1:])
            and source not in {item["relative"] for item in out}
        )
        used.update(local)
        stem = f"flitz_ram_unit_{ordinal:04d}"
        dependency_target = f"flitz_clang_unit_{ordinal:04d}"
        work = reports / stem
        report = work / "report.sarif"
        depfile = work / "dependencies.d"
        unit_path = stage / source
        prefix = [str(compiler), *basis]
        out.append(
            {
                "ordinal": ordinal,
                "relative": source,
                "source": str(unit_path),
                "directory": str(stage),
                "target": "ram-direct-cpu-selected",
                "object": str(work / "never-built.o"),
                "report": str(report),
                "work": str(work),
                "stem": stem,
                "dependency_target": dependency_target,
                "local": local,
                "dependency_argv": [*prefix, "-M", "-MF", str(depfile), "-MT", dependency_target, str(unit_path)],
                "analysis_argv": [
                    *prefix,
                    "-fno-caret-diagnostics",
                    "--analyze",
                    "-Xanalyzer",
                    "-analyzer-output=sarif",
                    "-o",
                    str(report),
                    str(unit_path),
                ],
            }
        )
    need(
        used == set(selected)
        and [row["relative"] for row in out] == sorted(row["relative"] for row in out)
        and len({row["report"] for row in out}) == 7
    )
    return out


def exact_local_dependencies(receipt, unit, root):
    local = set()
    for name, row in receipt["roles"].items():
        if row["kind"] in ("project_selected", "project_other"):
            path = Path(name)
            need(path.is_relative_to(root))
            local.add(path.relative_to(root).as_posix())
    need(local == set(unit["local"]))
    need(receipt["source"] == unit["source"] and receipt["cwd"] == unit["directory"])
    need(receipt["roles"][unit["source"]]["kind"] == "project_selected")
    return sorted(local)


def route_records(doc, joined, unit, stage, selected, dep):
    need(joined["state"] in ("OBSERVED_PRODUCER_LOCATION_JOIN", "HOLD_INDEX_ORDER_DISAGREEMENT"))
    if joined["state"] != "OBSERVED_PRODUCER_LOCATION_JOIN":
        return []
    out = []
    for ordinal, result in enumerate(doc["runs"][0]["results"]):
        location = result["locations"][0]["physicalLocation"]
        canonical = Path(dep.file_uri(location["artifactLocation"]["uri"]))
        if not canonical.is_relative_to(stage):
            continue
        name = canonical.relative_to(stage).as_posix()
        need(name in selected)
        rule = result["ruleId"]
        region = location["region"]
        need(
            type(rule) is str
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", rule)
            and type(region["startLine"]) is int
            and region["startLine"] > 0
            and type(region["startColumn"]) is int
            and region["startColumn"] > 0
        )
        out.append(
            {
                "unit": unit["ordinal"],
                "result": ordinal,
                "rule": rule,
                "path": name,
                "line": region["startLine"],
                "column": region["startColumn"],
            }
        )
    need(len(out) == joined["primary_counts"]["project_selected"] + joined["primary_counts"]["project_other"])
    return out


def calibration_receipt(temporary, run_id, head, material_raw, calibration, push_receipt):
    directory = temporary / ("flitz-clang-calibration-" + run_id)
    closed_dir(directory)
    raw, _ = read_role(directory / "private-receipt.json", 16 * MIB)
    receipt = strict_json(raw)
    need(
        receipt["schema"] == "flitz-clang-calibration-private/2"
        and receipt["head"] == head
        and receipt["run"] == run_id
        and receipt["attempt"] == 1
        and receipt["coverage"] == "UNASSESSED"
        and receipt["push_admission"] == push_receipt
        and receipt["direct_material"] == identity(material_raw)
    )
    summary = receipt["reports"]["summary"]
    need(
        summary["selected"] == summary["attempted"] == summary["retired"] == summary["completed_reports"] == 6
        and summary["reported_findings"] == 3
        and summary["failed_or_held"] == 0
        and summary["reports_with_diagnostics"] == 3
        and len(receipt["cases"]) == 6
        and sum(row["positive"] is True for row in receipt["cases"]) == 3
        and sum(row["textminimal"]["warning_headers"] for row in receipt["cases"]) == 3
        and sum(row["textminimal"]["include_context_frames"] for row in receipt["cases"]) == 2
    )
    root = directory / "llvm" / receipt["extraction"]["package_prefix"]
    need(root.resolve(strict=True) == root and root.is_relative_to(directory))
    files = calibration.inventory(root, receipt["extraction"])
    need(files == receipt["llvm_files"])
    compiler = calibration.actor_path(root, "clang++", files)
    return raw, receipt, root, files, compiler


def analyze_selected(plan, work, stage, selected, bodies, llvm_root, llvm_files, banner, env, dep, sarif, calibration):
    analysis_checkpoint("analysis-initialize")
    project = {name: {"bytes": row["bytes"], "sha256": row["sha256"]} for name, row in selected.items()}
    llvm = {
        name: row for name, row in llvm_files.items() if set(row) == {"bytes", "sha256"} and row["bytes"] <= 16 * MIB
    }
    roots = {"project": str(stage), "llvm": str(llvm_root)}
    reports = work / "reports"
    temporary = Path(env["TMPDIR"])
    deadline = time.monotonic() + 40 * 60
    terminal, raw_reports, admitted, completion = [], {}, [], []
    findings, held, routed_total, receipt_bytes = 0, 0, 0, 0
    routes = []
    for unit in plan:
        ordinal = unit["ordinal"]
        analysis_checkpoint("unit-stage-repeat-pre", ordinal)
        check_staged(stage, selected, bodies)
        analysis_checkpoint("unit-directory", ordinal)
        directory = Path(unit["work"])
        need(directory.parent == reports and not os.path.lexists(directory))
        analysis_checkpoint("unit-directory-create", ordinal)
        directory.mkdir(mode=0o700)
        depfile = directory / "dependencies.d"
        analysis_checkpoint("dependency-pre-budget", ordinal)
        analysis_budget(reports, ANALYSIS_COMMAND_RESERVE, temporary)
        analysis_checkpoint("dependency-deadline", ordinal)
        remaining = deadline - time.monotonic()
        need(remaining > 0)
        analysis_checkpoint("dependency-direct", ordinal)
        process, out, err = direct(unit["dependency_argv"], stage, env, directory / "dependency", min(90, remaining))
        analysis_checkpoint("dependency-post-budget", ordinal)
        analysis_budget(reports, 0, temporary)
        analysis_checkpoint("dependency-exit", ordinal)
        need(process["rc"] == 0)
        analysis_checkpoint("dependency-retirement", ordinal)
        need(process["retired"])
        analysis_checkpoint("dependency-stdout-empty", ordinal)
        need(not out)
        analysis_checkpoint("dependency-stderr-empty", ordinal)
        need(not err)
        analysis_checkpoint("dependency-file-read", ordinal)
        raw = read_role(depfile, 4 * MIB)[0]
        analysis_checkpoint("dependency-admit", ordinal)
        dependency, dep_bodies = compiler_dependency(raw, unit["dependency_target"], unit, roots, project, llvm, dep)
        analysis_checkpoint("dependency-local-closure", ordinal)
        local = exact_local_dependencies(dependency, unit, stage)
        analysis_checkpoint("dependency-held-repeat", ordinal)
        check_dependencies(dep_bodies)
        analysis_checkpoint("unit-stage-repeat-before-analyzer", ordinal)
        check_staged(stage, selected, bodies)
        analysis_checkpoint("analyzer-pre-budget", ordinal)
        analysis_budget(reports, ANALYSIS_COMMAND_RESERVE, temporary)
        analysis_checkpoint("analyzer-deadline", ordinal)
        remaining = deadline - time.monotonic()
        need(remaining > 0)
        analysis_checkpoint("analyzer-direct", ordinal)
        process, out, err = direct(unit["analysis_argv"], stage, env, directory / "analyze", min(240, remaining))
        analysis_checkpoint("analyzer-post-budget", ordinal)
        analysis_budget(reports, 0, temporary)
        analysis_checkpoint("analyzer-exit", ordinal)
        need(process["rc"] == 0)
        analysis_checkpoint("analyzer-retirement", ordinal)
        need(process["retired"])
        analysis_checkpoint("analyzer-stdout-empty", ordinal)
        need(not out)
        analysis_checkpoint("sarif-held-read", ordinal)
        report = read_role(Path(unit["report"]), 16 * MIB)[0]
        analysis_checkpoint("sarif-summary", ordinal)
        summary = sarif.report(report, banner)
        analysis_checkpoint("sarif-json", ordinal)
        doc = strict_json(report)
        analysis_checkpoint("sarif-artifact-uris", ordinal)
        artifact_paths = [dep.file_uri(row["location"]["uri"]) for row in doc["runs"][0]["artifacts"]]
        analysis_checkpoint("sarif-dependency-join", ordinal)
        joined = dep.report_join(
            report, banner, dependency, {name: dep_bodies[name] for name in artifact_paths}, sarif.report
        )
        analysis_checkpoint("diagnostic-aliases", ordinal)
        aliases = {name: name for name in dep_bodies}
        project_bodies = {name: body for name, body in dep_bodies.items() if Path(name).is_relative_to(stage)}
        analysis_checkpoint("diagnostic-include-context", ordinal)
        context = calibration.include_context(unit["source"], project_bodies, set(dep_bodies), [str(stage)])
        analysis_checkpoint("diagnostic-textminimal-join", ordinal)
        textual = calibration.textminimal_join(report, sarif, banner, out, err, aliases, context)
        analysis_checkpoint("diagnostic-finding-count", ordinal)
        need(textual["warning_headers"] == summary["findings"])
        analysis_checkpoint("final-dependency-repeat", ordinal)
        check_dependencies(dep_bodies)
        analysis_checkpoint("final-unit-stage-repeat", ordinal)
        check_staged(stage, selected, bodies)
        analysis_checkpoint("final-dependency-file-repeat", ordinal)
        need(read_role(depfile, 4 * MIB)[0] == raw)
        analysis_checkpoint("unexpected-object", ordinal)
        need(not os.path.lexists(unit["object"]))
        analysis_checkpoint("unit-receipt-fields", ordinal)
        role = {k: unit[k] for k in ("source", "target", "object", "report")}
        admitted.append(role)
        terminal.append(
            {
                **role,
                "attempted": True,
                "retired": True,
                "rc": process["rc"],
                "reason": "natural",
                "stdout": process["stdout"],
                "stderr": process["stderr"],
                "raw": identity(report),
            }
        )
        raw_reports[unit["report"]] = report
        row = {
            "ordinal": unit["ordinal"],
            "relative": unit["relative"],
            "local": local,
            "dependency": dependency,
            "report": identity(report),
            "summary": summary,
            "joined": joined,
            "textminimal": textual,
            "diagnostic": identity(err),
        }
        analysis_checkpoint("unit-receipt-serialize", ordinal)
        detail = json_record(row, 8 * MIB)
        analysis_checkpoint("unit-receipt-budget", ordinal)
        analysis_budget(reports, len(detail), temporary)
        analysis_checkpoint("unit-private-write", ordinal)
        write(directory / "private-unit.json", detail)
        completion.append({"ordinal": unit["ordinal"], "receipt": identity(detail), "report": identity(report)})
        receipt_bytes += len(detail)
        analysis_checkpoint("unit-receipt-total-deadline", ordinal)
        need(receipt_bytes <= MAX_ANALYSIS_RECEIPTS and time.monotonic() < deadline)
        findings += summary["findings"]
        held += int(joined["state"] == "HOLD_INDEX_ORDER_DISAGREEMENT")
        analysis_checkpoint("unit-route-records", ordinal)
        entries = route_records(doc, joined, unit, stage, selected, dep)
        routed_total += len(entries)
        routes.extend(entries[: max(0, 256 - len(routes))])
        print(
            f"CLANG_RAM_DIRECT_UNIT ordinal={unit['ordinal']} selected=7 state={joined['state']} "
            f"findings={summary['findings']} local_roles={len(local)}",
            flush=True,
        )
    analysis_checkpoint("reconcile", -1)
    observed = sarif.reconcile(
        {"state": "ADMISSION_CONSISTENCY_ONLY_NO_EXECUTION", "selected_units": 7, "rows": admitted},
        terminal,
        raw_reports,
        banner,
    )
    analysis_checkpoint("reconcile-counts", -1)
    counts = observed["summary"]
    need(
        counts["selected"] == counts["attempted"] == counts["retired"] == counts["completed_reports"] == 7
        and counts["reported_findings"] == findings
        and counts["failed_or_held"] == 0
        and len(completion) == 7
    )
    return observed, completion, findings, held, routes, routed_total


def main():
    global PHASE
    PHASE = "host"
    need(
        sys.platform == "linux"
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.flags.dont_write_bytecode
        and sys.version_info[:3] == (3, 15, 3)
        and os.uname().machine == "x86_64"
    )
    env0 = os.environ
    need(
        env0.get("GITHUB_ACTIONS") == "true"
        and env0.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and env0.get("RUNNER_OS") == "Linux"
        and env0.get("RUNNER_ARCH") == "X64"
        and env0.get("GITHUB_REPOSITORY") == "strmt7/FlitzRAM"
        and env0.get("GITHUB_REF") == "refs/heads/main"
        and env0.get("GITHUB_EVENT_NAME") in ("workflow_dispatch", "push")
        and env0.get("GITHUB_RUN_ATTEMPT") == "1"
        and env0.get("GITHUB_ACTOR") == "strmt7"
        and env0.get("GITHUB_TRIGGERING_ACTOR") == "strmt7"
        and env0.get("FLITZ_CALIBRATION_PUBLIC") == "public:false"
        and env0.get("GITHUB_WORKFLOW_REF")
        == "strmt7/FlitzRAM/.github/workflows/clang-ram-direct-command.yml@refs/heads/main"
        and "GH_TOKEN" not in env0
        and "GITHUB_TOKEN" not in env0
    )
    head, run_id = env0["GITHUB_SHA"], env0["GITHUB_RUN_ID"]
    need(
        re.fullmatch(r"[a-f0-9]{64}", head)
        and head == env0["EXPECTED_HEAD"] == env0["GITHUB_WORKFLOW_SHA"]
        and re.fullmatch(r"[0-9]{1,32}", run_id)
        and len(sys.argv) == 2
        and sys.argv[1] in ("material", "analyze")
    )
    source, temporary = Path(env0["GITHUB_WORKSPACE"]), Path(env0["RUNNER_TEMP"])
    need(not source.is_relative_to(temporary) and not temporary.is_relative_to(source))
    closed_dir(source)
    closed_dir(temporary)
    source_dir = source / "tools/ci"
    closed_dir(source_dir)
    need(Path(__file__).resolve(strict=True).parent == source_dir)
    PHASE = "reviewed-source"
    need(not os.path.lexists(source_dir / "__pycache__") and all(name not in sys.modules for name in MODULES))
    for name in MODULES:
        pinned_module(None, source_dir, name)
    sys.path.insert(0, str(source_dir))
    import clang_known_calibration as calibration
    import clang_l0_dependency_report as dep
    import clang_ram_direct_material as material
    import clang_sarif_observation as sarif

    modules = dict(zip(MODULES, (material, calibration, dep, sarif), strict=True))
    for name, module in modules.items():
        pinned_module(module, source_dir, name)
    push_receipt = calibration.pulse_admission(env0, source, temporary, head)
    policy_path = source_dir / "clang_ram_direct_enrollment.json"
    policy_raw = read_role(policy_path, POLICY[0])[0]
    need((len(policy_raw), hashlib.sha256(policy_raw).hexdigest()) == POLICY)
    work = temporary / ("flitz-ram-clang-direct-" + run_id)
    if sys.argv[1] == "material":
        need(not os.path.lexists(work) and shutil.disk_usage(temporary).free >= 10 * GIB)
        work.mkdir(mode=0o700)
        for name in ("home", "tmp", "reports"):
            (work / name).mkdir(mode=0o700)
    else:
        closed_dir(work)
        need({p.name for p in work.iterdir()} == {"home", "tmp", "reports", "material.json"})
        for name in ("home", "tmp", "reports"):
            closed_dir(work / name)
        need(not any((work / "reports").iterdir()) and not any((work / "tmp").iterdir()))
    env = {
        "HOME": str(work / "home"),
        "TMPDIR": str(work / "tmp"),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "RUNNER_TRACKING_ID": env0["RUNNER_TRACKING_ID"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    PHASE = "material"
    manifest, bodies = observe_current(source, head, env, policy_raw, material)
    material_checkpoint("material-select")
    selected = material.selected_material(manifest, policy_raw, head, manifest["tree"])
    material_checkpoint("material-receipt-cap")
    material_raw = material.canonical_json(manifest)
    need(0 < len(material_raw) <= material.MAX_MATERIAL_RECEIPT_BYTES)
    if sys.argv[1] == "material":
        material_checkpoint("material-write")
        write(work / "material.json", material_raw)
        material_checkpoint("material-file-repeat")
        need(read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0] == material_raw)
        material_checkpoint("material-module-repeat")
        for name, module in modules.items():
            pinned_module(module, source_dir, name)
        material_checkpoint("material-policy-repeat")
        need(read_role(policy_path, POLICY[0])[0] == policy_raw)
        print(
            "CLANG_RAM_DIRECT_MATERIAL state=OBSERVED roles=217 selected_roles=12 unassessed_roles=205 "
            f"selected_tu=7 bytes={manifest['source_bytes']} selected_bytes={manifest['selected_bytes']} "
            "native_sha256=YES cmake=NO compile_database=NO analyzer=NO repository_coverage=UNASSESSED",
            flush=True,
        )
        return 0
    material_checkpoint("material-previous-receipt")
    previous = read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0]
    material_checkpoint("material-reobservation")
    material.verify_reobservation(previous, manifest)
    PHASE = "calibration"
    calibration_raw, calibration_data, llvm_root, llvm_files, clang = calibration_receipt(
        temporary, run_id, head, previous, calibration, push_receipt
    )
    analysis_budget(work / "reports", ANALYSIS_COMMAND_RESERVE, work / "tmp")
    row, out, err = direct([clang, "--version"], work, env, work / "reports" / "clang-version", 20)
    need(row["rc"] == 0 and row["retired"] and not err)
    banner = out.decode("utf-8").splitlines()[0]
    need(re.fullmatch(r"clang version 23\.1\.8(?: [\x20-\x7e]+)?", banner))
    PHASE = "selected-stage"
    stage = work / "source"
    stage_material(stage, selected, bodies)
    plan = direct_plan(manifest, selected, material.BASIS, clang, stage, work / "reports")
    save(work / "private-plan.json", plan)
    PHASE = "analysis"
    observed, completed, findings, held, routes, total = analyze_selected(
        plan, work, stage, selected, bodies, llvm_root, llvm_files, banner, env, dep, sarif, calibration
    )
    PHASE = "final-custody"
    again, second_bodies = observe_current(source, head, env, policy_raw, material)
    material.verify_reobservation(previous, again)
    need(again == manifest and second_bodies == bodies)
    need(read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0] == previous)
    need(read_role(policy_path, POLICY[0])[0] == policy_raw)
    for name, module in modules.items():
        pinned_module(module, source_dir, name)
    check_staged(stage, selected, bodies)
    need(
        calibration_receipt(temporary, run_id, head, previous, calibration, push_receipt)[:4]
        == (calibration_raw, calibration_data, llvm_root, llvm_files)
    )
    need(calibration.pulse_admission(env0, source, temporary, head) == push_receipt)
    need(all(not os.path.lexists(row["object"]) for row in plan))
    analysis_budget(work / "reports", 0, work / "tmp")
    save(
        work / "private-summary.json",
        {
            "schema": "FLITZ_RAM_CLANG_DIRECT_REPORT_R2",
            "source": head,
            "tree": manifest["tree"],
            "material": identity(previous),
            "calibration": identity(calibration_raw),
            "selected_roles": 12,
            "selected_tu": 7,
            "unassessed_roles": 205,
            "observed": observed,
            "units": completed,
            "findings": findings,
            "held_index_order": held,
            "routes": routes,
            "first_party_total": total,
            "cmake": "NO",
            "compile_database": "NO",
            "product_build": "NO",
            "runtime": "NO",
            "upload": "NO",
            "repository_coverage": "UNASSESSED",
        },
        MAX_ANALYSIS_RECEIPTS,
    )
    print(
        "CLANG_RAM_DIRECT_FIRST_PARTY_ROUTES "
        + json.dumps(
            {
                "total": total,
                "retained": len(routes),
                "omitted": total - len(routes),
                "held_index_order": held,
                "routes": routes,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
        flush=True,
    )
    print(
        f"CLANG_RAM_DIRECT_ANALYSIS state={'HOLD' if held else 'OBSERVED'} selected_tu=7 "
        f"completed={len(completed)} selected_roles=12 unassessed_roles=205 producer_findings={findings} "
        f"held_index_order={held} cmake=NO compile_database=NO product_build=NO runtime=NO "
        "upload=NO repository_coverage=UNASSESSED",
        flush=True,
    )
    return 78 if held else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        MemoryError,
    ):
        print(analysis_hold_marker(), flush=True)
        raise SystemExit(78) from None
