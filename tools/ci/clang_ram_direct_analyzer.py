"""Selected RAM direct CPU Clang observation on an exact public hosted owner run.

No CMake, compile database, product object, link, execution, GPU analysis,
raw artifact export or repository-clean inference. The current native SHA256
Git commit/tree and all 337 enrolled conventional roles are observed; seven
existing direct CPU TUs and their exact 12 local source roles are the unchanged
default. A distinct owner-pulse frontier0 selects seven other pinned CPU TUs
and 28 local-source candidate roles; actual dependency equality is mandatory.
The separate owner-pulse planner1 profile selects one exact lane-lag planner
TU and five local-source roles; no policy disposition or default is promoted.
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
POLICY = (62732, "1b34c1f6d863e30153d5af1e6ef520de584a5346f9ed8277ccc7d2b2e0925f49")
MODULES = {
    "clang_ram_direct_material": (18392, "9dcd6a09d74283afe72e1ab50230e92bce6f5aafe41f2557ee76f53c1b28b7c1"),
    "clang_known_calibration": (79343, "51125333e40f3c34c2e573a74474f0508b1e696e2136685cfd74a582a83ed3a8"),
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
    MATERIAL_ORDINAL = ordinal if type(ordinal) is int and 0 <= ordinal < 337 else -1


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


def encode_material_receipt(material, manifest):
    """Use the exact producer extent gate before any material receipt write."""
    raw = material.canonical_json(manifest)
    need(0 < len(raw) <= material.MAX_MATERIAL_RECEIPT_BYTES)
    return raw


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


def read_role(path, cap, *, single=True, expected_mark=None):
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink())
    prior = path.lstat()
    need(stat.S_ISREG(prior.st_mode) and (not single or prior.st_nlink == 1) and 0 <= prior.st_size <= cap)
    # Automatic capture supplies the exact admitted current metadata mark.
    # The existing default/manual path has no additional caller authority.
    if expected_mark is not None:
        need(type(expected_mark) is tuple and stamp(prior) == expected_mark)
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


def automatic_material_read(phase, env, args, expected_cap, data, calibration):
    """Injected exact material Git read, no legacy process-group path."""
    argv = calibration.automatic_git_argv(args)
    row, raw, err = phase.execute("material-git", argv, env, data, expected_cap, 20)
    calibration.automatic_direct_receipt(row, argv, raw, err, expected_cap)
    return raw


def append_automatic_capture(capture, used, unit, projector, dep):
    """Charge the full raw unit before retaining it; no partial append."""
    need(
        type(capture) is list
        and len(capture) < 7
        and type(unit) is dict
        and type(unit.get("plan")) is dict
        and type(unit["plan"].get("ordinal")) is int
        and unit["plan"]["ordinal"] == len(capture)
        and unit.get("dependency") == unit.get("reobserved_dependency")
        and type(unit.get("occurrences")) is list
        and unit["occurrences"] == unit.get("reobserved_occurrences")
        and unit.get("textminimal") == unit.get("reobserved_textminimal")
        and type(unit.get("report_raw")) is bytes
        and unit.get("report_identity") == identity(unit["report_raw"])
        and type(unit.get("joined")) is dict
        and unit["joined"].get("state") == "OBSERVED_PRODUCER_LOCATION_JOIN"
    )
    charged = projector.charge_unit(used, unit, dep)
    capture.append(unit)
    return charged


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


def automatic_dependency_roots(roots, project, llvm, dep):
    """Exact disjoint lexical/canonical role authorities, before any body read."""
    need(
        type(roots) is dict
        and set(roots) == {"project", "llvm"}
        and type(project) is dict
        and 0 < len(project) <= 200000
        and type(llvm) is dict
        and 0 < len(llvm) <= 200000
    )
    root_names = (roots["project"], roots["llvm"], *(str(item) for item in GCC_ROOTS))
    for value in root_names:
        dep.path(value, absolute=True, canonical=True)
    need(
        len(set(root_names)) == len(root_names)
        and not any(dep.under(left, right) for left in root_names for right in root_names if left != right)
        and all(Path(name).resolve(strict=True) == Path(name) for name in root_names[:2])
    )
    need(tuple(str(item) for item in GCC_ROOTS) == tuple(dep.SYSTEM_ROOTS))
    return root_names


def automatic_dependency_preflight(path, root_names, project, llvm, dep, ordinal, item):
    """Authorize a canonical reported dependency and its extent without reading its body."""
    canonical = dep.path(str(path), absolute=True, canonical=True)
    expected = None
    if dep.under(canonical, root_names[0]):
        kind = "project"
        analysis_checkpoint("dependency-project-pin", ordinal, item)
        relative = canonical[len(root_names[0]) + 1 :]
        dep.path(relative, absolute=False, canonical=True)
        need(relative in project)
        expected = project[relative]
    elif dep.under(canonical, root_names[1]):
        kind = "llvm"
        analysis_checkpoint("dependency-llvm-pin", ordinal, item)
        relative = canonical[len(root_names[1]) + 1 :]
        dep.path(relative, absolute=False, canonical=True)
        need(relative in llvm)
        expected = llvm[relative]
    else:
        analysis_checkpoint("dependency-system-guard", ordinal, item)
        need(any(dep.under(canonical, root) for root in root_names[2:]))
        kind = "system"
    if kind != "system":
        dep.checked_identity(expected)
        expected = dict(expected)
        need(expected["bytes"] <= 16 * MIB)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and type(info.st_size) is int and 0 <= info.st_size <= 16 * MIB)
    before = stamp(info)
    if kind == "system":
        need(info.st_uid == 0 and not info.st_mode & 0o7022 and not os.access(path, os.W_OK))
    else:
        need(info.st_size == expected["bytes"])
    return kind, expected, before


def automatic_compiler_dependency(raw, label, unit, roots, project, llvm, dep):
    """Whole capture-only preflight; reject a foreign late token before any body.

    Physical canonical resolution is metadata-only. The admitted exact mark
    is rejoined to the held descriptor before its first bounded body read.
    The original dependency parser and complete post-receipt join are retained.
    """
    ordinal = unit.get("ordinal", -1)
    analysis_checkpoint("dependency-token-grammar", ordinal)
    tokens = dep.parse_dependencies(raw, label)
    root_names = automatic_dependency_roots(roots, project, llvm, dep)
    cwd = dep.path(unit["directory"], absolute=True, canonical=True)
    source = dep.path(unit["source"], absolute=True, canonical=True)
    need(dep.under(source, root_names[0]))
    planned, aliases, occurrences = {}, {}, []
    total = 0
    for item_index, token in enumerate(tokens):
        analysis_checkpoint("dependency-token-resolution", ordinal, item_index)
        requested = token if token.startswith("/") else cwd + "/" + token
        dep.path(requested, absolute=True, canonical=False)
        path = Path(requested).resolve(strict=True)
        canonical = dep.path(str(path), absolute=True, canonical=True)
        need(requested not in aliases or aliases[requested] == canonical)
        aliases[requested] = canonical
        observation = automatic_dependency_preflight(path, root_names, project, llvm, dep, ordinal, item_index)
        if canonical in planned:
            need(planned[canonical][0] == observation)
        else:
            amount = observation[2][2]
            analysis_checkpoint("dependency-cumulative-budget", ordinal, item_index)
            need(total + amount <= 128 * MIB)
            total += amount
            planned[canonical] = observation, item_index
        occurrences.append({"token": token, "requested": requested, "resolved": canonical})
    need(source in planned)
    roles, bodies = {}, {}
    observed_total = 0
    for canonical, (observation, item_index) in planned.items():
        kind, expected, before = observation
        path = Path(canonical)
        analysis_checkpoint("dependency-held-read", ordinal, item_index)
        data, mark = read_role(path, before[2], single=False, expected_mark=before)
        need(mark == before and len(data) == before[2])
        pin = identity(data)
        if kind == "project":
            analysis_checkpoint("dependency-project-pin", ordinal, item_index)
            need(pin == expected == project.get(path.relative_to(Path(root_names[0])).as_posix()))
        elif kind == "llvm":
            analysis_checkpoint("dependency-llvm-pin", ordinal, item_index)
            need(pin == expected == llvm.get(path.relative_to(Path(root_names[1])).as_posix()))
        else:
            analysis_checkpoint("dependency-system-guard", ordinal, item_index)
            current = path.lstat()
            need(
                stamp(current) == before
                and current.st_uid == 0
                and not current.st_mode & 0o7022
                and not os.access(path, os.W_OK)
            )
        analysis_checkpoint("dependency-cumulative-budget", ordinal, item_index)
        need(observed_total + len(data) <= total <= 128 * MIB)
        observed_total += len(data)
        roles[canonical] = {"kind": kind, "identity": pin}
        bodies[canonical] = data
    need(observed_total == total)
    analysis_checkpoint("dependency-join", ordinal)
    receipt = dep.dependency_join(raw, label, source, cwd, roots, occurrences, roles, project, llvm)
    return receipt, bodies, occurrences


def compiler_dependency(raw, label, unit, roots, project, llvm, dep, *, capture=False):
    if capture:
        return automatic_compiler_dependency(raw, label, unit, roots, project, llvm, dep)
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
    return (receipt, bodies, occurrences) if capture else (receipt, bodies)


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


def observe_current(source, head, env, policy_raw, material, *, reader=None, object_format="sha256"):
    material.format_width(object_format)
    deadline = time.monotonic() + 120
    material_checkpoint("material-stock-git")
    git_initial = fixed_host_tool(GIT)

    def read(args, cap, data=None):
        need(time.monotonic() < deadline)
        result = git_read(source, env, args, cap, data=data) if reader is None else reader(args, cap, data)
        need(time.monotonic() < deadline)
        return result

    material_checkpoint("material-head")
    need(read(["rev-parse", "--verify", "HEAD"], 128) == (head + "\n").encode("ascii"))
    material_checkpoint("material-object-format")
    need(read(["rev-parse", "--show-object-format=storage"], 32) == (object_format + "\n").encode("ascii"))
    material_checkpoint("material-commit-read")
    commit_raw = read(["cat-file", "commit", head], material.MAX_COMMIT_BYTES)
    material_checkpoint("material-commit-tree")
    tree = material.commit_tree(commit_raw, head, object_format)
    material_checkpoint("material-tree-read")
    tree_raw = read(["ls-tree", "-r", "-t", "-z", "--full-tree", tree], material.MAX_TREE_BYTES)
    material_checkpoint("material-tree-parse")
    native = material.parse_rows(tree_raw, object_format)
    material_checkpoint("material-tree-verify")
    material.verify_tree(native, tree, object_format)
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
    result = material.observe_material(policy_raw, head, commit_raw, tree_raw, bodies, object_format=object_format)
    material_checkpoint("material-repeat")
    need(
        read(["rev-parse", "--verify", "HEAD"], 128) == (head + "\n").encode("ascii")
        and read(["ls-tree", "-r", "-t", "-z", "--full-tree", tree], material.MAX_TREE_BYTES) == tree_raw
        and fixed_host_tool(GIT) == git_initial
    )
    return result, bodies


PROFILE_DIRECT = "ram-direct7-v1"
PROFILE_FRONTIER0 = "ram-direct-frontier0-v1"
# Exact seven separately selected CPU TUs and their literal local-source
# candidate closure. These pins do not assert compiler-observed dependencies,
# title, or broader coverage; actual -M and current material must still join.
FRONTIER0_PINS = (
    (
        "research/adaptive_page/adaptive_page.hpp",
        "CXX_HEADER",
        "SELECTED_DIRECT",
        "100644",
        12501,
        "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8",
        "e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9",
    ),
    (
        "research/adaptive_page/arena_ingest_contract_tests.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        12350,
        "40eb6425366cb1ace9f876e1ecdb1afd92feab9a890444004095faf433ae8215",
        "1d7f1e779568b51354ec0b72fd4a8266be71c082461acbfafcf09bc853cd6faa",
    ),
    (
        "research/adaptive_page/arena_ingest_fixture.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        4160,
        "05a71c9e2d7ee4f02e6f729e2345c3797646558fe023bcaeb8d12e35f753b0ad",
        "7d1c5b8e44c464e5d83613e1df8c4da4124a7ab7de21cfab419217a86b130d47",
    ),
    (
        "research/adaptive_page/owned_adaptive_arena.hpp",
        "CXX_HEADER",
        "SELECTED_DIRECT",
        "100644",
        13064,
        "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78",
        "d67ac631ffd10c3319004c95217249637b531a978c4609e20816f886a251cf79",
    ),
    (
        "research/adaptive_page/owned_adaptive_buffer.hpp",
        "CXX_HEADER",
        "SELECTED_DIRECT",
        "100644",
        13051,
        "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b",
        "cec30b6693aa1afd4bdfac9a5f2952f70fe691ffee2958fb72e45ea7f100f79d",
    ),
    (
        "research/adaptive_page/owned_adaptive_ingest.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        15481,
        "7e38a898378d7b1aee97f8efe5c91529d99aa55329c6bc886cef47d74aa05a73",
        "f163059199cae64e1524fc72e913a9950d462b4fe9439a60a5316a951ae2d4cd",
    ),
    (
        "research/adaptive_page/owned_adaptive_ingest_contract.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        6850,
        "5e21da6a04af5ae9cb9312ac742c6f57288f6a39849a7a61b154fdc26c94ed5d",
        "2f41798f65ed42586e9d30f2c7e69cfeff7437169a024db956e511ae4f2385ae",
    ),
    (
        "research/adaptive_page/owned_adaptive_page.hpp",
        "CXX_HEADER",
        "SELECTED_DIRECT",
        "100644",
        122892,
        "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd",
        "d1b07efc71f41c3245512486535a74951f7f872673ce01aba77ed7273775898e",
    ),
    (
        "research/common_cpu_block/block_codec_v1.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        3194,
        "4f141e3f81a536f1ab9c6c5969e69758e8d1ac2bc55883c8608578b6fd771dbe",
        "bf49ec46d0591f331bd946991e1625e3698860a21952ffd1f7a1e4a5e00eda4f",
    ),
    (
        "research/common_cpu_block/block_codec_v1_public_consumer.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        570,
        "35404f3d3cb29b8d8694aa489be1e490aaed1e21598e5329595d66297fc838eb",
        "17b200015c8c9430efa444e30303d97cdb8589c162886427a61b7082715ee59c",
    ),
    (
        "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        8623,
        "3bd7c03ced28c426d79825a7c0524b01f21dafafa47c945238728f420feb48fa",
        "8192ba81c672b07f8171ff423832ceaee3209a5fc87d19e633fe91bb1ddc3b00",
    ),
    (
        "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        12733,
        "50f78e3cb3cd75c565a781cab3207ef5433b2b7d672f05e6eb2c2fb6b7340e3b",
        "d4064749dc04d91160684ce8be26b1514033b672c76634a9ddebf5d9bb863614",
    ),
    (
        "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        7360,
        "b388e9b6570bd67f819c5bb5ed3bbfc0537c0979ab3e558f8a89214916ac5f3e",
        "88bace1a721c3b980aa6c5ba9b4cfe1a979b172687df999f73172deb21049d60",
    ),
    (
        "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        24356,
        "6e264f0879737ca9a3ee366e0b50260deec24b566a7112e34af3ce69f645811f",
        "0a4b7644440ed714245559486b7c1ee3f513d000667289fd01078e6dcd6e12a5",
    ),
    (
        "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        32109,
        "4fb8ad33679001f0da426201fd8a02c4ffbde0f5d91f8bbf54165bdfe093b8b5",
        "0f6bcb9a4969254edd4c43c3d7a71b3ddbd50c7515389778771fb4f0541f12ac",
    ),
    (
        "research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        7140,
        "7daf09d71dc0971aeaf8f07f51d58c20941210a6fa5cfea0eeed80e753b62417",
        "d885067110390a654a17c6b495975416a41194892c17abec28d24300789a5b9b",
    ),
    (
        "research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        12103,
        "f430e350632bf756c27c4ff6d21cd45b30ed07638fd1a2c4702de28453d90f98",
        "5f95669429f187e45691d4468467bd699d68f417c63be62cac77798273008584",
    ),
    (
        "research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        9221,
        "28a6952ea38603dd24a471f0732beb50ef722c94133cff6d78d12c3d06dc56c6",
        "2e164069655adff8710023d927b7dc25ca5b00c87c60572adf5a6691aa345c5e",
    ),
    (
        "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        36326,
        "32ef11dd6456ce991b64769507623b0a5e45b87fe36942e218600f1713308d5e",
        "15623e3301f7548cdd343a240bad7c813a6cede3e40d5e848ce7eda3aed1ef5a",
    ),
    (
        "research/decimal_lane/context_rank/context_rank_oracle.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        12302,
        "a73e03dd90074ee96255c77852af45619d378ea64d17ec934ac9e1a99ab9d1c3",
        "9c248ca1a158b33fc1d732f13bd5bb9b1b82c0a55d9fc69fc85fb5cfbbc83bdf",
    ),
    (
        "research/decimal_lane/context_rank/context_rank_reference.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        15402,
        "b12de86c4eaccb9c9565152076715a7a15ab3f2e31d926319eba2366404ad5a2",
        "449deeb512eb8b23126d5475cf9056d50bc8b816f4d9576db6b4cd122e297a3a",
    ),
    (
        "research/decimal_lane/context_rank/context_rank_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        12963,
        "6b5d89181e07f56fb1b0a74bf64482b9b2c7e374525b3594d28995f86f1fbc47",
        "6adead69305e18973177993fc364c9cc5b175868c8ba8dd4ddaa87c846fc5b4b",
    ),
    (
        "research/decimal_lane/context_rank/cr_jl_oracle.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        16867,
        "f8c4de6038ecd04def57cae534dd03bf226981d128b78ba7fbd39062a7890627",
        "5c4592dad3ca8f029594a2a4fffe4ddf364294c3fe01a062fedba924a84f01e7",
    ),
    (
        "research/decimal_lane/context_rank/cr_jl_reference.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        16576,
        "0a02a766ab47697089be0a8257287a8171c74a096cd7a6af5646e80bc815e6b2",
        "859e337c8350a6c0d56a0f463ba645da47934ebf61cec186f26366a40a44f56e",
    ),
    (
        "research/decimal_lane/context_rank/cr_jl_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        19038,
        "426d8d83bdc59d92dd80554d12d024e414079dce2b685dc6920290ba032a17c1",
        "f02a981f0b806f11ad36c42fc6bfc91dbdca667afd4155cd86472b5a282cbcde",
    ),
    (
        "research/decimal_lane/context_rank/cr_jl_types.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        1579,
        "2dd255743f43df0829cea98c5f6f7d8a72c53c4537b5059cd71f4072c3cd1c65",
        "26bf9ad8df58681be6b2544357375f4a56d14b669083c90f82dbcf63322f2024",
    ),
    (
        "research/decimal_lane/tagged_context/tagged_context_oracle.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        11164,
        "b5c630b3a1f9e18ff6b04ed8694f701a8c9b54da20d27800c127137de733ae90",
        "b1159c0c7b8f9004fbd41e704baf0613094ddd95fc781f0a9e0669a97c2523ae",
    ),
    (
        "research/decimal_lane/tagged_context/tagged_context_reference.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        11214,
        "41eb3a9de6db89ea737977146b8f0e4b2e327abd8b7c7d9d601ce303416d97de",
        "6e8bc30f5e261e90a4e3c531bd8d81df8a18c99e32df8ad408d21097d69ed399",
    ),
)
FRONTIER0_LOCAL = (
    (
        "research/adaptive_page/owned_adaptive_ingest_contract.cpp",
        (
            "research/adaptive_page/owned_adaptive_ingest_contract.cpp",
            "research/adaptive_page/adaptive_page.hpp",
            "research/adaptive_page/arena_ingest_contract_tests.hpp",
            "research/adaptive_page/arena_ingest_fixture.hpp",
            "research/adaptive_page/owned_adaptive_arena.hpp",
            "research/adaptive_page/owned_adaptive_buffer.hpp",
            "research/adaptive_page/owned_adaptive_ingest.hpp",
            "research/adaptive_page/owned_adaptive_page.hpp",
        ),
    ),
    (
        "research/common_cpu_block/block_codec_v1_public_consumer.cpp",
        (
            "research/common_cpu_block/block_codec_v1_public_consumer.cpp",
            "research/common_cpu_block/block_codec_v1.hpp",
        ),
    ),
    (
        "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp",
        (
            "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp",
            "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp",
        ),
    ),
    (
        "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp",
        (
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp",
        ),
    ),
    (
        "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp",
        (
            "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp",
            "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp",
            "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp",
            "research/decimal_lane/tagged_context/tagged_context_oracle.hpp",
            "research/decimal_lane/tagged_context/tagged_context_reference.hpp",
        ),
    ),
    (
        "research/decimal_lane/context_rank/context_rank_tests.cpp",
        (
            "research/decimal_lane/context_rank/context_rank_tests.cpp",
            "research/decimal_lane/context_rank/context_rank_oracle.hpp",
            "research/decimal_lane/context_rank/context_rank_reference.hpp",
        ),
    ),
    (
        "research/decimal_lane/context_rank/cr_jl_tests.cpp",
        (
            "research/decimal_lane/context_rank/cr_jl_tests.cpp",
            "research/decimal_lane/context_rank/cr_jl_oracle.hpp",
            "research/decimal_lane/context_rank/cr_jl_reference.hpp",
            "research/decimal_lane/context_rank/cr_jl_types.hpp",
        ),
    ),
)
FRONTIER0_ROLES = 28
FRONTIER0_BYTES = 471189


def frontier0_selected(manifest):
    """Select fixed pins only from the independently authenticated material.

    The caller must retain the existing full material.selected_material and
    current native/checkout reobservation. This pure join alone is not that
    authority and does not execute a compiler.
    """
    need(type(manifest) is dict and all(type(key) is str for key in manifest))
    rows = manifest.get("source_roles")
    need(type(rows) is list and FRONTIER0_ROLES <= len(rows) <= 768)
    fields = ("path", "kind", "disposition", "mode", "bytes", "sha256", "git_sha256")
    expect = {row[0]: dict(zip(fields, row, strict=True)) for row in FRONTIER0_PINS}
    need(
        len(expect) == FRONTIER0_ROLES
        and sum(row["bytes"] for row in expect.values()) == FRONTIER0_BYTES
        and len(FRONTIER0_LOCAL) == 7
        and set(expect) == {path for _, local in FRONTIER0_LOCAL for path in local}
    )
    out, seen = {}, set()
    for row in rows:
        need(type(row) is dict and all(type(key) is str for key in row) and set(row) == set(fields))
        need(all(type(row[name]) is str for name in fields if name != "bytes") and type(row["bytes"]) is int)
        path = row["path"]
        need(path not in seen)
        seen.add(path)
        if path in expect:
            need(row == expect[path])
            out[path] = row
    need(set(out) == set(expect))
    return out


def frontier0_profile(basis):
    need(
        type(basis) in (tuple, list)
        and all(type(value) is str for value in basis)
        and tuple(basis) == ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
    )
    return [
        {"source": source, "basis": list(basis), "local_dependencies": list(local)} for source, local in FRONTIER0_LOCAL
    ]


PROFILE_PLANNER1 = "ram-lane-lag-planner1-v1"
PLANNER1_PINS = (
    (
        "research/adaptive_page/adaptive_page.hpp",
        "CXX_HEADER",
        "SELECTED_DIRECT",
        "100644",
        12501,
        "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8",
        "e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9",
    ),
    (
        "research/adaptive_page/lane_lag_equivalence_v1.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        5214,
        "3413991330c8e11c77ba1528e6da48deaba0dbf4a4ed1805066c361d617c9cb7",
        "1ea6ba904030ec8c5cf5907fcc4daead1e04bde29e0378ddfcc572ac5bd8ee31",
    ),
    (
        "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp",
        "CXX_TU",
        "UNASSESSED",
        "100644",
        55215,
        "ee3dbfb4c50a074b9eb0d052ad854a4365fdc0750e96de6d053bdf7fd61f3027",
        "fd571535f0dbd73f5b5da9d2559b59821742634cf21dee66479780fddb659442",
    ),
    (
        "research/adaptive_page/lane_lag_page.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        15224,
        "8251317203e72cafa2b3ce94bd60c12e1cf450fb56c0aaccdaed594007452181",
        "26946ca777a559316b82fb66a52786b667b7400288f243934deaf39405c2cd2b",
    ),
    (
        "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp",
        "CXX_HEADER",
        "UNASSESSED",
        "100644",
        4031,
        "a8674defbd19a3b5844d5347af5ad4194b38a0c205cea64d3280956e4277553d",
        "b38a79303135418e632584b5b9bf5b21cec8888c08416e53d4b4c6cc646427c0",
    ),
)
PLANNER1_ROLES = 5
PLANNER1_BYTES = 92185
PLANNER1_SOURCE = "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp"
PLANNER1_LOCAL = (
    "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp",
    "research/adaptive_page/lane_lag_equivalence_v1.hpp",
    "research/adaptive_page/lane_lag_page.hpp",
    "research/adaptive_page/adaptive_page.hpp",
    "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp",
)


def planner1_selected(manifest):
    """Fixed one-TU planner scope; current native material is separate authority."""
    need(type(manifest) is dict and all(type(key) is str for key in manifest))
    rows = manifest.get("source_roles")
    need(type(rows) is list and PLANNER1_ROLES <= len(rows) <= 768)
    fields = ("path", "kind", "disposition", "mode", "bytes", "sha256", "git_sha256")
    expect = {row[0]: dict(zip(fields, row, strict=True)) for row in PLANNER1_PINS}
    need(
        len(expect) == PLANNER1_ROLES
        and sum(row["bytes"] for row in expect.values()) == PLANNER1_BYTES
        and PLANNER1_LOCAL[0] == PLANNER1_SOURCE
        and set(PLANNER1_LOCAL) == set(expect)
        and len(PLANNER1_LOCAL) == len(set(PLANNER1_LOCAL))
    )
    folded = {name.casefold() for name in expect}
    out, seen = {}, set()
    for row in rows:
        need(type(row) is dict and all(type(key) is str for key in row) and set(row) == set(fields))
        need(all(type(row[name]) is str for name in fields if name != "bytes") and type(row["bytes"]) is int)
        path = row["path"]
        need(path not in seen and "\\" not in path and all(part not in ("", ".", "..") for part in path.split("/")))
        need(path.casefold() not in folded or path in expect)
        seen.add(path)
        if path in expect:
            need(row == expect[path])
            out[path] = row
    need(set(out) == set(expect))
    return out


def planner1_profile(basis):
    need(
        type(basis) in (tuple, list)
        and all(type(value) is str for value in basis)
        and tuple(basis) == ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
    )
    return [{"source": PLANNER1_SOURCE, "basis": list(basis), "local_dependencies": list(PLANNER1_LOCAL)}]


def planner1_exact_selected(selected):
    need(type(selected) is dict and all(type(key) is str for key in selected))
    admitted = planner1_selected({"source_roles": list(selected.values())})
    need(set(selected) == set(admitted) and all(selected[key] is admitted[key] for key in admitted))
    return True


def selected_profile(profile):
    need(type(profile) is str and profile in (PROFILE_DIRECT, PROFILE_FRONTIER0, PROFILE_PLANNER1))
    return profile


def frontier0_exact_selected(selected):
    need(type(selected) is dict and all(type(key) is str for key in selected))
    admitted = frontier0_selected({"source_roles": list(selected.values())})
    need(set(selected) == set(admitted) and all(selected[key] is admitted[key] for key in admitted))
    return True


def stage_material(stage, selected, bodies, *, profile=PROFILE_DIRECT):
    selected_profile(profile)
    if profile == PROFILE_DIRECT:
        need(not os.path.lexists(stage) and len(selected) == 12 and set(selected) <= set(bodies))
    elif profile == PROFILE_FRONTIER0:
        need(not os.path.lexists(stage) and frontier0_exact_selected(selected) and set(selected) <= set(bodies))
    else:
        need(profile == PROFILE_PLANNER1)
        need(not os.path.lexists(stage) and planner1_exact_selected(selected) and set(selected) <= set(bodies))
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


def direct_plan(manifest, selected, basis, compiler, stage, reports, *, profile=PROFILE_DIRECT):
    selected_profile(profile)
    if profile == PROFILE_FRONTIER0:
        need(type(basis) in (tuple, list) and all(type(value) is str for value in basis))
    if profile == PROFILE_PLANNER1:
        need(type(basis) in (tuple, list) and all(type(value) is str for value in basis))
    need(tuple(basis) == ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2"))
    if profile == PROFILE_DIRECT:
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
        rows = manifest["direct_profile"]
    elif profile == PROFILE_FRONTIER0:
        need(
            isinstance(compiler, Path)
            and compiler.is_absolute()
            and isinstance(stage, Path)
            and stage.is_absolute()
            and isinstance(reports, Path)
            and reports.is_absolute()
            and not stage.is_relative_to(reports)
            and not reports.is_relative_to(stage)
            and frontier0_exact_selected(selected)
            and selected == frontier0_selected(manifest)
        )
        rows = frontier0_profile(basis)
    else:
        need(profile == PROFILE_PLANNER1)
        need(
            isinstance(compiler, Path)
            and compiler.is_absolute()
            and isinstance(stage, Path)
            and stage.is_absolute()
            and isinstance(reports, Path)
            and reports.is_absolute()
            and not stage.is_relative_to(reports)
            and not reports.is_relative_to(stage)
            and planner1_exact_selected(selected)
            and selected == planner1_selected(manifest)
        )
        rows = planner1_profile(basis)
    out = []
    used = set()
    for ordinal, row in enumerate(rows):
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
                "target": (
                    "ram-lane-lag-planner1"
                    if profile == PROFILE_PLANNER1
                    else "ram-direct-cpu-selected"
                    if profile == PROFILE_DIRECT
                    else "ram-direct-cpu-frontier0"
                ),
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
        and len({row["report"] for row in out}) == (1 if profile == PROFILE_PLANNER1 else 7)
    )
    if profile == PROFILE_PLANNER1:
        need(len(out) == 1 and out[0]["relative"] == PLANNER1_SOURCE and out[0]["local"] == list(PLANNER1_LOCAL))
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


def calibration_receipt(temporary, run_id, head, material_raw, calibration, push_receipt, *, automatic=False):
    directory = temporary / ("flitz-clang-calibration-" + run_id)
    closed_dir(directory)
    raw, _ = read_role(directory / "private-receipt.json", 16 * MIB)
    receipt = strict_json(raw)
    need(
        receipt["schema"]
        == ("flitz-clang-calibration-private-auto/1" if automatic else "flitz-clang-calibration-private/2")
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


def analyze_selected(
    plan,
    work,
    stage,
    selected,
    bodies,
    llvm_root,
    llvm_files,
    banner,
    env,
    dep,
    sarif,
    calibration,
    *,
    profile=PROFILE_DIRECT,
    runner=None,
    capture_state=None,
):
    selected_profile(profile)
    need((runner is None) == (capture_state is None))
    run_direct = direct if runner is None else runner
    if capture_state is not None:
        need(
            profile == PROFILE_DIRECT
            and type(capture_state) is dict
            and set(capture_state) == {"units", "used", "projector"}
        )
    if profile == PROFILE_FRONTIER0:
        need(frontier0_exact_selected(selected))
    if profile == PROFILE_PLANNER1:
        need(planner1_exact_selected(selected) and len(plan) == 1 and plan[0]["relative"] == PLANNER1_SOURCE)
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
        process, out, err = run_direct(
            unit["dependency_argv"], stage, env, directory / "dependency", min(90, remaining)
        )
        dependency_process = process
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
        if capture_state is not None:
            calibration.automatic_direct_receipt(process, unit["dependency_argv"], out, err, MAX_STREAM)
        analysis_checkpoint("dependency-file-read", ordinal)
        raw = read_role(depfile, 4 * MIB)[0]
        analysis_checkpoint("dependency-admit", ordinal)
        if capture_state is None:
            dependency, dep_bodies = compiler_dependency(
                raw, unit["dependency_target"], unit, roots, project, llvm, dep
            )
        else:
            dependency, dep_bodies, occurrences = compiler_dependency(
                raw, unit["dependency_target"], unit, roots, project, llvm, dep, capture=True
            )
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
        process, out, err = run_direct(unit["analysis_argv"], stage, env, directory / "analyze", min(240, remaining))
        analysis_checkpoint("analyzer-post-budget", ordinal)
        analysis_budget(reports, 0, temporary)
        analysis_checkpoint("analyzer-exit", ordinal)
        need(process["rc"] == 0)
        analysis_checkpoint("analyzer-retirement", ordinal)
        need(process["retired"])
        analysis_checkpoint("analyzer-stdout-empty", ordinal)
        need(not out)
        if capture_state is not None:
            capture_state["projector"].known_direct(process, unit["analysis_argv"], err)
        analysis_checkpoint("sarif-held-read", ordinal)
        report = read_role(Path(unit["report"]), 16 * MIB)[0]
        analysis_checkpoint("sarif-summary", ordinal)
        summary = sarif.report(report, banner)
        analysis_checkpoint("sarif-json", ordinal)
        doc = strict_json(report)
        analysis_checkpoint("sarif-artifact-uris", ordinal)
        artifact_paths = [dep.file_uri(row["location"]["uri"]) for row in doc["runs"][0]["artifacts"]]
        analysis_checkpoint("sarif-dependency-join", ordinal)
        artifact_bodies = {name: dep_bodies[name] for name in artifact_paths}
        joined = dep.report_join(report, banner, dependency, artifact_bodies, sarif.report)
        if capture_state is not None:
            need(joined["state"] == "OBSERVED_PRODUCER_LOCATION_JOIN")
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
        reread = read_role(depfile, 4 * MIB)[0]
        need(reread == raw)
        if capture_state is not None:
            dependency_again, bodies_again, occurrences_again = compiler_dependency(
                reread, unit["dependency_target"], unit, roots, project, llvm, dep, capture=True
            )
            need(dependency_again == dependency and bodies_again == dep_bodies and occurrences_again == occurrences)
            report_again = read_role(Path(unit["report"]), MAX_STREAM)[0]
            need(report_again == report)
            artifacts_again = {name: bodies_again[name] for name in artifact_paths}
            need(
                artifacts_again == artifact_bodies
                and dep.report_join(report_again, banner, dependency_again, artifacts_again, sarif.report) == joined
            )
            context_again = calibration.include_context(
                unit["source"],
                {name: body for name, body in bodies_again.items() if Path(name).is_relative_to(stage)},
                set(bodies_again),
                [str(stage)],
            )
            textual_again = calibration.textminimal_join(
                report_again, sarif, banner, out, err, {name: name for name in bodies_again}, context_again
            )
            need(textual_again == textual)
            captured = {
                "plan": unit,
                "dependency_raw": raw,
                "dependency": dependency,
                "reobserved_dependency": dependency_again,
                "occurrences": occurrences,
                "reobserved_occurrences": occurrences_again,
                "dependency_process": dependency_process,
                "analysis_process": process,
                "report_raw": report,
                "report_identity": identity(report),
                "joined": joined,
                "artifact_bodies": artifact_bodies,
                "diagnostic": err,
                "textminimal": textual,
                "reobserved_textminimal": textual_again,
            }
            capture_state["used"] = append_automatic_capture(
                capture_state["units"], capture_state["used"], captured, capture_state["projector"], dep
            )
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
        if capture_state is not None:
            pass  # The complete private capture, never the truncated log, is the automatic authority.
        elif profile == PROFILE_PLANNER1:
            print(
                f"CLANG_RAM_LANE_LAG_PLANNER_UNIT profile={profile} ordinal={unit['ordinal']} selected=1 "
                f"state={joined['state']} findings={summary['findings']} local_roles={len(local)}",
                flush=True,
            )
        else:
            print(
                (
                    "CLANG_RAM_DIRECT_UNIT "
                    if profile == PROFILE_DIRECT
                    else f"CLANG_RAM_DIRECT_FRONTIER_UNIT profile={profile} "
                )
                + f"ordinal={unit['ordinal']} selected=7 state={joined['state']} "
                f"findings={summary['findings']} local_roles={len(local)}",
                flush=True,
            )
    analysis_checkpoint("reconcile", -1)
    observed = sarif.reconcile(
        {
            "state": "ADMISSION_CONSISTENCY_ONLY_NO_EXECUTION",
            "selected_units": 1 if profile == PROFILE_PLANNER1 else 7,
            "rows": admitted,
        },
        terminal,
        raw_reports,
        banner,
    )
    analysis_checkpoint("reconcile-counts", -1)
    counts = observed["summary"]
    if profile == PROFILE_PLANNER1:
        need(
            counts["selected"] == counts["attempted"] == counts["retired"] == counts["completed_reports"] == 1
            and counts["reported_findings"] == findings
            and counts["failed_or_held"] == 0
            and len(completion) == 1
        )
    else:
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
    automatic_scope = env0.get("FLITZ_RAM_AUTOMATIC_SCOPE")
    auto = automatic_scope == "RAM_DIRECT7_V1"
    need(auto or automatic_scope is None)
    need(
        env0.get("GITHUB_ACTIONS") == "true"
        and env0.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and env0.get("RUNNER_OS") == "Linux"
        and env0.get("RUNNER_ARCH") == "X64"
        and env0.get("GITHUB_REPOSITORY") == "strmt7/FlitzRAM"
        and env0.get("GITHUB_REF") == "refs/heads/main"
        and env0.get("GITHUB_EVENT_NAME") in (("push",) if auto else ("workflow_dispatch", "push"))
        and env0.get("GITHUB_RUN_ATTEMPT") == "1"
        and env0.get("GITHUB_ACTOR") == "strmt7"
        and env0.get("GITHUB_TRIGGERING_ACTOR") == "strmt7"
        and env0.get("FLITZ_CALIBRATION_PUBLIC") == "public:false"
        and env0.get("GITHUB_WORKFLOW_REF")
        == (
            "strmt7/FlitzRAM/.github/workflows/clang-ram-automatic-scoped.yml@refs/heads/main"
            if auto
            else "strmt7/FlitzRAM/.github/workflows/clang-ram-direct-command.yml@refs/heads/main"
        )
        and "GH_TOKEN" not in env0
        and "GITHUB_TOKEN" not in env0
    )
    profile = selected_profile(env0.get("FLITZ_RAM_DIRECT_PROFILE", PROFILE_DIRECT))
    need(profile == PROFILE_DIRECT or not auto and env0["GITHUB_EVENT_NAME"] == "push")
    head, run_id = env0["GITHUB_SHA"], env0["GITHUB_RUN_ID"]
    object_format = env0.get("FLITZ_RAM_NATIVE_OBJECT_FORMAT", "sha256")
    need(object_format in ("sha256", "sha1"))
    width = 40 if object_format == "sha1" else 64
    need(
        object_format != "sha1"
        or profile == PROFILE_DIRECT
        and (auto or env0["GITHUB_EVENT_NAME"] == "workflow_dispatch")
    )
    need(
        re.fullmatch(r"[a-f0-9]{" + str(width) + r"}", head)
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
    if auto:
        need(not calibration._AUTO_PHASES)
        auto_modules = calibration.automatic_imports(source_dir, {"clang_ram_direct_material": material})
        route_phase, route_env = calibration.automatic_route_phase(auto_modules, source, temporary, run_id, sys.argv[1])
        push_receipt = calibration.automatic_route_visit(env0, source, temporary, route_phase, route_env, auto_modules)
        decision = push_receipt["result"]["decision"]
        if decision == "NOT_SELECTED":
            need(
                sys.argv[1] == "material"
                and calibration.automatic_route_visit(env0, source, temporary, route_phase, route_env, auto_modules)
                == push_receipt
            )
            route_phase.finish(14)
            calibration.automatic_output(temporary, "selection", "skip")
            print(
                "FLITZ_RAM_AUTO_ROUTE decision=NOT_SELECTED scanner=NO upload=NO repository_coverage=UNASSESSED",
                flush=True,
            )
            return 0
        need(decision == "PILOT")
    else:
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
        expected_work = {"home", "tmp", "reports", "material.json"}
        if auto:
            expected_work.add("automatic-route.json")
            route_body = auto_modules["clang_ram_automatic_route"].canonical(push_receipt)
            need(read_role(work / "automatic-route.json", MAX_STREAM)[0] == route_body)
        need({p.name for p in work.iterdir()} == expected_work)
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
    reader = None
    if auto:
        native_phase = calibration.AutomaticPhase(
            auto_modules, "material", temporary / ("flitz-ram-auto-native-" + run_id + "-" + sys.argv[1]), source
        )
        native_phase.start()

        def reader(args, cap, data):
            return automatic_material_read(native_phase, env, args, cap, data, calibration)

    manifest, bodies = observe_current(
        source, head, env, policy_raw, material, reader=reader, object_format=object_format
    )
    material_checkpoint("material-select")
    selected = material.selected_material(manifest, policy_raw, head, manifest["tree"], object_format=object_format)
    if profile == PROFILE_FRONTIER0:
        selected = frontier0_selected(manifest)
    if profile == PROFILE_PLANNER1:
        selected = planner1_selected(manifest)
    material_checkpoint("material-receipt-cap")
    material_raw = encode_material_receipt(material, manifest)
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
        if auto:
            native_phase.finish(len(manifest["source_roles"]) + 7)
            need(
                calibration.automatic_route_visit(env0, source, temporary, route_phase, route_env, auto_modules)
                == push_receipt
            )
            route_phase.finish(14)
            route_body = auto_modules["clang_ram_automatic_route"].canonical(push_receipt)
            write(work / "automatic-route.json", route_body)
            need(read_role(work / "automatic-route.json", MAX_STREAM)[0] == route_body)
            calibration.automatic_output(temporary, "selection", "continue")
            print(
                "FLITZ_RAM_AUTO_ROUTE decision=PILOT selected=7 scanner=NO upload=NO repository_coverage=UNASSESSED",
                flush=True,
            )
            return 0
        print(
            "CLANG_RAM_DIRECT_MATERIAL state=OBSERVED roles=337 selected_roles=12 unassessed_roles=325 "
            f"selected_tu=7 bytes={manifest['source_bytes']} selected_bytes={manifest['selected_bytes']} "
            f"native_{object_format}=YES cmake=NO compile_database=NO analyzer=NO repository_coverage=UNASSESSED",
            flush=True,
        )
        if profile == PROFILE_FRONTIER0:
            print(
                f"CLANG_RAM_DIRECT_FRONTIER_MATERIAL profile={profile} selected_tu=7 "
                f"local_roles={len(selected)} full_roles={len(manifest['source_roles'])} "
                "dependency_graph=UNASSESSED analyzer=NO upload=NO",
                flush=True,
            )
        if profile == PROFILE_PLANNER1:
            print(
                f"CLANG_RAM_LANE_LAG_PLANNER_MATERIAL profile={profile} selected_tu=1 "
                f"local_roles={len(selected)} full_roles={len(manifest['source_roles'])} "
                "dependency_graph=UNASSESSED analyzer=NO upload=NO",
                flush=True,
            )
        return 0
    material_checkpoint("material-previous-receipt")
    previous = read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0]
    material_checkpoint("material-reobservation")
    material.verify_reobservation(previous, manifest)
    PHASE = "calibration"
    calibration_raw, calibration_data, llvm_root, llvm_files, clang = calibration_receipt(
        temporary, run_id, head, previous, calibration, push_receipt, automatic=auto
    )
    analysis_budget(work / "reports", ANALYSIS_COMMAND_RESERVE, work / "tmp")
    runner = None
    capture_state = None
    if auto:
        stage = work / "source"
        stage_material(stage, selected, bodies, profile=profile)
        analysis_phase = calibration.AutomaticPhase(
            auto_modules, "analysis", work / "reports" / "command-streams", stage
        )
        analysis_phase.start()

        def runner(argv, cwd, command_env, location, timeout, *, stdin=None, cap=MAX_STREAM):
            need(cwd == stage and stdin is None and location.name in ("clang-version", "dependency", "analyze"))
            return analysis_phase.execute(location.name, tuple(map(str, argv)), command_env, None, cap, timeout)

        row, out, err = runner([clang, "--version"], stage, env, work / "reports" / "clang-version", 20)
        calibration.automatic_direct_receipt(row, [str(clang), "--version"], out, err, MAX_STREAM)
    else:
        row, out, err = direct([clang, "--version"], work, env, work / "reports" / "clang-version", 20)
    need(row["rc"] == 0 and row["retired"] and not err)
    banner = out.decode("utf-8").splitlines()[0]
    need(re.fullmatch(r"clang version 23\.1\.8(?: [\x20-\x7e]+)?", banner))
    PHASE = "selected-stage"
    stage = work / "source"
    if not auto:
        stage_material(stage, selected, bodies, profile=profile)
    else:
        projector = auto_modules["clang_ram_automatic_scoped_sarif"]
        staged_bodies = {name: read_role(stage / name, material.MAX_SOURCE_BYTES)[0] for name in selected}
        current_selected = {name: bodies[name] for name in selected}
        need(staged_bodies == current_selected)
        capture_state = {
            "units": [],
            "used": projector.charge_sources(previous, staged_bodies, current_selected),
            "projector": projector,
        }
    plan = direct_plan(manifest, selected, material.BASIS, clang, stage, work / "reports", profile=profile)
    save(work / "private-plan.json", plan)
    PHASE = "analysis"
    observed, completed, findings, held, routes, total = analyze_selected(
        plan,
        work,
        stage,
        selected,
        bodies,
        llvm_root,
        llvm_files,
        banner,
        env,
        dep,
        sarif,
        calibration,
        profile=profile,
        runner=runner,
        capture_state=capture_state,
    )
    if auto:
        analysis_phase.finish(15)
    PHASE = "final-custody"
    again, second_bodies = observe_current(
        source, head, env, policy_raw, material, reader=reader, object_format=object_format
    )
    material.verify_reobservation(previous, again)
    need(again == manifest and second_bodies == bodies)
    if profile == PROFILE_FRONTIER0:
        need(frontier0_selected(again) == selected)
    if profile == PROFILE_PLANNER1:
        need(planner1_selected(again) == selected)
    need(read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0] == previous)
    need(read_role(policy_path, POLICY[0])[0] == policy_raw)
    for name, module in modules.items():
        pinned_module(module, source_dir, name)
    check_staged(stage, selected, bodies)
    need(
        calibration_receipt(temporary, run_id, head, previous, calibration, push_receipt, automatic=auto)[:4]
        == (calibration_raw, calibration_data, llvm_root, llvm_files)
    )
    if auto:
        native_phase.finish(2 * (len(manifest["source_roles"]) + 7))
        need(
            calibration.automatic_route_visit(env0, source, temporary, route_phase, route_env, auto_modules)
            == push_receipt
        )
        route_phase.finish(14)
        need(read_role(work / "automatic-route.json", MAX_STREAM)[0] == route_body)
    else:
        need(calibration.pulse_admission(env0, source, temporary, head) == push_receipt)
    need(all(not os.path.lexists(row["object"]) for row in plan))
    analysis_budget(work / "reports", 0, work / "tmp")
    if auto:
        need(held == 0 and len(capture_state["units"]) == 7)
        common = auto_modules["flitz_automatic_scoped_sarif"]
        context = projector.context_from_authority(
            head,
            push_receipt["claim"]["before"],
            run_id,
            push_receipt,
            previous,
            policy_raw,
            calibration_raw,
            common,
            strict_json,
            object_format=object_format,
        )
        current_selected = {name: second_bodies[name] for name in selected}
        staged_again = {name: read_role(stage / name, material.MAX_SOURCE_BYTES)[0] for name in selected}
        need(staged_again == staged_bodies == current_selected)
        pins = {
            name: {"bytes": row["bytes"], "sha256": row["sha256"], "native": row[material.native_key(object_format)]}
            for name, row in selected.items()
        }
        llvm_pins = {
            name: row
            for name, row in llvm_files.items()
            if set(row) == {"bytes", "sha256"} and row["bytes"] <= MAX_STREAM
        }
        exact_charge = projector.charge_sources(previous, staged_again, current_selected)
        for unit in capture_state["units"]:
            exact_charge = projector.charge_unit(exact_charge, unit, dep)
        need(exact_charge == capture_state["used"])
        category, document = projector.project(
            context,
            previous,
            manifest["direct_profile"],
            pins,
            staged_again,
            current_selected,
            str(clang),
            str(stage),
            str(work / "reports"),
            str(llvm_root),
            llvm_pins,
            banner,
            capture_state["units"],
            common,
            dep,
            sarif,
            strict_json,
        )
        props = document["runs"][0]["properties"]
        need(
            props["selectedUnitCount"] == 7
            and props["publicDependencyRoles"] == 12
            and props["producerFindings"] == findings
            and props["firstPartyResults"] + props["outsideSelectedFirstPartyScope"] == findings
            and props["repositoryCoverage"] == "UNASSESSED"
        )
        raw = common.canonical(document)
        need(0 < len(raw) <= MIB)
        output = work / "automatic-selected-first-party.sarif"
        write(output, raw)
        frozen = read_role(output, MIB)
        need(frozen[0] == raw)
        calibration.automatic_repeat_imports(source_dir, auto_modules)
        for name, module in modules.items():
            pinned_module(module, source_dir, name)
        need(
            read_role(policy_path, POLICY[0])[0] == policy_raw
            and read_role(work / "material.json", material.MAX_MATERIAL_RECEIPT_BYTES)[0] == previous
            and read_role(output, MIB) == frozen
        )
        calibration.automatic_output(temporary, "category", category)
        need(read_role(output, MIB) == frozen)
        print(
            "FLITZ_RAM_AUTOMATIC_SCOPED_SARIF_READY category="
            + category
            + " selected=7 results="
            + str(props["firstPartyResults"])
            + " outside_scope="
            + str(props["outsideSelectedFirstPartyScope"])
            + " bytes="
            + str(len(raw))
            + " sha256="
            + identity(raw)["sha256"]
            + " material_manifest_sha256="
            + props["materialManifestSHA256"]
            + " scope_sha256="
            + props["scopeSHA256"]
            + " repository_coverage=UNASSESSED",
            flush=True,
        )
        return 0
    save(
        work / "private-summary.json",
        {
            "schema": (
                "FLITZ_RAM_CLANG_LANE_LAG_PLANNER_REPORT_R1"
                if profile == PROFILE_PLANNER1
                else "FLITZ_RAM_CLANG_DIRECT_REPORT_R2"
                if profile == PROFILE_DIRECT
                else "FLITZ_RAM_CLANG_DIRECT_FRONTIER_REPORT_R1"
            ),
            **(
                {"profile": profile, "containment": "UNASSESSED"}
                if profile in (PROFILE_FRONTIER0, PROFILE_PLANNER1)
                else {}
            ),
            "source": head,
            "tree": manifest["tree"],
            "material": identity(previous),
            "calibration": identity(calibration_raw),
            "selected_roles": len(selected),
            "selected_tu": 1 if profile == PROFILE_PLANNER1 else 7,
            "unassessed_roles": len(manifest["source_roles"]) - len(selected),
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
        (
            "CLANG_RAM_LANE_LAG_PLANNER_FIRST_PARTY_ROUTES "
            if profile == PROFILE_PLANNER1
            else "CLANG_RAM_DIRECT_FIRST_PARTY_ROUTES "
            if profile == PROFILE_DIRECT
            else "CLANG_RAM_DIRECT_FRONTIER_FIRST_PARTY_ROUTES "
        )
        + json.dumps(
            {
                **({"profile": profile} if profile in (PROFILE_FRONTIER0, PROFILE_PLANNER1) else {}),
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
    if profile == PROFILE_DIRECT:
        print(
            f"CLANG_RAM_DIRECT_ANALYSIS state={'HOLD' if held else 'OBSERVED'} selected_tu=7 "
            f"completed={len(completed)} selected_roles=12 unassessed_roles=325 producer_findings={findings} "
            f"held_index_order={held} cmake=NO compile_database=NO product_build=NO runtime=NO "
            "upload=NO repository_coverage=UNASSESSED",
            flush=True,
        )
    elif profile == PROFILE_PLANNER1:
        print(
            f"CLANG_RAM_LANE_LAG_PLANNER_ANALYSIS profile={profile} state={'HOLD' if held else 'OBSERVED'} "
            f"selected_tu=1 completed={len(completed)} local_roles={len(selected)} "
            f"outside_local_roles={len(manifest['source_roles']) - len(selected)} producer_findings={findings} "
            f"held_index_order={held} cmake=NO compile_database=NO product_build=NO runtime=NO "
            "containment=UNASSESSED upload=NO repository_coverage=UNASSESSED",
            flush=True,
        )
    else:
        print(
            f"CLANG_RAM_DIRECT_FRONTIER_ANALYSIS profile={profile} state={'HOLD' if held else 'OBSERVED'} "
            f"selected_tu=7 completed={len(completed)} local_roles={len(selected)} "
            f"outside_local_roles={len(manifest['source_roles']) - len(selected)} producer_findings={findings} "
            f"held_index_order={held} cmake=NO compile_database=NO product_build=NO runtime=NO "
            "containment=UNASSESSED upload=NO repository_coverage=UNASSESSED",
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
