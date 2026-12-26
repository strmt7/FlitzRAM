"""Distinct one-shot configure-only receipt for two existing RAM projects.

No selected target build/test/link, compilation DB execution, scanner, upload,
device or product. Exact prior stock only under this distinct owner-push admission.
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

AUTHORITY = "EXACT_PRIOR_STOCK_EXISTING_TWO_CONFIGURE_ADMITTED"
ADMITTED = "EXACT_PRIOR_STOCK_EXISTING_TWO_CONFIGURE_ADMITTED"
HEAD = "0f46825a22bc5cb23a963da631291037e6b15a1be974c8b4a5c20c5274de8697"
TREE = "e9b9b02945aae6369264c3de1a71f438f25e5c136b98eee019978c1b9481c543"
MIB = 1024 * 1024
CAP = 512 * 1024
GATE = "tools/ci/ram_existing_two_configure_gate.py"
GATE_TEST = "tools/ci/test_ram_existing_two_configure_gate.py"
MODEL = "tools/ci/ram_existing_two_configure_receipt.py"
MODEL_TEST = "tools/ci/test_ram_existing_two_configure_receipt.py"
DONOR = "tools/ci/fixed7_configure_receipt.py"
STOCK_DONOR = "tools/ci/ram_fixed7_configure_actor.py"
TRANSPORT = "tools/ci/ram_fixed7_stock_transport.py"
CALIBRATION = "tools/ci/clang_known_calibration.py"
SOURCE_PATHS = (
    ".gitattributes",
    ".github/workflows/flitz-ram-existing-two-configure-pulse.yml",
    "LICENSING.md",
    "include/flitz/commerce/store_entitlement_gate.hpp",
    "include/flitz/research/aead_envelope_preflight.hpp",
    "research/adaptive_page/dedup/CMakeLists.txt",
    "research/adaptive_page/lane_lag/CMakeLists.txt",
    "research/tile_rank/CMakeLists.txt",
    "research/tile_rank/authority/CMakeLists.txt",
    "tests/aead/CMakeLists.txt",
    "tests/aead_envelope_preflight_tests.cpp",
    "tests/commerce/CMakeLists.txt",
    "tests/store_entitlement_gate_tests.cpp",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_ram_publisher_tools.py",
    "tools/ci/fixed7_configure_receipt.py",
    "tools/ci/ram_existing_two_configure_actor.py",
    "tools/ci/ram_existing_two_configure_gate.py",
    "tools/ci/ram_existing_two_configure_receipt.py",
    "tools/ci/ram_fixed7_configure_actor.py",
    "tools/ci/ram_fixed7_stock_transport.py",
    "tools/ci/test_ram_existing_two_configure_gate.py",
    "tools/ci/test_ram_existing_two_configure_receipt.py",
)
PROJECT_PATHS = (
    "tests/aead/CMakeLists.txt",
    "tests/commerce/CMakeLists.txt",
    "tests/aead_envelope_preflight_tests.cpp",
    "include/flitz/research/aead_envelope_preflight.hpp",
    "tests/store_entitlement_gate_tests.cpp",
    "include/flitz/commerce/store_entitlement_gate.hpp",
)
RECEIPT_FIELDS = ("schema", "run", "attempt", "head", "before", "tree", "before_tree",
                  "event_raw", "event_authority", "diff", "source")
HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
SAFE = re.compile(r"/[A-Za-z0-9._+/-]{1,511}\Z", re.ASCII)
REPLY = re.compile(r"[A-Za-z0-9_.-]{1,140}\.json\Z", re.ASCII)
PHASE = "start"
DIRECT_STATE = "NOT_OBSERVED"
REASONS = frozenset((
    "authority", "actor-context", "source-roster", "source-extent", "source-repeat",
    "source-pin", "source-import", "source-gate", "pulse-fields", "pulse-context",
    "pulse-event", "path", "custody", "body", "pure-audit", "pure-probe", "pure-tests",
    "pure-method-count", "pure-source", "private-stage", "query", "stage-source",
    "deadline", "publisher-receipt", "verifier-inventory", "direct-context",
    "direct-unknown", "attestation-terminal", "stock-tools", "configure-terminal",
    "configure-stderr", "reply-roster", "reply-extent", "reply-repeat",
    "configure-model", "selected-output-present", "final-repeat", "runtime-repeat",
    "fixed-runtime",
))


class Hold(ValueError):
    """Fixed typed refusal; never includes source, raw provider or token data."""


def need(value, reason):
    if not value:
        raise Hold(reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def native(body):
    return sha(b"blob " + str(len(body)).encode("ascii") + b"\0" + body)


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def canonical(path):
    need(type(path) is Path or isinstance(path, Path), "path")
    need(path.is_absolute() and SAFE.fullmatch(str(path)) is not None
         and all(part not in ("", ".", "..") for part in str(path)[1:].split("/"))
         and path.resolve(strict=True) == path, "path")
    return path


def held(path, cap, allow_empty=False):
    canonical(path)
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
         and not info.st_mode & 0o7022 and (0 if allow_empty else 1) <= info.st_size <= cap,
         "custody")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    def read():
        value = bytearray()
        while len(value) < info.st_size:
            data = os.read(fd, min(65536, info.st_size - len(value)))
            need(bool(data), "body")
            value.extend(data)
        need(os.read(fd, 1) == b"", "body")
        return bytes(value)
    try:
        need(stamp(os.fstat(fd)) == stamp(info), "custody")
        first = read()
        os.lseek(fd, 0, os.SEEK_SET)
        need(read() == first and stamp(os.fstat(fd)) == stamp(info)
             and stamp(path.lstat()) == stamp(info), "body")
    finally:
        os.close(fd)
    return first, stamp(info)


def bounded_names(path, cap):
    canonical(path)
    need(path.is_dir(), "path")
    names = []
    with os.scandir(path) as iterator:
        for entry in iterator:
            need(len(names) < cap and entry.name not in names and not entry.is_symlink(),
                 "reply-roster")
            names.append(entry.name)
    return tuple(sorted(names))


def source_read(workspace):
    need(len(SOURCE_PATHS) == len(set(SOURCE_PATHS)) == 23, "source-roster")
    raw, marks, total = {}, {}, 0
    for name in SOURCE_PATHS:
        body, mark = held(workspace / name, min(CAP, MIB - total))
        need(b"\0" not in body and b"\r" not in body, "source-extent")
        total += len(body)
        raw[name], marks[name] = body, mark
    return raw, marks


def source_authority(raw):
    need(set(raw) == set(SOURCE_PATHS), "source-roster")
    return sha("".join(f"{p}\t100644\t{len(raw[p])}\t{sha(raw[p])}\t{native(raw[p])}\n"
                       for p in sorted(raw)).encode("ascii"))


def load_source(name, body):
    need(name not in sys.modules and type(body) is bytes and 0 < len(body) <= CAP,
         "source-import")
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(body, name + ".py", "exec", dont_inherit=True), module.__dict__)
    return module


def frozen(raw):
    gate = load_source("ram_existing_two_configure_gate", raw[GATE])
    stock = load_source("ram_fixed7_stock_transport", raw[TRANSPORT])
    calibration = load_source("clang_known_calibration", raw[CALIBRATION])
    load_source("fixed7_configure_receipt", raw[DONOR])
    legacy = load_source("ram_fixed7_configure_actor", raw[STOCK_DONOR])
    model = load_source("ram_existing_two_configure_receipt", raw[MODEL])
    need(set(gate.SOURCE_PATHS) == set(SOURCE_PATHS) and gate.BEFORE == HEAD
         and gate.BEFORE_TREE == TREE and set(gate.FIXED) == set(SOURCE_PATHS) - {GATE, gate.WORKFLOW},
         "source-gate")
    for path, (extent, digest, oid) in gate.FIXED.items():
        need((len(raw[path]), sha(raw[path]), native(raw[path])) == (extent, digest, oid), "source-pin")
    need(tuple(legacy.CONFIGURE_TOOLS) == tuple(model.TOOLS), "stock-tools")
    selected = {path: raw[path] for path in PROJECT_PATHS}
    model.source_pins(selected)
    return gate, stock, calibration, legacy, model, selected


def event_context():
    workspace = canonical(Path(os.environ["GITHUB_WORKSPACE"]))
    temporary = canonical(Path(os.environ["RUNNER_TEMP"]))
    need(workspace.is_dir() and temporary.is_dir()
         and not workspace.is_relative_to(temporary) and not temporary.is_relative_to(workspace),
         "path")
    raw, marks = source_read(workspace)
    receipt = {key: os.environ["PULSE_" + key.upper()] for key in RECEIPT_FIELDS}
    need(receipt["before"] == HEAD and receipt["before_tree"] == TREE
         and receipt["attempt"] == "1"
         and all(HEX.fullmatch(receipt[k]) is not None for k in RECEIPT_FIELDS[3:]),
         "pulse-fields")
    need(receipt["source"] == source_authority(raw), "source-pin")
    modules = frozen(raw)
    gate = modules[0]
    head, run = gate.context(os.environ)
    need((receipt["schema"], receipt["head"], receipt["run"]) == (gate.SCHEMA, head, run),
         "pulse-context")
    event = Path(os.environ["GITHUB_EVENT_PATH"])
    need(event.is_relative_to(temporary), "pulse-event")
    event_raw, event_mark = held(event, 4 * MIB)
    need(receipt["event_raw"] == sha(event_raw)
         and receipt["event_authority"] == gate.event_claim(event_raw, head, HEAD)["authority"],
         "pulse-event")
    return workspace, temporary, raw, marks, event, event_raw, event_mark, modules


def pure(raw, modules):
    _gate, stock, _calibration, legacy, model, selected = modules
    gate_test = load_source("test_ram_existing_two_configure_gate", raw[GATE_TEST])
    model_test = load_source("test_ram_existing_two_configure_receipt", raw[MODEL_TEST])
    need(model_test.BOUND_SOURCE_BODIES is None and copy.__name__ == "copy", "pure-source")
    model_test.BOUND_SOURCE_BODIES = dict(selected)
    active, denied, probes = True, [], []
    def audit(event, args):
        if not active:
            return
        if event == "flitz.existing_two.pure.probe":
            need(args == ("fixed", 1), "pure-probe")
            probes.append(1)
            need(len(probes) <= 2, "pure-probe")
        if event == "open" or event.startswith((
                "socket.", "subprocess.", "ctypes.", "os.exec", "os.spawn", "os.fork",
                "os.posix_spawn")) or event in {
                    "os.system", "os.remove", "os.rename", "os.mkdir", "os.rmdir",
                    "os.chmod", "os.chown", "os.symlink", "os.link", "os.chdir",
                    "os.putenv", "os.unsetenv", "os.truncate", "os.listdir", "os.scandir",
                    "os.utime", "os.setxattr", "os.removexattr", "os.fchmod", "os.fchown",
                }:
            denied.append(1)
            raise Hold("pure-audit")
    sys.addaudithook(audit)
    try:
        sys.audit("flitz.existing_two.pure.probe", "fixed", 1)
        need(probes == [1], "pure-probe")
        suite = unittest.TestSuite()
        loader = unittest.TestLoader()
        suite.addTests(loader.loadTestsFromModule(gate_test))
        suite.addTests(loader.loadTestsFromModule(model_test))
        need(suite.countTestCases() == 23, "pure-method-count")
        result = unittest.TestResult()
        suite.run(result)
        need(result.wasSuccessful() and result.testsRun == 23 and not result.skipped
             and not result.expectedFailures and not result.unexpectedSuccesses
             and not result.failures and not result.errors and not denied, "pure-tests")
        historical = legacy.pure_controls(stock)
        sys.audit("flitz.existing_two.pure.probe", "fixed", 1)
        need(probes == [1, 1] and not denied, "pure-probe")
        print("FLITZ_RAM_EXISTING_TWO_PURE_R1 methods=23 success=23 audit_probe=2 audit_denied=0",
              flush=True)
        return historical
    finally:
        active = False


def direct(argv, cwd, environment, deadline, cap_out, cap_err):
    """No force or retry. Direct natural exit, dual EOF and observed group absence."""
    global DIRECT_STATE
    DIRECT_STATE = "NOT_OBSERVED"
    need(type(argv) is list and argv and SAFE.fullmatch(argv[0]) is not None
         and time.monotonic() < deadline and cwd.resolve(strict=True) == cwd, "direct-context")
    need(bounded_names(Path(f"/proc/{os.getpid()}/task"), 1) == (str(os.getpid()),), "direct-context")
    DIRECT_STATE = "UNKNOWN"
    proc = subprocess.Popen(argv, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            close_fds=True, start_new_session=True)
    data = [bytearray(), bytearray()]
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
                    limit = cap_out if index == 0 else cap_err
                    try:
                        body = os.read(item.fileobj.fileno(), min(65536, limit - len(data[index]) + 1))
                    except BlockingIOError:
                        continue
                    if not body:
                        selector.unregister(item.fileobj)
                    else:
                        need(len(body) <= limit - len(data[index]), "direct-unknown")
                        data[index].extend(body)
        rc = proc.wait(timeout=0)
        need(type(rc) is int and time.monotonic() <= deadline, "direct-unknown")
        try:
            os.killpg(proc.pid, 0)  # observation only, never a stop signal
        except ProcessLookupError:
            pass
        except OSError:
            raise Hold("direct-unknown") from None
        else:
            raise Hold("direct-unknown")
    finally:
        for file in streams:
            file.close()
    DIRECT_STATE = "KNOWN"
    return rc, bytes(data[0]), bytes(data[1])


def source_repeat(source, selected):
    expected_dirs = {str(Path(path).parent) for path in selected}
    expected_dirs |= {str(parent) for path in selected for parent in Path(path).parents
                      if str(parent) != "."}
    actual, dirs, marks, dir_marks = set(), set(), {}, {}
    pending = [source]
    while pending:
        root = pending.pop()
        canonical(root)
        info = root.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700, "stage-source")
        relative = root.relative_to(source).as_posix()
        dir_marks[relative] = stamp(info)
        names = bounded_names(root, 32 - len(actual) - len(dirs))
        for name in names:
            child = root / name
            status = child.lstat()
            rel = child.relative_to(source).as_posix()
            if stat.S_ISDIR(status.st_mode):
                need(rel not in dirs, "stage-source")
                dirs.add(rel)
                pending.append(child)
            else:
                need(stat.S_ISREG(status.st_mode) and rel not in actual, "stage-source")
                actual.add(rel)
        need(stamp(root.lstat()) == dir_marks[relative], "stage-source")
    need(actual == set(selected) and dirs == expected_dirs, "stage-source")
    for path in sorted(actual):
        body, mark = held(source / path, CAP)
        need(body == selected[path] and stat.S_IMODE(mark[2]) == 0o400, "stage-source")
        marks[path] = mark
    return marks, dir_marks


def stage_project(source, selected, legacy):
    source.mkdir(mode=0o700)
    for path, body in sorted(selected.items()):
        role = source / path
        role.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        legacy.write_fresh(role, body)
    return source_repeat(source, selected)


def reply_names(build):
    root = build / ".cmake" / "api" / "v1" / "reply"
    names = bounded_names(root, 4)
    need(len(names) == 4 and all(REPLY.fullmatch(name) is not None for name in names), "reply-roster")
    indices = [name for name in names if name.startswith("index-")]
    need(len(indices) == 1, "reply-roster")
    return root, indices[0], tuple(name for name in names if name != indices[0])


def observe(build, plan):
    root, index_name, names = reply_names(build)
    db, dm = held(build / "compile_commands.json", 256 * 1024)
    cache, cm = held(build / "CMakeCache.txt", 256 * 1024)
    index, im = held(root / index_name, 256 * 1024)
    bodies, marks, total = {}, {}, 0
    for name in names:
        body, mark = held(root / name, min(256 * 1024, MIB - total))
        total += len(body)
        bodies[name], marks[name] = body, mark
    need(not os.path.lexists(build / plan.unit.output)
         and not os.path.lexists(build / plan.unit.target), "selected-output-present")
    return (db, index, bodies, cache), (root, index_name, names, dm, cm, im, marks)


def observe_repeat(build, plan, expected):
    need(observe(build, plan) == expected, "reply-repeat")


def current_configure(token):
    global PHASE
    PHASE = "authority"
    need(AUTHORITY == ADMITTED, "authority")
    need(type(token) is str and 0 < len(token) <= 4096 and "GITHUB_TOKEN" not in os.environ,
         "authority")
    PHASE = "source-admission"
    workspace, temporary, raw, marks, event, event_raw, event_mark, modules = event_context()
    gate, stock, calibration, legacy, model, selected = modules
    stock.hosted()
    py_runtime = legacy.runtime_pin()
    PHASE = "pure"
    historical_controls = pure(raw, modules)
    def source_current():
        need(source_read(workspace) == (raw, marks) and
             held(event, 4 * MIB) == (event_raw, event_mark), "source-repeat")
    source_current()
    need(legacy.runtime_pin() == py_runtime, "runtime-repeat")
    deadline = time.monotonic() + 3600
    work = Path(tempfile.mkdtemp(prefix="f-ram-two-", dir=temporary))
    canonical(work)
    source, control, b0, b1, gh_home, gh_tmp, gh_cwd = (
        work / name for name in ("s", "control", "b0", "b1", "gh-home", "gh-tmp", "gh-cwd"))
    for directory in (control, b0, b1, gh_home, gh_tmp, gh_cwd):
        directory.mkdir(mode=0o700)
    contexts = []
    for name in ("c0", "c1"):
        anchor = work / name
        anchor.mkdir(mode=0o700)
        group = tuple(anchor / n for n in ("home", "tmp", "path", "cwd"))
        for directory in group:
            directory.mkdir(mode=0o700)
        contexts.append(group)
    source_marks = stage_project(source, selected, legacy)
    preload = control / "initial-cache.cmake"
    legacy.write_fresh(preload, model.preload_body())
    preload_pin = held(preload, CAP)
    need(preload_pin[0] == model.preload_body() and bounded_names(control, 1) == (preload.name,),
         "private-stage")
    control_mark = stamp(control.lstat())
    queries = []
    for build in (b0, b1):
        query = build / ".cmake" / "api" / "v1" / "query" / "codemodel-v2"
        query.parent.mkdir(mode=0o700, parents=True)
        legacy.write_fresh(query, b"")
        pin = held(query, 1, allow_empty=True)
        need(pin[0] == b"" and bounded_names(build, 1) == (".cmake",)
             and bounded_names(query.parent, 1) == ("codemodel-v2",), "query")
        queries.append((query, pin))
    need(all(not bounded_names(d, 0) for d in (*contexts[0], *contexts[1], gh_home, gh_tmp, gh_cwd)),
         "private-stage")
    def time_left():
        need(time.monotonic() < deadline, "deadline")
    assets = (
        ("gh.tar.gz", calibration.GH), ("llvm.jsonl", calibration.LLVM_BUNDLE),
        (calibration.LLVM_NAME, calibration.LLVM),
        ("cmake.tar.gz", (stock.ARTIFACTS[("cmake", "linux")][1],
                         *stock.ARTIFACTS[("cmake", "linux")][2:])),
    )
    files = {}
    PHASE = "publisher-transport"
    for name, pin in assets:
        time_left()
        actual, record = stock.download_with_retry(pin[0], work / name, pin[1], pin[2])
        need(actual == work / name and record == {"url": pin[0], "bytes": pin[1],
                        "sha256": pin[2], "download_attempts": 1}, "publisher-receipt")
        stock.exact_file(actual, pin[1:])
        files[name] = (actual, pin)
    PHASE = "verifier-extract"
    gh, gh_meta = calibration.extract_gh(stock, files["gh.tar.gz"][0], work)
    gh_pins = {name: legacy.held(work / name, 80 * MIB, owner=os.geteuid())
               for name in ("gh", "gh-LICENSE")}
    need(all({"bytes": len(body), "sha256": sha(body)} == gh_meta[name]
             for name, (body, _) in gh_pins.items()), "verifier-inventory")
    gh_env = legacy.private_environment(gh_home, gh_tmp, "/usr/bin:/bin") | {
        "GH_TOKEN": token, "GH_PROMPT_DISABLED": "1", "GH_NO_UPDATE_NOTIFIER": "1",
        "GH_CONFIG_DIR": str(gh_home),
    }
    attested = []
    for bundle in (None, files["llvm.jsonl"][0]):
        PHASE = "attestation"
        time_left()
        argv = [str(x) for x in calibration.attestation_args(gh, files[calibration.LLVM_NAME][0], bundle)]
        rc, output, error = direct(argv, gh_cwd, gh_env, min(deadline, time.monotonic()+180),
                                   16 * MIB, 16 * MIB)
        need(rc == 0, "attestation-terminal")
        calibration.verified_subject(output)
        attested.append({"stdout_bytes": len(output), "stdout_sha256": sha(output),
                         "stderr_bytes": len(error), "stderr_sha256": sha(error)})
    del gh_env, token
    PHASE = "stock-extract"
    llvm_root, llvm_meta = stock.extract_tar(files[calibration.LLVM_NAME][0], work / "llvm", "llvm")
    cmake_root, cmake_meta = stock.extract_tar(files["cmake.tar.gz"][0], work / "cmake", "cmake")
    llvm_files = calibration.inventory(llvm_root, llvm_meta)
    cmake_files = calibration.inventory(cmake_root, cmake_meta)
    llvm_marks = legacy.selected_marks(llvm_root, llvm_files)
    cmake_marks = legacy.selected_marks(cmake_root, cmake_files)
    cmake, tools, systems = legacy.checked_tools(llvm_root, llvm_files, cmake_root, cmake_files, calibration)
    share = cmake_root / "share" / "cmake-4.5"
    canonical(share)
    need(share.is_dir(), "stock-tools")
    ctx = model.Context(str(source), (str(b0), str(b1)), str(preload), cmake, str(share),
                        tuple((key, tools[key]) for key in model.TOOLS))
    plans = model.plans(ctx, selected)
    need(len(plans) == 2, "configure-model")

    def current():
        time_left()
        source_current()
        need(source_repeat(source, selected) == source_marks and
             held(preload, CAP) == preload_pin and stamp(control.lstat()) == control_mark
             and bounded_names(control, 1) == (preload.name,) and
             all(held(q, 1, allow_empty=True) == p for q, p in queries)
             and all(not bounded_names(group[2], 0) and not bounded_names(group[3], 0)
                     for group in contexts), "final-repeat")
        need(calibration.inventory(llvm_root, llvm_meta) == llvm_files and
             calibration.inventory(cmake_root, cmake_meta) == cmake_files and
             legacy.selected_marks(llvm_root, llvm_files) == llvm_marks and
             legacy.selected_marks(cmake_root, cmake_files) == cmake_marks and
             all(legacy.held(work / name, 80 * MIB, owner=os.geteuid()) == item
                 for name, item in gh_pins.items()) and
             {name: legacy.system_tool(name) for name in legacy.SYSTEM_TOOLS} == systems,
             "final-repeat")
        for actual, pin in files.values():
            stock.exact_file(actual, pin[1:])
        need(legacy.runtime_pin() == py_runtime, "runtime-repeat")

    records, captures, units = [], [], []
    for plan, profile, build, group in zip(plans, model.PROFILES, (b0, b1), contexts, strict=True):
        PHASE = "pre-configure"
        current()
        for earlier, old_plan, old_build in zip(captures, plans, (b0, b1)):
            observe_repeat(old_build, old_plan, earlier)
        need(bounded_names(build, 1) == (".cmake",), "query")
        need(all(not bounded_names(directory, 0) for directory in group), "private-stage")
        home, scratch, path, cwd = group
        env = legacy.private_environment(home, scratch, path)
        PHASE = "configure-direct"
        rc, output, error = direct(list(plan.configure_argv), cwd, env,
                                   min(deadline, time.monotonic()+180), 256 * 1024, 256 * 1024)
        need(rc == 0, "configure-terminal")
        if error:
            print(json.dumps({"marker": "FLITZ_RAM_EXISTING_TWO_CONFIGURE_STDERR_HOLD",
                              "profile": plan.profile, "stdout_bytes": len(output),
                              "stdout_sha256": sha(output), "stderr_bytes": len(error),
                              "stderr_sha256": sha(error), "direct_natural": True,
                              "dual_eof": True, "group_absent": True, "successor": False},
                             sort_keys=True, separators=(",", ":"), ensure_ascii=True), flush=True)
        need(not error, "configure-stderr")
        PHASE = "configure-metadata"
        observation = observe(build, plan)
        try:
            unit = model.project_receipt(*observation[0], ctx, plan, profile[-1])
        except model.Hold:
            raise Hold("configure-model") from None
        observe_repeat(build, plan, observation)
        captures.append(observation)
        units.append(unit)
        db, index, replies, cache = observation[0]
        records.append({"profile": plan.profile, "targets": 1, "compile_db": 1,
                        "local_roles": 2, "reply_roles": 4,
                        "db_bytes": len(db), "db_sha256": sha(db),
                        "index_sha256": sha(index), "cache_sha256": sha(cache),
                        "reply_bytes": len(index)+sum(map(len, replies.values())),
                        "reply_digest": sha("".join(f"{name}\t{len(replies[name])}\t{sha(replies[name])}\n"
                                      for name in sorted(replies)).encode("ascii")),
                        "stdout_bytes": len(output), "stdout_sha256": sha(output),
                        "stderr_bytes": len(error), "stderr_sha256": sha(error),
                        "direct_natural": True, "dual_eof": True, "group_absent": True})

    PHASE = "final-repeat"
    current()
    for observation, plan, build in zip(captures, plans, (b0, b1), strict=True):
        observe_repeat(build, plan, observation)
    try:
        receipt = model.qualified(ctx, selected, preload_pin[0], tuple(x[0] for x in captures))
    except model.Hold:
        raise Hold("configure-model") from None
    need(tuple(units) == receipt.units and receipt.targets == receipt.compile_db_entries == 2
         and receipt.local_roles == receipt.local_occurrences == 4
         and receipt.configure_only and not receipt.analysis_authority, "configure-model")
    return {"marker": "FLITZ_RAM_EXISTING_TWO_CONFIGURE_METADATA_R1", "state": "PASS",
            "pure_methods": 23, "historic_stock_controls": historical_controls,
            "stock_release_assets": 4, "llvm_selected_roles": len(llvm_files),
            "cmake_selected_roles": len(cmake_files), "system_tool_roles": len(systems),
            "attestation": attested, "metadata": records, "source_stock_repeat": True,
            "projects": 2, "targets": 2, "compile_db": 2, "local_roles": 4,
            "local_occurrences": 4, "excluded_gnu_only_projects": 4,
            "configure_only": True, "analysis_authority": False, "selected_target_build": False,
            "upload": False, "device": False, "product": False,
            "escaped_descendants": "UNASSESSED", "rights": "UNASSESSED"}


def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and sys.version_info[:3] == (3,15,3) and sys.argv[1:] == ["--configure"],
         "actor-context")
    token = os.environ.pop("GH_TOKEN", None)
    value = current_configure(token)
    print(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (Hold, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError,
            RecursionError, RuntimeError) as error:
        reason = error.args[0] if type(error) is Hold and len(error.args) == 1 else "fixed-runtime"
        if type(reason) is not str or reason not in REASONS:
            reason = "fixed-runtime"
        print(f"FLITZ_RAM_EXISTING_TWO_CONFIGURE_HOLD phase={PHASE} predicate={reason} "
              f"direct={DIRECT_STATE} successor=NO", flush=True)
        raise SystemExit(78) from None
