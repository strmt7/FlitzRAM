"""Reviewed public-hosted Clang 23.1.8 known-case calibration, not a repository scan.

No private project translation units, product build, code signing, source
submission, raw artifact publication or claim of broad analyzer coverage.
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
import tarfile
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

GIB = 1024**3
MIB = 1024**2
# Exact bounded direct RAM material receipt, distinct from its enrollment policy.
RAM_DIRECT_MATERIAL_RECEIPT_MAX = 256 * 1024
FILE_CAP = 16 * MIB
MEMBER_CAP = 768 * MIB
LLVM_COMMIT = "8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3"
LLVM_NAME = "LLVM-23.1.8-Linux-X64.tar.zst"
LLVM = (
    "https://github.com/llvm/llvm-project/releases/download/llvmorg-23.1.8/" + LLVM_NAME,
    1196156092,
    "d14d3b1a4aa77813d489e79ea27c9dd8f9d560f6be416ece307dffaf8e3a4c0b",
)
LLVM_BUNDLE = (
    LLVM[0] + ".jsonl",
    10796,
    "ef3e55f5b900357a85d9bc39f62096d9079079573d32b7ae25dbfebbff7dae09",
)
GH = (
    "https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_linux_amd64.tar.gz",
    15257291,
    "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e",
)
STOCK = (13102, "cd9f328aa9aa9e9b94674342b0982c34ae393a87e524ff5fbfaa904989eb2aca")
REPORT = (10511, "b2bd89cd7dda5cb2294a7b821b4ec428dbb076ce86161e970a321c4fded742d6")
CASES = (
    ("known.c", b"int flitz_known_null(void) {\n    int *p = 0;\n    return *p;\n}\n", "c17", True),
    (
        "clean.c",
        b"int flitz_clean(int x) {\n    int value = x;\n    const int *p = &value;\n    return *p;\n}\n",
        "c17",
        False,
    ),
    ("known.cpp", b"int flitz_known_null() {\n    int *p = nullptr;\n    return *p;\n}\n", "c++20", True),
    (
        "clean.cpp",
        b"int flitz_clean(int x) {\n    int value = x;\n    const int *p = &value;\n    return *p;\n}\n",
        "c++20",
        False,
    ),
    (
        "nested-known.cpp",
        b'#include "nested-known-outer.hpp"\nint flitz_known_nested() { return flitz_nested_null(); }\n',
        "c++20",
        True,
    ),
    (
        "nested-clean.cpp",
        b'#include "nested-clean-outer.hpp"\nint flitz_clean_nested(int x) { return flitz_nested_clean(x); }\n',
        "c++20",
        False,
    ),
)
NESTED_HEADERS = {
    "nested-known.cpp": (
        ("nested-known-outer.hpp", b'#include "nested-known-inner.hpp"\n'),
        ("nested-known-inner.hpp", b"inline int flitz_nested_null() {\n    int *p = nullptr;\n    return *p;\n}\n"),
    ),
    "nested-clean.cpp": (
        ("nested-clean-outer.hpp", b'#include "nested-clean-inner.hpp"\n'),
        (
            "nested-clean-inner.hpp",
            b"inline int flitz_nested_clean(int x) {\n    const int *p = &x;\n    return *p;\n}\n",
        ),
    ),
}
KNOWN_NESTED_POSITIVE = "nested-known.cpp"
INCLUDE_HEADER = re.compile(r"In file included from ([^:\r\n]+):([1-9][0-9]{0,8}):")
DIRECT_INCLUDE = re.compile(rb'[ \t]*#[ \t]*include[ \t]+"([A-Za-z0-9._+@=,/-]+)"[ \t]*(?://[^\r\n]*)?')


# Public progress and terminal diagnostics are restricted to original fixed
# assertions and reviewed phase labels. No exception messages, paths, report
# values, provider marker, tokens, sizes or inferred coverage are emitted.
PHASES = frozenset(
    (
        "runtime",
        "host-context",
        "run-identity",
        "owned-paths",
        "disk-admission",
        "provider-context",
        "private-stage",
        "reviewed-source",
        "stock-admission",
        "gh-download",
        "llvm-bundle-download",
        "llvm-download",
        "gh-extract",
        "gh-version",
        "attestation-online",
        "attestation-bundle",
        "verified-inputs",
        "llvm-extract",
        "llvm-inventory",
        "actor-identity",
        "clang-c-version",
        "clang-cxx-version",
        "case-0-run",
        "case-0-report",
        "case-1-run",
        "case-1-report",
        "case-2-run",
        "case-2-report",
        "case-3-run",
        "case-3-report",
        "case-4-run",
        "case-4-report",
        "case-5-run",
        "case-5-report",
        "reconciliation",
        "final-custody",
        "final-material-repeat",
        "private-receipt",
    )
)
HOLD_LABELS = frozenset(
    (
        "analyzer actor",
        "analyzer actor identity",
        "analyzer version",
        "analyzer version process",
        "artifact index",
        "clean control has findings or artifacts",
        "closed label",
        "complete write",
        "duplicate attestation field",
        "exact common analyzer banner",
        "exact publisher subject absent",
        "file changed",
        "file extent",
        "file growth",
        "finding artifact index",
        "first-party module pin",
        "fresh SARIF role",
        "fresh exact calibration stage",
        "fresh output",
        "host field",
        "job deadline",
        "known artifact URI",
        "known case process",
        "known corpus report reconciliation",
        "known finding location",
        "known finding source",
        "known null dereference absent",
        "known source changed",
        "reviewed public hosted calibration only",
        "ordinary file",
        "ordinary owned root",
        "owned LLVM extraction",
        "publisher asset",
        "publisher attestation rejected",
        "run identity",
        "selected file role",
        "selected hardlink identity",
        "selected hosted runtime",
        "selected inventory cap",
        "selected link escapes",
        "selected stock inventory",
        "selected target not enrolled",
        "separate private work",
        "source commit claim",
        "stock LLVM asset",
        "stock disk admission",
        "textminimal producer consistency",
        "unexpected object",
        "verified attestation census",
        "verified certificate/timestamp shape",
        "verified inputs stable",
        "verified predicate",
        "verified result",
        "verified subject shape",
        "verified subjects",
        "verified tool/source stability",
        "verifier CLI version",
        "verifier ELF64 x86",
        "verifier archive extent",
        "verifier executable bit",
        "verifier member extent",
        "verifier member stream",
        "verifier output extent",
        "verifier role census",
        "verifier selected role",
        "verifier tar budget",
        "verifier tar role",
        "pulse environment",
        "pulse event",
        "pulse event flags",
        "pulse event singleton",
        "pulse commit identity",
        "pulse commit header",
        "pulse commit parent",
        "pulse changed roster",
        "pulse stock git",
        "pulse process",
        "pulse file custody",
        "wrong matching subject digest",
    )
)
CURRENT_PHASE = "runtime"
GH_EXTRACT_PREDICATES = frozenset(
    (
        "tar-open",
        "member-advance",
        "member-budget",
        "member-name",
        "member-role",
        "member-extent",
        "member-stream",
        "member-copy",
        "member-identity",
        "tar-close",
        "role-census",
        "actor-mode",
        "actor-read",
        "actor-elf",
    )
)
GH_STOCK_REASONS = frozenset(
    (
        "archive-name-type",
        "archive-name-extent",
        "archive-name-leading",
        "archive-name-forbidden",
        "archive-name-relative",
        "archive-name-parent",
        "copy-extent",
        "copy-mode",
        "copy-parent",
        "copy-read",
        "copy-write",
        "copy-tail",
        "copy-output-extent",
    )
)
CURRENT_GH_PREDICATE = None


class CalibrationHold(ValueError):
    """One exact first-party contract refusal."""


def need(ok, reason):
    if not ok:
        raise CalibrationHold(reason)


def mark_phase(phase):
    global CURRENT_PHASE
    need(type(phase) is str and phase in PHASES, "closed label")
    CURRENT_PHASE = phase
    print("CLANG_CALIBRATION_R6 state=STARTED repository_coverage=UNASSESSED phase=" + phase, flush=True)


def hold_marker(phase, error):
    phase = phase if type(phase) is str and phase in PHASES else "unclassified"
    if type(error) is CalibrationHold:
        # Membership must precede all normalization of the exception argument.
        args = error.args
        reason = "contract-hold"
        if len(args) == 1 and type(args[0]) is str and args[0] in HOLD_LABELS:
            reason = args[0].lower().replace(" ", "-").replace("/", "-")
        elif phase == "gh-extract" and len(args) == 1 and type(args[0]) is str and args[0] in GH_STOCK_REASONS:
            reason = args[0]
    elif isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        reason = "timeout"
    elif isinstance(error, PermissionError):
        reason = "permission"
    elif isinstance(error, OSError):
        reason = "os-error"
    elif isinstance(error, MemoryError):
        reason = "memory"
    elif isinstance(error, (ValueError, KeyError, TypeError, IndexError)):
        reason = "shape-or-stock-guard"
    elif isinstance(error, RuntimeError):
        reason = "runtime-or-stock-guard"
    else:
        reason = "unexpected"
    marker = "CLANG_CALIBRATION_R6 state=HOLD repository_coverage=UNASSESSED phase=" + phase + " reason=" + reason
    if phase == "gh-extract" and CURRENT_GH_PREDICATE in GH_EXTRACT_PREDICATES:
        marker += " predicate=" + CURRENT_GH_PREDICATE
    return marker


def field(name, limit=1024):
    v = os.environ.get(name)
    need(type(v) is str and 0 < len(v) <= limit and not any(ch in v for ch in "\r\n\0"), "host field")
    return v


def root_path(value):
    p = Path(value)
    need(
        p.is_absolute() and p != Path("/") and p.resolve(strict=True) == p and p.is_dir() and not p.is_symlink(),
        "ordinary owned root",
    )
    return p


def exact(path, limit, collect=False):
    """Stable bounded fd identity. No leaf symlink or path substitution."""
    need(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "ordinary file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        first = os.fstat(f.fileno())
        need(stat.S_ISREG(first.st_mode) and 0 <= first.st_size <= limit, "file extent")
        seen = 0
        h = hashlib.sha256()
        chunks = []
        while chunk := f.read(MIB):
            seen += len(chunk)
            need(seen <= first.st_size, "file growth")
            h.update(chunk)
            if collect:
                chunks.append(chunk)
        end = os.fstat(f.fileno())

    def stamp(x):
        return (x.st_dev, x.st_ino, x.st_size, x.st_mtime_ns, x.st_ctime_ns)

    need(seen == first.st_size and stamp(first) == stamp(end) == stamp(path.stat()), "file changed")
    result = {"bytes": seen, "sha256": h.hexdigest()}
    return (result, b"".join(chunks)) if collect else result


def source_pin(path, pin):
    record = exact(path, pin[0])
    need((record["bytes"], record["sha256"]) == pin, "first-party module pin")


def imported_source(module, path, pin):
    need(
        module.__file__ == str(path)
        and module.__spec__.origin == str(path)
        and type(module.__loader__) is importlib.machinery.SourceFileLoader,
        "first-party module pin",
    )
    source_pin(path, pin)


def save(path, raw):
    need(type(raw) is bytes and not os.path.lexists(path), "fresh output")
    with path.open("xb") as f:
        need(f.write(raw) == len(raw), "complete write")


def save_json(path, value):
    save(path, (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii"))


def retired(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def child_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_CAP, FILE_CAP))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def command(args, work, env, label, deadline):
    """Own and retire one process group before reading its bounded streams."""
    need(re.fullmatch(r"[a-z0-9-]+", label), "closed label")
    out, err = work / (label + ".stdout"), work / (label + ".stderr")
    wait = min(180.0, deadline - time.monotonic())
    need(wait > 0, "job deadline")
    record_path = work / (label + ".receipt.json")
    with out.open("xb") as stdout, err.open("xb") as stderr:
        try:
            p = subprocess.Popen(
                [str(x) for x in args],
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
                preexec_fn=child_limits,
            )
        except OSError:
            save_json(
                record_path,
                {
                    "argv": list(map(str, args)),
                    "rc": None,
                    "reason": "launch",
                    "retired": False,
                    "streams": "UNASSESSED",
                },
            )
            raise
        reason = "natural"
        try:
            rc = p.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            reason = "timeout"
            if p.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
            try:
                rc = p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                save_json(
                    record_path,
                    {
                        "argv": list(map(str, args)),
                        "rc": None,
                        "reason": "retirement",
                        "retired": False,
                        "streams": "UNASSESSED",
                    },
                )
                raise
        if not retired(p.pid):
            save_json(
                record_path,
                {
                    "argv": list(map(str, args)),
                    "rc": rc,
                    "reason": "retirement",
                    "retired": False,
                    "streams": "UNASSESSED",
                },
            )
            raise ValueError("process group not retired")
    stdout_id, stdout_raw = exact(out, FILE_CAP, True)
    stderr_id, stderr_raw = exact(err, FILE_CAP, True)
    row = {
        "argv": list(map(str, args)),
        "rc": rc,
        "reason": reason,
        "retired": True,
        "stdout": stdout_id,
        "stderr": stderr_id,
    }
    save_json(record_path, row)
    return row, stdout_raw, stderr_raw


PULSE_REPO = "strmt7/FlitzRAM"
PULSE_BEFORE = "ac4291c52ec644769c510cdb131d5a69134bf1dd7915de5d90d61eb259710976"
PULSE_BEFORE_TREE = "a8fcda0cddf78ae9ff3b31575f01379ba4aa72f7da8374cce1a6a5f11c8ac51c"
PULSE_PATHS = (
    ".github/workflows/clang-ram-direct-command.yml",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_ram_direct_analyzer.py",
    "tools/ci/test_clang_ram_direct_analyzer.py",
)
PULSE_CAP = 4 * MIB


def pulse_context(environment, head):
    if environment.get("GITHUB_EVENT_NAME") == "workflow_dispatch":
        return False
    need(
        all(
            environment.get(name) == value
            for name, value in {
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_ACTIONS": "true",
                "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_OS": "Linux",
                "RUNNER_ARCH": "X64",
                "GITHUB_REPOSITORY": PULSE_REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_ACTOR": "strmt7",
                "GITHUB_TRIGGERING_ACTOR": "strmt7",
                "GITHUB_JOB": "qualify-direct-cpu",
                "GITHUB_RUN_ATTEMPT": "1",
                "GITHUB_WORKFLOW_REF": PULSE_REPO + "/.github/workflows/clang-ram-direct-command.yml@refs/heads/main",
                "FLITZ_CALIBRATION_PUBLIC": "public:false",
                "GITHUB_SHA": head,
                "GITHUB_WORKFLOW_SHA": head,
                "EXPECTED_HEAD": head,
            }.items()
        )
        and type(head) is str
        and re.fullmatch(r"[a-f0-9]{64}", head) is not None
        and head not in (PULSE_BEFORE, "0" * 64)
        and "GH_TOKEN" not in environment
        and "GITHUB_TOKEN" not in environment,
        "pulse environment",
    )
    return True


def pulse_event(raw, head, before):
    need(type(raw) is bytes and 0 < len(raw) <= PULSE_CAP, "pulse event")

    def pairs(rows):
        out = {}
        for key, value in rows:
            need(key not in out, "pulse event")
            out[key] = value
        return out

    def invalid(_value):
        raise CalibrationHold("pulse event")

    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeError, ValueError, RecursionError):
        raise CalibrationHold("pulse event") from None
    need(type(value) is dict, "pulse event")
    repo = value.get("repository")
    need(
        type(repo) is dict
        and repo.get("full_name") == PULSE_REPO
        and repo.get("private") is False
        and repo.get("visibility") == "public"
        and value.get("ref") == "refs/heads/main"
        and type(head) is str
        and type(before) is str
        and re.fullmatch(r"[a-f0-9]{64}", head) is not None
        and re.fullmatch(r"[a-f0-9]{64}", before) is not None
        and head != before
        and head != "0" * 64
        and before != "0" * 64
        and value.get("before") == before
        and value.get("after") == head,
        "pulse event",
    )
    need(all(value.get(key) is False for key in ("created", "deleted", "forced")), "pulse event flags")
    commits = value.get("commits")
    last = value.get("head_commit")
    need(
        type(commits) is list
        and len(commits) == 1
        and type(commits[0]) is dict
        and commits[0].get("id") == head
        and commits[0].get("distinct") is True
        and type(last) is dict
        and last.get("id") == head
        and last.get("distinct") is True,
        "pulse event singleton",
    )
    return {"head": head, "before": before, "commits": 1}


def pulse_native_commit(raw):
    need(type(raw) is bytes and 0 < len(raw) <= PULSE_CAP, "pulse commit identity")
    return hashlib.sha256(b"commit " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def pulse_header(raw):
    header, separator, _message = raw.partition(b"\n\n")
    rows = header.split(b"\n")
    need(
        separator == b"\n\n" and len(rows) >= 2 and re.fullmatch(rb"tree [a-f0-9]{64}", rows[0]), "pulse commit header"
    )
    parents = []
    for row in rows[1:]:
        if not row.startswith(b"parent "):
            break
        need(re.fullmatch(rb"parent [a-f0-9]{64}", row), "pulse commit header")
        parents.append(row[7:].decode("ascii"))
    need(
        [row for row in rows[1:] if row.startswith(b"parent ")] == [b"parent " + p.encode("ascii") for p in parents],
        "pulse commit header",
    )
    return rows[0][5:].decode("ascii"), parents


def pulse_join(current, previous, head, before, previous_tree, changed):
    need(
        pulse_native_commit(current) == head and pulse_native_commit(previous) == before and head != before,
        "pulse commit identity",
    )
    tree, parents = pulse_header(current)
    old_tree, _old_parents = pulse_header(previous)
    need(parents == [before] and old_tree == previous_tree, "pulse commit parent")
    need(
        type(changed) is bytes and 0 < len(changed) <= 16384 and changed.endswith(b"\0"),
        "pulse changed roster",
    )
    paths = changed[:-1].split(b"\0")
    expected = [p.encode("ascii") for p in PULSE_PATHS]
    need(len(paths) == len(set(paths)) == len(expected) and sorted(paths) == expected, "pulse changed roster")
    return {"head": head, "before": before, "tree": tree, "before_tree": old_tree, "changed": list(PULSE_PATHS)}


def pulse_stamp(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def pulse_read(path, cap, single=True):
    info = path.lstat()
    need(
        path.is_absolute()
        and path.resolve(strict=True) == path
        and stat.S_ISREG(info.st_mode)
        and (not single or info.st_nlink == 1)
        and 0 <= info.st_size <= cap,
        "pulse file custody",
    )
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        need(pulse_stamp(os.fstat(stream.fileno())) == pulse_stamp(info), "pulse file custody")
        raw = stream.read(info.st_size + 1)
        need(pulse_stamp(os.fstat(stream.fileno())) == pulse_stamp(info), "pulse file custody")
    need(len(raw) == info.st_size and pulse_stamp(path.lstat()) == pulse_stamp(info), "pulse file custody")
    return raw, pulse_stamp(info)


def pulse_git_pin(git):
    info = git.lstat()
    need(
        info.st_uid == 0 and not info.st_mode & 0o022 and bool(info.st_mode & 0o111) and not os.access(git, os.W_OK),
        "pulse stock git",
    )
    raw, stamp = pulse_read(git, 32 * MIB, False)
    need(stamp == pulse_stamp(info), "pulse stock git")
    return hashlib.sha256(raw).hexdigest(), stamp


def pulse_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (PULSE_CAP, PULSE_CAP))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))


def pulse_git(git, args, workspace, home, work, label):
    argv = [
        str(git),
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.allow=never",
        "--no-replace-objects",
        "--no-optional-locks",
        *args,
    ]
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "TMPDIR": str(work),
        "LC_ALL": "C",
        "LANG": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    out, err = work / (label + ".stdout"), work / (label + ".stderr")
    rc = None
    natural = True
    with out.open("xb") as stdout, err.open("xb") as stderr:
        proc = subprocess.Popen(
            argv,
            cwd=workspace,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            close_fds=True,
            start_new_session=True,
            preexec_fn=pulse_limits,
        )
        try:
            rc = proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            natural = False
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            rc = proc.wait(timeout=10)
        need(rc is not None and retired(proc.pid), "pulse process")
    need(natural and rc == 0, "pulse process")
    raw, _stdout_stamp = pulse_read(out, PULSE_CAP)
    errors, _stderr_stamp = pulse_read(err, PULSE_CAP)
    need(not errors, "pulse process")
    return raw, {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "rc": 0,
        "stderr_bytes": 0,
        "retired": True,
    }


def pulse_admission(environment, workspace, temporary, head):
    if not pulse_context(environment, head):
        return None
    need(
        workspace == root_path(environment["GITHUB_WORKSPACE"])
        and temporary == root_path(environment["RUNNER_TEMP"])
        and not workspace.is_relative_to(temporary)
        and not temporary.is_relative_to(workspace)
        and (workspace / ".git").is_dir()
        and not (workspace / ".git").is_symlink(),
        "pulse environment",
    )
    event = Path(environment.get("GITHUB_EVENT_PATH", ""))
    need(event.is_absolute() and event.is_relative_to(temporary), "pulse event")
    event_raw, event_stamp = pulse_read(event, PULSE_CAP)
    need(event_stamp[4] == os.geteuid() and not event_stamp[3] & 0o022, "pulse event")
    claim = pulse_event(event_raw, head, PULSE_BEFORE)
    git = Path("/usr/bin/git")
    git_pin = pulse_git_pin(git)
    work = Path(tempfile.mkdtemp(prefix="flitz-clang-ram-pulse-", dir=temporary))
    home = work / "home"
    home.mkdir(mode=0o700)
    receipts = []

    def one(label, args):
        raw, row = pulse_git(git, args, workspace, home, work, label)
        receipts.append(row)
        return raw

    need(one("head", ["rev-parse", "--verify", "HEAD"]) == (head + "\n").encode("ascii"), "pulse commit identity")
    current = one("current", ["cat-file", "commit", head])
    previous = one("previous", ["cat-file", "commit", PULSE_BEFORE])
    changed = one(
        "changed",
        [
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-z",
            "-r",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            PULSE_BEFORE,
            head,
        ],
    )
    result = pulse_join(current, previous, head, PULSE_BEFORE, PULSE_BEFORE_TREE, changed)
    need(
        pulse_read(event, PULSE_CAP) == (event_raw, event_stamp)
        and pulse_git_pin(git) == git_pin
        and len(receipts) == 4,
        "pulse file custody",
    )
    return {
        "schema": "flitz-ram-clang-direct-pulse/1",
        "claim": claim,
        "result": result,
        "event_sha256": hashlib.sha256(event_raw).hexdigest(),
        "git_sha256": git_pin[0],
        "commands": receipts,
        "selection": "seven-direct",
        "repository_coverage": "UNASSESSED",
    }


# Distinct automatic-only authority; the historical manual/pulse path below
# is not replaced or used by these known-direct helpers.
AUTO_SCOPE = "RAM_DIRECT7_V1"
AUTO_WORKFLOW = "strmt7/FlitzRAM/.github/workflows/clang-ram-automatic-scoped.yml@refs/heads/main"
AUTO_GIT_PREFIX = (
    "/usr/bin/git",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.allow=never",
    "--no-replace-objects",
    "--no-optional-locks",
)
AUTO_ROUTE_POLICY = (1958, "ac93bda71ea9c9b2cb28e410e045d023e5e90677fdf8d726af0c42be8917decd")
AUTO_MATERIAL_POLICY = (62732, "1b34c1f6d863e30153d5af1e6ef520de584a5346f9ed8277ccc7d2b2e0925f49")
AUTO_MODULES = {
    "clang_ram_automatic_route": (15620, "2f1d82ba7d81f55d293eacd4d9e7fcc52c37d4dd387a15e22a281654859fec71"),
    "clang_ram_automatic_child": (11099, "85c2cccc9782005961028024b65dfd425e7c4e6903a86e59e845f6002f0e2c8a"),
    "clang_ram_automatic_host": (28455, "fa0c1f77a89a426b1eaeab4454a8eb0d86769769e0a3552a6da86b6116c29bbf"),
    "flitz_unreaped_direct_child": (4186, "ff987c3019b1f5d5d15e553754bfe34636dbb4273f0629c582ba9acad3c649ff"),
    "clang_ram_automatic_scoped_sarif": (28695, "c40197592ecdff1931361cdd909d4444c5af08f085d2efe2b19a3a960fbac7fe"),
    "flitz_automatic_scoped_sarif": (17380, "541fe9ddcc438368031c6fd3409704bad3eda253d898cb4908cb6ad50ccd9e1f"),
    "clang_ram_direct_material": (18392, "9dcd6a09d74283afe72e1ab50230e92bce6f5aafe41f2557ee76f53c1b28b7c1"),
}
_AUTO_PHASES = []


def automatic_identity(raw):
    need(type(raw) is bytes, "source commit claim")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def automatic_git_argv(args):
    need(type(args) in (list, tuple) and args and all(type(arg) is str for arg in args), "source commit claim")
    return (*AUTO_GIT_PREFIX, *args)


def automatic_direct_receipt(row, argv, raw, err, cap):
    """Exact known-direct receipt to the same actual returned streams."""
    need(
        type(raw) is bytes
        and type(err) is bytes
        and not err
        and type(cap) is int
        and 0 < cap <= FILE_CAP
        and len(raw) <= cap
        and type(row) is dict
        and all(type(key) is str for key in row)
        and set(row) == {"schema", "argv", "rc", "reason", "retired", "direct_owner", "stdout", "stderr"}
        and type(row["schema"]) is str
        and row["schema"] == "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0"
        and type(row["argv"]) is list
        and all(type(arg) is str for arg in row["argv"])
        and row["argv"] == list(argv)
        and type(row["rc"]) is int
        and row["rc"] == 0
        and type(row["reason"]) is str
        and row["reason"] == "natural"
        and row["retired"] is True,
        "source commit claim",
    )
    owner = row["direct_owner"]
    need(
        type(owner) is dict
        and all(type(key) is str for key in owner)
        and set(owner) == {"pidfdObservation", "knownDirectClose", "descendants"}
        and owner["pidfdObservation"] is True
        and owner["knownDirectClose"] is True
        and type(owner["descendants"]) is str
        and owner["descendants"] == "UNASSESSED",
        "source commit claim",
    )
    for key, body in (("stdout", raw), ("stderr", err)):
        value = row[key]
        need(
            type(value) is dict
            and all(type(k) is str for k in value)
            and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int
            and type(value["sha256"]) is str
            and value == automatic_identity(body),
            "source commit claim",
        )
    # Closed typed metadata is copied before invoking any successor.
    return {
        "schema": row["schema"],
        "argv": list(row["argv"]),
        "rc": row["rc"],
        "reason": row["reason"],
        "retired": row["retired"],
        "direct_owner": dict(owner),
        "stdout": dict(row["stdout"]),
        "stderr": dict(row["stderr"]),
    }


def automatic_route_join(
    environment, event_raw, route_raw, material_raw, git_sha, route, material, invoke, *, object_format="sha256"
):
    """Seven exact injected direct Git observations, checking before successor.

    The actual caller independently pins/repeats the physical event, policy,
    Git executable and held actor. This join itself makes no OS call.
    """
    context = route.context(environment, object_format=object_format)
    head, before, run = context["head"], context["before"], context["run"]
    claim = route.event_claim(event_raw, head, before, object_format=object_format)
    need(route.oid(git_sha) and git_sha != "0" * 64, "source commit claim")
    enrolled = material.enrollment(material_raw)
    conventional = [row["path"] for row in enrolled["conventional"]]
    policy = route.policy(route_raw, material)
    commands = []

    def one(label, args, cap):
        argv = automatic_git_argv(args)
        row, raw, err = invoke(label, argv, cap)
        commands.append(automatic_direct_receipt(row, argv, raw, err, cap))
        return raw

    need(one("head", ("rev-parse", "--verify", "HEAD"), 128) == (head + "\n").encode("ascii"), "source commit claim")
    need(
        one("format", ("rev-parse", "--show-object-format=storage"), 32) == (object_format + "\n").encode("ascii"),
        "source commit claim",
    )
    current_commit = one("current-commit", ("cat-file", "commit", head), material.MAX_COMMIT_BYTES)
    tree, parents = route.native_commit(current_commit, head, material, object_format=object_format)
    need(parents == [before], "source commit claim")
    previous_commit = one("previous-commit", ("cat-file", "commit", before), material.MAX_COMMIT_BYTES)
    previous_tree, _ = route.native_commit(previous_commit, before, material, object_format=object_format)
    current_raw = one("current-tree", ("ls-tree", "-r", "-t", "-z", "--full-tree", tree), material.MAX_TREE_BYTES)
    current, shape = route.leaves(current_raw, tree, material, object_format=object_format)
    need(
        shape == policy["current_shape_sha256"]
        and set(route.SELECTED + route.GATE_INPUTS + route.DOC_ONLY) <= set(current)
        and current[route.POLICY] == ("100644", material.native("blob", route_raw, object_format))
        and current[route.MATERIAL] == ("100644", material.native("blob", material_raw, object_format))
        and {name for name in current if material.kind_for(name) is not None} == set(conventional),
        "source commit claim",
    )
    previous_raw = one(
        "previous-tree", ("ls-tree", "-r", "-t", "-z", "--full-tree", previous_tree), material.MAX_TREE_BYTES
    )
    route.leaves(previous_raw, previous_tree, material, object_format=object_format)
    changed_raw = one(
        "changed",
        (
            "diff-tree",
            "--no-commit-id",
            "--name-only",
            "-z",
            "-r",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            before,
            head,
        ),
        route.MAX_DIFF,
    )
    result = route.classify(
        head,
        before,
        current_commit,
        previous_commit,
        current_raw,
        previous_raw,
        changed_raw,
        route_raw,
        material_raw,
        conventional,
        material,
        object_format=object_format,
    )
    need(len(commands) == 7, "source commit claim")
    return {
        "schema": route.receipt_schema(object_format),
        "run": run,
        "claim": claim,
        "result": result,
        "commands": commands,
        "event_sha256": automatic_identity(event_raw)["sha256"],
        "git_sha256": git_sha,
    }


def automatic_output_payload(name, value):
    need(
        type(name) is str
        and type(value) is str
        and (
            (name == "selection" and value in ("continue", "skip"))
            or (name == "category" and re.fullmatch(r"flitz-clang-auto-v1-[a-z2-7]{52}", value))
        ),
        "source commit claim",
    )
    raw = (name + "=" + value + "\n").encode("ascii")
    need(len(raw) <= 128, "source commit claim")
    return raw


def automatic_token_admission(environment, token):
    need(
        type(environment) is dict
        and all(type(key) is str and type(value) is str for key, value in environment.items())
        and environment.get("FLITZ_RAM_AUTOMATIC_SCOPE") == AUTO_SCOPE
        and not {"GH_TOKEN", "GITHUB_TOKEN"}.intersection(environment)
        and type(token) is str
        and 0 < len(token) <= 4096
        and token.isascii()
        and all(32 <= ord(ch) <= 126 for ch in token),
        "source commit claim",
    )
    return token


def automatic_disposition(ok, retained):
    need(type(ok) is bool and type(retained) is bool, "source commit claim")
    if retained:
        return "OWN_DISPOSABLE_HOLD"
    return "RETURN" if ok else "NORMAL_HOLD"


def automatic_retained():
    return any(phase.start_attempted and not phase.finished for phase in _AUTO_PHASES)


def automatic_owned_dir(path, *, create=False):
    if create:
        need(path.parent.resolve(strict=True) == path.parent and not os.path.lexists(path), "ordinary owned root")
        path.mkdir(mode=0o700)
    info = path.lstat()
    need(
        root_path(str(path)) == path and info.st_uid == os.geteuid() and not info.st_mode & 0o022, "ordinary owned root"
    )


class AutomaticPhase:
    """Retained exact one-gate phase; never cleanup or continue on unknown."""

    def __init__(self, modules, lane, root, cwd, publisher=None):
        self.modules, self.lane, self.root, self.cwd = modules, lane, root, cwd
        self.publisher = publisher
        self.start_attempted = self.finished = False
        self.ops = self.gate = None

    def start(self):
        need(not self.start_attempted and not self.finished, "source commit claim")
        _AUTO_PHASES.append(self)
        self.start_attempted = True
        automatic_owned_dir(self.root, create=True)
        automatic_owned_dir(self.cwd)
        host = self.modules["clang_ram_automatic_host"]
        child = self.modules["clang_ram_automatic_child"]
        direct = self.modules["flitz_unreaped_direct_child"]
        self.ops = host.HostOps(
            host.LinuxBackend(direct), child, self.lane, str(self.root), str(self.cwd), os.geteuid()
        )
        self.gate = child.OwnerGate(self.ops, publisher=self.publisher)
        self.ops.bind(self.gate)

    def execute(self, label, argv, env, data, cap, timeout):
        need(self.start_attempted and not self.finished and self.gate is not None, "source commit claim")
        result = self.gate.execute(label, argv, env, data, cap, timeout)
        self.ops.accept(self.gate)
        return result

    def finish(self, expected):
        need(
            not self.finished
            and type(expected) is int
            and expected > 0
            and self.ops.commands == self.ops.accepted == expected,
            "source commit claim",
        )
        result = self.ops.finish(self.gate)
        need(
            result["commands"] == expected
            and result["known_root_close"] is True
            and result["descendants"] == "UNASSESSED",
            "source commit claim",
        )
        self.finished = True
        return result


def automatic_imports(source_dir, existing=None):
    existing = {} if existing is None else existing
    need(
        type(existing) is dict
        and set(existing) <= {"clang_ram_direct_material"}
        and {name for name in AUTO_MODULES if name in sys.modules} == set(existing)
        and not os.path.lexists(source_dir / "__pycache__"),
        "first-party module pin",
    )
    for name, pin in AUTO_MODULES.items():
        source_pin(source_dir / (name + ".py"), pin)
    if not sys.path or sys.path[0] != str(source_dir):
        sys.path.insert(0, str(source_dir))
    modules = {}
    for name, pin in AUTO_MODULES.items():
        module = existing[name] if name in existing else importlib.import_module(name)
        need(sys.modules.get(name) is module, "first-party module pin")
        imported_source(module, source_dir / (name + ".py"), pin)
        modules[name] = module
    return modules


def automatic_repeat_imports(source_dir, modules):
    need(set(modules) == set(AUTO_MODULES), "first-party module pin")
    for name, pin in AUTO_MODULES.items():
        imported_source(modules[name], source_dir / (name + ".py"), pin)


def automatic_route_phase(modules, workspace, temporary, run, actor):
    need(actor in ("material", "calibration", "analyze"), "source commit claim")
    base = temporary / ("flitz-ram-auto-route-" + run + "-" + actor)
    automatic_owned_dir(base, create=True)
    home, scratch = base / "home", base / "tmp"
    automatic_owned_dir(home, create=True)
    automatic_owned_dir(scratch, create=True)
    phase = AutomaticPhase(modules, "route", base / "streams", workspace)
    phase.start()
    env = {
        "HOME": str(home),
        "TMPDIR": str(scratch),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "RUNNER_TRACKING_ID": field("RUNNER_TRACKING_ID"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    }
    return phase, env


def automatic_git_preflight(git):
    """Automatic route only: refuse any special stock mode before body/child."""
    before = git.lstat()
    need(not before.st_mode & 0o7000, "pulse stock git")
    exact = pulse_git_pin(git)
    need(exact[1] == pulse_stamp(before) and not exact[1][3] & 0o7000, "pulse stock git")
    return exact


def automatic_route_visit(environment, workspace, temporary, phase, child_env, modules):
    route = modules["clang_ram_automatic_route"]
    material = modules["clang_ram_direct_material"]
    source_dir = workspace / "tools/ci"
    git_dir = workspace / ".git"
    need(
        workspace == root_path(environment["GITHUB_WORKSPACE"])
        and temporary == root_path(environment["RUNNER_TEMP"])
        and not workspace.is_relative_to(temporary)
        and not temporary.is_relative_to(workspace)
        and git_dir.is_dir()
        and not git_dir.is_symlink()
        and git_dir.resolve(strict=True) == git_dir,
        "pulse environment",
    )
    event = Path(environment["GITHUB_EVENT_PATH"])
    need(event.is_absolute() and event.is_relative_to(temporary), "pulse event")
    event_raw, event_mark = pulse_read(event, route.MAX_EVENT)
    need(event_mark[4] == os.geteuid() and not event_mark[3] & 0o022, "pulse event")
    route_path = workspace / route.POLICY
    material_path = workspace / route.MATERIAL
    route_raw, route_mark = pulse_read(route_path, AUTO_ROUTE_POLICY[0])
    material_raw, material_mark = pulse_read(material_path, AUTO_MATERIAL_POLICY[0])
    need(
        (len(route_raw), automatic_identity(route_raw)["sha256"]) == AUTO_ROUTE_POLICY
        and (len(material_raw), automatic_identity(material_raw)["sha256"]) == AUTO_MATERIAL_POLICY,
        "source commit claim",
    )
    git = Path(AUTO_GIT_PREFIX[0])
    need(all(not os.access(parent, os.W_OK) for parent in git.parents), "pulse stock git")
    git_pin = automatic_git_preflight(git)

    def invoke(label, argv, cap):
        return phase.execute(label, argv, child_env, None, cap, 45)

    result = automatic_route_join(
        dict(environment),
        event_raw,
        route_raw,
        material_raw,
        git_pin[0],
        route,
        material,
        invoke,
        object_format=environment.get("FLITZ_RAM_NATIVE_OBJECT_FORMAT", "sha256"),
    )
    need(
        pulse_read(event, route.MAX_EVENT) == (event_raw, event_mark)
        and pulse_read(route_path, AUTO_ROUTE_POLICY[0]) == (route_raw, route_mark)
        and pulse_read(material_path, AUTO_MATERIAL_POLICY[0]) == (material_raw, material_mark)
        and automatic_git_preflight(git) == git_pin
        and all(not os.access(parent, os.W_OK) for parent in git.parents),
        "pulse file custody",
    )
    automatic_repeat_imports(source_dir, modules)
    return result


def automatic_output(temporary, name, value):
    raw = automatic_output_payload(name, value)
    path = Path(field("GITHUB_OUTPUT"))
    need(
        path.is_absolute() and path.is_relative_to(temporary) and path.resolve(strict=True) == path,
        "source commit claim",
    )
    before = path.lstat()
    need(
        stat.S_ISREG(before.st_mode)
        and before.st_uid == os.geteuid()
        and before.st_nlink == 1
        and not before.st_mode & 0o022
        and before.st_size == 0,
        "source commit claim",
    )
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW), "wb") as stream:
        need(pulse_stamp(os.fstat(stream.fileno())) == pulse_stamp(before), "source commit claim")
        need(stream.write(raw) == len(raw), "source commit claim")
        stream.flush()
        after = os.fstat(stream.fileno())
        old, new = pulse_stamp(before), pulse_stamp(after)
        need(
            old[:2] == new[:2]
            and old[3:6] == new[3:6]
            and after.st_size == len(raw)
            and pulse_stamp(path.lstat()) == new,
            "source commit claim",
        )
    need(pulse_read(path, 128) == (raw, pulse_stamp(after)), "source commit claim")


def fetch(stock, work, name, pin):
    path, info = stock.download_with_retry(pin[0], work / name, pin[1], pin[2])
    need(path.parent == work and exact(path, pin[1]) == {"bytes": pin[1], "sha256": pin[2]}, "publisher asset")
    return path, info


def gh_predicate(value):
    global CURRENT_GH_PREDICATE
    need(type(value) is str and value in GH_EXTRACT_PREDICATES, "closed label")
    CURRENT_GH_PREDICATE = value


def gh_stock_call(stock, operation, *args):
    try:
        if operation == "member-name":
            return stock.archive_name(*args)
        need(operation == "member-copy", "closed label")
        return stock.copy_exact(*args)
    except stock.PublisherArchiveHold as error:
        # Only exact authored stock class and closed authored reason may cross
        # this diagnostic boundary. No exception message or member data.
        values = error.args
        if (
            type(error) is stock.PublisherArchiveHold
            and len(values) == 1
            and type(values[0]) is str
            and values[0] in GH_STOCK_REASONS
        ):
            raise CalibrationHold(values[0]) from None
        raise CalibrationHold("verifier tar role") from None


def extract_gh(stock, archive, work):
    """Select only exact published Go CLI executable and its bundled notice."""
    prefix = "gh_2.108.0_linux_amd64"
    targets = {prefix + "/bin/gh": ("gh", 80 * MIB), prefix + "/LICENSE": ("gh-LICENSE", 8 * MIB)}
    seen = set()
    selected = {}
    total = 0
    deadline = time.monotonic() + 120
    gh_predicate("tar-open")
    with tarfile.open(archive, "r|gz", stream=True) as tar:
        gh_predicate("member-advance")
        for member in tar:
            gh_predicate("member-budget")
            need(time.monotonic() <= deadline and len(seen) < 10000, "verifier tar budget")
            gh_predicate("member-name")
            name = gh_stock_call(stock, "member-name", member.name)
            gh_predicate("member-role")
            need(
                name not in seen
                and (name == prefix or name.startswith(prefix + "/"))
                and (member.isfile() or member.isdir()),
                "verifier tar role",
            )
            seen.add(name)
            gh_predicate("member-extent")
            need(0 <= member.size <= 80 * MIB, "verifier member extent")
            total += member.size
            need(total <= 160 * MIB, "verifier archive extent")
            if name in targets:
                gh_predicate("member-stream")
                leaf, cap = targets[name]
                need(member.isfile() and 0 < member.size <= cap, "verifier selected role")
                source = tar.extractfile(member)
                need(source is not None, "verifier member stream")
                dest = work / leaf
                gh_predicate("member-copy")
                with source:
                    gh_stock_call(stock, "member-copy", source, dest, member.size, member.mode)
                gh_predicate("member-identity")
                selected[leaf] = exact(dest, cap)
            gh_predicate("member-advance")
        gh_predicate("tar-close")
    gh_predicate("role-census")
    need(set(selected) == {"gh", "gh-LICENSE"}, "verifier role census")
    actor = work / "gh"
    gh_predicate("actor-mode")
    need(os.access(actor, os.X_OK), "verifier executable bit")
    gh_predicate("actor-read")
    with actor.open("rb") as f:
        head = f.read(64)
    gh_predicate("actor-elf")
    need(
        len(head) == 64 and head[:6] == b"\x7fELF\x02\x01" and int.from_bytes(head[18:20], "little") == 62,
        "verifier ELF64 x86",
    )
    return actor, selected


def verified_subject(raw):
    """Shape-only join of an already successful real verifier's JSON output."""

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "duplicate attestation field")
            result[key] = value
        return result

    def refuse(_):
        raise ValueError("nonfinite attestation field")

    need(type(raw) is bytes and 0 < len(raw) <= FILE_CAP, "verifier output extent")
    observed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=refuse)
    need(type(observed) is list and 1 <= len(observed) <= 64, "verified attestation census")
    matched = False
    for item in observed:
        need(type(item) is dict and type(item.get("verificationResult")) is dict, "verified result")
        verification = item["verificationResult"]
        need(
            type(verification.get("signature")) is dict
            and type(verification["signature"].get("certificate")) is dict
            and type(verification.get("verifiedTimestamps")) is list
            and verification["verifiedTimestamps"],
            "verified certificate/timestamp shape",
        )
        statement = verification.get("statement")
        need(
            type(statement) is dict and statement.get("predicateType") == "https://slsa.dev/provenance/v1",
            "verified predicate",
        )
        subjects = statement.get("subject")
        need(type(subjects) is list and 1 <= len(subjects) <= 64, "verified subjects")
        for subject in subjects:
            need(
                type(subject) is dict and type(subject.get("name")) is str and type(subject.get("digest")) is dict,
                "verified subject shape",
            )
            digest = subject["digest"].get("sha256")
            if subject["name"] == LLVM_NAME:
                need(type(digest) is str and digest == LLVM[2], "wrong matching subject digest")
                matched = True
    need(matched, "exact publisher subject absent")


def attestation_args(gh, asset, bundle=None):
    """Exact fully qualified signer-workflow (mutually exclusive with signer-repo)."""
    args = [
        gh,
        "attestation",
        "verify",
        asset,
        "--repo",
        "llvm/llvm-project",
        "--signer-workflow",
        "llvm/llvm-project/.github/workflows/release-binaries.yml",
        "--source-ref",
        "refs/tags/llvmorg-23.1.8",
        "--source-digest",
        LLVM_COMMIT,
        "--signer-digest",
        LLVM_COMMIT,
        "--deny-self-hosted-runners",
        "--predicate-type",
        "https://slsa.dev/provenance/v1",
        "--format",
        "json",
    ]
    if bundle is not None:
        args += ["--bundle", str(bundle)]
    return args


def attest(gh, asset, bundle, env, work, deadline, *, run_command=None):
    """Pinned verifier CLI checks publisher identity, source/tag and exact subject."""
    runner = command if run_command is None else run_command
    rows = []
    for label, supplied_bundle in (("attestation-online", None), ("attestation-bundle", bundle)):
        mark_phase(label)
        row, raw, _ = runner(attestation_args(gh, asset, supplied_bundle), work, env, label, deadline)
        need(row["reason"] == "natural" and row["rc"] == 0, "publisher attestation rejected")
        # CLI's signed-source/workflow flags must actually pass first; this is
        # only an independent join of the verified JSON to the exact asset.
        verified_subject(raw)
        rows.append(row)
    return rows


def inventory(root, extracted):
    """Complete selected file/link roster, not the unselected release package."""
    files = {}
    physical = {}
    for p in root.rglob("*"):
        rel = p.relative_to(root).as_posix()
        need(len(rel) <= 2048 and len(files) <= 100000, "selected inventory cap")
        if p.is_symlink():
            resolved = p.resolve(strict=True)
            need(resolved.is_relative_to(root) and resolved.is_file(), "selected link escapes")
            files[rel] = {"link": os.readlink(p), "resolved": resolved.relative_to(root).as_posix()}
        elif p.is_dir():
            continue
        else:
            need(p.is_file(), "selected file role")
            s = p.stat()
            key = (s.st_dev, s.st_ino)
            identity = exact(p, MEMBER_CAP)
            if key in physical:
                need(physical[key] == identity, "selected hardlink identity")
            physical[key] = identity
            files[rel] = identity
    need(
        len(files) == extracted["extracted_files"]
        and sum(x["bytes"] for x in physical.values()) == extracted["extracted_bytes"]
        and extracted["extracted_bytes"] <= 2 * GIB,
        "selected stock inventory",
    )
    for x in files.values():
        if "resolved" in x:
            need(x["resolved"] in files and "bytes" in files[x["resolved"]], "selected target not enrolled")
    return files


def actor_path(root, name, files):
    alias = root / "bin" / name
    real = alias.resolve(strict=True)
    need(real.is_relative_to(root) and real.is_file() and os.access(alias, os.X_OK), "analyzer actor")
    role = real.relative_to(root).as_posix()
    need(role in files and exact(real, MEMBER_CAP) == files[role], "analyzer actor identity")
    return alias


def known_material(work, name, body):
    """Original authored case sources only, including exact nested headers."""
    role = {str(work / name): body}
    for leaf, content in NESTED_HEADERS.get(name, ()):
        need(str(work / leaf) not in role, "known source changed")
        role[str(work / leaf)] = content
    return role


def include_context(main, bodies, all_paths, roots):
    label = "textminimal producer consistency"

    def abs_path(path):
        return (
            type(path) is str
            and path.startswith("/")
            and len(path) <= 4096
            and re.fullmatch(r"/[A-Za-z0-9._+@=,/-]+", path) is not None
            and all(part not in ("", ".", "..") for part in path[1:].split("/"))
        )

    need(
        type(bodies) is dict
        and type(all_paths) is set
        and type(roots) is list
        and abs_path(main)
        and main in bodies
        and 0 < len(bodies) <= 32768
        and 0 < len(all_paths) <= 32768
        and set(bodies) <= all_paths
        and all(abs_path(path) for path in all_paths)
        and all(abs_path(path) for path in roots)
        and len(roots) <= 64
        and len(set(roots)) == len(roots)
        and all(type(body) is bytes and 0 < len(body) <= FILE_CAP for body in bodies.values())
        and sum(map(len, bodies.values())) <= 64 * MIB,
        label,
    )
    return {"main": main, "bodies": bodies, "all_paths": all_paths, "roots": roots}


def verify_include_chain(context, frames, warning_path):
    """Require ordered direct project include edges, never discard unknown text.

    The exact LLVM text renderer recursively prints parent include locations
    before the warning. Only a source-bound, unambiguous quoted include in
    the physically enrolled closure is accepted; no macro/module/system
    stack, unobserved path, arbitrary context, or ambiguous resolution.
    """
    label = "textminimal producer consistency"
    need(type(context) is dict and set(context) == {"main", "bodies", "all_paths", "roots"}, label)
    ctx = include_context(context["main"], context["bodies"], context["all_paths"], context["roots"])
    need(type(frames) is list and 0 < len(frames) <= 64 and frames[0][0] == ctx["main"], label)
    paths = [path for path, number in frames] + [warning_path]
    need(len(paths) == len(set(paths)) and all(path in ctx["bodies"] for path in paths), label)
    for (parent, number), child in zip(frames, paths[1:], strict=True):
        lines = ctx["bodies"][parent].split(b"\n")
        need(type(number) is int and 1 <= number <= len(lines), label)
        line = lines[number - 1]
        if line.endswith(b"\r"):
            line = line[:-1]
        match = DIRECT_INCLUDE.fullmatch(line)
        need(match is not None, label)
        relative = match[1].decode("ascii", "strict")
        need(not relative.startswith("/") and all(part not in ("", ".", "..") for part in relative.split("/")), label)
        options = {str(Path(parent).parent / relative), *(str(Path(root) / relative) for root in ctx["roots"])}
        present = options & ctx["all_paths"]
        need(present == {child}, label)
    return True


def textminimal_join(raw, gate, banner, stdout, stderr, aliases, context=None):
    """Private exact TextMinimal warning/SARIF producer consistency.

    LLVM23.1.8 creates both consumers. The driver presentation switch disables
    carets/snippets AND the compiler diagnostic summary, not warning headers
    or source inclusion frames. The original warning/checker/message and
    coordinate multiset remains exact; only separately verified inclusion
    context is admitted. No exception includes producer text.
    """
    label = "textminimal producer consistency"
    need(
        type(stdout) is bytes
        and not stdout
        and type(stderr) is bytes
        and len(stderr) <= FILE_CAP
        and b"\0" not in stderr
        and b"\r" not in stderr
        and type(aliases) is dict
        and 0 < len(aliases) <= 32768
        and all(
            type(a) is str
            and type(b) is str
            and a.startswith("/")
            and b.startswith("/")
            and len(a) <= 4096
            and len(b) <= 4096
            for a, b in aliases.items()
        ),
        label,
    )
    summary = gate.report(raw, banner)
    doc = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=gate.unique, parse_constant=gate.refuse_constant)
    expected = Counter()
    paths = set(aliases.values())
    for item in doc["runs"][0]["results"]:
        p = item["locations"][0]["physicalLocation"]
        uri = urlsplit(p["artifactLocation"]["uri"])
        decoded = unquote(uri.path, errors="strict")
        region = p["region"]
        rule = item["ruleId"]
        message = item["message"]
        need(
            uri.scheme == "file"
            and not uri.netloc
            and not uri.query
            and not uri.fragment
            and decoded in paths
            and item["level"] == "warning"
            and type(region.get("startLine")) is int
            and type(region.get("startColumn")) is int
            and 1 <= region["startLine"] <= 999999999
            and 1 <= region["startColumn"] <= 999999999
            and type(rule) is str
            and re.fullmatch(r"[A-Za-z0-9._-]{1,128}", rule)
            and type(message) is dict
            and set(message) == {"text"}
            and type(message["text"]) is str
            and 0 < len(message["text"]) <= 4096
            and message["text"].isprintable(),
            label,
        )
        expected[(decoded, region["startLine"], region["startColumn"], rule, message["text"])] += 1
    need(sum(expected.values()) == summary["findings"] <= 65536, label)
    actual = Counter()
    include_frames = 0
    include_chains = 0
    reused_context = 0
    pending = []
    active = None
    if context is not None:
        context = include_context(context["main"], context["bodies"], context["all_paths"], context["roots"])
        need(set(context["bodies"]) <= paths, label)
    if stderr:
        value = stderr.decode("utf-8", "strict")
        need(value.endswith("\n"), label)
        lines = value[:-1].split("\n")
        need(len(lines) <= 65536, label)
        pattern = re.compile(
            r"([^:\r\n]+):([1-9][0-9]{0,8}):([1-9][0-9]{0,8}): warning: (.+) \[([A-Za-z0-9._-]{1,128})\]"
        )
        for line in lines:
            need(0 < len(line) <= 8448 and line.isprintable(), label)
            frame = INCLUDE_HEADER.fullmatch(line)
            if frame is not None:
                need(context is not None and frame[1] in aliases and len(pending) < 64, label)
                pending.append((aliases[frame[1]], int(frame[2])))
                continue
            h = pattern.fullmatch(line)
            need(h is not None, label)
            path, lin, col, message, rule = h.groups()
            need(path in aliases and 0 < len(message) <= 4096, label)
            canonical = aliases[path]
            if pending:
                need(verify_include_chain(context, pending, canonical), label)
                include_frames += len(pending)
                include_chains += 1
                active = canonical
                pending = []
            elif context is not None:
                if canonical == context["main"]:
                    active = None
                else:
                    # LLVM suppresses repeated include stacks at the same
                    # inclusion location; only a previously verified same-role
                    # context may support a subsequent exact warning header.
                    need(active == canonical, label)
                    reused_context += 1
            actual[(canonical, int(lin), int(col), rule, message)] += 1
    need(not pending and actual == expected, label)
    return {
        "state": "OBSERVED_TEXTMINIMAL_SARIF_JOIN",
        "warning_headers": sum(actual.values()),
        "include_context_frames": include_frames,
        "include_context_chains": include_chains,
        "reused_include_context": reused_context,
        "presentation": "NO_CARET_SUMMARY",
        "stdout": gate.identity(stdout),
        "stderr": gate.identity(stderr),
        "report": gate.identity(raw),
        "repository_coverage": "UNASSESSED",
    }


def case_result(raw, gate, banner, source, positive, material=None):
    counts = gate.report(raw, banner)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=gate.unique, parse_constant=gate.refuse_constant)
    run = doc["runs"][0]
    results = run["results"]
    if not positive:
        need(
            counts["findings"] == counts["rules"] == counts["artifacts"] == 0 and not results,
            "clean control has findings or artifacts",
        )
        return counts
    nested = source.name == KNOWN_NESTED_POSITIVE
    need(
        counts["findings"] == counts["rules"] == 1
        and len(results) == 1
        and (
            1 <= counts["artifacts"] <= len(material) if nested and type(material) is dict else counts["artifacts"] == 1
        )
        and results[0]["ruleId"] == "core.NullDereference",
        "known null dereference absent",
    )
    physical = results[0]["locations"][0]["physicalLocation"]
    need(
        type(physical["region"]["startLine"]) is int and physical["region"]["startLine"] == 3, "known finding location"
    )
    artifact = physical["artifactLocation"]
    uri = artifact["uri"]
    if nested:
        need(type(material) is dict and str(source) in material, "known finding source")
        expected = source.parent / "nested-known-inner.hpp"
        artifacts = {}
        names = set()
        indices = set()
        for row in run["artifacts"]:
            location = row["location"]
            link = location["uri"]
            parsed = urlsplit(link)
            name = unquote(parsed.path, errors="strict")
            need(
                parsed.scheme == "file"
                and not parsed.netloc
                and not parsed.query
                and not parsed.fragment
                and name in material
                and name not in names
                and link == Path(name).as_uri()
                and link not in artifacts,
                "known artifact URI",
            )
            names.add(name)
            if "index" in location:
                index = location["index"]
                need(type(index) is int and 0 <= index < counts["artifacts"] and index not in indices, "artifact index")
                indices.add(index)
            artifacts[link] = location
        need(uri in artifacts and (not indices or len(indices) == counts["artifacts"]), "known artifact URI")
        location = artifacts[uri]
        if "index" in artifact:
            need(
                type(artifact["index"]) is int and artifact["index"] == location.get("index"), "finding artifact index"
            )
        else:
            need("index" not in location, "finding artifact index")
    else:
        expected = source
        location = run["artifacts"][0]["location"]
        need(type(uri) is str and location["uri"] == uri, "known artifact URI")
        if "index" in artifact:
            need(type(artifact["index"]) is int and artifact["index"] == 0, "finding artifact index")
        if "index" in location:
            need(type(location["index"]) is int and location["index"] == 0, "artifact index")
    parsed = urlsplit(uri)
    need(
        parsed.scheme == "file"
        and not parsed.netloc
        and not parsed.query
        and not parsed.fragment
        and Path(unquote(parsed.path)) == expected,
        "known finding source",
    )
    return counts


def main(*, auto_token=None):
    mark_phase("runtime")
    scope = os.environ.get("FLITZ_RAM_AUTOMATIC_SCOPE")
    auto = scope == AUTO_SCOPE
    need(auto or scope is None and auto_token is None, "source commit claim")
    need(
        sys.platform == "linux"
        and os.uname().machine == "x86_64"
        and sys.version_info[:3] == (3, 15, 3)
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.flags.dont_write_bytecode,
        "selected hosted runtime",
    )
    mark_phase("host-context")
    need(
        field("RUNNER_ENVIRONMENT") == "github-hosted"
        and field("RUNNER_OS") == "Linux"
        and field("RUNNER_ARCH") == "X64"
        and field("GITHUB_REPOSITORY") == "strmt7/FlitzRAM"
        and field("GITHUB_REF") == "refs/heads/main"
        and field("GITHUB_EVENT_NAME") in (("push",) if auto else ("workflow_dispatch", "push"))
        and field("GITHUB_ACTOR") == "strmt7"
        and field("GITHUB_TRIGGERING_ACTOR") == "strmt7"
        and field("GITHUB_WORKFLOW_REF")
        == (AUTO_WORKFLOW if auto else "strmt7/FlitzRAM/.github/workflows/clang-ram-direct-command.yml@refs/heads/main")
        and field("GITHUB_RUN_ATTEMPT") == "1"
        and field("FLITZ_CALIBRATION_PUBLIC") == "public:false",
        "reviewed public hosted calibration only",
    )
    mark_phase("run-identity")
    head = field("GITHUB_SHA")
    object_format = os.environ.get("FLITZ_RAM_NATIVE_OBJECT_FORMAT", "sha256")
    need(object_format in ("sha256", "sha1"), "source commit claim")
    width = 40 if object_format == "sha1" else 64
    need(object_format != "sha1" or auto or field("GITHUB_EVENT_NAME") == "workflow_dispatch", "source commit claim")
    need(
        re.fullmatch(r"[0-9a-f]{" + str(width) + r"}", head)
        and head == field("EXPECTED_HEAD") == field("GITHUB_WORKFLOW_SHA"),
        "source commit claim",
    )
    run_id = field("GITHUB_RUN_ID")
    need(re.fullmatch(r"[0-9]{1,32}", run_id), "run identity")
    mark_phase("owned-paths")
    temporary = root_path(field("RUNNER_TEMP"))
    src = root_path(field("GITHUB_WORKSPACE"))
    need(not temporary.is_relative_to(src) and not src.is_relative_to(temporary), "separate private work")
    mark_phase("disk-admission")
    need(shutil.disk_usage(temporary).free >= 10 * GIB, "stock disk admission")
    mark_phase("provider-context")
    tracking = field("RUNNER_TRACKING_ID")
    if auto:
        token = automatic_token_admission(dict(os.environ), auto_token)
        auto_token = None
        need(not _AUTO_PHASES, "source commit claim")
    else:
        token = field("GH_TOKEN", 4096)
        os.environ.pop("GH_TOKEN")
    mark_phase("reviewed-source")
    if auto:
        auto_modules = automatic_imports(src / "tools/ci")
        route_phase, route_env = automatic_route_phase(auto_modules, src, temporary, run_id, "calibration")
        push_receipt = automatic_route_visit(os.environ, src, temporary, route_phase, route_env, auto_modules)
        need(push_receipt["result"]["decision"] == "PILOT", "source commit claim")
    else:
        push_receipt = pulse_admission(os.environ, src, temporary, head)
    mark_phase("private-stage")
    work = temporary / ("flitz-clang-calibration-" + run_id)
    need(not os.path.lexists(work), "fresh exact calibration stage")
    work.mkdir(mode=0o700)
    home = work / "home"
    home.mkdir(mode=0o700)
    deadline = time.monotonic() + 40 * 60
    env = {
        "HOME": str(home),
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "RUNNER_TRACKING_ID": tracking,
        "TMPDIR": str(work),
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
        "NO_COLOR": "1",
    }
    mark_phase("reviewed-source")
    source_dir = src / "tools/ci"
    need(Path(__file__).resolve(strict=True).parent == source_dir, "first-party module pin")
    stock_path = source_dir / "clang_ram_publisher_tools.py"
    gate_path = source_dir / "clang_sarif_observation.py"
    source_pin(stock_path, STOCK)
    source_pin(gate_path, REPORT)
    need(
        "clang_ram_publisher_tools" not in sys.modules
        and "clang_sarif_observation" not in sys.modules
        and not os.path.lexists(source_dir / "__pycache__"),
        "first-party module pin",
    )
    if not auto:
        sys.path.insert(0, str(source_dir))
    import clang_ram_publisher_tools as stock
    import clang_sarif_observation as gate

    imported_source(stock, stock_path, STOCK)
    imported_source(gate, gate_path, REPORT)
    material = temporary / ("flitz-ram-clang-direct-" + run_id) / "material.json"
    material_identity, material_raw = exact(material, RAM_DIRECT_MATERIAL_RECEIPT_MAX, True)
    material_data = json.loads(material_raw)
    need(
        material_data["source"] == head
        and material_data["git_object_format"] == object_format
        and (object_format != "sha1" or material_data["schema"] == "FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3")
        and material_data["state"] == "OBSERVED_IMMUTABLE_MATERIAL_ONLY"
        and material_data["selected_direct_units"] == 7
        and material_data["repository_coverage"] == "UNASSESSED",
        "source commit claim",
    )
    if auto:
        previous_route = material.with_name("automatic-route.json")
        route_body = auto_modules["clang_ram_automatic_route"].canonical(push_receipt)
        need(exact(previous_route, FILE_CAP, True)[1] == route_body, "source commit claim")
    mark_phase("stock-admission")
    stock.hosted()
    need(stock.ARTIFACTS[("llvm", "linux")] == ("23.1.8", *LLVM), "stock LLVM asset")
    mark_phase("gh-download")
    gh_archive, gh_download = fetch(stock, work, "gh.tar.gz", GH)
    mark_phase("llvm-bundle-download")
    bundle, bundle_download = fetch(stock, work, "llvm-attestation.jsonl", LLVM_BUNDLE)
    mark_phase("llvm-download")
    archive, llvm_download = fetch(stock, work, "llvm.tar.zst", LLVM)
    mark_phase("gh-extract")
    gh, gh_roles = extract_gh(stock, gh_archive, work)
    runner = command
    if auto:
        calibration_phase = AutomaticPhase(
            auto_modules, "calibration", work / "command-streams", work, publisher=(str(gh), str(archive), str(bundle))
        )
        calibration_phase.start()

        def runner(args, cwd, command_env, label, limit):
            need(cwd == work, "ordinary owned root")
            wait = min(180.0, limit - time.monotonic())
            need(wait > 0, "job deadline")
            return calibration_phase.execute(label, tuple(map(str, args)), command_env, None, FILE_CAP, wait)

    receipt = {
        "schema": "flitz-clang-calibration-private-auto/1" if auto else "flitz-clang-calibration-private/2",
        "head": head,
        "run": run_id,
        "attempt": 1,
        "gh_release": GH,
        "llvm_release": LLVM,
        "gh_files": gh_roles,
        "downloads": [gh_download, bundle_download, llvm_download],
        "commands": [],
        "cases": [],
        "coverage": "UNASSESSED",
        "push_admission": push_receipt,
        "direct_material": material_identity,
    }
    mark_phase("gh-version")
    result, raw, err = runner([gh, "--version"], work, env, "gh-version", deadline)
    receipt["commands"].append(result)
    need(
        result["rc"] == 0
        and result["reason"] == "natural"
        and not err
        and re.fullmatch(r"gh version 2\.108\.0 \([^\r\n]+\)", raw.decode("utf-8").splitlines()[0]),
        "verifier CLI version",
    )
    # Token retained only for the two exact GitHub verification child calls; never for Clang.
    if auto:
        receipt["commands"].extend(
            attest(gh, archive, bundle, {**env, "GH_TOKEN": token}, work, deadline, run_command=runner)
        )
    else:
        receipt["commands"].extend(attest(gh, archive, bundle, {**env, "GH_TOKEN": token}, work, deadline))
    del token
    mark_phase("verified-inputs")
    need(
        exact(gh, 80 * MIB) == gh_roles["gh"] and exact(archive, LLVM[1]) == {"bytes": LLVM[1], "sha256": LLVM[2]},
        "verified inputs stable",
    )
    # Use the exact unchanged stock source streaming extractor after independent attestation.
    mark_phase("llvm-extract")
    llvm_root, extracted = stock.extract_tar(archive, work / "llvm", "llvm")
    llvm_root = root_path(str(llvm_root))
    need(llvm_root.is_relative_to(work), "owned LLVM extraction")
    mark_phase("llvm-inventory")
    files = inventory(llvm_root, extracted)
    receipt["llvm_files"] = files
    receipt["extraction"] = extracted
    mark_phase("actor-identity")
    aliases = {name: actor_path(llvm_root, name, files) for name in ("clang", "clang++")}
    banners = {}
    for name in ("clang", "clang++"):
        label = "clang-c-version" if name == "clang" else "clang-cxx-version"
        mark_phase(label)
        result, raw, err = runner([aliases[name], "--version"], work, env, label, deadline)
        receipt["commands"].append(result)
        need(result["rc"] == 0 and result["reason"] == "natural" and not err, "analyzer version process")
        banners[name] = raw.decode("utf-8").splitlines()[0]
        need(re.fullmatch(r"clang version 23\.1\.8(?: [\x20-\x7e]+)?", banners[name]), "analyzer version")
    need(banners["clang"] == banners["clang++"], "exact common analyzer banner")
    report_rows = []
    report_bytes = {}
    selected = []
    diagnostics = 0
    for i, (name, body, standard, positive) in enumerate(CASES):
        mark_phase("case-" + str(i) + "-run")
        source = work / name
        materials = known_material(work, name, body)
        for path, content in materials.items():
            save(Path(path), content)
        actor = "clang" if name.endswith(".c") else "clang++"
        report = work / ("case-" + str(i) + ".sarif")
        need(not os.path.lexists(report), "fresh SARIF role")
        argv = [aliases[actor], "-std=" + standard, "-Wall", "-Wextra", "-Wpedantic", "-O0", "-nostdinc"]
        if actor == "clang++":
            argv += ["-nostdinc++"]
        argv += [
            "-fno-caret-diagnostics",
            "--analyze",
            "-Xanalyzer",
            "-analyzer-output=sarif",
            str(source),
            "-o",
            str(report),
        ]
        result, sout, serr = runner(argv, work, env, "case-" + str(i), deadline)
        receipt["commands"].append(result)
        need(result["rc"] == 0 and result["reason"] == "natural", "known case process")
        mark_phase("case-" + str(i) + "-report")
        raw_identity, raw = exact(report, FILE_CAP, True)
        counts = case_result(raw, gate, banners[actor], source, positive, materials)
        context = include_context(str(source), materials, set(materials), [])
        textual = textminimal_join(raw, gate, banners[actor], sout, serr, {p: p for p in materials}, context)
        need(
            textual["warning_headers"] == int(positive)
            and textual["include_context_frames"] == (2 if name == KNOWN_NESTED_POSITIVE else 0)
            and textual["include_context_chains"] == int(name == KNOWN_NESTED_POSITIVE)
            and not textual["reused_include_context"],
            "textminimal producer consistency",
        )
        role = {
            "source": str(source),
            "target": "known-calibration",
            "object": str(work / ("never-built-" + str(i) + ".o")),
            "report": str(report),
        }
        need(not os.path.lexists(Path(role["object"])), "unexpected object")
        selected.append(role)
        report_rows.append(
            {
                **role,
                "attempted": True,
                "retired": True,
                "rc": result["rc"],
                "reason": result["reason"],
                "stdout": result["stdout"],
                "stderr": result["stderr"],
                "raw": raw_identity,
            }
        )
        report_bytes[role["report"]] = raw
        diagnostics += int(bool(result["stdout"]["bytes"] or result["stderr"]["bytes"]))
        material_receipt = {p: gate.identity(b) for p, b in materials.items()}
        receipt["cases"].append(
            {
                "role": role,
                "source": gate.identity(body),
                "positive": positive,
                "materials": material_receipt,
                "counts": counts,
                "report": raw_identity,
                "textminimal": textual,
            }
        )
        need(all(exact(Path(p), len(b)) == material_receipt[p] for p, b in materials.items()), "known source changed")
    mark_phase("reconciliation")
    gate_receipt = gate.reconcile(
        {"state": "ADMISSION_CONSISTENCY_ONLY_NO_EXECUTION", "selected_units": len(selected), "rows": selected},
        report_rows,
        report_bytes,
        banners["clang"],
    )
    counts = gate_receipt["summary"]
    need(
        counts["selected"] == counts["completed_reports"] == 6
        and counts["reported_findings"] == 3
        and counts["failed_or_held"] == 0
        and counts["reports_with_diagnostics"] == diagnostics == 3
        and sum(c["textminimal"]["warning_headers"] for c in receipt["cases"]) == 3
        and sum(c["textminimal"]["include_context_frames"] for c in receipt["cases"]) == 2,
        "known corpus report reconciliation",
    )
    mark_phase("final-custody")
    need(
        inventory(llvm_root, extracted) == files
        and exact(archive, LLVM[1]) == {"bytes": LLVM[1], "sha256": LLVM[2]}
        and exact(bundle, LLVM_BUNDLE[1]) == {"bytes": LLVM_BUNDLE[1], "sha256": LLVM_BUNDLE[2]},
        "verified tool/source stability",
    )
    if auto:
        need(len(receipt["commands"]) == 11, "source commit claim")
        calibration_phase.finish(11)
        need(
            automatic_route_visit(os.environ, src, temporary, route_phase, route_env, auto_modules) == push_receipt
            and exact(previous_route, FILE_CAP, True)[1] == route_body,
            "verified tool/source stability",
        )
        route_phase.finish(14)
    else:
        need(pulse_admission(os.environ, src, temporary, head) == push_receipt, "verified tool/source stability")
    imported_source(stock, stock_path, STOCK)
    imported_source(gate, gate_path, REPORT)
    mark_phase("final-material-repeat")
    need(exact(material, RAM_DIRECT_MATERIAL_RECEIPT_MAX) == material_identity, "verified tool/source stability")
    receipt["reports"] = gate_receipt
    mark_phase("private-receipt")
    save_json(work / "private-receipt.json", receipt)
    print(
        "CLANG_CALIBRATION_R6 reports=6 known_positive=3 known_clean=3 findings=3 "
        f"diagnostic_reports={diagnostics} textminimal_joined=6 warning_headers=3 "
        "include_context_frames=2 presentation=NO_CARET_SUMMARY "
        "source_execution=NO repository_coverage=UNASSESSED"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Publish only a reviewed fixed phase and typed reason. Full diagnostics stay private.
        print(hold_marker(CURRENT_PHASE, error), flush=True)
        raise SystemExit(78) from None
