"""Same-event Ubuntu26 kernel protection neutral before any supplier/project.

This owner never acquires or imports the coverage wheel, never invokes Git or
bubblewrap, and does not run project code. A distinct actual integrated child
must reapply and verify the restrictions on that job's exact source/fixtures.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import types
from dataclasses import dataclass
from pathlib import Path

ROLES = {
    "flitz_python_project_qualify.py": (23241, "1490f2a92db59a296f9b0ce45376a66583a177eab9a1b58162e6a9d9c9a4845b"),
    "flitz_python_project_sandbox.py": (37123, "564b58947085968325986b2e9f73891ba2dcdbcdb43d6083ae5a9bee5fd00bca"),
}
JOBS = {
    "sandbox_preflight": ".github/workflows/flitz-python-project-sandbox-preflight.yml",
    "python_project": ".github/workflows/flitz-python-project-coverage.yml",
}
IMAGES = ("20261220.41.1", "20261214.36.1")
REPO_IDS = {"strmt7/FlitzFS": "1449269445", "strmt7/FlitzRAM": "1519938174", "strmt7/FlitzZip": "1269047288"}
MAX_RECEIPT = 65536
_ACTIVE = None
_ATTEMPTED = False


class Hold(RuntimeError):
    pass


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def mark(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid, s.st_size, s.st_ctime_ns, s.st_mtime_ns


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def lexical_absolute(path):
    need(
        isinstance(path, Path)
        and path.is_absolute()
        and path.anchor == "/"
        and path != Path("/")
        and all(part not in (".", "..") for part in path.parts[1:]),
        "preflight-lexical-path",
    )
    return path


def env_path(name):
    raw = os.environ[name]
    path = lexical_absolute(Path(raw))
    need(str(path) == raw, "preflight-env-path")
    return path


def safe_ancestors(path):
    lexical_absolute(path)
    for ancestor in reversed(path.parents):
        m = ancestor.lstat()
        need(stat.S_ISDIR(m.st_mode) and not stat.S_ISLNK(m.st_mode), "preflight-ancestor")


def read_held(path, cap, expected=None):
    safe_ancestors(path)
    before = path.lstat()
    m = mark(before)
    need(stat.S_ISREG(m[2]) and m[3] == 1 and 0 <= m[6] <= cap, "preflight-file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        need(mark(os.fstat(fd)) == m, "preflight-open")

        def one():
            chunks = []
            remaining = m[6]
            while remaining:
                part = os.read(fd, min(remaining, 65536))
                need(bool(part), "preflight-short")
                chunks.append(part)
                remaining -= len(part)
            need(os.read(fd, 1) == b"", "preflight-eof")
            return b"".join(chunks)

        raw = one()
        os.lseek(fd, 0, os.SEEK_SET)
        need(one() == raw and mark(os.fstat(fd)) == m == mark(path.lstat()), "preflight-close")
        need(expected is None or (len(raw), sha(raw)) == expected, "preflight-pin")
        return raw, m
    finally:
        os.close(fd)


def exclusive(path, raw):
    safe_ancestors(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    try:
        view = memoryview(raw)
        while view:
            n = os.write(fd, view)
            need(n > 0, "preflight-write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read_held(path, len(raw), (len(raw), sha(raw)))[0] == raw, "preflight-readback")


def own_dir(path):
    safe_ancestors(path)
    m = path.lstat()
    need(
        stat.S_ISDIR(m.st_mode)
        and m.st_uid == os.getuid()
        and not m.st_mode & 0o022
        and path.is_absolute()
        and path.resolve(strict=True) == path,
        "preflight-owned-dir",
    )
    return mark(m)


def regular_leaf(path, cap):
    safe_ancestors(path)
    m = mark(path.lstat())
    need(
        stat.S_ISREG(m[2])
        and m[3] == 1
        and 0 <= m[6] <= cap
        and path.is_absolute()
        and path.resolve(strict=True) == path,
        "preflight-regular-leaf",
    )
    return m


def role_sources(workspace, stage):
    for directory in (workspace, workspace / "tools", workspace / "tools/ci", stage):
        own_dir(directory)
    source_rows = []
    for name, expected in ROLES.items():
        path = workspace / "tools/ci" / name
        before = regular_leaf(path, expected[0])
        raw, m = read_held(path, expected[0], expected)
        need(m == before, "preflight-source-rejoin")
        private = stage / name
        exclusive(private, raw)
        source_rows.append((str(path), str(private), expected, m, read_held(private, expected[0], expected)[1]))
    return tuple(source_rows)


def verify_sources(workspace, stage, source_rows):
    for directory in (workspace, workspace / "tools", workspace / "tools/ci", stage):
        own_dir(directory)
    need(len(source_rows) == len(ROLES) == 2, "preflight-roles")
    for row, (name, expected) in zip(source_rows, ROLES.items(), strict=True):
        origin, private, p, source_mark, stage_mark = row
        need(
            origin == str(workspace / "tools/ci" / name) and private == str(stage / name) and p == expected,
            "preflight-role",
        )
        a, b = Path(origin), Path(private)
        need(
            regular_leaf(a, p[0]) == source_mark
            and regular_leaf(b, p[0]) == stage_mark
            and read_held(a, p[0], p)[1] == source_mark
            and read_held(b, p[0], p)[1] == stage_mark,
            "preflight-source-rejoin",
        )


def load_exact(stage, name, private_name):
    # Import only the two reviewed first-party source bodies, never checkout
    # sys.path or a supplier wheel. The sandbox child uses this private file.
    need(name in ROLES and private_name not in sys.modules, "preflight-module")
    path = stage / name
    before = regular_leaf(path, ROLES[name][0])
    raw, m = read_held(path, ROLES[name][0], ROLES[name])
    need(m == before, "preflight-module-rejoin")
    module = types.ModuleType(private_name)
    module.__file__ = str(path)
    sys.modules[private_name] = module
    try:
        exec(compile(raw, str(path), "exec"), module.__dict__)
    except BaseException:
        sys.modules.pop(private_name, None)
        raise
    need(read_held(path, ROLES[name][0], ROLES[name])[1] == m, "preflight-module-rejoin")
    return module


def early_event(workspace):
    lexical_absolute(workspace)
    env = os.environ
    repo = env.get("GITHUB_REPOSITORY")
    job = env.get("GITHUB_JOB")
    head = env.get("GITHUB_SHA", "")
    need(
        repo in REPO_IDS
        and env.get("GITHUB_REPOSITORY_ID") == REPO_IDS[repo]
        and job in JOBS
        and env.get("GITHUB_WORKFLOW_REF") == repo + "/" + JOBS[job] + "@refs/heads/main"
        and env.get("GITHUB_ACTIONS") == "true"
        and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and env.get("GITHUB_EVENT_NAME") == "push"
        and env.get("GITHUB_REF") == "refs/heads/main"
        and re.fullmatch(r"[0-9a-f]{40}", head) is not None
        and env.get("GITHUB_WORKFLOW_SHA") == head
        and re.fullmatch(r"[1-9][0-9]{0,20}", env.get("GITHUB_RUN_ID", "")) is not None
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
        and env.get("ImageOS") == "ubuntu26"
        and env.get("ImageVersion") in IMAGES
        and sys.executable == "/usr/bin/python3.14"
        and sys.version_info[:3] == (3, 14, 4)
        and "GH_TOKEN" not in env
        and "GITHUB_TOKEN" not in env
        and env_path("GITHUB_WORKSPACE") == workspace,
        "preflight-early-env",
    )
    runner = env_path("RUNNER_TEMP")
    path = env_path("GITHUB_EVENT_PATH")
    own_dir(workspace)
    own_dir(runner)
    need(path.is_relative_to(runner), "preflight-early-event-path")
    before = regular_leaf(path, 1024 * 1024)
    raw, m = read_held(path, 1024 * 1024)
    need(m == before, "preflight-early-event-rejoin")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "preflight-early-event-wire")
            result[key] = value
        return result

    e = json.loads(raw, object_pairs_hook=unique)
    need(
        type(e) is dict
        and type(e.get("repository")) is dict
        and e.get("after") == head
        and e.get("ref") == "refs/heads/main"
        and e.get("forced") is False
        and e["repository"].get("private") is False
        and e["repository"].get("full_name") == repo
        and type(e["repository"].get("id")) is int
        and str(e["repository"]["id"]) == REPO_IDS[repo],
        "preflight-early-event",
    )
    # Match the reviewed qualifier's historical mtime/ctime mark order.
    return (str(path), len(raw), sha(raw), (*m[:7], m[8], m[7]))


def current_event(qualify, workspace):
    expected_event = early_event(workspace)
    identity, event_file = qualify.event(workspace)
    need(event_file == expected_event, "preflight-early-event-rejoin")
    data = dict(identity)
    job = os.environ.get("GITHUB_JOB")
    need(
        job in JOBS
        and os.environ.get("GITHUB_WORKFLOW_REF") == data["GITHUB_REPOSITORY"] + "/" + JOBS[job] + "@refs/heads/main",
        "preflight-job",
    )
    need(
        data["ImageVersion"] in IMAGES
        and sys.version_info[:3] == (3, 14, 4)
        and sys.executable == "/usr/bin/python3.14"
        and "GH_TOKEN" not in os.environ
        and "GITHUB_TOKEN" not in os.environ,
        "preflight-runtime",
    )
    return identity, event_file, job


@dataclass(frozen=True)
class HostedProbe:
    owner_pid: int
    workspace: Path
    work: Path
    identity: tuple
    event_file: tuple
    job: str
    stock: tuple
    source_rows: tuple
    receipt_pin: tuple
    receipt_mark: tuple
    qualify: object
    sandbox: object


def run_hosted_probe(workspace, work):
    global _ACTIVE, _ATTEMPTED
    need(not _ATTEMPTED and _ACTIVE is None, "preflight-one-attempt")
    lexical_absolute(workspace)
    early_event(workspace)
    runner = env_path("RUNNER_TEMP")
    own_dir(runner)
    lexical_absolute(work)
    need(work != runner and work.is_relative_to(runner) and not work.is_relative_to(workspace), "preflight-fresh-work")
    own_dir(work)
    need(not tuple(work.iterdir()), "preflight-fresh-work")
    _ATTEMPTED = True
    stage = work / "actor"
    probe_work = work / "probe"
    stage.mkdir(mode=0o700)
    probe_work.mkdir(mode=0o700)
    rows = role_sources(workspace, stage)
    verify_sources(workspace, stage, rows)
    qualify = load_exact(stage, "flitz_python_project_qualify.py", "_flitz_sandbox_event_authority")
    identity, event_file, job = current_event(qualify, workspace)
    stock = qualify.stock(dict(identity)["ImageVersion"])
    sandbox = load_exact(stage, "flitz_python_project_sandbox.py", "_flitz_sandbox_kernel_authority")
    # No wheel acquisition, Git child, project execution, provider submission,
    # package installation or system setting change in this preflight.
    result = sandbox.probe(probe_work)
    sandbox.verify_probe(result)
    need(
        current_event(qualify, workspace) == (identity, event_file, job)
        and qualify.stock(dict(identity)["ImageVersion"]) == stock,
        "preflight-post-event-stock",
    )
    verify_sources(workspace, stage, rows)
    report = {
        "schema": "flitz-linux-project-sandbox-hosted-neutral-v1",
        "identity": identity,
        "event": event_file,
        "job": job,
        "stock": stock,
        "source_rows": rows,
        "kernel_probe": result,
        "project": False,
        "supplier": False,
        "profile": False,
        "provider": False,
    }
    raw = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    need(0 < len(raw) <= MAX_RECEIPT, "preflight-receipt-cap")
    receipt = work / "receipt.json"
    exclusive(receipt, raw)
    p = (len(raw), sha(raw))
    _ACTIVE = HostedProbe(
        os.getpid(),
        workspace,
        work,
        identity,
        event_file,
        job,
        stock,
        rows,
        p,
        read_held(receipt, MAX_RECEIPT, p)[1],
        qualify,
        sandbox,
    )
    verify_hosted_probe(_ACTIVE)
    return _ACTIVE


def verify_hosted_probe(witness):
    need(witness is _ACTIVE and witness.owner_pid == os.getpid(), "preflight-same-process")
    own_dir(witness.work)
    verify_sources(witness.workspace, witness.work / "actor", witness.source_rows)
    need(
        current_event(witness.qualify, witness.workspace) == (witness.identity, witness.event_file, witness.job)
        and witness.qualify.stock(dict(witness.identity)["ImageVersion"]) == witness.stock,
        "preflight-event-stock-rejoin",
    )
    raw, m = read_held(witness.work / "receipt.json", MAX_RECEIPT, witness.receipt_pin)
    need(m == witness.receipt_mark, "preflight-receipt-mark")
    report = witness.qualify.strict_json(raw)
    need(
        report["schema"] == "flitz-linux-project-sandbox-hosted-neutral-v1"
        and report["job"] == witness.job
        and report["identity"] == [list(row) for row in witness.identity]
        and all(report[key] is False for key in ("project", "supplier", "profile", "provider")),
        "preflight-receipt",
    )
    result = report["kernel_probe"]
    witness.sandbox.verify_probe(result)
    return result


def safe_unknown(exc):
    sandbox = sys.modules.get("_flitz_sandbox_kernel_authority")
    if sandbox is not None and type(exc) is sandbox.Unknown:
        return sandbox.safe_kernel_unknown_label(str(exc)) or "probe-unclassified-unknown"
    return None


def safe_failure(exc):
    if type(exc) is Hold and str(exc) in (
        "preflight-regular-leaf",
        "preflight-lexical-path",
        "preflight-env-path",
        "preflight-ancestor",
    ):
        return str(exc)
    if type(exc) is Hold and str(exc) in (
        "preflight-argv",
        "preflight-close",
        "preflight-early-env",
        "preflight-early-event",
        "preflight-early-event-path",
        "preflight-early-event-rejoin",
        "preflight-early-event-wire",
        "preflight-eof",
        "preflight-event-stock-rejoin",
        "preflight-file",
        "preflight-fresh-work",
        "preflight-job",
        "preflight-module",
        "preflight-module-rejoin",
        "preflight-one-admission",
        "preflight-one-attempt",
        "preflight-open",
        "preflight-owned-dir",
        "preflight-pin",
        "preflight-post-event-stock",
        "preflight-readback",
        "preflight-receipt",
        "preflight-receipt-cap",
        "preflight-receipt-mark",
        "preflight-role",
        "preflight-roles",
        "preflight-run",
        "preflight-runner",
        "preflight-runtime",
        "preflight-same-process",
        "preflight-short",
        "preflight-source-path",
        "preflight-source-rejoin",
        "preflight-write",
    ):
        return str(exc)
    sandbox = sys.modules.get("_flitz_sandbox_kernel_authority")
    if sandbox is not None and type(exc) is sandbox.Hold:
        reason = sandbox.safe_kernel_label(str(exc))
        return "sandbox-" + reason if reason is not None else "sandbox-Hold"
    qualify = sys.modules.get("_flitz_sandbox_event_authority")
    if (
        qualify is not None
        and type(exc) is qualify.Hold
        and str(exc)
        in (
            "image",
            "stock-alias",
            "stock-owner",
            "stock-pin",
            "file-shape",
            "file-open",
            "file-short",
            "file-eof",
            "file-close",
            "file-pin",
            "event",
            "public-event",
            "duplicate-json",
            "json-constant",
        )
    ):
        return "event-stock-" + str(exc)
    return (
        type(exc).__name__
        if type(exc) in (OSError, PermissionError, FileNotFoundError, ValueError, TypeError)
        else "unclassified-HOLD"
    )


def main():
    need(len(sys.argv) == 1, "preflight-argv")
    workspace = env_path("GITHUB_WORKSPACE")
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    need(re.fullmatch(r"[1-9][0-9]{0,20}", run) is not None and attempt == "1", "preflight-run")
    runner = env_path("RUNNER_TEMP")
    early_event(workspace)
    own_dir(runner)
    work = runner / ("flitz-project-kernel-neutral-" + run + "-1")
    safe_ancestors(work)
    work.mkdir(mode=0o700)
    witness = run_hosted_probe(workspace, work)
    result = verify_hosted_probe(witness)
    data = dict(witness.identity)
    print(
        "FLITZ_PYTHON_PROJECT_KERNEL_NEUTRAL PASS "
        + json.dumps(
            {
                "repo": data["GITHUB_REPOSITORY"],
                "head": data["GITHUB_SHA"],
                "run": run,
                "image": data["ImageVersion"],
                "abi": result["probe"]["abi"],
                "kernel": result["kernel"],
                "negative_controls": len(result["probe"]["refusals"]),
                "source_reads": 3,
                "output": True,
                "receipt": list(witness.receipt_pin),
                "supplier": False,
                "project": False,
                "profile": False,
                "provider": False,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never read ambiguous prior captures or start another child.
        unknown = safe_unknown(exc)
        if unknown is not None:
            print("FLITZ_PYTHON_PROJECT_KERNEL_NEUTRAL UNKNOWN " + unknown)
            raise SystemExit(79) from None
        print("FLITZ_PYTHON_PROJECT_KERNEL_NEUTRAL HOLD " + safe_failure(exc))
        raise SystemExit(78) from None
