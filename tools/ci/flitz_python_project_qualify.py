"""Same-job verified coverage.py wheel handoff; no project route execution."""

from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import signal
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

QUALIFIER = (36764, "120992a9337f1aa2766a58117be140558c7625d083dbf4361b8fbc4ca9297a76")
NEUTRAL17 = (6024, "8b3a1aa59d4b2ba9da294db22978e49e449658b5201d52db5e283bb230c7ebcf")
TOOL_NEUTRAL_SOURCE = (7912, "e40ffdbfb02fa4bf1e83c1e1e57e0a58022247e4f51a2d0aad661cc3f67eb869")
TOOL_NEUTRAL_MARKER = (
    b"PYTHON_COVERAGE_WHOLE_NEUTRAL PASS files=3 first_zero=2 child_zero=2 "
    b"combined_zero=1 branch_exact=YES provider=NO\n"
)
IMAGE_STOCK = "20261220.41.1"
IMAGE_PRIVATE = "20261214.36.1"
GH_DEB = (15_327_042, "76a64c047e63e296c7dc193ec56918dd852b6da8f1dbeeab5e60eb1faed01b7f")
GH_BINARY = (41_722_016, "2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba")
GH_PRIVATE_MARKER = (
    "FLITZ_PYTHON_COVERAGE_PRIVATE_GH admitted=byte-identical prior_provider_image=20261220.41.1 "
    f"sha256={GH_BINARY[1]} extent={GH_BINARY[0]} tar_roles=260 static_elf=YES installed=NO\n"
).encode("ascii")
WHEEL_NAME = "coverage-7.18.1-py3-none-any.whl"
ROLE_PINS = {
    WHEEL_NAME: (222806, "486a562b751ef2c6126841d18bfdea0b74ad499ddebf2ed9b0ed229102f85610"),
    "provenance.json": (9602, "41f335e60dedd7393f93475ecd35e1f7e43686d70b5aed2dd1d04fd7c109f07b"),
    "bundle.json": (9553, "f42d4c053a30b70c02c9310eae28fba9b2445cb215746cfbf403e7821e5c9cbd"),
}
REPO_IDS = {"strmt7/FlitzFS": "1449269445", "strmt7/FlitzRAM": "1519938174", "strmt7/FlitzZip": "1269047288"}
STOCK_SHA = {
    "/usr/bin/gh": "2b97bfda7384af0f6015b4dbe90e5179e85d875e0f074d83b29a38c62ac11bba",
    "/usr/bin/python3.14": "be9a2a5eada8c89c1c399fdfb8397179e877c20d8db0739c802f726d4d0e69fd",
    "/usr/bin/git": "8fb7c4c2a0e5ec847626098c2a375ff01d6a9e5f81352e3ae56f30b41ec850cd",
}
PASS = b"FLITZ_PYTHON_COVERAGE_QUALIFICATION PASS attestation=YES wheel=7.18.1 pure=8/8 neutral=3files provider=NO\n"
ROLE_ENV = (
    "GITHUB_ACTIONS",
    "RUNNER_ENVIRONMENT",
    "GITHUB_EVENT_NAME",
    "GITHUB_REF",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_SHA",
    "GITHUB_WORKFLOW_SHA",
    "GITHUB_EVENT_PATH",
    "GITHUB_WORKSPACE",
    "ImageOS",
    "ImageVersion",
)


class Hold(RuntimeError):
    pass


def need(ok: bool, label: str) -> None:
    if not ok:
        raise Hold(label)


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def mark(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def read_held(path: Path, limit: int, exact=None, single=True):
    before = path.lstat()
    m = mark(before)
    need(
        stat.S_ISREG(before.st_mode) and (not single or before.st_nlink == 1) and 0 <= before.st_size <= limit,
        "file-shape",
    )
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        need(mark(os.fstat(fd)) == m, "file-open")

        def one():
            left = before.st_size
            parts = []
            while left:
                part = os.read(fd, min(left, 65536))
                need(bool(part), "file-short")
                parts.append(part)
                left -= len(part)
            need(os.read(fd, 1) == b"", "file-eof")
            return b"".join(parts)

        raw = one()
        os.lseek(fd, 0, os.SEEK_SET)
        need(one() == raw and mark(os.fstat(fd)) == m == mark(path.lstat()), "file-close")
        need(exact is None or (len(raw), sha(raw)) == exact, "file-pin")
        return raw, m
    finally:
        os.close(fd)


def stock(image):
    need(image in (IMAGE_STOCK, IMAGE_PRIVATE), "image")
    result = []
    for value, digest in STOCK_SHA.items():
        if image == IMAGE_PRIVATE and value == "/usr/bin/gh":
            # Never open or invoke the old provider gh2.107. The byte-identical
            # 2.108 private role is bound after the exact qualifier closes.
            continue
        path = Path(value)
        need(path.resolve(strict=True) == path, "stock-alias")
        for part in (path, *path.parents):
            st = part.lstat()
            need(
                st.st_uid == 0
                and not stat.S_ISLNK(st.st_mode)
                and not st.st_mode & 0o022
                and not os.access(part, os.W_OK),
                "stock-owner",
            )
        raw, m = read_held(path, 64 * 1024 * 1024, single=False)
        actual = sha(raw)
        # The older image has separately observed direct Python3.14.4/Git2.56.1
        # roles, not an asserted copy of .41.1 stock. The exact qualifier checks
        # their versions and the same marks/digests before and after each job.
        need(image == IMAGE_PRIVATE or actual == digest, "stock-pin")
        result.append((value, m, actual))
    return tuple(result)


def strict_json(raw: bytes):
    def pairs(xs):
        result = {}
        for key, value in xs:
            need(key not in result, "duplicate-json")
            result[key] = value
        return result

    return json.loads(
        raw, object_pairs_hook=pairs, parse_constant=lambda _x: (_ for _ in ()).throw(Hold("json-constant"))
    )


def event(workspace: Path):
    identity = tuple((name, os.environ.get(name, "")) for name in ROLE_ENV)
    data = dict(identity)
    repo = data["GITHUB_REPOSITORY"]
    head = data["GITHUB_SHA"]
    need(
        data["GITHUB_ACTIONS"] == "true"
        and data["RUNNER_ENVIRONMENT"] == "github-hosted"
        and data["GITHUB_EVENT_NAME"] == "push"
        and data["GITHUB_REF"] == "refs/heads/main"
        and repo in REPO_IDS
        and data["GITHUB_REPOSITORY_ID"] == REPO_IDS[repo]
        and data["ImageOS"] == "ubuntu26"
        and data["ImageVersion"] in (IMAGE_STOCK, IMAGE_PRIVATE)
        and sys.version_info[:3] == (3, 14, 4)
        and sys.executable == "/usr/bin/python3.14"
        and re.fullmatch(r"[0-9a-f]{40}", head) is not None
        and data["GITHUB_WORKFLOW_SHA"] == head
        and re.fullmatch(r"[1-9][0-9]{0,20}", data["GITHUB_RUN_ID"]) is not None
        and data["GITHUB_RUN_ATTEMPT"] == "1"
        and Path(data["GITHUB_WORKSPACE"]).resolve(strict=True) == workspace
        and "GH_TOKEN" not in os.environ
        and "GITHUB_TOKEN" not in os.environ,
        "event",
    )
    event_path = Path(data["GITHUB_EVENT_PATH"])
    raw, em = read_held(event_path, 1024 * 1024)
    e = strict_json(raw)
    need(
        e.get("after") == head
        and e.get("ref") == "refs/heads/main"
        and e.get("forced") is False
        and e["repository"]["private"] is False
        and e["repository"]["full_name"] == repo
        and type(e["repository"]["id"]) is int
        and str(e["repository"]["id"]) == REPO_IDS[repo],
        "public-event",
    )
    return identity, (str(event_path), len(raw), sha(raw), em)


def owned_dir(path: Path):
    m = path.lstat()
    need(
        path.resolve(strict=True) == path
        and stat.S_ISDIR(m.st_mode)
        and m.st_uid == os.getuid()
        and not m.st_mode & 0o022,
        "owned-directory",
    )


def environment(work: Path, identity=()):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(work),
        "GH_CONFIG_DIR": str(work / "gh-config"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GH_PROMPT_DISABLED": "1",
        "GH_NO_UPDATE_NOTIFIER": "1",
    }
    env.update(dict(identity))
    return env


def run_known(label: str, argv: list[str], work: Path, env, timeout: int):
    out = work / (label + ".stdout")
    err = work / (label + ".stderr")

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (180, 180))
        resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024))

    with out.open("x+b") as stdout, err.open("x+b") as stderr:
        owners = [mark(os.fstat(f.fileno()))[:6] for f in (stdout, stderr)]
        proc = subprocess.Popen(
            argv,
            cwd=work,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
            close_fds=True,
            preexec_fn=limits,
        )
        try:
            natural = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
            raise Hold(label + "-timeout") from None
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise Hold(label + "-group-open")
        need(natural == 0, label + "-terminal")
        data = []
        for file, stream, owner in zip((out, err), (stdout, stderr), owners, strict=True):
            m = mark(os.fstat(stream.fileno()))
            need(m[:6] == owner and m == mark(file.lstat()) and 0 <= m[6] <= 1024 * 1024, label + "-capture")
            stream.seek(0)
            raw = stream.read(m[6] + 1)
            stream.seek(0)
            need(
                len(raw) == m[6]
                and stream.read(m[6] + 1) == raw
                and mark(os.fstat(stream.fileno())) == m == mark(file.lstat()),
                label + "-close",
            )
            data.append((raw, m))
    return data[0], data[1]


def checkout(workspace: Path, work: Path, label: str, head: str):
    env = environment(work)
    out, err = run_known(
        label + "-head", ["/usr/bin/git", "-C", str(workspace), "rev-parse", "--verify", "HEAD"], work, env, 15
    )
    need(out[0] == (head + "\n").encode("ascii") and not err[0], "checkout-head")
    out, err = run_known(
        label + "-status",
        ["/usr/bin/git", "-C", str(workspace), "status", "--porcelain", "--untracked-files=no"],
        work,
        env,
        15,
    )
    need(not out[0] and not err[0], "checkout-status")


def exclusive(path, raw):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "neutral-write")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read_held(path, len(raw), (len(raw), sha(raw)))[0] == raw, "neutral-readback")


def neutral17(workspace, work, source_raw):
    path = workspace / "tools" / "ci" / "test_flitz_gh_private_deb.py"
    test_raw, test_mark = read_held(path, NEUTRAL17[0], NEUTRAL17)
    staged = work / "neutral17-source"
    staged.mkdir(mode=0o700)
    roles = (
        ("flitz_python_coverage_qualify.py", source_raw, QUALIFIER),
        ("test_flitz_gh_private_deb.py", test_raw, NEUTRAL17),
    )
    for name, raw, expected in roles:
        need((len(raw), sha(raw)) == expected, "neutral-source")
        exclusive(staged / name, raw)
    marks = tuple((name, read_held(staged / name, expected[0], expected)[1]) for name, _, expected in roles)
    code = (
        "import sys,unittest;sys.path.insert(0,sys.argv[1]);"
        "s=unittest.defaultTestLoader.loadTestsFromName('test_flitz_gh_private_deb');"
        "r=unittest.TextTestRunner(verbosity=0).run(s);"
        "raise SystemExit(0 if r.wasSuccessful() and r.testsRun==17 else 1)"
    )
    out, err = run_known(
        "private-gh-neutral17",
        ["/usr/bin/python3.14", "-I", "-S", "-B", "-c", code, str(staged)],
        work,
        environment(work),
        45,
    )
    need(
        not out[0] and re.fullmatch(rb"-{70}\nRan 17 tests in [0-9]+\.[0-9]{3}s\n\nOK\n", err[0]) is not None,
        "neutral17-wire",
    )
    need(
        tuple((name, read_held(staged / name, expected[0], expected)[1]) for name, _, expected in roles) == marks
        and sorted(x.name for x in staged.iterdir()) == sorted(name for name, _, _ in roles)
        and read_held(path, NEUTRAL17[0], NEUTRAL17)[1] == test_mark,
        "neutral17-source-rejoin",
    )
    return test_mark, (out, err)


def qualified_roles(qualification, image):
    result = []
    for name, expected in sorted(ROLE_PINS.items()):
        _, m = read_held(qualification / name, expected[0], expected)
        result.append((name, expected, m))
    owned_dir(qualification / "actor")
    neutral_roles = {
        "actor/test_flitz_python_coverage_neutral.py": TOOL_NEUTRAL_SOURCE,
        "neutral.stdout": (len(TOOL_NEUTRAL_MARKER), sha(TOOL_NEUTRAL_MARKER)),
        "neutral.stderr": (0, sha(b"")),
    }
    for name, expected in sorted(neutral_roles.items()):
        _, m = read_held(qualification / name, expected[0], expected)
        result.append((name, expected, m))
    if image == IMAGE_PRIVATE:
        directory = qualification / "gh-private-2.108.0"
        owned_dir(directory)
        need(
            sorted(x.name for x in directory.iterdir())
            == ["gh", "gh_2.108.0_linux_amd64.deb.inert", "private-gh-receipt.json"],
            "private-gh-roster",
        )
        for name, expected in (("gh", GH_BINARY), ("gh_2.108.0_linux_amd64.deb.inert", GH_DEB)):
            path = directory / name
            _, m = read_held(path, expected[0], expected)
            need(m[4] == os.getuid() and stat.S_IMODE(m[2]) == (0o500 if name == "gh" else 0o400), "private-gh-mode")
            result.append(("gh-private-2.108.0/" + name, expected, m))
        name = "private-gh-receipt.json"
        receipt, m = read_held(directory / name, 1024 * 1024)
        proof = strict_json(receipt)
        need(
            type(proof) is dict
            and set(proof) == {"scope", "deb", "binary", "elf", "tarRows"}
            and proof["scope"] == "private exact prior provider-image stock bytes; no install or old GH invocation"
            and proof["deb"] == list(GH_DEB)
            and proof["binary"] == list(GH_BINARY)
            and proof["elf"] == [2, 62, 6, 3]
            and type(proof["tarRows"]) is list
            and len(proof["tarRows"]) == 260
            and all(isinstance(row, list) and len(row) == 4 for row in proof["tarRows"])
            and sum(row[0] == "usr/bin/gh" and row[1] is False and row[2] == GH_BINARY[0] for row in proof["tarRows"])
            == 1,
            "private-gh-proof",
        )
        need(m[4] == os.getuid() and stat.S_IMODE(m[2]) == 0o400, "private-gh-receipt-mode")
        result.append(("gh-private-2.108.0/" + name, (len(receipt), sha(receipt)), m))
    else:
        need(not (qualification / "gh-private-2.108.0").exists(), "unexpected-private-gh")
    return tuple(result)


@dataclass(frozen=True)
class QualifiedWheel:
    workspace: Path
    work: Path
    qualification: Path
    event_identity: tuple
    event_file: tuple
    source_mark: tuple
    neutral_source_mark: tuple
    tool_neutral_source_mark: tuple
    stock_roles: tuple
    role_marks: tuple
    capture_marks: tuple
    owner_pid: int


_ACTIVE: QualifiedWheel | None = None
_SEQUENCE = 0


def qualify_for_project(workspace: Path, work: Path) -> QualifiedWheel:
    """Qualify once in a new private subdirectory of this job's RUNNER_TEMP."""
    global _ACTIVE
    need(_ACTIVE is None, "one-qualification")
    workspace = workspace.resolve(strict=True)
    owned_dir(work)
    runner = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    need(work.is_relative_to(runner) and work != runner and not tuple(work.iterdir()), "fresh-project-work")
    identity, event_file = event(workspace)
    head = dict(identity)["GITHUB_SHA"]
    source = workspace / "tools" / "ci" / "flitz_python_coverage_qualify.py"
    source_raw, source_mark = read_held(source, QUALIFIER[0], QUALIFIER)
    tool_source = workspace / "tools" / "ci" / "test_flitz_python_coverage_neutral.py"
    _, tool_neutral_source_mark = read_held(tool_source, TOOL_NEUTRAL_SOURCE[0], TOOL_NEUTRAL_SOURCE)
    image = dict(identity)["ImageVersion"]
    stock_roles = stock(image)
    checkout(workspace, work, "qualification-before", head)
    neutral_source_mark, neutral_captures = neutral17(workspace, work, source_raw)
    need(
        stock(image) == stock_roles
        and event(workspace) == (identity, event_file)
        and read_held(source, QUALIFIER[0], QUALIFIER)[1] == source_mark,
        "neutral17-postjoin",
    )
    temp = work / "qualifier-temp"
    temp.mkdir(mode=0o700)
    env = environment(work, identity)
    env["RUNNER_TEMP"] = str(temp)
    out, err = run_known("qualification", ["/usr/bin/python3.14", "-I", "-S", "-B", str(source)], work, env, 720)
    digests = {name: digest for name, _, digest in stock_roles}
    scope = "provider-image-plus-private-byte-identical-gh" if image == IMAGE_PRIVATE else "provider-image"
    stock_wire = (
        f"FLITZ_PYTHON_COVERAGE_STOCK_IMAGE scoped={scope} gh_sha256="
        + GH_BINARY[1]
        + " python_sha256="
        + digests["/usr/bin/python3.14"]
        + " git_sha256="
        + digests["/usr/bin/git"]
        + "\n"
    ).encode("ascii")
    prefix = GH_PRIVATE_MARKER if image == IMAGE_PRIVATE else b""
    need(out[0] == prefix + stock_wire + PASS and not err[0], "qualification-wire")
    children = tuple(temp.iterdir())
    need(len(children) == 1 and children[0].name.startswith("flitz-python-qualification-"), "qualification-roster")
    qualification = children[0]
    owned_dir(qualification)
    role_marks = qualified_roles(qualification, image)
    test = workspace / "tools" / "ci" / "test_flitz_gh_private_deb.py"
    need(
        stock(image) == stock_roles
        and event(workspace) == (identity, event_file)
        and read_held(source, QUALIFIER[0], QUALIFIER)[1] == source_mark
        and read_held(test, NEUTRAL17[0], NEUTRAL17)[1] == neutral_source_mark
        and read_held(tool_source, TOOL_NEUTRAL_SOURCE[0], TOOL_NEUTRAL_SOURCE)[1] == tool_neutral_source_mark,
        "qualification-postjoin",
    )
    checkout(workspace, work, "qualification-after", head)
    capture_marks = tuple(
        (name, len(data[0]), sha(data[0]), data[1])
        for name, data in (
            ("qualification.stdout", out),
            ("qualification.stderr", err),
            ("private-gh-neutral17.stdout", neutral_captures[0]),
            ("private-gh-neutral17.stderr", neutral_captures[1]),
        )
    )
    _ACTIVE = QualifiedWheel(
        workspace,
        work,
        qualification,
        identity,
        event_file,
        source_mark,
        neutral_source_mark,
        tool_neutral_source_mark,
        stock_roles,
        role_marks,
        capture_marks,
        os.getpid(),
    )
    return _ACTIVE


def verify_for_project(witness: QualifiedWheel) -> Path:
    """Rejoin the actual same-process witness immediately before/after a cohort."""
    global _SEQUENCE
    need(witness is _ACTIVE and witness.owner_pid == os.getpid(), "same-process-witness")
    owned_dir(witness.work)
    owned_dir(witness.qualification)
    image = dict(witness.event_identity)["ImageVersion"]
    need(
        event(witness.workspace) == (witness.event_identity, witness.event_file)
        and stock(image) == witness.stock_roles,
        "witness-rejoin",
    )
    source = witness.workspace / "tools" / "ci" / "flitz_python_coverage_qualify.py"
    need(read_held(source, QUALIFIER[0], QUALIFIER)[1] == witness.source_mark, "qualifier-rejoin")
    test = witness.workspace / "tools" / "ci" / "test_flitz_gh_private_deb.py"
    need(read_held(test, NEUTRAL17[0], NEUTRAL17)[1] == witness.neutral_source_mark, "neutral17-rejoin")
    tool_source = witness.workspace / "tools" / "ci" / "test_flitz_python_coverage_neutral.py"
    need(
        read_held(tool_source, TOOL_NEUTRAL_SOURCE[0], TOOL_NEUTRAL_SOURCE)[1] == witness.tool_neutral_source_mark,
        "tool-neutral-source-rejoin",
    )
    roles = qualified_roles(witness.qualification, image)
    need(roles == witness.role_marks, "wheel-roles-rejoin")
    for name, n, digest, m in witness.capture_marks:
        need(read_held(witness.work / name, n, (n, digest))[1] == m, "qualification-capture-rejoin")
    _SEQUENCE += 1
    checkout(
        witness.workspace, witness.work, f"cohort-join-{_SEQUENCE:04d}", dict(witness.event_identity)["GITHUB_SHA"]
    )
    return witness.qualification / WHEEL_NAME


def qualified_tool_evidence(witness: QualifiedWheel):
    # This is the exact current job's tool-neutral route only, never current
    # project coverage. The known qualifier child admitted the inner marker;
    # all three inner roles were bound at qualification and are rejoined now.
    verify_for_project(witness)
    data = dict(witness.event_identity)
    need(
        os.environ.get("GITHUB_JOB") == "python_project"
        and os.environ.get("GITHUB_WORKFLOW_REF")
        == data["GITHUB_REPOSITORY"] + "/.github/workflows/flitz-python-project-coverage.yml@refs/heads/main",
        "tool-neutral-project-job",
    )
    roles = {name: (p, m) for name, p, m in witness.role_marks}
    expected = {
        "actor/test_flitz_python_coverage_neutral.py": TOOL_NEUTRAL_SOURCE,
        "neutral.stdout": (len(TOOL_NEUTRAL_MARKER), sha(TOOL_NEUTRAL_MARKER)),
        "neutral.stderr": (0, sha(b"")),
    }
    for name, p in expected.items():
        need(
            name in roles
            and roles[name][0] == p
            and read_held(witness.qualification / name, p[0], p)[1] == roles[name][1],
            "tool-neutral-role-rejoin",
        )
    marker = read_held(witness.qualification / "neutral.stdout", len(TOOL_NEUTRAL_MARKER), expected["neutral.stdout"])[
        0
    ]
    need(marker == TOOL_NEUTRAL_MARKER, "tool-neutral-marker")
    captures = {name: (n, digest, m) for name, n, digest, m in witness.capture_marks}
    n, digest, m = captures["qualification.stdout"]
    outer, observed = read_held(witness.work / "qualification.stdout", n, (n, digest))
    need(observed == m and outer.endswith(PASS), "tool-neutral-outer")
    result = {
        "schema": "flitz-current-tool-neutral-evidence-v1",
        "repo": data["GITHUB_REPOSITORY"],
        "head": data["GITHUB_SHA"],
        "run": int(data["GITHUB_RUN_ID"]),
        "attempt": int(data["GITHUB_RUN_ATTEMPT"]),
        "job": "python_project",
        "marker": marker.decode("ascii"),
        "marker_sha256": sha(marker),
        "files": 3,
        "first_zero": 2,
        "child_zero": 2,
        "combined_zero": 1,
        "branch_exact": True,
        "source_pin": list(TOOL_NEUTRAL_SOURCE),
        "outer_capture": [n, digest],
        "inner_stderr": list(expected["neutral.stderr"]),
        "project": False,
        "profile": False,
        "provider": False,
    }
    wire = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    result["evidence_sha256"] = sha(wire)
    verify_for_project(witness)
    return result
