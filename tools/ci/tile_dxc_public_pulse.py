"""Original single public push gate for stock DXC compile/listing only."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "strmt7/FlitzRAM"
WORKFLOW = ".github/workflows/flitz-d3d12-tile-dxc-compile-listing-pulse.yml"
BEFORE = "d98b89f054a2423e0c729f85b06b46526ff6fc3fae8d6040c27c4b91ffb05935"
BEFORE_TREE = "bfc116d33a9ba45cc7e2f08a4c9641e50c325aef80c243fd6cbee5f4b9c862ef"
SCHEMA = "flitz-ram-tile-dxc-pulse/2"
CAP = 4 * 1024 * 1024
ZERO = "0" * 64
PYTHON = Path("/usr/bin/python3.12")
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
GIT = Path("/usr/bin/git")
GIT_VERSION = b"git version 2.56.1\n"
PATHS = {
    ".github/workflows/flitz-d3d12-tile-dxc-compile-listing-pulse.yml":
        "033276d018034299be1c7e7cd94b6d090b12ef77f58b5ca9d38c2a32d948e2a7",
    ".github/workflows/flitz-d3d12-tile-dxc-compile-listing.yml":
        "a23430249ba64f1dfbffb2e620d96dd940336fb1b719a8d9aa1da1502fc0bd59",
    "tools/ci/test_tile_dxc_public_pulse.py":
        "7c6ff7d146338aad58c373ecfd6f9347c1234dc6ce0b044fae138727b8eb3f57",
    "tools/ci/tile_dxc_public_pulse.py":
        "3cda016a87767d52670f080c7f47fad25ebfe468ff6d33f2735af0c023571398",
    "tools/native_qualification/run_tile_rank_dxc_compile_listing.ps1":
        "a1d9da95900d0a6047e2acd4c1d4399d88ef6423a4c76f52afd3a1a1554ee4ec",
}
SOURCE_PATHS = set(PATHS) | {".gitattributes", "LICENSING.md"}
# Four fixed source bodies are pinned once exact current candidate source is frozen.
FIXED = {
    ".gitattributes": (
        3929, "0a4361fd5d048c226bb88515b65296a38e9f09823f0ce9d4eda350249502c939",
        "45dbc0e058aa9c0741e0caa12e14b7d3e1942375c532015e926249cf90efa9a2",
    ),
    ".github/workflows/flitz-d3d12-tile-dxc-compile-listing.yml": (
        6853, "54ff83034fcc6f2f22067f4ca2b3a623995146e462f6edea2f8fc176133c5b93",
        "23ce824d9e0d25960b5f7dd867cfe66bb3fc8c89e77b0a4cea3744ea701181bc",
    ),
    "LICENSING.md": (
        21195, "c2572edef33010e235eea9741da7e67a022adeb3548cde7de2388e36e26d1a22",
        "9f3d3f06e19b9d2cc9956ce849a0697038c59f47a6bf019c583e22c592712089",
    ),
    "tools/native_qualification/run_tile_rank_dxc_compile_listing.ps1": (
        133075, "44090b99bbab9ee52783900c2e5d87a7201f0e634cc137c7f3db509974f550cb",
        "c7022680fec2456523f4fb4d3a4f6d3a0fbefde83faef6d70eae4109f0fe5982",
    ),
}


class Hold(ValueError):
    """Fixed typed admission refusal."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def oid(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def native(kind, raw):
    need(kind in (b"blob", b"commit", b"tree") and type(raw) is bytes and len(raw) <= CAP, "native-object")
    return hashlib.sha256(kind + b" " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def strict_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "event-extent")

    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, "event-duplicate")
            value[key] = item
        return value

    def finite(text):
        value = float(text)
        need(math.isfinite(value), "event-number")
        return value

    def invalid(_value):
        raise Hold("event-number")

    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                           parse_float=finite, parse_constant=invalid)
    except Hold:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise Hold("event-json") from None
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        need(depth <= 32 and count + len(pending) <= 200000, "event-tree")
        if type(item) is dict:
            need(all(len(key) <= 1024 for key in item), "event-tree")
            need(len(item) <= 200000 - count - len(pending), "event-tree")
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            need(len(item) <= 200000 - count - len(pending), "event-tree")
            pending.extend((child, depth + 1) for child in item)
    return value


def event_claim(raw, head, before):
    value = strict_json(raw)
    need(type(value) is dict and oid(head) and oid(before)
         and head not in (before, ZERO) and before != ZERO, "event-shape")
    repo = value.get("repository")
    need(type(repo) is dict and repo.get("full_name") == REPO and repo.get("visibility") == "public"
         and repo.get("private") is False and type(repo.get("owner")) is dict
         and repo["owner"].get("login") == "strmt7", "event-repository")
    need(value.get("ref") == "refs/heads/main" and value.get("before") == before
         and value.get("after") == head, "event-transition")
    need(all(value.get(key) is False for key in ("created", "deleted", "forced")), "event-flags")
    commits, last = value.get("commits"), value.get("head_commit")
    need(type(commits) is list and len(commits) == 1 and type(commits[0]) is dict
         and type(last) is dict, "event-singleton")
    need(all(row.get("id") == head and row.get("distinct") is True for row in (commits[0], last)), "event-identity")
    # Independently validated local fields only; unrelated event members and
    # JSON serialization are out of scope. Raw local evidence is retained separately.
    fields = (
        "flitz-ram-tile-dxc-event-authority/2",
        "repository=" + repo["full_name"],
        "visibility=" + repo["visibility"],
        "private=" + str(repo["private"]).lower(),
        "owner=" + repo["owner"]["login"],
        "ref=" + value["ref"],
        "before=" + value["before"],
        "after=" + value["after"],
        "created=" + str(value["created"]).lower(),
        "deleted=" + str(value["deleted"]).lower(),
        "forced=" + str(value["forced"]).lower(),
        "commit_count=" + str(len(commits)),
        "commit_id=" + commits[0]["id"],
        "commit_distinct=" + str(commits[0]["distinct"]).lower(),
        "head_commit_id=" + last["id"],
        "head_commit_distinct=" + str(last["distinct"]).lower(),
    )
    body = ("\n".join(fields) + "\n").encode("ascii")
    need(0 < len(body) <= 1024, "event-authority-extent")
    return {"head": head, "before": before, "authority": hashlib.sha256(body).hexdigest()}


def context(environment):
    head = environment.get("GITHUB_SHA")
    need(oid(head) and head not in (BEFORE, ZERO), "context-head")
    expected = {
        "GITHUB_EVENT_NAME": "push", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": "strmt7", "GITHUB_TRIGGERING_ACTOR": "strmt7", "GITHUB_JOB": "admit-tile-dxc-push",
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": head, "EXPECTED_HEAD": head, "REPOSITORY_PRIVATE": "false",
    }
    need(all(environment.get(key) == value for key, value in expected.items()), "context-fixed")
    need("GH_TOKEN" not in environment and "GITHUB_TOKEN" not in environment, "context-token")
    run = environment.get("GITHUB_RUN_ID")
    need(type(run) is str and re.fullmatch(r"[1-9][0-9]{0,19}", run) is not None, "context-run")
    return head, run


def commit_fields(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "commit-extent")
    header, separator, _message = raw.partition(b"\n\n")
    rows = header.split(b"\n")
    need(separator == b"\n\n" and len(rows) >= 2 and len(rows) <= 1024
         and re.fullmatch(rb"tree [a-f0-9]{64}", rows[0]) is not None
         and sum(row.startswith(b"tree ") for row in rows) == 1, "commit-header")
    parents = []
    for row in rows[1:]:
        if not row.startswith(b"parent "):
            break
        need(re.fullmatch(rb"parent [a-f0-9]{64}", row) is not None, "commit-parent")
        parents.append(row[7:].decode("ascii"))
    need([row for row in rows[1:] if row.startswith(b"parent ")]
         == [b"parent " + p.encode("ascii") for p in parents], "commit-parent")
    return rows[0][5:].decode("ascii"), parents


def tree_fields(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "tree-extent")
    position = 0
    names = set()
    order = []
    while position < len(raw):
        space = raw.find(b" ", position, min(len(raw), position + 8))
        nul = raw.find(b"\0", position, min(len(raw), position + 1024))
        need(position < space < nul and nul + 33 <= len(raw), "tree-row")
        mode, name, identifier = raw[position:space], raw[space + 1:nul], raw[nul + 1:nul + 33]
        need(mode in (b"40000", b"100644", b"100755") and name not in (b"", b".", b"..")
             and b"/" not in name and name not in names and identifier != bytes(32), "tree-row")
        names.add(name)
        order.append(name + (b"/" if mode == b"40000" else b""))
        position = nul + 33
        need(len(order) <= 16384, "tree-count")
    need(position == len(raw) and order == sorted(order), "tree-order")
    return len(order)


def join_commits(current, previous, current_tree, previous_tree, head, before, expected_old_tree):
    need(oid(head) and oid(before) and oid(expected_old_tree) and head not in (before, ZERO)
         and before != ZERO and native(b"commit", current) == head
         and native(b"commit", previous) == before, "commit-native")
    tree, parents = commit_fields(current)
    old_tree, _old_parents = commit_fields(previous)
    need(parents == [before] and old_tree == expected_old_tree and tree not in (old_tree, ZERO), "commit-link")
    tree_fields(current_tree)
    tree_fields(previous_tree)
    need(native(b"tree", current_tree) == tree and native(b"tree", previous_tree) == old_tree, "tree-native")
    return tree


def diff_rows(raw, expected=PATHS):
    need(type(raw) is bytes and 0 < len(raw) <= 16384 and raw.endswith(b"\0"), "diff-extent")
    items = raw[:-1].split(b"\0")
    need(len(items) == 2 * len(expected), "diff-count")
    result = {}
    for meta, path_raw in zip(items[::2], items[1::2]):
        match = re.fullmatch(rb":(000000|100644) (100644) ([a-f0-9]{64}) ([a-f0-9]{64}) ([AM])", meta)
        need(match is not None, "diff-row")
        try:
            path = path_raw.decode("ascii", "strict")
        except UnicodeError:
            raise Hold("diff-path") from None
        need(path in expected and path not in result, "diff-path")
        old_mode, _new_mode, old, new, status = (item.decode("ascii") for item in match.groups())
        need(old == expected[path] and new not in (old, ZERO)
             and ((old == ZERO and status == "A" and old_mode == "000000")
                  or (old != ZERO and status == "M" and old_mode == "100644")), "diff-identity")
        result[path] = (old, new, status)
    need(set(result) == set(expected), "diff-roster")
    return result


def source_native_for(path, changed, fixed):
    if path in PATHS:
        return changed[path][1]
    need(path in SOURCE_PATHS and path in fixed, "source-unchanged-pin")
    return fixed[path][2]


def source_receipt(bodies, changed, fixed=FIXED):
    need(set(bodies) == SOURCE_PATHS and set(changed) == set(PATHS), "source-roster")
    rows = []
    for path in sorted(SOURCE_PATHS):
        raw = bodies[path]
        need(type(raw) is bytes and 0 < len(raw) <= 512 * 1024
             and b"\0" not in raw and b"\r" not in raw, "source-extent")
        digest = hashlib.sha256(raw).hexdigest()
        identifier = native(b"blob", raw)
        need(identifier == source_native_for(path, changed, fixed), "source-native")
        if path in fixed:
            need((len(raw), digest, identifier) == fixed[path], "source-pin")
        rows.append(f"{path}\t100644\t{len(raw)}\t{digest}\t{identifier}\n")
    return hashlib.sha256("".join(rows).encode("ascii")).hexdigest()


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def root_path(path):
    item = Path(path)
    need(item.is_absolute() and item != Path("/") and item.resolve(strict=True) == item
         and item.is_dir() and not item.is_symlink(), "root-path")
    return item


def held_read(path, cap, single=True):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and (not single or info.st_nlink == 1) and 0 <= info.st_size <= cap, "file-custody")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
        raw = stream.read(info.st_size + 1)
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
    need(len(raw) == info.st_size and stamp(path.lstat()) == stamp(info), "file-custody")
    return raw, stamp(info)


def stock(path, expected=None):
    info = path.lstat()
    need(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022 and bool(info.st_mode & 0o111)
         and not os.access(path, os.W_OK), "stock-protected")
    raw, mark = held_read(path, 32 * 1024 * 1024, False)
    digest = hashlib.sha256(raw).hexdigest()
    need(mark == stamp(info) and (expected is None or digest == expected), "stock-pin")
    return {"bytes": len(raw), "sha256": digest, "stamp": mark}


def retired(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (CAP, CAP))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))


def git_read(args, workspace, home, work, label):
    argv = [str(GIT), "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "credential.helper=", "--no-replace-objects", "--no-optional-locks", *args]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(work), "LC_ALL": "C", "LANG": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    out, err = work / (label + ".stdout"), work / (label + ".stderr")
    rc = None
    normal = True
    with out.open("xb") as stdout, err.open("xb") as stderr:
        proc = subprocess.Popen(argv, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True,
                                preexec_fn=child_limits)
        try:
            rc = proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            normal = False
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            rc = proc.wait(timeout=10)
        need(type(rc) is int and retired(proc.pid), "git-retirement")
    need(normal and rc == 0, "git-terminal")
    raw, _mark = held_read(out, CAP)
    errors, _errmark = held_read(err, CAP)
    need(not errors, "git-stream")
    return raw, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "rc": 0, "retired": True}


def write_output(path, temporary, receipt):
    need(path.is_absolute() and path.is_relative_to(temporary) and path.resolve(strict=True) == path, "output-path")
    fields = ("schema", "run", "attempt", "head", "before", "tree", "before_tree",
              "event_raw", "event_authority", "diff", "source")
    need(set(receipt) == set(fields), "output-fields")
    need(receipt["schema"] == SCHEMA and receipt["attempt"] == "1"
         and re.fullmatch(r"[1-9][0-9]{0,19}", receipt["run"]) is not None
         and all(oid(receipt[key]) for key in fields[3:]), "output-values")
    body = "".join(f"{key}={receipt[key]}\n" for key in fields).encode("ascii")
    need(len(body) < 2048, "output-extent")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid()
         and not before.st_mode & 0o022 and before.st_size == 0, "output-custody")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(stamp(os.fstat(fd)) == stamp(before), "output-custody")
        need(os.write(fd, body) == len(body), "output-write")
        os.fsync(fd)
        current = os.fstat(fd)
        need(current.st_dev == before.st_dev and current.st_ino == before.st_ino
             and current.st_size == len(body) and stamp(path.lstat()) == stamp(current), "output-repeat")
    finally:
        os.close(fd)


def main():
    need(len(sys.argv) == 1 and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and sys.version_info[:3] == (3, 12, 3)
         and Path(sys.executable).resolve(strict=True) == PYTHON, "python-context")
    head, run = context(os.environ)
    workspace = root_path(os.environ["GITHUB_WORKSPACE"])
    temporary = root_path(os.environ["RUNNER_TEMP"])
    need(not workspace.is_relative_to(temporary) and not temporary.is_relative_to(workspace)
         and (workspace / ".git").is_dir() and not (workspace / ".git").is_symlink(), "workspace-context")
    event = Path(os.environ["GITHUB_EVENT_PATH"])
    need(event.is_absolute() and event.is_relative_to(temporary), "event-path")
    event_raw, event_mark = held_read(event, CAP)
    need(event_mark[4] == os.geteuid() and not event_mark[3] & 0o022, "event-custody")
    event_authority = event_claim(event_raw, head, BEFORE)["authority"]
    py, git = stock(PYTHON, PYTHON_SHA), stock(GIT)
    work = Path(tempfile.mkdtemp(prefix="flitz-tile-dxc-pulse-", dir=temporary))
    home = work / "home"
    home.mkdir(mode=0o700)
    receipts = []

    def one(label, args):
        value, row = git_read(args, workspace, home, work, label)
        receipts.append(row)
        return value

    need(one("git-version", ["--version"]) == GIT_VERSION, "git-version")
    need(one("format", ["rev-parse", "--show-object-format=storage"]) == b"sha256\n", "git-format")
    need(one("head", ["rev-parse", "--verify", "HEAD"]) == (head + "\n").encode("ascii"), "git-head")
    current = one("current-commit", ["cat-file", "commit", head])
    previous = one("previous-commit", ["cat-file", "commit", BEFORE])
    tree, _parents = commit_fields(current)
    current_tree = one("current-tree", ["cat-file", "tree", tree])
    previous_tree = one("previous-tree", ["cat-file", "tree", BEFORE_TREE])
    need(join_commits(current, previous, current_tree, previous_tree, head, BEFORE, BEFORE_TREE) == tree, "git-tree")
    changed_raw = one("changed", ["diff-tree", "--no-commit-id", "--raw", "-z", "-r", "--no-renames",
                                  "--no-ext-diff", "--no-textconv", "--no-abbrev", BEFORE, head])
    changed = diff_rows(changed_raw)
    bodies, marks = {}, {}
    for ordinal, path in enumerate(sorted(SOURCE_PATHS)):
        body = one(f"source-{ordinal}", ["cat-file", "blob", source_native_for(path, changed, FIXED)])
        held, mark = held_read(workspace / path, 512 * 1024)
        need(body == held and mark[4] == os.geteuid() and not mark[3] & 0o022, "source-custody")
        bodies[path], marks[path] = body, mark
    source = source_receipt(bodies, changed)
    need(len(FIXED) == 4 and len(receipts) == 15 and held_read(event, CAP) == (event_raw, event_mark)
         and stock(PYTHON, PYTHON_SHA) == py and stock(GIT) == git, "repeat-stock")
    for path in SOURCE_PATHS:
        need(held_read(workspace / path, 512 * 1024) == (bodies[path], marks[path]), "repeat-source")
    receipt = {"schema": SCHEMA, "run": run, "attempt": "1", "head": head, "before": BEFORE, "tree": tree,
               "before_tree": BEFORE_TREE, "event_raw": hashlib.sha256(event_raw).hexdigest(),
               "event_authority": event_authority, "diff": hashlib.sha256(changed_raw).hexdigest(),
               "source": source}
    write_output(Path(os.environ["GITHUB_OUTPUT"]), temporary, receipt)
    print("FLITZ_TILE_DXC_PUBLIC_PULSE_ADMITTED paths=5 source_rows=7 stock_git_reads=15 "
          "public=YES attempt=1 compiler=NO", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Hold as error:
        print("FLITZ_TILE_DXC_PUBLIC_PULSE_HOLD predicate=" + error.args[0], flush=True)
        raise SystemExit(78) from None
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, RecursionError):
        print("FLITZ_TILE_DXC_PUBLIC_PULSE_HOLD predicate=fixed-runtime", flush=True)
        raise SystemExit(78) from None
