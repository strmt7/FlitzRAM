"""Original distinct single public owner push gate for two existing configure-only projects."""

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
WORKFLOW = ".github/workflows/flitz-ram-existing-two-configure-pulse.yml"
BEFORE = "0f46825a22bc5cb23a963da631291037e6b15a1be974c8b4a5c20c5274de8697"
BEFORE_TREE = "e9b9b02945aae6369264c3de1a71f438f25e5c136b98eee019978c1b9481c543"
SCHEMA = "flitz-ram-existing-two-configure-pulse/1"
CAP = 4 * 1024 * 1024
ZERO = "0" * 64
PYTHON = Path("/usr/bin/python3.12")
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
GIT = Path("/usr/bin/git")
GIT_VERSION = b"git version 2.56.1\n"
IMAGE_OS = "ubuntu24"
IMAGE_VERSION = "20261129.29.1"
PATHS = {
    ".github/workflows/flitz-ram-existing-two-configure-pulse.yml": "72190ff5b0584c9baabb9bdc0ca0e822bd75999453db8fed304bd43189dff145",
    "tools/ci/ram_existing_two_configure_actor.py": "48bb28c9cdac8730afdb2a7051320f1538b86a2941b4a9bff6a74c5de09cfd2f",
    "tools/ci/ram_existing_two_configure_gate.py": "43bf52ecbf6ece4bb6b37148d00dd3117f8217849d258490083a3bc326a7c6d1",
    "tools/ci/test_ram_existing_two_configure_gate.py": "ccfc2deff757f019a3e0177d0238e3d8fdfaf6adfc0e86cfff778015ba0718bc",
}
SOURCE_PATHS = set(PATHS) | {
    ".gitattributes",
    "LICENSING.md",
    "tools/ci/ram_existing_two_configure_receipt.py",
    "tools/ci/test_ram_existing_two_configure_receipt.py",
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
    "tools/ci/ram_fixed7_configure_actor.py",
    "tools/ci/ram_fixed7_stock_transport.py",
}
# Exact 21 fixed sources. Gate and workflow identities bind the reviewed
# current changes without cyclic self-pins.
FIXED = {
    ".gitattributes": (
        6623, "92cba23b7cc2e66111c9cba2535642c4ab93bf0f06280af1a25d0d9094f138b9",
        "0e414871a6ae2ed5799237ffe5db65bb1da46becdc1027d3f49888f123fc8433",
    ),
    "LICENSING.md": (
        29799, "e26a77bc291ed7092e5301ccca56e8275cb43d744a1b162fddc789977e93ce2e",
        "d5624a4c5da82b06cb145fc4acf47bdfe52be075ce8dda475fecdc429ab2b298",
    ),
    "include/flitz/commerce/store_entitlement_gate.hpp": (
        6173, "161a2888969ef4161ba24d7944cfd01ae95143a56b5c6f26e4d88a43c502f168",
        "83e6056abe9c0ce03fbffa24b51b699a1a5f7e3dc03bb8b36342e1e6c62a8297",
    ),
    "include/flitz/research/aead_envelope_preflight.hpp": (
        4812, "bb3eb44d77753c7634a9b0946626bd9c18959cb09d617600c4397ea85e0b0dc2",
        "9316131aa11f3e614fe8638cf200ad46df416baf692b75d5578c6f8d3395b843",
    ),
    "research/adaptive_page/dedup/CMakeLists.txt": (
        7715, "9275a702e9bb8ff4ec86406d0304d33518c8226a14a182cb3d11c4c333902a91",
        "a22b848739c3f6191357e3df3b718bccf58c3225b0bb054f6ac0f628927dae60",
    ),
    "research/adaptive_page/lane_lag/CMakeLists.txt": (
        6462, "5427c40b35eb162a9ea2da17e94242bfef3e695df41fb2bd4f3b00ee2ebad785",
        "20ad8280cf0f304e82260683d241ffe53481bf6ab40e44e19965b2fd967f7e1a",
    ),
    "research/tile_rank/CMakeLists.txt": (
        3333, "eaa49bb970f1bfaa4fef2dc54bbf91e3756c2f81e73230116e3e003645253e20",
        "9da8346bc4a28d6b2e46dc54343db77d1356d5a298ee6e4764baf002a44fea18",
    ),
    "research/tile_rank/authority/CMakeLists.txt": (
        3661, "1b20b10404577de6abf52e08c88641eca12ce7ee8d93a44aa8045971171eee65",
        "068d1969508d6238a0fc74ba9479e73db75e6720919b8f10f42ff954022e27ef",
    ),
    "tests/aead/CMakeLists.txt": (
        1435, "2c17efac348731949d6d1d443ba38e54fbcb64967b01f29c6485ac3d3ca0109b",
        "f351dec360f7f63d2c88786c0378adffe7727ef17fce6f1feae901a66bca4777",
    ),
    "tests/aead_envelope_preflight_tests.cpp": (
        5910, "0fee1426b015164c46fca73527a92db25d2feed8228870bb505359d447171880",
        "810d1c8a434c3d3d964e4a316bcfe1fd07b0dd1f7dd4a6dfa9cdd0e393114c26",
    ),
    "tests/commerce/CMakeLists.txt": (
        1427, "b26bc8eb36bbf825dd4af6ff816e8f0b4198fd0aa0d0e7c02979439a198d1b65",
        "9e30dda79f7a75a1d7942c32e345be5d762f3395a4a91ba97fa9ee42e1ee1b5a",
    ),
    "tests/store_entitlement_gate_tests.cpp": (
        5624, "5f7015c4b0b10d015026d5ac080461604217d967e0a5b3ec0ae2c475556914bc",
        "945131662c57d2e6274d60563b1a324c3b0f40df93314fd02e7c8afedabe7374",
    ),
    "tools/ci/clang_known_calibration.py": (
        58410, "698f26098ac97ae267196b50def353f3206c2e31b940944d2c25da87c6860373",
        "711bd2cf5132cbcb6f767d2f176d4a1d95332f9bab8678914fc6390da38ed386",
    ),
    "tools/ci/clang_ram_publisher_tools.py": (
        13102, "cd9f328aa9aa9e9b94674342b0982c34ae393a87e524ff5fbfaa904989eb2aca",
        "a1fbaeb0205cc65354c57f49e01e213d484f1da99859b1ce5ecd34601ae3c779",
    ),
    "tools/ci/fixed7_configure_receipt.py": (
        21193, "ba21992435b4ffbac92dfafc1cc0e6700dd8accd1d96f348f61923bc81bb1f64",
        "aa13dd514533f2534b59021cebe4e54806fb3adf4fcf6e6cbd2e1ca287ef63cd",
    ),
    "tools/ci/ram_existing_two_configure_actor.py": (
        28758, "56b7cef2b7bef4a4c03e6763f9516bd59cc1bf34e92fcf66edb9725f914d10a0",
        "6bae5f1107791f86c2482f2933e611911f1075f53ab4c96d162508842e423f4b",
    ),
    "tools/ci/ram_existing_two_configure_receipt.py": (
        19085, "8ae1ca7404a0973e516652354c28f078316788ac8001368651d6229dbca7e6c2",
        "5fd3ad0744c34eb6d0fb4002ac25edf05a8d4d9a51885fb7cf92df5f6de08c56",
    ),
    "tools/ci/ram_fixed7_configure_actor.py": (
        53066, "2bfe1af2f19446ec91df9ed2e63980f745264ce5215f95ed4075894b6f773066",
        "54a03984d0b07613b2bc0e5550c110f8e1371c7d61d378f2964ac7daf0459056",
    ),
    "tools/ci/ram_fixed7_stock_transport.py": (
        14004, "fd4fc8096082855b91f94c98ec94e5cb9cbb9a38f32c98814e414a92b67e1565",
        "68b224348f7a618d9ff93af11adb5068b1de6f59bb96869563901208c162acf9",
    ),
    "tools/ci/test_ram_existing_two_configure_gate.py": (
        13713, "ff22321d56866a6dfcb355e3e1cb15916871d2cd8308bcf630b2f136eac097d5",
        "3c59bb74c9bd0e8f88b59bcdf81ac1ec9c1140770473370a9524027152b2bad9",
    ),
    "tools/ci/test_ram_existing_two_configure_receipt.py": (
        17376, "e8c3ea902da670268368fd336c113dba091fcc89a69bc7865286ba5395b1d02a",
        "5fff45c12a5ee9d0420e8013fc1da2f9b14f63db177b3d7c7bb2cdcb31fd6d60",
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
        "flitz-ram-existing-two-configure-event-authority/1",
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
        "GITHUB_ACTOR": "strmt7", "GITHUB_TRIGGERING_ACTOR": "strmt7", "GITHUB_JOB": "qualify-existing-two-configure",
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": head, "EXPECTED_HEAD": head, "REPOSITORY_PRIVATE": "false",
        "ImageOS": IMAGE_OS, "ImageVersion": IMAGE_VERSION,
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
    total = 0
    for path in sorted(SOURCE_PATHS):
        raw = bodies[path]
        need(type(raw) is bytes and 0 < len(raw) <= 512 * 1024
             and b"\0" not in raw and b"\r" not in raw, "source-extent")
        total += len(raw)
        need(total <= 1024 * 1024, "source-extent")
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


def held_read(path, cap, single=True, repeat=False):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and (not single or info.st_nlink == 1) and 0 <= info.st_size <= cap, "file-custody")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
        raw = stream.read(info.st_size + 1)
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
        if repeat:
            stream.seek(0)
            need(stream.read(info.st_size + 1) == raw and stamp(os.fstat(stream.fileno())) == stamp(info),
                 "file-custody")
    need(len(raw) == info.st_size and stamp(path.lstat()) == stamp(info), "file-custody")
    return raw, stamp(info)


def stock_protection(path):
    need(path in (PYTHON, GIT) and path.resolve(strict=True) == path, "stock-protected")
    parents = []
    for parent in path.parents:
        row = parent.lstat()
        need(stat.S_ISDIR(row.st_mode) and row.st_uid == row.st_gid == 0
             and not row.st_mode & 0o022 and not os.access(parent, os.W_OK), "stock-protected")
        parents.append((row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid))
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
         and not info.st_mode & 0o022 and bool(info.st_mode & 0o111)
         and not os.access(path, os.W_OK), "stock-protected")
    return stamp(info), tuple(parents)


def stock(path, expected=None):
    before = stock_protection(path)
    raw, mark = held_read(path, 32 * 1024 * 1024, False, repeat=True)
    digest = hashlib.sha256(raw).hexdigest()
    need(len(raw) > 0 and mark == before[0] and stock_protection(path) == before
         and (expected is None or digest == expected), "stock-pin")
    return {"bytes": len(raw), "sha256": digest, "stamp": mark, "parents": before[1]}


def stock_current(path, pin):
    need(stock_protection(path) == (pin["stamp"], pin["parents"]), "stock-repeat")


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
    with os.scandir(Path("/proc/self/task")) as tasks:
        first = next(tasks, None)
        need(first is not None and first.name == str(os.getpid()) and next(tasks, None) is None,
             "git-single-thread")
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
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise Hold("git-unknown-retirement") from None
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
    print(f"FLITZ_RAM_EXISTING_TWO_STOCK_GIT bytes={git['bytes']} sha256={git['sha256']} "
          f"image_os={IMAGE_OS} image_version={IMAGE_VERSION} "
          "prior_binary_comparison=UNPINNED observed_pre_child=YES", flush=True)
    work = Path(tempfile.mkdtemp(prefix="flitz-ram-existing-two-configure-pulse-", dir=temporary))
    home = work / "home"
    home.mkdir(mode=0o700)
    receipts = []

    def one(label, args):
        stock_current(PYTHON, py)
        stock_current(GIT, git)
        value, row = git_read(args, workspace, home, work, label)
        stock_current(PYTHON, py)
        stock_current(GIT, git)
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
    need(len(FIXED) == 21 and len(receipts) == 31 and held_read(event, CAP) == (event_raw, event_mark)
         and stock(PYTHON, PYTHON_SHA) == py and stock(GIT) == git, "repeat-stock")
    for path in SOURCE_PATHS:
        need(held_read(workspace / path, 512 * 1024) == (bodies[path], marks[path]), "repeat-source")
    receipt = {"schema": SCHEMA, "run": run, "attempt": "1", "head": head, "before": BEFORE, "tree": tree,
               "before_tree": BEFORE_TREE, "event_raw": hashlib.sha256(event_raw).hexdigest(),
               "event_authority": event_authority, "diff": hashlib.sha256(changed_raw).hexdigest(),
               "source": source}
    write_output(Path(os.environ["GITHUB_OUTPUT"]), temporary, receipt)
    print("FLITZ_RAM_EXISTING_TWO_CONFIGURE_PUBLIC_PULSE_ADMITTED paths=4 source_rows=23 stock_git_reads=31 "
          "git_version=2.56.1 git_body_repeat=YES prior_binary_comparison=UNPINNED "
          "public=YES attempt=1 publisher=NO compiler=NO", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Hold as error:
        print("FLITZ_RAM_EXISTING_TWO_CONFIGURE_PUBLIC_PULSE_HOLD predicate=" + error.args[0], flush=True)
        raise SystemExit(78) from None
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, RecursionError):
        print("FLITZ_RAM_EXISTING_TWO_CONFIGURE_PUBLIC_PULSE_HOLD predicate=fixed-runtime", flush=True)
        raise SystemExit(78) from None
