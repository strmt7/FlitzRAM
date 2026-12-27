"""Disjoint fixed path metadata only after genuine CMAKE_LOCAL writable HOLD.

No CMake/CTest/GNU body read, tool execution, archive acquisition, installation,
configure, build, target, permission change, PATH search or fallback selection.
Only the separately pinned already-used stock Python identity is hashed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

IMAGE = "20261129.29.1"
PARENT = "8078de190e0e537906c12b01b26413f652048f4c55e6ac21de9324acf7f90121"
PYTHON = Path("/usr/bin/python3.12")
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
PATHS = (
    ("CMAKE_LOCAL", "/usr/local/bin/cmake", False),
    ("CTEST_LOCAL", "/usr/local/bin/ctest", False),
    ("SHARE_LOCAL_331", "/usr/local/share/cmake-3.31", True),
    ("CMAKE_USR", "/usr/bin/cmake", False),
    ("CTEST_USR", "/usr/bin/ctest", False),
    ("SHARE_USR_331", "/usr/share/cmake-3.31", True),
    ("SHARE_USR_328", "/usr/share/cmake-3.28", True),
)

MIB = 1024 * 1024


def need(ok: bool, label: str) -> None:
    if not ok:
        raise RuntimeError(label)


def mark(s: os.stat_result) -> tuple[int, ...]:
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_ctime_ns, s.st_mtime_ns)


def protected(s: os.stat_result, directory: bool) -> bool:
    return ((stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            and s.st_uid == s.st_gid == 0 and not s.st_mode & 0o7022)


class HeldPathError(RuntimeError):
    def __init__(self, facts: dict[str, object]) -> None:
        super().__init__("HELD_PATH")
        self.facts = facts


def verify_held_path(path: Path, role: str, phase: str, census: int, ordinal: int) -> None:
    resolved = path.resolve(strict=True)
    same = resolved == path
    writable = os.access(path, os.W_OK) if same else None
    if same and not writable:
        return
    common = 0
    for left, right in zip(path.parts, resolved.parts):
        if left != right or common == 64:
            break
        common += 1
    # Failure metadata only; no raw path, no new body read and no acceptance.
    raise HeldPathError({"role": role, "phase": phase, "census": census,
                         "ordinal": ordinal, "resolved_equal": same,
                         "writable": writable, "common_components": common,
                         "path_components": min(64, len(path.parts)),
                         "resolved_components": min(64, len(resolved.parts))})


def held_hash(path: Path, cap: int, elf: bool, role: str, phase: str,
              census: int = 0, ordinal: int = 0) -> tuple[int, str, tuple[int, ...]]:
    verify_held_path(path, role, phase, census, ordinal)
    a = path.lstat()
    need(protected(a, False) and a.st_nlink >= 1 and (1 if elf else 0) <= a.st_size <= cap, "HELD_TYPE")
    if elf:
        need(bool(a.st_mode & 0o111), "HELD_EXEC_MODE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        need(mark(os.fstat(fd)) == mark(a), "HELD_MARK")
        def once() -> str:
            os.lseek(fd, 0, os.SEEK_SET)
            h = hashlib.sha256()
            left = a.st_size
            first = True
            while left:
                q = os.read(fd, min(65536, left))
                need(bool(q), "HELD_SHORT")
                if first and elf:
                    need(q[:7] == b"\x7fELF\x02\x01\x01", "HELD_ELF")
                first = False
                h.update(q)
                left -= len(q)
            need(os.read(fd, 1) == b"", "HELD_EOF")
            return h.hexdigest()
        one = once()
        need(once() == one and mark(os.fstat(fd)) == mark(a) == mark(path.lstat()), "HELD_REPEAT")
        return a.st_size, one, mark(a)
    finally:
        os.close(fd)


def alias_class(role: str, target: str) -> str:
    allowed = {
        "CMAKE_USR": ("/usr/local/bin/cmake", "../local/bin/cmake"),
        "CTEST_USR": ("/usr/local/bin/ctest", "../local/bin/ctest"),
    }
    return "LOCAL_LITERAL" if target in allowed.get(role, ()) else "OTHER_LITERAL"


def observe_path(role: str, raw: str, directory: bool) -> dict[str, object]:
    """Only fixed lexical component metadata; never dereference a symlink."""
    path = Path(raw)
    need(path.is_absolute() and str(path) == raw and len(path.parts) <= 8, "ALT_FIXED_PATH")
    chain: list[dict[str, object]] = []
    current = Path("/")
    for ordinal, component in enumerate(path.parts):
        if ordinal:
            current = current / component
        final = ordinal + 1 == len(path.parts)
        try:
            s = current.lstat()
        except FileNotFoundError:
            return {"role": role, "state": "ABSENT_LEAF" if final else "ABSENT_ANCESTOR",
                    "components": chain, "missingOrdinal": ordinal}
        if stat.S_ISLNK(s.st_mode):
            # Read only one literal link text, not its target; do not emit it.
            target_class = alias_class(role, os.readlink(current)) if final else "NOT_READ"
            chain.append({"ordinal": ordinal, "kind": "LINK", "mark": mark(s),
                          "writable": None, "rootUid": s.st_uid == 0, "rootGid": s.st_gid == 0,
                          "mode": format(stat.S_IMODE(s.st_mode), "04o"), "protected": False,
                          "executeMode": False})
            return {"role": role, "state": "LINK_LEAF" if final else "LINK_ANCESTOR",
                    "components": chain, "literalClass": target_class}
        is_dir = stat.S_ISDIR(s.st_mode)
        is_file = stat.S_ISREG(s.st_mode)
        writable = os.access(current, os.W_OK)
        expected_directory = not final or directory
        ordinary = is_dir if expected_directory else is_file
        executable = bool(s.st_mode & 0o111)
        eligible = ordinary and protected(s, expected_directory) and not writable
        if final and not directory:
            eligible = eligible and executable and s.st_nlink >= 1
        chain.append({"ordinal": ordinal, "kind": "DIR" if is_dir else "FILE" if is_file else "SPECIAL",
                      "mark": mark(s), "writable": writable, "rootUid": s.st_uid == 0,
                      "rootGid": s.st_gid == 0, "mode": format(stat.S_IMODE(s.st_mode), "04o"),
                      "protected": eligible, "executeMode": executable})
        if not ordinary:
            return {"role": role, "state": "NONORDINARY_LEAF" if final else "NONORDINARY_ANCESTOR",
                    "components": chain}
    state = "PROTECTED_METADATA_ONLY" if all(x["protected"] for x in chain) else "UNPROTECTED"
    return {"role": role, "state": state, "components": chain}


def main() -> int:
    try:
        e = os.environ
        need(PARENT != "UNADMITTED" and e.get("GITHUB_REPOSITORY") == "strmt7/FlitzRAM"
             and e.get("GITHUB_REF") == "refs/heads/main" and e.get("GITHUB_ACTIONS") == "true"
             and e.get("GITHUB_EVENT_NAME") == "push" and e.get("GITHUB_RUN_ATTEMPT") == "1"
             and e.get("GITHUB_ACTOR") == e.get("GITHUB_TRIGGERING_ACTOR") == "strmt7"
             and e.get("REPOSITORY_PRIVATE") == "false" and e.get("RUNNER_ENVIRONMENT") == "github-hosted"
             and e.get("RUNNER_OS") == "Linux" and e.get("RUNNER_ARCH") == "X64"
             and e.get("ImageOS") == "ubuntu24" and e.get("ImageVersion") == IMAGE
             and e.get("FLITZ_EXPECTED_PARENT") == e.get("FLITZ_EVENT_BEFORE") == PARENT
             and e.get("FLITZ_EXPECTED_HEAD") == e.get("GITHUB_SHA") == e.get("GITHUB_WORKFLOW_SHA")
             and e.get("GITHUB_SHA") != PARENT
             and re.fullmatch(r"[a-f0-9]{64}", e.get("GITHUB_SHA", "")) is not None
             and e.get("GITHUB_WORKFLOW_REF") == "strmt7/FlitzRAM/.github/workflows/flitz-ram-owned-hybrid-cmake-alternative.yml@refs/heads/main"
             and e.get("FLITZ_EVENT_CREATED") == e.get("FLITZ_EVENT_DELETED") == e.get("FLITZ_EVENT_FORCED") == "false"
             and e.get("FLITZ_EVENT_HEAD_COMMIT") == e.get("FLITZ_EVENT_FIRST") == e.get("GITHUB_SHA")
             and e.get("FLITZ_EVENT_SECOND_NULL") == "true"
             and "GH_TOKEN" not in e and "GITHUB_TOKEN" not in e, "EVENT")
        need(sys.version_info[:3] == (3, 12, 3) and Path(sys.executable).resolve(strict=True) == PYTHON
             and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
             "PYTHON_PROFILE")
        python_pin = held_hash(PYTHON, 32 * MIB, True, "PYTHON", "FIRST")
        need(python_pin[1] == PYTHON_SHA, "PYTHON_PIN")
        rows = [observe_path(*x) for x in PATHS]
        need(len(rows) == 7 and len({r["role"] for r in rows}) == 7, "ALT_ROSTER")
        need([observe_path(*x) for x in PATHS] == rows, "ALT_REPEAT")
        need(held_hash(PYTHON, 32 * MIB, True, "PYTHON", "REPEAT") == python_pin, "PYTHON_FINAL_REPEAT")
        states = {r["role"]: r["state"] for r in rows}
        protected_alternative = all(states[k] == "PROTECTED_METADATA_ONLY" for k in
                                    ("CMAKE_USR", "CTEST_USR", "SHARE_USR_331"))
        print(json.dumps({"state": "OBSERVATION_PASS", "image": IMAGE, "stock": rows,
                          "python_sha256": python_pin[1], "repeat": True,
                          "protected_alternative_metadata": protected_alternative,
                          "build_route": "UNQUALIFIED", "cmake_body": False,
                          "ctest_body": False, "share_body": False, "configure": False,
                          "build": False, "ctest": False, "target": False, "install": False},
                         sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, RuntimeError, ValueError) as error:
        candidate = str(error) if isinstance(error, RuntimeError) else ""
        reason = candidate if re.fullmatch(r"[A-Z_]{1,40}", candidate) else "FINITE_EXCEPTION"
        print("RAM_HYBRID_CMAKE_ALTERNATIVE HOLD reason=" + reason +
              " body=NO configure=NO build=NO ctest=NO target=NO install=NO")
        return 78
