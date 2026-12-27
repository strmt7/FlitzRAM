"""Finite installed-only Ubuntu24 CMake/GNU stock metadata for hybrid research.

No configure, build, CTest, loader, package acquisition, installation or target.
The next engineering event must separately bind the measured exact stock roles.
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
PARENT = "40656c10d54dff93b3a49a64f45280b143399274794bd294f8879849e2210a71"
PYTHON = Path("/usr/bin/python3.12")
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
ROLES = (
    ("CMAKE_LOCAL", "/usr/local/bin/cmake", "/usr/local/bin/cmake"),
    ("CTEST_LOCAL", "/usr/local/bin/ctest", "/usr/local/bin/ctest"),
    ("CMAKE_USR", "/usr/bin/cmake", ("/usr/bin/cmake", "/usr/local/bin/cmake")),
    ("CTEST_USR", "/usr/bin/ctest", ("/usr/bin/ctest", "/usr/local/bin/ctest")),
    ("MAKE", "/usr/bin/make", "/usr/bin/make"),
    ("GXX14", "/usr/bin/g++-14", "/usr/bin/x86_64-linux-gnu-g++-14"),
    ("GCC14", "/usr/bin/gcc-14", "/usr/bin/x86_64-linux-gnu-gcc-14"),
    ("CC1PLUS14", "/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus", "/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus"),
    ("COLLECT2_14", "/usr/lib/gcc/x86_64-linux-gnu/14/collect2", "/usr/lib/gcc/x86_64-linux-gnu/14/collect2"),
    ("AS", "/usr/bin/as", "/usr/bin/x86_64-linux-gnu-as"),
    ("LD", "/usr/bin/ld", "/usr/bin/x86_64-linux-gnu-ld.bfd"),
    ("AR", "/usr/bin/ar", "/usr/bin/x86_64-linux-gnu-ar"),
    ("RANLIB", "/usr/bin/ranlib", "/usr/bin/x86_64-linux-gnu-ranlib"),
)
SHARES = (
    ("SHARE_LOCAL", "/usr/local/share/cmake-3.31"),
    ("SHARE_USR", "/usr/share/cmake-3.31"),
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


def role_record(role: str, alias: str, target: str | tuple[str, ...], phase: str) -> dict[str, object]:
    p = Path(alias)
    if not os.path.lexists(p):
        return {"role": role, "state": "ABSENT"}
    q = p.resolve(strict=True)
    allowed = (target,) if isinstance(target, str) else target
    need(str(q) in allowed and q.resolve(strict=True) == q, "STOCK_ALIAS")
    a = mark(p.lstat())
    n, digest, stamp = held_hash(q, 64 * MIB, True, role, phase)
    need(p.resolve(strict=True) == q and mark(p.lstat()) == a and mark(q.lstat()) == stamp,
         "STOCK_ALIAS_REPEAT")
    return {"role": role, "state": "HELD_METADATA", "target": str(q),
            "bytes": n, "sha256": digest, "alias_mark": a, "mark": stamp}


def share_record(role: str, raw: str, phase: str) -> dict[str, object]:
    root = Path(raw)
    if not os.path.lexists(root):
        return {"role": role, "state": "ABSENT"}
    need(root.resolve(strict=True) == root, "SHARE_ROOT")

    def census(repetition: int) -> tuple[list[tuple[str, tuple[int, ...]]], list[tuple[str, int, str, tuple[int, ...]]]]:
        dirs: list[tuple[str, tuple[int, ...]]] = []
        files: list[tuple[str, int, str, tuple[int, ...]]] = []
        total = 0

        def walk(path: Path, depth: int) -> None:
            nonlocal total
            a = path.lstat()
            need(depth <= 12 and len(dirs) < 2048 and protected(a, True)
                 and path.resolve(strict=True) == path and not os.access(path, os.W_OK), "SHARE_DIR")
            dirs.append((str(path.relative_to(root)), mark(a)))
            with os.scandir(path) as iterator:
                entries = []
                for item in iterator:
                    need(len(entries) < 8192, "SHARE_FANOUT")
                    entries.append(item)
                entries.sort(key=lambda x: os.fsencode(x.name))
            for item in entries:
                child = Path(item.path)
                rel = child.relative_to(root).as_posix()
                need(0 < len(rel.encode("utf-8")) <= 512 and all(c.isascii() and 32 <= ord(c) < 127 for c in rel),
                     "SHARE_NAME")
                s = child.lstat()
                if stat.S_ISDIR(s.st_mode):
                    walk(child, depth + 1)
                else:
                    need(len(files) < 8192 and protected(s, False), "SHARE_FILE")
                    n, digest, stamp = held_hash(child, 8 * MIB, False, role, phase, repetition, len(files) + 1)
                    total += n
                    need(total <= 128 * MIB, "SHARE_TOTAL")
                    files.append((rel, n, digest, stamp))
            need(mark(path.lstat()) == mark(a), "SHARE_DIR_REPEAT")

        walk(root, 0)
        need(files and any(path == "Modules/CMakeCXXInformation.cmake" for path, *_ in files)
             and any(path == "Modules/Platform/Linux-GNU-CXX.cmake" for path, *_ in files),
             "SHARE_MODULE_ROSTER")
        return dirs, files

    d, f = census(1)
    need(census(2) == (d, f), "SHARE_FULL_REPEAT")
    canonical = json.dumps([(p, n, h) for p, n, h, _ in f],
                           ensure_ascii=True, separators=(",", ":")).encode("ascii")
    receipt = {"role": role, "state": "HELD_METADATA", "root": raw,
               "directories": len(d), "files": len(f), "bytes": sum(x[1] for x in f),
               "roster_sha256": hashlib.sha256(canonical).hexdigest(),
               "root_mark": d[0][1]}
    return receipt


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
             and e.get("GITHUB_WORKFLOW_REF") == "strmt7/FlitzRAM/.github/workflows/flitz-ram-owned-hybrid-cmake-stock.yml@refs/heads/main"
             and e.get("FLITZ_EVENT_CREATED") == e.get("FLITZ_EVENT_DELETED") == e.get("FLITZ_EVENT_FORCED") == "false"
             and e.get("FLITZ_EVENT_HEAD_COMMIT") == e.get("FLITZ_EVENT_FIRST") == e.get("GITHUB_SHA")
             and e.get("FLITZ_EVENT_SECOND_NULL") == "true"
             and "GH_TOKEN" not in e and "GITHUB_TOKEN" not in e, "EVENT")
        need(sys.version_info[:3] == (3, 12, 3) and Path(sys.executable).resolve(strict=True) == PYTHON
             and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
             "PYTHON_PROFILE")
        n, h, m = held_hash(PYTHON, 32 * MIB, True, "PYTHON", "FIRST")
        need(h == PYTHON_SHA, "PYTHON_PIN")
        rows = [role_record(*x, "FIRST") for x in ROLES]
        shares = [share_record(*x, "FIRST") for x in SHARES]
        by_role = {x["role"]: x["state"] for x in [*rows, *shares]}
        need(any(all(by_role[k] == "HELD_METADATA" for k in group) for group in
                 (("CMAKE_LOCAL", "CTEST_LOCAL", "SHARE_LOCAL"), ("CMAKE_USR", "CTEST_USR", "SHARE_USR"))),
             "CMAKE_ROUTE")
        need(all(by_role[k] == "HELD_METADATA" for k in
                 ("MAKE", "GXX14", "GCC14", "CC1PLUS14", "COLLECT2_14", "AS", "LD", "AR", "RANLIB")),
             "GNU_ROUTE")
        need([role_record(*x, "REPEAT") for x in ROLES] == rows
             and [share_record(*x, "REPEAT") for x in SHARES] == shares,
             "FINAL_STOCK_REPEAT")
        need(held_hash(PYTHON, 32 * MIB, True, "PYTHON", "REPEAT") == (n, h, m), "PYTHON_FINAL_REPEAT")
    except (OSError, RuntimeError, ValueError) as error:
        if isinstance(error, HeldPathError):
            print("RAM_HYBRID_CMAKE_STOCK_HELD_PATH " + json.dumps(error.facts, sort_keys=True, separators=(",", ":")))
        candidate = str(error) if isinstance(error, RuntimeError) else ""
        reason = candidate if re.fullmatch(r"[A-Z_]{1,40}", candidate) else "FINITE_EXCEPTION"
        print("RAM_HYBRID_CMAKE_STOCK HOLD reason=" + reason
              + " configure=NO build=NO ctest=NO target=NO install=NO")
        return 78
    print(json.dumps({"state": "PASS", "image": IMAGE, "stock": rows,
                      "shares": shares, "python_sha256": h, "repeat": True,
                      "configure": False, "build": False, "ctest": False,
                      "target": False, "install": False},
                     sort_keys=True, separators=(",", ":")))
    return 0
