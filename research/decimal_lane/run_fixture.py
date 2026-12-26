"""Opt-in synthetic decimal research harness, not a sandbox or product runner."""

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

PINS = (
    ("mixed_decimal_run.py", 10609,
     "4f82f00f148835dc19de9fac047a69a3cb7ee0baa3ced8f18fb1fb47353b6b95"),
    ("test_mixed_decimal_run.py", 28503,
     "999fc28e550856c8919ad9d75ff522be9c16e36d9d6d290acbe6bc90c528b7d6"),
    ("decimal_digit_lane.py", 5870,
     "3a00ac3bcf877e12e8315bae8569523a0ecb1c6e0785d40a296c7302374f06a6"),
    ("test_decimal_digit_lane.py", 49254,
     "a9e56a3107e2851784b7f29580227e29d27f0dde92b986abb11946dad2ad4c53"),
)
CHUNK = 65536


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def mark(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )


def held_read(fd, extent):
    os.lseek(fd, 0, os.SEEK_SET)
    out = bytearray()
    while len(out) < extent:
        block = os.read(fd, min(CHUNK, extent - len(out)))
        require(block, "FIXTURE_SOURCE_EXTENT")
        out.extend(block)
    require(os.read(fd, 1) == b"", "FIXTURE_SOURCE_EXTENT")
    return bytes(out)


def read_roles(root, stack):
    roles = {}
    custody = []
    seen = set()
    for name, extent, digest in PINS:
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size == extent, "FIXTURE_SOURCE_ROLE")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        stack.callback(os.close, fd)
        before = os.fstat(fd)
        identity = (before.st_dev, before.st_ino)
        require(mark(before) == mark(info) and before.st_ino != 0
                and identity not in seen, "FIXTURE_SOURCE_IDENTITY")
        seen.add(identity)
        first = held_read(fd, extent)
        require(hashlib.sha256(first).hexdigest() == digest,
                "FIXTURE_SOURCE_PIN")
        second = held_read(fd, extent)
        require(first == second and mark(os.fstat(fd)) == mark(before)
                and mark(path.lstat()) == mark(before), "FIXTURE_SOURCE_REPEAT")
        roles[name] = first
        custody.append((name, path, fd, mark(before)))
    return roles, custody


def repeat_roles(roles, custody):
    for name, path, fd, before in custody:
        first = roles[name]
        require(held_read(fd, len(first)) == first and mark(os.fstat(fd)) == before
                and mark(path.lstat()) == before, "FIXTURE_SOURCE_REPEAT")


def loaded(name, filename, raw):
    require(name not in sys.modules, "FIXTURE_MODULE_COLLISION")
    module = types.ModuleType(name)
    module.__file__ = filename
    sys.modules[name] = module
    try:
        exec(compile(raw, filename, "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def synthetic_test(filename, raw):
    previous = sys.modules.get("__main__")
    module = types.ModuleType("__main__")
    module.__file__ = filename
    sys.modules["__main__"] = module
    try:
        exec(compile(raw, filename, "exec", dont_inherit=True), module.__dict__)
    finally:
        if previous is None:
            sys.modules.pop("__main__", None)
        else:
            sys.modules["__main__"] = previous


def main():
    require(sys.version_info[:2] == (3, 13) and sys.flags.isolated
            and sys.flags.no_site and sys.flags.dont_write_bytecode
            and len(sys.argv) == 1, "FIXTURE_ISOLATED_CP313")
    root = Path(__file__).absolute().parent
    require(root.resolve(strict=True) == root, "FIXTURE_ROOT_ALIAS")
    names = ("mixed_decimal_run", "decimal_digit_lane")
    require(all(name not in sys.modules for name in names), "FIXTURE_MODULE_COLLISION")
    with ExitStack() as stack:
        roles, custody = read_roles(root, stack)
        try:
            loaded(names[0], "mixed_decimal_run.py", roles["mixed_decimal_run.py"])
            loaded(names[1], "decimal_digit_lane.py", roles["decimal_digit_lane.py"])
            synthetic_test("test_mixed_decimal_run.py", roles["test_mixed_decimal_run.py"])
            synthetic_test("test_decimal_digit_lane.py", roles["test_decimal_digit_lane.py"])
        finally:
            for name in names:
                sys.modules.pop(name, None)
        # Input bytes are local immutable values, not caller corpus. Read the
        # exact held handles again and compare named identity before closing.
        repeat_roles(roles, custody)
    print("FLITZ_DECIMAL_RESEARCH_SYNTHETIC PASS M1=9 M2=5 corpus=NO provider=NO product=NO")


if __name__ == "__main__":
    main()
