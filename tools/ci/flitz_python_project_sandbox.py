"""Finite Linux Landlock + seccomp child restrictions and invented same-job probe.

No sudo, install, system setting change, namespace workaround, or audit-only
fallback. Source/fixture/wheel read-only, own output writer only. This is not a
claim of general hostile-code containment. A real route needs the same stock,
exact source/fixture/output marks, and the same restriction before importing it.
"""

from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import resource
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SECCOMP = Path("/usr/lib/x86_64-linux-gnu/libseccomp.so.2")
LIBC = Path("/usr/lib/x86_64-linux-gnu/libc.so.6")
PYTHON = Path("/usr/bin/python3.14")
BWRAP = Path("/usr/bin/bwrap")
# Linux AMD64 UAPI, fs bits through ABI5, TCP handled since4, scope since6.
READ_FILE = 1 << 2
READ_DIR = 1 << 3
READ = READ_FILE | READ_DIR
WRITE = READ | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 13) | (1 << 14)
HANDLED_FS = (1 << 16) - 1
HANDLED_NET = 3
SCOPE = 3
# Explicit metadata and host/process/network deny list. fcntl remains available
# for SQLite on already opened owned outputs; source content opens/truncation
# are independently denied by Landlock. No exec/thread/process in this arm.
DENY = (
    "socket",
    "socketpair",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "sendmsg",
    "sendmmsg",
    "recvfrom",
    "recvmsg",
    "recvmmsg",
    "getsockname",
    "getpeername",
    "setsockopt",
    "getsockopt",
    "shutdown",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "lchown",
    "fchownat",
    "utime",
    "utimes",
    "futimesat",
    "utimensat",
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
    "ioctl",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "setns",
    "unshare",
    "open_by_handle_at",
    "name_to_handle_at",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "bpf",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "pidfd_getfd",
    "pidfd_send_signal",
    "kill",
    "tkill",
    "tgkill",
    "perf_event_open",
    "userfaultfd",
    "fanotify_init",
    "fanotify_mark",
    "setuid",
    "setgid",
    "setresuid",
    "setresgid",
    "setreuid",
    "setregid",
    "setfsuid",
    "setfsgid",
    "setgroups",
    "capset",
    "keyctl",
    "add_key",
    "request_key",
    "shmget",
    "shmat",
    "shmdt",
    "shmctl",
    "msgget",
    "msgsnd",
    "msgrcv",
    "msgctl",
    "semget",
    "semop",
    "semtimedop",
    "semctl",
    "clone",
    "clone3",
    "fork",
    "vfork",
    "execve",
    "execveat",
    "prlimit64",
)
# Default EPERM: only these finite AMD64 syscall names are admitted. File
# data access/creation/removal remains subject to kernel Landlock. No process
# creation, executable launch, network, metadata write, or unknown syscall.
# This is a bounded first-party single-thread route, not a generic hostile-code
# sandbox: metadata visibility and provider /usr read scope remain explicit.
ALLOW = (
    "read",
    "write",
    "readv",
    "writev",
    "pread64",
    "pwrite64",
    "preadv",
    "pwritev",
    "open",
    "openat",
    "openat2",
    "close",
    "close_range",
    "stat",
    "fstat",
    "lstat",
    "newfstatat",
    "statx",
    "lseek",
    "getdents",
    "getdents64",
    "readlink",
    "readlinkat",
    "access",
    "faccessat",
    "faccessat2",
    "getcwd",
    "chdir",
    "fchdir",
    "dup",
    "dup2",
    "dup3",
    "fcntl",
    "flock",
    "fsync",
    "fdatasync",
    "truncate",
    "ftruncate",
    "mkdir",
    "mkdirat",
    "rmdir",
    "unlink",
    "unlinkat",
    "rename",
    "renameat",
    "renameat2",
    "link",
    "linkat",
    "mmap",
    "mprotect",
    "munmap",
    "mremap",
    "madvise",
    "brk",
    "getpid",
    "getppid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getgroups",
    "getrandom",
    "uname",
    "clock_gettime",
    "clock_getres",
    "gettimeofday",
    "time",
    "nanosleep",
    "clock_nanosleep",
    "sched_yield",
    "sched_getaffinity",
    "getrlimit",
    "getrusage",
    "sysinfo",
    "getcpu",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "sigaltstack",
    "restart_syscall",
    "futex",
    "prctl",
    "exit",
    "exit_group",
)
MAX_STOCK = 64 * 1024 * 1024
FS_KEYS = frozenset(
    (
        "source-write",
        "source-truncate",
        "fixture-write",
        "wheel-write",
        "source-remove",
        "source-rename",
        "source-link",
        "source-mkdir",
        "outside-read",
        "outside-write",
    )
)
EPERM_KEYS = frozenset(
    (
        "chmod",
        "chown",
        "utime",
        "xattr",
        "socket-ip",
        "socket-unix",
        "exec-nonexistent",
        "fchmod",
        "fchown",
        "clone3-null",
        "clone-invalid",
        "prlimit-nonself-query",
    )
)
_PROTECTION = None
PROBE_SOURCE = b"invented readonly source\n"
PROBE_FIXTURE = b"invented readonly fixture\n"
PROBE_WHEEL = b"invented readonly non-wheel\n"
PROBE_OUTSIDE = b"invented outside probe only\n"


class Hold(RuntimeError):
    pass


class Unknown(RuntimeError):
    pass


def safe_kernel_unknown_label(value):
    fixed = frozenset(
        (
            "probe-launch-unknown",
            "probe-timeout-unknown",
            "probe-wait-unknown",
            "probe-terminal-unknown",
            "probe-group-unknown",
            "probe-group-open-unknown",
            "probe-capture-unknown",
        )
    )
    return value if type(value) is str and value in fixed else None


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def mark(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_held(path, cap):
    first = path.lstat()
    m = mark(first)
    need(stat.S_ISREG(first.st_mode) and first.st_nlink == 1 and 0 <= first.st_size <= cap, "file-shape")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(mark(os.fstat(fd)) == m, "file-open")

        def one():
            left = first.st_size
            chunks = []
            while left:
                part = os.read(fd, min(left, 65536))
                need(bool(part), "file-short")
                chunks.append(part)
                left -= len(part)
            need(os.read(fd, 1) == b"", "file-eof")
            return b"".join(chunks)

        raw = one()
        os.lseek(fd, 0, os.SEEK_SET)
        need(one() == raw and mark(os.fstat(fd)) == m == mark(path.lstat()), "file-close")
        return raw, m
    finally:
        os.close(fd)


def stock_path(path):
    q = path.resolve(strict=True)
    need(path.is_absolute() and path.is_relative_to(Path("/usr")) and q.is_relative_to(Path("/usr")), "stock-path")
    for p in (q, *q.parents, *path.parents):
        s = p.lstat()
        need(
            s.st_uid == 0
            and not stat.S_ISLNK(s.st_mode)
            and not s.st_mode & 0o022
            and not os.access(p, os.W_OK, effective_ids=True),
            "stock-owner",
        )
    alias = path.lstat()
    need(
        alias.st_uid == 0
        and (stat.S_ISLNK(alias.st_mode) or stat.S_ISREG(alias.st_mode))
        and not os.access(path, os.W_OK, effective_ids=True),
        "stock-alias",
    )
    raw, m = read_held(q, MAX_STOCK)
    alias_mark = mark(alias)
    need(bool(raw) and q == path.resolve(strict=True) and alias_mark == mark(path.lstat()), "stock-rejoin")
    return str(q), len(raw), sha(raw), m, alias_mark


def bwrap_metadata():
    # Deliberately never invokes/opens the executable. Ubuntu 26.04's known
    # 0.11.1 package remains vulnerable (CVE-2026-87766). An unknown path has
    # no authority transfer from another image; metadata only, no fallback.
    try:
        s = BWRAP.lstat()
    except FileNotFoundError:
        return {"path": str(BWRAP), "present": False, "executed": False, "admitted": False}
    return {
        "path": str(BWRAP),
        "present": True,
        "mode": s.st_mode,
        "uid": s.st_uid,
        "extent": s.st_size,
        "executed": False,
        "admitted": False,
        "reason": "unknown-provider-stock-or-vulnerable-distro-package",
    }


def own_path(root, path, directory):
    need(
        path.is_absolute() and path.is_relative_to(root) and path != root and path.resolve(strict=True) == path,
        "owned-role-path",
    )
    current = path
    while True:
        s = current.lstat()
        need(
            not stat.S_ISLNK(s.st_mode)
            and s.st_uid == os.getuid()
            and not s.st_mode & 0o022
            and (
                stat.S_ISDIR(s.st_mode) if current != path or directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
            ),
            "owned-role-shape",
        )
        if current == root:
            break
        current = current.parent
    return mark(path.lstat())


def validate_roles(root, read_dirs, read_files, write):
    need(
        root.resolve(strict=True) == root
        and stat.S_ISDIR(root.lstat().st_mode)
        and root.lstat().st_uid == os.getuid()
        and not root.lstat().st_mode & 0o022,
        "owned-root",
    )
    need(1 <= len(read_dirs) <= 8 and 0 <= len(read_files) <= 8 and len(write) == 1, "role-count")
    roles = tuple((p, True, READ) for p in read_dirs) + tuple((p, False, READ_FILE) for p in read_files)
    roles += tuple((p, True, WRITE) for p in write)
    paths = [p for p, _, _ in roles]
    need(
        len(set(paths)) == len(paths) and all(not a.is_relative_to(b) for a in paths for b in paths if a != b),
        "role-overlap",
    )
    return tuple((p, directory, access, own_path(root, p, directory)) for p, directory, access in roles)


class Ruleset(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
        ("scoped", ctypes.c_uint64),
    ]


class Beneath(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def persistent_fd_label(value):
    # Finite categorical metadata only: no pathname, inode number, capture
    # text, flags value or hash. i is inode identity mask, o is exact OFD
    # identity mask or unavailable; neither authorizes closure or progress.
    if type(value) is not str or len(value) > 96:
        return False
    fields = value.split("-")
    if len(fields) != 10 or fields[:3] != ["inherited", "fd", "persistent"]:
        return False
    phase, number, kind, access, cloexec, inode, ofd = fields[3:]
    digits = number[1:]
    return (
        phase in ("prelib", "postlib")
        and number.startswith("n")
        and 1 <= len(digits) <= 10
        and digits.isascii()
        and digits.isdecimal()
        and digits[0] != "0"
        and 3 <= int(digits) <= 2147483647
        and kind in ("reg", "dir", "chr", "blk", "fifo", "sock", "link", "other")
        and access in ("r", "w", "rw", "path", "u")
        and cloexec in ("ce", "ie", "u")
        and inode in {"i" + str(n) for n in range(8)} | {"iu"}
        and ofd in {"o" + str(n) for n in range(8)} | {"ou"}
    )


def persistent_fd_metadata(fd, observed, phase):
    # The caller already proved this self FD is live using fstat, after its
    # own proc listing closed. Only F_GETFD/F_GETFL and, when the exact Linux
    # F_DUPFD_QUERY constant is exposed, query from known std0–2 to this fd.
    # Never close/read/resolve/readlink an unknown descriptor. Always HOLD.
    mode = stat.S_IFMT(observed.st_mode)
    kinds = {
        stat.S_IFREG: "reg",
        stat.S_IFDIR: "dir",
        stat.S_IFCHR: "chr",
        stat.S_IFBLK: "blk",
        stat.S_IFIFO: "fifo",
        stat.S_IFSOCK: "sock",
        stat.S_IFLNK: "link",
    }
    kind = kinds.get(mode, "other")
    cloexec = "u"
    access = "u"
    inode = "u"
    ofd = "u"
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFD)
        if type(flags) is int and flags in (0, fcntl.FD_CLOEXEC):
            cloexec = "ce" if flags == fcntl.FD_CLOEXEC else "ie"
    except (OSError, ValueError, TypeError):
        pass
    try:
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if type(flags) is int and flags >= 0:
            if flags & os.O_PATH:
                access = "path"
            else:
                access = {os.O_RDONLY: "r", os.O_WRONLY: "w", os.O_RDWR: "rw"}.get(flags & os.O_ACCMODE, "u")
    except (OSError, ValueError, TypeError):
        pass
    try:

        def identity(row):
            return row.st_dev, row.st_ino, stat.S_IFMT(row.st_mode), row.st_rdev

        wanted = identity(observed)
        inode = str(sum((1 << index) for index in (0, 1, 2) if identity(os.fstat(index)) == wanted))
    except (OSError, ValueError, TypeError):
        pass
    # CPython3.14 exposes F_DUPFD_QUERY conditionally; Linux UAPI is base1024+3.
    # Kernel compares actual struct file identity, not merely inode. Never
    # substitute a same-inode inference when the query is unavailable.
    query = getattr(fcntl, "F_DUPFD_QUERY", None)
    if type(query) is int and query == 1027:
        try:
            results = tuple(fcntl.fcntl(index, query, fd) for index in (0, 1, 2))
            if all(type(result) is int and result in (0, 1) for result in results):
                ofd = str(sum(result << index for index, result in enumerate(results)))
        except (OSError, ValueError, TypeError):
            pass
    label = f"inherited-fd-persistent-{phase}-n{fd}-{kind}-{access}-{cloexec}-i{inode}-o{ofd}"
    return label if persistent_fd_label(label) else "inherited-fd-persistent"


def verify_inherited_fd_roster(phase):
    # os.listdir may report transient descriptors used by its own proc-fd
    # enumeration. Its call has returned and closed those descriptors before
    # we inspect anything. Never close, read, resolve or readlink any unknown
    # descriptor. Admit an observed extra only if fstat proves EBADF now.
    need(phase in ("prelib", "postlib"), "inherited-fd-roster")
    names = os.listdir("/proc/self/fd")
    need(
        type(names) is list
        and 3 <= len(names) <= 32
        and all(
            type(name) is str
            and 1 <= len(name) <= 10
            and name.isascii()
            and name.isdecimal()
            and (name == "0" or name[0] != "0")
            for name in names
        ),
        "inherited-fd-roster",
    )
    descriptors = tuple(sorted(int(name) for name in names))
    need(
        len(descriptors) == len(set(descriptors)) and descriptors[:3] == (0, 1, 2) and descriptors[-1] <= 2147483647,
        "inherited-fd-roster",
    )
    for fd in descriptors[3:]:
        try:
            observed = os.fstat(fd)
        except OSError as exc:
            need(exc.errno == errno.EBADF, "inherited-fd-probe")
        else:
            raise Hold(persistent_fd_metadata(fd, observed, phase))
    for fd in (0, 1, 2):
        mode = os.fstat(fd).st_mode
        need(stat.S_ISREG(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode), "inherited-capture-fd")


def apply_kernel(root, read_dirs, read_files, write, expected_stock):
    need(
        os.uname().sysname == "Linux"
        and os.uname().machine == "x86_64"
        and os.getuid() != 0
        and os.getuid() == os.geteuid()
        and os.getgid() == os.getegid(),
        "linux-amd64-user",
    )
    need(len(tuple(Path("/proc/self/task").iterdir())) == 1, "single-thread-before-restrict")
    verify_inherited_fd_roster("prelib")
    roles = validate_roles(root, read_dirs, read_files, write)
    observed = stock_path(SECCOMP)
    observed_libc = stock_path(LIBC)
    need((observed, observed_libc) == expected_stock, "seccomp-stock-before")
    libc = ctypes.CDLL(observed_libc[0], use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    lib = ctypes.CDLL(observed[0], use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    need(stock_path(SECCOMP) == observed and stock_path(LIBC) == observed_libc, "seccomp-stock-loaded")
    # Exact same self-only metadata gate after loading the two qualified
    # libraries, before opening any ruleset/path FD or restricting /proc.
    need(len(tuple(Path("/proc/self/task").iterdir())) == 1, "single-thread-before-restrict")
    verify_inherited_fd_roster("postlib")
    abi = int(libc.syscall(ctypes.c_long(444), ctypes.c_void_p(), ctypes.c_size_t(0), ctypes.c_uint32(1)))
    need(6 <= abi <= 8, "landlock-abi")
    need(ctypes.sizeof(Ruleset) == 24 and ctypes.sizeof(Beneath) == 12, "landlock-uapi")
    rules = Ruleset(HANDLED_FS, HANDLED_NET, SCOPE)
    ruleset = int(
        libc.syscall(ctypes.c_long(444), ctypes.byref(rules), ctypes.c_size_t(ctypes.sizeof(rules)), ctypes.c_uint32(0))
    )
    need(ruleset >= 0, "landlock-create")
    try:
        stock_dir = Path("/usr")
        s = stock_dir.lstat()
        need(
            stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022 and not os.access(stock_dir, os.W_OK),
            "stock-readonly-root",
        )
        # Running Python is already loaded. Read provider standard library and
        # runtime only; no EXECUTE authority. Do not mount/read /home or /etc.
        mapped = roles + ((stock_dir, True, READ, mark(s)),)
        for path, directory, access, before in mapped:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW | (os.O_DIRECTORY if directory else 0))
            try:
                need(mark(os.fstat(fd)) == before == mark(path.lstat()), "landlock-role-held")
                rule = Beneath(access, fd)
                need(
                    libc.syscall(
                        ctypes.c_long(445),
                        ctypes.c_int(ruleset),
                        ctypes.c_int(1),
                        ctypes.byref(rule),
                        ctypes.c_uint32(0),
                    )
                    == 0,
                    "landlock-add",
                )
            finally:
                os.close(fd)
        need(libc.prctl(38, 1, 0, 0, 0) == 0 and libc.prctl(39, 0, 0, 0, 0) == 1, "no-new-privs")
        need(libc.syscall(ctypes.c_long(446), ctypes.c_int(ruleset), ctypes.c_uint32(0)) == 0, "landlock-restrict")
    finally:
        os.close(ruleset)
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    need(bool(ctx), "seccomp-init")
    try:
        need(
            len(DENY) == len(set(DENY)) and len(ALLOW) == len(set(ALLOW)) and not set(ALLOW) & set(DENY),
            "seccomp-roster",
        )
        syscall_numbers = set()
        for name in ALLOW:
            nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            need(
                nr >= 0 and nr not in syscall_numbers and lib.seccomp_rule_add(ctx, 0x7FFF0000, nr, 0) == 0,
                "seccomp-allow-" + name,
            )
            syscall_numbers.add(nr)
        for name in DENY:
            nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            need(nr < 0 or nr not in syscall_numbers, "seccomp-deny-alias-" + name)
        need(lib.seccomp_load(ctx) == 0, "seccomp-load")
    finally:
        lib.seccomp_release(ctx)
    need(libc.prctl(39, 0, 0, 0, 0) == 1 and libc.prctl(21, 0, 0, 0, 0) == 2, "seccomp-active")
    return abi, libc


def refuse(call, allowed):
    try:
        value = call()
    except OSError as exc:
        need(exc.errno in allowed, "negative-control-errno")
        return exc.errno
    if type(value) is int and value >= 3:
        os.close(value)
    elif isinstance(value, socket.socket):
        value.close()
    raise Hold("negative-control-allowed")


def probe_child(root, expected_stock):
    source = root / "source"
    fixtures = root / "fixtures"
    wheel = root / "tool/wheel.inert"
    output = root / "output"
    outside = root / "outside.bin"
    inp = source / "source.py"
    fixture = fixtures / "fixture.bin"
    for path, expected in (
        (inp, PROBE_SOURCE),
        (fixture, PROBE_FIXTURE),
        (wheel, PROBE_WHEEL),
        (outside, PROBE_OUTSIDE),
    ):
        need(read_held(path, 1024)[0] == expected, "probe-body")
        need(stat.S_IMODE(path.lstat().st_mode) == 0o600, "probe-dac-writable")
    abi, libc = apply_kernel(root, (source, fixtures), (wheel,), (output,), expected_stock)
    for path, expected in ((inp, PROBE_SOURCE), (fixture, PROBE_FIXTURE), (wheel, PROBE_WHEEL)):
        need(path.read_bytes() == expected, "probe-read")
    # Read/write output with truncate, rename and removal succeeds only here.
    scratch = output / "scratch.bin"
    scratch.write_bytes(b"first")
    scratch.write_bytes(b"second")
    need(scratch.read_bytes() == b"second", "probe-output-write")
    scratch.rename(output / "renamed.bin")
    (output / "renamed.bin").unlink()
    blocked = {}
    for name, call in (
        ("source-write", lambda: os.open(inp, os.O_WRONLY)),
        ("source-truncate", lambda: os.open(inp, os.O_WRONLY | os.O_TRUNC)),
        ("fixture-write", lambda: os.open(fixture, os.O_WRONLY)),
        ("wheel-write", lambda: os.open(wheel, os.O_WRONLY)),
        ("source-remove", lambda: os.unlink(inp)),
        ("source-rename", lambda: os.rename(inp, output / "escape.bin")),
        ("source-link", lambda: os.link(inp, output / "link.bin")),
        ("source-mkdir", lambda: os.mkdir(source / "new-dir")),
        ("outside-read", lambda: os.open(outside, os.O_RDONLY)),
        ("outside-write", lambda: os.open(outside, os.O_WRONLY)),
    ):
        blocked[name] = refuse(call, (errno.EACCES, errno.EXDEV))
    for name, call in (
        ("chmod", lambda: os.chmod(inp, 0o400)),
        ("chown", lambda: os.chown(inp, os.getuid(), os.getgid())),
        ("utime", lambda: os.utime(inp, None)),
        ("xattr", lambda: os.setxattr(inp, "user.flitz_probe", b"invented")),
        ("socket-ip", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM)),
        ("socket-unix", lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)),
        ("exec-nonexistent", lambda: os.execve(str(root / "nonexistent"), ["nonexistent"], {})),
    ):
        blocked[name] = refuse(call, (errno.EPERM,))
    fd = os.open(inp, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        blocked["fchmod"] = refuse(lambda: os.fchmod(fd, 0o400), (errno.EPERM,))
        blocked["fchown"] = refuse(lambda: os.fchown(fd, os.getuid(), os.getgid()), (errno.EPERM,))
    finally:
        os.close(fd)
    ctypes.set_errno(0)
    need(
        libc.syscall(ctypes.c_long(435), ctypes.c_void_p(), ctypes.c_size_t(0)) == -1
        and ctypes.get_errno() == errno.EPERM,
        "clone3-null-control",
    )
    blocked["clone3-null"] = errno.EPERM
    # CLONE_THREAD without CLONE_SIGHAND is invalid even without the filter;
    # this safe control cannot create a child. Default EPERM must precede EINVAL.
    ctypes.set_errno(0)
    need(
        libc.syscall(
            ctypes.c_long(56),
            ctypes.c_ulong(0x10000),
            ctypes.c_void_p(),
            ctypes.c_void_p(),
            ctypes.c_void_p(),
            ctypes.c_ulong(0),
        )
        == -1
        and ctypes.get_errno() == errno.EPERM,
        "clone-invalid-control",
    )
    blocked["clone-invalid"] = errno.EPERM
    # Query-only invalid nonself PID, no new limit argument and no mutation.
    # Default EPERM is required even if ordinary kernel validation gives ESRCH.
    old_limit = (ctypes.c_uint64 * 2)()
    ctypes.set_errno(0)
    need(
        libc.syscall(
            ctypes.c_long(302),
            ctypes.c_int(2147483647),
            ctypes.c_uint(resource.RLIMIT_NOFILE),
            ctypes.c_void_p(),
            ctypes.byref(old_limit),
        )
        == -1
        and ctypes.get_errno() == errno.EPERM,
        "prlimit-nonself-query-control",
    )
    blocked["prlimit-nonself-query"] = errno.EPERM
    need(
        set(blocked) == FS_KEYS | EPERM_KEYS
        and inp.read_bytes() == PROBE_SOURCE
        and fixture.read_bytes() == PROBE_FIXTURE
        and wheel.read_bytes() == PROBE_WHEEL,
        "probe-closure",
    )
    print(
        "FLITZ_LANDLOCK_SECCOMP_PROBE "
        + json.dumps(
            {
                "abi": abi,
                "denyRules": len(DENY),
                "allowRules": len(ALLOW),
                "refusals": blocked,
                "sourceReads": 3,
                "outputWriteRenameRemove": True,
                "noNewPrivs": True,
                "seccompFilter": True,
                "bwrapExecuted": False,
                "projectExecuted": False,
                "supplierExecuted": False,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
        flush=True,
    )


def create_exclusive(path, raw):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        need(os.write(fd, raw) == len(raw), "probe-write")
        os.fsync(fd)
    finally:
        os.close(fd)
    need(read_held(path, 1024)[0] == raw, "probe-readback")


def known_kernel_label(value):
    fixed = frozenset(
        (
            "FileNotFoundError",
            "IndexError",
            "OSError",
            "PermissionError",
            "TypeError",
            "ValueError",
            "child-argv",
            "child-stock-vector",
            "clone-invalid-control",
            "clone3-null-control",
            "file-close",
            "file-eof",
            "file-open",
            "file-shape",
            "file-short",
            "inherited-capture-fd",
            "inherited-fd-roster",
            "inherited-fd-probe",
            "inherited-fd-persistent",
            "landlock-abi",
            "landlock-add",
            "landlock-create",
            "landlock-restrict",
            "landlock-role-held",
            "landlock-uapi",
            "linux-amd64-user",
            "negative-control-allowed",
            "negative-control-errno",
            "no-new-privs",
            "owned-role-path",
            "owned-role-shape",
            "owned-root",
            "prlimit-nonself-query-control",
            "probe-body",
            "probe-body-rejoin",
            "probe-bwrap-metadata",
            "probe-capture",
            "probe-capture-close",
            "probe-closure",
            "probe-dac-writable",
            "probe-duplicate-key",
            "probe-group-open-unknown",
            "probe-output-empty",
            "probe-output-write",
            "probe-python-vector",
            "probe-read",
            "probe-readback",
            "probe-receipt",
            "probe-receipt-stock",
            "probe-receipt-wire",
            "probe-result",
            "probe-stock-source-rejoin",
            "probe-terminal",
            "probe-timeout-unknown",
            "probe-wire",
            "probe-work",
            "probe-write",
            "project-probe-abi",
            "project-protection-kernel",
            "project-protection-output",
            "project-protection-process",
            "project-protection-readonly",
            "project-protection-role",
            "project-protection-roles",
            "project-protection-witness",
            "role-count",
            "role-overlap",
            "seccomp-active",
            "seccomp-init",
            "seccomp-load",
            "seccomp-roster",
            "seccomp-stock-before",
            "seccomp-stock-loaded",
            "single-thread-before-restrict",
            "stock-alias",
            "stock-owner",
            "stock-path",
            "stock-readonly-root",
            "stock-rejoin",
            "stock-row",
        )
    )
    return type(value) is str and (
        value in fixed
        or value in {"seccomp-allow-" + name for name in ALLOW}
        or value in {"seccomp-deny-alias-" + name for name in DENY}
        or persistent_fd_label(value)
    )


def safe_kernel_label(value):
    if known_kernel_label(value):
        return value
    if (
        type(value) is str
        and value.startswith("probe-child-")
        and known_kernel_label(value.removeprefix("probe-child-"))
    ):
        return value
    # Diagnostic-only labels after natural 78 and known group/capture closure.
    # Never authorize PASS or emit arbitrary stdout/stderr contents.
    if type(value) is str and (
        value == "probe-terminal-capture-shape"
        or value
        in {
            "probe-terminal-stdout-" + shape + "-" + stderr
            for shape in ("empty", "oversize", "wire", "nonascii", "label")
            for stderr in ("stderr-empty", "stderr-present")
        }
        or (
            value.startswith("probe-terminal-stderr-known-")
            and known_kernel_label(value.removeprefix("probe-terminal-stderr-known-"))
        )
    ):
        return value
    return None


def probe_failure_label(rc, out, err):
    prefix = b"FLITZ_LANDLOCK_SECCOMP_HOLD "
    if type(rc) is not int or rc != 78 or err != b"" or type(out) is not bytes or not 1 <= len(out) <= 256:
        return None
    if not out.startswith(prefix) or not out.endswith(b"\n") or out.count(b"\n") != 1:
        return None
    try:
        value = out[len(prefix) : -1].decode("ascii", "strict")
    except UnicodeError:
        return None
    return value if known_kernel_label(value) else None


def probe_terminal_diagnostic(rc, out, err):
    # This is used only after the strict parser refused an already known
    # natural-78 child with same-held bounded captures. The previous rc0
    # success predicate and err-empty failure-label predicate remain exact.
    if (
        type(rc) is not int
        or rc != 78
        or type(out) is not bytes
        or type(err) is not bytes
        or len(out) > 65536
        or len(err) > 65536
    ):
        return "probe-terminal-capture-shape"
    suffix = "stderr-present" if err else "stderr-empty"
    prefix = b"FLITZ_LANDLOCK_SECCOMP_HOLD "
    if not out:
        shape = "empty"
    elif len(out) > 256:
        shape = "oversize"
    elif not out.startswith(prefix) or not out.endswith(b"\n") or out.count(b"\n") != 1:
        shape = "wire"
    else:
        try:
            value = out[len(prefix) : -1].decode("ascii", "strict")
        except UnicodeError:
            shape = "nonascii"
        else:
            if known_kernel_label(value):
                # With empty stderr the strict parser would already admit its
                # known HOLD label; this branch is only a typed diagnostic.
                return "probe-terminal-stderr-known-" + value if err else "probe-terminal"
            shape = "label"
    return "probe-terminal-stdout-" + shape + "-" + suffix


def probe(work, python=PYTHON):
    # Root/hosted orchestrator calls once before acquiring the coverage wheel.
    need(
        work.resolve(strict=True) == work
        and stat.S_ISDIR(work.lstat().st_mode)
        and work.lstat().st_uid == os.getuid()
        and not work.lstat().st_mode & 0o022
        and not tuple(work.iterdir()),
        "probe-work",
    )
    need(python == PYTHON or python == Path("/usr/bin/python3.13"), "probe-python-vector")
    py_stock = stock_path(python)
    sec_stock = stock_path(SECCOMP)
    libc_stock = stock_path(LIBC)
    metadata = bwrap_metadata()
    for name in ("source", "fixtures", "tool", "output"):
        (work / name).mkdir(mode=0o700)
    bodies = (
        (work / "source/source.py", PROBE_SOURCE),
        (work / "fixtures/fixture.bin", PROBE_FIXTURE),
        (work / "tool/wheel.inert", PROBE_WHEEL),
        (work / "outside.bin", PROBE_OUTSIDE),
    )
    for path, raw in bodies:
        create_exclusive(path, raw)
    marks = tuple((path, raw, read_held(path, 1024)[1]) for path, raw in bodies)
    actor = Path(__file__).resolve(strict=True)
    source_raw, source_mark = read_held(actor, 65536)
    # Child receives only exact known mark vector, no credentials. It verifies
    # stock again and applies restrictions immediately before the synthetic tests.
    argv = [
        str(python),
        "-I",
        "-S",
        "-B",
        str(actor),
        "--probe-child",
        str(work),
        json.dumps((sec_stock, libc_stock), separators=(",", ":")),
    ]
    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "HOME": str(work / "output"),
        "TMPDIR": str(work / "output"),
    }

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
        resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))

    with (work / "stdout").open("x+b") as stdout, (work / "stderr").open("x+b") as stderr:
        owners = [mark(os.fstat(stream.fileno()))[:6] for stream in (stdout, stderr)]
        try:
            proc = subprocess.Popen(
                argv,
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
                close_fds=True,
                pass_fds=(),
                preexec_fn=limits,
            )
        except (OSError, subprocess.SubprocessError):
            raise Unknown("probe-launch-unknown") from None
        try:
            rc = proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            # Only the exact previously created live owned child is eligible
            # for retirement. The result remains UNKNOWN even if reaped.
            try:
                if proc.poll() is None:
                    os.killpg(proc.pid, 9)
                    proc.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
            raise Unknown("probe-timeout-unknown") from None
        except (OSError, subprocess.SubprocessError):
            raise Unknown("probe-wait-unknown") from None
        if type(rc) is not int or rc not in (0, 78):
            raise Unknown("probe-terminal-unknown")
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            pass
        except OSError:
            raise Unknown("probe-group-unknown") from None
        else:
            raise Unknown("probe-group-open-unknown")
        # No capture, stock or source contact occurs on any terminal uncertainty.
        captures = []
        for name, stream, old in zip(("stdout", "stderr"), (stdout, stderr), owners, strict=True):
            try:
                m = mark(os.fstat(stream.fileno()))
                if not (m[:6] == old and m == mark((work / name).lstat()) and 0 <= m[6] <= 65536):
                    raise Unknown("probe-capture-unknown")
                stream.seek(0)
                raw = stream.read(m[6] + 1)
                stream.seek(0)
                if not (
                    len(raw) == m[6]
                    and stream.read(m[6] + 1) == raw
                    and mark(os.fstat(stream.fileno())) == m == mark((work / name).lstat())
                ):
                    raise Unknown("probe-capture-unknown")
            except (OSError, ValueError):
                raise Unknown("probe-capture-unknown") from None
            captures.append(raw)
    need(
        stock_path(python) == py_stock
        and stock_path(SECCOMP) == sec_stock
        and stock_path(LIBC) == libc_stock
        and read_held(actor, 65536) == (source_raw, source_mark),
        "probe-stock-source-rejoin",
    )
    for path, raw, m in marks:
        need(read_held(path, 1024) == (raw, m), "probe-body-rejoin")
    need(not tuple((work / "output").iterdir()), "probe-output-empty")
    out, err = captures
    prefix = b"FLITZ_LANDLOCK_SECCOMP_PROBE "
    if rc != 0:
        label = probe_failure_label(rc, out, err)
        raise Hold("probe-child-" + label if label is not None else probe_terminal_diagnostic(rc, out, err))
    need(not err and out.startswith(prefix) and out.endswith(b"\n") and out.count(b"\n") == 1, "probe-wire")
    result = json.loads(out[len(prefix) : -1], object_pairs_hook=unique)
    check_probe_result(result)
    return {
        "bwrapMetadata": metadata,
        "pythonStock": py_stock,
        "seccompStock": sec_stock,
        "libcStock": libc_stock,
        "kernel": os.uname().release,
        "probe": result,
        "stdout": [len(out), sha(out)],
        "stderr": [len(err), sha(err)],
        "naturalRC": rc,
        "knownClose": True,
    }


def unique(pairs):
    answer = {}
    for key, value in pairs:
        need(key not in answer, "probe-duplicate-key")
        answer[key] = value
    return answer


def check_probe_result(result):
    need(
        type(result) is dict
        and set(result)
        == {
            "abi",
            "denyRules",
            "allowRules",
            "refusals",
            "sourceReads",
            "outputWriteRenameRemove",
            "noNewPrivs",
            "seccompFilter",
            "bwrapExecuted",
            "projectExecuted",
            "supplierExecuted",
        }
        and type(result["abi"]) is int
        and 6 <= result["abi"] <= 8
        and type(result["denyRules"]) is int
        and result["denyRules"] == len(DENY)
        and type(result["allowRules"]) is int
        and result["allowRules"] == len(ALLOW)
        and type(result["refusals"]) is dict
        and set(result["refusals"]) == FS_KEYS | EPERM_KEYS
        and all(
            type(result["refusals"][k]) is int and result["refusals"][k] in (errno.EACCES, errno.EXDEV) for k in FS_KEYS
        )
        and all(type(result["refusals"][k]) is int and result["refusals"][k] == errno.EPERM for k in EPERM_KEYS)
        and type(result["sourceReads"]) is int
        and result["sourceReads"] == 3
        and result["outputWriteRenameRemove"] is True
        and result["noNewPrivs"] is True
        and result["seccompFilter"] is True
        and result["bwrapExecuted"] is False
        and result["projectExecuted"] is False
        and result["supplierExecuted"] is False,
        "probe-result",
    )


def stock_row(row):
    need(
        type(row) in (tuple, list)
        and len(row) == 5
        and type(row[0]) is str
        and type(row[1]) is int
        and type(row[2]) is str
        and all(type(m) in (tuple, list) and len(m) == 9 and all(type(x) is int for x in m) for m in row[3:]),
        "stock-row",
    )
    return (*row[:3], tuple(row[3]), tuple(row[4]))


def verify_probe(receipt):
    # The fresh outer caller must independently bind this receipt to the exact
    # same job/run, known closure and reviewed source, never a prior job.
    need(
        type(receipt) is dict
        and set(receipt)
        == {
            "bwrapMetadata",
            "pythonStock",
            "seccompStock",
            "libcStock",
            "kernel",
            "probe",
            "stdout",
            "stderr",
            "naturalRC",
            "knownClose",
        }
        and type(receipt["naturalRC"]) is int
        and receipt["naturalRC"] == 0
        and receipt["knownClose"] is True
        and receipt["kernel"] == os.uname().release,
        "probe-receipt",
    )
    check_probe_result(receipt["probe"])
    meta = receipt["bwrapMetadata"]
    need(
        type(meta) is dict
        and meta.get("path") == str(BWRAP)
        and type(meta.get("present")) is bool
        and meta.get("executed") is False
        and meta.get("admitted") is False,
        "probe-bwrap-metadata",
    )
    out = (
        b"FLITZ_LANDLOCK_SECCOMP_PROBE "
        + json.dumps(receipt["probe"], sort_keys=True, separators=(",", ":")).encode("ascii")
        + b"\n"
    )
    need(receipt["stdout"] == [len(out), sha(out)] and receipt["stderr"] == [0, sha(b"")], "probe-receipt-wire")
    need(
        stock_row(receipt["pythonStock"]) == stock_path(PYTHON)
        and stock_row(receipt["seccompStock"]) == stock_path(SECCOMP)
        and stock_row(receipt["libcStock"]) == stock_path(LIBC),
        "probe-receipt-stock",
    )
    return (stock_row(receipt["seccompStock"]), stock_row(receipt["libcStock"]))


@dataclass(frozen=True)
class ProtectionWitness:
    owner_pid: int
    root: Path
    paths: tuple
    roles: tuple
    abi: int
    kernel: str
    libc: object
    scope: str


def protect_project(root, source, fixtures, actor, wheel, output, probe_receipt):
    # All directories and the wheel are disjoint, canonical and owned within
    # this route's exact root. The outer owner verifies every readonly leaf and
    # the wheel pin independently. Landlock is NOT a read-only mount.
    global _PROTECTION
    need(
        _PROTECTION is None and sys.executable == str(PYTHON) and sys.version_info[:3] == (3, 14, 4),
        "project-protection-process",
    )
    expected_stock = verify_probe(probe_receipt)
    paths = (source, fixtures, actor, wheel, output)
    roles = validate_roles(root, (source, fixtures, actor), (wheel,), (output,))
    abi, libc = apply_kernel(root, (source, fixtures, actor), (wheel,), (output,), expected_stock)
    need(abi == probe_receipt["probe"]["abi"], "project-probe-abi")
    _PROTECTION = ProtectionWitness(
        os.getpid(), root, paths, roles, abi, os.uname().release, libc, "LINUX_LANDLOCK_SECCOMP_DEFAULT_EPERM"
    )
    verify_protection(_PROTECTION, source, fixtures, actor, wheel, output)
    return _PROTECTION


def verify_protection(witness, source, fixtures, actor, wheel, output):
    need(
        witness is _PROTECTION
        and witness.owner_pid == os.getpid()
        and witness.paths == (source, fixtures, actor, wheel, output)
        and witness.kernel == os.uname().release
        and witness.scope == "LINUX_LANDLOCK_SECCOMP_DEFAULT_EPERM"
        and 6 <= witness.abi <= 8,
        "project-protection-witness",
    )
    current = validate_roles(witness.root, (source, fixtures, actor), (wheel,), (output,))
    need(len(current) == len(witness.roles) == 5, "project-protection-roles")
    for before, after in zip(witness.roles, current, strict=True):
        need(before[:3] == after[:3], "project-protection-role")
        # Writable output directory mtime/ctime/nlink/extent may change. Device,
        # inode, mode and owner/group must remain the same.
        if before[0] == output:
            need(
                tuple(before[3][i] for i in (0, 1, 2, 4, 5)) == tuple(after[3][i] for i in (0, 1, 2, 4, 5)),
                "project-protection-output",
            )
        else:
            need(before[3] == after[3], "project-protection-readonly")
    need(
        witness.libc.prctl(39, 0, 0, 0, 0) == 1 and witness.libc.prctl(21, 0, 0, 0, 0) == 2, "project-protection-kernel"
    )
    return witness.scope


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 4 and sys.argv[1] == "--probe-child", "child-argv")
        supplied = json.loads(sys.argv[3])
        need(type(supplied) is list and len(supplied) == 2, "child-stock-vector")
        probe_child(Path(sys.argv[2]), tuple(stock_row(row) for row in supplied))
    except (Hold, OSError, ValueError, TypeError, IndexError) as error:
        print(
            "FLITZ_LANDLOCK_SECCOMP_HOLD " + (str(error) if isinstance(error, Hold) else type(error).__name__),
            flush=True,
        )
        raise SystemExit(78) from None
