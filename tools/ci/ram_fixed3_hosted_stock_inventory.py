"""Original fixed hosted stock observation only. No configure/compiler/child.

The role and alias roster is fixed before any host access. This observes
root-protected file identities and specific directory identities, not a full
loader/module/system-header closure or a tool-version execution authority.
Unknown alias candidates, ACLs, absent roles and stock drift remain HOLD.
"""

from dataclasses import dataclass
import errno
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import threading


IMAGE = "20261214.36.1"
IMAGE_OS = "ubuntu26"
MAX_ALIAS = 4
MAX_SLOTS = 256
MAX_TOTAL = 1024 * 1024 * 1024
MIB = 1024 * 1024
SAFE = re.compile(r"[A-Za-z0-9._+/-]{1,512}\Z", re.ASCII)


@dataclass(frozen=True)
class Role:
    entry: str
    alternatives: tuple[str, ...]
    cap: int
    executable: bool
    expected_sha: str | None = None
    directory: bool = False


LLVM = "/usr/lib/llvm-22/bin/"
BIN = "/usr/bin/"
CMAKE = "/usr/local/bin/"
# Alternatives are a CLOSED predeclared lexical candidate set, not any
# filename reported by the host. A source-inferred alias may still be absent.
ROLES = (
    Role(CMAKE + "cmake", (), 128 * MIB, True),
    Role(CMAKE + "ctest", (), 128 * MIB, True),
    Role(CMAKE + "cpack", (), 128 * MIB, True),
    Role(LLVM + "clang++", (LLVM + "clang", LLVM + "clang-22"), 256 * MIB, True),
    Role(BIN + "clang++-22", (LLVM + "clang++", LLVM + "clang", LLVM + "clang-22"),
         256 * MIB, True),
    Role(LLVM + "llvm-ar", (), 128 * MIB, True),
    Role(LLVM + "llvm-ranlib", (LLVM + "llvm-ar",), 128 * MIB, True),
    Role(LLVM + "ld.lld", (LLVM + "lld",), 256 * MIB, True),
    Role(BIN + "make", (), 32 * MIB, True),
    *tuple(Role(BIN + name, (BIN + "x86_64-linux-gnu-" + name,), 32 * MIB, True)
           for name in ("strip", "nm", "objdump", "objcopy", "readelf", "addr2line", "as")),
    Role(BIN + "ld", (BIN + "ld.bfd", BIN + "x86_64-linux-gnu-ld",
                     BIN + "x86_64-linux-gnu-ld.bfd"), 32 * MIB, True),
    Role(BIN + "sh", (BIN + "dash",), 4 * MIB, True),
    Role("/usr/local/doc/cmake-4.5/LICENSE.rst", (), MIB, False,
         "4382e7c1879ac90e3f101a395d23846fa4dbcaa1eed7265b43681e348754825d"),
    Role("/usr/local/doc/cmake-4.5/CONTRIBUTORS.rst", (), MIB, False,
         "6c4652ce2ed7c6d9d309468e005a8777fd48e8d7b716bc0e0b4ab2e16f701727"),
    Role("/usr/share/doc/clang-22/copyright", (), 2 * MIB, False),
    Role("/usr/share/doc/llvm-22/copyright", (), 2 * MIB, False),
    Role("/usr/share/doc/lld-22/copyright", (), 2 * MIB, False),
    Role("/usr/share/doc/binutils/copyright", (), 2 * MIB, False),
    Role("/usr/share/doc/make/copyright", (), 2 * MIB, False),
    Role("/usr/share/doc/dash/copyright", (), 2 * MIB, False),
    # Directory metadata only: no enumeration or claim about contents.
    Role("/usr/local/share/cmake-4.5", (), 0, False, directory=True),
    Role("/usr/local/share/cmake-4.5/Modules", (), 0, False, directory=True),
    Role("/usr/local/share/cmake-4.5/Templates", (), 0, False, directory=True),
    Role("/usr/lib/llvm-22/lib/clang/22/include", (), 0, False, directory=True),
)


class Hold(ValueError):
    """Finite predicate only; never raw path, exception or host contents."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def absolute(value):
    return (type(value) is str and value.startswith("/") and value != "/"
            and SAFE.fullmatch(value) is not None
            and all(x not in ("", ".", "..") for x in value[1:].split("/")))


def alias_target(current, raw, allowed, seen):
    need(absolute(current) and type(raw) is str and SAFE.fullmatch(raw) is not None
         and not raw.endswith("/") and "//" not in raw, "ALIAS_SYNTAX")
    # Normalize lexical symlink spelling in memory only. A path is never
    # opened unless its exact canonical spelling is in the predeclared set.
    value = posixpath.normpath(raw if raw.startswith("/")
                              else posixpath.join(posixpath.dirname(current), raw))
    need(absolute(value) and value in allowed, "ALIAS_FOREIGN")
    need(value not in seen and len(seen) <= MAX_ALIAS, "ALIAS_CYCLE")
    return value


def fixed_role(value):
    need(type(value) is Role and absolute(value.entry)
         and type(value.alternatives) is tuple
         and len(value.alternatives) <= MAX_ALIAS
         and all(absolute(p) for p in value.alternatives)
         and len(set((value.entry, *value.alternatives))) == 1 + len(value.alternatives)
         and type(value.cap) is int and type(value.executable) is bool
         and type(value.directory) is bool, "ROLE_SCHEMA")
    if value.directory:
        need(value.cap == 0 and not value.executable and not value.alternatives
             and value.expected_sha is None, "ROLE_SCHEMA")
    else:
        need(0 < value.cap <= 256 * MIB, "ROLE_SCHEMA")
    if value.expected_sha is not None:
        need(type(value.expected_sha) is str
             and re.fullmatch(r"[a-f0-9]{64}", value.expected_sha) is not None,
             "ROLE_SCHEMA")
    return value


def mark(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_ctime_ns, s.st_mtime_ns)


# Failure-only closed diagnostic labels. Never report raw UID, GID, mode,
# path, filename, errno number, exception text or source bytes here.
FAILURE_PHASES = (
    "ROLE_BEGIN", "DIR_STAT", "DIR_PROTECT", "DIR_ACCESS", "DIR_OPEN",
    "DIR_FSTAT", "DIR_ACL", "FILE_LOOKUP", "ALIAS_READLINK", "ALIAS_REPEAT",
    "FILE_PROTECT", "FILE_ACCESS", "FILE_OPEN", "FILE_FSTAT", "FILE_ACL",
    "FILE_HASH1", "FILE_SEEK", "FILE_HASH2", "FILE_POST_STAT",
)
OS_ERROR_CLASSES = (
    "ENOENT", "ENOTDIR", "EACCES", "EPERM", "ELOOP", "ENODATA", "ENOTSUP",
    "EIO", "EBADF", "EINTR", "EMFILE", "ENFILE", "ESTALE",
)


def failure_context(phase, level):
    # The only callers are fixed-role internal phases. No path is retained.
    return {"phase": phase if phase in FAILURE_PHASES else "OTHER",
            "level": level if type(level) is int and 0 <= level <= 256 else -1}


def owner_failure(m, kind):
    def principal(value, effective):
        return "ROOT" if value == 0 else "EFFECTIVE" if value == effective else "OTHER"
    mode = m[2]
    object_kind = "DIR" if stat.S_ISDIR(mode) else "FILE" if stat.S_ISREG(mode) else "OTHER"
    return {"expected_kind": "DIR" if kind == "dir" else "FILE" if kind == "file" else "OTHER",
            "observed_kind": object_kind,
            "uid_class": principal(m[3], os.geteuid()),
            "gid_class": principal(m[4], os.getegid()),
            "group_writable": bool(mode & 0o020), "other_writable": bool(mode & 0o002),
            "acl_observed": False}


def os_failure(error):
    # Finite labels only, including OTHER for any nonselected value.
    if type(error) is int:
        for name in OS_ERROR_CLASSES:
            if error == getattr(errno, name, None):
                return name
    return "OTHER"


def protected(m, kind, executable=False):
    mode = m[2]
    try:
        need(m[3] == m[4] == 0 and not mode & 0o022, "STOCK_OWNER")
    except Hold as error:
        error.owner_detail = owner_failure(m, kind)
        raise
    if kind == "dir":
        need(stat.S_ISDIR(mode) and bool(mode & 0o100), "STOCK_DIRECTORY")
    elif kind == "file":
        need(stat.S_ISREG(mode) and m[5] >= 1 and m[6] > 0
             and (not executable or bool(mode & 0o111)), "STOCK_FILE")
    else:
        raise Hold("ROLE_SCHEMA")


def absent_acl(error):
    # ENOTSUP/EACCES are not proof that no ACL exists.
    return type(error) is int and error == errno.ENODATA


def no_acl(fd):
    try:
        os.getxattr(fd, "system.posix_acl_access")
    except OSError as error:
        need(absent_acl(error.errno), "STOCK_ACL_UNKNOWN")
        return
    raise Hold("STOCK_ACL_PRESENT")


class Ledger:
    def __init__(self):
        self.slots = []
        self.directories = {}
        self.named = []
        self.files = []
        self.aliases = []
        self.acquire_unknown = False
        self.retired = False
        self.close_known = True
        self.post_known = False
        self.total = 0
        self.hash_calls = 0
        self.hash_bytes = 0
        self.failure_phase = "ROLE_BEGIN"
        self.failure_level = -1

    def phase(self, phase, level=None):
        self.failure_phase = phase
        if level is not None:
            self.failure_level = level

    def hash(self, fd, length):
        result = hash_body(fd, length)
        self.hash_calls += 1
        self.hash_bytes += length
        return result

    def open(self, name, flags, parent=None):
        need(not self.retired and not self.acquire_unknown, "STOCK_ACQUIRE_UNKNOWN")
        need(len(self.slots) < MAX_SLOTS, "STOCK_SLOT_CAP")
        # Pre-reserve, then mark the acquisition unknown until an exact
        # distinct descriptor is recorded. Any failed acquisition blocks
        # subsequent role reads and all positive closure receipts.
        slot = [None]
        self.slots.append(slot)
        self.acquire_unknown = True
        if parent is None:
            fd = os.open(name, flags)
        else:
            fd = os.open(name, flags, dir_fd=parent)
        need(type(fd) is int and fd >= 0
             and all(x[0] != fd for x in self.slots), "STOCK_ACQUIRE_UNKNOWN")
        slot[0] = fd
        self.acquire_unknown = False
        return fd

    def directory(self, path):
        if path in self.directories:
            return self.directories[path][0]
        if path == "/":
            self.phase("DIR_STAT", 0)
            m = mark(os.lstat("/"))
            self.phase("DIR_PROTECT")
            protected(m, "dir")
            self.phase("DIR_ACCESS")
            need(not os.access("/", os.W_OK, effective_ids=True, follow_symlinks=False),
                 "STOCK_WRITABLE")
            self.named.append((path, m))
            self.phase("DIR_OPEN")
            fd = self.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                           | os.O_CLOEXEC)
        else:
            need(absolute(path), "ROLE_SCHEMA")
            parent, name = posixpath.split(path)
            ancestor = self.directory(parent or "/")
            self.phase("DIR_STAT", path.count("/"))
            m = mark(os.stat(name, dir_fd=ancestor, follow_symlinks=False))
            self.phase("DIR_PROTECT")
            protected(m, "dir")
            self.phase("DIR_ACCESS")
            need(not os.access(name, os.W_OK, dir_fd=ancestor, effective_ids=True,
                               follow_symlinks=False), "STOCK_WRITABLE")
            self.named.append((path, m))
            self.phase("DIR_OPEN")
            fd = self.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                           | os.O_CLOEXEC, ancestor)
        self.phase("DIR_FSTAT")
        need(mark(os.fstat(fd)) == m, "STOCK_MARK")
        self.phase("DIR_ACL")
        no_acl(fd)
        self.directories[path] = (fd, m)
        return fd

    def observe(self, spec):
        need(not self.retired and not self.acquire_unknown, "STOCK_ACQUIRE_UNKNOWN")
        self.phase("ROLE_BEGIN", -1)
        spec = fixed_role(spec)
        if spec.directory:
            fd = self.directory(spec.entry)
            self.phase("DIR_FSTAT", spec.entry.count("/"))
            m = mark(os.fstat(fd))
            return {"endpoint": 0, "depth": 0, "directory": True,
                    "mode": stat.S_IMODE(m[2]), "owner": True, "acl_absent": True}
        current = spec.entry
        allowed = (spec.entry, *spec.alternatives)
        seen = []
        alias_rows = []
        while True:
            need(current not in seen and len(seen) <= MAX_ALIAS, "ALIAS_CYCLE")
            seen.append(current)
            parent, name = posixpath.split(current)
            d = self.directory(parent or "/")
            self.phase("FILE_LOOKUP", current.count("/"))
            m = mark(os.stat(name, dir_fd=d, follow_symlinks=False))
            if not stat.S_ISLNK(m[2]):
                break
            need(m[3] == m[4] == 0, "ALIAS_OWNER")
            self.phase("ALIAS_READLINK")
            raw = os.readlink(name, dir_fd=d)
            self.phase("ALIAS_REPEAT")
            need(mark(os.stat(name, dir_fd=d, follow_symlinks=False)) == m,
                 "STOCK_MARK")
            self.aliases.append((current, m, raw))
            alias_rows.append((current, raw))
            current = alias_target(current, raw, allowed, seen)
        self.phase("FILE_PROTECT")
        protected(m, "file", spec.executable)
        # The same bounded stock-role extent is charged for each observed
        # role even if another fixed alias resolves to its exact inode.
        need(m[6] <= spec.cap and self.total <= MAX_TOTAL - m[6], "STOCK_BODY_CAP")
        self.total += m[6]
        self.phase("FILE_ACCESS")
        need(not os.access(name, os.W_OK, dir_fd=d, effective_ids=True,
                           follow_symlinks=False), "STOCK_WRITABLE")
        self.named.append((current, m))
        self.phase("FILE_OPEN")
        fd = self.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                       | os.O_CLOEXEC, d)
        self.phase("FILE_FSTAT")
        need(mark(os.fstat(fd)) == m, "STOCK_MARK")
        self.phase("FILE_ACL")
        no_acl(fd)
        self.phase("FILE_HASH1")
        first = self.hash(fd, m[6])
        self.phase("FILE_SEEK")
        os.lseek(fd, 0, os.SEEK_SET)
        self.phase("FILE_HASH2")
        second = self.hash(fd, m[6])
        need(first == second and mark(os.fstat(fd)) == m, "STOCK_REPEAT")
        need(spec.expected_sha is None or first == spec.expected_sha, "STOCK_PIN")
        self.phase("FILE_POST_STAT")
        need(mark(os.stat(name, dir_fd=d, follow_symlinks=False)) == m, "STOCK_REPEAT")
        self.files.append((fd, current, m, first))
        return {"endpoint": allowed.index(current), "depth": len(seen) - 1,
                "directory": False, "mode": stat.S_IMODE(m[2]),
                "owner": True, "acl_absent": True, "bytes": m[6],
                "sha256": first, "alias_sha256": hashlib.sha256(
                    json.dumps(alias_rows, separators=(",", ":"), ensure_ascii=True).encode("ascii")
                ).hexdigest()}

    def repeat(self):
        need(not self.retired and not self.acquire_unknown, "STOCK_ACQUIRE_UNKNOWN")
        for fd, path, m, digest in self.files:
            need(mark(os.fstat(fd)) == m, "STOCK_REPEAT")
            os.lseek(fd, 0, os.SEEK_SET)
            need(self.hash(fd, m[6]) == digest and mark(os.fstat(fd)) == m,
                 "STOCK_REPEAT")
        for path, (fd, m) in self.directories.items():
            need(mark(os.fstat(fd)) == m and mark(os.lstat(path)) == m, "STOCK_REPEAT")
        for path, m in self.named:
            need(mark(os.lstat(path)) == m and not os.access(
                path, os.W_OK, effective_ids=True, follow_symlinks=False), "STOCK_REPEAT")
        for path, m, raw in self.aliases:
            need(mark(os.lstat(path)) == m and os.readlink(path) == raw, "STOCK_REPEAT")

    def retire(self):
        # All close attempts independent; pop before the sole close, no retry.
        if self.retired:
            return
        self.retired = True
        if self.acquire_unknown:
            self.close_known = False
        for slot in reversed(self.slots):
            fd = slot[0]
            slot[0] = None
            if fd is None:
                continue
            try:
                os.close(fd)
                try:
                    os.fstat(fd)
                except OSError as error:
                    if error.errno != errno.EBADF:
                        self.close_known = False
                else:
                    self.close_known = False
            except BaseException:
                self.close_known = False
        # No positive postclose claim after an unknown acquisition or close.
        # No descriptor is reopened. Only fixed named identities repeat.
        if not self.close_known:
            return
        try:
            for path, m in self.named:
                need(mark(os.lstat(path)) == m and not os.access(
                    path, os.W_OK, effective_ids=True, follow_symlinks=False), "STOCK_POST")
            for path, m, raw in self.aliases:
                need(mark(os.lstat(path)) == m and os.readlink(path) == raw, "STOCK_POST")
        except (OSError, Hold):
            return
        self.post_known = True


def hash_body(fd, length):
    need(type(length) is int and 0 < length <= 256 * MIB, "STOCK_BODY_CAP")
    hash_state = hashlib.sha256()
    remaining = length
    while remaining:
        body = os.read(fd, min(remaining, 65536))
        need(bool(body), "STOCK_EOF")
        hash_state.update(body)
        remaining -= len(body)
    need(os.read(fd, 1) == b"", "STOCK_EOF")
    return hash_state.hexdigest()


def exact_host():
    need(sys.platform == "linux" and os.name == "posix" and os.geteuid() != 0
         and sys.version_info[:3] == (3, 14, 4)
         and threading.current_thread() is threading.main_thread()
         and threading.active_count() == 1
         and os.listdir("/proc/self/task") == [str(os.getpid())], "HOST_PROFILE")
    need(os.environ.get("ImageOS") == IMAGE_OS and os.environ.get("ImageVersion") == IMAGE
         and os.environ.get("RUNNER_OS") == "Linux"
         and os.environ.get("RUNNER_ARCH") == "X64", "HOST_IMAGE")


def inventory():
    """Only for separately admitted exact hosted metadata event."""
    exact_host()
    need(len(ROLES) == 30 and len({r.entry for r in ROLES}) == len(ROLES), "ROLE_ROSTER")
    for role in ROLES:
        fixed_role(role)
    owned = Ledger()
    rows = []
    complete = True
    try:
        # /bin is an explicit known distribution alias; no /bin-derived
        # arbitrary target opens. /usr/bin/sh is the fixed body role.
        bin_mark = mark(os.lstat("/bin"))
        need(stat.S_ISLNK(bin_mark[2]) and bin_mark[3] == bin_mark[4] == 0,
             "SYSTEM_BIN_ALIAS")
        bin_raw = os.readlink("/bin")
        need(alias_target("/bin", bin_raw, ("/usr/bin",), ("/bin",)) == "/usr/bin",
             "SYSTEM_BIN_ALIAS")
        owned.aliases.append(("/bin", bin_mark, bin_raw))
        for ordinal, role in enumerate(ROLES):
            owned.phase("ROLE_BEGIN", -1)
            try:
                row = owned.observe(role)
            except Hold as error:
                complete = False
                row = {"ordinal": ordinal, "state": "HOLD", "reason": error.args[0]}
                if error.args[0] == "STOCK_OWNER":
                    detail = getattr(error, "owner_detail", None)
                    row["diagnostic"] = failure_context(owned.failure_phase, owned.failure_level)
                    if type(detail) is dict:
                        row["diagnostic"].update(detail)
                rows.append(row)
            except OSError as error:
                complete = False
                rows.append({"ordinal": ordinal, "state": "HOLD", "reason": "STOCK_OS",
                             "diagnostic": {**failure_context(owned.failure_phase, owned.failure_level),
                                            "os_class": os_failure(error.errno)}})
            else:
                rows.append({"ordinal": ordinal, "state": "OBSERVED", **row})
            if owned.acquire_unknown:
                complete = False
                break
        if not owned.acquire_unknown:
            owned.repeat()
    except (OSError, Hold):
        complete = False
    finally:
        owned.retire()
    complete = (complete and len(rows) == len(ROLES) and not owned.acquire_unknown
                and owned.close_known and owned.post_known)
    return {"schema": "ram-fixed3-host-stock-observation/1",
            "image": IMAGE, "stock_roles": len(rows),
            "complete_observation": complete, "known_acquire": not owned.acquire_unknown,
            "known_close": owned.close_known,
            "known_postclose": owned.post_known, "charged_bytes": owned.total,
            "complete_hash_calls": owned.hash_calls, "complete_hash_bytes": owned.hash_bytes,
            "rows": rows, "execution_authority": False, "module_closure": False,
            "loader_closure": False, "configure": False, "compiler": False,
            "analyzer": False, "supplier": False}


def main():
    seen = []
    def audit(event, _):
        if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                     "os.fork", "os.forkpty", "ctypes.dlopen") or event.startswith("socket."):
            seen.append(event)
            raise Hold("AUDIT")
    sys.addaudithook(audit)
    try:
        result = inventory()
        need(not seen, "AUDIT")
    except (Hold, OSError) as error:
        reason = error.args[0] if type(error) is Hold else "STOCK_OS"
        print(json.dumps({"state": "HOLD", "reason": reason, "execution_authority": False,
                          "stock_observation": False, "auditDenied": len(seen)},
                         separators=(",", ":"), sort_keys=True))
        return 78
    result["auditDenied"] = len(seen)
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))
    return 0 if result["complete_observation"] else 78


if __name__ == "__main__":
    raise SystemExit(main())
