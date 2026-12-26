"""Standalone authored A8 research witness; no user input or product operation."""

import hashlib
import os
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

CHUNK = 65536
CORPUS_BYTES = 69664768
CORPUS_SHA256 = "4713804deb91f02c2bcdf7a9b2f11564c92e8cf3695a8060ab02d39912fed96c"
MARKER_BYTES = 1842
MARKER_SHA256 = "5bcdb6b11e6fe261420a9f222785cfa31ff769967520c10ce7e6210f50bdf6e0"
FIXTURES = (
    (256, "080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"),
    (256, "b197a7db6eb2c9f4cb2d0e36e3ba1c9e86a88abea9ff9fadf493fccadf550ecf"),
    (256, "6c26d9d411a30407f79c0dcde79b11cc3016f5a4f1e4b7aac8755266bbbf8e81"),
    (256, "fe4a5facd19d39007b42f960d22e880534fc081395c51bf812b22f6e9515a24c"),
    (32, "01d5cf0749932b09fb3d8435001cf019c21c8baac93e0e4adaa86a22ddbe4ded"),
    (7, "604d511481549b8af7cf0932f018b304996d72e7e9fc7c667c3ddda910f356c9"),
)


def require(condition):
    if not condition:
        raise ValueError("fixed standalone witness refusal")


def tick(deadline):
    require(time.monotonic() < deadline)


def corpus_chunk(case, j):
    if case == 0:
        return bytes(CHUNK)
    if case == 1:
        return bytes(((i % 16) * 7 + 19) & 255 for i in range(CHUNK))
    if case == 2:
        f = j % 4
        return bytes(
            (f + 1 if i == 0 else (f * 11 + (i % 16) * 3 + (i // 4096) * 17) & 255)
            for i in range(CHUNK)
        )
    if case == 3:
        return bytes((j, j ^ 0xA5)) + bytes(CHUNK - 2)
    if case == 4:
        state = (0x6D2B79F5 ^ ((j + 1) * 0x9E3779B9)) & 0xFFFFFFFF
        require(state != 0)
        data = bytearray(CHUNK)
        for k in range(CHUNK):
            state = (state ^ (state << 13)) & 0xFFFFFFFF
            state ^= state >> 17
            state = (state ^ (state << 5)) & 0xFFFFFFFF
            data[k] = state & 255
        return bytes(data)
    require(case == 5 and 0 <= j < 7)
    data = bytearray(CHUNK)
    data[123] = (1, 2, 3, 4, 5, 5, 1)[j]
    return bytes(data)


def stamp(row):
    return (
        row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid,
        row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns,
    )


def ordinary(path, *, mode=None, extent=None):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    row = path.lstat()
    require(
        stat.S_ISREG(row.st_mode) and row.st_nlink == 1
        and row.st_uid == os.geteuid() and row.st_gid == os.getegid()
        and not row.st_mode & 0o7022
    )
    if mode is not None:
        require(stat.S_IMODE(row.st_mode) == mode)
    if extent is not None:
        require(row.st_size == extent)
    return row


def write_exact(fd, body):
    position = 0
    while position < len(body):
        count = os.write(fd, body[position:])
        require(0 < count <= len(body) - position)
        position += count


def read_exact_chunk(fd):
    body = bytearray()
    while len(body) < CHUNK:
        part = os.read(fd, CHUNK - len(body))
        require(part)
        body.extend(part)
    return bytes(body)


def generate(path):
    require(not os.path.lexists(path))
    deadline = time.monotonic() + 180
    total = 0
    overall = hashlib.sha256()
    fd = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400
    )
    try:
        initial = stamp(os.fstat(fd))
        require(initial == stamp(ordinary(path, mode=0o400, extent=0)))
        for case, (chunks, expected) in enumerate(FIXTURES):
            section = hashlib.sha256()
            for ordinal in range(chunks):
                tick(deadline)
                body = corpus_chunk(case, ordinal)
                require(len(body) == CHUNK and total + CHUNK <= CORPUS_BYTES)
                write_exact(fd, body)
                total += CHUNK
                overall.update(body)
                section.update(body)
            require(section.hexdigest() == expected)
        final = stamp(os.fstat(fd))
        require(
            final[:6] == initial[:6] and final[6] == total == CORPUS_BYTES
            and final == stamp(ordinary(path, mode=0o400, extent=CORPUS_BYTES))
            and os.lseek(fd, 0, os.SEEK_CUR) == total
            and overall.hexdigest() == CORPUS_SHA256
        )
    finally:
        os.close(fd)


def verify_corpus(path, fd, mark, offset):
    require(
        stamp(os.fstat(fd)) == mark == stamp(ordinary(path, mode=0o400, extent=CORPUS_BYTES))
        and os.lseek(fd, 0, os.SEEK_CUR) == offset
        and os.lseek(fd, 0, os.SEEK_SET) == 0
    )
    deadline = time.monotonic() + 180
    overall = hashlib.sha256()
    total = 0
    for chunks, expected in FIXTURES:
        section = hashlib.sha256()
        for _ in range(chunks):
            tick(deadline)
            body = read_exact_chunk(fd)
            total += len(body)
            require(total <= CORPUS_BYTES)
            overall.update(body)
            section.update(body)
        require(section.hexdigest() == expected)
    require(
        total == CORPUS_BYTES and os.read(fd, 1) == b""
        and overall.hexdigest() == CORPUS_SHA256
        and stamp(os.fstat(fd)) == mark == stamp(path.lstat())
        and os.lseek(fd, 0, os.SEEK_SET) == 0
    )


def executable_pin(path):
    row = ordinary(path)
    require(0 < row.st_size <= 16 * 1024 * 1024 and row.st_mode & stat.S_IXUSR)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(row))
        state = hashlib.sha256()
        count = 0
        while body := os.read(fd, CHUNK):
            count += len(body)
            require(count <= row.st_size)
            state.update(body)
        require(count == row.st_size and stamp(os.fstat(fd)) == stamp(row) == stamp(path.lstat()))
        return stamp(row), state.hexdigest()
    finally:
        os.close(fd)


def child_limits(seconds):
    # Do not constrain virtual address space: ASan reserves shadow addresses.
    for role, limit in (
        (resource.RLIMIT_CPU, seconds),
        (resource.RLIMIT_FSIZE, 64 * 1024 * 1024),
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_NOFILE, 64),
        (resource.RLIMIT_NPROC, 0),
    ):
        resource.setrlimit(role, (limit, limit))


def group_absent(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False
    return False


def direct(exe, handle, profile):
    seconds = 900 if profile == "san" else 600
    environment = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    if profile == "san":
        environment.update(
            ASAN_OPTIONS="detect_leaks=0:halt_on_error=1",
            UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1",
        )
    with os.scandir("/proc/self/task") as tasks:
        first = next(tasks, None)
        require(first is not None and first.name == str(os.getpid()) and next(tasks, None) is None)
    deadline = time.monotonic() + seconds
    child = None
    pidfd = None
    eof = set()
    raw = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": 8192, "stderr": 4096}
    natural = False
    with selectors.DefaultSelector() as mux:
        try:
            child = subprocess.Popen(
                [str(exe)], executable=str(exe), stdin=handle, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=str(exe.parent), env=environment,
                start_new_session=True, close_fds=True,
                preexec_fn=lambda: child_limits(seconds),
            )
            pidfd = os.pidfd_open(child.pid, 0)
            for name in raw:
                pipe = getattr(child, name)
                require(pipe is not None)
                os.set_blocking(pipe.fileno(), False)
                mux.register(pipe, selectors.EVENT_READ, name)
            while mux.get_map():
                tick(deadline)
                for key, _ in mux.select(min(0.1, deadline - time.monotonic())):
                    name = key.data
                    block = os.read(key.fileobj.fileno(), min(CHUNK, limits[name] + 1 - len(raw[name])))
                    if block:
                        raw[name].extend(block)
                        require(len(raw[name]) <= limits[name])
                    else:
                        eof.add(name)
                        mux.unregister(key.fileobj)
            tick(deadline)
            child.wait(timeout=deadline - time.monotonic())
            natural = True
        except Exception:
            # Unknown or failed direct: never start a successor or export
            # raw streams. Only the exact owned direct may be signalled.
            if child is not None and child.returncode is None:
                try:
                    if pidfd is not None:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    else:
                        child.kill()
                except OSError:
                    pass
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if pidfd is not None:
                os.close(pidfd)
            if child is not None:
                for pipe in (child.stdout, child.stderr):
                    if pipe is not None:
                        pipe.close()
    require(
        natural and child is not None and child.returncode == 0
        and group_absent(child.pid) and eof == set(raw)
        and len(raw["stdout"]) == MARKER_BYTES and not raw["stderr"]
        and hashlib.sha256(raw["stdout"]).hexdigest() == MARKER_SHA256
    )
    return bytes(raw["stdout"])


def main():
    require(
        len(sys.argv) == 3 and sys.flags.isolated and sys.flags.no_site
        and sys.flags.dont_write_bytecode and sys.argv[2] in ("strict", "san")
        and os.geteuid() == os.getuid() != 0 and os.getegid() == os.getgid()
    )
    executable = Path(sys.argv[1])
    require(executable.name == "flitz_ram_a8_dedup_fixture")
    directory = executable.parent
    require(
        directory.name == "private-fixture" and directory.resolve(strict=True) == directory
        and Path.cwd().resolve(strict=True) == directory
    )
    row = directory.lstat()
    require(
        stat.S_ISDIR(row.st_mode) and stat.S_IMODE(row.st_mode) == 0o700
        and row.st_uid == os.geteuid() and row.st_gid == os.getegid()
    )
    os.umask(0o077)
    corpus = directory / "corpus.bin"
    require(not os.path.lexists(corpus))
    free = os.statvfs(directory)
    require(free.f_bavail * free.f_frsize >= CORPUS_BYTES + 128 * 1024 * 1024)
    image = executable_pin(executable)
    generate(corpus)
    mark = stamp(ordinary(corpus, mode=0o400, extent=CORPUS_BYTES))
    fd = os.open(corpus, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        verify_corpus(corpus, fd, mark, 0)
        raw = direct(executable, fd, sys.argv[2])
        verify_corpus(corpus, fd, mark, CORPUS_BYTES)
        require(executable_pin(executable) == image)
    finally:
        os.close(fd)
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.write(
        b"FLITZ_RAM_A8_STANDALONE PASS exact_reference_marker=YES "
        b"synthetic_only=YES physical=NO timing=NO product=NO\n"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("FLITZ_RAM_A8_STANDALONE HOLD successor=NO", flush=True)
        raise SystemExit(78) from None
