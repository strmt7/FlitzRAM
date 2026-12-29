"""Original RAM automatic-only private stream/known-direct adapter.

HostOps is the shared injected synchronous custody machine. LinuxBackend
is a separate native-shaped standard-library adapter, never called by the
invented controls. The exact hosted caller must admit the original tools,
argv, cwd, private directory ancestors, source pins and explicit job scope.
No process-group observation, signal, fallback or destructor cleanup.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import resource
import stat
import subprocess
import time

MIB = 1024 * 1024
GIB = 1024 * MIB
DISK_FLOOR = 4 * GIB
STREAM_CHUNK = 64 * 1024


class HostHold(ValueError):
    """Fixed actor-private refusal, no paths, raw streams or credentials."""


def need(ok):
    if not ok:
        raise HostHold("HOST_OWNER")


@dataclass(frozen=True)
class Lane:
    commands: int
    budget: int
    seconds: int
    cpu: int | None
    maximum: int
    exact_file_cap: bool


LANES = {
    "route": Lane(14, 32 * MIB, 45, 30, 4 * MIB, True),
    "material": Lane(1550, 32 * MIB, 20, 20, 2 * MIB, False),
    "calibration": Lane(11, 384 * MIB, 180, None, 16 * MIB, True),
    "analysis": Lane(15, 512 * MIB, 240, 240, 16 * MIB, True),
}


@dataclass
class Slot:
    name: str
    event: str
    raw: object = None
    live: bool = False
    mark: tuple | None = None
    close: object = None
    read: object = None


def guarded(method):
    def wrapped(self, *args, **kwargs):
        need(not self.blocked and not self.finished)
        try:
            return method(self, *args, **kwargs)
        except Exception:
            self.blocked = True
            raise HostHold(self.phase) from None
    return wrapped


def mark(value):
    need(type(value) is tuple and len(value) == 9
         and all(type(item) is int and item >= 0 for item in value)
         and value[1] > 0)
    return value


def root_mark_pair(held, named, uid):
    held = mark(held)
    named = mark(named)
    need(held == named and stat.S_ISDIR(held[2])
         and stat.S_IMODE(held[2]) == 0o700 and held[3] > 0
         and held[4] == uid)
    return held


def file_mark(value, root, uid):
    row = mark(value)
    need(row[0] == root[0] and stat.S_ISREG(row[2])
         and stat.S_IMODE(row[2]) == 0o600 and row[3] == 1
         and row[4] == uid and row[:2] != root[:2])
    return row


def pre_read_mark(value, root, uid, expected, cap, fixed):
    """Admit the exact current held/named role before any body read."""
    need(type(value) is tuple and len(value) == 2
         and type(cap) is int and 0 <= cap <= 16 * MIB
         and type(fixed) is bool)
    old = file_mark(expected, root, uid)
    held, named = (file_mark(item, root, uid) for item in value)
    need(held == named and held[:6] == old[:6]
         and 0 <= held[6] <= cap and (not fixed or held == old))
    return held


class HostOps:
    """One retained private phase, explicit bind, gate calls, explicit finish.

    The caller retains this object before bind and its one exact OwnerGate
    throughout. Raw slots are reserved before acquisition, and every raw
    return is retained before interpretation. Unknown never re-enters.
    """
    def __init__(self, backend, child, phase, root, cwd, uid):
        need(type(phase) is str and phase in LANES and type(uid) is int and uid > 0)
        child.absolute(root)
        child.absolute(cwd)
        need(root != cwd)
        self.backend, self.child = backend, child
        self.lane = LANES[phase]
        self.root, self.cwd, self.uid = root, cwd, uid
        self.root_slot = Slot("", "R")
        self.root_mark = None
        self.root_observation = None
        self.root_dirty = False
        self.bound = self.blocked = self.finished = False
        self.phase = "UNBOUND"
        self.active = None
        self.gate = self.attempt = self.attempt_spec = self.completed = self.last = None
        self.used = self.commands = self.accepted = 0
        self.expected = {}
        self.identities = {}
        self.history = []

    def live_fds(self):
        slots = [self.root_slot]
        if self.active is not None:
            slots += list(self.active["slots"])
        return [slot.raw for slot in slots if slot.live]

    def admit_fd(self, slot):
        need(type(slot.raw) is int and slot.raw >= 0
             and slot.raw not in self.live_fds())
        slot.live = True

    def root_join(self, report, *, initial=False):
        self.root_observation = report
        need(type(report) is tuple and len(report) == 3)
        held, named, names = report
        held = root_mark_pair(held, named, self.uid)
        if initial:
            need(self.root_mark is None and type(names) is tuple and not names)
        else:
            need(names is None and self.root_mark is not None
                 and held[:6] == self.root_mark[:6]
                 and (self.root_dirty or held == self.root_mark))
        self.root_mark = held
        self.root_slot.mark = held
        self.root_dirty = False

    @guarded
    def bind(self, gate):
        self.phase = "ROOT_OPEN"
        need(not self.bound and self.root_slot.raw is None and self.gate is None
             and type(gate) is self.child.OwnerGate and gate.ops is self
             and gate.pending is None and gate.blocked is False and gate.last is None)
        self.gate = gate
        self.root_slot.raw = self.backend.open_root(self.root)
        self.admit_fd(self.root_slot)
        self.phase = "ROOT_VALIDATE"
        self.root_join(self.backend.root_observe(self.root_slot.raw, self.root, True, self.uid), initial=True)
        self.bound = True

    def repeat_root(self):
        self.phase = "ROOT_REPEAT"
        need(self.bound and self.root_slot.live)
        self.root_join(self.backend.root_observe(self.root_slot.raw, self.root, False, self.uid))

    def slot(self, name, event, kind, phase):
        self.phase = phase
        need(self.active is not None and type(name) is str and name)
        slot = Slot(name, event)
        self.active["slots"].append(slot)
        if kind != "reader":
            need(name not in self.identities)
            self.root_dirty = True
        slot.raw = self.backend.open_file(self.root_slot.raw, name, kind, event)
        self.admit_fd(slot)
        return slot

    def observe_file(self, slot, event, phase, *, create=False, expected=None, size=None):
        self.phase = phase
        result = self.backend.file_observe(self.root_slot.raw, slot.name, slot.raw, event)
        self.active["last_mark"] = result
        need(type(result) is tuple and len(result) == 2)
        held, named = (file_mark(item, self.root_mark, self.uid) for item in result)
        need(held == named and (size is None or held[6] == size))
        if create:
            need(slot.name not in self.identities
                 and held[:2] not in self.identities.values())
            self.identities[slot.name] = held[:2]
        else:
            need(self.identities.get(slot.name) == held[:2])
        if expected is not None:
            need(held == expected)
        slot.mark = held
        return held

    def close_slot(self, slot, event, phase):
        self.phase = phase
        need(slot.live and slot.close is None)
        slot.close = self.backend.close(slot.raw, event)
        need(slot.close is True)
        slot.live = False

    def read_slot(self, slot, cap, event, phase, *, exact_input=None, fixed=False):
        self.phase = phase
        need(slot.live and slot.mark is not None)
        raw = self.backend.read_repeat(self.root_slot.raw, slot.name, slot.raw, cap, event,
                                       self.root_mark, self.uid, slot.mark, fixed)
        slot.read = raw
        need(type(raw) is tuple and len(raw) == 6)
        ah, an, first, second, bh, bn = raw
        marks = [file_mark(item, self.root_mark, self.uid) for item in (ah, an, bh, bn)]
        need(all(item == marks[0] for item in marks)
             and marks[0][:6] == slot.mark[:6]
             and self.identities.get(slot.name) == marks[0][:2]
             and 0 <= marks[0][6] <= cap
             and type(first) is bytes and type(second) is bytes
             and len(first) == marks[0][6] and first == second
             and (not fixed or marks[0] == slot.mark)
             and (exact_input is None or first == exact_input))
        slot.mark = marks[0]
        return first

    def exact_last(self, expected):
        value = self.gate.last
        if expected is None:
            need(value is None)
            return
        need(type(value) is tuple and len(value) == len(expected)
             and all(type(item) is type(wanted) for item, wanted in zip(value, expected, strict=True))
             and type(value[1]) is tuple and all(type(item) is str for item in value[1])
             and value == expected)

    def original(self, phase, *, first=False):
        gate = self.gate
        need(type(gate) is self.child.OwnerGate and gate.ops is self and gate.blocked is False
             and type(gate.pending) is dict and gate.pending.get("phase") == phase
             and type(gate.pending.get("spec")) is self.child.Spec)
        pending = gate.pending
        if first:
            need(phase == "CLOCK" and self.attempt is None and self.attempt_spec is None
                 and self.completed is None and self.active is None and self.commands == self.accepted)
            self.exact_last(self.last)
            self.attempt = pending
            self.attempt_spec = pending["spec"]
        else:
            need(pending is self.attempt and pending["spec"] is self.attempt_spec)
        return pending

    @guarded
    def now(self):
        if self.attempt is None:
            self.phase = "GATE_BEGIN"
            self.original("CLOCK", first=True)
        else:
            need(type(self.gate.pending) is dict)
            phase = self.gate.pending.get("phase")
            need(phase in ("OPEN", "PRELAUNCH", "LAUNCH", "WAIT", "READ", "KNOWN_RETIRED"))
            pending = self.original(phase)
            if phase == "KNOWN_RETIRED":
                need(self.active is None and self.completed is not None and pending["close"] is True)
            else:
                a = self.active
                need(a is not None and pending["streams"] is a["streams"])
                if phase == "PRELAUNCH":
                    need(pending["prelaunch"] is None)
                elif phase == "LAUNCH":
                    need(pending["process"] is a["process_wrapper"])
                elif phase == "WAIT":
                    need(pending["wait"] is a["wait"])
                elif phase == "READ":
                    need(pending["read"] is a["read"])
        return self.backend.now()

    @guarded
    def open_streams(self, spec):
        self.phase = "RESERVE"
        pending = self.original("OPEN")
        need(pending["spec"] is spec and pending["streams"] is None
             and self.bound and self.active is None and type(spec) is self.child.Spec
             and self.commands < self.lane.commands
             and spec.cap <= self.lane.maximum and spec.timeout <= self.lane.seconds)
        file_cap = self.lane.maximum if self.lane.exact_file_cap else max(spec.cap + 1, 1024)
        data = b"" if spec.input_bytes is None else spec.input_bytes
        reserve = len(data) + 2 * file_cap
        self.active = {"spec": spec, "file_cap": file_cap, "data": data,
                       "reserve": reserve, "slots": [], "streams": None,
                       "process": None, "wait": None, "read": None,
                       "last_mark": None, "free": None, "prepared": None,
                       "charge": None}
        a = self.active
        need(0 <= self.used <= self.lane.budget and reserve <= self.lane.budget - self.used)
        a["free"] = self.backend.free(self.root_slot.raw, "Q")
        need(type(a["free"]) is int and a["free"] >= DISK_FLOOR + reserve)
        stem = f"command-{self.commands:04d}-"
        self.repeat_root()
        writer = self.slot(stem + "stdin", "IW", "writer", "INPUT_WRITE_OPEN")
        self.observe_file(writer, "IM", "INPUT_WRITE_MARK", create=True, size=0)
        self.phase = "INPUT_WRITE"
        a["written"] = self.backend.write(writer.raw, data)
        need(type(a["written"]) is int and a["written"] == len(data))
        written = self.observe_file(writer, "IP", "INPUT_WRITE_POST", size=len(data))
        self.close_slot(writer, "IC", "INPUT_WRITER_CLOSE")
        self.repeat_root()
        reader = self.slot(writer.name, "IR", "reader", "INPUT_READ_OPEN")
        self.observe_file(reader, "IJ", "INPUT_READ_MARK", expected=written)
        self.read_slot(reader, len(data), "IB", "INPUT_READ_REPEAT", exact_input=data, fixed=True)
        self.phase = "INPUT_SEEK"
        a["seek"] = self.backend.seek_start(reader.raw)
        need(type(a["seek"]) is int and a["seek"] == 0)
        self.repeat_root()
        stdout = self.slot(stem + "stdout", "OW", "output", "STDOUT_OPEN")
        self.observe_file(stdout, "OM", "STDOUT_MARK", create=True, size=0)
        self.repeat_root()
        stderr = self.slot(stem + "stderr", "EW", "output", "STDERR_OPEN")
        self.observe_file(stderr, "EM", "STDERR_MARK", create=True, size=0)
        a["reader"], a["stdout"], a["stderr"] = reader, stdout, stderr
        a["streams"] = self.child.Streams(None if spec.input_bytes is None else reader, stdout, stderr)
        self.phase = "STREAMS_READY"
        return a["streams"]

    @guarded
    def before_launch(self):
        pending = self.original("PRELAUNCH")
        need(self.active is not None and self.phase == "STREAMS_READY")
        a = self.active
        need(pending["streams"] is a["streams"] and pending["prelaunch"] is None)
        self.repeat_root()
        self.phase = "PRELAUNCH"
        # All physical checks and metadata precede the exact helper scope
        # check. Only OwnerGate's monotonic clock and in-memory identity
        # checks occur between that return and the sole Popen.
        slots = tuple((a[name].name, a[name].raw, a[name].mark)
                      for name in ("reader", "stdout", "stderr"))
        a["prepared"] = self.backend.before_launch(
            a["spec"], self.cwd, self.root_slot.raw, self.root_mark, self.uid,
            slots, a["file_cap"], self.lane.cpu)
        need(a["prepared"] is None)
        return None

    @guarded
    def launch(self, spec, streams):
        pending = self.original("LAUNCH")
        need(self.active is not None and self.phase == "PRELAUNCH")
        a = self.active
        need(spec is a["spec"] is pending["spec"] and streams is a["streams"] is pending["streams"]
             and pending["prelaunch"] is None and pending["process"] is None and a["process"] is None)
        self.phase = "LAUNCH"
        a["process"] = self.backend.launch(spec)
        need(a["process"] is not None)
        a["process_wrapper"] = self.child.Process(a["process"])
        return a["process_wrapper"]

    @guarded
    def wait_natural(self, process, until):
        pending = self.original("WAIT")
        need(self.active is not None and self.phase == "LAUNCH")
        a = self.active
        self.phase = "WAIT"
        need(process is a["process_wrapper"] is pending["process"] and process.raw is a["process"]
             and pending["streams"] is a["streams"] and pending["wait"] is None)
        a["wait"] = self.backend.wait_natural(process.raw, until)
        raw = a["wait"]
        need(type(raw) is tuple and len(raw) == 2 and type(raw[0]) is int
             and 0 <= raw[0] <= 255 and type(raw[1]) is dict
             and len(raw[1]) == 3 and all(type(key) is str for key in raw[1])
             and set(raw[1]) == {"pidfdObservation", "knownDirectClose", "descendants"}
             and raw[1]["pidfdObservation"] is True and raw[1]["knownDirectClose"] is True
             and type(raw[1]["descendants"]) is str and raw[1]["descendants"] == "UNASSESSED")
        self.phase = "WAITED"
        return raw

    @guarded
    def read_streams(self, streams, cap):
        pending = self.original("READ")
        need(self.active is not None and self.phase == "WAITED")
        a = self.active
        need(streams is a["streams"] is pending["streams"] and type(cap) is int and cap == a["spec"].cap
             and pending["wait"] is a["wait"] and pending["read"] is None)
        self.repeat_root()
        self.read_slot(a["reader"], len(a["data"]), "IT", "INPUT_POST", exact_input=a["data"], fixed=True)
        out = self.read_slot(a["stdout"], cap, "OR", "STDOUT_READ")
        err = self.read_slot(a["stderr"], cap, "ER", "STDERR_READ")
        a["read"] = (out, err)
        self.phase = "READ"
        return a["read"]

    @guarded
    def close_streams(self, streams):
        pending = self.original("CLOSE")
        need(self.active is not None and self.phase == "READ")
        a = self.active
        need(streams is a["streams"] is pending["streams"]
             and pending["read"] is a["read"] and pending["close"] is None)
        for name, event, phase in (
            ("stderr", "EC", "STDERR_CLOSE"), ("stdout", "OC", "STDOUT_CLOSE"),
            ("reader", "RC", "STDIN_CLOSE"),
        ):
            self.close_slot(a[name], event, phase)
        self.repeat_root()
        self.phase = "POST_CLOSE_DISK"
        a["charge"] = len(a["data"]) + sum(len(body) for body in a["read"])
        need(a["charge"] <= a["reserve"] and a["charge"] <= self.lane.budget - self.used
             and not any(slot.live for slot in a["slots"]))
        a["post_free"] = self.backend.free(self.root_slot.raw, "D")
        need(type(a["post_free"]) is int and a["post_free"] >= DISK_FLOOR)
        for name in ("reader", "stdout", "stderr"):
            slot = a[name]
            need(slot.name not in self.expected)
            self.expected[slot.name] = slot.mark
        self.used += a["charge"]
        self.commands += 1
        rc, evidence = a["wait"]
        out, err = (self.child.identity(body) for body in a["read"])
        self.completed = (self.child.SCHEMA, a["spec"].argv, rc, "natural", True,
                          evidence["pidfdObservation"], evidence["knownDirectClose"],
                          evidence["descendants"], out["bytes"], out["sha256"],
                          err["bytes"], err["sha256"])
        self.history.append((self.commands, a["charge"], tuple(
            (slot.name, slot.event, slot.raw, slot.mark, slot.close) for slot in a["slots"])))
        # Pure in-memory backend duplicate release only after known retirement.
        self.backend.known_release(a["spec"], a["process"])
        self.active = None
        self.phase = "KNOWN_RETIRED"
        return True

    @guarded
    def accept(self, gate):
        """One known return from the same original gate; no raw owner action."""
        self.phase = "ACCEPTANCE"
        need(type(gate) is self.child.OwnerGate and gate is self.gate and gate.ops is self
             and self.active is None and self.attempt is not None and self.attempt_spec is not None
             and self.completed is not None and self.attempt["close"] is True
             and gate.pending is None and gate.blocked is (self.completed[2] != 0)
             and self.commands == self.accepted + 1)
        self.exact_last(self.completed)
        self.last = self.completed
        self.completed = self.attempt = self.attempt_spec = None
        self.accepted += 1
        self.phase = "ACCEPTED"

    @guarded
    def finish(self, gate):
        self.phase = "FINAL_INVENTORY"
        need(self.bound and self.active is None and type(gate) is self.child.OwnerGate
             and gate is self.gate and gate.ops is self and gate.pending is None
             and self.attempt is None and self.attempt_spec is None and self.completed is None
             and self.commands == self.accepted > 0 and self.last is not None
             and gate.blocked is (self.last[2] != 0)
             and len(self.expected) == 3 * self.commands
             and len(self.expected) <= 3 * self.lane.commands and not self.root_dirty)
        self.exact_last(self.last)
        expected = tuple(sorted(self.expected.items()))
        self.final_observation = self.backend.inventory(
            self.root_slot.raw, self.root, 3 * self.lane.commands,
            self.root_mark, self.uid, expected)
        value = self.final_observation
        need(type(value) is tuple and len(value) == 2)
        self.root_join(value[0])
        rows = value[1]
        need(type(rows) is tuple and len(rows) == len(self.expected)
             and all(type(row) is tuple and len(row) == 2 and type(row[0]) is str for row in rows)
             and tuple(name for name, _ in rows) == tuple(sorted(self.expected)))
        for name, current in rows:
            need(file_mark(current, self.root_mark, self.uid) == self.expected[name])
        self.close_slot(self.root_slot, "Z", "ROOT_CLOSE")
        self.finished = True
        self.phase = "FINISHED"
        return {"commands": self.commands, "stream_paths": len(self.expected),
                "bytes": self.used, "known_root_close": True, "descendants": "UNASSESSED"}


class LinuxBackend:
    """Prospective exact standard-library realization; no automatic use.

    The caller must pass the separately pinned known-direct helper module.
    Only fixed private root/file names and the reviewed actor's exact
    immutable Spec reach these methods. No network or tool acquisition.
    This is not a filesystem sandbox or descendant-retirement proof.
    """
    def __init__(self, direct):
        self.direct = direct
        self.prepared = None
        self.process = None
        self.read_pending = []
        self.observations = []

    @staticmethod
    def stamp(info):
        return tuple(getattr(info, name) for name in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
            "st_size", "st_ctime_ns", "st_mtime_ns"))

    def names(self, fd, cap):
        # The exact CPython runtime owns the managed iterator and its
        # duplicated directory stream; normal exhaustion closes/rewinds it.
        # On refusal retain the iterator, no explicit close or retry. This
        # is managed observation only, not a raw libc close assertion.
        pending = {"iterator": None, "names": [], "exhausted": False}
        self.observations.append(pending)
        pending["iterator"] = os.scandir(fd)
        for entry in pending["iterator"]:
            need(len(pending["names"]) < cap)
            pending["names"].append(entry.name)
        pending["exhausted"] = True
        return tuple(sorted(pending["names"]))

    @staticmethod
    def open_root(root):
        return os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def observe_pair(self, fd, name, directory=None):
        pending = {"fd": fd, "name": name, "held": None, "named": None}
        self.observations.append(pending)
        pending["held"] = os.fstat(fd)
        pending["named"] = os.stat(name, dir_fd=directory, follow_symlinks=False)
        return self.stamp(pending["held"]), self.stamp(pending["named"])

    def root_observe(self, fd, root, initial, uid):
        held, named = self.observe_pair(fd, root)
        names = None
        if initial:
            root_mark_pair(held, named, uid)
            names = self.names(fd, 1)
            need(not names and self.observe_pair(fd, root) == (held, named))
        return held, named, names

    @staticmethod
    def free(fd, _event):
        info = os.fstatvfs(fd)
        need(type(info.f_bavail) is int and type(info.f_frsize) is int
             and info.f_bavail >= 0 and info.f_frsize > 0)
        return info.f_bavail * info.f_frsize

    @staticmethod
    def open_file(root, name, kind, _event):
        common = os.O_NOFOLLOW | os.O_CLOEXEC
        if kind == "writer":
            flags = common | os.O_WRONLY | os.O_CREAT | os.O_EXCL
        elif kind == "reader":
            flags = common | os.O_RDONLY | os.O_NONBLOCK
        else:
            need(kind == "output")
            flags = common | os.O_RDWR | os.O_CREAT | os.O_EXCL
        return os.open(name, flags, 0o600, dir_fd=root)

    def file_observe(self, root, name, fd, _event):
        return self.observe_pair(fd, name, root)

    @staticmethod
    def write(fd, body):
        return os.write(fd, body)

    @staticmethod
    def seek_start(fd):
        return os.lseek(fd, 0, os.SEEK_SET)

    @staticmethod
    def now():
        return time.monotonic()

    @staticmethod
    def close(fd, _event):
        os.close(fd)
        return True

    def read_repeat(self, root, name, fd, cap, event, root_mark, uid, expected, fixed):
        pending = {"event": event, "before": None, "chunks": [], "bodies": [], "after": None}
        self.read_pending.append(pending)
        before = self.file_observe(root, name, fd, event)
        pending["before"] = before
        admitted = pre_read_mark(before, root_mark, uid, expected, cap, fixed)
        size = admitted[6]
        for _ in range(2):
            pieces = []
            pending["chunks"].append(pieces)
            offset = 0
            while offset < size:
                raw = os.pread(fd, min(STREAM_CHUNK, size - offset), offset)
                pieces.append(raw)
                need(type(raw) is bytes and 0 < len(raw) <= size - offset)
                offset += len(raw)
            eof = os.pread(fd, 1, size)
            pending["chunks"].append((eof,))
            need(not eof)
            pending["bodies"].append(b"".join(pieces))
        pending["after"] = self.file_observe(root, name, fd, event)
        return (*before, *pending["bodies"], *pending["after"])

    def before_launch(self, spec, cwd, root, root_mark, uid, slots, file_cap, cpu):
        need(self.prepared is None and self.process is None
             and type(file_cap) is int and 0 < file_cap <= 16 * MIB
             and (cpu is None or type(cpu) is int and cpu in (20, 30, 240))
             and type(slots) is tuple and len(slots) == 3)
        fds = []
        for name, fd, expected in slots:
            pre_read_mark(self.file_observe(root, name, fd, "H"),
                          root_mark, uid, expected, expected[6], True)
            fds.append(fd)
        stdin, stdout, stderr = fds

        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_cap, file_cap))
            if cpu is not None:
                resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))

        self.prepared = (spec, {
            "args": list(spec.argv), "cwd": cwd, "env": dict(spec.environment),
            "stdin": stdin, "stdout": stdout, "stderr": stderr,
            "shell": False, "close_fds": True, "start_new_session": True,
            "preexec_fn": limits,
        })
        return self.direct.before_launch()

    def launch(self, spec):
        need(self.prepared is not None and self.prepared[0] is spec and self.process is None)
        self.process = subprocess.Popen(**self.prepared[1])
        need(type(self.process) is subprocess.Popen)
        return self.process

    def wait_natural(self, process, until):
        need(process is self.process)
        return self.direct.wait_natural(process, until)

    def known_release(self, spec, process):
        need(self.prepared is not None and self.prepared[0] is spec and self.process is process)
        self.prepared = None
        self.process = None
        self.read_pending = []
        self.observations = []

    def inventory(self, fd, root, cap, root_mark, uid, expected):
        before = self.root_observe(fd, root, False, uid)
        need(before == (root_mark, root_mark, None))
        names = self.names(fd, cap)
        need(names == tuple(name for name, _ in expected))
        pending = {"inventory": names, "named": []}
        self.observations.append(pending)
        rows = []
        for name, wanted in expected:
            raw = os.stat(name, dir_fd=fd, follow_symlinks=False)
            pending["named"].append((name, raw))
            observed = file_mark(self.stamp(raw), root_mark, uid)
            need(observed == wanted)
            rows.append((name, observed))
        need(self.root_observe(fd, root, False, uid) == before)
        return before, tuple(rows)
