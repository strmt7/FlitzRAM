"""Original inert direct-child and held-report custody model.

No OS calls, process launch, descriptor operations, file access, scanner,
network or upload. A separately qualified parent observes real operations and
uses this model only as a fail-closed join. Its typed inputs are not proof of
native truth, source rights or full descendant containment.
"""

import contextlib
import hashlib
import stat
from dataclasses import dataclass

MAX_TICK = (1 << 63) - 1
MAX_DIRECT_SPAN = 240_000_000  # integer microseconds; synthetic clock only
MAX_UNIT_SPAN = 600_000_000
MAX_CAPTURE = 32 * 1024 * 1024
MAX_DEPENDENCY = 4 * 1024 * 1024
MAX_REPORT = 2 * 1024 * 1024
MAX_FDS = 64
MAX_FD = (1 << 31) - 1
SHA256_EMPTY = hashlib.sha256(b"").hexdigest()


class Hold(ValueError):
    """Fixed typed refusal; never a positive retirement or output receipt."""


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def fd_number(value):
    return integer(value, 3, MAX_FD)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return (len(raw), digest(raw))


def pin(value, cap):
    return (
        type(value) is tuple
        and len(value) == 2
        and integer(value[0], 0, cap)
        and type(value[1]) is str
        and len(value[1]) == 64
        and all(ch in "0123456789abcdef" for ch in value[1])
    )


def mark(value, cap):
    # dev, ino, mode, uid, gid, nlink, size, ctime_ns, mtime_ns.
    return (
        type(value) is tuple
        and len(value) == 9
        and all(integer(v, 0, (1 << 64) - 1) for v in value)
        and value[1] > 0
        and value[2] == stat.S_IFREG | 0o600
        and value[5] == 1
        and integer(value[6], 1, cap)
    )


@dataclass(eq=False)
class Slot:
    role: str
    state: str = "ACQUIRE_RESERVED"
    raw: int | None = None
    retirement: object | None = None


class Owner:
    """Preallocated typed FD ledger; retire only individually known slots."""

    def __init__(self, borrowed, start, deadline):
        self.hold = None
        self.slots = {}
        self.now = 0
        self.deadline = 0
        self.need(
            type(borrowed) is tuple
            and len(borrowed) <= 16
            and all(fd_number(v) for v in borrowed)
            and len(set(borrowed)) == len(borrowed),
            "BORROWED_ROSTER",
        )
        self.need(
            integer(start, 0, MAX_TICK) and integer(deadline, 0, MAX_TICK) and 0 < deadline - start <= MAX_DIRECT_SPAN,
            "CLOCK",
        )
        self.now, self.deadline = start, deadline
        for index, value in enumerate(borrowed):
            slot = Slot("borrowed-" + str(index), "BORROWED", value)
            self.slots[slot.role] = slot

    def need(self, value, reason):
        if not value:
            if self.hold is None:
                self.hold = reason
            raise Hold(self.hold)

    def active(self):
        self.need(self.hold is None, "STICKY_HOLD")

    def clock(self, value):
        self.need(integer(value, self.now, MAX_TICK), "CLOCK")
        self.now = value
        self.need(value < self.deadline, "DEADLINE")

    def reserve(self, role):
        self.active()
        self.need(
            type(role) is str
            and role in ("stdout", "stderr", "pidfd", "file")
            and role not in self.slots
            and len(self.slots) < MAX_FDS,
            "SLOT_RESERVATION",
        )
        slot = Slot(role)
        self.slots[role] = slot
        return slot

    def owns(self, slot):
        return type(slot) is Slot and any(slot is value for value in self.slots.values())

    def acquired(self, slot, raw):
        # A known returned descriptor is retained before deadline or metadata
        # validation. On alias both numeric owners become ambiguous.
        self.need(self.owns(slot) and slot.state == "ACQUIRE_RESERVED", "ACQUIRE_ORDER")
        if not fd_number(raw):
            slot.state = "ACQUIRE_UNKNOWN"
            self.need(False, "ACQUIRE_UNKNOWN")
        slot.raw = raw
        aliases = [
            other
            for other in self.slots.values()
            if other is not slot and other.raw == raw and other.state != "RETIRED"
        ]
        if aliases:
            slot.state = "AMBIGUOUS"
            for other in aliases:
                other.state = "AMBIGUOUS"
            self.need(False, "FD_ALIAS")
        slot.state = "LIVE"

    def consume_unknown(self, slot):
        self.need(self.owns(slot) and slot.state == "ACQUIRE_RESERVED", "ACQUIRE_ORDER")
        slot.state = "ACQUIRE_UNKNOWN"
        self.need(False, "ACQUIRE_UNKNOWN")

    def live(self, slot):
        self.active()
        self.need(self.owns(slot) and slot.state == "LIVE" and fd_number(slot.raw), "LIVE_OWNER")
        return slot.raw

    def reserve_retire(self, slot):
        # Known independent owners may retire after an unrelated HOLD.
        self.need(self.owns(slot) and slot.state == "LIVE" and fd_number(slot.raw), "RETIRE_ORDER")
        slot.state = "RETIRE_RESERVED"
        token = object()
        slot.retirement = token
        return token

    def retired(self, slot, token, raw, close_ok, ebadf):
        self.need(self.owns(slot) and slot.state == "RETIRE_RESERVED", "RETIRE_ORDER")
        if (
            token is not slot.retirement
            or not fd_number(raw)
            or raw != slot.raw
            or close_ok is not True
            or ebadf is not True
        ):
            slot.state = "RETIRE_UNKNOWN"
            self.need(False, "RETIRE_UNKNOWN")
        slot.state = "RETIRED"

    def exact_owned(self, roles, state):
        self.active()
        self.need(
            type(roles) is tuple
            and all(type(role) is str for role in roles)
            and type(state) is str
            and state in ("LIVE", "RETIRED")
            and {role for role in self.slots if not role.startswith("borrowed-")} == set(roles)
            and all(self.slots[role].state == state and fd_number(self.slots[role].raw) for role in roles),
            "EXACT_OWNER_ROSTER",
        )
        return True

    def final(self):
        self.active()
        self.need(all(x.state in ("RETIRED", "BORROWED") for x in self.slots.values()), "OPEN_OWNER")
        return True

    def retained(self):
        # Numeric values are private test evidence, never public route output.
        return tuple((x.role, x.state, x.raw) for x in self.slots.values())


class Direct:
    """Inert proof join for one fixed direct child and two captured streams.

    No signal or numeric PID/group query is modeled as a success. The parent
    must use a real unreaped pidfd/WNOWAIT relationship before the one natural
    wait/reap, handle containment separately, and never retry an unknown.
    """

    def __init__(self, role, borrowed, start, deadline):
        self.owner = Owner(borrowed, start, deadline)
        self.owner.need(type(role) is str and role in ("dependency", "analyzer"), "DIRECT_ROLE")
        self.role = role
        self.phase = "NEW"
        self.launch = None
        self.proc = None
        self.pid = None
        self.pidfd = None
        self.stdout = None
        self.stderr = None
        self.capture = {
            "stdout": {"count": 0, "sha": hashlib.sha256(), "eof": False},
            "stderr": {"count": 0, "sha": hashlib.sha256(), "eof": False},
        }
        self.status = None
        self.reap = None

    def begin(self, tick):
        self.owner.active()
        self.owner.need(self.phase == "NEW", "LAUNCH_ORDER")
        self.owner.clock(tick)
        self.stdout = self.owner.reserve("stdout")
        self.stderr = self.owner.reserve("stderr")
        self.phase = "LAUNCH_RESERVED"
        self.launch = object()
        return self.launch

    def returned(self, ticket, proc, pid, stdout, stderr, tick):
        self.owner.need(self.phase == "LAUNCH_RESERVED", "LAUNCH_ORDER")
        if ticket is not self.launch or type(proc) is not object or not integer(pid, 1, MAX_FD):
            self.phase = "LAUNCH_UNKNOWN"
            self.owner.need(False, "LAUNCH_UNKNOWN")
        self.proc, self.pid = proc, pid
        self.phase = "CHILD_BOUND"
        # Reserve both before launch; admit each exact returned descriptor.
        # If either observation is unknown, never launch another process.
        try:
            self.owner.acquired(self.stdout, stdout)
        except Hold:
            # Preserve the second returned numeric value and fence aliases.
            # No additional native operation is authorized by this branch.
            with contextlib.suppress(Hold):
                self.owner.acquired(self.stderr, stderr)
            raise
        self.owner.acquired(self.stderr, stderr)
        self.owner.clock(tick)

    def launch_unknown(self, ticket):
        self.owner.need(self.phase == "LAUNCH_RESERVED", "LAUNCH_ORDER")
        self.phase = "LAUNCH_UNKNOWN"
        self.owner.need(ticket is self.launch, "LAUNCH_OWNER")
        self.owner.need(False, "LAUNCH_UNKNOWN")

    def begin_pidfd(self, tick):
        self.owner.active()
        self.owner.need(self.phase == "CHILD_BOUND" and self.proc is not None, "PIDFD_ORDER")
        self.owner.clock(tick)
        self.pidfd = self.owner.reserve("pidfd")
        self.phase = "PIDFD_RESERVED"
        return self.pidfd

    def pidfd_returned(self, ticket, raw, tick):
        self.owner.need(self.phase == "PIDFD_RESERVED", "PIDFD_ORDER")
        if ticket is not self.pidfd:
            self.phase = "PIDFD_UNKNOWN"
            self.owner.consume_unknown(self.pidfd)
        self.owner.acquired(self.pidfd, raw)
        self.phase = "CAPTURE"
        self.owner.clock(tick)

    def pidfd_unknown(self, ticket):
        self.owner.need(self.phase == "PIDFD_RESERVED", "PIDFD_ORDER")
        self.phase = "PIDFD_UNKNOWN"
        # A refused result cannot permit a later second acquisition.
        if ticket is not self.pidfd:
            self.pidfd.state = "ACQUIRE_UNKNOWN"
            self.owner.need(False, "PIDFD_OWNER")
        self.owner.consume_unknown(self.pidfd)

    def captured(self, stream, raw_fd, raw, eof, tick):
        self.owner.active()
        self.owner.need(
            self.phase == "CAPTURE"
            and type(stream) is str
            and stream in self.capture
            and fd_number(raw_fd)
            and type(raw) is bytes
            and type(eof) is bool,
            "CAPTURE_ORDER",
        )
        self.owner.clock(tick)
        slot = self.stdout if stream == "stdout" else self.stderr
        row = self.capture[stream]
        self.owner.need(
            raw_fd == self.owner.live(slot)
            and not row["eof"]
            and ((not raw) is eof)
            and len(raw) <= 65536
            and row["count"] + len(raw) <= MAX_CAPTURE
            and sum(v["count"] for v in self.capture.values()) + len(raw) <= MAX_CAPTURE,
            "CAPTURE_BOUNDS",
        )
        row["count"] += len(raw)
        row["sha"].update(raw)
        row["eof"] = eof

    def observed_natural(self, proc, pidfd, pid, si_code, status, wnowait, tick):
        self.owner.active()
        self.owner.need(self.phase == "CAPTURE" and all(r["eof"] for r in self.capture.values()), "TERMINAL_ORDER")
        self.owner.clock(tick)
        self.owner.need(
            proc is self.proc
            and fd_number(pidfd)
            and pidfd == self.owner.live(self.pidfd)
            and integer(pid, 1, MAX_FD)
            and pid == self.pid
            and type(si_code) is str
            and si_code == "CLD_EXITED"
            and integer(status, 0, 255)
            and wnowait is True,
            "DIRECT_NATURAL",
        )
        self.status = status
        self.phase = "NATURAL"

    def begin_reap(self, tick):
        self.owner.active()
        self.owner.need(self.phase == "NATURAL", "REAP_ORDER")
        self.owner.exact_owned(("stdout", "stderr", "pidfd"), "LIVE")
        self.owner.clock(tick)
        self.phase = "REAP_RESERVED"
        self.reap = object()
        return self.reap

    def reaped(self, ticket, proc, rc, tick):
        self.owner.need(self.phase == "REAP_RESERVED", "REAP_ORDER")
        self.owner.exact_owned(("stdout", "stderr", "pidfd"), "LIVE")
        if ticket is not self.reap or proc is not self.proc or not integer(rc, 0, 255) or rc != self.status:
            self.phase = "REAP_UNKNOWN"
            self.owner.need(False, "REAP_UNKNOWN")
        self.phase = "REAPED"
        self.owner.clock(tick)

    def finish(self, tick):
        self.owner.active()
        self.owner.need(
            self.phase == "REAPED"
            and self.status == 0
            and self.owner.exact_owned(("stdout", "stderr", "pidfd"), "RETIRED")
            and self.owner.final()
            and all(row["eof"] for row in self.capture.values())
            and self.capture["stdout"]["count"] == 0
            and (self.role != "dependency" or self.capture["stderr"]["count"] == 0),
            "DIRECT_COMPLETE",
        )
        self.owner.clock(tick)
        self.phase = "FINISHED"
        return (
            self.role,
            self.status,
            (self.capture["stdout"]["count"], self.capture["stdout"]["sha"].hexdigest()),
            (self.capture["stderr"]["count"], self.capture["stderr"]["sha"].hexdigest()),
            "DIRECT_NATURAL_DUAL_EOF_KNOWN_CLOSE",
        )


class Held:
    """One exact private dependency or report FD, two complete reads and EOF."""

    def __init__(self, role, borrowed, expected, start, deadline):
        self.owner = Owner(borrowed, start, deadline)
        self.owner.need(type(role) is str and role in ("dependency", "report"), "FILE_ROLE")
        self.role = role
        self.cap = MAX_DEPENDENCY if role == "dependency" else MAX_REPORT
        self.owner.need(pin(expected, self.cap) and expected[0] > 0, "FILE_PIN")
        self.expected = expected
        self.slot = None
        self.phase = "NEW"
        self.before = None
        self.reads = 0
        self.first = None

    def begin(self, tick):
        self.owner.active()
        self.owner.need(self.phase == "NEW", "FILE_ORDER")
        self.owner.clock(tick)
        self.slot = self.owner.reserve("file")
        self.phase = "OPEN_RESERVED"
        return self.slot

    def opened(self, ticket, raw_fd, held, name, tick):
        self.owner.need(self.phase == "OPEN_RESERVED", "FILE_ORDER")
        if ticket is not self.slot:
            self.phase = "OPEN_UNKNOWN"
            self.owner.consume_unknown(self.slot)
        self.owner.acquired(self.slot, raw_fd)
        # Keep a known raw descriptor on metadata failure for one retirement.
        self.owner.need(
            mark(held, self.cap) and mark(name, self.cap) and held == name and held[6] == self.expected[0],
            "FILE_MARK",
        )
        self.before = held
        self.phase = "READ"
        self.owner.clock(tick)

    def open_unknown(self, ticket):
        self.owner.need(self.phase == "OPEN_RESERVED", "FILE_ORDER")
        self.phase = "OPEN_UNKNOWN"
        if ticket is not self.slot:
            self.slot.state = "ACQUIRE_UNKNOWN"
            self.owner.need(False, "FILE_OWNER")
        self.owner.consume_unknown(self.slot)

    def observe(self, raw_fd, raw, rewind, eof, held, name, tick):
        self.owner.active()
        self.owner.need(self.phase == "READ" and self.reads < 2, "FILE_ORDER")
        self.owner.clock(tick)
        self.owner.need(
            fd_number(raw_fd)
            and raw_fd == self.owner.live(self.slot)
            and type(raw) is bytes
            and 0 < len(raw) <= self.cap
            and identity(raw) == self.expected
            and rewind is True
            and eof is True
            and mark(held, self.cap)
            and mark(name, self.cap)
            and held == self.before == name,
            "FILE_REPEAT",
        )
        if self.reads == 0:
            self.first = raw
        else:
            self.owner.need(type(self.first) is bytes and raw == self.first, "FILE_BYTE_REPEAT")
        self.reads += 1
        if self.reads == 2:
            self.phase = "REPEATED"

    def finish(self, post_name, tick):
        self.owner.active()
        self.owner.need(
            self.phase == "REPEATED"
            and self.reads == 2
            and self.owner.exact_owned(("file",), "RETIRED")
            and self.owner.final()
            and mark(post_name, self.cap)
            and post_name == self.before,
            "FILE_COMPLETE",
        )
        self.owner.clock(tick)
        self.phase = "FINISHED"
        self.first = None
        return (self.role, self.expected, "SAME_HELD_TWICE_EOF_KNOWN_CLOSE_POST_NAME")


class GeneratedHeld:
    """One generated dep/report: bind its pin on first same-held full read.

    Separate from pre-pinned Held. The actual owner reserves before open,
    authenticates one private output name independently, and stops on HOLD.
    This inert join never opens, reads, closes, or names a real file.
    """

    def __init__(self, role, borrowed, start, deadline):
        self.owner = Owner(borrowed, start, deadline)
        self.owner.need(type(role) is str and role in ("dependency", "report"), "GENERATED_ROLE")
        self.role = role
        self.cap = MAX_DEPENDENCY if role == "dependency" else MAX_REPORT
        self.slot = None
        self.phase = "NEW"
        self.before = None
        self.expected = None
        self.first = None
        self.reads = 0

    def begin(self, tick):
        self.owner.active()
        self.owner.need(self.phase == "NEW", "GENERATED_ORDER")
        self.owner.clock(tick)
        self.slot = self.owner.reserve("file")
        self.phase = "OPEN_RESERVED"
        return self.slot

    def opened(self, ticket, raw_fd, held, name, tick):
        self.owner.need(self.phase == "OPEN_RESERVED", "GENERATED_ORDER")
        if ticket is not self.slot:
            self.phase = "OPEN_UNKNOWN"
            self.owner.consume_unknown(self.slot)
        self.owner.acquired(self.slot, raw_fd)
        # Bind the extent only from one admitted held/name mark. A malformed
        # mark never justifies losing a known descriptor or making a new open.
        self.owner.need(mark(held, self.cap) and mark(name, self.cap) and held == name, "GENERATED_MARK")
        self.before = held
        self.phase = "READ"
        self.owner.clock(tick)

    def open_unknown(self, ticket):
        self.owner.need(self.phase == "OPEN_RESERVED", "GENERATED_ORDER")
        self.phase = "OPEN_UNKNOWN"
        if ticket is not self.slot:
            self.slot.state = "ACQUIRE_UNKNOWN"
            self.owner.need(False, "GENERATED_OWNER")
        self.owner.consume_unknown(self.slot)

    def read_unknown(self, raw_fd):
        self.owner.active()
        self.owner.need(
            self.phase == "READ" and fd_number(raw_fd) and raw_fd == self.owner.live(self.slot),
            "GENERATED_OWNER",
        )
        self.phase = "READ_UNKNOWN"
        self.owner.need(False, "GENERATED_READ_UNKNOWN")

    def observe(self, raw_fd, raw, rewind, eof, held, name, tick):
        self.owner.active()
        self.owner.need(self.phase == "READ" and self.reads < 2, "GENERATED_ORDER")
        self.owner.clock(tick)
        self.owner.need(
            fd_number(raw_fd)
            and raw_fd == self.owner.live(self.slot)
            and type(raw) is bytes
            and 0 < len(raw) <= self.cap
            and rewind is True
            and eof is True
            and mark(held, self.cap)
            and mark(name, self.cap)
            and held == self.before == name
            and len(raw) == self.before[6],
            "GENERATED_REPEAT",
        )
        if self.reads == 0:
            self.owner.need(self.expected is None and self.first is None, "GENERATED_PIN_ORDER")
            self.expected = identity(raw)
            self.first = raw
        else:
            self.owner.need(
                pin(self.expected, self.cap)
                and identity(raw) == self.expected
                and type(self.first) is bytes
                and raw == self.first,
                "GENERATED_BYTE_REPEAT",
            )
        self.reads += 1
        if self.reads == 2:
            self.phase = "REPEATED"

    def finish(self, post_name, tick):
        self.owner.active()
        self.owner.need(
            self.phase == "REPEATED"
            and self.reads == 2
            and pin(self.expected, self.cap)
            and self.expected[0] == self.before[6]
            and self.owner.exact_owned(("file",), "RETIRED")
            and self.owner.final()
            and mark(post_name, self.cap)
            and post_name == self.before,
            "GENERATED_COMPLETE",
        )
        self.owner.clock(tick)
        self.phase = "FINISHED"
        self.first = None
        return (self.role, self.expected, "SAME_HELD_TWICE_EOF_KNOWN_CLOSE_POST_NAME")


def _terminal_shape(dependency, analyzer, dep_file, report, *, current_repeat, geometry_join, containment):
    """Internal Unit.finish shape join; parent truth remains external.

    No receipt from this model can establish containment, native provenance
    or rights. Only an independently confirmed external containment input,
    exact final current repeat and producer geometry join can be joined.
    """

    def direct_receipt(value, role):
        return (
            type(value) is tuple
            and len(value) == 5
            and type(value[0]) is str
            and value[0] == role
            and type(value[1]) is int
            and value[1] == 0
            and pin(value[2], MAX_CAPTURE)
            and pin(value[3], MAX_CAPTURE)
            and value[2][0] + value[3][0] <= MAX_CAPTURE
            and value[2] == (0, SHA256_EMPTY)
            and (role != "dependency" or value[3] == (0, SHA256_EMPTY))
            and type(value[4]) is str
            and value[4] == "DIRECT_NATURAL_DUAL_EOF_KNOWN_CLOSE"
        )

    def file_receipt(value, role, cap):
        return (
            type(value) is tuple
            and len(value) == 3
            and type(value[0]) is str
            and value[0] == role
            and pin(value[1], cap)
            and value[1][0] > 0
            and type(value[2]) is str
            and value[2] == "SAME_HELD_TWICE_EOF_KNOWN_CLOSE_POST_NAME"
        )

    if not (
        direct_receipt(dependency, "dependency")
        and direct_receipt(analyzer, "analyzer")
        and file_receipt(dep_file, "dependency", MAX_DEPENDENCY)
        and file_receipt(report, "report", MAX_REPORT)
        and current_repeat is True
        and geometry_join is True
        and type(containment) is str
        and containment == "INDEPENDENTLY_QUALIFIED"
    ):
        raise Hold("TERMINAL_JOIN")
    return {"dependency": True, "analyzer": True, "report_repeat": True}


class Unit:
    """One exact synthetic producer ordinal and ordered same-owner joins.

    Actual parent must retain each Direct/Held instance and stop immediately
    on any refused or unknown step. Cross-unit receipts are not accepted.
    """

    def __init__(self, ordinal, start, deadline):
        if not integer(ordinal, 0, 4095):
            raise Hold("UNIT_ORDINAL")
        if not (
            integer(start, 0, MAX_TICK) and integer(deadline, 0, MAX_TICK) and 0 < deadline - start <= MAX_UNIT_SPAN
        ):
            raise Hold("UNIT_CLOCK")
        self.ordinal = ordinal
        self.now, self.deadline = start, deadline
        self.phase = "DEPENDENCY_READY"
        self.hold = None
        self.actor = None
        self.dependency = None
        self.analyzer = None
        self.dep_file = None
        self.report = None

    def need(self, value, reason):
        if self.hold is not None or not value:
            if self.hold is None:
                self.hold = reason
            raise Hold(self.hold)

    def interval(self, start, deadline):
        self.need(
            integer(start, self.now, self.deadline - 1) and integer(deadline, start + 1, self.deadline), "UNIT_CLOCK"
        )
        self.now = start

    def begin_direct(self, role, borrowed, start, deadline):
        self.need(
            type(role) is str
            and (
                (role == "dependency" and self.phase == "DEPENDENCY_READY")
                or (role == "analyzer" and self.phase == "ANALYZER_READY")
            )
            and self.actor is None,
            "UNIT_DIRECT_ORDER",
        )
        self.interval(start, deadline)
        try:
            self.actor = Direct(role, borrowed, start, deadline)
        except Hold:
            self.need(False, "UNIT_DIRECT_CREATE")
        self.phase = "DIRECT_PENDING"
        return self.actor

    def finish_direct(self, actor, tick):
        self.need(self.phase == "DIRECT_PENDING" and type(actor) is Direct and actor is self.actor, "UNIT_DIRECT_OWNER")
        try:
            value = actor.finish(tick)
        except Hold:
            self.need(False, "UNIT_DIRECT_HOLD")
        self.now = actor.owner.now
        if actor.role == "dependency":
            self.dependency = value
            self.phase = "DEPENDENCY_FILE_READY"
        else:
            self.analyzer = value
            self.phase = "REPORT_READY"
        self.actor = None

    def begin_held(self, role, borrowed, expected, start, deadline):
        self.need(
            type(role) is str
            and (
                (role == "dependency" and self.phase == "DEPENDENCY_FILE_READY")
                or (role == "report" and self.phase == "REPORT_READY")
            )
            and self.actor is None,
            "UNIT_FILE_ORDER",
        )
        self.interval(start, deadline)
        try:
            self.actor = Held(role, borrowed, expected, start, deadline)
        except Hold:
            self.need(False, "UNIT_FILE_CREATE")
        self.phase = "FILE_PENDING"
        return self.actor

    def finish_held(self, actor, post_name, tick):
        self.need(self.phase == "FILE_PENDING" and type(actor) is Held and actor is self.actor, "UNIT_FILE_OWNER")
        try:
            value = actor.finish(post_name, tick)
        except Hold:
            self.need(False, "UNIT_FILE_HOLD")
        self.now = actor.owner.now
        if actor.role == "dependency":
            self.dep_file = value
            self.phase = "DEPENDENCY_CLOSURE"
        else:
            self.report = value
            self.phase = "FINAL_JOIN"
        self.actor = None

    def begin_generated_held(self, role, borrowed, start, deadline):
        self.need(
            type(role) is str
            and (
                (role == "dependency" and self.phase == "DEPENDENCY_FILE_READY")
                or (role == "report" and self.phase == "REPORT_READY")
            )
            and self.actor is None,
            "UNIT_GENERATED_FILE_ORDER",
        )
        self.interval(start, deadline)
        try:
            self.actor = GeneratedHeld(role, borrowed, start, deadline)
        except Hold:
            self.need(False, "UNIT_GENERATED_FILE_CREATE")
        self.phase = "GENERATED_FILE_PENDING"
        return self.actor

    def finish_generated_held(self, actor, post_name, tick):
        self.need(
            self.phase == "GENERATED_FILE_PENDING" and type(actor) is GeneratedHeld and actor is self.actor,
            "UNIT_GENERATED_FILE_OWNER",
        )
        try:
            value = actor.finish(post_name, tick)
        except Hold:
            self.need(False, "UNIT_GENERATED_FILE_HOLD")
        self.now = actor.owner.now
        if actor.role == "dependency":
            self.dep_file = value
            self.phase = "DEPENDENCY_CLOSURE"
        else:
            self.report = value
            self.phase = "FINAL_JOIN"
        self.actor = None

    def dependency_closure(self, exact_raw_pin, tick, *, current_repeat, dependency_join):
        self.need(
            self.phase == "DEPENDENCY_CLOSURE"
            and self.dep_file is not None
            and pin(exact_raw_pin, MAX_DEPENDENCY)
            and exact_raw_pin == self.dep_file[1]
            and current_repeat is True
            and dependency_join is True,
            "UNIT_DEPENDENCY_JOIN",
        )
        self.need(integer(tick, self.now, self.deadline - 1), "UNIT_CLOCK")
        self.now = tick
        self.phase = "ANALYZER_READY"

    def finish(self, tick, *, current_repeat, geometry_join, containment):
        self.need(self.phase == "FINAL_JOIN" and self.actor is None, "UNIT_FINAL_ORDER")
        self.need(integer(tick, self.now, self.deadline - 1), "UNIT_CLOCK")
        self.now = tick
        try:
            value = _terminal_shape(
                self.dependency,
                self.analyzer,
                self.dep_file,
                self.report,
                current_repeat=current_repeat,
                geometry_join=geometry_join,
                containment=containment,
            )
        except Hold:
            self.need(False, "UNIT_FINAL_HOLD")
        self.phase = "FINISHED"
        return value
