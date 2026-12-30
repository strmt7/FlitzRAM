"""Invented exact direct-host owner controls; LinuxBackend never invoked."""
from __future__ import annotations

import stat
import unittest

from tools.ci import clang_ram_automatic_child as child
from tools.ci import clang_ram_automatic_host as host


UID = 1000
ROOT = "/fixture/private-streams"
CWD = "/fixture/source"
ROOT_FD = 3
GOOD_ENV = {"HOME": "/fixture/home", "TMPDIR": "/fixture/tmp",
            "PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}

POSITIVE = (
    ("absent-input", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A Z", 5),
    ("empty-input", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A Z", 5),
    ("two-command-reuse", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A Z", 9),
    ("known-nonzero", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A Z", 5),
)

FAULTS = (
    ("root-open-throw", "ROOT_OPEN", "R", 0),
    ("root-wrong-mark", "ROOT_VALIDATE", "R V", 0),
    ("reserve-too-large", "RESERVE", "R V", 0),
    ("disk-low", "RESERVE", "R V Q", 0),
    ("root-before-input-drift", "ROOT_REPEAT", "R V Q N", 0),
    ("input-writer-open-throw", "INPUT_WRITE_OPEN", "R V Q N IW", 0),
    ("input-writer-alias", "INPUT_WRITE_MARK", "R V Q N IW IM", 0),
    ("input-short-write", "INPUT_WRITE", "R V Q N IW IM IY", 0),
    ("input-post-mark-wrong-size", "INPUT_WRITE_POST", "R V Q N IW IM IY IP", 0),
    ("input-writer-close-unknown", "INPUT_WRITER_CLOSE", "R V Q N IW IM IY IP IC", 0),
    ("root-before-reopen-drift", "ROOT_REPEAT", "R V Q N IW IM IY IP IC N", 1),
    ("input-reader-open-throw", "INPUT_READ_OPEN", "R V Q N IW IM IY IP IC N IR", 1),
    ("input-reopen-identity-drift", "INPUT_READ_MARK", "R V Q N IW IM IY IP IC N IR IJ", 1),
    ("input-pre-repeat-drift", "INPUT_READ_REPEAT", "R V Q N IW IM IY IP IC N IR IJ IB", 1),
    ("input-seek-wrong", "INPUT_SEEK", "R V Q N IW IM IY IP IC N IR IJ IB IS", 1),
    ("stdout-open-throw", "STDOUT_OPEN", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW", 1),
    ("stdout-alias-or-wrong-kind", "STDOUT_MARK", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM", 1),
    ("stderr-open-throw", "STDERR_OPEN", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW", 1),
    ("stderr-alias-or-wrong-link", "STDERR_MARK", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM", 1),
    ("scope-before-launch-throw", "PRELAUNCH", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H", 1),
    ("popen-throw", "LAUNCH", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L", 1),
    ("wait-unknown", "WAIT", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W", 1),
    ("root-postwait-drift", "ROOT_REPEAT", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N", 1),
    ("input-post-repeat-drift", "INPUT_POST", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT", 1),
    ("stdout-cap-plus-one", "STDOUT_READ", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR", 1),
    ("stdout-body-second-read-drift", "STDOUT_READ", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR", 1),
    ("stderr-named-mark-drift", "STDERR_READ", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER", 1),
    ("stderr-close-unknown", "STDERR_CLOSE", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC", 1),
    ("stdout-close-unknown", "STDOUT_CLOSE", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC", 2),
    ("input-close-unknown", "STDIN_CLOSE", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC", 3),
    ("root-postclose-drift", "ROOT_REPEAT", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N", 4),
    ("final-extra-name", "FINAL_INVENTORY", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A", 4),
    ("final-file-mark-drift", "FINAL_INVENTORY", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A", 4),
    ("root-close-unknown", "ROOT_CLOSE", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D A Z", 4),
    ("input-writer-raw-fd-alias-root", "INPUT_WRITE_OPEN", "R V Q N IW", 0),
    ("input-reader-raw-fd-alias-root", "INPUT_READ_OPEN", "R V Q N IW IM IY IP IC N IR", 1),
    ("stdout-raw-fd-alias-reader", "STDOUT_OPEN", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW", 1),
    ("stderr-raw-fd-alias-stdout", "STDERR_OPEN", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW", 1),
    ("root-held-named-mutable-mismatch", "ROOT_REPEAT", "R V Q N IW IM IY IP IC N", 1),
    ("root-unexplained-time-drift", "ROOT_REPEAT", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N", 1),
    ("postclose-disk-low", "POST_CLOSE_DISK", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D", 4),
    ("stdout-pre-read-mark-drift", "STDOUT_READ", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR", 1),
    ("prelaunch-mark-drift", "PRELAUNCH", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H", 1),
)

GATE_FAULTS = (
    ("alternate-before-original", "R V", 0),
    ("postclose-gate-deadline-alternate", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D", 4),
    ("precondition-no-last", "R V", 0),
    ("precondition-after-known", "R V Q N IW IM IY IP IC N IR IJ IB IS N OW OM N EW EM N H L W N IT OR ER EC OC RC N D", 4),
)


def revised(row, index, value):
    out = list(row)
    out[index] = value
    return tuple(out)


class FakeBackend:
    """Injected semantic call/receipt model, not an OS or real process."""
    def __init__(self, fault="", rc=0):
        self.fault, self.rc = fault, rc
        self.trace = []
        self.known_close = 0
        self.root_mark = (1, 101, stat.S_IFDIR | 0o700, 2, UID, UID, 0, 100, 100)
        self.files = {}
        self.live = {}
        self.next_inode = 200
        self.clock = 10.0
        self.prepared = None
        self.process = None
        self.attempted_process = None
        self.attempts = []
        self.raw_reads = []
        self.helper_attempts = 0

    def step(self, event):
        self.trace.append(event)
        return self.trace.count(event)

    def root_bump(self):
        row = revised(self.root_mark, 6, 16 * len(self.files))
        row = revised(row, 7, row[7] + 1)
        self.root_mark = revised(row, 8, row[8] + 1)

    def open_root(self, root):
        self.step("R")
        if root != ROOT:
            raise ValueError("invented")
        self.live[ROOT_FD] = None
        self.attempts.append(("R", ROOT_FD))
        if self.fault == "root-open-throw":
            raise ValueError("invented retained root")
        return ROOT_FD

    def root_observe(self, fd, root, initial, uid):
        event = "V" if initial else "N"
        n = self.step(event)
        if fd != ROOT_FD or root != ROOT or fd not in self.live or uid != UID:
            raise ValueError("invented")
        held = named = self.root_mark
        wrong = {
            "root-before-input-drift": 1,
            "root-before-reopen-drift": 2,
            "root-postwait-drift": 6,
            "root-postclose-drift": 7,
        }
        if initial and self.fault == "root-wrong-mark":
            named = revised(named, 4, UID + 1)
        elif not initial and wrong.get(self.fault) == n:
            named = revised(named, 1, named[1] + 1)
        elif self.fault == "root-held-named-mutable-mismatch" and n == 2:
            named = revised(named, 8, named[8] + 1)
        elif self.fault == "root-unexplained-time-drift" and n == 6:
            self.root_mark = revised(self.root_mark, 7, self.root_mark[7] + 1)
            held = named = self.root_mark
        return held, named, tuple(sorted(self.files)) if initial else None

    def free(self, fd, event):
        self.step(event)
        if fd != ROOT_FD or fd not in self.live:
            raise ValueError("invented")
        if (event == "Q" and self.fault == "disk-low") or (
                event == "D" and self.fault == "postclose-disk-low"):
            return host.DISK_FLOOR - 1
        if event == "D" and self.fault == "postclose-gate-deadline-alternate":
            self.clock += 21
        return 16 * host.GIB

    def fd_for(self, suffix):
        values = [fd for fd, name in self.live.items()
                  if name is not None and name.endswith(suffix)]
        if len(values) != 1:
            raise ValueError("invented")
        return values[0]

    def open_file(self, root, name, kind, event):
        self.step(event)
        if root != ROOT_FD or root not in self.live:
            raise ValueError("invented")
        aliases = {
            "input-writer-raw-fd-alias-root": ("IW", ROOT_FD),
            "input-reader-raw-fd-alias-root": ("IR", ROOT_FD),
        }
        if self.fault in aliases and aliases[self.fault][0] == event:
            raw = aliases[self.fault][1]
            self.attempts.append((event, raw))
            return raw
        if self.fault == "stdout-raw-fd-alias-reader" and event == "OW":
            raw = self.fd_for("stdin")
            self.attempts.append((event, raw))
            return raw
        if self.fault == "stderr-raw-fd-alias-stdout" and event == "EW":
            raw = self.fd_for("stdout")
            self.attempts.append((event, raw))
            return raw
        if kind == "reader":
            if name not in self.files:
                raise ValueError("invented")
        elif kind in ("writer", "output"):
            if name in self.files:
                raise ValueError("invented")
            self.next_inode += 1
            self.files[name] = {
                "mark": (1, self.next_inode, stat.S_IFREG | 0o600, 1, UID, UID, 0, 200, 200),
                "body": b"",
            }
            self.root_bump()
        else:
            raise ValueError("invented")
        raw = next(fd for fd in range(10, 20) if fd not in self.live)
        self.live[raw] = name
        self.attempts.append((event, raw))
        throws = {
            "input-writer-open-throw": "IW", "input-reader-open-throw": "IR",
            "stdout-open-throw": "OW", "stderr-open-throw": "EW",
        }
        if throws.get(self.fault) == event:
            raise ValueError("invented retained partial owner")
        return raw

    def file_observe(self, root, name, fd, event):
        self.step(event)
        if root != ROOT_FD or self.live.get(fd) != name or name not in self.files:
            raise ValueError("invented")
        held = named = self.files[name]["mark"]
        if event == "IM" and self.fault == "input-writer-alias":
            held = named = revised(held, 1, self.root_mark[1])
        elif event == "IP" and self.fault == "input-post-mark-wrong-size":
            held = named = revised(held, 6, held[6] + 1)
        elif event == "IJ" and self.fault == "input-reopen-identity-drift":
            held = named = revised(held, 1, held[1] + 1)
        elif event == "OM" and self.fault == "stdout-alias-or-wrong-kind":
            held = named = revised(held, 2, stat.S_IFDIR | 0o700)
        elif event == "EM" and self.fault == "stderr-alias-or-wrong-link":
            held = named = revised(held, 3, 2)
        return held, named

    def replace_body(self, fd, body):
        name = self.live[fd]
        row = self.files[name]
        old = row["mark"]
        row["body"] = body
        row["mark"] = revised(revised(revised(old, 6, len(body)), 7, old[7] + 1), 8, old[8] + 1)

    def write(self, fd, body):
        self.step("IY")
        if self.fault == "input-short-write":
            self.replace_body(fd, body[:-1])
            return len(body) - 1
        self.replace_body(fd, body)
        return len(body)

    def close(self, fd, event):
        self.step(event)
        if fd not in self.live:
            raise ValueError("invented double close")
        refused = {
            "input-writer-close-unknown": "IC", "stderr-close-unknown": "EC",
            "stdout-close-unknown": "OC", "input-close-unknown": "RC",
            "root-close-unknown": "Z",
        }
        if refused.get(self.fault) == event:
            # Unknown might have closed; this fake deliberately retains its
            # raw owner without pretending that another close is safe.
            raise ValueError("invented unknown close")
        del self.live[fd]
        self.known_close += 1
        return True

    def read_repeat(self, root, name, fd, cap, event, root_mark, uid, expected, fixed):
        self.step(event)
        if root != ROOT_FD or self.live.get(fd) != name or name not in self.files:
            raise ValueError("invented")
        row = self.files[name]
        held = named = after_held = after_named = row["mark"]
        if event == "OR" and self.fault == "stdout-cap-plus-one":
            held = named = revised(held, 6, cap + 1)
        elif event == "OR" and self.fault == "stdout-pre-read-mark-drift":
            named = revised(named, 4, UID + 1)
        host.pre_read_mark((held, named), root_mark, uid, expected, cap, fixed)
        self.raw_reads.append(event)
        first = second = row["body"]
        if (event == "IB" and self.fault == "input-pre-repeat-drift") or (
                event == "IT" and self.fault == "input-post-repeat-drift") or (
                event == "OR" and self.fault == "stdout-body-second-read-drift"):
            second = second + b"x"
        elif event == "ER" and self.fault == "stderr-named-mark-drift":
            after_named = revised(after_named, 7, after_named[7] + 1)
        return held, named, first, second, after_held, after_named

    def seek_start(self, fd):
        self.step("IS")
        if self.live.get(fd) is None:
            raise ValueError("invented")
        return 1 if self.fault == "input-seek-wrong" else 0

    def now(self):
        return self.clock

    def before_launch(self, spec, cwd, root, root_mark, uid, slots, file_cap, cpu):
        self.step("H")
        stdin, stdout, stderr = (row[1] for row in slots)
        if (cwd != CWD or root != ROOT_FD or len({stdin, stdout, stderr}) != 3
                or any(fd not in self.live for fd in (stdin, stdout, stderr))
                or self.prepared is not None or file_cap != 1024 or cpu != 20):
            raise ValueError("invented")
        for name, fd, expected in slots:
            if self.live[fd] != name:
                raise ValueError("invented")
            held = named = self.files[name]["mark"]
            if self.fault == "prelaunch-mark-drift" and fd == stdout:
                named = revised(named, 7, named[7] + 1)
            host.pre_read_mark((held, named), root_mark, uid, expected, expected[6], True)
        self.prepared = (spec, stdin, stdout, stderr)
        self.helper_attempts += 1
        if self.fault == "scope-before-launch-throw":
            raise ValueError("invented")
        return None

    def launch(self, spec):
        self.step("L")
        if self.prepared is None or spec is not self.prepared[0]:
            raise ValueError("invented")
        self.process = self.attempted_process = object()
        if self.fault == "popen-throw":
            raise ValueError("invented retained process")
        self.replace_body(self.prepared[2], b"abc")
        self.replace_body(self.prepared[3], b"!")
        return self.process

    def wait_natural(self, process, until):
        self.step("W")
        if process is not self.process or until != 30.0:
            raise ValueError("invented")
        if self.fault == "wait-unknown":
            raise TimeoutError("invented")
        return self.rc, dict(child.DIRECT)

    def known_release(self, spec, process):
        if self.prepared is None or spec is not self.prepared[0] or process is not self.process:
            raise ValueError("invented")
        self.prepared = None
        self.process = None

    def inventory(self, fd, root, cap, root_mark, uid, expected):
        self.step("A")
        if (fd != ROOT_FD or root != ROOT or fd not in self.live or cap != 4650
                or root_mark != self.root_mark or uid != UID):
            raise ValueError("invented")
        names = tuple(sorted(self.files))
        if self.fault == "final-extra-name":
            names += ("not-created",)
        if names != tuple(name for name, _ in expected):
            raise ValueError("invented roster")
        rows = []
        for name, wanted in expected:
            info = self.files[name]["mark"]
            if self.fault == "final-file-mark-drift" and not rows:
                info = revised(info, 7, info[7] + 1)
            if info != wanted:
                raise ValueError("invented mark")
            rows.append((name, info))
        return (self.root_mark, self.root_mark, None), tuple(rows)


class AutomaticHostTests(unittest.TestCase):
    def make(self, fault="", rc=0):
        backend = FakeBackend(fault, rc)
        ops = host.HostOps(backend, child, "material", ROOT, CWD, UID)
        return backend, ops, child.OwnerGate(ops)

    def command(self, gate, data):
        result = gate.execute("fixed", ("/fixture/tool", "value"), dict(GOOD_ENV), data, 32, 20)
        gate.ops.accept(gate)
        return result

    def test_exact_frozen_positive_and_known_stop(self):
        for name, trace, known in POSITIVE:
            with self.subTest(name=name):
                nonzero = name == "known-nonzero"
                backend, ops, gate = self.make(rc=7 if nonzero else 0)
                ops.bind(gate)
                data_items = ([b"xyz", None] if name == "two-command-reuse"
                              else [b""] if name == "empty-input" else [None])
                total = 0
                for data in data_items:
                    row, out, err = self.command(gate, data)
                    self.assertEqual((row["rc"], row["retired"], out, err),
                                     (7 if nonzero else 0, True, b"abc", b"!"))
                    self.assertEqual(row["direct_owner"], child.DIRECT)
                    self.assertIsNone(gate.pending)
                    self.assertIsNone(ops.active)
                    self.assertIsNone(ops.attempt)
                    self.assertEqual(ops.accepted, ops.commands)
                    total += len(data or b"") + 4
                    self.assertEqual(ops.used, total)
                    self.assertEqual(ops.history[-1][2][0][2], ops.history[-1][2][1][2])
                    self.assertTrue(all(item[-1] is True for item in ops.history[-1][2]))
                    self.assertIsNone(backend.prepared)
                if nonzero:
                    self.assertTrue(gate.blocked)
                    with self.assertRaises(child.ChildHold):
                        self.command(gate, None)
                receipt = ops.finish(gate)
                self.assertEqual(receipt, {
                    "commands": len(data_items), "stream_paths": 3 * len(data_items),
                    "bytes": total, "known_root_close": True, "descendants": "UNASSESSED",
                })
                self.assertEqual(" ".join(backend.trace), trace)
                self.assertEqual(backend.known_close, known)
                self.assertEqual(backend.helper_attempts, len(data_items))
                self.assertEqual(backend.live, {})
                self.assertTrue(ops.finished)
                with self.assertRaises(host.HostHold):
                    ops.finish(gate)
                self.assertEqual(" ".join(backend.trace), trace)

    def test_exact_frozen_faults_no_successor(self):
        for name, phase, trace, known in FAULTS:
            with self.subTest(name=name):
                backend, ops, gate = self.make(name)
                with self.assertRaises((host.HostHold, child.ChildHold)):
                    ops.bind(gate)
                    if name == "reserve-too-large":
                        # Isolated invented already-charged phase state;
                        # no raw allocation and no OS call.
                        ops.used = ops.lane.budget - 1
                    self.command(gate, b"xyz")
                    ops.finish(gate)
                self.assertTrue(ops.blocked)
                self.assertEqual(ops.phase, phase)
                self.assertFalse(ops.finished)
                self.assertEqual(" ".join(backend.trace), trace)
                self.assertEqual(backend.known_close, known)
                self.assertIn(ROOT_FD, backend.live)
                retained = ops.active
                root = ops.root_slot
                with self.assertRaises(host.HostHold):
                    ops.finish(gate)
                with self.assertRaises(child.ChildHold):
                    self.command(gate, None)
                self.assertEqual(" ".join(backend.trace), trace)
                self.assertEqual(backend.known_close, known)
                self.assertIs(ops.active, retained)
                self.assertIs(ops.root_slot, root)
                if "raw-fd-alias" in name:
                    slot = ops.active["slots"][-1]
                    self.assertFalse(slot.live)
                    self.assertIsNone(slot.close)
                    self.assertIn(slot.raw, backend.live)
                if name in ("stdout-cap-plus-one", "stdout-pre-read-mark-drift"):
                    self.assertNotIn("OR", backend.raw_reads)
                if name == "prelaunch-mark-drift":
                    self.assertEqual(backend.helper_attempts, 0)
                    self.assertIsNone(backend.prepared)
                    self.assertIsNone(backend.attempted_process)
                if name == "popen-throw":
                    self.assertIsNotNone(backend.attempted_process)
                    self.assertIsNone(ops.active["process"])
                if name == "postclose-disk-low":
                    self.assertTrue(all(not slot.live and slot.close is True
                                        for slot in ops.active["slots"]))
                    self.assertEqual(ops.used, 0)

    def test_exact_original_gate_only_and_acceptance(self):
        for name, trace, known in GATE_FAULTS:
            with self.subTest(name=name):
                backend, ops, gate = self.make(name)
                ops.bind(gate)
                alternate = child.OwnerGate(ops)
                if name == "alternate-before-original":
                    with self.assertRaises(child.ChildHold):
                        self.command(alternate, None)
                    self.assertIsNone(gate.pending)
                elif name == "postclose-gate-deadline-alternate":
                    with self.assertRaises(child.ChildHold):
                        self.command(gate, b"xyz")
                    original_pending = gate.pending
                    self.assertIs(original_pending, ops.attempt)
                    self.assertIs(original_pending["close"], True)
                    self.assertTrue(gate.blocked)
                    self.assertIsNone(ops.active)
                    self.assertIsNotNone(ops.completed)
                    self.assertEqual((ops.commands, ops.accepted), (1, 0))
                    with self.assertRaises(child.ChildHold):
                        self.command(alternate, None)
                    self.assertIs(gate.pending, original_pending)
                else:
                    if name == "precondition-after-known":
                        self.command(gate, b"xyz")
                        self.assertEqual((ops.commands, ops.accepted), (1, 1))
                    prior_last = gate.last
                    prior_accepted = ops.last
                    with self.assertRaises(child.ChildHold):
                        gate.execute("fixed", ("relative",), dict(GOOD_ENV), None, 32, 20)
                    self.assertTrue(gate.blocked)
                    self.assertIsNone(gate.pending)
                    self.assertIs(gate.last, prior_last)
                    self.assertIs(ops.last, prior_accepted)
                    self.assertEqual(ops.last, prior_last)
                with self.assertRaises(host.HostHold):
                    ops.finish(gate)
                with self.assertRaises(host.HostHold):
                    ops.finish(alternate)
                self.assertIs(ops.gate, gate)
                self.assertFalse(ops.finished)
                self.assertIn(ROOT_FD, backend.live)
                self.assertEqual(" ".join(backend.trace), trace)
                self.assertEqual(backend.known_close, known)

    def test_exact_lane_budgets_and_counts(self):
        self.assertEqual(host.LANES["route"], host.Lane(14, 32 * host.MIB, 45, 30, 4 * host.MIB, True))
        self.assertEqual(host.LANES["material"], host.Lane(1550, 32 * host.MIB, 20, 20, 2 * host.MIB, False))
        self.assertEqual(host.LANES["calibration"], host.Lane(11, 384 * host.MIB, 180, None, 16 * host.MIB, True))
        self.assertEqual(host.LANES["analysis"], host.Lane(15, 512 * host.MIB, 240, 240, 16 * host.MIB, True))
        self.assertEqual((6 * 7 + 3 * (333 + 7) + 11 + 15,
                          6 * 7 + 3 * (768 + 7) + 11 + 15), (1088, 2393))
        self.assertEqual(host.LANES["material"].commands * 3, 4650)
        self.assertEqual(host.DISK_FLOOR, 4294967296)
        self.assertEqual((len(POSITIVE), len(FAULTS)), (4, 43))
        self.assertEqual(sum(len(row[1].split()) for row in POSITIVE)
                         + sum(len(row[2].split()) for row in FAULTS), 945)
        self.assertEqual(sum(row[2] for row in POSITIVE), 24)
        self.assertEqual(sum(row[3] for row in FAULTS), 50)
        self.assertEqual(len(GATE_FAULTS), 4)
        self.assertEqual(sum(len(row[1].split()) for row in GATE_FAULTS), 70)
        self.assertEqual(sum(row[2] for row in GATE_FAULTS), 8)
