"""Original inert custody controls; no real process, descriptor or file API."""

import stat
import unittest

from tools.ci import flitz_producer_custody as C


def fake_mark(raw):
    return (5, 9, stat.S_IFREG | 0o600, 1, 1, 1, len(raw), 30, 40)


def close(owner, slot, good=True):
    ticket = owner.reserve_retire(slot)
    owner.retired(slot, ticket, slot.raw, good, good)


def direct_setup(d, start=0):
    proc = object()
    ticket = d.begin(start + 1)
    d.returned(ticket, proc, 17, 7, 8, start + 2)
    ticket = d.begin_pidfd(start + 3)
    d.pidfd_returned(ticket, 9, start + 4)
    return proc


def captures(d, start=0, diagnostic=b""):
    if diagnostic:
        d.captured("stderr", 8, diagnostic, False, start + 5)
    d.captured("stdout", 7, b"", True, start + 6)
    d.captured("stderr", 8, b"", True, start + 7)


def natural(d, proc, start=0, status=0):
    d.observed_natural(proc, 9, 17, "CLD_EXITED", status, True, start + 8)
    ticket = d.begin_reap(start + 9)
    d.reaped(ticket, proc, status, start + 10)


def close_direct(d):
    for slot in (d.pidfd, d.stderr, d.stdout):
        close(d.owner, slot)


def complete_direct(d, start=0, diagnostic=b""):
    proc = direct_setup(d, start)
    captures(d, start, diagnostic)
    natural(d, proc, start)
    close_direct(d)


def complete_held(h, raw, start=0):
    m = fake_mark(raw)
    ticket = h.begin(start + 1)
    h.opened(ticket, 7, m, m, start + 2)
    h.observe(7, raw, True, True, m, m, start + 3)
    h.observe(7, raw, True, True, m, m, start + 4)
    close(h.owner, h.slot)
    return m


def unit_before_final(diagnostic=b""):
    u = C.Unit(12, 0, 200)
    d = u.begin_direct("dependency", (4, 5), 0, 30)
    complete_direct(d)
    u.finish_direct(d, 11)
    raw = b"synthetic dependency"
    h = u.begin_held("dependency", (4, 5), C.identity(raw), 20, 50)
    m = complete_held(h, raw, 20)
    u.finish_held(h, m, 25)
    u.dependency_closure(C.identity(raw), 26, current_repeat=True, dependency_join=True)
    d = u.begin_direct("analyzer", (4, 5), 30, 60)
    complete_direct(d, 30, diagnostic)
    u.finish_direct(d, 41)
    raw = b"synthetic report"
    h = u.begin_held("report", (4, 5), C.identity(raw), 50, 80)
    m = complete_held(h, raw, 50)
    u.finish_held(h, m, 55)
    return u


class CustodyTests(unittest.TestCase):
    def test_complete_ordered_same_unit(self):
        u = unit_before_final(b"typed diagnostic")
        self.assertEqual(
            u.finish(56, current_repeat=True, geometry_join=True, containment="INDEPENDENTLY_QUALIFIED"),
            {"dependency": True, "analyzer": True, "report_repeat": True},
        )
        self.assertEqual(u.phase, "FINISHED")
        with self.assertRaises(C.Hold):
            u.finish(57, current_repeat=True, geometry_join=True, containment="INDEPENDENTLY_QUALIFIED")

    def test_independent_containment_and_final_repeat(self):
        for repeat, geometry, containment in (
            (True, True, "UNASSESSED"),
            (False, True, "INDEPENDENTLY_QUALIFIED"),
            (True, False, "INDEPENDENTLY_QUALIFIED"),
            (1, True, "INDEPENDENTLY_QUALIFIED"),
            (True, True, None),
        ):
            u = unit_before_final()
            with self.assertRaises(C.Hold):
                u.finish(56, current_repeat=repeat, geometry_join=geometry, containment=containment)
            self.assertEqual(u.hold, "UNIT_FINAL_HOLD")
            with self.assertRaises(C.Hold):
                u.finish(57, current_repeat=True, geometry_join=True, containment="INDEPENDENTLY_QUALIFIED")

    def test_cross_unit_and_phase_refusal(self):
        u, v = C.Unit(1, 0, 200), C.Unit(2, 0, 200)
        d = u.begin_direct("dependency", (), 0, 30)
        other = v.begin_direct("dependency", (), 0, 30)
        complete_direct(other)
        with self.assertRaises(C.Hold):
            u.finish_direct(other, 11)
        self.assertIs(u.actor, d)
        u = C.Unit(1, 0, 200)
        with self.assertRaises(C.Hold):
            u.begin_held("report", (), C.identity(b"x"), 0, 30)

    def test_launch_unknown_no_successor(self):
        d = C.Direct("dependency", (4,), 0, 100)
        t = d.begin(1)
        with self.assertRaises(C.Hold):
            d.launch_unknown(t)
        self.assertEqual(d.phase, "LAUNCH_UNKNOWN")
        for f in (lambda: d.begin(2), lambda: d.returned(t, object(), 17, 7, 8, 2), lambda: d.begin_pidfd(3)):
            with self.assertRaises(C.Hold):
                f()

    def test_borrowed_alias_fences_exact_slots(self):
        d = C.Direct("analyzer", (7,), 0, 100)
        t = d.begin(1)
        with self.assertRaises(C.Hold):
            d.returned(t, object(), 17, 7, 8, 2)
        self.assertEqual(d.stdout.state, "AMBIGUOUS")
        self.assertEqual(d.owner.slots["borrowed-0"].state, "AMBIGUOUS")
        self.assertEqual(d.stderr.state, "LIVE")
        with self.assertRaises(C.Hold):
            d.owner.reserve_retire(d.stdout)
        close(d.owner, d.stderr)
        self.assertEqual(d.stderr.state, "RETIRED")

    def test_capture_alias_both_fenced(self):
        d = C.Direct("dependency", (), 0, 100)
        t = d.begin(1)
        with self.assertRaises(C.Hold):
            d.returned(t, object(), 17, 7, 7, 2)
        self.assertEqual((d.stdout.state, d.stderr.state), ("AMBIGUOUS", "AMBIGUOUS"))
        for slot in (d.stdout, d.stderr):
            with self.assertRaises(C.Hold):
                d.owner.reserve_retire(slot)

    def test_pidfd_invalid_and_wrong_owner(self):
        for wrong in (False, True):
            d = C.Direct("dependency", (), 0, 100)
            t = d.begin(1)
            d.returned(t, object(), 17, 7, 8, 2)
            pf = d.begin_pidfd(3)
            with self.assertRaises(C.Hold):
                d.pidfd_returned(object() if wrong else pf, 9 if wrong else -1, 4)
            self.assertEqual(pf.state, "ACQUIRE_UNKNOWN")
            with self.assertRaises(C.Hold):
                d.pidfd_returned(pf, 9, 5)
            close(d.owner, d.stdout)
            close(d.owner, d.stderr)
            with self.assertRaises(C.Hold):
                d.finish(6)
        d = C.Direct("dependency", (), 0, 100)
        t = d.begin(1)
        d.returned(t, object(), 17, 7, 8, 2)
        pf = d.begin_pidfd(3)
        with self.assertRaises(C.Hold):
            d.pidfd_unknown(object())
        self.assertEqual(pf.state, "ACQUIRE_UNKNOWN")
        with self.assertRaises(C.Hold):
            d.pidfd_returned(pf, 9, 4)

    def test_pidfd_alias_known_other_can_retire(self):
        d = C.Direct("analyzer", (), 0, 100)
        t = d.begin(1)
        d.returned(t, object(), 17, 7, 8, 2)
        pf = d.begin_pidfd(3)
        with self.assertRaises(C.Hold):
            d.pidfd_returned(pf, 8, 4)
        self.assertEqual((d.stderr.state, pf.state), ("AMBIGUOUS", "AMBIGUOUS"))
        close(d.owner, d.stdout)
        with self.assertRaises(C.Hold):
            d.owner.reserve_retire(pf)

    def test_late_valid_acquisition_retained(self):
        d = C.Direct("dependency", (), 0, 20)
        t = d.begin(1)
        d.returned(t, object(), 17, 7, 8, 2)
        pf = d.begin_pidfd(3)
        with self.assertRaises(C.Hold):
            d.pidfd_returned(pf, 9, 20)
        self.assertEqual((pf.state, pf.raw), ("LIVE", 9))
        self.assertEqual(d.owner.hold, "DEADLINE")
        close_direct(d)
        with self.assertRaises(C.Hold):
            d.finish(21)

    def test_capture_exact_eof_and_roster(self):
        for stream, fd, raw, eof in (
            ("other", 7, b"x", False),
            ("stdout", 8, b"x", False),
            ("stdout", 7, b"", False),
            ("stdout", 7, b"x", True),
            ("stdout", 7, b"x" * 65537, False),
        ):
            d = C.Direct("dependency", (), 0, 100)
            direct_setup(d)
            with self.assertRaises(C.Hold):
                d.captured(stream, fd, raw, eof, 5)
        d = C.Direct("dependency", (), 0, 100)
        p = direct_setup(d)
        d.captured("stdout", 7, b"", True, 6)
        with self.assertRaises(C.Hold):
            d.observed_natural(p, 9, 17, "CLD_EXITED", 0, True, 7)
        d = C.Direct("dependency", (), 0, 100)
        direct_setup(d)
        captures(d)
        with self.assertRaises(C.Hold):
            d.captured("stdout", 7, b"", True, 8)

    def test_capture_aggregate_bound(self):
        d = C.Direct("analyzer", (), 0, 1000)
        direct_setup(d)
        chunk = b"x" * 65536
        for i in range(C.MAX_CAPTURE // len(chunk)):
            d.captured("stdout", 7, chunk, False, 5 + i)
        with self.assertRaises(C.Hold):
            d.captured("stderr", 8, b"x", False, 600)

    def test_natural_relation_refusals(self):
        for fd, pid, code, rc, wnowait in (
            (8, 17, "CLD_EXITED", 0, True),
            (9, 18, "CLD_EXITED", 0, True),
            (9, 17, "CLD_KILLED", 0, True),
            (9, 17, "CLD_EXITED", True, True),
            (9, 17, "CLD_EXITED", 0, False),
        ):
            d = C.Direct("dependency", (), 0, 100)
            p = direct_setup(d)
            captures(d)
            with self.assertRaises(C.Hold):
                d.observed_natural(p, fd, pid, code, rc, wnowait, 8)
            with self.assertRaises(C.Hold):
                d.begin_reap(9)

    def test_reap_unknown_and_nonzero(self):
        d = C.Direct("analyzer", (), 0, 100)
        p = direct_setup(d)
        captures(d)
        d.observed_natural(p, 9, 17, "CLD_EXITED", 0, True, 8)
        t = d.begin_reap(9)
        with self.assertRaises(C.Hold):
            d.reaped(t, p, 1, 10)
        self.assertEqual(d.phase, "REAP_UNKNOWN")
        with self.assertRaises(C.Hold):
            d.reaped(t, p, 0, 11)
        close_direct(d)
        d = C.Direct("analyzer", (), 0, 100)
        p = direct_setup(d)
        captures(d)
        natural(d, p, status=1)
        close_direct(d)
        with self.assertRaises(C.Hold):
            d.finish(11)

    def test_early_direct_retirement_cannot_authorize_reap(self):
        for role in ("pidfd", "stdout", "stderr"):
            for after_reserve in (False, True):
                d = C.Direct("analyzer", (), 0, 100)
                proc = direct_setup(d)
                captures(d)
                d.observed_natural(proc, 9, 17, "CLD_EXITED", 0, True, 8)
                ticket = d.begin_reap(9) if after_reserve else None
                close(d.owner, getattr(d, role))
                if after_reserve:
                    with self.assertRaises(C.Hold):
                        d.reaped(ticket, proc, 0, 10)
                else:
                    with self.assertRaises(C.Hold):
                        d.begin_reap(9)
                self.assertEqual(d.owner.hold, "EXACT_OWNER_ROSTER")
                for name in ("pidfd", "stdout", "stderr"):
                    if name != role:
                        close(d.owner, getattr(d, name))
                with self.assertRaises(C.Hold):
                    d.finish(11)

    def test_extra_direct_or_held_role_refused(self):
        d = C.Direct("analyzer", (), 0, 100)
        proc = direct_setup(d)
        captures(d)
        d.observed_natural(proc, 9, 17, "CLD_EXITED", 0, True, 8)
        extra = d.owner.reserve("file")
        d.owner.acquired(extra, 10)
        close(d.owner, extra)
        with self.assertRaises(C.Hold):
            d.begin_reap(9)
        close_direct(d)
        d = C.Direct("analyzer", (), 0, 100)
        proc = direct_setup(d)
        captures(d)
        natural(d, proc)
        close_direct(d)
        extra = d.owner.reserve("file")
        d.owner.acquired(extra, 10)
        close(d.owner, extra)
        with self.assertRaises(C.Hold):
            d.finish(11)
        raw = b"report"
        h = C.Held("report", (), C.identity(raw), 0, 100)
        m = complete_held(h, raw)
        extra = h.owner.reserve("stdout")
        h.owner.acquired(extra, 8)
        close(h.owner, extra)
        with self.assertRaises(C.Hold):
            h.finish(m, 5)

    def test_retirement_unknown_no_retry_known_rest(self):
        d = C.Direct("analyzer", (), 0, 100)
        p = direct_setup(d)
        captures(d)
        natural(d, p)
        t = d.owner.reserve_retire(d.pidfd)
        with self.assertRaises(C.Hold):
            d.owner.retired(d.pidfd, t, 9, True, False)
        self.assertEqual((d.pidfd.state, d.pidfd.raw), ("RETIRE_UNKNOWN", 9))
        with self.assertRaises(C.Hold):
            d.owner.reserve_retire(d.pidfd)
        close(d.owner, d.stderr)
        close(d.owner, d.stdout)
        with self.assertRaises(C.Hold):
            d.finish(11)

    def test_known_retirement_numeric_reuse(self):
        o = C.Owner((4,), 0, 100)
        a = o.reserve("stdout")
        o.acquired(a, 7)
        close(o, a)
        b = o.reserve("stderr")
        o.acquired(b, 7)
        close(o, b)
        self.assertTrue(o.final())

    def test_held_metadata_failure_retains_known(self):
        raw = b"report"
        h = C.Held("report", (), C.identity(raw), 0, 100)
        t = h.begin(1)
        m = fake_mark(raw)
        incorrect = (*m[:5], 2, *m[6:])
        with self.assertRaises(C.Hold):
            h.opened(t, 7, incorrect, incorrect, 2)
        self.assertEqual((h.slot.state, h.slot.raw), ("LIVE", 7))
        close(h.owner, h.slot)
        with self.assertRaises(C.Hold):
            h.finish(m, 3)

    def test_held_role_cap_and_ticket(self):
        for role, expected in (
            ("other", C.identity(b"x")),
            ("report", (C.MAX_REPORT + 1, "a" * 64)),
            ("dependency", (C.MAX_DEPENDENCY + 1, "a" * 64)),
            ("report", C.identity(b"")),
        ):
            with self.assertRaises(C.Hold):
                C.Held(role, (), expected, 0, 100)
        h = C.Held("report", (), C.identity(b"x"), 0, 100)
        t = h.begin(1)
        with self.assertRaises(C.Hold):
            h.opened(object(), 7, fake_mark(b"x"), fake_mark(b"x"), 2)
        self.assertEqual(t.state, "ACQUIRE_UNKNOWN")
        with self.assertRaises(C.Hold):
            h.opened(t, 7, fake_mark(b"x"), fake_mark(b"x"), 3)
        h = C.Held("report", (), C.identity(b"x"), 0, 100)
        t = h.begin(1)
        with self.assertRaises(C.Hold):
            h.open_unknown(object())
        self.assertEqual(t.state, "ACQUIRE_UNKNOWN")
        with self.assertRaises(C.Hold):
            h.opened(t, 7, fake_mark(b"x"), fake_mark(b"x"), 3)

    def test_held_read_geometry_and_post_name(self):
        raw = b"report"
        m = fake_mark(raw)
        changed = (*m[:-1], m[-1] + 1)
        for fd, data, rewind, eof, held, name in (
            (8, raw, True, True, m, m),
            (7, b"wrong!", True, True, m, m),
            (7, raw, False, True, m, m),
            (7, raw, True, False, m, m),
            (7, raw, True, True, changed, m),
        ):
            h = C.Held("report", (), C.identity(raw), 0, 100)
            t = h.begin(1)
            h.opened(t, 7, m, m, 2)
            with self.assertRaises(C.Hold):
                h.observe(fd, data, rewind, eof, held, name, 3)
            close(h.owner, h.slot)
        h = C.Held("report", (), C.identity(raw), 0, 100)
        complete_held(h, raw)
        with self.assertRaises(C.Hold):
            h.finish(changed, 5)

    def test_held_not_complete_after_one_read(self):
        raw = b"report"
        m = fake_mark(raw)
        h = C.Held("report", (), C.identity(raw), 0, 100)
        t = h.begin(1)
        h.opened(t, 7, m, m, 2)
        h.observe(7, raw, True, True, m, m, 3)
        close(h.owner, h.slot)
        with self.assertRaises(C.Hold):
            h.finish(m, 4)

    def test_primitive_before_custom_equality(self):
        class Tripwire:
            def __eq__(self, _):
                raise AssertionError("custom equality executed")

            def __bool__(self):
                raise AssertionError("custom bool executed")

        bad = Tripwire()
        for f in (
            lambda: C.Owner((bad,), 0, 100),
            lambda: C.Direct(bad, (), 0, 100),
            lambda: C.Held("report", (), (bad, "a" * 64), 0, 100),
            lambda: C.Unit(bad, 0, 100),
        ):
            with self.assertRaises(C.Hold):
                f()
        d = C.Direct("dependency", (), 0, 100)
        p = direct_setup(d)
        captures(d)
        with self.assertRaises(C.Hold):
            d.observed_natural(p, 9, 17, bad, 0, True, 8)

    def test_dependency_closure_pin_and_unit_clock(self):
        u = C.Unit(12, 0, 200)
        d = u.begin_direct("dependency", (), 0, 30)
        complete_direct(d)
        u.finish_direct(d, 11)
        raw = b"dep"
        h = u.begin_held("dependency", (), C.identity(raw), 20, 50)
        m = complete_held(h, raw, 20)
        u.finish_held(h, m, 25)
        with self.assertRaises(C.Hold):
            u.dependency_closure(C.identity(b"wrong"), 26, current_repeat=True, dependency_join=True)
        with self.assertRaises(C.Hold):
            u.begin_direct("analyzer", (), 30, 60)
        u = C.Unit(12, 0, 200)
        with self.assertRaises(C.Hold):
            u.begin_direct("dependency", (), 0, 201)

    def test_dependency_stderr_blocks_successor(self):
        u = C.Unit(12, 0, 200)
        d = u.begin_direct("dependency", (), 0, 30)
        complete_direct(d, diagnostic=b"not empty")
        with self.assertRaises(C.Hold):
            u.finish_direct(d, 11)
        self.assertIs(u.actor, d)
        with self.assertRaises(C.Hold):
            u.begin_held("dependency", (), C.identity(b"dep"), 20, 50)


class GeneratedHeldTests(unittest.TestCase):
    def setup_generated(self, role="report", raw=b"generated", borrowed=()):
        h = C.GeneratedHeld(role, borrowed, 0, 100)
        t = h.begin(1)
        m = fake_mark(raw)
        h.opened(t, 7, m, m, 2)
        return h, m

    def test_exact_first_pin_and_repeat_both_roles(self):
        for role in ("dependency", "report"):
            raw = b"generated"
            h, m = self.setup_generated(role, raw)
            self.assertIsNone(h.expected)
            h.observe(7, raw, True, True, m, m, 3)
            self.assertEqual(h.expected, C.identity(raw))
            self.assertEqual(h.reads, 1)
            h.observe(7, raw, True, True, m, m, 4)
            self.assertEqual(h.expected, C.identity(raw))
            close(h.owner, h.slot)
            self.assertEqual(
                h.finish(m, 5),
                (role, C.identity(raw), "SAME_HELD_TWICE_EOF_KNOWN_CLOSE_POST_NAME"),
            )
            self.assertIsNone(h.first)
            with self.assertRaises(C.Hold):
                h.finish(m, 6)

    def test_open_unknown_once(self):
        for supplied in (True, False):
            h = C.GeneratedHeld("report", (), 0, 100)
            t = h.begin(1)
            with self.assertRaises(C.Hold):
                h.open_unknown(t if supplied else object())
            self.assertEqual((h.phase, h.slot.state), ("OPEN_UNKNOWN", "ACQUIRE_UNKNOWN"))
            self.assertIsNone(h.expected)
            for operation in (
                lambda h=h: h.begin(2),
                lambda h=h, t=t: h.opened(t, 7, fake_mark(b"x"), fake_mark(b"x"), 2),
            ):
                with self.assertRaises(C.Hold):
                    operation()

    def test_bad_ticket_and_borrowed_alias(self):
        h = C.GeneratedHeld("report", (), 0, 100)
        t = h.begin(1)
        m = fake_mark(b"x")
        with self.assertRaises(C.Hold):
            h.opened(object(), 7, m, m, 2)
        self.assertEqual((h.phase, t.state), ("OPEN_UNKNOWN", "ACQUIRE_UNKNOWN"))
        h = C.GeneratedHeld("report", (7,), 0, 100)
        t = h.begin(1)
        with self.assertRaises(C.Hold):
            h.opened(t, 7, m, m, 2)
        self.assertEqual((t.state, h.owner.slots["borrowed-0"].state), ("AMBIGUOUS", "AMBIGUOUS"))
        self.assertIsNone(h.expected)
        with self.assertRaises(C.Hold):
            h.owner.reserve_retire(t)

    def test_generated_roles_extent_and_mark(self):
        with self.assertRaises(C.Hold):
            C.GeneratedHeld("other", (), 0, 100)
        for role, size in (("report", C.MAX_REPORT + 1), ("dependency", C.MAX_DEPENDENCY + 1), ("report", 0)):
            h = C.GeneratedHeld(role, (), 0, 100)
            t = h.begin(1)
            m = fake_mark(b"x")
            m = (*m[:6], size, *m[7:])
            with self.assertRaises(C.Hold):
                h.opened(t, 7, m, m, 2)
            self.assertEqual((h.slot.state, h.slot.raw), ("LIVE", 7))
            self.assertIsNone(h.expected)
            close(h.owner, h.slot)
        h = C.GeneratedHeld("report", (), 0, 100)
        t = h.begin(1)
        m = fake_mark(b"x")
        with self.assertRaises(C.Hold):
            h.opened(t, 7, m, (*m[:-1], m[-1] + 1), 2)
        close(h.owner, h.slot)

    def test_first_read_is_not_a_pin_on_refusal(self):
        raw = b"generated"
        m = fake_mark(raw)
        changed = (*m[:-1], m[-1] + 1)
        for fd, body, rewind, eof, held, name in (
            (8, raw, True, True, m, m),
            (7, raw[:-1], True, True, m, m),
            (7, raw, False, True, m, m),
            (7, raw, True, False, m, m),
            (7, raw, True, True, changed, m),
            (7, raw, True, True, m, changed),
            (7, bytearray(raw), True, True, m, m),
        ):
            h, before = self.setup_generated(raw=raw)
            self.assertEqual(before, m)
            with self.assertRaises(C.Hold):
                h.observe(fd, body, rewind, eof, held, name, 3)
            self.assertIsNone(h.expected)
            self.assertEqual(h.reads, 0)
            with self.assertRaises(C.Hold):
                h.observe(7, raw, True, True, m, m, 4)
            close(h.owner, h.slot)

    def test_repeat_change_never_rebinds(self):
        raw = b"generated"
        h, m = self.setup_generated(raw=raw)
        h.observe(7, raw, True, True, m, m, 3)
        pin = h.expected
        with self.assertRaises(C.Hold):
            h.observe(7, b"GENERATED", True, True, m, m, 4)
        self.assertIs(h.expected, pin)
        self.assertEqual(h.reads, 1)
        close(h.owner, h.slot)
        with self.assertRaises(C.Hold):
            h.finish(m, 5)

    def test_read_unknown_before_and_after_first(self):
        for prior in (False, True):
            raw = b"generated"
            h, m = self.setup_generated(raw=raw)
            if prior:
                h.observe(7, raw, True, True, m, m, 3)
            with self.assertRaises(C.Hold):
                h.read_unknown(7)
            self.assertEqual(h.phase, "READ_UNKNOWN")
            self.assertEqual(h.expected, C.identity(raw) if prior else None)
            self.assertEqual(h.slot.state, "LIVE")
            with self.assertRaises(C.Hold):
                h.observe(7, raw, True, True, m, m, 4)
            close(h.owner, h.slot)

    def test_known_close_required_and_post_name(self):
        raw = b"generated"
        for good, post_ok in ((False, True), (True, False)):
            h = C.GeneratedHeld("report", (), 0, 100)
            m = fake_mark(raw)
            t = h.begin(1)
            h.opened(t, 7, m, m, 2)
            h.observe(7, raw, True, True, m, m, 3)
            h.observe(7, raw, True, True, m, m, 4)
            if good:
                close(h.owner, h.slot)
            else:
                token = h.owner.reserve_retire(h.slot)
                with self.assertRaises(C.Hold):
                    h.owner.retired(h.slot, token, 7, False, False)
                self.assertEqual((h.slot.state, h.slot.raw), ("RETIRE_UNKNOWN", 7))
                with self.assertRaises(C.Hold):
                    h.owner.reserve_retire(h.slot)
            post = m if post_ok else (*m[:-1], m[-1] + 1)
            with self.assertRaises(C.Hold):
                h.finish(post, 5)

    def test_unit_distinct_generated_routes_and_containment(self):
        for containment in ("UNASSESSED", "INDEPENDENTLY_QUALIFIED"):
            u = C.Unit(12, 0, 200)
            d = u.begin_direct("dependency", (), 0, 30)
            complete_direct(d)
            u.finish_direct(d, 11)
            raw = b"generated dependency"
            h = u.begin_generated_held("dependency", (), 20, 50)
            self.assertIs(type(h), C.GeneratedHeld)
            m = complete_held(h, raw, 20)
            u.finish_generated_held(h, m, 25)
            u.dependency_closure(C.identity(raw), 26, current_repeat=True, dependency_join=True)
            d = u.begin_direct("analyzer", (), 30, 60)
            complete_direct(d, 30)
            u.finish_direct(d, 41)
            raw = b"generated report"
            h = u.begin_generated_held("report", (), 50, 80)
            m = complete_held(h, raw, 50)
            u.finish_generated_held(h, m, 55)
            if containment == "UNASSESSED":
                with self.assertRaises(C.Hold):
                    u.finish(56, current_repeat=True, geometry_join=True, containment=containment)
            else:
                self.assertEqual(
                    u.finish(56, current_repeat=True, geometry_join=True, containment=containment),
                    {"dependency": True, "analyzer": True, "report_repeat": True},
                )

    def test_unit_pre_pinned_and_generated_not_interchangeable(self):
        raw = b"dependency"
        for generated in (False, True):
            u = C.Unit(1, 0, 200)
            d = u.begin_direct("dependency", (), 0, 30)
            complete_direct(d)
            u.finish_direct(d, 11)
            if generated:
                h = u.begin_generated_held("dependency", (), 20, 50)
                other_finish = u.finish_held
            else:
                h = u.begin_held("dependency", (), C.identity(raw), 20, 50)
                other_finish = u.finish_generated_held
            m = complete_held(h, raw, 20)
            with self.assertRaises(C.Hold):
                other_finish(h, m, 25)
            self.assertIs(u.actor, h)
            with self.assertRaises(C.Hold):
                u.begin_generated_held("dependency", (), 26, 50)
