"""Invented direct-child ownership controls, no process/file/credential actual."""
import unittest

from tools.ci import clang_ram_automatic_child as child


def env(token=False):
    out = {"HOME": "/fixture/home", "TMPDIR": "/fixture/tmp",
           "PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
    if token:
        out["GH_TOKEN"] = "invented-token"
    return out


class Text(str):
    """Invented non-builtin text despite equal value."""


class FakeOps:
    def __init__(self, fault="", out=b"answer", err=b"", rc=0):
        self.fault = fault
        self.out, self.err, self.rc = out, err, rc
        self.calls = []
        self.clock = 10.0
        self.streams = None
        self.process = None
        self.last_spec = None

    def now(self):
        return self.clock

    def open_streams(self, spec):
        self.calls.append("O")
        self.last_spec = spec
        self.streams = child.Streams(None if spec.input_bytes is None else object(), object(), object())
        if self.fault == "open_exception":
            raise ValueError("invented")
        if self.fault == "open_bad":
            return child.Streams(None, self.streams.stdout, self.streams.stdout)
        if self.fault == "deadline_open":
            self.clock += 241
        return self.streams

    def before_launch(self):
        self.calls.append("P")
        if self.fault == "prelaunch_exception":
            raise ValueError("invented")
        if self.fault == "prelaunch_bad":
            return False
        if self.fault == "deadline_prelaunch":
            self.clock += 241
        return None

    def launch(self, spec, streams):
        self.calls.append("L")
        if spec is not self.last_spec or streams is not self.streams:
            raise ValueError("invented identity")
        self.process = child.Process(object())
        if self.fault == "launch_exception":
            raise ValueError("invented")
        if self.fault == "launch_bad":
            return child.Process(None)
        return self.process

    def wait_natural(self, process, until):
        self.calls.append("W")
        if process is not self.process:
            raise ValueError("invented identity")
        if self.fault == "wait_exception":
            raise TimeoutError("invented")
        if self.fault == "wait_shape":
            return (0,)
        if self.fault == "wait_evidence":
            return 0, {"pidfdObservation": False, "knownDirectClose": False,
                       "descendants": "UNASSESSED"}
        if self.fault == "wait_primitive_value":
            evidence = dict(child.DIRECT)
            evidence["descendants"] = Text("UNASSESSED")
            return 0, evidence
        if self.fault == "wait_primitive_key":
            return 0, {Text(key) if key == "descendants" else key: value
                       for key, value in child.DIRECT.items()}
        if self.fault == "wait_rc":
            return -9, dict(child.DIRECT)
        if self.fault == "deadline_wait":
            self.clock = until
        return self.rc, dict(child.DIRECT)

    def read_streams(self, streams, cap):
        self.calls.append("R")
        if streams is not self.streams:
            raise ValueError("invented identity")
        if self.fault == "read_exception":
            raise ValueError("invented")
        if self.fault == "read_extent":
            return b"x" * (cap + 1), b""
        return self.out, self.err

    def close_streams(self, streams):
        self.calls.append("C")
        if streams is not self.streams:
            raise ValueError("invented identity")
        if self.fault == "close_exception":
            raise ValueError("invented")
        if self.fault == "close_false":
            return False
        if self.fault == "deadline_close":
            self.clock += 241
        return True


class AutomaticChildTests(unittest.TestCase):
    def execute(self, gate, data=None, argv=None, environment=None, label="fixed"):
        return gate.execute(label, argv if argv is not None else ["/fixture/tool", "value"],
                            environment if environment is not None else env(), data, 32, 240)

    def test_exact_known_natural_and_private_receipt(self):
        for data in (None, b"", b"input"):
            with self.subTest(data=data):
                ops = FakeOps(out=b"answer", err=b"warn")
                gate = child.OwnerGate(ops)
                row, out, err = self.execute(gate, data=data)
                self.assertEqual("".join(ops.calls), "OPLWRC")
                self.assertEqual((row["rc"], row["reason"], row["retired"]), (0, "natural", True))
                self.assertEqual(row["direct_owner"], child.DIRECT)
                self.assertEqual((out, err), (b"answer", b"warn"))
                self.assertIsNone(gate.pending)
                self.assertFalse(gate.blocked)
                history = gate.last
                row["direct_owner"]["knownDirectClose"] = False
                row["stdout"]["bytes"] = 0
                self.assertEqual(gate.last, history)
                self.assertTrue(history[6])

    def test_exact_publisher_pair_and_token_scope(self):
        paths = ("/fixture/gh", "/fixture/asset", "/fixture/bundle")
        online, bundle = child.attestation_pair(*paths)
        ops = FakeOps()
        gate = child.OwnerGate(ops, publisher=paths)
        for label, argv in (("attestation-online", online), ("attestation-bundle", bundle)):
            row, _, _ = self.execute(gate, argv=argv, environment=env(True), label=label)
            self.assertNotIn("invented-token", str(row))
            self.assertNotIn("invented-token", str(gate.last))
        self.assertEqual(gate.attest_cursor, 2)
        self.assertEqual("".join(ops.calls), "OPLWRCOPLWRC")
        with self.assertRaises(child.ChildHold):
            self.execute(gate, argv=online, environment=env(True), label="attestation-online")
        self.assertEqual("".join(ops.calls), "OPLWRCOPLWRC")
        self.assertTrue(gate.blocked)

    def test_known_precondition_refusals(self):
        paths = ("/fixture/gh", "/fixture/asset", "/fixture/bundle")
        online, bundle = child.attestation_pair(*paths)
        cases = (
            (["relative", "value"], env(), "fixed"),
            (["/fixture/tool", "value"], env(True), "fixed"),
            (bundle, env(True), "attestation-bundle"),
            (online[:-1] + ("other",), env(True), "attestation-online"),
            (online, env(), "attestation-online"),
            (["/fixture/tool", "value"],
             {Text(key) if key == "HOME" else key: value for key, value in env().items()},
             "fixed"),
            (["/fixture/tool", "value"],
             {key: Text(value) if key == "HOME" else value for key, value in env().items()},
             "fixed"),
        )
        for argv, environment, label in cases:
            ops = FakeOps()
            gate = child.OwnerGate(ops, publisher=paths)
            with self.subTest(label=label), self.assertRaises(child.ChildHold):
                self.execute(gate, argv=argv, environment=environment, label=label)
            self.assertEqual(ops.calls, [])
            self.assertTrue(gate.blocked)
            self.assertIsNone(gate.pending)

    def test_known_nonzero_no_successor(self):
        ops = FakeOps(rc=7)
        gate = child.OwnerGate(ops)
        row, _, _ = self.execute(gate)
        self.assertEqual(row["rc"], 7)
        self.assertTrue(row["retired"])
        self.assertTrue(gate.blocked)
        self.assertIsNone(gate.pending)
        with self.assertRaises(child.ChildHold):
            self.execute(gate)
        self.assertEqual("".join(ops.calls), "OPLWRC")

    def test_unknown_sticky_no_successor(self):
        expected = (
            ("open_exception", "O"), ("open_bad", "O"), ("deadline_open", "O"),
            ("prelaunch_exception", "OP"), ("prelaunch_bad", "OP"),
            ("deadline_prelaunch", "OP"),
            ("launch_exception", "OPL"), ("launch_bad", "OPL"),
            ("wait_exception", "OPLW"), ("wait_shape", "OPLW"),
            ("wait_evidence", "OPLW"), ("wait_rc", "OPLW"),
            ("wait_primitive_value", "OPLW"), ("wait_primitive_key", "OPLW"),
            ("deadline_wait", "OPLW"), ("read_exception", "OPLWR"),
            ("read_extent", "OPLWR"), ("close_exception", "OPLWRC"),
            ("close_false", "OPLWRC"), ("deadline_close", "OPLWRC"),
        )
        for fault, trace in expected:
            ops = FakeOps(fault=fault)
            gate = child.OwnerGate(ops)
            with self.subTest(fault=fault), self.assertRaises(child.ChildHold):
                self.execute(gate)
            self.assertTrue(gate.blocked)
            self.assertIsNotNone(gate.pending)
            pending = gate.pending
            self.assertIsNone(gate.last)
            self.assertEqual("".join(ops.calls), trace)
            with self.assertRaises(child.ChildHold):
                self.execute(gate)
            self.assertIs(gate.pending, pending)
            self.assertEqual("".join(ops.calls), trace)
            if fault == "deadline_prelaunch":
                self.assertIsNone(pending["prelaunch"])
                self.assertEqual(pending["phase"], "PRELAUNCH")
                self.assertIs(pending["streams"], ops.streams)
                self.assertIsNone(pending["process"])
            if fault in ("wait_primitive_value", "wait_primitive_key"):
                self.assertIsNotNone(pending["wait"])
                self.assertEqual(pending["phase"], "WAIT")
            if fault == "deadline_close":
                self.assertIs(pending["close"], True)
                self.assertEqual(pending["phase"], "KNOWN_RETIRED")
