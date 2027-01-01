"""Invented same-event preflight ownership and finite failure grammar.

No real kernel/stock/supplier actor runs. Only the exact reviewed sandbox
failure-parser AST subset is executed; the real probe is replaced by a fake.
"""

from __future__ import annotations

import ast
import dataclasses
import errno
import hashlib
import json
import os
import stat
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import flitz_python_project_sandbox_hosted as subject

SANDBOX_PIN = (44330, "fbe3ed78767aa7f5dc4e7b54a201c0995853bc4933d576e4472cb7f330a9a478")


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


def file_mark(path):
    s = path.lstat()
    return s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns


class FakeKernelHold(RuntimeError):
    pass


class FakeKernelUnknown(RuntimeError):
    pass


class FakeJob:
    def __init__(self, case):
        self.stack = ExitStack()
        case.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        (self.workspace / "tools/ci").mkdir(parents=True)
        self.runner = self.root / "runner"
        self.runner.mkdir(mode=0o700)
        self.work = self.runner / "preflight"
        self.work.mkdir(mode=0o700)
        self.event_path = self.runner / "event.json"
        self.repo = "strmt7/FlitzRAM"
        self.repo_id = "1519938174"
        self.head = "a" * 40
        self.job = "sandbox_preflight"
        self.env = {
            "GITHUB_WORKSPACE": str(self.workspace),
            "RUNNER_TEMP": str(self.runner),
            "GITHUB_EVENT_PATH": str(self.event_path),
            "GITHUB_REPOSITORY": self.repo,
            "GITHUB_REPOSITORY_ID": self.repo_id,
            "GITHUB_JOB": self.job,
            "GITHUB_WORKFLOW_REF": self.repo + "/" + subject.JOBS[self.job] + "@refs/heads/main",
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_SHA": self.head,
            "GITHUB_WORKFLOW_SHA": self.head,
            "GITHUB_RUN_ID": "10",
            "GITHUB_RUN_ATTEMPT": "1",
            "ImageOS": "ubuntu26",
            "ImageVersion": "20261220.41.1",
        }
        self.event_payload = {
            "after": self.head,
            "ref": "refs/heads/main",
            "forced": False,
            "repository": {"private": False, "full_name": self.repo, "id": int(self.repo_id)},
        }
        self.event_path.write_bytes(wire(self.event_payload))
        self.source = {
            "flitz_python_project_qualify.py": b"invented qualification body\n",
            "flitz_python_project_sandbox.py": b"invented kernel body\n",
        }
        self.roles = {}
        for name, raw in self.source.items():
            (self.workspace / "tools/ci" / name).write_bytes(raw)
            self.roles[name] = (len(raw), hashlib.sha256(raw).hexdigest())
        self.stock = (("invented-provider-role", (1, 2), "b" * 64),)
        self.calls = []
        self.failure = None
        self.change = None
        self.result = {
            "invented": True,
            "probe": {"abi": 6, "refusals": {"invented": 1}},
            "kernel": "invented-not-kernel-proof",
        }
        self.qualify = SimpleNamespace(
            event=self.fake_event, stock=self.fake_stock, strict_json=json.loads, Hold=FakeKernelHold
        )
        self.sandbox = SimpleNamespace(
            probe=self.fake_probe,
            verify_probe=self.fake_verify,
            Hold=FakeKernelHold,
            Unknown=FakeKernelUnknown,
            safe_kernel_unknown_label=lambda value: value if value == "probe-launch-unknown" else None,
            safe_kernel_label=lambda value: value if value == "probe-child-landlock-abi" else None,
        )
        self.stack.enter_context(patch.dict(os.environ, self.env, clear=True))
        self.stack.enter_context(patch.object(subject.sys, "executable", "/usr/bin/python3.14"))
        self.stack.enter_context(patch.object(subject.sys, "version_info", (3, 14, 4)))
        for key, value in (("ROLES", self.roles), ("_ACTIVE", None), ("_ATTEMPTED", False)):
            self.stack.enter_context(patch.object(subject, key, value))
        self.stack.enter_context(patch.object(subject, "load_exact", side_effect=self.fake_load))

    def fake_event(self, workspace):
        if workspace != self.workspace:
            raise AssertionError("incorrect workspace")
        self.calls.append("event")
        names = (
            "GITHUB_ACTIONS",
            "RUNNER_ENVIRONMENT",
            "GITHUB_EVENT_NAME",
            "GITHUB_REF",
            "GITHUB_REPOSITORY",
            "GITHUB_REPOSITORY_ID",
            "GITHUB_RUN_ID",
            "GITHUB_RUN_ATTEMPT",
            "GITHUB_SHA",
            "GITHUB_WORKFLOW_SHA",
            "GITHUB_EVENT_PATH",
            "GITHUB_WORKSPACE",
            "ImageOS",
            "ImageVersion",
        )
        raw = self.event_path.read_bytes()
        return tuple((name, os.environ[name]) for name in names), (
            str(self.event_path),
            len(raw),
            hashlib.sha256(raw).hexdigest(),
            file_mark(self.event_path),
        )

    def fake_stock(self, image):
        if image not in subject.IMAGES:
            raise AssertionError("unapproved image")
        self.calls.append("stock")
        return self.stock

    def fake_load(self, stage, name, private):
        self.calls.append("load:" + name)
        expected = {
            "flitz_python_project_qualify.py": ("_flitz_sandbox_event_authority", self.qualify),
            "flitz_python_project_sandbox.py": ("_flitz_sandbox_kernel_authority", self.sandbox),
        }[name]
        if private != expected[0] or (stage / name).read_bytes() != self.source[name]:
            raise AssertionError("wrong module path")
        return expected[1]

    def fake_probe(self, work):
        self.calls.append("probe")
        if work != self.work / "probe":
            raise AssertionError("wrong probe root")
        if self.failure == "probe-launch-unknown":
            raise FakeKernelUnknown(self.failure)
        if self.failure:
            raise FakeKernelHold(self.failure)
        if self.change == "source":
            (self.workspace / "tools/ci/flitz_python_project_sandbox.py").write_bytes(b"changed")
        elif self.change == "event":
            self.event_payload["forced"] = True
            self.event_path.write_bytes(wire(self.event_payload))
        elif self.change == "stock":
            self.stock = (("invented-changed-role", (1, 2), "c" * 64),)
        return self.result

    def fake_verify(self, value):
        self.calls.append("probe-verify")
        if value != self.result:
            raise FakeKernelHold("invented probe mismatch")
        return ("invented stock",)

    def start(self):
        return subject.run_hosted_probe(self.workspace, self.work)


class PreflightTests(unittest.TestCase):
    def test_exact_same_event_and_one_probe(self):
        f = FakeJob(self)
        witness = f.start()
        self.assertIs(subject._ACTIVE, witness)
        self.assertTrue(subject._ATTEMPTED)
        self.assertEqual(subject.verify_hosted_probe(witness), f.result)
        self.assertEqual(f.calls.count("probe"), 1)
        report = json.loads((f.work / "receipt.json").read_bytes())
        self.assertTrue(all(report[k] is False for k in ("project", "supplier", "profile", "provider")))
        self.assertEqual(report["job"], "sandbox_preflight")
        self.assertEqual(report["kernel_probe"], f.result)
        other = f.runner / "second"
        other.mkdir(mode=0o700)
        with self.assertRaisesRegex(subject.Hold, "preflight-one-attempt"):
            subject.run_hosted_probe(f.workspace, other)

    def test_token_refused_before_any_source_or_probe(self):
        f = FakeJob(self)
        os.environ["GH_TOKEN"] = "invented-not-a-credential"
        with self.assertRaisesRegex(subject.Hold, "preflight-early-env"):
            f.start()
        self.assertEqual(f.calls, [])
        self.assertEqual(list(f.work.iterdir()), [])

    def test_nonpublic_or_force_event_refused_before_source(self):
        for kind in ("private", "forced"):
            with self.subTest(kind=kind):
                f = FakeJob(self)
                if kind == "private":
                    f.event_payload["repository"]["private"] = True
                else:
                    f.event_payload["forced"] = True
                f.event_path.write_bytes(wire(f.event_payload))
                with self.assertRaisesRegex(subject.Hold, "preflight-early-event"):
                    f.start()
                self.assertEqual(f.calls, [])
                self.assertEqual(list(f.work.iterdir()), [])
                f.stack.close()

    def test_wrong_repository_job_image_and_alias_refused(self):
        for key, value in (("GITHUB_REPOSITORY_ID", "1"), ("GITHUB_JOB", "other"), ("ImageVersion", "unknown")):
            with self.subTest(key=key):
                f = FakeJob(self)
                os.environ[key] = value
                with self.assertRaisesRegex(subject.Hold, "preflight-early-env"):
                    f.start()
                self.assertEqual(f.calls, [])
                f.stack.close()
        f = FakeJob(self)
        alias = f.root / "workspace-alias"
        alias.symlink_to(f.workspace, target_is_directory=True)
        with self.assertRaisesRegex(subject.Hold, "preflight-early-env"):
            subject.run_hosted_probe(alias, f.work)
        self.assertEqual(f.calls, [])

    def test_source_pin_mismatch_never_loads_or_probes(self):
        f = FakeJob(self)
        (f.workspace / "tools/ci/flitz_python_project_sandbox.py").write_bytes(b"x")
        with self.assertRaisesRegex(subject.Hold, "preflight-pin"):
            f.start()
        self.assertEqual(f.calls, [])
        self.assertTrue(subject._ATTEMPTED)

    def test_source_change_after_probe_refuses_receipt(self):
        f = FakeJob(self)
        f.change = "source"
        with self.assertRaises(subject.Hold):
            f.start()
        self.assertFalse((f.work / "receipt.json").exists())
        self.assertEqual(f.calls.count("probe"), 1)

    def test_event_change_after_probe_refuses_receipt(self):
        f = FakeJob(self)
        f.change = "event"
        with self.assertRaisesRegex(subject.Hold, "preflight-early-event"):
            f.start()
        self.assertFalse((f.work / "receipt.json").exists())

    def test_stock_change_after_probe_refuses_receipt(self):
        f = FakeJob(self)
        f.change = "stock"
        with self.assertRaisesRegex(subject.Hold, "preflight-post-event-stock"):
            f.start()
        self.assertFalse((f.work / "receipt.json").exists())

    def test_probe_hold_is_sticky(self):
        f = FakeJob(self)
        f.failure = "probe-child-landlock-abi"
        with self.assertRaises(FakeKernelHold):
            f.start()
        self.assertTrue(subject._ATTEMPTED)
        other = f.runner / "second"
        other.mkdir(mode=0o700)
        with self.assertRaisesRegex(subject.Hold, "preflight-one-attempt"):
            subject.run_hosted_probe(f.workspace, other)
        self.assertEqual(f.calls.count("probe"), 1)

    def test_copied_witness_and_tampered_receipt_refused(self):
        f = FakeJob(self)
        witness = f.start()
        with self.assertRaisesRegex(subject.Hold, "preflight-same-process"):
            subject.verify_hosted_probe(dataclasses.replace(witness))
        receipt = f.work / "receipt.json"
        receipt.chmod(0o600)
        receipt.write_bytes(b"changed")
        with self.assertRaises(subject.Hold):
            subject.verify_hosted_probe(witness)

    def test_exact_kernel_failure_parser_finite_controls(self):
        # The AST subset is the exact reviewed source, not a reconstruction or
        # a real sandbox import. No ctypes or kernel calls exist in this subset.
        role = Path(__file__).with_name("flitz_python_project_sandbox.py")
        raw, _ = subject.read_held(role, SANDBOX_PIN[0], SANDBOX_PIN)
        original = ast.parse(raw)
        names = {"ALLOW", "DENY"}
        functions = {
            "known_kernel_label",
            "safe_kernel_label",
            "probe_failure_label",
            "safe_kernel_unknown_label",
            "probe_terminal_diagnostic",
            "persistent_fd_label",
        }
        selected = [
            node
            for node in original.body
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in names
            or isinstance(node, ast.FunctionDef)
            and node.name in functions
        ]
        self.assertEqual(len(selected), 8)
        ns = {}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<exact-kernel-failure-parser>", "exec"), ns)
        parser = ns["probe_failure_label"]
        prefix = b"FLITZ_LANDLOCK_SECCOMP_HOLD "
        for label in (b"landlock-abi", b"seccomp-allow-read", b"PermissionError"):
            self.assertEqual(parser(78, prefix + label + b"\n", b""), label.decode("ascii"))
        for rc, out, err in (
            (0, prefix + b"landlock-abi\n", b""),
            (78, prefix + b"unknown-secret\n", b""),
            (78, prefix + b"landlock-abi\nextra\n", b""),
            (78, prefix + b"landlock-abi", b""),
            (78, prefix + b"landlock-abi\n", b"unexpected"),
            (78, prefix + b"seccomp-allow-unknown\n", b""),
            (78, prefix + bytes([255]) + b"\n", b""),
        ):
            self.assertIsNone(parser(rc, out, err))
        self.assertEqual(ns["safe_kernel_label"]("probe-child-landlock-abi"), "probe-child-landlock-abi")
        self.assertIsNone(ns["safe_kernel_label"]("probe-child-unknown-secret"))
        for label in (
            "probe-launch-unknown",
            "probe-timeout-unknown",
            "probe-wait-unknown",
            "probe-terminal-unknown",
            "probe-group-unknown",
            "probe-group-open-unknown",
            "probe-capture-unknown",
        ):
            self.assertEqual(ns["safe_kernel_unknown_label"](label), label)
        self.assertIsNone(ns["safe_kernel_unknown_label"]("invented-unknown-secret"))
        diagnostic = ns["probe_terminal_diagnostic"]
        # Every previously invalid known-close capture remains a HOLD. A
        # finite known child label can be projected even if stderr is nonempty,
        # but the strict parser never accepts that capture as the ordinary
        # failure label. Unknown/untrusted stdout and stderr never appear.
        cases = (
            (78, b"", b"", "probe-terminal-stdout-empty-stderr-empty"),
            (78, b"", b"invented-stderr", "probe-terminal-stdout-empty-stderr-present"),
            (78, b"x" * 257, b"", "probe-terminal-stdout-oversize-stderr-empty"),
            (78, b"x" * 257, b"invented-stderr", "probe-terminal-stdout-oversize-stderr-present"),
            (78, b"invented-stdout", b"", "probe-terminal-stdout-wire-stderr-empty"),
            (78, prefix + b"landlock-abi\nextra\n", b"invented-stderr", "probe-terminal-stdout-wire-stderr-present"),
            (78, prefix + bytes([255]) + b"\n", b"", "probe-terminal-stdout-nonascii-stderr-empty"),
            (78, prefix + bytes([255]) + b"\n", b"invented-stderr", "probe-terminal-stdout-nonascii-stderr-present"),
            (78, prefix + b"invented-secret\n", b"", "probe-terminal-stdout-label-stderr-empty"),
            (78, prefix + b"invented-secret\n", b"invented-stderr", "probe-terminal-stdout-label-stderr-present"),
            (78, prefix + b"landlock-abi\n", b"invented-stderr", "probe-terminal-stderr-known-landlock-abi"),
            (
                78,
                prefix + b"seccomp-allow-read\n",
                b"invented-stderr",
                "probe-terminal-stderr-known-seccomp-allow-read",
            ),
            (78, prefix + b"PermissionError\n", b"invented-stderr", "probe-terminal-stderr-known-PermissionError"),
            (78, b"x" * 65537, b"", "probe-terminal-capture-shape"),
            (78, b"", b"x" * 65537, "probe-terminal-capture-shape"),
            (79, b"", b"", "probe-terminal-capture-shape"),
        )
        fake_module = SimpleNamespace(
            Hold=FakeKernelHold,
            Unknown=FakeKernelUnknown,
            safe_kernel_label=ns["safe_kernel_label"],
            safe_kernel_unknown_label=ns["safe_kernel_unknown_label"],
        )
        with patch.dict(subject.sys.modules, {"_flitz_sandbox_kernel_authority": fake_module}):
            for rc, out, err, expected in cases:
                self.assertIsNone(parser(rc, out, err))
                self.assertEqual(diagnostic(rc, out, err), expected)
                self.assertEqual(ns["safe_kernel_label"](expected), expected)
                self.assertEqual(subject.safe_failure(FakeKernelHold(expected)), "sandbox-" + expected)
                self.assertIsNone(subject.safe_unknown(FakeKernelHold(expected)))
            self.assertIsNone(ns["safe_kernel_label"]("probe-terminal-stderr-known-invented-secret"))
            self.assertEqual(
                subject.safe_failure(FakeKernelHold("probe-terminal-stderr-known-invented-secret")), "sandbox-Hold"
            )
        self.assertEqual(parser(78, prefix + b"landlock-abi\n", b""), "landlock-abi")

    def test_inherited_fd_roster_transient_vs_persistent_controls(self):
        # Execute only the exact reviewed pure descriptor gate AST with
        # invented metadata. No real /proc, descriptor inspection or kernel.
        role = Path(__file__).with_name("flitz_python_project_sandbox.py")
        raw, _ = subject.read_held(role, SANDBOX_PIN[0], SANDBOX_PIN)
        original = ast.parse(raw)
        selected = [
            node
            for node in original.body
            if isinstance(node, ast.FunctionDef) and node.name in {"need", "verify_inherited_fd_roster"}
        ]
        self.assertEqual(len(selected), 2)
        ns = {
            "Hold": FakeKernelHold,
            "errno": errno,
            "stat": stat,
            "persistent_fd_metadata": lambda fd, observed, phase: "inherited-fd-persistent",
        }
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<exact-invented-self-fd-gate>", "exec"), ns)
        gate = ns["verify_inherited_fd_roster"]

        def run_case(names, live=(), bad=None, wrong_std=None):
            calls = []

            def listing(path):
                self.assertEqual(path, "/proc/self/fd")
                calls.append("list")
                return names

            def info(fd):
                calls.append(fd)
                if fd <= 2:
                    mode = stat.S_IFDIR if fd == wrong_std else (stat.S_IFREG, stat.S_IFCHR, stat.S_IFIFO)[fd]
                    return SimpleNamespace(st_mode=mode)
                if fd in live:
                    return SimpleNamespace(st_mode=stat.S_IFREG)
                raise OSError(bad if bad is not None else errno.EBADF, "invented metadata only")

            ns["os"] = SimpleNamespace(listdir=listing, fstat=info)
            return calls

        for names, extras in (
            (["0", "1", "2"], ()),
            (["0", "1", "2", "3", "4"], (3, 4)),
            (["7", "2", "3", "0", "1"], (3, 7)),
        ):
            calls = run_case(names)
            gate("prelib")
            self.assertEqual(calls, ["list", *extras, 0, 1, 2])
        for names, live, expected_calls in (
            (["0", "1", "2", "3"], (3,), ["list", 3]),
            (["0", "1", "2", "3", "10"], (10,), ["list", 3, 10]),
        ):
            calls = run_case(names, live=live)
            with self.assertRaisesRegex(FakeKernelHold, "inherited-fd-persistent"):
                gate("prelib")
            self.assertEqual(calls, expected_calls)
        for error in (errno.EIO, errno.EACCES):
            calls = run_case(["0", "1", "2", "3"], bad=error)
            with self.assertRaisesRegex(FakeKernelHold, "inherited-fd-probe"):
                gate("prelib")
            self.assertEqual(calls, ["list", 3])
        for names in (
            ("0", "1", "2"),
            ["0", "1"],
            ["0", "2", "3"],
            ["0", "1", "2", "2"],
            ["0", "1", "2", "03"],
            ["0", "1", "2", "-3"],
            ["0", "1", "2", "٣"],
            ["0", "1", "2", "2147483648"],
            ["0", "1", "2", "12345678901"],
            [str(i) for i in range(33)],
        ):
            calls = run_case(names)
            with self.assertRaisesRegex(FakeKernelHold, "inherited-fd-roster"):
                gate("prelib")
            self.assertEqual(calls, ["list"])
        calls = run_case(["0", "1", "2"], wrong_std=1)
        with self.assertRaisesRegex(FakeKernelHold, "inherited-capture-fd"):
            gate("prelib")
        self.assertEqual(calls, ["list", 0, 1])

    def test_persistent_fd_metadata_type_flags_inode_and_ofd(self):
        role = Path(__file__).with_name("flitz_python_project_sandbox.py")
        raw, _ = subject.read_held(role, SANDBOX_PIN[0], SANDBOX_PIN)
        original = ast.parse(raw)
        selected = [
            node
            for node in original.body
            if isinstance(node, ast.FunctionDef) and node.name in {"persistent_fd_label", "persistent_fd_metadata"}
        ]
        self.assertEqual(len(selected), 2)
        ns = {"stat": stat, "os": SimpleNamespace(O_PATH=0x200000, O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_ACCMODE=3)}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "<exact-invented-fd-metadata>", "exec"), ns)

        def row(kind, inode):
            return SimpleNamespace(st_mode=kind, st_dev=1, st_ino=inode, st_rdev=0)

        calls = []
        stdio = {0: row(stat.S_IFCHR, 1), 1: row(stat.S_IFREG, 2), 2: row(stat.S_IFREG, 3)}

        def fake_stat(index):
            calls.append(("stat", index))
            return stdio[index]

        ns["os"].fstat = fake_stat

        def fcntl_mock(fd, cmd, arg=0):
            calls.append(("fcntl", fd, cmd, arg))
            if cmd == 1:
                return 1
            if cmd == 3:
                return 2
            if cmd == 1027:
                return int(fd == 1 and arg == 3)
            raise AssertionError("non-metadata operation")

        ns["fcntl"] = SimpleNamespace(fcntl=fcntl_mock, F_GETFD=1, F_GETFL=3, FD_CLOEXEC=1, F_DUPFD_QUERY=1027)
        detail = ns["persistent_fd_metadata"]
        label = ns["persistent_fd_label"]
        self.assertEqual(detail(3, row(stat.S_IFREG, 2), "prelib"), "inherited-fd-persistent-prelib-n3-reg-rw-ce-i2-o2")
        self.assertEqual(
            calls,
            [
                ("fcntl", 3, 1, 0),
                ("fcntl", 3, 3, 0),
                ("stat", 0),
                ("stat", 1),
                ("stat", 2),
                ("fcntl", 0, 1027, 3),
                ("fcntl", 1, 1027, 3),
                ("fcntl", 2, 1027, 3),
            ],
        )
        calls.clear()
        ns["fcntl"].F_DUPFD_QUERY = 1028
        self.assertEqual(
            detail(10, row(stat.S_IFSOCK, 99), "postlib"), "inherited-fd-persistent-postlib-n10-sock-rw-ce-i0-ou"
        )
        self.assertFalse(any(call[0] == "fcntl" and call[2] == 1028 for call in calls))
        calls.clear()

        def unavailable(fd, cmd, arg=0):
            calls.append(("fcntl", fd, cmd, arg))
            raise OSError(errno.EINVAL, "invented metadata unavailable")

        ns["fcntl"].fcntl = unavailable
        ns["fcntl"].F_DUPFD_QUERY = 1027
        self.assertEqual(detail(4, row(stat.S_IFDIR, 99), "prelib"), "inherited-fd-persistent-prelib-n4-dir-u-u-i0-ou")
        for valid in (
            "inherited-fd-persistent-prelib-n3-reg-rw-ce-i2-o2",
            "inherited-fd-persistent-postlib-n2147483647-dir-path-u-iu-ou",
        ):
            self.assertTrue(label(valid))
        for invalid in (
            "inherited-fd-persistent-prelib-n03-reg-rw-ce-i2-o2",
            "inherited-fd-persistent-prelib-n2147483648-reg-rw-ce-i2-o2",
            "inherited-fd-persistent-prelib-n3-reg-rw-ce-i8-o2",
            "inherited-fd-persistent-prelib-n3-reg-rw-ce-i2-o8",
            "inherited-fd-persistent-prelib-n3-reg-rw-ce-i2-o2-secret",
            "inherited-fd-persistent-unknown-n3-reg-rw-ce-i2-o2",
        ):
            self.assertFalse(label(invalid))

    def test_wrapper_safe_failure_does_not_expose_unknown_text(self):
        self.assertEqual(subject.safe_failure(subject.Hold("preflight-pin")), "preflight-pin")
        self.assertEqual(subject.safe_failure(subject.Hold("invented-arbitrary-value")), "unclassified-HOLD")
        self.assertEqual(subject.safe_failure(PermissionError("invented arbitrary value")), "PermissionError")

    def test_source_event_and_private_symlink_refuse_before_resolve(self):
        for kind in ("source", "event", "private"):
            with self.subTest(kind=kind):
                f = FakeJob(self)
                witness = f.start() if kind == "private" else None
                if kind == "source":
                    target = f.workspace / "tools/ci/flitz_python_project_sandbox.py"
                elif kind == "event":
                    target = f.event_path
                else:
                    target = f.work / "actor/flitz_python_project_sandbox.py"
                    target.chmod(0o600)
                outside = f.root / "invented-outside.bin"
                outside.write_bytes(b"not to be resolved or read")
                target.unlink()
                target.symlink_to(outside)
                original = Path.resolve

                def guarded(path, *args, target=target, original=original, **kwargs):
                    if path == target:
                        raise AssertionError("symlink leaf resolved before regular admission")
                    return original(path, *args, **kwargs)

                with (
                    patch.object(Path, "resolve", guarded),
                    self.assertRaisesRegex(subject.Hold, "preflight-regular-leaf"),
                ):
                    if witness is None:
                        f.start()
                    else:
                        subject.verify_hosted_probe(witness)
                self.assertEqual(f.calls.count("probe"), 1 if kind == "private" else 0)
                f.stack.close()

    def test_relative_parent_and_double_slash_lexical_refusal_before_io(self):
        for kind in ("relative", "parent", "anchor"):
            with self.subTest(kind=kind):
                f = FakeJob(self)
                target = {
                    "relative": Path("relative-workspace"),
                    "parent": f.root / ".." / "other",
                    "anchor": Path("//invented-unc/workspace"),
                }[kind]
                original_lstat, original_resolve = Path.lstat, Path.resolve

                def guard_lstat(path, *args, target=target, original_lstat=original_lstat, **kwargs):
                    if path == target:
                        raise AssertionError("invalid lexical path lstat")
                    return original_lstat(path, *args, **kwargs)

                def guard_resolve(path, *args, target=target, original_resolve=original_resolve, **kwargs):
                    if path == target:
                        raise AssertionError("invalid lexical path resolve")
                    return original_resolve(path, *args, **kwargs)

                with (
                    patch.object(Path, "lstat", guard_lstat),
                    patch.object(Path, "resolve", guard_resolve),
                    self.assertRaisesRegex(subject.Hold, "preflight-lexical-path"),
                ):
                    subject.run_hosted_probe(target, f.work)
                self.assertEqual(f.calls, [])
                self.assertEqual(list(f.work.iterdir()), [])
                f.stack.close()

    def test_ancestor_symlink_refused_before_leaf_io(self):
        f = FakeJob(self)
        outside = f.root / "invented-outside"
        outside.mkdir()
        (outside / "event.json").write_bytes(b"not to be read")
        alias = f.runner / "alias"
        alias.symlink_to(outside, target_is_directory=True)
        target = alias / "event.json"
        os.environ["GITHUB_EVENT_PATH"] = str(target)
        original_lstat, original_resolve = Path.lstat, Path.resolve

        def guard_lstat(path, *args, **kwargs):
            if path == target:
                raise AssertionError("leaf lstat after unadmitted ancestor")
            return original_lstat(path, *args, **kwargs)

        def guard_resolve(path, *args, **kwargs):
            if path == target:
                raise AssertionError("leaf resolve after unadmitted ancestor")
            return original_resolve(path, *args, **kwargs)

        with (
            patch.object(Path, "lstat", guard_lstat),
            patch.object(Path, "resolve", guard_resolve),
            self.assertRaisesRegex(subject.Hold, "preflight-ancestor"),
        ):
            f.start()
        self.assertEqual(f.calls, [])
        self.assertEqual(list(f.work.iterdir()), [])

    def test_invalid_public_event_refused_before_main_mkdir(self):
        f = FakeJob(self)
        f.event_payload["forced"] = True
        f.event_path.write_bytes(wire(f.event_payload))
        target = f.runner / "flitz-project-kernel-neutral-10-1"
        with (
            patch.object(subject.sys, "argv", ["preflight"]),
            self.assertRaisesRegex(subject.Hold, "preflight-early-event"),
        ):
            subject.main()
        self.assertFalse(target.exists())
        self.assertEqual(f.calls, [])

    def test_kernel_unknown_typed_and_sticky_no_receipt_or_successor(self):
        f = FakeJob(self)
        f.failure = "probe-launch-unknown"
        with patch.dict(subject.sys.modules, {"_flitz_sandbox_kernel_authority": f.sandbox}):
            with self.assertRaises(FakeKernelUnknown) as error:
                f.start()
            self.assertEqual(subject.safe_unknown(error.exception), "probe-launch-unknown")
            self.assertEqual(
                subject.safe_unknown(FakeKernelUnknown("invented-arbitrary-value")), "probe-unclassified-unknown"
            )
        self.assertTrue(subject._ATTEMPTED)
        self.assertFalse((f.work / "receipt.json").exists())
        other = f.runner / "second"
        other.mkdir(mode=0o700)
        with self.assertRaisesRegex(subject.Hold, "preflight-one-attempt"):
            subject.run_hosted_probe(f.workspace, other)
        self.assertEqual(f.calls.count("probe"), 1)

    def test_work_outside_runner_refused_before_leaf_io(self):
        f = FakeJob(self)
        target = f.root / "outside-runner"
        original_lstat, original_resolve = Path.lstat, Path.resolve

        def guard_lstat(path, *args, **kwargs):
            if path == target:
                raise AssertionError("unadmitted work leaf lstat")
            return original_lstat(path, *args, **kwargs)

        def guard_resolve(path, *args, **kwargs):
            if path == target:
                raise AssertionError("unadmitted work leaf resolve")
            return original_resolve(path, *args, **kwargs)

        with (
            patch.object(Path, "lstat", guard_lstat),
            patch.object(Path, "resolve", guard_resolve),
            self.assertRaisesRegex(subject.Hold, "preflight-fresh-work"),
        ):
            subject.run_hosted_probe(f.workspace, target)
        self.assertEqual(f.calls, [])


if __name__ == "__main__":
    unittest.main()
