"""Original RAM automatic direct-child custody gate, injected Ops only.

The exact caller must qualify the stock executable, argv, hosted scope,
identity, file-stream custody and actual pidfd natural-wait helper. This
gate does not launch a process or perform an OS call itself. Its Ops model
is synchronous, single owner and nonmoving; unknown stops the entire actor.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import re
from pathlib import PurePosixPath

MIB = 1024 * 1024
MAX_STREAM = 16 * MIB
MAX_INPUT = 128 * 1024
MAX_SECONDS = 240.0
SCHEMA = "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0"
LLVM_COMMIT = "8bd1f7f0e77138b8a5a310dd1d74e74510aa32a3"
DIRECT = {
    "pidfdObservation": True,
    "knownDirectClose": True,
    "descendants": "UNASSESSED",
}
ENV_KEYS = frozenset((
    "HOME", "PATH", "LC_ALL", "LANG", "RUNNER_TRACKING_ID", "TMPDIR",
    "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL", "GIT_NO_LAZY_FETCH",
    "GIT_TERMINAL_PROMPT", "GIT_NO_REPLACE_OBJECTS", "GIT_OPTIONAL_LOCKS",
    "GH_PROMPT_DISABLED", "GH_NO_UPDATE_NOTIFIER", "NO_COLOR", "GH_TOKEN",
))


class ChildHold(ValueError):
    """Fixed private refusal; no raw argv, stream or credential output."""


def need(ok, reason):
    if not ok:
        raise ChildHold(reason)


def absolute(value):
    need(type(value) is str and 0 < len(value) <= 4096
         and re.fullmatch(r"/[A-Za-z0-9._+@=,/-]+", value) is not None
         and all(part not in ("", ".", "..") for part in value[1:].split("/"))
         and PurePosixPath(value).as_posix() == value, "PATH")
    return value


def identity(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


@dataclass(frozen=True)
class Spec:
    label: str
    argv: tuple
    environment: tuple
    input_bytes: bytes | None
    cap: int
    timeout: float


@dataclass(frozen=True)
class Streams:
    stdin: object | None
    stdout: object
    stderr: object


@dataclass(frozen=True)
class Process:
    raw: object


def attestation_pair(gh, asset, bundle):
    # The stock caller separately proves all three exact retained paths.
    absolute(gh)
    absolute(asset)
    absolute(bundle)
    need(asset != bundle and gh not in (asset, bundle), "ATTESTATION_PATH")
    online = (
        gh, "attestation", "verify", asset, "--repo", "llvm/llvm-project",
        "--signer-workflow", "llvm/llvm-project/.github/workflows/release-binaries.yml",
        "--source-ref", "refs/tags/llvmorg-23.1.8",
        "--source-digest", LLVM_COMMIT, "--signer-digest", LLVM_COMMIT,
        "--deny-self-hosted-runners", "--predicate-type", "https://slsa.dev/provenance/v1",
        "--format", "json",
    )
    return online, online + ("--bundle", bundle)


def plan(label, argv, env, data, cap, timeout):
    need(type(label) is str and re.fullmatch(r"[a-z0-9-]{1,96}", label) is not None
         and type(argv) in (tuple, list) and 0 < len(argv) <= 64
         and all(type(value) is str and 0 < len(value) <= 4096
                 and value.isascii() and all(32 <= ord(ch) <= 126 for ch in value)
                 for value in argv)
         and sum(len(value) + 1 for value in argv) <= 16384, "ARGV")
    absolute(argv[0])
    need(type(env) is dict and 0 < len(env) <= 20
         and all(type(key) is str and type(value) is str and len(value) <= 4096
                 and value.isascii() and all(32 <= ord(ch) <= 126 for ch in value)
                 for key, value in env.items())
         and set(env) <= ENV_KEYS
         and sum(len(key) + 1 + len(value) + 1 for key, value in env.items()) <= 16384,
         "ENVIRONMENT")
    need(env.get("PATH") == "/usr/bin:/bin" and env.get("LC_ALL") == env.get("LANG") == "C",
         "ENVIRONMENT")
    absolute(env.get("HOME"))
    absolute(env.get("TMPDIR"))
    need(data is None or type(data) is bytes and len(data) <= MAX_INPUT, "INPUT")
    need(type(cap) is int and 0 < cap <= MAX_STREAM
         and type(timeout) in (int, float) and math.isfinite(timeout)
         and 0 < timeout <= MAX_SECONDS, "LIMIT")
    return Spec(label, tuple(argv), tuple(sorted(env.items())), data, cap, float(timeout))


class OwnerGate:
    """One exact injected Ops graph; no destructor cleanup or forced successor.

    Ops owns any partial raw resources on acquisition exceptions and remains
    retained with the original pending graph. Its open operation returns an
    immutable Streams owner record; launch returns an immutable Process
    wrapper. Its wait must delegate to the exact admitted natural pidfd
    helper. Its read operation repeats bounded private streams to EOF and
    its close operation retires only exact known parent stream ownership.
    """
    def __init__(self, ops, publisher=None):
        self.ops = ops
        self.publisher = None
        if publisher is not None:
            need(type(publisher) is tuple and len(publisher) == 3, "PUBLISHER")
            self.publisher = attestation_pair(*publisher)
        self.attest_cursor = 0
        self.blocked = False
        self.pending = None
        self.last = None

    def now(self):
        value = self.ops.now()
        need(type(value) in (int, float) and math.isfinite(value), "CLOCK")
        return float(value)

    def remaining(self, pending):
        now = self.now()
        need(pending["start"] <= now < pending["until"]
             and now >= pending["last_clock"], "DEADLINE")
        pending["last_clock"] = now

    def execute(self, label, argv, env, data, cap, timeout):
        need(not self.blocked and self.pending is None, "OWNER_BLOCKED")
        try:
            spec = plan(label, argv, env, data, cap, timeout)
            token = dict(spec.environment).get("GH_TOKEN")
            publisher_label = label in ("attestation-online", "attestation-bundle")
            if publisher_label or token is not None:
                need(self.publisher is not None and self.attest_cursor < 2
                     and token is not None and 0 < len(token) <= 4096
                     and label == ("attestation-online", "attestation-bundle")[self.attest_cursor]
                     and spec.argv == self.publisher[self.attest_cursor] and data is None,
                     "ATTESTATION_SCOPE")
        except Exception:
            self.blocked = True
            raise ChildHold("PRECONDITION") from None
        # Reserve the exact immutable attempted spec before first Ops access.
        pending = {"spec": spec, "start": None, "until": None, "last_clock": None,
                   "streams": None, "prelaunch": None, "process": None, "wait": None, "read": None,
                   "close": None, "phase": "CLOCK"}
        self.pending = pending
        try:
            start = self.now()
            pending["start"] = pending["last_clock"] = start
            pending["until"] = start + spec.timeout
            need(math.isfinite(pending["until"]) and pending["until"] > start, "DEADLINE")
            pending["phase"] = "OPEN"
            raw_streams = self.ops.open_streams(spec)
            pending["streams"] = raw_streams
            need(type(raw_streams) is Streams
                 and raw_streams.stdout is not None and raw_streams.stderr is not None
                 and raw_streams.stdout is not raw_streams.stderr
                 and raw_streams.stdout is not raw_streams.stdin
                 and raw_streams.stderr is not raw_streams.stdin
                 and all(value is not self and value is not self.ops and value is not raw_streams
                         for value in (raw_streams.stdin, raw_streams.stdout, raw_streams.stderr))
                 and ((raw_streams.stdin is None) == (spec.input_bytes is None)),
                 "STREAM_OWNER")
            self.remaining(pending)
            pending["phase"] = "PRELAUNCH"
            raw_prelaunch = self.ops.before_launch()
            pending["prelaunch"] = raw_prelaunch
            need(raw_prelaunch is None, "PRELAUNCH")
            self.remaining(pending)
            pending["phase"] = "LAUNCH"
            raw_process = self.ops.launch(spec, raw_streams)
            pending["process"] = raw_process
            need(type(raw_process) is Process and raw_process.raw is not None
                 and all(raw_process.raw is not value for value in (
                     raw_streams.stdin, raw_streams.stdout, raw_streams.stderr,
                     raw_streams, self, self.ops)), "PROCESS_OWNER")
            self.remaining(pending)
            pending["phase"] = "WAIT"
            raw_wait = self.ops.wait_natural(raw_process, pending["until"])
            pending["wait"] = raw_wait
            need(type(raw_wait) is tuple and len(raw_wait) == 2, "DIRECT_WAIT")
            rc, evidence = raw_wait
            need(type(rc) is int and 0 <= rc <= 255 and type(evidence) is dict
                 and len(evidence) == 3 and all(type(key) is str for key in evidence)
                 and set(evidence) == {"pidfdObservation", "knownDirectClose", "descendants"}
                 and evidence["pidfdObservation"] is True
                 and evidence["knownDirectClose"] is True
                 and type(evidence["descendants"]) is str
                 and evidence["descendants"] == "UNASSESSED", "DIRECT_WAIT")
            self.remaining(pending)
            pending["phase"] = "READ"
            raw_read = self.ops.read_streams(raw_streams, spec.cap)
            pending["read"] = raw_read
            need(type(raw_read) is tuple and len(raw_read) == 2
                 and all(type(body) is bytes and len(body) <= spec.cap for body in raw_read),
                 "STREAM_READ")
            self.remaining(pending)
            pending["phase"] = "CLOSE"
            raw_close = self.ops.close_streams(raw_streams)
            pending["close"] = raw_close
            need(raw_close is True, "STREAM_CLOSE")
            pending["phase"] = "KNOWN_RETIRED"
            self.remaining(pending)
        except Exception:
            self.blocked = True
            # All raw attempted objects and the original Ops stay retained.
            # No inferred owner cleanup, no poll, signal, read or successor.
            raise ChildHold("UNKNOWN_OR_DEADLINE") from None
        out, err = raw_read
        row = {
            "schema": SCHEMA, "argv": list(spec.argv), "rc": rc,
            "reason": "natural", "retired": True, "direct_owner": dict(evidence),
            "stdout": identity(out), "stderr": identity(err),
        }
        # Historical value custody is independent of returned mutable dict.
        self.last = (SCHEMA, spec.argv, rc, "natural", True,
                     evidence["pidfdObservation"], evidence["knownDirectClose"],
                     evidence["descendants"], row["stdout"]["bytes"], row["stdout"]["sha256"],
                     row["stderr"]["bytes"], row["stderr"]["sha256"])
        # All exact owners retired; never publish credentials or env values.
        self.pending = None
        if rc != 0:
            self.blocked = True
        elif publisher_label:
            self.attest_cursor += 1
        return row, out, err
