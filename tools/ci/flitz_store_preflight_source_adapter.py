"""Read the fixed Store source roster from the exact committed Git tree.

This is a current source-consistency guard, not a workflow execution,
scanner, shipping-body read, or release/title decision.
"""

import json
import os
import re
import resource
import stat
import subprocess
import sys
import tempfile
import time

from flitz_store_preflight_source_contract import (
    MAX_ROLE,
    MAX_SOURCE,
    MAX_WORKFLOW,
    REPOS,
    Hold,
    assignment,
    check_contract,
    check_pin,
    compare_native,
    digest,
    hexid,
    literal,
    need,
    workflow_ast,
)

WORKFLOW = ".github/workflows/flitz-store-preflight.yml"
FIXED_ROLES = (
    "include/flitz/commerce/store_entitlement_adapter_r0.hpp",
    "include/flitz/commerce/store_entitlement_gate.hpp",
    "tests/commerce/CMakeLists.txt",
    "tests/commerce/README.md",
    "tests/store_entitlement_adapter_r0_tests.cpp",
    "tools/ci/flitz_clean_shipping_closure.py",
    "tools/ci/flitz_configured_route_adapter.py",
    "tools/ci/flitz_native_coverage_hosted.py",
    "tools/ci/flitz_private_store_evidence.py",
    "tools/ci/flitz_security_coverage.py",
    "tools/ci/flitz_security_current_receipt.py",
    "tools/ci/flitz_security_event_route.py",
    "tools/ci/flitz_security_route.py",
    "tools/ci/flitz_store_audit_contract.py",
    "tools/ci/flitz_store_audit_matrix.json",
    "tools/ci/flitz_store_audit_policy.py",
    "tools/ci/flitz_store_audit_security.py",
    "tools/ci/flitz_store_preflight.py",
    "tools/ci/flitz_store_preflight_hosted.py",
    "tools/ci/flitz_store_preflight_native_route.py",
    "tools/ci/flitz_store_ui_selector.py",
    "tools/ci/test_flitz_clean_shipping_closure.py",
    "tools/ci/test_flitz_configured_route_adapter.py",
    "tools/ci/test_flitz_private_store_evidence.py",
    "tools/ci/test_flitz_security_current_receipt.py",
    "tools/ci/test_flitz_security_event_route.py",
    "tools/ci/test_flitz_security_route.py",
    "tools/ci/test_flitz_store_audit_policy.py",
    "tools/ci/test_flitz_store_audit_security.py",
    "tools/ci/test_flitz_store_preflight.py",
    "tools/ci/test_flitz_store_preflight_hosted.py",
    "tools/ci/test_flitz_store_preflight_native_route.py",
    "tools/ci/test_flitz_store_ui_selector.py",
)
FIXED_READS = frozenset((WORKFLOW, *FIXED_ROLES))
REPOSITORY_IDS = {"strmt7/FlitzZip": "1269047288", "strmt7/FlitzFS": "1449269445", "strmt7/FlitzRAM": "1519938174"}
MAX_NATIVE = 2 * 1024**2
MAX_ROWS = 8192
MAX_PATH = 1024
MAX_STDERR = 8192
GIT = "/usr/bin/git"
GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/nonexistent",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_PROTOCOL_FROM_USER": "0",
}
GIT_PREFIX = (GIT, "--no-pager", "--no-replace-objects", "-c", "protocol.allow=never")
OID = re.compile(rb"[0-9a-f]{40}\Z")
SIZE = re.compile(rb"(?:0|[1-9][0-9]{0,15})\Z")


class Unknown(RuntimeError):
    """Direct child retirement unproved; no further source contact."""


def parse_native(wire):
    """Bound and validate the metadata roster before any blob body is requested."""
    need(type(wire) is bytes and 0 < len(wire) <= MAX_NATIVE and wire.endswith(b"\0"), "NATIVE_WIRE")
    count = wire.count(b"\0")
    need(0 < count <= MAX_ROWS, "NATIVE_COUNT")
    paths = set()
    folded = set()
    native = {}
    for row in wire[:-1].split(b"\0"):
        need(row.count(b"\t") == 1, "NATIVE_ROW")
        meta, raw_path = row.split(b"\t")
        need(0 < len(raw_path) <= MAX_PATH, "NATIVE_PATH")
        try:
            path = raw_path.decode("utf-8", "strict")
        except UnicodeError:
            raise Hold("NATIVE_PATH") from None
        need(
            all(part not in ("", ".", "..") for part in path.split("/"))
            and not any(ord(ch) < 32 or ord(ch) == 127 or ch == "\\" for ch in path),
            "NATIVE_PATH",
        )
        need(path not in paths and path.casefold() not in folded, "NATIVE_ALIAS")
        paths.add(path)
        folded.add(path.casefold())
        fields = meta.split()
        need(len(fields) == 4, "NATIVE_FIELDS")
        mode, kind, oid, size = fields
        need(OID.fullmatch(oid) is not None, "NATIVE_ID")
        # No directory rows in ls-tree -r (without -t). Gitlinks are metadata
        # only and can never be an admitted source/shipping blob.
        if (mode, kind, size) == (b"160000", b"commit", b"-"):
            continue
        need(mode in (b"100644", b"100755", b"120000") and kind == b"blob", "NATIVE_ROLE")
        need(SIZE.fullmatch(size) is not None, "NATIVE_SIZE")
        native[path] = (mode.decode("ascii"), oid.decode("ascii"), int(size))
    return native


def workflow_pin(native):
    row = native.get(WORKFLOW)
    need(
        type(row) is tuple
        and len(row) == 3
        and row[0] == "100644"
        and hexid(row[1], 40)
        and type(row[2]) is int
        and 0 < row[2] <= MAX_WORKFLOW,
        "WORKFLOW_NATIVE",
    )
    return row


def verify_committed(repository, native, reader):
    """Injectable body reader; never accepts a workflow-derived arbitrary path."""
    need(type(repository) is str and repository in REPOS and type(native) is dict, "CONTEXT")
    outer_pin = workflow_pin(native)
    workflow = reader(WORKFLOW, outer_pin)
    need(type(workflow) is bytes and len(workflow) == outer_pin[2], "WORKFLOW_BODY_EXTENT")
    pins_raw = literal(assignment(workflow_ast(workflow), "PINS"))
    need(type(pins_raw) is dict and set(pins_raw) == set(FIXED_ROLES), "FIXED_PIN_ROSTER")
    pins = {p: check_pin(pins_raw[p]) for p in FIXED_ROLES}
    need(sum(pin[0] for pin in pins.values()) <= MAX_SOURCE, "OUTER_EXTENT")
    # Reject all current native mismatches before the first admitted source
    # read, rather than trying another path, reference or input body.
    for path, pin in pins.items():
        compare_native(native, path, pin)
    bodies = {}
    for path in FIXED_ROLES:
        raw = reader(path, native[path])
        need(type(raw) is bytes and len(raw) == pins[path][0], "ROLE_BODY_EXTENT")
        need(
            digest(raw) == pins[path][1]
            and digest(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw) == pins[path][3],
            "ROLE_BODY_PIN",
        )
        bodies[path] = raw
    # The checker verifies raw + framed SHA256, every native tuple, shared
    # authority and current shipping metadata, never reads shipping bodies.
    return check_contract(repository, workflow, bodies, native)


def natural_status(value):
    if type(value) is not int or not 0 <= value <= 255:
        raise Unknown("GIT_TERMINAL")
    return value


class CurrentGit:
    """Fixed read-only Git operations in one current checkout; no shell or retry."""

    def __init__(self, cwd, head):
        self.cwd = cwd
        self.head = head
        self.deadline = time.monotonic() + 120.0

    def _capture(self, args, cap, payload=None):
        need(
            0 < cap <= MAX_NATIVE and (payload is None or (type(payload) is bytes and len(payload) <= MAX_ROLE)),
            "GIT_CAP",
        )
        left = self.deadline - time.monotonic()
        need(left > 0.0, "GIT_DEADLINE")
        # Bounded unlinked files avoid accumulating unexpected pipe output.
        # Both are closed before any result is returned to the next command.
        with tempfile.TemporaryFile(dir="/tmp") as out, tempfile.TemporaryFile(dir="/tmp") as err:

            def limits():
                extent = max(cap + 1, MAX_STDERR + 1)
                resource.setrlimit(resource.RLIMIT_FSIZE, (extent, extent))
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

            try:
                process = subprocess.Popen(
                    (*GIT_PREFIX, *args),
                    cwd=self.cwd,
                    env=GIT_ENV,
                    stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                    stdout=out,
                    stderr=err,
                    close_fds=True,
                    start_new_session=True,
                    preexec_fn=limits,
                )
            except (OSError, subprocess.SubprocessError):
                raise Unknown("GIT_START") from None
            try:
                process.communicate(payload, timeout=min(10.0, left))
            except subprocess.TimeoutExpired:
                # The child is owned, but timing/termination is not evidence.
                # Do not consume captures or start any successor.
                try:
                    if process.poll() is None:
                        os.killpg(process.pid, 9)
                        process.wait(timeout=5.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass
                raise Unknown("GIT_TIMEOUT") from None
            except (OSError, subprocess.SubprocessError):
                raise Unknown("GIT_COMMUNICATE") from None
            rc = natural_status(process.returncode)
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                pass
            except OSError:
                raise Unknown("GIT_GROUP") from None
            else:
                raise Unknown("GIT_GROUP")
            need(rc == 0, "GIT_RETURN")
            need(os.fstat(out.fileno()).st_size <= cap and os.fstat(err.fileno()).st_size == 0, "GIT_CAPTURE")
            out.seek(0)
            result = out.read(cap + 1)
            need(len(result) <= cap and out.read(1) == b"", "GIT_CAPTURE")
            return result

    def identity(self):
        need(self._capture(("rev-parse", "--show-object-format"), 16) == b"sha1\n", "GIT_FORMAT")
        need(self._capture(("rev-parse", "--verify", "HEAD"), 41) == self.head.encode() + b"\n", "GIT_HEAD")
        root = self._capture(("rev-parse", "--show-toplevel"), MAX_PATH + 1)
        need(root == os.fsencode(self.cwd) + b"\n", "GIT_ROOT")
        tree = self._capture(("rev-parse", "--verify", "HEAD^{tree}"), 41)
        need(len(tree) == 41 and tree.endswith(b"\n") and OID.fullmatch(tree[:-1]) is not None, "GIT_TREE")
        return tree

    def native(self):
        return parse_native(self._capture(("ls-tree", "-r", "-l", "-z", "--full-tree", self.head), MAX_NATIVE))

    def read_role(self, path, row):
        need(path in FIXED_READS and type(row) is tuple and len(row) == 3, "READ_ROLE")
        mode, oid, extent = row
        cap = MAX_WORKFLOW if path == WORKFLOW else MAX_ROLE
        need(mode == "100644" and hexid(oid, 40) and type(extent) is int and 0 < extent <= cap, "READ_PIN")
        raw = self._capture(("cat-file", "blob", oid), extent)
        need(len(raw) == extent, "READ_EXTENT")
        # Git-native identity is metadata, not a cryptographic trust claim.
        # hash-object has no -w option and reads only the already admitted bytes.
        actual = self._capture(("hash-object", "--no-filters", "-t", "blob", "--stdin"), 41, raw)
        need(actual == oid.encode("ascii") + b"\n", "READ_NATIVE")
        return raw


def event_context(env, cwd):
    repo, head = env.get("GITHUB_REPOSITORY"), env.get("GITHUB_SHA")
    need(
        type(repo) is str
        and repo in REPOS
        and hexid(head, 40)
        and env.get("GITHUB_WORKFLOW_SHA") == head
        and env.get("GITHUB_REPOSITORY_ID") == REPOSITORY_IDS[repo]
        and env.get("GITHUB_REPOSITORY_OWNER_ID") == "28989754"
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
        and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and env.get("GITHUB_REF") == "refs/heads/main"
        and env.get("GITHUB_EVENT_NAME") in ("push", "workflow_dispatch"),
        "EVENT_CONTEXT",
    )
    need(
        type(cwd) is str
        and os.path.isabs(cwd)
        and cwd == env.get("GITHUB_WORKSPACE")
        and cwd == os.path.realpath(cwd)
        and len(os.fsencode(cwd)) <= MAX_PATH,
        "WORKSPACE",
    )
    return repo, head


def main():
    try:
        cwd = os.getcwd()
        repository, head = event_context(os.environ, cwd)
        stock = os.lstat(GIT)
        need(
            stat.S_ISREG(stock.st_mode)
            and stock.st_uid == stock.st_gid == 0
            and not stock.st_mode & 0o022
            and stock.st_mode & 0o111 != 0
            and not os.access(GIT, os.W_OK, effective_ids=True),
            "GIT_STOCK",
        )
        owner = CurrentGit(cwd, head)
        before = owner.identity()
        native = owner.native()
        result = verify_committed(repository, native, owner.read_role)
        need(owner.native() == native and owner.identity() == before, "GIT_REJOIN")
        result["head"] = head
        result["tree"] = before[:-1].decode("ascii")
        print("FLITZ_STORE_COMMITTED_SOURCE_CONTRACT " + json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except Unknown as exc:
        reason = str(exc)
        if reason not in ("GIT_START", "GIT_TIMEOUT", "GIT_COMMUNICATE", "GIT_TERMINAL", "GIT_GROUP"):
            reason = "INTERNAL_UNKNOWN"
        print("FLITZ_STORE_COMMITTED_SOURCE_CONTRACT_UNKNOWN " + reason + " successor=NO", file=sys.stderr)
        return 79
    except Hold as exc:
        # Fixed category only; never expose source, stderr, paths, or metadata.
        reason = str(exc)
        if re.fullmatch(r"[A-Z_]{1,64}", reason) is None:
            reason = "INTERNAL_HOLD"
        print("FLITZ_STORE_COMMITTED_SOURCE_CONTRACT_HOLD " + reason, file=sys.stderr)
        return 78
    except (OSError, ValueError, TypeError, RecursionError, MemoryError):
        print("FLITZ_STORE_COMMITTED_SOURCE_CONTRACT_HOLD INTERNAL_HOLD", file=sys.stderr)
        return 78


if __name__ == "__main__":
    raise SystemExit(main())
