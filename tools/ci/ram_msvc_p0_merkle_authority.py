"""Original neutral Git256 path membership contract for RAM MSVC P0.

No file, process, network, OS, stock, or native metadata operation. An
independent outer event and source holder remain necessary; this module never
credits native ownership. All inputs are immutable builtins or bounded copies.
"""
import base64
import binascii
import hashlib
import re
import struct

ROLE_PATHS = (
    ".github/workflows/ram-msvc-stock-p0.yml",
    "tools/ci/ram_fl11_file_acl_component.ps1",
    "tools/ci/ram_msvc_p0_extd_page.ps1",
    "tools/ci/ram_msvc_p0_extd_pages_frozen.json",
    "tools/ci/ram_msvc_p0_frozen_verifier.ps1",
    "tools/ci/ram_msvc_p0_merkle_authority.ps1",
    "tools/ci/ram_msvc_p0_merkle_authority.py",
    "tools/ci/ram_msvc_p0_mixed_controls_frozen.json",
    "tools/ci/ram_msvc_p0_native_abi.ps1",
    "tools/ci/ram_msvc_p0_native_actor.ps1",
    "tools/ci/ram_msvc_p0_native_owner.ps1",
    "tools/ci/ram_msvc_p0_owner_clarifier_frozen.json",
    "tools/ci/ram_msvc_p0_pending_controls_frozen.json",
    "tools/ci/ram_msvc_p0_phase_decision.ps1",
    "tools/ci/ram_msvc_p0_phase_inputs_frozen.json",
    "tools/ci/ram_msvc_p0_row_projection_frozen.json",
    "tools/ci/ram_msvc_p0_stock_plan_frozen.json",
)
TREE_PATHS = ("", "tools", "tools/ci", ".github", ".github/workflows")
TREE_ROWS = (32, 32, 256, 32, 128)
WORKFLOW = "strmt7/FlitzRAM/.github/workflows/ram-msvc-stock-p0.yml@refs/heads/main"
MAGIC = b"FP0MERK1"
HEADER = struct.Struct("<8sHHIHHHHI32s32s32s")
TREE_HEADER = struct.Struct("<BBHI")
ROLE_HEADER = struct.Struct("<HHI32s32s")
PACKET_CAP = 32768
TREE_CAP = 24576
ROLE_CAP = 131072
ROLES_CAP = 524288
CHUNK = 6000
OUTER_KEYS = ("version", "packetBytes", "packetSha256", "chunks", *(f"chunk{i}" for i in range(6)))
CONTEXT_KEYS = ("head", "parent", "run", "workflow")
HEX = re.compile(r"[0-9a-f]{64}")
RUN = re.compile(r"[1-9][0-9]{0,20}")
NAME = re.compile(rb"[A-Za-z0-9._+@=,-]{1,120}")
ZERO = "0" * 64


class Refuse(ValueError):
    """Fixed typed relation refusal, not an external ownership report."""


def need(condition, reason):
    if not condition:
        raise Refuse(reason)


def bound(value, low, high, reason):
    need(type(value) is int and low <= value <= high, reason)
    return value


def exact_keys(obj, keys, reason):
    need(type(obj) is dict and len(obj) == len(keys), reason)
    need(all(type(k) is str for k in obj), reason)
    need(set(obj) == set(keys), reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def native(kind, raw):
    return digest(kind + b" " + str(len(raw)).encode("ascii") + b"\0" + raw)


def native_id(value):
    return type(value) is str and HEX.fullmatch(value) is not None and value != ZERO


def external_context(context):
    exact_keys(context, CONTEXT_KEYS, "CONTEXT")
    need(all(type(v) is str for v in context.values()), "CONTEXT")
    head, parent, run, workflow = (context[k] for k in CONTEXT_KEYS)
    need(native_id(head) and native_id(parent) and head != parent, "CONTEXT")
    need(RUN.fullmatch(run) is not None and workflow == WORKFLOW, "CONTEXT")
    return head, parent, run


def pack_transport(raw):
    need(type(raw) is bytes, "TRANSPORT_EXTENT")
    n = bound(len(raw), 1, PACKET_CAP, "TRANSPORT_EXTENT")
    count = (n + CHUNK - 1) // CHUNK
    result = {"version": "1", "packetBytes": str(n), "packetSha256": digest(raw), "chunks": str(count)}
    for index in range(6):
        result[f"chunk{index}"] = (
            base64.b64encode(raw[index * CHUNK : (index + 1) * CHUNK]).decode("ascii")
            if index < count else "-"
        )
    return result


def decode_transport(outer):
    exact_keys(outer, OUTER_KEYS, "TRANSPORT_KEYS")
    need(all(type(v) is str for v in outer.values()), "TRANSPORT_KEYS")
    n_text, c_text = outer["packetBytes"], outer["chunks"]
    need(outer["version"] == "1" and re.fullmatch(r"[1-9][0-9]{0,4}", n_text) is not None
         and re.fullmatch(r"[1-6]", c_text) is not None, "TRANSPORT_EXTENT")
    n = bound(int(n_text), 1, PACKET_CAP, "TRANSPORT_EXTENT")
    count = int(c_text)
    need(count == (n + CHUNK - 1) // CHUNK, "TRANSPORT_CHUNK")
    parts = []
    remaining = n
    for index in range(6):
        chunk = outer[f"chunk{index}"]
        if index >= count:
            need(chunk == "-", "TRANSPORT_CHUNK")
            continue
        take = min(remaining, CHUNK)
        need(0 < take <= CHUNK and len(chunk) == 4 * ((take + 2) // 3) <= 8000, "TRANSPORT_CHUNK")
        try:
            raw = base64.b64decode(chunk, validate=True)
        except (ValueError, binascii.Error):
            raise Refuse("TRANSPORT_CHUNK") from None
        need(len(raw) == take and base64.b64encode(raw).decode("ascii") == chunk, "TRANSPORT_CHUNK")
        parts.append(raw)
        remaining -= take
    need(remaining == 0, "TRANSPORT_CHUNK")
    raw = b"".join(parts)
    need(HEX.fullmatch(outer["packetSha256"]) is not None and digest(raw) == outer["packetSha256"], "TRANSPORT_DIGEST")
    return raw


class Cursor:
    def __init__(self, raw):
        self.raw = raw
        self.pos = 0

    def take(self, n, reason):
        need(0 <= n <= len(self.raw) - self.pos, reason)
        start = self.pos
        self.pos += n
        return self.raw[start:self.pos]


def tree_rows(raw, count):
    """Parse one complete ordinary Git256 tree; paths are not OS paths."""
    rows = {}
    folded = set()
    order = b""
    pos = 0
    while pos < len(raw):
        need(len(rows) < count, "TREE_SHAPE")
        end = raw.find(b"\0", pos, min(len(raw), pos + 7 + 120 + 1))
        need(end >= 0 and 32 <= len(raw) - end - 1, "TREE_SHAPE")
        part = raw[pos:end]
        mode, sep, name = part.partition(b" ")
        need(sep == b" " and mode in (b"40000", b"100644"), "TREE_SHAPE")
        need(NAME.fullmatch(name) is not None and name not in (b".", b".."), "TREE_SHAPE")
        key = name + (b"/" if mode == b"40000" else b"")
        lower = name.lower()
        oid = raw[end + 1:end + 33].hex()
        need(key > order and lower not in folded and native_id(oid), "TREE_SHAPE")
        folded.add(lower)
        order = key
        rows[name.decode("ascii")] = (mode, oid)
        pos = end + 33
    need(len(rows) == count, "TREE_SHAPE")
    return rows


def commit_relation(raw, root, parent):
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeError:
        raise Refuse("COMMIT_RELATION") from None
    header, sep, _ = text.partition("\n\n")
    lines = header.split("\n")
    need(sep == "\n\n" and "\0" not in text and "\r" not in header and len(lines) >= 2,
         "COMMIT_RELATION")
    need(lines[0] == "tree " + root and lines[1] == "parent " + parent, "COMMIT_RELATION")
    for line in lines[2:]:
        key = line.partition(" ")[0]
        need(key not in ("tree", "parent"), "COMMIT_RELATION")


def role_observations(bodies):
    """Derive exact pins from independently supplied immutable body bytes."""
    exact_keys(bodies, ROLE_PATHS, "ROLE_ROSTER")
    extent = 0
    for path in ROLE_PATHS:
        b = bodies[path]
        need(type(b) is bytes, "ROLE_BODY")
        n = bound(len(b), 1, ROLE_CAP, "ROLE_BODY")
        need(n <= ROLES_CAP - extent, "ROLE_BODY")
        extent += n
    return {path: (len(bodies[path]), digest(bodies[path]), native(b"blob", bodies[path])) for path in ROLE_PATHS}


def _verify_packet(raw, context, observed_roles, raw_bodies):
    # Internal relation parser; raw bodies are only derived after membership.
    need(type(raw) is bytes and HEADER.size <= len(raw) <= PACKET_CAP, "HEADER")
    cur = Cursor(raw)
    fields = HEADER.unpack(cur.take(HEADER.size, "HEADER"))
    magic, version, header_size, total, run_n, tree_n, role_n, zero, commit_n, hd, pa, rt = fields
    need((magic, version, header_size, total, tree_n, role_n, zero) ==
         (MAGIC, 1, HEADER.size, len(raw), 5, 17, 0), "HEADER")
    bound(run_n, 1, 21, "HEADER")
    bound(commit_n, 1, 2048, "HEADER")
    run_raw = cur.take(run_n, "HEADER")
    commit_raw = cur.take(commit_n, "HEADER")
    head, parent, run = external_context(context)
    root = rt.hex()
    need(hd.hex() == head and pa.hex() == parent and run_raw == run.encode("ascii") and native_id(root),
         "CONTEXT")
    need(native(b"commit", commit_raw) == head, "COMMIT_HASH")
    commit_relation(commit_raw, root, parent)
    tables = []
    tree_ids = []
    tree_extent = 0
    for index, cap in enumerate(TREE_ROWS):
        ordinal, reserved, number, length = TREE_HEADER.unpack(cur.take(TREE_HEADER.size, "TREE_HEADER"))
        need(ordinal == index and reserved == 0, "TREE_HEADER")
        bound(number, 1, cap, "TREE_HEADER")
        bound(length, 1, TREE_CAP - tree_extent, "TREE_HEADER")
        tree_extent += length
        tree = cur.take(length, "TREE_HEADER")
        tables.append(tree_rows(tree, number))
        tree_ids.append(native(b"tree", tree))
    need(tree_ids[0] == root, "TREE_IDENTITY")
    for slot, owner, name in ((1, 0, "tools"), (2, 1, "ci"), (3, 0, ".github"), (4, 3, "workflows")):
        need(tables[owner].get(name) == (b"40000", tree_ids[slot]), "TREE_IDENTITY")
    role_start = cur.pos
    claimed = {}
    total_bodies = 0
    for ordinal, path in enumerate(ROLE_PATHS):
        row_i, path_n, body_n, strong, oid = ROLE_HEADER.unpack(cur.take(ROLE_HEADER.size, "ROLE_HEADER"))
        need(row_i == ordinal and 1 <= path_n <= 240, "ROLE_HEADER")
        bound(body_n, 1, min(ROLE_CAP, ROLES_CAP - total_bodies), "ROLE_HEADER")
        total_bodies += body_n
        name_raw = cur.take(path_n, "ROLE_PATH")
        need(name_raw == path.encode("ascii"), "ROLE_PATH")
        owner, _, name = path.rpartition("/")
        table = tables[TREE_PATHS.index(owner)]
        native_hex = oid.hex()
        need(table.get(name) == (b"100644", native_hex), "ROLE_MEMBERSHIP")
        claimed[path] = (body_n, strong.hex(), native_hex)
    need(cur.pos == len(raw), "HEADER")
    if raw_bodies:
        observed_roles = role_observations(observed_roles)
    exact_keys(observed_roles, ROLE_PATHS, "ROLE_ROSTER")
    for path in ROLE_PATHS:
        obs = observed_roles[path]
        need(type(obs) is tuple and len(obs) == 3 and type(obs[0]) is int and
             type(obs[1]) is str and type(obs[2]) is str, "ROLE_BODY")
        need(obs == claimed[path], "ROLE_BODY")
    authority = {"head": head, "tree": root, "parent": parent,
                 "sourceRoster": digest(raw[role_start:]), "runId": run, "workflow": WORKFLOW}
    return {"relation": "PASS_NEUTRAL_RELATION", "authority": authority, "sourceOwnerKnown": False}


def verify_packet(raw, context, observed_roles):
    """Neutral typed fixture receipt only, not physical source custody."""
    return _verify_packet(raw, context, observed_roles, False)


def verify_bodies(raw, context, independent_bodies):
    """Compute independent observed extent and both hashes from raw bytes."""
    return _verify_packet(raw, context, independent_bodies, True)


def receive(outer, context, independent_bodies):
    return verify_bodies(decode_transport(outer), context, independent_bodies)


def encode_tree_tables(tables):
    """Encode five independently supplied ordinary row groups, not a census of Git.

    Each group is a tuple of exact (mode, ASCII segment, native hex) tuples in
    Git canonical order. An outer independently verified full tree relation
    must supply each complete ancestor group; no file/child reads here.
    """
    exact_keys(tables, TREE_PATHS, "TREE_HEADER")
    output = {}
    total = 0
    for index, path in enumerate(TREE_PATHS):
        rows = tables[path]
        need(type(rows) is tuple, "TREE_HEADER")
        bound(len(rows), 1, TREE_ROWS[index], "TREE_HEADER")
        parts = []
        for record in rows:
            need(type(record) is tuple and len(record) == 3 and all(type(v) is str for v in record), "TREE_SHAPE")
            mode, name, oid = record
            need(mode in ("40000", "100644") and 1 <= len(name) <= 120 and name.isascii() and native_id(oid), "TREE_SHAPE")
            part = mode.encode("ascii") + b" " + name.encode("ascii") + b"\0" + bytes.fromhex(oid)
            total += bound(len(part), 1, TREE_CAP - total, "TREE_HEADER")
            parts.append(part)
        raw = b"".join(parts)
        tree_rows(raw, len(rows))
        output[path] = raw
    return output


def produce(context, commit_raw, raw_trees, independently_held_bodies):
    """Build bounded proof from separately acquired raw inputs, never acquire them.

    Returned transport and relation do not certify the external event, source
    holder, or execution owner. No self hash/pin: role bodies are input bytes.
    """
    head, parent, run = external_context(context)
    need(type(commit_raw) is bytes, "HEADER")
    bound(len(commit_raw), 1, 2048, "HEADER")
    need(native(b"commit", commit_raw) == head, "COMMIT_HASH")
    exact_keys(raw_trees, TREE_PATHS, "TREE_HEADER")
    parts = [run.encode("ascii"), commit_raw]
    aggregate = 0
    for ordinal, path in enumerate(TREE_PATHS):
        raw = raw_trees[path]
        need(type(raw) is bytes, "TREE_HEADER")
        aggregate += bound(len(raw), 1, TREE_CAP - aggregate, "TREE_HEADER")
        # No unbounded count or external parser: scan at most admitted raw bytes.
        # Each entry's fixed 32-byte oid may include NUL; count names by cursor.
        pos, count = 0, 0
        while pos < len(raw):
            end = raw.find(b"\0", pos, min(len(raw), pos + 7 + 120 + 1))
            need(end >= 0 and 32 <= len(raw) - end - 1, "TREE_SHAPE")
            pos = end + 33
            count += 1
            bound(count, 1, TREE_ROWS[ordinal], "TREE_HEADER")
        tree_rows(raw, count)
        parts.append(TREE_HEADER.pack(ordinal, 0, count, len(raw)))
        parts.append(raw)
    root = native(b"tree", raw_trees[""])
    observations = role_observations(independently_held_bodies)
    for ordinal, path in enumerate(ROLE_PATHS):
        n, strong, oid = observations[path]
        encoded = path.encode("ascii")
        parts.append(ROLE_HEADER.pack(ordinal, len(encoded), n, bytes.fromhex(strong), bytes.fromhex(oid)) + encoded)
    body = b"".join(parts)
    bound(HEADER.size + len(body), HEADER.size, PACKET_CAP, "HEADER")
    raw = HEADER.pack(MAGIC, 1, HEADER.size, HEADER.size + len(body), len(run), 5, 17, 0,
                      len(commit_raw), bytes.fromhex(head), bytes.fromhex(parent), bytes.fromhex(root)) + body
    relation = verify_packet(raw, context, observations)
    return {"transport": pack_transport(raw), "relation": relation}
