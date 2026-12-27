"""Original fixed A6 parent geometry verifier controls.

The packets in this fixture are synthetic, inert outer-wire bodies. No
compressed codec, retained data, native process or user data is admitted.
"""

from __future__ import annotations

import ast
import hashlib
import pathlib
import runpy
import struct
import sys

BLOCK = 65_536
SLOTS = 256
ENTRY = 16
HEADER = 64
PAGE = 4096
LOGICAL = 16_777_216
CAP = 16_797_696
BLOCK_SHA = "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"
SOURCE_SHA = "080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"


def need(ok):
    if not ok:
        raise RuntimeError("fixed A6 verifier fixture refuses")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def crc_bits(data):
    value = 0xFFFFFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            if value & 1:
                value = (value >> 1) ^ 0x82F63B78
            else:
                value >>= 1
    return value ^ 0xFFFFFFFF


def pack32(value):
    return struct.pack("<I", value)


def make_region(arm, payload):
    need(1 <= len(payload) <= BLOCK and (arm == 0) == (len(payload) == BLOCK))
    data = bytearray(SLOTS * ENTRY)
    body_crc = crc_bits(payload)
    for ordinal in range(SLOTS):
        position = len(data)
        extent = HEADER + len(payload)
        struct.pack_into("<IIII", data, ordinal * ENTRY, position, extent, ordinal, 1)
        header = (
            b"FLTRSR01"
            + pack32(BLOCK)
            + pack32(len(payload))
            + pack32(arm)
            + pack32(ordinal)
            + bytes.fromhex(BLOCK_SHA)
            + pack32(body_crc)
        )
        need(len(header) == 60)
        data.extend(header + pack32(crc_bits(header)) + payload)
    data.extend(bytes((-len(data)) % PAGE))
    need(0 < len(data) <= CAP)
    return bytes(data)


def make_case(old_arm, old_body, new_arm, new_body):
    old = make_region(old_arm, old_body)
    new = make_region(new_arm, new_body)
    old_complete = SLOTS * (HEADER + len(old_body))
    new_complete = SLOTS * (HEADER + len(new_body))
    old_choice = "OLD" if len(old) < LOGICAL else "RAW"
    old_best = min(LOGICAL, len(old))
    choice = "LC" if len(new) < old_best else old_choice
    selected = min(old_best, len(new))
    real = 2 * (int(old_arm != 0) + int(new_arm != 0))
    raw_first = 4 - real
    rows = [
        f"A6FULL2 fixture=zero logical={LOGICAL} source_sha256={SOURCE_SHA} "
        f"slots={SLOTS} block={BLOCK} page={PAGE} compare_calls=1",
        f"REGION role=old extent={len(old)} capacity={CAP} sha256={sha(old)}",
        f"REGION role=selected extent={len(new)} capacity={CAP} sha256={sha(new)}",
        f"PRICE raw={LOGICAL} old_complete={old_complete} new_complete={new_complete} "
        f"old_packed={len(old)} new_packed={len(new)} old_selected={old_best} "
        f"selected={selected} old_choice={old_choice} choice={choice}",
    ]
    rows.extend(
        f"SLOT ordinal={i} logical_sha256={BLOCK_SHA} old_arm={old_arm} "
        f"old_body={len(old_body)} selected_arm={new_arm} selected_body={len(new_body)}"
        for i in range(SLOTS)
    )
    rows.append(
        f"END cold_regions=4 frames=512 real_decoder_paths={real} "
        f"raw_first_checks={raw_first} cached_uses={2 * SLOTS * real} "
        f"raw_reader_uses={2 * SLOTS * raw_first} verified_slots=2048 fresh_each=NO "
        "cache_controls=PASS old_selected_known_close=1 retention=NO "
        "native=NO device=NO"
    )
    return {
        "old.fltrsr": old,
        "selected.fltrsr": new,
        "manifest.txt": ("\n".join(rows) + "\n").encode("ascii"),
    }


def row_change(data, line, field, value):
    out = dict(data)
    lines = out["manifest.txt"].decode("ascii").splitlines()
    pieces = lines[line].split(" ")
    selected = [
        index for index, item in enumerate(pieces) if item.startswith(field + "=")
    ]
    need(len(selected) == 1)
    pieces[selected[0]] = field + "=" + value
    lines[line] = " ".join(pieces)
    out["manifest.txt"] = ("\n".join(lines) + "\n").encode("ascii")
    return out


def replace_region(data, role, body, rehash):
    out = dict(data)
    out[role + ".fltrsr"] = bytes(body)
    if rehash:
        line = 1 if role == "old" else 2
        out = row_change(out, line, "sha256", sha(body))
    return out


def with_byte(data, role, offset, rehash=True):
    body = bytearray(data[role + ".fltrsr"])
    body[offset] ^= 1
    return replace_region(data, role, body, rehash)


def repaired_payload(data, role, index):
    body = bytearray(data[role + ".fltrsr"])
    position, extent = struct.unpack_from("<II", body, index * ENTRY)
    body[position + HEADER] ^= 1
    payload = body[position + HEADER : position + extent]
    struct.pack_into("<I", body, position + 56, crc_bits(payload))
    header_crc = crc_bits(body[position : position + 60])
    struct.pack_into("<I", body, position + 60, header_crc)
    return replace_region(data, role, body, True)


def nonblocking_source(path):
    tree = ast.parse(path.read_bytes())
    # Static selected-source control only. The existing private root/role
    # gates remain authoritative; no claim of hostile path-race protection.
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "os"
        and node.func.attr == "open"
        and len(node.args) == 2
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "role"
    ]
    need(len(calls) == 1)
    call = calls[0]
    need(
        len(call.keywords) == 1
        and call.keywords[0].arg == "dir_fd"
        and isinstance(call.keywords[0].value, ast.Name)
        and call.keywords[0].value.id == "directory"
    )

    def flags(node):
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return flags(node.left) + flags(node.right)
        need(
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        )
        return [node.attr]

    need(
        sorted(flags(call.args[1]))
        == ["O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK", "O_RDONLY"]
    )


def main():
    source = pathlib.Path(__file__).with_name("a6_full_zero_verify.py")
    nonblocking_source(source)
    namespace = runpy.run_path(str(source))
    verify = namespace["verify_bytes"]
    hold = namespace["Hold"]
    tie = make_case(3, b"\x7f", 3, b"\x7f")
    strict = make_case(3, b"\x31" * 17, 4, b"\x7f")
    raw_old = make_case(0, bytes(BLOCK), 3, b"\x7f")
    positives = 0
    for data, choice, real, cached, raw in (
        (tie, "OLD", "4", "2048", "0"),
        (strict, "LC", "4", "2048", "0"),
        (raw_old, "LC", "2", "1024", "1024"),
    ):
        result = verify(data)
        cold = result["cold_receipt"]
        need(
            result["outer_geometry_only"]
            and not result["codec_execution"]
            and result["price"]["choice"] == choice
            and cold["real_decoder_paths"] == real
            and cold["cached_uses"] == cached
            and cold["raw_reader_uses"] == raw
        )
        positives += 1
    refusal = 0

    def reject(data, code):
        nonlocal refusal
        try:
            verify(data)
        except hold as error:
            need(str(error) == code)
        else:
            raise RuntimeError("unexpected verifier acceptance")
        refusal += 1

    reject({**tie, "extra": b"x"}, "ROSTER")
    reject({"old.fltrsr": tie["old.fltrsr"]}, "ROSTER")
    reject({**tie, "manifest.txt": tie["manifest.txt"] + b"\r"}, "MANIFEST_TEXT")
    reject({**tie, "manifest.txt": tie["manifest.txt"] + b"\n"}, "MANIFEST_LINES")
    reject(
        {**tie, "manifest.txt": tie["manifest.txt"].replace(b"A6FULL2", b"A6FULL1", 1)},
        "ROW",
    )
    reject(
        {
            **tie,
            "manifest.txt": tie["manifest.txt"].replace(b"page=4096", b"block=4096", 1),
        },
        "FIELD",
    )
    reject(row_change(tie, 0, "logical", "1"), "SOURCE_RECEIPT")
    reject(row_change(tie, 1, "role", "selected"), "REGION_ROLE")
    reject(row_change(tie, 4, "ordinal", "1"), "SLOT_RECEIPT")
    reject(row_change(tie, 4, "ordinal", "00"), "NUMBER")
    reject(row_change(tie, 1, "extent", str(PAGE)), "REGION_EXTENT")
    reject(row_change(tie, 1, "sha256", "A" * 64), "SHA_TEXT")
    reject(with_byte(tie, "old", SLOTS * ENTRY, False), "REGION_SHA")
    reject(with_byte(tie, "old", ENTRY), "FRAME_EXTENT")
    reject(with_byte(tie, "old", SLOTS * ENTRY), "FRAME_IDENTITY")
    reject(with_byte(tie, "old", SLOTS * ENTRY + 24), "DIGEST")
    reject(with_byte(tie, "old", SLOTS * ENTRY + HEADER), "CRC")
    reject(repaired_payload(tie, "old", 1), "PAYLOAD_EQUIVALENCE")
    reject(with_byte(tie, "old", len(tie["old.fltrsr"]) - 1), "REGION_PADDING")
    reject(row_change(tie, 260, "cached_uses", "2047"), "COLD_RECEIPT")
    reject(row_change(tie, 3, "choice", "LC"), "PRICE_RECEIPT")
    reject(repaired_payload(raw_old, "old", 0), "RAW_SOURCE")
    need(positives == 3 and refusal == 22)
    print(
        "RAM_A6_ZERO_VERIFIER_SYNTHETIC PASS positive=3 refused=22 "
        "outer_geometry_only=YES nonblocking_role_source=YES "
        "codec_execution=NO retention=NO native=NO device=NO"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, ValueError, OSError, struct.error):
        print("RAM_A6_ZERO_VERIFIER_SYNTHETIC HOLD", file=sys.stderr)
        raise SystemExit(78) from None
