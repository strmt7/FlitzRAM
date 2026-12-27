"""Original fixed A6 zero outer-artifact verifier; Linux research only.

Run with no arguments in the exact private artifact directory selected by the
parent. This independently checks geometry and whole payload equality, not
compressed decoding, target lifetime, native memory residency or rights.
The parent separately admits the producing direct and its exact terminal.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import sys

CAP = 16_797_696
LOGICAL = 16_777_216
BLOCK = 65_536
SLOTS = 256
PAGE = 4096
HEADER = 64
ENTRY = 16
ROLE_NAMES = ("old.fltrsr", "selected.fltrsr", "manifest.txt")
SOURCE_SHA = "080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e"
BLOCK_SHA = "de2f256064a0af797747c2b97505dc0b9f3df0de4f489eac731c23ae9ca9cc31"


class Hold(RuntimeError):
    """Finite private artifact refusal (not an externally supplied message)."""


def need(ok: bool, code: str) -> None:
    if not ok:
        raise Hold(code)


def number(value: str) -> int:
    need(re.fullmatch(r"0|[1-9][0-9]{0,8}", value) is not None, "NUMBER")
    return int(value)


def sha_text(value: str) -> str:
    need(re.fullmatch(r"[0-9a-f]{64}", value) is not None, "SHA_TEXT")
    return value


def fields(line: str, tag: str, names: tuple[str, ...]) -> dict[str, str]:
    parts = line.split(" ")
    need(parts[0] == tag and len(parts) == len(names) + 1, "ROW")
    result: dict[str, str] = {}
    for name, part in zip(names, parts[1:], strict=True):
        key, sep, value = part.partition("=")
        need(bool(sep and key == name and value and key not in result), "FIELD")
        result[key] = value
    return result


def crc_table() -> tuple[int, ...]:
    table = []
    for value in range(256):
        for _ in range(8):
            value = (value >> 1) ^ (0x82F63B78 if value & 1 else 0)
        table.append(value)
    return tuple(table)


CRC_TABLE = crc_table()


def crc(data: bytes) -> int:
    value = 0xFFFFFFFF
    for byte in data:
        value = (value >> 8) ^ CRC_TABLE[(value ^ byte) & 255]
    return value ^ 0xFFFFFFFF


def u32(data: bytes, at: int) -> int:
    return struct.unpack_from("<I", data, at)[0]


def round_page(size: int) -> int:
    return (size + PAGE - 1) // PAGE * PAGE


def compare_region(
    data: bytes, meta: dict[str, str], slots: list[dict[str, str]], role: str
) -> dict[str, int | str]:
    need(role in ("old", "selected") and len(slots) == SLOTS, "ROLE")
    need(
        len(data) == number(meta["extent"])
        and len(data) % PAGE == 0
        and SLOTS * ENTRY <= len(data) <= CAP,
        "REGION_EXTENT",
    )
    need(
        number(meta["capacity"]) == CAP
        and hashlib.sha256(data).hexdigest() == sha_text(meta["sha256"]),
        "REGION_SHA",
    )
    cursor = SLOTS * ENTRY
    complete = 0
    first_payload = None
    zero = bytes(BLOCK)
    for index, slot in enumerate(slots):
        offset, extent, ordinal, kind = struct.unpack_from("<IIII", data, index * ENTRY)
        arm = number(slot[role + "_arm"])
        body = number(slot[role + "_body"])
        need(
            offset == cursor
            and extent == HEADER + body
            and ordinal == index
            and kind == 1
            and 1 <= body <= BLOCK
            and 0 <= arm <= 17
            and (arm == 0) == (body == BLOCK)
            and cursor <= len(data)
            and extent <= len(data) - cursor,
            "FRAME_EXTENT",
        )
        header = data[cursor : cursor + HEADER]
        payload = data[cursor + HEADER : cursor + extent]
        need(
            header[:8] == b"FLTRSR01"
            and u32(header, 8) == BLOCK
            and u32(header, 12) == body
            and u32(header, 16) == arm
            and u32(header, 20) == index,
            "FRAME_IDENTITY",
        )
        need(
            header[24:56].hex() == sha_text(slot["logical_sha256"]) == BLOCK_SHA,
            "DIGEST",
        )
        need(
            u32(header, 56) == crc(payload)
            and u32(header, 60) == crc(header[:60]),
            "CRC",
        )
        if arm == 0:
            need(payload == zero, "RAW_SOURCE")
        if first_payload is None:
            first_payload = payload
        else:
            need(payload == first_payload, "PAYLOAD_EQUIVALENCE")
        cursor += extent
        complete += extent
    need(
        round_page(cursor) == len(data) and not any(data[cursor:]),
        "REGION_PADDING",
    )
    return {
        "frames": SLOTS,
        "complete": complete,
        "packed": len(data),
        "sha256": meta["sha256"],
        "arm": number(slots[0][role + "_arm"]),
        "body": number(slots[0][role + "_body"]),
    }


def verify_bytes(data: dict[str, bytes]) -> dict[str, object]:
    need(
        type(data) is dict
        and set(data) == set(ROLE_NAMES)
        and all(
            type(value) is bytes and 0 < len(value) <= CAP for value in data.values()
        ),
        "ROSTER",
    )
    manifest = data["manifest.txt"]
    need(
        0 < len(manifest) <= BLOCK
        and manifest.endswith(b"\n")
        and all(value == 10 or 32 <= value <= 126 for value in manifest),
        "MANIFEST_TEXT",
    )
    lines = manifest.decode("ascii").splitlines()
    need(len(lines) == 261, "MANIFEST_LINES")
    first = fields(
        lines[0],
        "A6FULL2",
        (
            "fixture",
            "logical",
            "source_sha256",
            "slots",
            "block",
            "page",
            "compare_calls",
        ),
    )
    need(
        first
        == {
            "fixture": "zero",
            "logical": str(LOGICAL),
            "source_sha256": SOURCE_SHA,
            "slots": str(SLOTS),
            "block": str(BLOCK),
            "page": str(PAGE),
            "compare_calls": "1",
        },
        "SOURCE_RECEIPT",
    )
    zero = bytes(BLOCK)
    need(hashlib.sha256(zero).hexdigest() == BLOCK_SHA, "BLOCK_SHA")
    whole = hashlib.sha256()
    for _ in range(SLOTS):
        whole.update(zero)
    need(whole.hexdigest() == SOURCE_SHA, "SOURCE_SHA")
    old_meta = fields(lines[1], "REGION", ("role", "extent", "capacity", "sha256"))
    new_meta = fields(lines[2], "REGION", ("role", "extent", "capacity", "sha256"))
    need(old_meta["role"] == "old" and new_meta["role"] == "selected", "REGION_ROLE")
    price = fields(
        lines[3],
        "PRICE",
        (
            "raw",
            "old_complete",
            "new_complete",
            "old_packed",
            "new_packed",
            "old_selected",
            "selected",
            "old_choice",
            "choice",
        ),
    )
    slot_fields = (
        "ordinal",
        "logical_sha256",
        "old_arm",
        "old_body",
        "selected_arm",
        "selected_body",
    )
    slots = [fields(line, "SLOT", slot_fields) for line in lines[4:260]]
    for index, slot in enumerate(slots):
        need(
            number(slot["ordinal"]) == index
            and slot["logical_sha256"] == BLOCK_SHA
            and number(slot["selected_body"]) <= number(slot["old_body"])
            and all(slot[key] == slots[0][key] for key in slot_fields[2:]),
            "SLOT_RECEIPT",
        )
    old = compare_region(data["old.fltrsr"], old_meta, slots, "old")
    new = compare_region(data["selected.fltrsr"], new_meta, slots, "selected")
    real = 2 * (int(old["arm"] != 0) + int(new["arm"] != 0))
    raw_first = 4 - real
    cached = 2 * SLOTS * real
    raw = 2 * SLOTS * raw_first
    cold = fields(
        lines[260],
        "END",
        (
            "cold_regions",
            "frames",
            "real_decoder_paths",
            "raw_first_checks",
            "cached_uses",
            "raw_reader_uses",
            "verified_slots",
            "fresh_each",
            "cache_controls",
            "old_selected_known_close",
            "retention",
            "native",
            "device",
        ),
    )
    need(
        cold
        == {
            "cold_regions": "4",
            "frames": "512",
            "real_decoder_paths": str(real),
            "raw_first_checks": str(raw_first),
            "cached_uses": str(cached),
            "raw_reader_uses": str(raw),
            "verified_slots": "2048",
            "fresh_each": "NO",
            "cache_controls": "PASS",
            "old_selected_known_close": "1",
            "retention": "NO",
            "native": "NO",
            "device": "NO",
        },
        "COLD_RECEIPT",
    )
    old_packed, new_packed = len(data["old.fltrsr"]), len(data["selected.fltrsr"])
    old_choice = "OLD" if old_packed < LOGICAL else "RAW"
    old_best = min(LOGICAL, old_packed)
    new_choice = "LC" if new_packed < old_best else old_choice
    new_best = min(old_best, new_packed)
    need(
        price
        == {
            "raw": str(LOGICAL),
            "old_complete": str(old["complete"]),
            "new_complete": str(new["complete"]),
            "old_packed": str(old_packed),
            "new_packed": str(new_packed),
            "old_selected": str(old_best),
            "selected": str(new_best),
            "old_choice": old_choice,
            "choice": new_choice,
        },
        "PRICE_RECEIPT",
    )
    return {
        "state": "INDEPENDENT_ZERO_ARTIFACT_GEOMETRY_HELD",
        "source_sha256": SOURCE_SHA,
        "logical": LOGICAL,
        "slots": SLOTS,
        "old": old,
        "selected": new,
        "price": price,
        "cold_receipt": cold,
        "manifest_bytes": len(manifest),
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
        "outer_geometry_only": True,
        "codec_execution": False,
        "retention": False,
        "native": False,
        "device": False,
    }


def mark(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_ctime_ns,
        info.st_mtime_ns,
    )


def ordinary_root(root: pathlib.Path) -> os.stat_result:
    need(root.is_absolute() and not any(x in (".", "..") for x in root.parts), "ROOT")
    for parent in reversed(root.parents):
        need(stat.S_ISDIR(os.stat(parent, follow_symlinks=False).st_mode), "ANCESTOR")
    info = os.stat(root, follow_symlinks=False)
    need(
        stat.S_ISDIR(info.st_mode)
        and stat.S_IMODE(info.st_mode) == 0o700
        and info.st_uid == os.getuid()
        and info.st_gid == os.getgid(),
        "ROOT_MARK",
    )
    return info


def read_exact(fd: int, size: int) -> bytes:
    need(0 < size <= CAP, "READ_EXTENT")
    os.lseek(fd, 0, os.SEEK_SET)
    data = bytearray()
    while len(data) < size:
        chunk = os.read(fd, min(size - len(data), BLOCK))
        need(bool(chunk), "READ_SHORT")
        data.extend(chunk)
    need(os.read(fd, 1) == b"", "READ_EOF")
    return bytes(data)


def close_once(fd: int) -> bool:
    # Linux direct close is never retried, regardless of the observation.
    try:
        os.close(fd)
    except OSError:
        return False
    try:
        os.fstat(fd)
    except OSError as error:
        return error.errno == errno.EBADF
    return False


def sole_thread() -> bool:
    return len(os.listdir("/proc/self/task")) == 1


def verify_current() -> dict[str, object]:
    need(
        sys.platform == "linux"
        and os.getuid() == os.geteuid()
        and os.getgid() == os.getegid()
        and sole_thread(),
        "PLATFORM",
    )
    root = pathlib.Path.cwd()
    root_mark = mark(ordinary_root(root))
    # Reserve the exact holder slots before any native acquisition.
    holders: list[int | None] = [None] * len(ROLE_NAMES)
    marks: dict[str, tuple[int, ...]] = {}
    data: dict[str, bytes] = {}
    directory = None
    closed = True
    try:
        directory = os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        need(mark(os.fstat(directory)) == root_mark, "DIRECTORY_ID")
        need(sorted(os.listdir(directory)) == sorted(ROLE_NAMES), "ROSTER")
        for index, role in enumerate(ROLE_NAMES):
            info = os.stat(role, dir_fd=directory, follow_symlinks=False)
            expected = mark(info)
            need(
                stat.S_ISREG(info.st_mode)
                and stat.S_IMODE(info.st_mode) == 0o400
                and info.st_uid == os.getuid()
                and info.st_gid == os.getgid()
                and info.st_nlink == 1
                and info.st_dev == root_mark[0]
                and 0 < info.st_size <= (BLOCK if role == "manifest.txt" else CAP),
                "ROLE_MARK",
            )
            holders[index] = os.open(
                role,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                dir_fd=directory,
            )
            fd = holders[index]
            need(mark(os.fstat(fd)) == expected, "ROLE_OPEN")
            data[role] = read_exact(fd, info.st_size)
            marks[role] = expected
            need(
                mark(os.fstat(fd)) == expected
                and mark(os.stat(role, dir_fd=directory, follow_symlinks=False))
                == expected,
                "ROLE_REPEAT",
            )
        need(
            len({value[:2] for value in marks.values()}) == len(ROLE_NAMES),
            "ROLE_ALIAS",
        )
        result = verify_bytes(data)
        for index, role in enumerate(ROLE_NAMES):
            fd = holders[index]
            expected = marks[role]
            need(
                read_exact(fd, expected[6]) == data[role]
                and mark(os.fstat(fd)) == expected
                and mark(os.stat(role, dir_fd=directory, follow_symlinks=False))
                == expected,
                "ROLE_REPEAT",
            )
        need(
            mark(os.fstat(directory)) == root_mark
            and mark(ordinary_root(root)) == root_mark
            and sorted(os.listdir(directory)) == sorted(ROLE_NAMES),
            "DIRECTORY_REPEAT",
        )
    finally:
        try:
            closed = sole_thread()
        except OSError:
            closed = False
        for index in reversed(range(len(holders))):
            fd = holders[index]
            holders[index] = None
            if fd is not None:
                retired = close_once(fd)
                closed = closed and retired
        if directory is not None:
            fd = directory
            directory = None
            retired = close_once(fd)
            closed = closed and retired
    need(closed and sole_thread(), "CLOSE_UNKNOWN")
    need(
        mark(ordinary_root(root)) == root_mark
        and sorted(os.listdir(root)) == sorted(ROLE_NAMES),
        "DIRECTORY_POSTCLOSE",
    )
    for role, expected in marks.items():
        need(
            mark(os.stat(root / role, follow_symlinks=False)) == expected,
            "ROLE_POSTCLOSE",
        )
    return {**result, "readback_roles": 3, "known_close": True, "postclose": True}


def main() -> int:
    try:
        need(len(sys.argv) == 1, "ARGUMENTS")
        result = verify_current()
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return 0
    except Hold as error:
        print("RAM_A6_ZERO_ARTIFACT_HOLD " + str(error), file=sys.stderr)
    except (OSError, ValueError, struct.error, MemoryError):
        print("RAM_A6_ZERO_ARTIFACT_HOLD IO_OR_SHAPE", file=sys.stderr)
    return 78


if __name__ == "__main__":
    raise SystemExit(main())
