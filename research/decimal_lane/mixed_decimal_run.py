"""Original private mixed-byte decimal run reference M1.

Synthetic correctness research only. This module has no file, network,
supplier codec, external corpus, GPU or product/default path. Mode 15 is
a private complete frame, not an accepted production wire format.
"""
import hashlib
import struct

MAX_RAW = 1_000_000
MAX_TOKEN = MAX_RAW + 4
MAX_PACKED = (MAX_RAW + 1) // 17
MAX_RECORDS = 2 * MAX_PACKED + 1
THRESHOLD = 16
HEADER = struct.Struct("<8sBB6sQQ32s")
MAGIC = b"FLTZD10R"
MIXED_MODE = 15
RADIX31_MODE = 14
RADIX31_WIDTH = (0, 4, 7, 10, 14, 17, 20, 24, 27, 30, 34, 37, 40, 44, 47, 50,
                 54, 57, 60, 64, 67, 70, 74, 77, 80, 84, 87, 90, 94, 97, 100, 103)
RADIX31_LIMIT = tuple(10**n for n in range(32))


class Hold(ValueError):
    """Fixed private refusal predicate only."""


def need(ok, reason="RADIX31_GEOMETRY"):
    if not ok:
        raise Hold(reason)


def digest(body):
    return hashlib.sha256(body).digest()


def radix31_bits(n):
    need(type(n) is int and 1 <= n <= MAX_RAW)
    groups, rem = divmod(n, 31)
    return 103 * groups + RADIX31_WIDTH[rem]


def radix31_length(n):
    return (radix31_bits(n) + 7) // 8


def pack_radix31(body):
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW)
    # Every admitted group occupies <=103 bits; at most 7 pending bits.
    out = bytearray()
    acc = used = 0
    for start in range(0, len(body), 31):
        count = min(31, len(body) - start)
        value = 0
        for digit in body[start:start+count]:
            need(48 <= digit <= 57)
            value = value * 10 + digit - 48
        width = RADIX31_WIDTH[count]
        need(value < RADIX31_LIMIT[count] and value.bit_length() <= width)
        acc = (acc << width) | value
        used += width
        while used >= 8:
            used -= 8
            out.append(acc >> used)
            acc &= (1 << used) - 1
        need(0 <= used < 8 and acc < 1 << used)
    if used:
        out.append(acc << (8 - used))
    need(len(out) == radix31_length(len(body)))
    return bytes(out)


def unpack_radix31(payload, n):
    need(type(payload) is bytes and len(payload) == radix31_length(n))
    out = bytearray()
    acc = used = pos = 0
    while len(out) < n:
        count = min(31, n - len(out))
        width = RADIX31_WIDTH[count]
        while used < width:
            need(pos < len(payload))
            acc = (acc << 8) | payload[pos]
            pos += 1
            used += 8
        used -= width
        value = acc >> used
        acc &= (1 << used) - 1
        need(value < RADIX31_LIMIT[count])
        digits = bytearray(count)
        for j in range(count - 1, -1, -1):
            value, digit = divmod(value, 10)
            digits[j] = digit + 48
        need(value == 0 and 0 <= used < 8)
        out.extend(digits)
    need(pos == len(payload) and 0 <= used < 8 and acc == 0 and len(out) == n)
    return bytes(out)


def is_digit(value):
    return 48 <= value <= 57


def length_bytes(value):
    need(type(value) is int and 1 <= value <= MAX_RAW, "MIXED_LENGTH_RANGE")
    out = bytearray()
    while value:
        low = value & 127
        value >>= 7
        out.append(low | (128 if value else 0))
    need(1 <= len(out) <= 3, "MIXED_LENGTH_RANGE")
    return bytes(out)


def read_length(packet, cursor):
    need(type(packet) is bytes and type(cursor) is int and 0 <= cursor <= len(packet), "MIXED_LENGTH_CURSOR")
    start = cursor
    value = 0
    for ordinal in range(3):
        need(cursor < len(packet), "MIXED_LENGTH_TRUNCATED")
        octet = packet[cursor]
        cursor += 1
        value |= (octet & 127) << (7 * ordinal)
        if not octet & 128:
            need(1 <= value <= MAX_RAW, "MIXED_LENGTH_RANGE")
            need(packet[start:cursor] == length_bytes(value), "MIXED_LENGTH_NONCANONICAL")
            return value, cursor
    raise Hold("MIXED_LENGTH_WIDTH")


def includes_selected_run(body):
    consecutive = 0
    for value in body:
        consecutive = consecutive + 1 if is_digit(value) else 0
        if consecutive >= THRESHOLD:
            return True
    return False


def record_budget(packed, records):
    need(type(packed) is int and type(records) is int and
         0 <= packed <= MAX_PACKED and 0 <= records <= MAX_RECORDS and
         packed <= records, "MIXED_RECORD_CAP")


def pack_tokens(body):
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW, "MIXED_RAW_EXTENT")
    out = bytearray()
    packed = records = 0

    def append(tag, start, end):
        nonlocal packed, records
        need(0 <= start < end <= len(body) and tag in (0, 1), "MIXED_ENCODER_SPAN")
        n = end-start
        records += 1
        packed += int(tag == 1)
        record_budget(packed, records)
        header = bytes((tag,)) + length_bytes(n)
        if tag == 1:
            need(n >= THRESHOLD, "MIXED_PACKED_THRESHOLD")
            payload = pack_radix31(body[start:end])
            need(len(payload) == radix31_length(n), "MIXED_PACKED_EXTENT")
        else:
            payload = body[start:end]
        need(len(header) <= MAX_TOKEN-len(out) and
             len(payload) <= MAX_TOKEN-len(out)-len(header), "MIXED_TOKEN_CAP")
        out.extend(header)
        out.extend(payload)

    cursor = literal_start = 0
    while cursor < len(body):
        if not is_digit(body[cursor]):
            cursor += 1
            continue
        run_start = cursor
        while cursor < len(body) and is_digit(body[cursor]):
            cursor += 1
        if cursor-run_start >= THRESHOLD:
            if literal_start < run_start:
                append(0, literal_start, run_start)
            append(1, run_start, cursor)
            literal_start = cursor
    if literal_start < len(body):
        append(0, literal_start, len(body))
    record_budget(packed, records)
    need(records >= 1 and len(out) <= len(body)+4-packed and
         len(out) <= MAX_TOKEN, "MIXED_TOKEN_CAP")
    return bytes(out), packed, records


def unpack_tokens(packet, n, *, require_offer=False):
    need(type(n) is int and 1 <= n <= MAX_RAW, "MIXED_RAW_EXTENT")
    need(type(packet) is bytes and 0 < len(packet) <= MAX_TOKEN, "MIXED_TOKEN_CAP")
    need(type(require_offer) is bool, "MIXED_OFFER_TYPE")
    out = bytearray()
    cursor = packed = records = 0
    previous = None
    while len(out) < n:
        need(cursor < len(packet), "MIXED_TAG_TRUNCATED")
        tag = packet[cursor]
        cursor += 1
        need(tag in (0, 1), "MIXED_TAG")
        need(previous is None or tag != previous, "MIXED_ADJACENT_TAG")
        count, cursor = read_length(packet, cursor)
        need(count <= n-len(out), "MIXED_LOGICAL_REMAINING")
        records += 1
        packed += int(tag == 1)
        record_budget(packed, records)
        if tag == 0:
            need(count <= len(packet)-cursor, "MIXED_LITERAL_TRUNCATED")
            block = packet[cursor:cursor+count]
            cursor += count
            need(not includes_selected_run(block), "MIXED_LITERAL_SELECTED_RUN")
            need(previous != 1 or not is_digit(block[0]), "MIXED_LITERAL_JOIN_DIGIT")
        else:
            need(count >= THRESHOLD, "MIXED_PACKED_THRESHOLD")
            need(previous != 0 or not is_digit(out[-1]), "MIXED_LITERAL_JOIN_DIGIT")
            extent = radix31_length(count)
            need(extent <= len(packet)-cursor, "MIXED_PACKED_TRUNCATED")
            block = unpack_radix31(packet[cursor:cursor+extent], count)
            cursor += extent
            need(len(block) == count, "MIXED_PACKED_EXTENT")
        out.extend(block)
        previous = tag
    need(cursor == len(packet) and len(out) == n, "MIXED_PACKET_TRAILING")
    need(not require_offer or packed > 0, "MIXED_NO_OFFER")
    record_budget(packed, records)
    result = bytes(out)
    # Separate forward encoder must recover the exact canonical token stream.
    reencoded, expected_packed, expected_records = pack_tokens(result)
    need(reencoded == packet and expected_packed == packed and
         expected_records == records, "MIXED_CANONICAL_PACKET")
    return result


def wrap_private(mode, body, payload):
    need(type(mode) is int and mode in (0, RADIX31_MODE, MIXED_MODE), "MIXED_FRAME_MODE")
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW, "MIXED_RAW_EXTENT")
    need(type(payload) is bytes and 0 < len(payload) <= MAX_TOKEN, "MIXED_TOKEN_CAP")
    return HEADER.pack(MAGIC, 1, mode, bytes(6), len(body), len(payload),
                       digest(body)) + payload


def encode_mixed(body):
    packet, packed, _ = pack_tokens(body)
    if packed == 0:
        return None
    return wrap_private(MIXED_MODE, body, packet)


def decode_private(frame, *, allow_legacy=False):
    # This isolated synthetic comparator admits only its own raw/radix31
    # incumbents. No stock codec is loaded, and old production entry points
    # are not changed. The new private candidate has a separate exact mode.
    need(type(frame) is bytes and HEADER.size < len(frame) <= HEADER.size+MAX_TOKEN,
         "MIXED_FRAME_EXTENT")
    need(type(allow_legacy) is bool, "MIXED_OFFER_TYPE")
    magic, version, mode, reserved, n, extent, expected = HEADER.unpack_from(frame)
    need(magic == MAGIC and version == 1 and reserved == bytes(6), "MIXED_FRAME_HEADER")
    need(mode == MIXED_MODE or (allow_legacy and mode in (0, RADIX31_MODE)),
         "MIXED_FRAME_MODE")
    need(1 <= n <= MAX_RAW, "MIXED_RAW_EXTENT")
    need(1 <= extent <= MAX_TOKEN and extent == len(frame)-HEADER.size,
         "MIXED_FRAME_EXTENT")
    payload = frame[HEADER.size:]
    if mode == MIXED_MODE:
        body = unpack_tokens(payload, n, require_offer=True)
    elif mode == RADIX31_MODE:
        body = unpack_radix31(payload, n)
    else:
        body = payload
    need(len(body) == n and digest(body) == expected, "MIXED_FRAME_DIGEST")
    return body


def synthetic_choose(body, incumbent):
    # A complete incumbent and every offered candidate are independently cold
    # restored. Exact original equality matters, not just the frame's digest.
    # This small research selector admits only raw or radix31 legacy frames.
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW, "MIXED_RAW_EXTENT")
    need(decode_private(incumbent, allow_legacy=True) == body,
         "MIXED_ORIGINAL_MISMATCH")
    need(HEADER.unpack_from(incumbent)[2] in (0, RADIX31_MODE), "MIXED_INCUMBENT_MODE")
    candidate = encode_mixed(body)
    if candidate is None:
        return incumbent
    need(decode_private(candidate) == body, "MIXED_ORIGINAL_MISMATCH")
    return candidate if len(candidate) < len(incumbent) else incumbent
