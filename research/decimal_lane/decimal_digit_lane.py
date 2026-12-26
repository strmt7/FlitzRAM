"""Original private mixed-byte ASCII digit-lane reference, M2.

The existing M1 run, raw and radix31 frame bodies remain untouched.
This module is synthetic correctness research only: no files, network,
supplier codecs, external corpus, GPU or product/default path.
"""
import struct

import mixed_decimal_run as prior

MODE = 16
COUNT = struct.Struct("<I")
MAX_RAW = prior.MAX_RAW
HEADER = prior.HEADER
MAGIC = prior.MAGIC


class Hold(ValueError):
    """Fixed private refusal predicate only."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def geometry(n, d):
    need(type(n) is int and 1 <= n <= MAX_RAW, "RAW_EXTENT")
    need(type(d) is int and 1 <= d < n, "DIGIT_COUNT")
    mask_bytes = (n+7)//8
    packed_bytes = prior.radix31_length(d)
    literal_bytes = n-d
    extent = COUNT.size+mask_bytes+packed_bytes+literal_bytes
    need(0 < extent <= MAX_RAW+4+(MAX_RAW+7)//8, "PAYLOAD_GEOMETRY")
    return mask_bytes, packed_bytes, literal_bytes, extent


def digit(byte):
    return 48 <= byte <= 57


def pack_payload(body):
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW, "RAW_EXTENT")
    n = len(body)
    d = sum(digit(x) for x in body)
    if d == 0 or d == n:
        return None
    mask_size, packed_size, literal_size, extent = geometry(n, d)
    # Strict complete price versus raw before allocating candidate lanes.
    if extent >= n:
        return None
    mask = bytearray(mask_size)
    digits = bytearray(d)
    literals = bytearray(literal_size)
    dp = lp = 0
    for i, value in enumerate(body):
        if digit(value):
            need(dp < d, "DIGIT_CURSOR")
            mask[i//8] |= 1 << (7-i%8)
            digits[dp] = value
            dp += 1
        else:
            need(lp < literal_size, "LITERAL_CURSOR")
            literals[lp] = value
            lp += 1
    need(dp == d and lp == literal_size, "LANE_CURSORS")
    packed = prior.pack_radix31(bytes(digits))
    need(len(packed) == packed_size, "PAYLOAD_GEOMETRY")
    payload = b"".join((COUNT.pack(d), mask, packed, literals))
    need(len(payload) == extent and extent < n, "PAYLOAD_GEOMETRY")
    return payload


def encode_lane(body):
    payload = pack_payload(body)
    if payload is None:
        return None
    return HEADER.pack(MAGIC, 1, MODE, bytes(6), len(body), len(payload),
                       prior.digest(body))+payload


def decode_lane(frame):
    # All caller-controlled extents and strict raw price are checked before
    # decoding/allocating lanes. There is no fallback to another mode.
    need(type(frame) is bytes and HEADER.size < len(frame) <= HEADER.size+MAX_RAW-1,
         "FRAME_EXTENT")
    magic, version, mode, reserved, n, extent, expected = HEADER.unpack_from(frame)
    need(magic == MAGIC and version == 1 and mode == MODE and reserved == bytes(6),
         "FRAME_HEADER")
    need(1 <= n <= MAX_RAW, "RAW_EXTENT")
    need(extent == len(frame)-HEADER.size and extent >= COUNT.size,
         "FRAME_EXTENT")
    d, = COUNT.unpack_from(frame, HEADER.size)
    mask_size, packed_size, literal_size, calculated = geometry(n, d)
    need(extent == calculated, "PAYLOAD_GEOMETRY")
    need(calculated < n, "PRICE")

    cursor = HEADER.size+COUNT.size
    need(mask_size <= len(frame)-cursor, "PAYLOAD_GEOMETRY")
    mask = frame[cursor:cursor+mask_size]
    cursor += mask_size
    tail = n%8
    need(tail == 0 or mask[-1] & ((1 << (8-tail))-1) == 0, "MASK_PADDING")
    need(sum(byte.bit_count() for byte in mask) == d, "MASK_POPULATION")

    need(packed_size <= len(frame)-cursor, "PAYLOAD_GEOMETRY")
    packed = frame[cursor:cursor+packed_size]
    cursor += packed_size
    try:
        digits = prior.unpack_radix31(packed, d)
    except prior.Hold:
        raise Hold("RADIX_LANE") from None
    need(len(digits) == d and all(digit(x) for x in digits), "RADIX_LANE")
    need(literal_size == len(frame)-cursor, "PAYLOAD_GEOMETRY")
    literals = frame[cursor:]
    need(not any(digit(x) for x in literals), "LITERAL_DIGIT")

    out = bytearray(n)
    dp = lp = 0
    for i in range(n):
        if mask[i//8] & (1 << (7-i%8)):
            need(dp < d, "DIGIT_CURSOR")
            out[i] = digits[dp]
            dp += 1
        else:
            need(lp < literal_size, "LITERAL_CURSOR")
            out[i] = literals[lp]
            lp += 1
    need(dp == d and lp == literal_size, "LANE_CURSORS")
    result = bytes(out)
    need(prior.digest(result) == expected, "ORIGINAL_DIGEST")
    # Canonicality includes the exact payload count/mask/value encoding,
    # strict price and the complete original envelope, not only digest.
    need(encode_lane(result) == frame, "CANONICAL_FRAME")
    return result


def choose_frames(body):
    """All four independent complete offers, earliest exact winner.

    No legacy decoder modification. Every offered candidate, including
    losses and ties, is independently cold decoded and byte compared.
    """
    need(type(body) is bytes and 1 <= len(body) <= MAX_RAW, "RAW_EXTENT")
    raw = prior.wrap_private(0, body, body)
    need(prior.decode_private(raw, allow_legacy=True) == body, "RAW_COLD")
    chosen = raw
    radix = None
    if all(digit(x) for x in body):
        radix = prior.wrap_private(prior.RADIX31_MODE, body, prior.pack_radix31(body))
        need(prior.decode_private(radix, allow_legacy=True) == body, "RADIX_COLD")
        if len(radix) < len(chosen):
            chosen = radix
    mixed = prior.encode_mixed(body)
    if mixed is not None:
        need(prior.decode_private(mixed) == body, "MIXED_COLD")
        if len(mixed) < len(chosen):
            chosen = mixed
    incumbent = chosen
    lane = encode_lane(body)
    if lane is not None:
        need(decode_lane(lane) == body, "LANE_COLD")
        if len(lane) < len(chosen):
            chosen = lane
    return raw, radix, mixed, lane, incumbent, chosen
