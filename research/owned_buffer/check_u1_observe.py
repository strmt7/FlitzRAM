# FR-U1/M1: synthetic wire controls only. Never convert models to observations.
# Run as a script for the tests or import panel() for the arithmetic alone.
def mock(which, serial, *, delta=0, delta_ws=None, frequency=10000000):
    # Independent ledger literal below, not read from the receiver.
    tag = {
        "raw": "A|52|819|0|3354624|0|0|3354624|7904|19656|1072|3081|80|3386417|3354624|10103777",
        "packed": "P|52|409|3366980|1691716|3228|193312|1888256|14560|19656|1072|3081|80|1926705|16732160|23487969",
    }[which]
    lines = ["FRUM1 entry=8388608", tag, f"page=4096 granularity=65536 frequency={frequency}"]
    for i, stage in enumerate("BXSRT"):
        start = 100000 * (serial + 1) + i * 100
        live = 1 <= i <= 3
        aux = 4096 if i == 3 else 0
        commit = 8388608 + (4194304 + delta if live else 0) + aux
        private = 6291456 + (4194304 + (delta if delta_ws is None else delta_ws) if live else 0) + aux
        lines.append(f"{stage} begin={start} end={start + 2} kernel100ns={i} user100ns={i + 1} "
                     f"private_commit={commit} private_ws={private} working={private + 1048576} "
                     "peak_commit=16777216 peak_working=15728640 shared_commit=0")
    return ("\r\n".join(lines + ["FRUM1_OK", ""])).encode("ascii")


def model(delta, delta_ws=None, null=0, drift=0):
    return tuple(mock(w, i, delta=(delta + (drift if i == 4 else 0)) if w == "packed"
                      else (null if i in (2, 3) else 0), delta_ws=delta_ws if w == "packed" else None)
                 for i, w in enumerate(("raw", "packed", "raw", "raw", "packed", "raw")))


def run():
    subject = mock("raw", 0)
    def replace(old, new):
        if subject.count(old) != 1:
            raise RuntimeError("mutation basis")
        return subject.replace(old, new)

    def one(old, new):
        if old not in subject:
            raise RuntimeError("mutation absent")
        return subject.replace(old, new, 1)

    m = model(-1048576)
    high = b"18446744073709551615"
    # First-refusal labels. Inputs include malformed and valid-but-ineligible data.
    cases = (
        ("WIRE", lambda: parse("raw", bytearray(subject))),
        ("WIRE", lambda: parse("raw", b"")),
        ("WIRE", lambda: parse("raw", b"x" * 4097)),
        ("LINES", lambda: parse("raw", subject[:-1])),
        ("LINES", lambda: parse("raw", subject.replace(b"\r", b""))),
        ("LINES", lambda: parse("raw", subject + b"\r\n")),
        ("LINES", lambda: parse("raw", subject + subject)),
        ("LINES", lambda: parse("raw", replace(b"FRUM1_OK", b"FRUM1_NO"))),
        ("MODE", lambda: parse("C", subject)),
        ("LEDGER", lambda: parse("packed", subject)),
        ("LEDGER", lambda: parse("raw", replace(b"|3386417|", b"|3386416|"))),
        ("LEDGER", lambda: parse("raw", replace(b"|7904|", b"|7804|"))),
        ("LEDGER", lambda: parse("raw", replace(b"|19656|", b"|0|"))),
        ("LEDGER", lambda: parse("raw", replace(b"10103777", b"10103776"))),
        ("FIELDS", lambda: parse("raw", replace(b"FRUM1 ", b"FRUM1  "))),
        ("DECIMAL", lambda: parse("raw", replace(b"entry=8388608", b"entry=+8388608"))),
        ("DECIMAL", lambda: parse("raw", replace(b"entry=8388608", b"entry=08388608"))),
        ("DECIMAL", lambda: parse("raw", replace(b"entry=8388608", b"entry=\x00"))),
        ("DECIMAL", lambda: parse("raw", replace(b"entry=8388608", b"entry=\xff"))),
        ("DECIMAL", lambda: parse("raw", replace(b"entry=8388608", b"entry=18446744073709551616"))),
        ("ENTRY", lambda: parse("raw", replace(b"entry=8388608", b"entry=0"))),
        ("ENTRY", lambda: parse("raw", replace(b"entry=8388608", b"entry=50331648"))),
        ("GEOMETRY", lambda: parse("raw", replace(b"page=4096", b"page=8192"))),
        ("GEOMETRY", lambda: parse("raw", replace(b"granularity=65536", b"granularity=4097"))),
        ("GEOMETRY", lambda: parse("raw", replace(b"frequency=10000000", b"frequency=0"))),
        ("FIELDS", lambda: parse("raw", replace(b"S begin", b"X begin"))),
        ("FIELDS", lambda: parse("raw", replace(b"R begin", b"R end"))),
        ("CLOCK", lambda: parse("raw", replace(b"end=100002", b"end=99999"))),
        ("CLOCK", lambda: parse("raw", replace(b"begin=100100", b"begin=100001"))),
        ("CLOCK", lambda: parse("raw", replace(b"kernel100ns=4", b"kernel100ns=2"))),
        ("CLOCK", lambda: parse("raw", replace(b"user100ns=4", b"user100ns=1"))),
        ("COUNTER", lambda: parse("raw", one(b"private_commit=8388608", b"private_commit=" + high))),
        ("COUNTER", lambda: parse("raw", one(b"private_ws=6291456", b"private_ws=0"))),
        ("COUNTER", lambda: parse("raw", one(b"shared_commit=0", b"shared_commit=" + high))),
        ("COUNTER", lambda: parse("raw", one(b"working=7340032", b"working=1"))),
        ("COUNTER", lambda: parse("raw", one(b"peak_commit=16777216", b"peak_commit=8388607"))),
        ("COUNTER", lambda: parse("raw", one(b"peak_working=15728640", b"peak_working=7340031"))),
        ("PEAK", lambda: parse("raw", one(b"peak_commit=16777216", b"peak_commit=16781312"))),
        ("PEAK", lambda: parse("raw", one(b"peak_working=15728640", b"peak_working=15732736"))),
        ("BUDGET", lambda: parse("raw", one(b"peak_commit=16777216", b"peak_commit=201326593"))),
        ("BUDGET", lambda: parse("raw", one(b"private_commit=12582912", b"private_commit=3386336"))),
        ("BUDGET", lambda: parse("raw", replace(b"entry=8388608", b"entry=1").replace(
            b"private_commit=8388608", b"private_commit=16781313", 1).replace(
                b"peak_commit=16777216", b"peak_commit=16785408"))),
        ("PANEL", lambda: panel(list(m))),
        ("PANEL", lambda: panel(m[:-1])),
        ("ORDER", lambda: panel(m[:3] + (m[2],) + m[4:])),
        ("ORDER", lambda: panel(m[:5] + (mock("raw", 5, frequency=10000001),))),
    )
    for index, (tag, check) in enumerate(cases):
        try:
            check()
        except Refusal as fault:
            if fault.args != (tag,):
                raise RuntimeError((index, tag, fault.args)) from fault
        else:
            raise RuntimeError((index, tag))

    # Exercise direction checks using synthetic counters, not measurements.
    for example, want in (
        (m, ("lower", "lower")),
        (model(-4096), ("unresolved", "unresolved")),
        (model(4096), ("unresolved", "unresolved")),
        (model(8192), ("higher", "higher")),
        (model(-8192, 8192), ("lower", "higher")),
        (model(-8192, null=4096), ("lower", "lower")),
        (model(-8192, null=8192), ("null_failed", "null_failed")),
        (model(-8192, drift=8192), ("unresolved", "unresolved")),
    ):
        result = panel(example)
        if tuple(r["direction"] for r in result["fields"]) != want:
            raise RuntimeError("comparison")
        for r in result["fields"]:
            if tuple(len(r[key]) for key in ("terms", "nulls", "effects")) != (21, 10, 8):
                raise RuntimeError("incomplete")
    print("FRUM1 WIRE_MODEL_ONLY invalid=%d panels=8" % len(cases))


# FR-U1/M1: internal integer reader only. No observation or custody authority.
# Caller supplies six immutable fully authenticated stdout frames in issue order.
class Refusal(Exception):
    pass


def require(ok, label):
    if not ok:
        raise Refusal(label)


D, G, P = (n << 20 for n in (128, 16, 192))
MAX = (1 << 64) - 1
CLOCK_MAX = (1 << 63) - 1
NAMES = (b"begin", b"end", b"kernel100ns", b"user100ns", b"private_commit",
         b"private_ws", b"working", b"peak_commit", b"peak_working", b"shared_commit")


def fields(line, prefix, names):
    require(line.startswith(prefix), "FIELDS")
    tokens = line[len(prefix):].split(b" ")
    require(len(tokens) == len(names), "FIELDS")
    values = []
    for token, name in zip(tokens, names, strict=True):
        key, sep, text = token.partition(b"=")
        require(key == name and sep == b"=", "FIELDS")
        require(0 < len(text) <= 20 and text.isdigit() and
                (text == b"0" or not text.startswith(b"0")), "DECIMAL")
        value = int(text)
        require(value <= MAX, "DECIMAL")
        values.append(value)
    return tuple(values)


def price(packed):
    # Independent existing C1 fixture: no snapshots, every owner carries its own tickets.
    full = candidate = payload = pad16 = cap = history = 0
    for first, count in ((0, 547), (547, 272)):
        for start in range(0, count, 16):
            occupied = 0
            for k in range(start, min(start + 16, count)):
                if packed and k % 2 == 0:
                    pos = 5 * (first + k) + 1
                    size = 2 * (3 + (pos+254)//255 + (4093-pos+254)//255)
                    candidate += size
                else:
                    size = 4096
                    full += 1
                    candidate += 8192 if packed else 0
                payload += size
                pad16 += (-size) % 16
                occupied += size + (-size) % 16
                length = (occupied + 4095) // 4096 * 4096
                if packed:
                    history += length
            cap += length
            if not packed:
                history += length
    group = (280 if packed else 152) * 52
    fixed = group + 819 * 24 + 1072 + 3081
    store = fixed + cap + 80
    gross = fixed + history + 1640 * 4096
    cols = (52, full, candidate, payload, pad16, cap - payload - pad16, cap,
            group, 819 * 24, 1072, 3081, 80, store, history, gross)
    return ((b"P|" if packed else b"A|") + b"|".join(str(v).encode("ascii") for v in cols),
            store, gross)


def parse(mode, frame):
    require(type(mode) is str and mode in ("raw", "packed"), "MODE")
    require(type(frame) is bytes and 0 < len(frame) <= 4096, "WIRE")
    lines = frame.split(b"\r\n")
    require(len(lines) == 10 and lines[-2:] == [b"FRUM1_OK", b""], "LINES")
    ledger, store, gross = price(mode == "packed")
    require(lines[1] == ledger, "LEDGER")
    entry, = fields(lines[0], b"FRUM1 ", (b"entry",))
    require(0 < entry < 48 << 20, "ENTRY")
    geometry = fields(lines[2], b"", (b"page", b"granularity", b"frequency"))
    page, granularity, frequency = geometry
    require(page == 4096 and 4096 <= granularity < 1 << 32 and
            granularity % 4096 == 0 and 0 < frequency <= CLOCK_MAX, "GEOMETRY")
    rows = {}
    last = None
    charges = (4096, gross - 1639 * 4096, gross - 820 * 4096, gross, gross)
    live = (0, store - 80, store - 80, store - 80 + 4096, 0)
    for i, stage in enumerate("BXSRT"):
        r = fields(lines[i + 3], stage.encode("ascii") + b" ", NAMES)
        begin, end, kernel, user, private, resident, total, peak, ws_peak, shared = r
        require(0 < begin <= end <= CLOCK_MAX and kernel < MAX and user < MAX, "CLOCK")
        require(0 < private <= peak < MAX and 0 < resident <= total <= ws_peak < MAX
                and shared < MAX, "COUNTER")
        if last is not None:
            require(begin >= last[1] and kernel >= last[2] and user >= last[3], "CLOCK")
            require(peak >= last[7] and ws_peak >= last[8], "PEAK")
        charged = charges[i]
        require(0 < charged <= D and private >= live[i] and peak <= P
                and peak <= entry + charged + G and P - private > D - charged + G, "BUDGET")
        rows[stage] = r
        last = r
    return {"mode": mode, "entry": entry, "rows": rows, "geometry": geometry, "bill": store}


def compare(cells, column):
    def at(j, stage):
        return cells[j]["rows"][stage][column]

    def value(j, stage, adjust):
        return at(j, stage) - (at(j, "B") if adjust else 0)

    forms = (("S", False), ("S", True), ("R", False), ("R", True))
    halves = ((0, 1, 2), (5, 4, 3))  # A, P, C
    terms = [4096] + [at(j, "T") - at(j, "B") for j in range(6)]
    terms += [at(p, "B") - at(a, "B") for a, p, _ in halves]
    terms += [value(j, *f) - value(i, *f)
              for i, j in zip(*halves, strict=True) for f in forms]
    threshold = max(map(abs, terms))
    nulls = [at(a, "B") - at(c, "B") for a, _, c in halves]
    nulls += [value(a, *f) - value(c, *f) for a, _, c in halves for f in forms]
    effects = [value(p, *f) - value(a, *f) for a, p, _ in halves for f in forms]
    direction = "unresolved"
    if any(abs(x) > threshold for x in nulls):
        direction = "null_failed"
    elif all(x < -threshold for x in effects):
        direction = "lower"
    elif all(x > threshold for x in effects):
        direction = "higher"
    changes = [tuple(at(j, stage) - at(j, "B") for stage in "XSRT") for j in range(6)]
    return {"field": NAMES[column].decode("ascii"), "terms": terms, "threshold": threshold,
            "nulls": nulls, "effects": effects, "direction": direction, "changes": changes}


def panel(frames):
    require(type(frames) is tuple and len(frames) == 6, "PANEL")
    roles = ("raw", "packed", "raw", "raw", "packed", "raw")
    cells = tuple(parse(role, data) for role, data in zip(roles, frames, strict=True))
    for before, after in zip(cells[:-1], cells[1:], strict=True):
        require(after["geometry"] == before["geometry"] and
                after["rows"]["B"][0] > before["rows"]["T"][1], "ORDER")
    return {"scope": "WIRE_ONLY", "cells": cells, "fields": tuple(compare(cells, col) for col in (4, 5)),
            "bill_delta": cells[0]["bill"] - cells[1]["bill"]}


if __name__ == "__main__":
    run()
