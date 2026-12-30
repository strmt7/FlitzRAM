"""Independent frozen neutral Merkle fixtures, no acquisition or tool use."""
import base64
import hashlib
import json
import struct
import unittest

import ram_msvc_p0_merkle_authority as merkle


def pin(raw):
    blob = b"blob " + str(len(raw)).encode("ascii") + b"\x00" + raw
    return [len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(blob).hexdigest(), hashlib.sha256(blob).hexdigest()]


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def independent_envelope(raw):
    pieces = [raw[i:i+6000] for i in range(0, len(raw), 6000)]
    outer = {"version": "1", "packetBytes": str(len(raw)), "packetSha256": hashlib.sha256(raw).hexdigest(),
             "chunks": str(len(pieces))}
    for i in range(6):
        outer[f"chunk{i}"] = base64.b64encode(pieces[i]).decode("ascii") if i < len(pieces) else "-"
    return outer


def observations(frozen):
    return {path: tuple(value) for path, value in frozen["observedRoles"].items()}


def bodies(label, frozen):
    return {path: ("invented Merkle authority " + label + " " + path + "\n").encode()
            for path in frozen["observedRoles"]}


def independent_trees(raw):
    run_len = int.from_bytes(raw[16:18], "little")
    commit_len = int.from_bytes(raw[24:28], "little")
    start = 124 + run_len
    stop = start + commit_len
    commit = raw[start:stop]
    trees, groups = {}, {}
    for path in ("", "tools", "tools/ci", ".github", ".github/workflows"):
        n = struct.unpack_from("<I", raw, stop+4)[0]
        stop += 8
        tree = raw[stop:stop+n]
        stop += n
        trees[path] = tree
        pos, rows = 0, []
        while pos < len(tree):
            end = tree.index(b"\x00", pos)
            mode, name = tree[pos:end].decode("ascii").split(" ", 1)
            rows.append((mode, name, tree[end+1:end+33].hex()))
            pos = end+33
        groups[path] = tuple(rows)
    return commit, trees, groups


def mutate_packet(original, row):
    if "offset" in row:
        at = row["offset"]
        old, new = bytes.fromhex(row["oldHex"]), bytes.fromhex(row["newHex"])
        if original[at:at+len(old)] != old:
            raise AssertionError("independent packet old bytes")
        return original[:at] + new + original[at+len(old):]
    if "appendHex" in row:
        return original + bytes.fromhex(row["appendHex"])
    # Independent prior ci sibling omission, repairing only packet and tree extents/count.
    stop = 124 + int.from_bytes(original[16:18], "little") + int.from_bytes(original[24:28], "little")
    for _ in range(2):
        stop += 8 + int.from_bytes(original[stop+4:stop+8], "little")
    n = int.from_bytes(original[stop+4:stop+8], "little")
    old_tree = original[stop+8:stop+8+n]
    removed = bytes.fromhex(row["removedHex"])
    at = old_tree.index(removed)
    if old_tree.count(removed) != 1 or pin(old_tree) != row["oldTreePin"]:
        raise AssertionError("independent old ci tree")
    new_tree = old_tree[:at] + old_tree[at+len(removed):]
    if pin(new_tree) != row["newTreePin"]:
        raise AssertionError("independent new ci tree")
    rows = int.from_bytes(original[stop+2:stop+4], "little")
    raw = original[:stop] + struct.pack("<BBHI", 2, 0, rows-1, len(new_tree)) + new_tree + original[stop+8+n:]
    return raw[:12] + len(raw).to_bytes(4, "little") + raw[16:]


def mutate_context(original, row):
    context = dict(original["context"])
    obs = observations(original)
    field = row["field"]
    if field in ("head", "parent", "run"):
        context[field] = row["value"]
    elif field == "observedRoles":
        if "remove" in row:
            del obs[row["remove"]]
        else:
            obs[row["add"]] = (1, "1"*64, "2"*64)
    else:
        path = row["path"]
        items = list(obs[path])
        items[{"observedExtent": 0, "observedStrong": 1, "observedNative": 2}[field]] = row["value"]
        obs[path] = tuple(items)
    return context, obs


def mutate_transport(outer, ident):
    e = dict(outer)
    if ident == "missing_chunk":
        del e["chunk0"]
    elif ident == "extra_chunk":
        e["chunk6"] = "-"
    elif ident == "wrong_count":
        e["chunks"] = "2"
    elif ident == "leading_zero_extent":
        e["packetBytes"] = "0" + e["packetBytes"]
    elif ident == "redacted_chunk":
        e["chunk0"] = "***"
    elif ident == "whitespace_chunk":
        e["chunk0"] += "\n"
    elif ident == "unused_not_sentinel":
        e["chunk5"] = ""
    elif ident == "wrong_sha":
        e["packetSha256"] = "1" * 64
    elif ident == "declared_size_minus":
        e["packetBytes"] = str(int(e["packetBytes"])-1)
    elif ident == "version_other":
        e["version"] = "2"
    elif ident == "primitive_count_bool":
        e["chunks"] = True
    elif ident == "noncanonical_pad_bits":
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        raw = e["chunk0"]
        e["chunk0"] = raw[:-3] + alphabet[alphabet.index(raw[-3])+1] + raw[-2:]
    else:
        raise AssertionError("unknown frozen control")
    return e


class MerkleFrozen(unittest.TestCase):
    # The protected outer runner supplies already-held exact fixture JSON.
    fixture = None

    def refuse(self, expected, thunk):
        with self.assertRaises(merkle.Refuse) as caught:
            thunk()
        self.assertEqual(str(caught.exception), expected)

    def test_proof(self):
        f = self.fixture
        self.assertEqual(f["schema"], "FlitzRAM-P0-Merkle-neutral-fixture/1")
        self.assertEqual([len(f[key]) for key in ("positive", "packetMutations", "contextMutations", "coherent")],
                         [2, 29, 8, 2])
        for item in f["positive"]:
            with self.subTest(id=item["label"]):
                raw = base64.b64decode(item["packetB64"], validate=True)
                outer = independent_envelope(raw)
                self.assertEqual(pin(raw), item["packetPin"])
                self.assertEqual(pin(canonical(outer)), item["outerPin"])
                self.assertEqual(merkle.pack_transport(raw), outer)
                self.assertEqual(merkle.decode_transport(outer), raw)
                expected = {"relation": "PASS_NEUTRAL_RELATION", "sourceOwnerKnown": False,
                            "authority": {"head": item["context"]["head"], "parent": item["context"]["parent"],
                                          "tree": item["root"], "sourceRoster": item["sourceRoster"],
                                          "runId": item["context"]["run"], "workflow": item["context"]["workflow"]}}
                raw_bodies = bodies(item["label"], item)
                self.assertEqual(merkle.role_observations(raw_bodies), observations(item))
                self.assertEqual(merkle.verify_packet(raw, item["context"], observations(item)), expected)
                self.assertEqual(merkle.receive(outer, item["context"], raw_bodies), expected)
                commit, trees, groups = independent_trees(raw)
                self.assertEqual(merkle.encode_tree_tables(groups), trees)
                # Independent copies: producer source bodies and receiver source bodies
                # are not the same caller owned map; no physical ownership claim.
                sent = merkle.produce(dict(item["context"]), commit, trees, bodies(item["label"], item))
                self.assertEqual(sent, {"transport": outer, "relation": expected})
        first = f["positive"][0]
        original = base64.b64decode(first["packetB64"], validate=True)
        for row in f["packetMutations"]:
            with self.subTest(id=row["id"]):
                raw = mutate_packet(original, row)
                outer = independent_envelope(raw)
                self.assertEqual(pin(raw), row["pin"])
                self.assertEqual(pin(canonical(outer)), row["outerPin"])
                self.refuse(row["expected"], lambda: merkle.receive(outer, first["context"], bodies(first["label"], first)))
        for row in f["contextMutations"]:
            with self.subTest(id=row["id"]):
                context, obs = mutate_context(first, row)
                self.refuse(row["expected"], lambda: merkle.verify_packet(original, context, obs))
        for item, row in zip(f["coherent"], f["coherentMutations"], strict=True):
            with self.subTest(id=row["id"]):
                raw = base64.b64decode(item["packetB64"], validate=True)
                outer = independent_envelope(raw)
                self.assertEqual(pin(raw), row["packetPin"])
                self.assertEqual(pin(canonical(outer)), row["outerPin"])
                self.assertEqual(item["context"]["head"], row["externalHead"])
                self.assertEqual(item["context"]["parent"], row["externalParent"])
                self.refuse(row["expected"], lambda: merkle.receive(outer, item["context"], bodies(first["label"], first)))

    def test_transport_caps(self):
        f = self.fixture
        self.assertEqual([len(f[key]) for key in ("transport", "transportFaults", "scalar")], [9, 12, 30])
        for row in f["transport"]:
            with self.subTest(bytes=row["bytes"]):
                raw = bytes(i % 251 for i in range(row["bytes"]))
                self.assertEqual(pin(raw), row["pin"])
                if row["expected"] != "PASS_TRANSPORT_ONLY":
                    self.refuse(row["expected"], lambda: merkle.pack_transport(raw))
                    self.refuse(row["expected"], lambda: merkle.decode_transport(independent_envelope(raw)))
                    continue
                outer = independent_envelope(raw)
                self.assertEqual(pin(canonical(outer)), row["outerPin"])
                self.assertEqual(merkle.pack_transport(raw), outer)
                self.assertEqual(merkle.decode_transport(outer), raw)
                self.assertEqual([len(raw[i:i+6000]) for i in range(0,len(raw),6000)], row["chunkSizes"])
                self.assertEqual([len(outer[f"chunk{i}"]) for i in range(6)], row["encodedSizes"])
        first = base64.b64decode(f["positive"][0]["packetB64"], validate=True)
        for row in f["transportFaults"]:
            with self.subTest(id=row["id"]):
                outer = mutate_transport(independent_envelope(first), row["id"])
                self.assertEqual(pin(canonical(outer)), row["outerPin"])
                self.assertEqual(sorted(outer), row["keys"])
                self.refuse(row["expected"], lambda: merkle.decode_transport(outer))
        for row in f["scalar"]:
            with self.subTest(id=row["id"]):
                if row["status"].startswith("PASS"):
                    self.assertEqual(merkle.bound(row["input"], row["min"], row["max"], "SCALAR"), row["input"])
                else:
                    self.refuse(row["status"], lambda: merkle.bound(row["input"], row["min"], row["max"], row["status"]))
