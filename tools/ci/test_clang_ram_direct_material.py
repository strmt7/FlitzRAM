"""Pure authored controls for the RAM native-SHA256 direct material gate."""

from __future__ import annotations

import copy
import hashlib
import unittest
from collections import defaultdict
from pathlib import Path

from tools.ci import clang_ram_direct_material as gate

# The workflow owns four identical, deliberately closed source-pin blocks.
# This is a raw source consistency check, not YAML interpretation or execution.
_GUARD_WORKFLOW = ".github/workflows/clang-ram-direct-command.yml"
_GUARD_ROLE_ORDER = (
    "tools/ci/clang_ram_direct_material.py",
    "tools/ci/clang_ram_direct_enrollment.json",
    "tools/ci/test_clang_ram_direct_material.py",
    "tools/ci/clang_ram_publisher_tools.py",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_l0_dependency_report.py",
    "tools/ci/clang_sarif_observation.py",
    "tools/ci/clang_ram_direct_analyzer.py",
    "tools/ci/test_clang_ram_direct_analyzer.py",
)
_GUARD_WORKFLOW_CAP = 65536
_GUARD_ROLE_CAP = 1048576
_GUARD_GROUPS = 4
_GUARD_SIZE_MARK = b"wc -c <"
_GUARD_HASH_MARK = b"sha256sum --check --status"


def _guard_pair_lines(role: str, extent: int, digest: str) -> tuple[bytes, bytes]:
    """The exact maintained workflow guard text, without a line terminator."""
    return (
        (f"            [[ \"$(wc -c < '{role}')\" == {extent} ]] || return 78").encode("ascii"),
        (f"            printf '%s  %s\\n' '{digest}' '{role}' | sha256sum --check --status || return 78").encode(
            "ascii"
        ),
    )


def _guard_pairs_exact(workflow: bytes, expected: dict[str, tuple[int, str]]) -> bool:
    """Compare the complete closed four-by-nine guard roster to actual role pins."""
    if type(workflow) is not bytes or not 1 <= len(workflow) <= _GUARD_WORKFLOW_CAP:
        return False
    if b"\r" in workflow or b"\x00" in workflow or not workflow.endswith(b"\n"):
        return False
    try:
        workflow.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    if type(expected) is not dict or set(expected) != set(_GUARD_ROLE_ORDER):
        return False
    for role in _GUARD_ROLE_ORDER:
        pin = expected[role]
        if type(pin) is not tuple or len(pin) != 2:
            return False
        extent, digest = pin
        if type(extent) is not int or not 1 <= extent <= _GUARD_ROLE_CAP:
            return False
        if type(digest) is not str or len(digest) != 64:
            return False
        if any(ch not in "0123456789abcdef" for ch in digest):
            return False
    wanted = _GUARD_ROLE_ORDER * _GUARD_GROUPS
    if workflow.count(_GUARD_SIZE_MARK) != len(wanted):
        return False
    if workflow.count(_GUARD_HASH_MARK) != len(wanted):
        return False
    lines = workflow.split(b"\n")
    sizes = [i for i, line in enumerate(lines) if _GUARD_SIZE_MARK in line]
    hashes = [i for i, line in enumerate(lines) if _GUARD_HASH_MARK in line]
    if len(sizes) != len(wanted) or hashes != [i + 1 for i in sizes]:
        return False
    for ordinal, (index, role) in enumerate(zip(sizes, wanted, strict=True)):
        if ordinal % len(_GUARD_ROLE_ORDER) and index != sizes[ordinal - 1] + 2:
            return False
        size_line, hash_line = _guard_pair_lines(role, *expected[role])
        if lines[index] != size_line or lines[index + 1] != hash_line:
            return False
    return True


def _bounded_guard_role(path: Path, limit: int) -> bytes:
    """Read only a caller-selected fixed source role within a finite extent."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("guard role is not a regular source file")
    before = path.stat().st_size
    if not 1 <= before <= limit:
        raise ValueError("guard role extent")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) != before or path.stat().st_size != before:
        raise ValueError("guard role changed")
    return raw


def git_fixture(files):
    """Independent finite native tree serializer for these tiny authored controls."""
    members = defaultdict(list)
    directories = {""}
    rows = {}
    for name, content in files.items():
        parent, _, leaf = name.rpartition("/")
        oid = hashlib.sha256(b"blob " + str(len(content)).encode() + b"\x00" + content).hexdigest()
        rows[name] = ("100644", "blob", oid)
        members[parent].append((leaf, "100644", oid))
        while parent:
            directories.add(parent)
            parent = parent.rpartition("/")[0]
    for directory in sorted(directories, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        body = b"".join(
            (mode + " " + leaf).encode() + b"\x00" + bytes.fromhex(oid)
            for leaf, mode, oid in sorted(
                members[directory], key=lambda r: (r[0] + ("/" if r[1] == "40000" else "")).encode()
            )
        )
        oid = hashlib.sha256(b"tree " + str(len(body)).encode() + b"\x00" + body).hexdigest()
        if directory:
            rows[directory] = ("040000", "tree", oid)
            parent, _, leaf = directory.rpartition("/")
            members[parent].append((leaf, "40000", oid))
        else:
            root = oid
    raw = b"".join(
        (mode + " " + role + " " + oid + "\t" + name).encode() + b"\x00"
        for name, (mode, role, oid) in sorted(rows.items())
    )
    commit = (
        "tree " + root + "\nauthor Synthetic <synthetic@example.invalid> 0 +0000\n"
        "committer Synthetic <synthetic@example.invalid> 0 +0000\n\npure fixture\n"
    ).encode()
    head = hashlib.sha256(b"commit " + str(len(commit)).encode() + b"\x00" + commit).hexdigest()
    return head, root, commit, raw


def _native_cap_bodies(case):
    """Fixed invented native row fixture bodies, independent of the gate."""
    if case in ("N526_HISTORICAL", "N768_FLAT", "N769_FLAT", "N832_FLAT"):
        count = {"N526_HISTORICAL": 526, "N768_FLAT": 768, "N769_FLAT": 769, "N832_FLAT": 832}[case]
        return {f"role{index:04d}.txt": b"synthetic row\n" for index in range(count)}
    if case in ("N769_ONE_DIR", "N832_64_DIRS", "N833_65_DIRS"):
        directories = {"N769_ONE_DIR": 1, "N832_64_DIRS": 64, "N833_65_DIRS": 65}[case]
        return {
            (f"d{index:03d}/" if index < directories else "") + f"role{index:04d}.txt": b"native metadata row\n"
            for index in range(768)
        }
    if case in ("N832_LONG_512_PATH", "N833_LONG_512_PATH"):
        result = {}
        for group in range(16):
            parts = [f"d{group:02d}" + "a" * 117, "b" * 120, "c" * 120, "d" * 120]
            for member in range(48):
                path = "/".join(parts + [f"f{member:03d}" + "x" * 20 + ".txt"])
                if case == "N833_LONG_512_PATH" and group == 0 and member == 0:
                    path = "extra/role0000.txt"
                result[path] = b"long native row\n"
        return result
    if case in ("N512_PATH", "N513_PATH"):
        extent = 512 if case == "N512_PATH" else 513
        path = "/".join(["a" * 120, "b" * 120, "c" * 120, "d" * 120, "x" * (extent - 488) + ".txt"])
        return {path: b"max path\n"}
    raise AssertionError("unknown frozen native cap fixture")


def _native_cap_pin(raw):
    framed = b"blob " + str(len(raw)).encode() + b"\x00" + raw
    return (
        len(raw),
        hashlib.sha256(raw).hexdigest(),
        hashlib.sha1(framed, usedforsecurity=False).hexdigest(),
        hashlib.sha256(framed).hexdigest(),
    )


class DirectMaterialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy_raw = Path(__file__).with_name("clang_ram_direct_enrollment.json").read_bytes()
        cls.policy = gate.enrollment(cls.policy_raw)

    def setUp(self):
        self.bodies = {
            row["path"]: ("// authored control " + row["path"] + "\n").encode() for row in self.policy["conventional"]
        }
        self.files = {**self.bodies, "README.md": b"synthetic\n", ".github/workflows/test.yml": b"name: pure\n"}
        self.head, self.root, self.commit, self.rows = git_fixture(self.files)

    def observe(self, policy=None, head=None, commit=None, rows=None, bodies=None):
        return gate.observe_material(
            self.policy_raw if policy is None else policy,
            self.head if head is None else head,
            self.commit if commit is None else commit,
            self.rows if rows is None else rows,
            self.bodies if bodies is None else bodies,
        )

    def test_exact_native_material_and_direct_selection(self):
        record = self.observe()
        self.assertEqual(record["tree"], self.root)
        self.assertEqual(record["source"], self.head)
        self.assertEqual(record["git_object_format"], "sha256")
        self.assertEqual(record["selected_direct_units"], 7)
        self.assertEqual(record["selected_roles"], 12)
        self.assertEqual(record["unassessed_roles"], 325)
        self.assertEqual(record["compile_database"], "NO")
        self.assertEqual(record["cmake"], "NO")
        self.assertEqual(record["analysis"], "NO")
        self.assertEqual(record["repository_coverage"], "UNASSESSED")
        selected = gate.selected_material(record, self.policy_raw, self.head, self.root)
        self.assertEqual(
            set(selected),
            {row["path"] for row in self.policy["conventional"] if row["disposition"] == "SELECTED_DIRECT"},
        )
        self.assertEqual(sum(r["bytes"] for r in selected.values()), record["selected_bytes"])
        self.assertEqual(len(record["direct_profile"]), 7)
        self.assertTrue(all(tuple(row["basis"]) == gate.BASIS for row in record["direct_profile"]))

    def test_reobservation_exact_and_stale_refusal(self):
        record = self.observe()
        raw = gate.canonical_json(record)
        self.assertEqual(gate.MAX_POLICY_BYTES, 64 * 1024)
        self.assertEqual(gate.MAX_MATERIAL_RECEIPT_BYTES, 256 * 1024)
        self.assertGreater(len(raw), gate.MAX_POLICY_BYTES)
        self.assertLessEqual(len(raw), gate.MAX_MATERIAL_RECEIPT_BYTES)
        self.assertEqual(gate.verify_reobservation(raw, self.observe()), hashlib.sha256(raw).hexdigest())
        # Extent-only fixtures exercise the exact replay comparator, not valid
        # material shapes or a bypass of observe_material/selected_material.
        empty_extent = len(gate.canonical_json({"boundary": ""}))
        for extent in (
            gate.MAX_MATERIAL_RECEIPT_BYTES - 1,
            gate.MAX_MATERIAL_RECEIPT_BYTES,
            gate.MAX_MATERIAL_RECEIPT_BYTES + 1,
        ):
            with self.subTest(receipt_extent=extent):
                boundary = {"boundary": "x" * (extent - empty_extent)}
                candidate = gate.canonical_json(boundary)
                self.assertEqual(len(candidate), extent)
                if extent <= gate.MAX_MATERIAL_RECEIPT_BYTES:
                    self.assertEqual(
                        gate.verify_reobservation(candidate, boundary), hashlib.sha256(candidate).hexdigest()
                    )
                else:
                    with self.assertRaisesRegex(gate.MaterialHold, "^same-current-material-receipt$"):
                        gate.verify_reobservation(candidate, boundary)
        with self.assertRaisesRegex(gate.MaterialHold, "^policy-extent$"):
            gate.enrollment(b" " * (gate.MAX_POLICY_BYTES + 1))
        changed = copy.deepcopy(record)
        changed["source_roles"][0]["sha256"] = "0" * 64
        with self.assertRaises(gate.MaterialHold):
            gate.verify_reobservation(raw, changed)

    def test_current_body_change_requires_exact_new_native_commit(self):
        name = next(iter(self.bodies))
        bodies = {**self.bodies, name: b"// new authored current bytes\n"}
        with self.assertRaises(gate.MaterialHold):
            self.observe(bodies=bodies)
        head, root, commit, rows = git_fixture({**self.files, **bodies})
        record = self.observe(head=head, commit=commit, rows=rows, bodies=bodies)
        self.assertEqual(record["tree"], root)
        row = next(r for r in record["source_roles"] if r["path"] == name)
        self.assertEqual(row["sha256"], hashlib.sha256(bodies[name]).hexdigest())
        self.assertNotEqual(head, self.head)

    def test_commit_native_kind_and_root_refused(self):
        with self.assertRaises(gate.MaterialHold):
            self.observe(head="0" * 64)
        with self.assertRaises(gate.MaterialHold):
            self.observe(commit=self.commit.replace(b"tree ", b"blob ", 1))
        duplicated = self.commit.replace(b"\nauthor ", b"\ntree " + self.root.encode() + b"\nauthor ", 1)
        head = gate.native("commit", duplicated)
        with self.assertRaises(gate.MaterialHold):
            self.observe(head=head, commit=duplicated)

    def test_native_tree_row_shape_and_duplicate_refused(self):
        self.assertEqual(gate.MAX_ROWS, 768)
        self.assertEqual(gate.MAX_NATIVE_ROWS, 832)
        self.assertEqual(gate.MAX_TREE_BYTES, 512 * 1024)
        self.assertEqual(gate.MAX_PATH, 512)
        self.assertLessEqual(gate.MAX_NATIVE_ROWS * (12 + 64 + 1 + gate.MAX_PATH + 1), gate.MAX_TREE_BYTES)
        # Native cap is independent of the leaf/list cap. Exact historical 526/768
        # and flat 769 fixture bytes are retained; only the native 769 verdict changes.
        cases = (
            (
                "N526_HISTORICAL",
                "8df951ce2333111b781f794722798d6c9ea91d35f56660bd0d40e97abe2cb7f4",
                526,
                526,
                1,
                12,
                (
                    47340,
                    "105c7b85bbdd60df2fb9710edd422cfab9498976e33634985345945e5cd8209b",
                    "7166d15153453557c604422ee13f418addfccdb9",
                    "654ebc0b89dd2011197371cc5ba666451afb8c40dafe35843d5632981ecbd546",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N768_FLAT",
                "e747ac35e92c790ab5f821d56366b3551c9fb3cd51b5fc53c0bf0b7f49ff3917",
                768,
                768,
                1,
                12,
                (
                    69120,
                    "637a00c322676144eb2bc1efe7af8a6c0734b41aa99344039551997821afbdb6",
                    "1f89d770fe337017199ac17e815f4961e7eb3974",
                    "e843886e4fd1b9cdb625ea4d057d4fd0bb59c8a23f59d5f67e31b0a283f11493",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N769_ONE_DIR",
                "0a870d581d961ce385e44d922a08dfbb78f9dbd173460446fe540e66b4064af3",
                769,
                768,
                2,
                17,
                (
                    69207,
                    "4b73134fe1e815065925271e7ea195934d6e045a8830cba8162d1f51d47a05e4",
                    "65b1b54788bc67dac9c1e1ad2e55929509362115",
                    "a840e8e9ac0e1a708edb67f036c3aff09118347e2fb644b6c44375df0952c341",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N832_64_DIRS",
                "814e03b397b2562c12a282961e1c56a74b49432d081ceb8456e8a2a63c176e97",
                832,
                768,
                65,
                17,
                (
                    74688,
                    "28c1203aff28274f2bc924c8332133357a609bba3b60d4fe780df7ba1cc88ec5",
                    "f2f2758aad83182eb4509b749e81621cc2a93969",
                    "647d1d624a1c2a4ec642c91837583b8dad9b018d1483fb43524a0b596d97ae05",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N833_65_DIRS",
                "73330f5f7cd877a2a55b2ef78cdb36d848b17918a789436e2e7e29e2743c0279",
                833,
                768,
                66,
                17,
                (
                    74775,
                    "4a20c25cd61dc0c127b17c887884235d3260d9dc3ee7144bb5b62ef73a65bdc6",
                    "dc6f07ef8718faf347d045f4c8937650773f6044",
                    "76dc16774e62b209265d4e98a9fbe8a77974be980f2670dd5a959369a3e4fabb",
                ),
                "tree-row-count",
                "tree-verify-shape",
            ),
            (
                "N769_FLAT",
                "6082147ac692c6f8b8222f2ad511e1c1dd45b41eaad531eadc233d980d08e75f",
                769,
                769,
                1,
                12,
                (
                    69210,
                    "877d053c0f853b9aa6a4a77cdf34e1707cfb5ef82e9168e8949d9547b56c6fc3",
                    "67e1a29e51462841eefd288c55e3a7a89e5a3480",
                    "c06011ab0256f5512a06eff7ad074dd1b5e48f0ffbc8e2b6beda54b23c20b0f7",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N832_FLAT",
                "8b76458cd55929990386193fa5acf29eb96337c9954158243e33e87a9fe5000a",
                832,
                832,
                1,
                12,
                (
                    74880,
                    "e36ce1557cd4122eb6924d737886447e5877800ad58d14bae40a490a395a1623",
                    "be081116cc0914b9cbe684c385f9723dc5801a0a",
                    "6b3374403aaabf00d824aed8036ccb9f26d5ecb5c800f8316f62aa4fbc8fa8a1",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N832_LONG_512_PATH",
                "a10971d5f3c6c3c18e26b1d05f758777720495029f946774005477bd08d12ff3",
                832,
                768,
                65,
                512,
                (
                    477408,
                    "bc285b6a0a25a635e57c23a4acda3b1c8726af939d2c507a9835f68b22f84f37",
                    "3df0bf205e3ea2b9ef02e045d1831c5651859ed9",
                    "b57bfcf5cb9e9cb24401fffb469c3d5223f13974ef48835312d8869cf41798b7",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N833_LONG_512_PATH",
                "d126992ebc44a5de6c63e656fa2fe8e15dc3872bf9f00268598532807389675b",
                833,
                768,
                66,
                512,
                (
                    476997,
                    "97aecc4af5ce3b4375093612dee69202781cc4e69c3818501e9845d35aa22dca",
                    "0bed7c207745209fbbd8d56d19b687da0580e0a2",
                    "67c79c4cf28aa5b681b1df56c73eae699ea75d847ad3f661eb4c5dc5b1567f57",
                ),
                "tree-row-count",
                "tree-verify-shape",
            ),
            (
                "N512_PATH",
                "6a10ffc1aebabbb9ca9c2a653a72500677d4a7010d812671ad06c1adfac6d28a",
                5,
                1,
                5,
                512,
                (
                    2108,
                    "21a809ad680e45c75ac4c2486a05d7c8191922c8a352b7e637039624814b85ac",
                    "34e41f1b8415eadd93321f12540e536eb9402aae",
                    "3b58207925252b432a11da4b4d3c0b33b251f98f906c7d9fe1d721f188d644b6",
                ),
                "PASS",
                "PASS",
            ),
            (
                "N513_PATH",
                "f824fe415e3a30830d829fe368d211c506bf044f6bdedf6cc4aa801d53b5aba6",
                5,
                1,
                5,
                513,
                (
                    2109,
                    "762ce59ce8ad3bef1837130889efabcafa952c97b8b513231ab22a44f088a701",
                    "e715aa925cac457ee14728ca7b9bae78a1bfbcd4",
                    "6872c49b8b055c8aa8069c6248999a04a41b02e98ed69731b6e66e0af3597578",
                ),
                "path-extent",
                "path-extent",
            ),
        )
        generated = {}
        for case, root, count, leaf_count, dirs, max_path, pin, parse_result, verify_result in cases:
            with self.subTest(case=case):
                files = _native_cap_bodies(case)
                _, actual_root, _, raw = git_fixture(files)
                self.assertEqual(actual_root, root)
                self.assertEqual(_native_cap_pin(raw), pin)
                generated[case] = raw
                # Independent valid raw-row shape for the direct verify controls,
                # including rows refused by the native parser.
                synthetic = {}
                for entry in raw[:-1].split(b"\x00"):
                    fields, name = entry.decode("ascii").split("\t")
                    mode, role, oid = fields.split(" ")
                    synthetic[name] = {"mode": mode, "role": role, "oid": oid}
                self.assertEqual(len(synthetic), count)
                self.assertEqual(len(files), leaf_count)
                self.assertEqual(sum(row["role"] == "tree" for row in synthetic.values()) + 1, dirs)
                self.assertEqual(max(map(len, synthetic)), max_path)
                if parse_result == "PASS":
                    parsed = gate.parse_rows(raw)
                    self.assertEqual(parsed, synthetic)
                    self.assertEqual(gate.verify_tree(parsed, root), {"root": root, "rows": count, "directories": dirs})
                else:
                    with self.assertRaisesRegex(gate.MaterialHold, "^" + parse_result + "$"):
                        gate.parse_rows(raw)
                    with self.assertRaisesRegex(gate.MaterialHold, "^" + verify_result + "$"):
                        gate.verify_tree(synthetic, root)
        base = generated["N769_ONE_DIR"]
        flat = generated["N768_FLAT"]
        full = generated["N832_64_DIRS"]
        mutated = {
            "M_RAW_EXACT_512KiB": b"x" * 524287 + b"\x00",
            "M_RAW_PLUS1_512KiB": b"x" * 524288 + b"\x00",
            "M_NUL_MISSING": base[:-1],
            "M_DUPLICATE_769": flat + flat.split(b"\x00", 1)[0] + b"\x00",
            "M_MODE_100755": base.replace(b"100644 blob", b"100755 blob", 1),
            "M_WRONG_ROOT": full,
            "M_MISSING_PARENT": b"\x00".join(
                row for row in full[:-1].split(b"\x00") if row.rsplit(b"\t", 1)[-1] != b"d000"
            )
            + b"\x00",
        }
        mutation_cases = (
            (
                "M_RAW_EXACT_512KiB",
                (
                    524288,
                    "6ab434ea42bf7dbc461f061595ee2beee6a1fbaf19b89e4703d1963efc052d3b",
                    "6d42d2dfad804e08630435e476a227a86f340913",
                    "d90dfe22ef86dcd9586400ce08f789fa7acac63e7e34b06d2edaae253508b15c",
                ),
                "tree-row-shape",
                None,
                None,
            ),
            (
                "M_RAW_PLUS1_512KiB",
                (
                    524289,
                    "24745efdafe766724481451f12d14cc50d00feeee3410cfa891b45124de8f7f2",
                    "1fb4c143932afaa0e18a3b72008e758f7b6b4641",
                    "5c6c1c84c50affa2243b1790f63018d632194ddd189e13ca69d468c90f7fc4c8",
                ),
                "tree-row-extent",
                None,
                None,
            ),
            (
                "M_NUL_MISSING",
                (
                    69206,
                    "f839493b420b35974531b9b98f30e863a707f4563201f3030dcc3be3b38264c0",
                    "cb4c9594ef7c6d15d0336be8700f46b0cb5c67dc",
                    "60f5a90781ff74ae1688d5beafe831a34f0ac4cdc090dd04852151aa712d6d19",
                ),
                "tree-row-extent",
                None,
                "0a870d581d961ce385e44d922a08dfbb78f9dbd173460446fe540e66b4064af3",
            ),
            (
                "M_DUPLICATE_769",
                (
                    69210,
                    "bacb3255035bac9b1360ea514abcb891c782cadde9bf3cfade3be0549e51d949",
                    "65be33dcc046be8c2b379e5cc6f49186070af033",
                    "52e189c6f2a1f27bc8860370f005e10092fc90dbd9c371baf33965e9e7664744",
                ),
                "duplicate-native-path",
                None,
                "e747ac35e92c790ab5f821d56366b3551c9fb3cd51b5fc53c0bf0b7f49ff3917",
            ),
            (
                "M_MODE_100755",
                (
                    69207,
                    "3634d6482015e357c8932baaf0d580ff07af11d47a77429b71716a9cbe08c0dd",
                    "2eda8455b58d2ba567111e21bccc2a18bcef54d6",
                    "1024427700fe91e526ee77311977f07f4d57cf0e3b84165b4c9d815c9e696beb",
                ),
                "tree-row-shape",
                None,
                "0a870d581d961ce385e44d922a08dfbb78f9dbd173460446fe540e66b4064af3",
            ),
            (
                "M_WRONG_ROOT",
                (
                    74688,
                    "28c1203aff28274f2bc924c8332133357a609bba3b60d4fe780df7ba1cc88ec5",
                    "f2f2758aad83182eb4509b749e81621cc2a93969",
                    "647d1d624a1c2a4ec642c91837583b8dad9b018d1483fb43524a0b596d97ae05",
                ),
                "PASS",
                "native-tree-identity",
                "014e03b397b2562c12a282961e1c56a74b49432d081ceb8456e8a2a63c176e97",
            ),
            (
                "M_MISSING_PARENT",
                (
                    74606,
                    "9de19ca9b7af69b15dc654c97b44814d65eff48e11c9a26306109fbbaec2a3af",
                    "4e5fb390bc8002a0089dd3670737a5ffaba05ff2",
                    "c82ef1375bcf078d87ffa7ad5d4c88f22a57eed8a6a1a2798c7f08663b0ca946",
                ),
                "PASS",
                "tree-parent-closure",
                "814e03b397b2562c12a282961e1c56a74b49432d081ceb8456e8a2a63c176e97",
            ),
        )
        for case, pin, parse_result, verify_result, root in mutation_cases:
            with self.subTest(case=case):
                raw = mutated[case]
                self.assertEqual(_native_cap_pin(raw), pin)
                if parse_result == "PASS":
                    parsed = gate.parse_rows(raw)
                    self.assertEqual(len(parsed), 831 if case == "M_MISSING_PARENT" else 832)
                    with self.assertRaisesRegex(gate.MaterialHold, "^" + verify_result + "$"):
                        gate.verify_tree(parsed, root)
                else:
                    with self.assertRaisesRegex(gate.MaterialHold, "^" + parse_result + "$"):
                        gate.parse_rows(raw)
        # Preserve the former implicit all-blob ceiling for the manual material path.
        self.assertEqual(
            _native_cap_pin(self.policy_raw),
            (
                62732,
                "1b34c1f6d863e30153d5af1e6ef520de584a5346f9ed8277ccc7d2b2e0925f49",
                "350aa45b269e7f801654d24e222528401086a46b",
                "c05154b6abd79817726fa5e7624c0b116a8c5183c700bdc0817de771b87c0185",
            ),
        )
        self.assertEqual(len(self.bodies), 337)
        self.assertEqual(len(self.files), 339)
        baseline = self.observe()
        self.assertEqual(baseline["source_bytes"], 27628)
        self.assertEqual(baseline["selected_bytes"], 857)
        material_cases = (
            (
                768,
                429,
                809,
                42,
                "a05788c11b442b182782ae1122bf113f6fe2394ededd8980921d04b741b5479a",
                "fd2c616d4d3ec806ff6daf21c103a2d06bd15a7ee09c593b0d5801cdc523b173",
                (
                    193,
                    "37e05bc6a46e46a4cd8cdacd7aedd57c492101d3128935d384524f8c021fd94b",
                    "662df12704eed6481965efc9ad875d00413a96c3",
                    "ac9df5f457102af40b7aa47bdfc6ee26fa29dc143cfd5a8d992bf784d0b3813c",
                ),
                (
                    92203,
                    "558d99d1e5018afa97b5f73ff56a2cf1eb88707c1ae952d78ecce13ae4e12937",
                    "190dbd8806afb91f19d8d7fada868a6c0910745f",
                    "902118f85fcaffff6c7f18c1345236c514813fbdac017cd64ea41fba0a7a2801",
                ),
                "PASS",
            ),
            (
                769,
                430,
                810,
                42,
                "5030c18420567e73449724bd4856e35906d75aba8021aec0fcafea87b4b462ed",
                "f622affb00f318d2df645450509e40a444d2dc6f4d8a8194558e95e21903aee7",
                (
                    193,
                    "a5b3acaaa471b91027242b1440ba26fc621a8f6689714329656a0b264903c56f",
                    "5521c14a0d8cae027118a7375f081a6b148e246f",
                    "f79b7fdac6cf1287862a4d042035632dc28ef9ffd38ea2aa7b979cb243d6ed1a",
                ),
                (
                    92298,
                    "cfb311a03c71fc6c300b1d22080b2b0745cd2cc6bcfb2ba5f62bd86fb9148863",
                    "514588b7e2e1483269a2814efc4922a561b3b1dd",
                    "ff3c92d7533c669716f8fef3a0b7b3cf2d41bfe64d7502165cdc8946c7549644",
                ),
                "tree-leaf-count",
            ),
        )
        for leaves, extra, count, dirs, root, head, commit_pin, raw_pin, result in material_cases:
            with self.subTest(material_leaves=leaves):
                files = {
                    **self.files,
                    **{f"cap-leaf-{index:04d}.txt": b"synthetic material leaf\n" for index in range(extra)},
                }
                self.assertEqual(len(files), leaves)
                actual_head, actual_root, commit, raw = git_fixture(files)
                self.assertEqual((actual_root, actual_head), (root, head))
                self.assertEqual(_native_cap_pin(commit), commit_pin)
                self.assertEqual(_native_cap_pin(raw), raw_pin)
                parsed = gate.parse_rows(raw)
                geometry = {"root": root, "rows": count, "directories": dirs}
                self.assertEqual(gate.verify_tree(parsed, root), geometry)
                self.assertEqual(sum(row["role"] == "blob" for row in parsed.values()), leaves)
                if result == "PASS":
                    expected = {
                        **baseline,
                        "source": head,
                        "tree": root,
                        "native_tree": geometry,
                        "commit": {"bytes": commit_pin[0], "sha256": commit_pin[1], "git_sha256": head},
                        "tree_rows_sha256": raw_pin[1],
                    }
                    self.assertEqual(self.observe(head=head, commit=commit, rows=raw), expected)
                    self.assertEqual(
                        (expected["selected_roles"], expected["selected_direct_units"], expected["unassessed_roles"]),
                        (12, 7, 325),
                    )
                else:
                    with self.assertRaisesRegex(gate.MaterialHold, "^" + result + "$"):
                        self.observe(head=head, commit=commit, rows=raw)
        first = self.rows.split(b"\x00", 1)[0] + b"\x00"
        for raw in (
            self.rows[:-1],
            self.rows + first,
            self.rows.replace(b"100644 blob", b"120000 blob", 1),
            self.rows.replace(b"100644 blob", b"100755 blob", 1),
        ):
            with self.subTest(raw_len=len(raw)), self.assertRaises(gate.MaterialHold):
                self.observe(rows=raw)

    def test_wrong_native_tree_leaf_and_missing_parent_refused(self):
        first = self.rows.split(b"\x00", 1)[0]
        changed = first[:12] + b"0" * 64 + first[76:]
        with self.assertRaises(gate.MaterialHold):
            self.observe(rows=self.rows.replace(first, changed, 1))
        rows = [r for r in self.rows[:-1].split(b"\x00") if not r.endswith(b"\tresearch")]
        with self.assertRaises(gate.MaterialHold):
            self.observe(rows=b"\x00".join(rows) + b"\x00")

    def test_unknown_or_missing_conventional_roles_refused(self):
        for files in (
            {**self.files, "research/new.cpp": b"// new\n"},
            {k: v for k, v in self.files.items() if k != next(iter(self.bodies))},
            {**self.files, "research/new.HLSLI": b"// new\n"},
        ):
            head, _, commit, rows = git_fixture(files)
            with self.assertRaises(gate.MaterialHold):
                self.observe(head=head, commit=commit, rows=rows)

    def test_material_body_roster_exact(self):
        with self.assertRaises(gate.MaterialHold):
            self.observe(bodies={**self.bodies, "README.md": b"other"})
        with self.assertRaises(gate.MaterialHold):
            self.observe(bodies={k: v for k, v in self.bodies.items() if k != next(iter(self.bodies))})
        with self.assertRaises(gate.MaterialHold):
            self.observe(bodies={**self.bodies, next(iter(self.bodies)): b""})

    def test_invalid_source_bytes_even_with_native_blob_refused(self):
        name = next(iter(self.bodies))
        for value in (b"source\x00", b"\xff", b""):
            bodies = {**self.bodies, name: value}
            head, _, commit, rows = git_fixture({**self.files, **bodies})
            with self.subTest(value=value), self.assertRaises(gate.MaterialHold):
                self.observe(head=head, commit=commit, rows=rows, bodies=bodies)

    def test_total_source_bytes_exact_boundary(self):
        # Invented ASCII-only bodies and independently rebuilt native trees.
        # Every role is still charged; only the aggregate cap is enlarged.
        self.assertEqual(gate.MAX_SOURCE_BYTES, 2 * 1024 * 1024)
        self.assertEqual(gate.MAX_SOURCE_TOTAL, 6 * 1024 * 1024)
        self.assertEqual(gate.MAX_ROWS, 768)
        self.assertEqual(gate.MAX_POLICY_BYTES, 64 * 1024)
        self.assertEqual(gate.MAX_MATERIAL_RECEIPT_BYTES, 256 * 1024)
        names = [row["path"] for row in self.policy["conventional"] if row["disposition"] == "UNASSESSED"][:3]
        self.assertEqual(len(names), 3)
        retained = sum(len(raw) for name, raw in self.bodies.items() if name not in names)
        tail = gate.MAX_SOURCE_TOTAL - 2 * gate.MAX_SOURCE_BYTES - retained
        self.assertTrue(0 < tail < gate.MAX_SOURCE_BYTES)
        bodies = {
            **self.bodies,
            names[0]: b"A" * gate.MAX_SOURCE_BYTES,
            names[1]: b"B" * gate.MAX_SOURCE_BYTES,
            names[2]: b"C" * tail,
        }
        self.assertEqual(sum(map(len, bodies.values())), gate.MAX_SOURCE_TOTAL)
        head, root, commit, rows = git_fixture({**self.files, **bodies})
        exact = self.observe(head=head, commit=commit, rows=rows, bodies=bodies)
        self.assertEqual(exact["source_bytes"], gate.MAX_SOURCE_TOTAL)
        self.assertEqual(len(gate.selected_material(exact, self.policy_raw, head, root)), 12)

        over = {**bodies, names[2]: bodies[names[2]] + b"D"}
        self.assertEqual(sum(map(len, over.values())), gate.MAX_SOURCE_TOTAL + 1)
        self.assertTrue(all(0 < len(raw) <= gate.MAX_SOURCE_BYTES for raw in over.values()))
        over_head, over_root, over_commit, over_rows = git_fixture({**self.files, **over})
        with self.assertRaisesRegex(gate.MaterialHold, "^source-byte-bound$"):
            self.observe(head=over_head, commit=over_commit, rows=over_rows, bodies=over)

        # The independent selected-receipt shape check must also refuse the
        # overfull invented source; its raw observation is never published.
        forged = copy.deepcopy(exact)
        forged.update(
            source=over_head,
            tree=over_root,
            native_tree=gate.verify_tree(gate.parse_rows(over_rows), over_root),
            commit=gate.identity("commit", over_commit),
            tree_rows_sha256=hashlib.sha256(over_rows).hexdigest(),
            source_bytes=gate.MAX_SOURCE_TOTAL + 1,
        )
        row = next(item for item in forged["source_roles"] if item["path"] == names[2])
        row.update(gate.identity("blob", over[names[2]]))
        with self.assertRaisesRegex(gate.MaterialHold, "^selected-source-row$"):
            gate.selected_material(forged, self.policy_raw, over_head, over_root)

    def test_fixed_profile_and_local_dependency_roles_refused(self):
        for modifier in (
            lambda p: p["basis"].append("-include"),
            lambda p: p.update(scope="x" * 513),
            lambda p: p["direct_roles"][0]["local_dependencies"].append("README.md"),
            lambda p: p["direct_roles"][0]["local_dependencies"].append(p["direct_roles"][0]["local_dependencies"][0]),
            lambda p: p["direct_roles"].pop(),
            lambda p: next(row for row in p["conventional"] if row["disposition"] == "SELECTED_DIRECT").update(
                disposition="UNASSESSED"
            ),
        ):
            policy = copy.deepcopy(self.policy)
            modifier(policy)
            with self.assertRaises(gate.MaterialHold):
                self.observe(policy=gate.canonical_json(policy))

    def test_policy_duplicate_and_nonfinite_refused(self):
        duplicate = self.policy_raw.replace(b"{\n", b'{\n  "schema": "duplicate",\n', 1)
        with self.assertRaises(gate.MaterialHold):
            self.observe(policy=duplicate)
        invalid = gate.canonical_json(self.policy).replace(
            b'"existing_cpu_run":51820030863', b'"existing_cpu_run":NaN', 1
        )
        with self.assertRaises(gate.MaterialHold):
            self.observe(policy=invalid)

    def test_path_and_tree_role_refusals(self):
        for value in (
            "../a.cpp",
            "a//b.cpp",
            "/a.cpp",
            "a/./b.cpp",
            "a\\b.cpp",
            "a/b.cpp\n",
            "a/b.cpp\x00",
            "a/é.cpp",
            "",
        ):
            with self.subTest(value=value), self.assertRaises(gate.MaterialHold):
                gate.path(value)

    def test_forged_selected_profile_or_disposition_refused(self):
        record = self.observe()
        for change in (
            lambda r: r["direct_profile"][0]["basis"].append("-include"),
            lambda r: next(row for row in r["source_roles"] if row["disposition"] == "SELECTED_DIRECT").update(
                disposition="UNASSESSED"
            ),
            lambda r: r["source_roles"][0].update(git_sha256="bad"),
            lambda r: r.update(selected_bytes=r["selected_bytes"] + 1),
        ):
            forged = copy.deepcopy(record)
            change(forged)
            with self.assertRaises(gate.MaterialHold):
                gate.selected_material(forged, self.policy_raw, self.head, self.root)

    def test_twenty_four_exact_new_conventional_roles_remain_unassessed(self):
        record = self.observe()
        want = {
            "include/flitz/commerce/store_product_operation_policy_r0.hpp": "CXX_HEADER",
            "tests/store_product_operation_policy_r0_tests.cpp": "CXX_TU",
            "include/flitz/commerce/store_entitlement_adapter_r0.hpp": "CXX_HEADER",
            "tests/store_entitlement_adapter_r0_tests.cpp": "CXX_TU",
            "research/tile_rank/authority/fixed7_bridge/fixed7_acl_shape.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_bytes_sha.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_contract_tests.cpp": "CXX_TU",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fake_ops.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_composition.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_shapes.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_graph.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_ops.hpp": "CXX_HEADER",
            "research/tile_rank/authority/fixed7_bridge/fixed7_shapes.hpp": "CXX_HEADER",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp": "CXX_TU",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp": "CXX_HEADER",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder_tests.cpp": "CXX_TU",
            "research/common_cpu_block/block_codec_v1_fast_nomatch.hpp": "CXX_HEADER",
            "research/common_cpu_block/block_codec_v1_fast_nomatch_tests.cpp": "CXX_TU",
            "research/common_cpu_block/owned_stable_radix_graph.hpp": "CXX_HEADER",
            "research/common_cpu_block/owned_stable_radix_graph_tests.cpp": "CXX_TU",
            "research/common_cpu_block/owned_stable_radix_predecessor.hpp": "CXX_HEADER",
            "research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp": "CXX_TU",
            "include/flitz/commerce/store_entitlement_gate.hpp": "CXX_HEADER",
            "include/flitz/commerce/store_feature_policy.hpp": "CXX_HEADER",
            "include/flitz/commerce/store_provider_owner_model.hpp": "CXX_HEADER",
            "include/flitz/research/aead_envelope_preflight.hpp": "CXX_HEADER",
            "research/adaptive_page/arena_ingest_contract_tests.hpp": "CXX_HEADER",
            "research/adaptive_page/arena_ingest_fixture.hpp": "CXX_HEADER",
            "research/adaptive_page/dedup/deduplicated_adaptive_arena.hpp": "CXX_HEADER",
            "research/adaptive_page/dedup/deduplicated_adaptive_arena_contract.cpp": "CXX_TU",
            "research/adaptive_page/ingest_cng_sha256.hpp": "CXX_HEADER",
            "research/adaptive_page/lane_lag_equivalence_provider_join_v1_tests.cpp": "CXX_TU",
            "research/adaptive_page/lane_lag_equivalence_v1.hpp": "CXX_HEADER",
            "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp": "CXX_TU",
            "research/adaptive_page/lane_lag_page.hpp": "CXX_HEADER",
            "research/adaptive_page/lane_lag_page_controls.hpp": "CXX_HEADER",
            "research/adaptive_page/lane_lag_page_samples.hpp": "CXX_HEADER",
            "research/adaptive_page/lane_lag_page_fixture.cpp": "CXX_TU",
            "research/adaptive_page/owned_adaptive_ingest.hpp": "CXX_HEADER",
            "research/adaptive_page/owned_adaptive_ingest_cng_contract.cpp": "CXX_TU",
            "research/adaptive_page/owned_adaptive_ingest_contract.cpp": "CXX_TU",
            "research/adaptive_page/gpu_compact_warp_dxc_cohort.cpp": "CXX_TU",
            "research/adaptive_page/gpu_compact_warp_ladder.cpp": "CXX_TU",
            "research/adaptive_page/gpu_compact_warp_ladder_canary.hlsl": "HLSL",
            "research/aead/cng_aes_gcm_known_answer.cpp": "CXX_TU",
            "research/common_cpu_block/owned_paid_record_lane_v1.cpp": "CXX_TU",
            "research/common_cpu_block/owned_paid_record_lane_v1.hpp": "CXX_HEADER",
            "research/common_cpu_block/test_owned_paid_record_lane_v1.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/adaptive_context_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/adaptive_context_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/adaptive_context_oracle_tests.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_probability_shader.hlsl": "HLSL",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape_tests.cpp": "CXX_TU",
            "research/decimal_lane/distance_class/distance_class_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_class/distance_class_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_class/distance_class_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/distance_class/distance_class_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_class/distance_class_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_class/distance_class_reference_tests.cpp": "CXX_TU",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_tests.cpp": "CXX_TU",
            "research/decimal_lane/tail_significance/tail_significance_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/tail_significance/tail_significance_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/tail_significance/tail_significance_tests.cpp": "CXX_TU",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/tail_significance/tail_significance_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/tail_significance/tail_significance_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/tagged_context/tagged_direct_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/tagged_context/tagged_direct_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/tagged_context/tagged_context_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/tagged_context/tagged_context_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/tagged_context/tagged_context_tests.cpp": "CXX_TU",
            "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_large_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_tests.cpp": "CXX_TU",
            "research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp": "CXX_HEADER",
            "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp": "CXX_TU",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank.hpp": "CXX_HEADER",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank_tests.cpp": "CXX_TU",
            "research/decimal_lane/causal_literal_rank/rpl_full_plan_compare_tests.cpp": "CXX_TU",
            "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/context_rank/context_rank_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/context_rank_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/lag_context/lag_context_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/lag_context/lag_context_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/lag_context/lag_context_tests.cpp": "CXX_TU",
            "research/decimal_lane/lag_context/lc_full_plan_compare_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp": "CXX_TU",
            "research/decimal_lane/lag_context/lc_full_plan_sink_contract_tests.cpp": "CXX_TU",
            "research/decimal_lane/origin_motif/origin_motif.hpp": "CXX_HEADER",
            "research/decimal_lane/origin_motif/origin_motif_tests.cpp": "CXX_TU",
            "research/decimal_lane/semantic_literal/semantic_literal_frame.hpp": "CXX_HEADER",
            "research/decimal_lane/semantic_literal/semantic_literal_frame_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/semantic_literal/semantic_literal_frame_tests.cpp": "CXX_TU",
            "research/decimal_lane/context_rank/context_rank_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/context_rank_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/context_rank/context_rank_tests.cpp": "CXX_TU",
            "research/decimal_lane/semantic_literal/semantic_literal_reference.hpp": "CXX_HEADER",
            "research/decimal_lane/semantic_literal/semantic_literal_oracle.hpp": "CXX_HEADER",
            "research/decimal_lane/semantic_literal/semantic_literal_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_dataset_file_bridge_linux.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_dataset_file_bridge_linux_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_oracle.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_buffer_workspace_ledger_prefix_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_buffer_workspace_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_workspace_app_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_workspace_app_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_workspace_app_win32.cpp": "CXX_TU",
            "research/private_app_cpu/volatile_sparse_volume_r0.hpp": "CXX_HEADER",
            "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp": "CXX_TU",
            "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp": "CXX_TU",
            "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp": "CXX_TU",
            "research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp": "CXX_HEADER",
            "research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp": "CXX_TU",
            "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp": "CXX_HEADER",
            "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_dataset_file_bridge.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_dataset_file_bridge_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_dataset_session.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_dataset_session_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_hybrid_block.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_hybrid_block_allocation_fault_fixture.cpp": "CXX_TU",
            "research/private_app_cpu/owned_hybrid_block_allocation_fault_hook.cpp": "CXX_TU",
            "research/private_app_cpu/owned_hybrid_block_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.cpp": "CXX_TU",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_v3/owned_v3_api.cpp": "CXX_TU",
            "research/private_app_cpu/owned_v3/owned_v3_api.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_v3/owned_v3_codec.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp": "CXX_TU",
            "research/private_app_cpu/owned_v3/owned_v3_record.hpp": "CXX_HEADER",
            "research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_gui_win32.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_harness.hpp": "CXX_HEADER",
            "research/private_app_cpu/ram_private_cpu_harness_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_v1.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_gui_model_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp": "CXX_HEADER",
            "research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/pressure_workspace_worker_v1_win32.hpp": "CXX_HEADER",
            "research/private_app_cpu/private_workspace_command_v1.cpp": "CXX_TU",
            "research/private_app_cpu/private_workspace_command_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/private_workspace_v1.cpp": "CXX_TU",
            "research/private_app_cpu/private_workspace_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/private_workspace_v1_cli.cpp": "CXX_TU",
            "research/private_app_cpu/private_workspace_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_main.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_view_model.hpp": "CXX_HEADER",
            "research/private_app_cpu/ram_private_cpu_view_model_tests.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp": "CXX_HEADER",
            "research/private_app_cpu/ram_private_cpu_worker_bridge_tests.cpp": "CXX_TU",
            "research/private_app_cpu/ram_private_cpu_worker_win32.hpp": "CXX_HEADER",
            "research/self_residency/a6_full_zero_producer.cpp": "CXX_TU",
            "research/self_residency/a6_private_producer_component_tests.cpp": "CXX_TU",
            "research/self_residency/a6_private_producer_reference.hpp": "CXX_HEADER",
            "research/self_residency/a6_wire_geometry.hpp": "CXX_HEADER",
            "research/self_residency/a6_wire_geometry_tests.cpp": "CXX_TU",
            "research/self_residency/adaptive_arena_self_residency.cpp": "CXX_TU",
            "research/tile_rank/authority/file_owner/file_owner.hpp": "CXX_HEADER",
            "research/tile_rank/authority/file_owner/file_owner_contract_tests.cpp": "CXX_TU",
            "research/tile_rank/authority/file_owner/fixture.hpp": "CXX_HEADER",
            "research/tile_rank/authority/native_queue_readback_lifecycle.hpp": "CXX_HEADER",
            "research/tile_rank/authority/native_queue_readback_lifecycle_tests.cpp": "CXX_TU",
            "research/tile_rank/authority/tile_native_authority.hpp": "CXX_HEADER",
            "research/tile_rank/authority/tile_native_authority_tests.cpp": "CXX_TU",
            "research/private_app_cpu/common_block_store/block_store_v1.cpp": "CXX_TU",
            "research/private_app_cpu/common_block_store/block_store_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/common_block_store/block_store_v1_test_probe.hpp": "CXX_HEADER",
            "research/private_app_cpu/common_block_store/block_store_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp": "CXX_TU",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.hpp": "CXX_HEADER",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_test_probe.hpp": "CXX_HEADER",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp": "CXX_TU",
            "research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp": "CXX_HEADER",
            "research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/pe_embedded_range_plan.hpp": "CXX_HEADER",
            "research/tile_rank/hardware_r7c/test_pe_embedded_range_plan.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl.hpp": "CXX_HEADER",
            "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl_tests.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/test_tile_r7c_compiled_declaration.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/tile_r7c_compiled_declaration.hpp": "CXX_HEADER",
            "research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp": "CXX_HEADER",
            "research/tile_rank/hardware_r7c/tile_r7c_fixture_tests.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp": "CXX_HEADER",
            "research/tile_rank/hardware_r7c/tile_r7c_native_input_tests.cpp": "CXX_TU",
            "research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp": "CXX_HEADER",
            "research/tile_rank/tile_dispatch_ledger.hpp": "CXX_HEADER",
            "research/tile_rank/tile_dxil_shape.hpp": "CXX_HEADER",
            "research/tile_rank/tile_native_validator.hpp": "CXX_HEADER",
            "research/tile_rank/tile_native_validator_compile_only.cpp": "CXX_TU",
            "research/tile_rank/tile_native_validator_link_only.cpp": "CXX_TU",
            "research/tile_rank/tile_postcompiler_receipt.hpp": "CXX_HEADER",
            "research/tile_rank/tile_postcompiler_receipt_tests.cpp": "CXX_TU",
            "research/tile_rank/tile_rank_shader.hlsl": "HLSL",
            "tests/aead_envelope_preflight_tests.cpp": "CXX_TU",
            "tests/store_entitlement_gate_tests.cpp": "CXX_TU",
            "tests/store_feature_policy_tests.cpp": "CXX_TU",
            "tests/store_provider_owner_model_tests.cpp": "CXX_TU",
        }
        observed = {row["path"]: row for row in record["source_roles"]}
        self.assertEqual(len(observed), 337)
        self.assertEqual(
            {kind: sum(row["kind"] == kind for row in observed.values()) for kind in ("CXX_TU", "CXX_HEADER", "HLSL")},
            {"CXX_TU": 155, "CXX_HEADER": 178, "HLSL": 4},
        )
        for before, after, kind in (
            (
                "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1.hpp",
                "research/private_app_cpu/foreign_gui_transport_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp",
                "research/private_app_cpu/foreign_gui_transport_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1.hpp",
                "research/private_app_cpu/foreign_gui_transport_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp",
                "research/private_app_cpu/foreign_gui_transport_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/adaptive_page/lane_lag_equivalence_provider_join_v1_tests.cpp",
                "research/adaptive_page/foreign_lane_lag_provider_join.hpp",
                "CXX_HEADER",
            ),
            (
                "research/adaptive_page/lane_lag_equivalence_v1.hpp",
                "research/adaptive_page/foreign_lane_lag_equivalence_0.cpp",
                "CXX_TU",
            ),
            (
                "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp",
                "research/adaptive_page/foreign_lane_lag_equivalence_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp",
                "research/private_app_cpu/foreign_pressure_gui_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp",
                "research/private_app_cpu/foreign_pressure_gui_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_model_v1.hpp",
                "research/private_app_cpu/foreign_pressure_gui_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp",
                "research/private_app_cpu/foreign_pressure_gui_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp",
                "research/private_app_cpu/foreign_worker_workspace_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp",
                "research/private_app_cpu/foreign_worker_workspace_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_worker_v1_win32.hpp",
                "research/private_app_cpu/foreign_worker_workspace_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_v1.cpp",
                "research/private_app_cpu/foreign_pressure_workspace_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/pressure_workspace_v1.hpp",
                "research/private_app_cpu/foreign_pressure_workspace_1.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/pressure_workspace_v1_tests.cpp",
                "research/private_app_cpu/foreign_pressure_workspace_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/private_workspace_command_v1.cpp",
                "research/private_app_cpu/foreign_pressure_workspace_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/private_workspace_command_v1.hpp",
                "research/private_app_cpu/foreign_pressure_workspace_4.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/private_workspace_v1.cpp",
                "research/private_app_cpu/foreign_workspace_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/private_workspace_v1.hpp",
                "research/private_app_cpu/foreign_workspace_1.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/private_workspace_v1_cli.cpp",
                "research/private_app_cpu/foreign_workspace_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/private_workspace_v1_tests.cpp",
                "research/private_app_cpu/foreign_workspace_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp",
                "research/private_app_cpu/common_block_store/foreign_batch_read_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp",
                "research/private_app_cpu/common_block_store/foreign_batch_read_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl.hpp",
                "research/tile_rank/hardware_r7c/foreign_wintrust_export_0.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl_tests.cpp",
                "research/tile_rank/hardware_r7c/foreign_wintrust_export_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp",
                "research/private_app_cpu/common_block_store/foreign_pressure_snapshot_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.hpp",
                "research/private_app_cpu/common_block_store/foreign_pressure_snapshot_1.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_test_probe.hpp",
                "research/private_app_cpu/common_block_store/foreign_pressure_snapshot_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp",
                "research/private_app_cpu/common_block_store/foreign_pressure_snapshot_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/owned_paid_record_lane_v1.cpp",
                "research/common_cpu_block/foreign_paid_record_lane_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/owned_paid_record_lane_v1.hpp",
                "research/common_cpu_block/foreign_paid_record_lane_1.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/test_owned_paid_record_lane_v1.cpp",
                "research/common_cpu_block/foreign_paid_record_lane_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/owned_stable_radix_graph.hpp",
                "research/common_cpu_block/foreign_radix_0.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/owned_stable_radix_graph_tests.cpp",
                "research/common_cpu_block/foreign_radix_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/owned_stable_radix_predecessor.hpp",
                "research/common_cpu_block/foreign_radix_2.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp",
                "research/common_cpu_block/foreign_radix_3.hpp",
                "CXX_HEADER",
            ),
            (
                "include/flitz/commerce/store_product_operation_policy_r0.hpp",
                "include/flitz/commerce/foreign_operation_policy_0.cpp",
                "CXX_TU",
            ),
            (
                "tests/store_product_operation_policy_r0_tests.cpp",
                "tests/foreign_operation_policy_1.hpp",
                "CXX_HEADER",
            ),
            (
                "include/flitz/commerce/store_entitlement_adapter_r0.hpp",
                "include/flitz/commerce/foreign_entitlement_adapter_0.cpp",
                "CXX_TU",
            ),
            (
                "tests/store_entitlement_adapter_r0_tests.cpp",
                "tests/foreign_entitlement_adapter_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_acl_shape.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_0.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_bytes_sha.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_1.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_contract_tests.cpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_fake_ops.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_3.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_composition.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_4.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_shapes.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_5.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_graph.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_6.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_ops.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_7.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/fixed7_bridge/fixed7_shapes.hpp",
                "research/tile_rank/authority/fixed7_bridge/foreign_fixed7_8.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp",
                "research/common_cpu_block/foreign_exact_rank_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp",
                "research/common_cpu_block/foreign_exact_rank_1.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp",
                "research/common_cpu_block/foreign_exact_rank_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_exact_rank_3.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder_tests.cpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_exact_rank_4.hpp",
                "CXX_HEADER",
            ),
            (
                "research/common_cpu_block/block_codec_v1_fast_nomatch.hpp",
                "research/common_cpu_block/foreign_fast_nomatch_0.cpp",
                "CXX_TU",
            ),
            (
                "research/common_cpu_block/block_codec_v1_fast_nomatch_tests.cpp",
                "research/common_cpu_block/foreign_fast_nomatch_1.hpp",
                "CXX_HEADER",
            ),
            (
                "include/flitz/commerce/store_feature_policy.hpp",
                "include/flitz/commerce/foreign_store_feature_0.cpp",
                "CXX_TU",
            ),
            ("tests/store_feature_policy_tests.cpp", "tests/foreign_store_feature_1.hpp", "CXX_HEADER"),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp",
                "research/decimal_lane/adaptive_context/foreign_role_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_frame_oracle.hpp",
                "research/decimal_lane/adaptive_context/foreign_role_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_frame_tests.cpp",
                "research/decimal_lane/adaptive_context/foreign_role_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp",
                "research/decimal_lane/adaptive_context/foreign_role_3.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_oracle_tests.cpp",
                "research/decimal_lane/adaptive_context/foreign_role_4.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp",
                "research/decimal_lane/adaptive_context/foreign_role_5.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp",
                "research/decimal_lane/adaptive_context/foreign_role_6.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/adaptive_context/gpu_shape/adaptive_probability_shader.hlsl",
                "research/decimal_lane/adaptive_context/gpu_shape/foreign_shader_bplus3_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp",
                "research/decimal_lane/adaptive_context/gpu_shape/foreign_shader_bplus3_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp",
                "research/decimal_lane/adaptive_context/gpu_shape/foreign_shader_bplus3_2.hlsl",
                "HLSL",
            ),
            (
                "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape.hpp",
                "research/decimal_lane/adaptive_context/gpu_shape/foreign_bplus8_role_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape_tests.cpp",
                "research/decimal_lane/adaptive_context/gpu_shape/foreign_bplus8_role_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_frame.hpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_2.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_frame_oracle.hpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_3.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_frame_tests.cpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_4.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_oracle.hpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_5.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_reference.hpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_6.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_class/distance_class_reference_tests.cpp",
                "research/decimal_lane/distance_class/foreign_bplus8_role_7.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe.hpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_bplus3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_oracle.hpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_bplus3_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_tests.cpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_bplus3_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_reference.hpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_bplus3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_oracle.hpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_bplus3_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_tests.cpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_bplus3_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame.hpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_frame_bplus3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_frame_bplus3_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp",
                "research/decimal_lane/distance_tail_stripe/foreign_tail_stripe_frame_bplus3_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_frame.hpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_frame_bplus3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_frame_oracle.hpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_frame_bplus3_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp",
                "research/decimal_lane/tail_significance/foreign_tail_significance_frame_bplus3_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_direct_frame.hpp",
                "research/decimal_lane/tagged_context/foreign_tagged_direct_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp",
                "research/decimal_lane/tagged_context/foreign_tagged_direct_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_direct_frame_tests.cpp",
                "research/decimal_lane/tagged_context/foreign_tagged_direct_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_context_oracle.hpp",
                "research/decimal_lane/tagged_context/foreign_tagged_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_context_reference.hpp",
                "research/decimal_lane/tagged_context/foreign_tagged_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/tagged_context/tagged_context_tests.cpp",
                "research/decimal_lane/tagged_context/foreign_tagged_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp",
                "research/decimal_lane/adaptive_context/foreign_v3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan.hpp",
                "research/decimal_lane/adaptive_surrogate_plan/foreign_surrogate_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_large_oracle.hpp",
                "research/decimal_lane/adaptive_surrogate_plan/foreign_surrogate_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_oracle.hpp",
                "research/decimal_lane/adaptive_surrogate_plan/foreign_surrogate_2.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_tests.cpp",
                "research/decimal_lane/adaptive_surrogate_plan/foreign_surrogate_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp",
                "research/decimal_lane/byte_rank_permutation/foreign_rank_research_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp",
                "research/decimal_lane/byte_rank_permutation/foreign_rank_research_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp",
                "research/decimal_lane/byte_rank_permutation/foreign_rank_research_2.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp",
                "research/decimal_lane/byte_rank_permutation/foreign_rank_research_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/causal_literal_rank/causal_literal_rank.hpp",
                "research/decimal_lane/causal_literal_rank/foreign_rank_research_4.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/causal_literal_rank/causal_literal_rank_oracle.hpp",
                "research/decimal_lane/causal_literal_rank/foreign_rank_research_5.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/causal_literal_rank/causal_literal_rank_tests.cpp",
                "research/decimal_lane/causal_literal_rank/foreign_rank_research_6.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/causal_literal_rank/rpl_full_plan_compare_tests.cpp",
                "research/decimal_lane/causal_literal_rank/foreign_rank_research_7.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_entropy_proxy_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_oracle.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_entropy_proxy_1.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_tests.cpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_entropy_proxy_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_work_scale_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale_tests.cpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_work_scale_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp",
                "research/decimal_lane/context_rank/foreign_complete_jr_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp",
                "research/decimal_lane/context_rank/foreign_complete_jr_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp",
                "research/decimal_lane/context_rank/foreign_complete_jr_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_frame.hpp",
                "research/decimal_lane/context_rank/foreign_complete_crsl_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp",
                "research/decimal_lane/context_rank/foreign_complete_crsl_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_frame_tests.cpp",
                "research/decimal_lane/context_rank/foreign_complete_crsl_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/lag_context/lag_context_oracle.hpp",
                "research/decimal_lane/lag_context/foreign_lc_r7b_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/lag_context/lag_context_reference.hpp",
                "research/decimal_lane/lag_context/foreign_lc_r7b_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/lag_context/lag_context_tests.cpp",
                "research/decimal_lane/lag_context/foreign_lc_r7b_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp",
                "research/decimal_lane/lag_context/foreign_lc_r7b_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/lag_context/lc_full_plan_compare_reference.hpp",
                "research/decimal_lane/lag_context/foreign_a6_factor_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/lag_context/lc_full_plan_sink_contract_tests.cpp",
                "research/decimal_lane/lag_context/foreign_a6_factor_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/origin_motif/origin_motif.hpp",
                "research/decimal_lane/origin_motif/foreign_om_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/origin_motif/origin_motif_tests.cpp",
                "research/decimal_lane/origin_motif/foreign_om_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_frame.hpp",
                "research/decimal_lane/semantic_literal/foreign_complete_crsl_3.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_frame_oracle.hpp",
                "research/decimal_lane/semantic_literal/foreign_complete_crsl_4.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_frame_tests.cpp",
                "research/decimal_lane/semantic_literal/foreign_complete_crsl_5.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_reference.hpp",
                "research/decimal_lane/context_rank/foreign_context_rank_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_oracle.hpp",
                "research/decimal_lane/context_rank/foreign_context_rank_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/context_rank/context_rank_tests.cpp",
                "research/decimal_lane/context_rank/foreign_context_rank_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_reference.hpp",
                "research/decimal_lane/semantic_literal/foreign_semantic_literal_0.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_oracle.hpp",
                "research/decimal_lane/semantic_literal/foreign_semantic_literal_1.cpp",
                "CXX_TU",
            ),
            (
                "research/decimal_lane/semantic_literal/semantic_literal_tests.cpp",
                "research/decimal_lane/semantic_literal/foreign_semantic_literal_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_clean_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives_tests.cpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_clean_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_buffer_workspace_ledger_prefix_tests.cpp",
                "research/private_app_cpu/foreign_owned_buffer_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_buffer_workspace_v1.hpp",
                "research/private_app_cpu/foreign_owned_buffer_1.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp",
                "research/private_app_cpu/foreign_owned_buffer_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_workspace_app_v1.hpp",
                "research/private_app_cpu/foreign_owned_workspace_app_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_workspace_app_v1_tests.cpp",
                "research/private_app_cpu/foreign_owned_workspace_app_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_workspace_app_win32.cpp",
                "research/private_app_cpu/foreign_owned_workspace_app_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/volatile_sparse_volume_r0.hpp",
                "research/private_app_cpu/foreign_sparse_volume_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp",
                "research/private_app_cpu/foreign_sparse_volume_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp",
                "research/private_app_cpu/foreign_real_mixed128.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
                "research/private_app_cpu/foreign_real_mixed1024.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp",
                "research/private_app_cpu/foreign_real_mixed_sparse_workload_common_r0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp",
                "research/private_app_cpu/foreign_sparse_direct_read_controls.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp",
                "research/private_app_cpu/foreign_sparse_direct_volume.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp",
                "research/private_app_cpu/foreign_sparse_counted_helper_r0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_clean_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp",
                "research/private_app_cpu/owned_clean_phrase/foreign_clean_3.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_dataset_file_bridge_linux.hpp",
                "research/private_app_cpu/foreign_owned_linux_bridge_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_dataset_file_bridge_linux_tests.cpp",
                "research/private_app_cpu/foreign_owned_linux_bridge_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_dataset_file_bridge.hpp",
                "research/private_app_cpu/foreign_owned_file_bridge_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_dataset_file_bridge_tests.cpp",
                "research/private_app_cpu/foreign_owned_file_bridge_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_dataset_session.hpp",
                "research/private_app_cpu/foreign_owned_dataset_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_dataset_session_tests.cpp",
                "research/private_app_cpu/foreign_owned_dataset_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_hybrid_block.hpp",
                "research/private_app_cpu/foreign_owned_hybrid_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_hybrid_block_allocation_fault_fixture.cpp",
                "research/private_app_cpu/foreign_owned_hybrid_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_hybrid_block_allocation_fault_hook.cpp",
                "research/private_app_cpu/foreign_owned_hybrid_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_hybrid_block_tests.cpp",
                "research/private_app_cpu/foreign_owned_hybrid_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp",
                "research/private_app_cpu/owned_hybrid_facade/foreign_static_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.cpp",
                "research/private_app_cpu/owned_hybrid_facade/foreign_static_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.hpp",
                "research/private_app_cpu/owned_hybrid_facade/foreign_static_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api_tests.cpp",
                "research/private_app_cpu/owned_hybrid_facade/foreign_static_3.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp",
                "research/private_app_cpu/owned_v2_geometry/foreign_v3_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_api.cpp",
                "research/private_app_cpu/owned_v3/foreign_v3_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_api.hpp",
                "research/private_app_cpu/owned_v3/foreign_v3_2.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_codec.hpp",
                "research/private_app_cpu/owned_v3/foreign_v3_3.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp",
                "research/private_app_cpu/owned_v3/foreign_v3_4.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_record.hpp",
                "research/private_app_cpu/owned_v3/foreign_v3_5.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp",
                "research/private_app_cpu/owned_v3/foreign_v3_6.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_gui_win32.cpp",
                "research/private_app_cpu/foreign_gui_win32.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_harness.hpp",
                "research/private_app_cpu/foreign_harness.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_harness_tests.cpp",
                "research/private_app_cpu/foreign_harness_tests.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_main.cpp",
                "research/private_app_cpu/foreign_main.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_view_model.hpp",
                "research/private_app_cpu/foreign_view_model.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_view_model_tests.cpp",
                "research/private_app_cpu/foreign_view_model_tests.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
                "research/private_app_cpu/foreign_worker_0.cpp",
                "CXX_TU",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_worker_bridge_tests.cpp",
                "research/private_app_cpu/foreign_worker_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
                "research/private_app_cpu/foreign_worker_2.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/file_owner/file_owner.hpp",
                "research/tile_rank/authority/file_owner/foreign_file_owner_0.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/file_owner/file_owner_contract_tests.cpp",
                "research/tile_rank/authority/file_owner/foreign_file_owner_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/authority/file_owner/fixture.hpp",
                "research/tile_rank/authority/file_owner/foreign_file_owner_2.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/native_queue_readback_lifecycle.hpp",
                "research/tile_rank/authority/foreign_lc_r7b_4.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/native_queue_readback_lifecycle_tests.cpp",
                "research/tile_rank/authority/foreign_lc_r7b_5.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/authority/tile_native_authority.hpp",
                "research/tile_rank/authority/foreign_authority.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/authority/tile_native_authority_tests.cpp",
                "research/tile_rank/authority/foreign_authority.hpp",
                "CXX_HEADER",
            ),
            ("research/tile_rank/tile_dxil_shape.hpp", "research/tile_rank/foreign_shape.hlsl", "HLSL"),
            ("research/tile_rank/tile_rank_shader.hlsl", "research/tile_rank/foreign_shader.hpp", "CXX_HEADER"),
            (
                "research/tile_rank/tile_native_validator.hpp",
                "research/tile_rank/foreign_native_validator_0.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/tile_native_validator_compile_only.cpp",
                "research/tile_rank/foreign_native_validator_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/tile_native_validator_link_only.cpp",
                "research/tile_rank/foreign_r7a_link_anchor.hpp",
                "CXX_HEADER",
            ),
            (
                "research/self_residency/a6_full_zero_producer.cpp",
                "research/self_residency/foreign_a6_zero.hpp",
                "CXX_HEADER",
            ),
            (
                "research/self_residency/a6_private_producer_component_tests.cpp",
                "research/self_residency/foreign_a6_component_0.hpp",
                "CXX_HEADER",
            ),
            (
                "research/self_residency/a6_private_producer_reference.hpp",
                "research/self_residency/foreign_a6_component_1.cpp",
                "CXX_TU",
            ),
            (
                "research/self_residency/a6_wire_geometry.hpp",
                "research/self_residency/foreign_a6a_role_0.cpp",
                "CXX_TU",
            ),
            (
                "research/self_residency/a6_wire_geometry_tests.cpp",
                "research/self_residency/foreign_a6a_role_1.hpp",
                "CXX_HEADER",
            ),
            ("research/tile_rank/tile_postcompiler_receipt.hpp", "research/tile_rank/foreign_receipt.cpp", "CXX_TU"),
            (
                "research/tile_rank/tile_postcompiler_receipt_tests.cpp",
                "research/tile_rank/foreign_receipt.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_0.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_fixture_tests.cpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_1.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_2.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_3.cpp",
                "CXX_TU",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_native_input_tests.cpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_4.hpp",
                "CXX_HEADER",
            ),
            (
                "research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp",
                "research/tile_rank/hardware_r7c/foreign_r7c_5.cpp",
                "CXX_TU",
            ),
        ):
            wrong_kind_count = copy.deepcopy(self.policy)
            row = next(row for row in wrong_kind_count["conventional"] if row["path"] == before)
            row["path"], row["kind"] = after, kind
            wrong_kind_count["conventional"].sort(key=lambda row: row["path"])
            with self.subTest(before=before), self.assertRaisesRegex(gate.MaterialHold, "enrolled-kind-census"):
                gate.enrollment(gate.canonical_json(wrong_kind_count))
        selected = gate.selected_material(record, self.policy_raw, self.head, self.root)
        for name, kind in want.items():
            row = observed[name]
            self.assertEqual((row["mode"], row["kind"], row["disposition"]), ("100644", kind, "UNASSESSED"))
            self.assertNotIn(name, selected)
        for name in (
            "research/private_app_cpu/common_block_store/batch_read_v1_test_probe.hpp",
            "research/private_app_cpu/common_block_store/batch_read_v1_tests.cpp",
            "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl.hpp",
            "research/tile_rank/hardware_r7c/wintrust_fixed3_export_decl_tests.cpp",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.cpp",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1.hpp",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_test_probe.hpp",
            "research/private_app_cpu/common_block_store/pressure_snapshot_access_v1_tests.cpp",
            "research/common_cpu_block/owned_paid_record_lane_v1.cpp",
            "research/common_cpu_block/owned_paid_record_lane_v1.hpp",
            "research/common_cpu_block/test_owned_paid_record_lane_v1.cpp",
            "research/common_cpu_block/owned_stable_radix_graph.hpp",
            "research/common_cpu_block/owned_stable_radix_graph_tests.cpp",
            "research/common_cpu_block/owned_stable_radix_predecessor.hpp",
            "research/common_cpu_block/owned_stable_radix_predecessor_tests.cpp",
            "include/flitz/commerce/store_product_operation_policy_r0.hpp",
            "tests/store_product_operation_policy_r0_tests.cpp",
            "include/flitz/commerce/store_entitlement_adapter_r0.hpp",
            "tests/store_entitlement_adapter_r0_tests.cpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_acl_shape.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_bytes_sha.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_contract_tests.cpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fake_ops.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_composition.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_fixture_shapes.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_graph.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_ops.hpp",
            "research/tile_rank/authority/fixed7_bridge/fixed7_shapes.hpp",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate.cpp",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate.hpp",
            "research/common_cpu_block/block_codec_v1_exact_rank_candidate_tests.cpp",
            "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_exact_rank_ladder_tests.cpp",
            "research/common_cpu_block/block_codec_v1_fast_nomatch.hpp",
            "research/common_cpu_block/block_codec_v1_fast_nomatch_tests.cpp",
            "include/flitz/commerce/store_feature_policy.hpp",
            "tests/store_feature_policy_tests.cpp",
            "research/aead/cng_aes_gcm_known_answer.cpp",
            "include/flitz/research/aead_envelope_preflight.hpp",
            "tests/aead_envelope_preflight_tests.cpp",
            "research/adaptive_page/dedup/deduplicated_adaptive_arena.hpp",
            "research/adaptive_page/dedup/deduplicated_adaptive_arena_contract.cpp",
            "research/adaptive_page/lane_lag_equivalence_provider_join_v1_tests.cpp",
            "research/adaptive_page/lane_lag_equivalence_v1.hpp",
            "research/adaptive_page/lane_lag_equivalence_v1_tests.cpp",
            "research/adaptive_page/lane_lag_page.hpp",
            "research/adaptive_page/lane_lag_page_controls.hpp",
            "research/adaptive_page/lane_lag_page_samples.hpp",
            "research/adaptive_page/lane_lag_page_fixture.cpp",
            "research/decimal_lane/adaptive_context/adaptive_context_frame.hpp",
            "research/decimal_lane/adaptive_context/adaptive_context_frame_oracle.hpp",
            "research/decimal_lane/adaptive_context/adaptive_context_frame_tests.cpp",
            "research/decimal_lane/adaptive_context/adaptive_context_oracle.hpp",
            "research/decimal_lane/adaptive_context/adaptive_context_oracle_tests.cpp",
            "research/decimal_lane/adaptive_context/adaptive_context_reference.hpp",
            "research/decimal_lane/adaptive_context/adaptive_context_reference_tests.cpp",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_probability_shader.hlsl",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger.hpp",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_shader_dispatch_ledger_tests.cpp",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape.hpp",
            "research/decimal_lane/adaptive_context/gpu_shape/adaptive_predictor_gpu_shape_tests.cpp",
            "research/decimal_lane/distance_class/distance_class_frame.hpp",
            "research/decimal_lane/distance_class/distance_class_frame_oracle.hpp",
            "research/decimal_lane/distance_class/distance_class_frame_tests.cpp",
            "research/decimal_lane/distance_class/distance_class_oracle.hpp",
            "research/decimal_lane/distance_class/distance_class_reference.hpp",
            "research/decimal_lane/distance_class/distance_class_reference_tests.cpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe.hpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_oracle.hpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_tests.cpp",
            "research/decimal_lane/tail_significance/tail_significance_reference.hpp",
            "research/decimal_lane/tail_significance/tail_significance_oracle.hpp",
            "research/decimal_lane/tail_significance/tail_significance_tests.cpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame.hpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_oracle.hpp",
            "research/decimal_lane/distance_tail_stripe/distance_tail_stripe_frame_tests.cpp",
            "research/decimal_lane/tail_significance/tail_significance_frame.hpp",
            "research/decimal_lane/tail_significance/tail_significance_frame_oracle.hpp",
            "research/decimal_lane/tail_significance/tail_significance_frame_tests.cpp",
            "research/decimal_lane/tagged_context/tagged_direct_frame.hpp",
            "research/decimal_lane/tagged_context/tagged_direct_frame_oracle.hpp",
            "research/decimal_lane/tagged_context/tagged_direct_frame_tests.cpp",
            "research/decimal_lane/tagged_context/tagged_context_oracle.hpp",
            "research/decimal_lane/tagged_context/tagged_context_reference.hpp",
            "research/decimal_lane/tagged_context/tagged_context_tests.cpp",
            "research/decimal_lane/adaptive_context/phrase_dependency_profile.hpp",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan.hpp",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_large_oracle.hpp",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_oracle.hpp",
            "research/decimal_lane/adaptive_surrogate_plan/adaptive_surrogate_plan_tests.cpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_frame.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_oracle.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_permutation.hpp",
            "research/decimal_lane/byte_rank_permutation/byte_rank_tests.cpp",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank.hpp",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank_oracle.hpp",
            "research/decimal_lane/causal_literal_rank/causal_literal_rank_tests.cpp",
            "research/decimal_lane/causal_literal_rank/rpl_full_plan_compare_tests.cpp",
            "research/decimal_lane/context_rank/cr_joint_residual_frame.hpp",
            "research/decimal_lane/context_rank/cr_joint_residual_frame_oracle.hpp",
            "research/decimal_lane/context_rank/cr_joint_residual_frame_tests.cpp",
            "research/decimal_lane/context_rank/context_rank_frame.hpp",
            "research/decimal_lane/context_rank/context_rank_frame_oracle.hpp",
            "research/decimal_lane/context_rank/context_rank_frame_tests.cpp",
            "research/decimal_lane/lag_context/lag_context_oracle.hpp",
            "research/decimal_lane/lag_context/lag_context_reference.hpp",
            "research/decimal_lane/lag_context/lag_context_tests.cpp",
            "research/decimal_lane/lag_context/lc_full_plan_compare_reference.hpp",
            "research/decimal_lane/lag_context/lc_full_plan_compare_tests.cpp",
            "research/decimal_lane/lag_context/lc_full_plan_sink_contract_tests.cpp",
            "research/decimal_lane/origin_motif/origin_motif.hpp",
            "research/decimal_lane/origin_motif/origin_motif_tests.cpp",
            "research/decimal_lane/semantic_literal/semantic_literal_frame.hpp",
            "research/decimal_lane/semantic_literal/semantic_literal_frame_oracle.hpp",
            "research/decimal_lane/semantic_literal/semantic_literal_frame_tests.cpp",
            "research/decimal_lane/context_rank/context_rank_reference.hpp",
            "research/decimal_lane/context_rank/context_rank_oracle.hpp",
            "research/decimal_lane/context_rank/context_rank_tests.cpp",
            "research/decimal_lane/semantic_literal/semantic_literal_reference.hpp",
            "research/decimal_lane/semantic_literal/semantic_literal_oracle.hpp",
            "research/decimal_lane/semantic_literal/semantic_literal_tests.cpp",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_oracle.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_plan_tests.cpp",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_entropy_proxy_work_scale_tests.cpp",
            "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_phrase_primitives_tests.cpp",
            "research/private_app_cpu/owned_buffer_workspace_ledger_prefix_tests.cpp",
            "research/private_app_cpu/owned_buffer_workspace_v1.hpp",
            "research/private_app_cpu/owned_buffer_workspace_v1_tests.cpp",
            "research/private_app_cpu/owned_workspace_app_v1.hpp",
            "research/private_app_cpu/owned_workspace_app_v1_tests.cpp",
            "research/private_app_cpu/owned_workspace_app_win32.cpp",
            "research/private_app_cpu/volatile_sparse_volume_r0.hpp",
            "research/private_app_cpu/volatile_sparse_volume_r0_tests.cpp",
            "research/private_app_cpu/real_mixed128_sparse_workload_reconstitution_r1_test.cpp",
            "research/private_app_cpu/real_mixed1024_sparse_workload_r0_test.cpp",
            "research/private_app_cpu/real_mixed_sparse_workload_common_r0.hpp",
            "research/private_app_cpu/sparse_direct_read_r0_typed_controls.cpp",
            "research/private_app_cpu/volatile_sparse_volume_direct_read_r0.hpp",
            "research/private_app_cpu/volatile_sparse_volume_common_helpers_r0.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_v2_sha256.hpp",
            "research/private_app_cpu/owned_clean_phrase/owned_wire_primitives.hpp",
            "research/private_app_cpu/owned_dataset_file_bridge_linux.hpp",
            "research/private_app_cpu/owned_dataset_file_bridge_linux_tests.cpp",
            "research/private_app_cpu/owned_dataset_file_bridge.hpp",
            "research/private_app_cpu/owned_dataset_file_bridge_tests.cpp",
            "research/private_app_cpu/owned_dataset_session.hpp",
            "research/private_app_cpu/owned_dataset_session_tests.cpp",
            "research/private_app_cpu/owned_hybrid_block.hpp",
            "research/private_app_cpu/owned_hybrid_block_allocation_fault_fixture.cpp",
            "research/private_app_cpu/owned_hybrid_block_allocation_fault_hook.cpp",
            "research/private_app_cpu/owned_hybrid_block_tests.cpp",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_facade_gate.hpp",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.cpp",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api.hpp",
            "research/private_app_cpu/owned_hybrid_facade/owned_hybrid_static_api_tests.cpp",
            "research/private_app_cpu/owned_v2_geometry/owned_v2_record.hpp",
            "research/private_app_cpu/owned_v3/owned_v3_api.cpp",
            "research/private_app_cpu/owned_v3/owned_v3_api.hpp",
            "research/private_app_cpu/owned_v3/owned_v3_codec.hpp",
            "research/private_app_cpu/owned_v3/owned_v3_owner_tests.cpp",
            "research/private_app_cpu/owned_v3/owned_v3_record.hpp",
            "research/private_app_cpu/owned_v3/owned_v3_record_tests.cpp",
            "research/private_app_cpu/ram_private_cpu_gui_win32.cpp",
            "research/private_app_cpu/ram_private_cpu_harness.hpp",
            "research/private_app_cpu/ram_private_cpu_harness_tests.cpp",
            "research/private_app_cpu/pressure_workspace_v1.cpp",
            "research/private_app_cpu/pressure_workspace_v1.hpp",
            "research/private_app_cpu/pressure_workspace_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1.hpp",
            "research/private_app_cpu/pressure_workspace_gui_fake_transport_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_gui_mailbox_v1.hpp",
            "research/private_app_cpu/pressure_workspace_gui_mailbox_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_gui_model_v1.hpp",
            "research/private_app_cpu/pressure_workspace_gui_model_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1.hpp",
            "research/private_app_cpu/pressure_workspace_gui_native_transport_policy_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_worker_v1_detail.hpp",
            "research/private_app_cpu/pressure_workspace_worker_v1_tests.cpp",
            "research/private_app_cpu/pressure_workspace_worker_v1_win32.hpp",
            "research/private_app_cpu/private_workspace_command_v1.cpp",
            "research/private_app_cpu/private_workspace_command_v1.hpp",
            "research/private_app_cpu/private_workspace_v1.cpp",
            "research/private_app_cpu/private_workspace_v1.hpp",
            "research/private_app_cpu/private_workspace_v1_cli.cpp",
            "research/private_app_cpu/private_workspace_v1_tests.cpp",
            "research/private_app_cpu/ram_private_cpu_main.cpp",
            "research/private_app_cpu/ram_private_cpu_view_model.hpp",
            "research/private_app_cpu/ram_private_cpu_view_model_tests.cpp",
            "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
            "research/private_app_cpu/ram_private_cpu_worker_bridge_tests.cpp",
            "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
            "research/tile_rank/authority/file_owner/file_owner.hpp",
            "research/tile_rank/authority/file_owner/file_owner_contract_tests.cpp",
            "research/tile_rank/authority/file_owner/fixture.hpp",
            "research/tile_rank/authority/native_queue_readback_lifecycle.hpp",
            "research/tile_rank/authority/native_queue_readback_lifecycle_tests.cpp",
            "research/tile_rank/authority/tile_native_authority.hpp",
            "research/tile_rank/authority/tile_native_authority_tests.cpp",
            "research/tile_rank/hardware_r7c/tile_r7c_fixture.hpp",
            "research/tile_rank/hardware_r7c/tile_r7c_fixture_tests.cpp",
            "research/tile_rank/hardware_r7c/tile_r7c_native_host.cpp",
            "research/tile_rank/hardware_r7c/tile_r7c_native_input.hpp",
            "research/tile_rank/hardware_r7c/tile_r7c_native_input_tests.cpp",
            "research/tile_rank/hardware_r7c/tile_r7c_native_owners.hpp",
            "research/tile_rank/tile_dispatch_ledger.hpp",
            "research/tile_rank/tile_dxil_shape.hpp",
            "research/tile_rank/tile_native_validator.hpp",
            "research/tile_rank/tile_native_validator_compile_only.cpp",
            "research/tile_rank/tile_native_validator_link_only.cpp",
            "research/self_residency/a6_full_zero_producer.cpp",
            "research/self_residency/a6_private_producer_component_tests.cpp",
            "research/self_residency/a6_private_producer_reference.hpp",
            "research/self_residency/a6_wire_geometry.hpp",
            "research/self_residency/a6_wire_geometry_tests.cpp",
            "research/tile_rank/tile_postcompiler_receipt.hpp",
            "research/tile_rank/tile_postcompiler_receipt_tests.cpp",
            "research/tile_rank/tile_rank_shader.hlsl",
        ):
            missing = copy.deepcopy(self.policy)
            missing["conventional"] = [row for row in missing["conventional"] if row["path"] != name]
            with self.assertRaises(gate.MaterialHold):
                gate.enrollment(gate.canonical_json(missing))
        old = copy.deepcopy(self.policy)
        old["schema"] = "FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R1"
        old["conventional"] = [row for row in old["conventional"] if row["path"] not in want]
        with self.assertRaises(gate.MaterialHold):
            gate.enrollment(gate.canonical_json(old))

    def test_never_claim_unselected_roles_verified_analysis(self):
        record = self.observe()
        unassessed = [row for row in record["source_roles"] if row["disposition"] == "UNASSESSED"]
        self.assertEqual(len(unassessed), 325)
        self.assertTrue(any(row["kind"] == "HLSL" for row in unassessed))
        self.assertTrue(any("warp" in row["path"] for row in unassessed))
        self.assertTrue(all(row["sha256"] and row["git_sha256"] for row in unassessed))
        self.assertEqual(record["compiler"], "NO")
        self.assertEqual(record["analysis"], "NO")

    def test_current_workflow_guard_pairs_exact(self):
        # The test file itself is one of the nine paired source roles. Measure
        # its current bytes dynamically, never embed a recursive self-hash.
        root = Path(__file__).absolute().parents[2]
        raw = _bounded_guard_role(root / _GUARD_WORKFLOW, _GUARD_WORKFLOW_CAP)
        pins = {}
        for role in _GUARD_ROLE_ORDER:
            source = _bounded_guard_role(root / role, _GUARD_ROLE_CAP)
            pins[role] = (len(source), hashlib.sha256(source).hexdigest())
        self.assertTrue(_guard_pairs_exact(raw, pins))

    def test_workflow_guard_pair_literal_refusals(self):
        # Frozen independent invented nine-role corpus and four exact groups.
        pins = {}
        for i, role in enumerate(_GUARD_ROLE_ORDER):
            invented = f"invented-role-{i:02d}\n".encode("ascii")
            pins[role] = (len(invented), hashlib.sha256(invented).hexdigest())
        roles = _GUARD_ROLE_ORDER * _GUARD_GROUPS
        pairs = tuple(_guard_pair_lines(role, *pins[role]) for role in roles)

        def join_pairs(items):
            return b"\n".join(line for pair in items for line in pair) + b"\n"

        positive = join_pairs(pairs)
        self.assertEqual(len(positive), 9772)
        self.assertEqual(
            hashlib.sha256(positive).hexdigest(),
            "5c0f0318b8804b81e3fa13ea315ed1b0fff85ca437eb32770171621a5f4d171f",
        )
        self.assertTrue(_guard_pairs_exact(positive, pins))
        size_line, hash_line = pairs[0]
        first_digest = pins[roles[0]][1].encode("ascii")
        second_digest = pins[roles[1]][1].encode("ascii")

        def first_pair(size: bytes = size_line, digest: bytes = hash_line) -> bytes:
            return join_pairs(((size, digest),) + pairs[1:])

        def with_size(extent: bytes) -> bytes:
            return first_pair(size_line.replace(b" == 17 ]]", b" == " + extent + b" ]]", 1))

        def with_digest(digest: bytes) -> bytes:
            return first_pair(digest=hash_line.replace(first_digest, digest, 1))

        wrong_pins = dict(pins)
        del wrong_pins[roles[0]]
        controls = (
            ("size_minus", with_size(b"16"), pins),
            ("size_plus", with_size(b"18"), pins),
            ("leading_zero", with_size(b"017"), pins),
            ("zero_size", with_size(b"0"), pins),
            ("oversize", with_size(b"1048577"), pins),
            ("stale_sha", with_digest(second_digest), pins),
            ("uppercase_sha", with_digest(first_digest.upper()), pins),
            ("short_sha", with_digest(first_digest[:-1]), pins),
            ("nonhex_sha", with_digest(b"z" + first_digest[1:]), pins),
            (
                "path_disagree",
                first_pair(digest=hash_line.replace(roles[0].encode("ascii"), roles[1].encode("ascii"), 1)),
                pins,
            ),
            ("missing_pair", join_pairs(pairs[1:]), pins),
            ("extra_pair", join_pairs(pairs + pairs[:1]), pins),
            ("orphan_hash", join_pairs(((hash_line,),) + pairs[1:]), pins),
            ("orphan_size", join_pairs(((size_line,),) + pairs[1:]), pins),
            ("reorder_first_two", join_pairs((pairs[1], pairs[0]) + pairs[2:]), pins),
            ("duplicate_role", join_pairs((pairs[1],) + pairs[1:]), pins),
            (
                "bad_adjacency",
                join_pairs(((size_line, b"", hash_line),) + pairs[1:]),
                pins,
            ),
            ("bad_indent", first_pair(size=size_line[1:]), pins),
            ("bad_trailing_command", first_pair(size=size_line + b" ; true"), pins),
            ("CR", first_pair(size=size_line + b"\r"), pins),
            ("NUL", first_pair(size=size_line + b"\x00"), pins),
            ("invalid_utf8", positive + b"\xff\n", pins),
            (
                "workflow_oversize",
                positive + b"#" * (_GUARD_WORKFLOW_CAP - len(positive)) + b"\n",
                pins,
            ),
            ("wrong_expected_map", positive, wrong_pins),
        )
        self.assertEqual(len(controls), 24)
        self.assertEqual(len(controls[22][1]), _GUARD_WORKFLOW_CAP + 1)
        for label, raw, expected in controls:
            with self.subTest(control=label):
                self.assertFalse(_guard_pairs_exact(raw, expected))


def git_fixture_sha1(files):
    """Independent finite native tree serializer for these tiny authored controls."""
    members = defaultdict(list)
    directories = {""}
    rows = {}
    for name, content in files.items():
        parent, _, leaf = name.rpartition("/")
        oid = hashlib.sha1(b"blob " + str(len(content)).encode() + b"\x00" + content, usedforsecurity=False).hexdigest()
        rows[name] = ("100644", "blob", oid)
        members[parent].append((leaf, "100644", oid))
        while parent:
            directories.add(parent)
            parent = parent.rpartition("/")[0]
    for directory in sorted(directories, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        body = b"".join(
            (mode + " " + leaf).encode() + b"\x00" + bytes.fromhex(oid)
            for leaf, mode, oid in sorted(
                members[directory], key=lambda r: (r[0] + ("/" if r[1] == "40000" else "")).encode()
            )
        )
        oid = hashlib.sha1(b"tree " + str(len(body)).encode() + b"\x00" + body, usedforsecurity=False).hexdigest()
        if directory:
            rows[directory] = ("040000", "tree", oid)
            parent, _, leaf = directory.rpartition("/")
            members[parent].append((leaf, "40000", oid))
        else:
            root = oid
    raw = b"".join(
        (mode + " " + role + " " + oid + "\t" + name).encode() + b"\x00"
        for name, (mode, role, oid) in sorted(rows.items())
    )
    commit = (
        "tree " + root + "\nauthor Synthetic <synthetic@example.invalid> 0 +0000\n"
        "committer Synthetic <synthetic@example.invalid> 0 +0000\n\npure fixture\n"
    ).encode()
    head = hashlib.sha1(b"commit " + str(len(commit)).encode() + b"\x00" + commit, usedforsecurity=False).hexdigest()
    return head, root, commit, raw


class NativeSha1MaterialTests(unittest.TestCase):
    def setUp(self):
        self.policy_raw = Path(__file__).with_name("clang_ram_direct_enrollment.json").read_bytes()
        policy = gate.enrollment(self.policy_raw)
        self.bodies = {
            row["path"]: ("// invented SHA1 " + row["path"] + "\n").encode() for row in policy["conventional"]
        }
        self.files = {**self.bodies, "README.md": b"synthetic\n"}
        self.head, self.root, self.commit, self.rows = git_fixture_sha1(self.files)

    def test_explicit_sha1_native_tree_and_raw_sha256_separate(self):
        m = gate.observe_material(self.policy_raw, self.head, self.commit, self.rows, self.bodies, object_format="sha1")
        self.assertEqual(
            (m["schema"], m["source"], m["tree"], m["git_object_format"]),
            (gate.MANIFEST_SHA1, self.head, self.root, "sha1"),
        )
        self.assertEqual(
            m["commit"],
            {"bytes": len(self.commit), "sha256": hashlib.sha256(self.commit).hexdigest(), "git_sha1": self.head},
        )
        self.assertEqual(
            len(gate.selected_material(m, self.policy_raw, self.head, self.root, object_format="sha1")), 12
        )
        for row in m["source_roles"]:
            body = self.bodies[row["path"]]
            self.assertEqual(row["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(
                row["git_sha1"],
                hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body, usedforsecurity=False).hexdigest(),
            )
            self.assertNotIn("git_sha256", row)
        self.assertEqual(gate.enrollment(self.policy_raw)["git_object_format"], "sha256")

    def test_sha1_mixed_width_or_mislabeled_native_refuses(self):
        with self.assertRaises(gate.MaterialHold):
            gate.observe_material(self.policy_raw, self.head, self.commit, self.rows, self.bodies)
        with self.assertRaises(gate.MaterialHold):
            gate.parse_rows(self.rows, "sha256")
        with self.assertRaises(gate.MaterialHold):
            gate.native("blob", b"fixture", "sha512")
        m = gate.observe_material(self.policy_raw, self.head, self.commit, self.rows, self.bodies, object_format="sha1")
        self.assertRaises(gate.MaterialHold, gate.selected_material, m, self.policy_raw, self.head, self.root)
        m["source_roles"][0]["git_sha256"] = m["source_roles"][0].pop("git_sha1")
        with self.assertRaises(gate.MaterialHold):
            gate.selected_material(m, self.policy_raw, self.head, self.root, object_format="sha1")

    def test_sha1_structural_metadata_caps(self):
        self.assertEqual(gate.metadata_caps("sha256"), (768, 832))
        self.assertEqual(gate.metadata_caps("sha1"), (832, 896))
        self.assertEqual(gate.MAX_ROWS, 768)
        self.assertEqual(gate.MAX_NATIVE_ROWS, 832)
        self.assertEqual(gate.MAX_TREE_BYTES, 512 * 1024)
        self.assertEqual(gate.MAX_PATH, 512)
        self.assertEqual(gate.MAX_MATERIAL_RECEIPT_BYTES, 256 * 1024)
        self.assertEqual(896 * (12 + 40 + 1 + 512 + 1), 507136)
        self.assertEqual(65536 + 832 * 192 + 7 * 128 + 4096, 230272)
        with self.assertRaisesRegex(gate.MaterialHold, "^native-object-format$"):
            gate.metadata_caps("sha512")

        # A real canonical SHA1 tree: 64 nested directories and 832 leaves,
        # every leaf at the unchanged maximum path length of 512 bytes.
        long_files = {}
        for group in range(16):
            parts = [f"d{group:02d}" + "a" * 117, "b" * 120, "c" * 120, "d" * 120]
            for member in range(52):
                name = "/".join(parts + [f"f{member:03d}" + "x" * 20 + ".txt"])
                long_files[name] = b"long native row\n"
        self.assertEqual(len(long_files), 832)
        _, root, _, raw = git_fixture_sha1(long_files)
        self.assertEqual(root, "5d270dd8da96ca1ef95a6e3c7ad88aaf2250fb3a")
        expected_pin = (
            493664,
            "1ca4f903fe6c8db24f435e4d72497fe1d5aeab196eba524225a8c07a4ca2c205",
            "60dfb3d47f9acbf4a7ea8819de130b5fe5e6e885",
            "3b3aa84fbd40331044bd5ecaa0b33880bf80d10999ed279783c3a9ec0616d20e",
        )
        self.assertEqual(_native_cap_pin(raw), expected_pin)
        self.assertEqual(raw.count(b"\x00"), 896)
        rows = gate.parse_rows(raw, "sha1")
        self.assertEqual(gate.verify_tree(rows, root, "sha1"), {"root": root, "rows": 896, "directories": 65})
        self.assertEqual(max(map(len, rows)), 512)
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-row-count$"):
            gate.parse_rows(raw, "sha256")

        _, over_root, _, over_raw = git_fixture_sha1({**long_files, "over.txt": b"one more\n"})
        self.assertEqual(over_raw.count(b"\x00"), 897)
        self.assertLess(len(over_raw), gate.MAX_TREE_BYTES)
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-row-count$"):
            gate.parse_rows(over_raw, "sha1")
        over_rows = {}
        for entry in over_raw[:-1].split(b"\x00"):
            fields, name = entry.decode("ascii").split("\t")
            mode, role, oid = fields.split(" ")
            over_rows[name] = {"mode": mode, "role": role, "oid": oid}
        self.assertEqual(len(over_rows), 897)
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-verify-shape$"):
            gate.verify_tree(over_rows, over_root, "sha1")
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-row-count$"):
            gate.parse_rows(b"\x00" * 897, "sha1")
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-row-shape$"):
            gate.parse_rows(b"\x00" * 896, "sha1")
        longest = next(name for name in sorted(long_files))
        malformed = raw.replace(longest.encode() + b"\x00", longest.encode() + b"x\x00", 1)
        self.assertEqual(len(malformed), len(raw) + 1)
        with self.assertRaisesRegex(gate.MaterialHold, "^path-extent$"):
            gate.parse_rows(malformed, "sha1")

        # The structural leaf ceiling is separate from the conventional
        # material roster (337). These additional TXT leaves are never bodies
        # selected for analysis and cannot admit a new conventional role.
        files = dict(self.files)
        files.update({f"padding{i:04d}.txt": b"invented non-source\n" for i in range(832 - len(files))})
        self.assertEqual(len(files), 832)
        head, root, commit, raw = git_fixture_sha1(files)
        self.assertEqual(raw.count(b"\x00"), 871)
        receipt = gate.observe_material(self.policy_raw, head, commit, raw, self.bodies, object_format="sha1")
        self.assertEqual(receipt["native_tree"], {"root": root, "rows": 871, "directories": 40})
        self.assertEqual(len(receipt["source_roles"]), 337)
        self.assertEqual(receipt["source_bytes"], sum(map(len, self.bodies.values())))
        self.assertEqual(len(gate.selected_material(receipt, self.policy_raw, head, root, object_format="sha1")), 12)
        head, _, commit, raw = git_fixture_sha1({**files, "over.txt": b"one more\n"})
        self.assertEqual(raw.count(b"\x00"), 872)
        with self.assertRaisesRegex(gate.MaterialHold, "^tree-leaf-count$"):
            gate.observe_material(self.policy_raw, head, commit, raw, self.bodies, object_format="sha1")
        files.pop("padding0000.txt")
        files["extra.cpp"] = b"// not enrolled\n"
        head, _, commit, raw = git_fixture_sha1(files)
        with self.assertRaisesRegex(gate.MaterialHold, "^current-conventional-roster-changed$"):
            gate.observe_material(self.policy_raw, head, commit, raw, self.bodies, object_format="sha1")


if __name__ == "__main__":
    unittest.main()
