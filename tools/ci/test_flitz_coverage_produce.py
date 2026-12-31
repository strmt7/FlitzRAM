"""Pure invented controls for the shared coverage producer (no tools or compiler launched)."""

import copy
import tempfile
import unittest
from pathlib import Path

from flitz_coverage_produce import (
    Hold,
    classify,
    cmake_version,
    config_read,
    coverage_source_lists,
    decode,
    dependency_closure,
    direct_closure,
    exclusive,
    junit_results,
    safe_name,
    wire,
)


def config():
    tools = {k: k for k in ("cc", "cxx", "cov", "profdata", "cmake", "ctest", "ninja", "clang")}
    lane = {
        "platform": "linux",
        "enabled": True,
        "kind": "direct",
        "compiler": "clang",
        "llvm_version": "22.1.2",
        "cmake_version": "4.5.1",
        "ninja_version": "1.13.2",
        "tools": tools,
        "definitions": [],
        "source_dir": ".",
        "expected_skip_patterns": [],
        "min_free_gib": 8,
        "timeout_seconds": 300,
        "direct_targets": [
            {
                "name": "fixture",
                "sources": [
                    {"path": "src/codec.cpp", "includes": ["src", "."], "defines": ["FEATURE=1"], "flags": ["-Werror"]},
                    {"path": "tests/test.cpp", "includes": ["src"], "defines": [], "flags": []},
                ],
                "link_flags": ["-fno-lto"],
                "arguments": [[]],
            }
        ],
    }
    return {
        "schema": "flitz-coverage-config-v1",
        "repo": "FlitzFS",
        "classes": [
            {"prefix": "src/", "class": "maintained"},
            {"prefix": "src/vendor/", "class": "vendor"},
            {"prefix": "src/model_test.cpp", "class": "test"},
            {"prefix": "tests/", "class": "test"},
            {"prefix": "tools/", "class": "maintained"},
        ],
        "native_lanes": {"linux-direct": lane},
        "python_lane": {"enabled": False, "version": "7.18.1", "tested_scripts": ["tools/test_fixture.py"]},
    }


class ProducerControls(unittest.TestCase):
    def write(self, root, name, data):
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_exact_schema_and_per_tu_config(self):
        with tempfile.TemporaryDirectory() as td:
            p = self.write(Path(td), "config.json", wire(config()))
            self.assertEqual(config_read(p)[0], config())

    def test_compiled_export_keeps_uncompiled_denominator(self):
        inv = {
            "src/used.cpp": {"class": "maintained", "language": "native"},
            "src/unused.hpp": {"class": "maintained", "language": "native"},
            "src/vendor.hpp": {"class": "vendor", "language": "native"},
            "tests/test.cpp": {"class": "test", "language": "native"},
            "tools/code.py": {"class": "maintained", "language": "python"},
        }
        self.assertEqual(
            coverage_source_lists(inv, list(inv)[:1] + list(inv)[2:]),
            (["src/unused.hpp", "src/used.cpp"], ["src/used.cpp"]),
        )
        with self.assertRaisesRegex(Hold, "maintained-compiled-empty"):
            coverage_source_lists(inv, ["tests/test.cpp"])

    def test_exact_finite_cmake_runner_images(self):
        with tempfile.TemporaryDirectory() as td:
            c = config()
            options = c["native_lanes"]["linux-direct"]
            options["kind"] = "cmake"
            options["direct_targets"] = []
            options["cmake_version"] = {"20261214.36.1": "4.5.1", "20261220.41.1": "4.5.2"}
            p = self.write(Path(td), "images.json", wire(c))
            lane = config_read(p)[0]["native_lanes"]["linux-direct"]
            self.assertEqual(cmake_version(lane, {"ImageVersion": "20261214.36.1"}), "4.5.1")
            self.assertEqual(cmake_version(lane, {"ImageVersion": "20261220.41.1"}), "4.5.2")
            for env in ({}, {"ImageVersion": "20261221.1.1"}):
                with self.assertRaisesRegex(Hold, "cmake-image"):
                    cmake_version(lane, env)
            options["cmake_version"]["20261221.1.1"] = "4.5.3"
            with self.assertRaisesRegex(Hold, "cmake-version"):
                config_read(self.write(Path(td), "unsupported.json", wire(c)))

    def test_bad_flag_unknown_tool_and_noncanonical(self):
        for fault in ("flag", "tool", "canonical"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as td:
                c = config()
                v = c["native_lanes"]["linux-direct"]
                if fault == "flag":
                    v["direct_targets"][0]["sources"][0]["flags"] = ["-Xclang"]
                if fault == "tool":
                    v["tools"]["cc"] = "../clang"
                raw = wire(c) + (b"\n" if fault == "canonical" else b"")
                with self.assertRaises(Hold):
                    config_read(self.write(Path(td), "config.json", raw))

    def test_duplicate_keys(self):
        with self.assertRaisesRegex(Hold, "duplicate-key"):
            decode(b'{"a":1,"a":2}')

    def test_bad_path_forms(self):
        for p in (
            "../src/x.cpp",
            "src//x.cpp",
            "src/./x.cpp",
            "src/x.cpp/",
            "src/x:stream",
            "/src/x.cpp",
            "src\\x.cpp",
        ):
            with self.subTest(p=p), self.assertRaises(Hold):
                safe_name(p)

    def test_explicit_classification(self):
        c = config()
        self.assertEqual(classify("src/codec.cpp", c), ("native", "maintained"))
        self.assertEqual(classify("src/vendor/a.h", c), ("native", "vendor"))
        self.assertEqual(classify("src/model_test.cpp", c), ("native", "test"))
        self.assertEqual(classify("tools/test_fixture.py", c), ("python", "test"))
        self.assertEqual(classify("tools/tool.py", c), ("python", "maintained"))
        self.assertIsNone(classify("docs/file.md", c))
        with self.assertRaisesRegex(Hold, "unclassified-code"):
            classify("missing/lib.cpp", c)

    def test_direct_dep_closure_and_unknown(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self.write(root, "src/codec.cpp", b"// fixture\n")
            self.write(root, "src/a.hpp", b"// fixture\n")
            dep = self.write(root, "x.d", b"test.o: src/codec.cpp \\\n src/a.hpp\n")
            inv = {"src/codec.cpp": {}, "src/a.hpp": {}}
            self.assertEqual(direct_closure(dep, root, inv), ["src/codec.cpp", "src/a.hpp"])
            with self.assertRaisesRegex(Hold, "direct-dep-role"):
                direct_closure(dep, root, {"src/codec.cpp": {}})

    def test_ninja_dep_roster(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            self.write(root, "a.cpp", b"// source\n")
            self.write(root, "a.hpp", b"// header\n")
            build = root / "build"
            build.mkdir()
            raw = (
                "thing.o: #deps 2, deps mtime 123 (VALID)\n    "
                + str(root / "a.cpp")
                + "\n    "
                + str(root / "a.hpp")
                + "\n"
            ).encode()
            inv = {"a.cpp": {"class": "maintained"}, "a.hpp": {"class": "maintained"}}
            self.assertEqual(dependency_closure(raw, build, root, inv, ["a.cpp"]), ["a.cpp", "a.hpp"])
            with self.assertRaisesRegex(Hold, "ninja-deps-header"):
                dependency_closure(raw.replace(b"VALID", b"STALE"), build, root, inv, ["a.cpp"])

    def test_junit_exact_and_scoped_skip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p = self.write(
                root,
                "result.xml",
                b'<testsuite><testcase name="one" status="run"/>'
                b'<testcase name="two" status="notrun"><skipped/></testcase></testsuite>',
            )
            self.assertEqual(junit_results(p, {"one": False, "two": True}), (["one"], ["two"]))
            with self.assertRaisesRegex(Hold, "junit-unexpected-skip"):
                junit_results(p, {"one": False, "two": False})
            with self.assertRaisesRegex(Hold, "junit-incomplete"):
                junit_results(p, {"one": False, "two": True, "three": False})

    def test_exclusive_no_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "test"
            exclusive(p, b"only\n")
            with self.assertRaises(FileExistsError):
                exclusive(p, b"second\n")
            self.assertEqual(p.read_bytes(), b"only\n")

    def test_disabled_empty_direct_is_not_enabled(self):
        with tempfile.TemporaryDirectory() as td:
            c = copy.deepcopy(config())
            v = c["native_lanes"]["linux-direct"]
            v["enabled"] = False
            v["direct_targets"] = []
            p = self.write(Path(td), "config.json", wire(c))
            self.assertFalse(config_read(p)[0]["native_lanes"]["linux-direct"]["enabled"])
            v["enabled"] = True
            with self.assertRaises(Hold):
                config_read(self.write(Path(td), "bad.json", wire(c)))


if __name__ == "__main__":
    unittest.main()
