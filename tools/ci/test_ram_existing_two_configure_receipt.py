"""Synthetic exact graph/receipt controls; no CMake or compiler execution."""

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import unittest

import ram_existing_two_configure_receipt as m
from fixed7_configure_receipt import reply_name

BOUND_SOURCE_BODIES = None


def raw(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def context():
    tools = (
        "/q/llvm/bin/clang++", "/usr/bin/make", "/q/llvm/bin/llvm-ar",
        "/q/llvm/bin/llvm-ranlib", "/q/llvm/bin/llvm-ar", "/q/llvm/bin/llvm-ranlib",
        "/q/llvm/bin/ld.lld", "/usr/bin/strip", "/usr/bin/nm", "/usr/bin/objdump",
        "/usr/bin/objcopy", "/usr/bin/readelf", "/usr/bin/addr2line",
    )
    return m.Context("/p/source", ("/p/build-aead", "/p/build-commerce"),
                     "/p/control/initial-cache.cmake", "/q/cmake/bin/cmake",
                     "/q/cmake/share/cmake-4.5", tuple(zip(m.TOOLS, tools, strict=True)))


def fixture(ctx, plan, profile):
    u = plan.unit
    flags = profile[-1][1:] + profile[-1][:1]
    absolute = ctx.root + "/" + u.source
    include = ctx.root + "/" + u.include
    cmd = " ".join((dict(ctx.tools)["CMAKE_CXX_COMPILER"], "-I" + include,
                    *flags, "-o", u.output, "-c", absolute))
    db = [{"directory": plan.build, "command": cmd, "file": absolute, "output": u.output}]
    graph = {"commands": ["add_executable", "target_compile_options",
                          "target_include_directories"],
             "files": ["CMakeLists.txt"],
             "nodes": [{"file": 0}, {"file": 0, "line": 13, "command": 0, "parent": 0},
                       {"file": 0, "line": 16, "command": 2, "parent": 0}]}
    target = {
        "codemodelVersion": m.VERSION, "name": u.target, "type": "EXECUTABLE",
        "id": m.target_id(u.target), "paths": {"source": ".", "build": "."},
        "artifacts": [{"path": u.target}], "nameOnDisk": u.target,
        "link": {"language": "CXX"}, "backtraceGraph": graph, "backtrace": 1,
        "sources": [{"path": absolute, "sourceGroupIndex": 0, "compileGroupIndex": 0,
                     "backtrace": 1}], "sourceGroups": [{"name": "Source Files", "sourceIndexes": [0]}],
        "compileGroups": [{"language": "CXX", "sourceIndexes": [0],
                           "compileCommandFragments": [{"fragment": " ".join(flags)}],
                           "languageStandard": {"standard": "20"},
                           "includes": [{"path": include, "backtrace": 2}]}],
    }
    directory = {"codemodelVersion": m.VERSION, "paths": {"source": ".", "build": "."},
                 "installers": [], "backtraceGraph": {"commands": [], "files": [], "nodes": []}}
    model = {
        "kind": "codemodel", "version": m.VERSION,
        "paths": {"source": plan.source_dir, "build": plan.build},
        "configurations": [{"name": "", "abstractTargets": [],
                            "directories": [{"source": ".", "build": ".", "projectIndex": 0,
                                             "targetIndexes": [0], "jsonFile": "",
                                             "minimumCMakeVersion": {"string": "3.22"}}],
                            "targets": [{"name": u.target, "id": m.target_id(u.target),
                                         "directoryIndex": 0, "projectIndex": 0, "jsonFile": ""}],
                            "projects": [{"name": u.project, "directoryIndexes": [0],
                                          "targetIndexes": [0]}]}],
    }
    index = {
        "cmake": {"version": m.CMAKE_VERSION,
                  "generator": {"name": "Unix Makefiles", "multiConfig": False},
                  "paths": {"cmake": ctx.cmake, "ctest": "/q/cmake/bin/ctest",
                            "cpack": "/q/cmake/bin/cpack", "root": ctx.cmake_share}},
        "objects": [], "reply": {},
    }
    cache_lines = [f"{key}:FILEPATH={value}" for key, value in ctx.tools]
    cache_lines += [f"{key}:{kind}={value}" for key, kind, value in m.PROFILE_CACHE]
    cache_lines += [
        f"CMAKE_HOME_DIRECTORY:INTERNAL={plan.source_dir}",
        f"CMAKE_CACHEFILE_DIR:INTERNAL={plan.build}",
        "CMAKE_GENERATOR:INTERNAL=Unix Makefiles",
        f"CMAKE_PROJECT_NAME:STATIC={u.project}",
        f"{u.project}_SOURCE_DIR:STATIC={plan.source_dir}",
        f"{u.project}_BINARY_DIR:STATIC={plan.build}",
    ]
    return [db, index, model, directory, target, cache_lines]


def material(f, *, corrupt_name=False, extra=False, drop=False):
    db, index, model, directory, target, cache = deepcopy(f)
    t = raw(target)
    d = raw(directory)
    tn = reply_name("target-" + target["name"], t)
    dn = reply_name("directory-.", d)
    model["configurations"][0]["targets"][0]["jsonFile"] = tn
    model["configurations"][0]["directories"][0]["jsonFile"] = dn
    mod = raw(model)
    mn = reply_name("codemodel-v2", mod)
    desc = {"kind": "codemodel", "version": m.VERSION, "jsonFile": mn}
    index["objects"] = [desc]
    index["reply"] = {"codemodel-v2": desc}
    replies = {tn: t, dn: d, mn: mod}
    if corrupt_name:
        replies[tn] = raw(target | {"nameOnDisk": "unjoined"})
    if extra:
        replies["extra.json"] = b"{}"
    if drop:
        del replies[dn]
    return (raw(db), raw(index), replies, ("\n".join(cache) + "\n").encode("ascii"))


class TestTwoStandalone(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The root test driver independently stages these six exact immutable
        # first-party bodies under this private repository-relative path.
        if BOUND_SOURCE_BODIES is None:
            root = Path(__file__).resolve().parents[2]
            cls.bodies = {p: (root / p).read_bytes() for p, *_ in m.SOURCE_PINS}
        else:
            # Exact independently held current roles from the closed host gate.
            # Preserve the same source_pins and test bodies; no pure file I/O.
            if type(BOUND_SOURCE_BODIES) is not dict:
                raise TypeError("fixed bound source shape")
            cls.bodies = dict(BOUND_SOURCE_BODIES)
        m.source_pins(cls.bodies)

    def setUp(self):
        self.ctx = context()
        self.plans = m.plans(self.ctx, self.bodies)
        self.fs = [fixture(self.ctx, plan, profile)
                   for plan, profile in zip(self.plans, m.PROFILES, strict=True)]

    def admit(self, cohorts=None):
        if cohorts is None:
            cohorts = tuple(material(f) for f in self.fs)
        return m.qualified(self.ctx, self.bodies, m.preload_body(), cohorts)

    def assert_hold(self, reason, action):
        with self.assertRaises(m.Hold) as e:
            action()
        self.assertEqual(str(e.exception), reason)

    def mutate(self, f, reason):
        self.assert_hold(reason, lambda: self.admit((material(f), material(self.fs[1]))))

    def test_exact_two(self):
        receipt = self.admit()
        self.assertEqual((receipt.targets, receipt.compile_db_entries, receipt.local_roles,
                          receipt.local_occurrences), (2, 2, 4, 4))
        self.assertTrue(receipt.configure_only)
        self.assertFalse(receipt.analysis_authority)
        self.assertEqual([u.profile for u in receipt.units], ["aead", "commerce"])
        self.assertEqual(receipt.units[0].flags,
                         ("-Wall", "-Wextra", "-Wpedantic", "-Wconversion", "-Wshadow",
                          "-Werror", "-std=c++20"))
        self.assertEqual(receipt.units[1].flags,
                         ("-Wall", "-Wextra", "-Wpedantic", "-Werror", "-std=c++20"))
        self.assertEqual(receipt.units[0].output,
                         "CMakeFiles/flitz_aead_envelope_preflight_tests.dir/p/source/tests/"
                         "aead_envelope_preflight_tests.cpp.o")
        self.assertEqual(receipt.units[1].output,
                         "CMakeFiles/flitz_store_entitlement_gate_tests.dir/p/source/tests/"
                         "store_entitlement_gate_tests.cpp.o")
        self.assertEqual({u.source for u in receipt.units},
                         {"tests/aead_envelope_preflight_tests.cpp",
                          "tests/store_entitlement_gate_tests.cpp"})

    def test_source_pins_three(self):
        body = dict(self.bodies)
        del body[next(iter(body))]
        self.assert_hold("source-roster", lambda: m.plans(self.ctx, body))
        body = dict(self.bodies)
        path = next(iter(body))
        body[path] = bytes([body[path][0] ^ 1]) + body[path][1:]
        self.assert_hold("source-pin", lambda: m.plans(self.ctx, body))
        self.assert_hold("source-roster", lambda: m.plans(self.ctx, self.bodies | {"extra": b"x"}))

    def test_context_nine(self):
        variants = (
            (replace(self.ctx, root="/p/../source"), "context-path"),
            (replace(self.ctx, builds=("/p/source/build", "/p/build-commerce")), "context-root"),
            (replace(self.ctx, builds=("/p/build-aead", "/p/build-aead/child")), "context-root"),
            (replace(self.ctx, preload="/p/source/initial-cache.cmake"), "context-root"),
            (replace(self.ctx, preload="/p/control/other.cmake"), "context-path"),
            (replace(self.ctx, cmake_share="/q/cmake/share/other"), "context-stock"),
            (replace(self.ctx, tools=self.ctx.tools[::-1]), "context-tools"),
            (replace(self.ctx, tools=self.ctx.tools[:1] + ((m.TOOLS[1], "/foreign/make"),) +
                     self.ctx.tools[2:]), "context-stock"),
            (replace(self.ctx, root="/p/" + "x" * 140), "context-object-path"),
        )
        for ctx, reason in variants:
            with self.subTest(reason=reason):
                self.assert_hold(reason, lambda: m.plans(ctx, self.bodies))

    def test_preload_and_argv(self):
        expected = (
            b'set(CMAKE_EXPORT_COMPILE_COMMANDS "ON" CACHE BOOL "Fixed configure-only controls")\n'
            b'set(CMAKE_TRY_COMPILE_TARGET_TYPE "STATIC_LIBRARY" CACHE STRING "Fixed configure-only controls")\n'
            b'set(CMAKE_BUILD_TYPE "" CACHE STRING "Fixed configure-only controls")\n'
            b'set(CMAKE_CXX_FLAGS "" CACHE STRING "Fixed configure-only controls")\n'
            b'set(CMAKE_UNITY_BUILD "OFF" CACHE BOOL "Fixed configure-only controls")\n'
        )
        expected += b"".join(('set(' + key + ' "OFF" CACHE BOOL "Fixed configure-only controls")\n').encode()
                             for key in ("CMAKE_FIND_USE_SYSTEM_ENVIRONMENT_PATH",
                                         "CMAKE_FIND_USE_CMAKE_SYSTEM_PATH", "CMAKE_FIND_USE_CMAKE_PATH",
                                         "CMAKE_FIND_USE_CMAKE_ENVIRONMENT_PATH",
                                         "CMAKE_FIND_USE_INSTALL_PREFIX", "CMAKE_FIND_USE_PACKAGE_ROOT_PATH",
                                         "CMAKE_FIND_USE_PACKAGE_REGISTRY",
                                         "CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY"))
        self.assertEqual(m.preload_body(), expected)
        for plan in self.plans:
            self.assertEqual(len(plan.configure_argv), 22)
            self.assertEqual(plan.configure_argv[:9],
                             (self.ctx.cmake, "-C", self.ctx.preload, "-S", plan.source_dir,
                              "-B", plan.build, "-G", "Unix Makefiles"))
            self.assertEqual(plan.configure_argv[9:], tuple("-D" + k + "=" + v
                                                          for k, v in self.ctx.tools))
        cohorts = tuple(material(f) for f in self.fs)
        self.assert_hold("preload-pin", lambda: m.qualified(
            self.ctx, self.bodies, expected + b"include(foreign.cmake)\n", cohorts))
        self.assert_hold("cohort-count", lambda: self.admit(cohorts[:1]))
        self.assert_hold("cache-context", lambda: self.admit(cohorts[::-1]))

    def test_cache_twelve(self):
        def set_value(lines, prefix, replacement):
            i = next(i for i, line in enumerate(lines) if line.startswith(prefix))
            lines[i] = replacement

        variants = (
            ("CMAKE_AR:", "CMAKE_AR:FILEPATH=/foreign/ar", "cache-tool"),
            ("CMAKE_EXPORT_COMPILE_COMMANDS:", "CMAKE_EXPORT_COMPILE_COMMANDS:BOOL=OFF", "cache-profile"),
            ("CMAKE_FIND_USE_PACKAGE_REGISTRY:", "CMAKE_FIND_USE_PACKAGE_REGISTRY:STRING=OFF", "cache-profile"),
            ("CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY:", "CMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY:BOOL=ON", "cache-profile"),
            ("CMAKE_BUILD_TYPE:", "CMAKE_BUILD_TYPE:STRING=Release", "cache-profile"),
            ("CMAKE_TRY_COMPILE_TARGET_TYPE:", "CMAKE_TRY_COMPILE_TARGET_TYPE:STRING=EXECUTABLE", "cache-profile"),
            ("CMAKE_PROJECT_NAME:", "CMAKE_PROJECT_NAME:STATIC=Other", "cache-context"),
            ("CMAKE_HOME_DIRECTORY:", "CMAKE_HOME_DIRECTORY:INTERNAL=/foreign", "cache-context"),
        )
        for prefix, value, reason in variants:
            f = deepcopy(self.fs[0])
            set_value(f[5], prefix, value)
            self.mutate(f, reason)
        for line, reason in (
            ("CMAKE_TOOLCHAIN_FILE:FILEPATH=/foreign/x", "cache-injection"),
            ("CMAKE_PROJECT_Other_INCLUDE:FILEPATH=/foreign/x", "cache-injection"),
            ("CMAKE_DLLTOOL:FILEPATH=/foreign/dlltool", "cache-optional-tool"),
            (self.fs[0][5][0], "cache-duplicate"),
        ):
            f = deepcopy(self.fs[0])
            f[5].append(line)
            self.mutate(f, reason)

    def test_database_nine(self):
        for key, val, reason in (
            ("directory", "/foreign/build", "db-directory"),
            ("file", "/p/source/tests/../tests/aead_envelope_preflight_tests.cpp", "db-source"),
            ("output", "CMakeFiles/foreign.o", "db-output"),
        ):
            f = deepcopy(self.fs[0])
            f[0][0][key] = val
            self.mutate(f, reason)
        for old, new, reason in (
            ("/q/llvm/bin/clang++", "/foreign/clang++", "db-compiler"),
            ("-I/p/source/include/flitz/research", "-I/p/source/include/flitz/commerce", "db-include"),
            ("-Wshadow", "-O2", "db-flags"),
            ("-Wshadow", "-Werror", "db-flags"),
            (" -c ", " -S ", "db-tail"),
        ):
            f = deepcopy(self.fs[0])
            f[0][0]["command"] = f[0][0]["command"].replace(old, new, 1)
            self.mutate(f, reason)
        f = deepcopy(self.fs[0])
        f[0].append(dict(f[0][0]))
        self.mutate(f, "db-count")

    def test_target_ten(self):
        for key, val, reason in (
            ("type", "STATIC_LIBRARY", "target-identity"),
            ("artifacts", [{"path": "/foreign/app"}], "target-identity"),
            ("link", {"language": "CXX", "commandFragments": [{"fragment": "-llib"}]}, "target-identity"),
            ("dependencies", [{"id": "foreign"}], "target-dependency"),
        ):
            f = deepcopy(self.fs[0])
            f[4][key] = val
            self.mutate(f, reason)
        for key, val, reason in (
            ("path", "../aead_envelope_preflight_tests.cpp", "target-source"),
            ("sourceGroupIndex", False, "target-source-group"),
            ("isGenerated", False, "target-source"),
        ):
            f = deepcopy(self.fs[0])
            f[4]["sources"][0][key] = val
            self.mutate(f, reason)
        for key, val, reason in (
            ("includes", [{"path": "/foreign"}], "target-include"),
            ("compileCommandFragments", [{"fragment": "-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror"}],
             "graph-join-flags"),
            ("languageStandard", {"standard": "23"}, "target-language"),
        ):
            f = deepcopy(self.fs[0])
            f[4]["compileGroups"][0][key] = val
            self.mutate(f, reason)

    def test_model_and_reply_eight(self):
        for field, value, reason in (
            ("abstractTargets", [{"name": "other"}], "model-targets"),
            ("name", "Debug", "model-config"),
            ("projects", [{"name": "Other", "directoryIndexes": [0], "targetIndexes": [0]}],
             "model-project"),
        ):
            f = deepcopy(self.fs[0])
            f[2]["configurations"][0][field] = value
            self.mutate(f, reason)
        f = deepcopy(self.fs[0])
        f[2]["paths"]["source"] = "/foreign"
        self.mutate(f, "model-path")
        f = deepcopy(self.fs[0])
        f[3]["installers"] = [{"type": "file"}]
        self.mutate(f, "model-installation")
        for options, reason in (
            ({"corrupt_name": True}, "reply-content-name"),
            ({"extra": True}, "reply-roster"),
            ({"drop": True}, "reply-roster"),
        ):
            self.assert_hold(reason, lambda: self.admit((material(self.fs[0], **options),
                                                        material(self.fs[1]))))

    def test_hostile_json_five(self):
        good = material(self.fs[0])
        for raw_db, reason in (
            (b'[{"file":0,"file":1}]', "json-duplicate"),
            (b'[{"file":1.5}]', "json-number"),
            (b'[{"file":"\\u000a"}]', "json-string"),
            (b"\xff", "json-syntax"),
            (b"[]", "db-count"),
        ):
            self.assert_hold(reason, lambda: self.admit(((raw_db, *good[1:]), material(self.fs[1]))))


if __name__ == "__main__":
    unittest.main()
