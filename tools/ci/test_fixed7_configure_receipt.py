"""Synthetic CMake 4.5.2 JSON fixture controls. No CMake, tool or filesystem."""

from dataclasses import replace
import hashlib
import json
import unittest

import fixed7_configure_receipt as m

SRC = "/private/fixed7/source"
BLD = "/private/fixed7/build"
CXX = "/protected/llvm/bin/clang++"
CMAKE = "/protected/cmake/bin/cmake"
CMROOT = "/protected/cmake/share/cmake-4.5"
CTX = m.Context(SRC, BLD, CXX, CMAKE, CMROOT)
P = "research/adaptive_page/"
F = ["-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2", "-std=c++20"]
ID_SUFFIX = "::@6890427a1f51a3e7e1df"
V = {"major": 2, "minor": 12}
# Independently spelled closed source membership; not imported from the model.
SPECS = [
    ("ram_fixed7_arena", ["owned_adaptive_arena_contract.cpp"], "EXECUTABLE", True),
    ("ram_fixed7_buffer", ["owned_adaptive_buffer_contract.cpp"], "OBJECT_LIBRARY", False),
    ("ram_fixed7_decoder", ["adaptive_page_contract.cpp", "link_peer.cpp"],
     "EXECUTABLE", False),
    ("ram_fixed7_owner", ["owned_adaptive_page_contract.cpp",
                          "owned_adaptive_anchor_pool_contract.cpp"], "EXECUTABLE", True),
    ("ram_fixed7_transport", ["gpu_compact_predecessor_contract.cpp"], "EXECUTABLE", False),
]
BUFFER_ID = "ram_fixed7_buffer" + ID_SUFFIX
SHARED = (
    "CMakeFiles/ram_fixed7_buffer.dir/research/adaptive_page/"
    "owned_adaptive_buffer_contract.cpp.o"
)
EXPECTED_DEPS = {
    "adaptive_page_contract.cpp": ("adaptive_page_contract.cpp", "adaptive_page.hpp"),
    "gpu_compact_predecessor_contract.cpp": (
        "gpu_compact_predecessor_contract.cpp", "gpu_compact_predecessor.hpp",
        "owned_adaptive_page.hpp", "adaptive_page.hpp"),
    "link_peer.cpp": ("link_peer.cpp", "adaptive_page.hpp"),
    "owned_adaptive_anchor_pool_contract.cpp": (
        "owned_adaptive_anchor_pool_contract.cpp", "owned_adaptive_page.hpp",
        "adaptive_page.hpp"),
    "owned_adaptive_arena_contract.cpp": (
        "owned_adaptive_arena_contract.cpp", "owned_adaptive_arena.hpp",
        "owned_adaptive_buffer.hpp", "owned_adaptive_page.hpp", "adaptive_page.hpp"),
    "owned_adaptive_buffer_contract.cpp": (
        "owned_adaptive_buffer_contract.cpp", "owned_adaptive_buffer.hpp",
        "owned_adaptive_page.hpp", "adaptive_page.hpp"),
    "owned_adaptive_page_contract.cpp": (
        "owned_adaptive_page_contract.cpp", "owned_adaptive_page.hpp", "adaptive_page.hpp"),
}


def body(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True).encode("ascii") + b"\n"


def file_name(prefix, raw):
    return prefix + "-" + hashlib.sha3_256(raw).hexdigest()[0:20] + ".json"


def put(replies, prefix, obj):
    raw = body(obj)
    name = file_name(prefix, raw)
    replies[name] = raw
    return name


def graph():
    return {
        "commands": ["add_executable", "target_compile_options", "set_target_properties"],
        "files": ["CMakeLists.txt"],
        "nodes": [
            {"file": 0},
            {"command": 0, "file": 0, "line": 94, "parent": 0},
            {"command": 1, "file": 0, "line": 119, "parent": 0},
            {"command": 2, "file": 0, "line": 112, "parent": 0},
        ],
    }


class Fixture:
    def __init__(self):
        self.database = []
        self.targets = {}
        self.directory = {
            "codemodelVersion": dict(V), "paths": {"source": ".", "build": "."},
            "installers": [], "backtraceGraph": {"commands": [], "files": [], "nodes": []},
        }
        self.model_edit = None
        self.index_edit = None
        for target, names, kind, uses_buffer in SPECS:
            source_list = []
            for name in names:
                file = SRC + "/" + P + name
                output = "CMakeFiles/" + target + ".dir/" + P + name + ".o"
                self.database.append({
                    "directory": BLD, "file": file, "output": output,
                    "command": CXX + "  " + " ".join(F) + " -o " + output + " -c " + file,
                })
                source_list.append({
                    "path": P + name, "sourceGroupIndex": 0, "compileGroupIndex": 0,
                    "backtrace": 1, "backtraces": [1],
                })
            groups = [{"name": "Source Files", "sourceIndexes": list(range(len(names)))}]
            value = {
                "codemodelVersion": dict(V),
                "name": target, "id": target + ID_SUFFIX, "type": kind,
                "paths": {"source": ".", "build": "."},
                "artifacts": [{"path": SHARED if kind == "OBJECT_LIBRARY" else target}],
                "backtraceGraph": graph(), "backtrace": 1,
                "sourceGroups": groups, "sources": source_list,
                "compileGroups": [{
                    "language": "CXX", "sourceIndexes": list(range(len(names))),
                    "languageStandard": {"standard": "20", "backtraces": [3]},
                    "compileCommandFragments": [
                        {"fragment": " ".join(F[:-1]), "backtrace": 2},
                        {"fragment": F[-1]},
                    ],
                }],
            }
            if kind == "EXECUTABLE":
                value["nameOnDisk"] = target
                value["link"] = {"language": "CXX"}
            if uses_buffer:
                source_list.append({
                    "path": BLD + "/" + SHARED, "isGenerated": True,
                    "sourceGroupIndex": 1, "backtrace": 1, "backtraces": [1],
                })
                groups.append({"name": "Object Libraries", "sourceIndexes": [len(names)]})
                value["dependencies"] = [{"id": BUFFER_ID, "backtrace": 1}]
                value["objectDependencies"] = [{"id": BUFFER_ID, "backtrace": 1}]
            self.targets[target] = value

    def bundle(self):
        replies = {}
        directory_name = put(replies, "directory-.", self.directory)
        refs = []
        for target, _, _, _ in SPECS:
            name = put(replies, "target-" + target, self.targets[target])
            refs.append({
                "name": target, "id": target + ID_SUFFIX,
                "directoryIndex": 0, "projectIndex": 0, "jsonFile": name,
            })
        model = {
            "kind": "codemodel", "version": dict(V),
            "paths": {"source": SRC, "build": BLD},
            "configurations": [{
                "name": "", "targets": refs, "abstractTargets": [],
                "projects": [{"name": "flitz_ram_fixed7", "directoryIndexes": [0],
                              "targetIndexes": [0, 1, 2, 3, 4]}],
                "directories": [{
                    "source": ".", "build": ".", "projectIndex": 0,
                    "targetIndexes": [0, 1, 2, 3, 4], "jsonFile": directory_name,
                    "minimumCMakeVersion": {"string": "3.28"},
                }],
            }],
        }
        if self.model_edit is not None:
            self.model_edit(model)
        model_name = put(replies, "codemodel-v2", model)
        descriptor = {"kind": "codemodel", "version": dict(V), "jsonFile": model_name}
        index = {
            "cmake": {
                "version": {"major": 4, "minor": 5, "patch": 2, "suffix": "",
                            "string": "4.5.2", "isDirty": False},
                "paths": {"cmake": CMAKE, "ctest": "/protected/cmake/bin/ctest",
                          "cpack": "/protected/cmake/bin/cpack", "root": CMROOT},
                "generator": {"name": "Unix Makefiles", "multiConfig": False},
            },
            "objects": [descriptor], "reply": {"codemodel-v2": dict(descriptor)},
        }
        if self.index_edit is not None:
            self.index_edit(index)
        return body(self.database), body(index), replies, CTX


class Fixed7(unittest.TestCase):
    def refused(self, args, expected):
        with self.assertRaises(m.Hold) as captured:
            m.qualified(*args)
        self.assertEqual(str(captured.exception), expected)

    def verify_receipt(self, receipt):
        self.assertEqual(len(receipt.units), 7)
        self.assertEqual(receipt.targets, tuple(row[0] for row in SPECS))
        self.assertEqual(receipt.shared_object, SHARED)
        self.assertIs(receipt.configure_only, True)
        self.assertIs(receipt.analysis_authority, False)
        self.assertEqual(sum(len(x.local_roles) for x in receipt.units), 23)
        self.assertEqual(len({dep for x in receipt.units for dep in x.local_roles}), 12)
        self.assertEqual(
            {x.source: x.local_roles for x in receipt.units},
            {P + name: tuple(P + dep for dep in deps)
             for name, deps in EXPECTED_DEPS.items()},
        )
        expected = {P + name: (target, "CMakeFiles/" + target + ".dir/" + P + name + ".o")
                    for target, names, _, _ in SPECS for name in names}
        self.assertEqual({x.source: (x.target, x.output) for x in receipt.units}, expected)
        self.assertTrue(all(x.flags == tuple(F) for x in receipt.units))

    def test_admitted_three(self):
        fixture = Fixture()
        ordinary = m.qualified(*fixture.bundle())
        self.verify_receipt(ordinary)
        fixture.database.reverse()
        self.assertEqual(m.qualified(*fixture.bundle()), ordinary)
        for row in fixture.database:
            row["command"] = row["command"].replace(CXX, '"' + CXX + '"', 1)
        for target in ("ram_fixed7_arena", "ram_fixed7_owner"):
            fixture.targets[target]["orderDependencies"] = [{"id": BUFFER_ID}]
        self.assertEqual(m.qualified(*fixture.bundle()), ordinary)

    def test_context_and_json_sixteen(self):
        db, index, replies, ctx = Fixture().bundle()
        controls = [
            (db, index, replies, object(), "context-type"),
            (db, index, replies, replace(ctx, source="/private/../source"), "context-path"),
            (db, index, replies, replace(ctx, source="/private//source"), "context-path"),
            (db, index, replies, replace(ctx, build=SRC), "context-path"),
            (db, index, replies, replace(ctx, build=SRC + "/build"), "context-root"),
            (db, index, replies, replace(ctx, compiler=SRC + "/clang++"), "context-stock"),
            (db, index, replies, replace(ctx, compiler="/protected/bin/clang"), "context-stock"),
            (b"", index, replies, ctx, "json-extent"),
            (b" " * (256 * 1024 + 1), index, replies, ctx, "json-extent"),
            (b'{"same":0,"same":1}', index, replies, ctx, "json-duplicate"),
            (b'[NaN]', index, replies, ctx, "json-number"),
            (b'[1.5]', index, replies, ctx, "json-number"),
            (b'[12345678901]', index, replies, ctx, "json-number"),
            (b"\xff", index, replies, ctx, "json-syntax"),
            (b"[" * 30 + b"0" + b"]" * 30, index, replies, ctx, "json-budget"),
            (b'["\\u0000"]', index, replies, ctx, "json-string"),
        ]
        for raw_db, raw_index, bodies, supplied, reason in controls:
            with self.subTest(reason=reason):
                self.refused((raw_db, raw_index, bodies, supplied), reason)

    def test_database_seventeen(self):
        controls = [
            (lambda rows: rows.pop(), "db-count"),
            (lambda rows: rows.append(dict(rows[0])), "db-count"),
            (lambda rows: rows[0].update(extra="x"), "db-schema"),
            (lambda rows: rows[0].update(file=True), "db-schema"),
            (lambda rows: rows[0].update(file=SRC + "/x.cpp"), "db-source"),
            (lambda rows: rows[1].update(file=rows[0]["file"]), "db-source"),
            (lambda rows: rows[0].update(directory=SRC), "db-directory"),
            (lambda rows: rows[0].update(output="../object.o"), "db-output"),
            (lambda rows: rows[0].update(command=rows[0]["command"] + "; echo x"),
             "db-command"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2", "@x")),
             "db-command"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace(CXX, "/other/clang++")),
             "db-compiler"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace(" -c ", " -S ")),
             "db-command-tail"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2", "-O3")),
             "db-flags"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2", "-Werror")),
             "db-flags"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2 ", "")),
             "db-command"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2", "-DOTHER=1")),
             "db-flags"),
            (lambda rows: rows[0].update(command=rows[0]["command"].replace("-O2", "-O2\n")),
             "json-string"),
        ]
        for mutate, reason in controls:
            with self.subTest(reason=reason):
                fixture = Fixture()
                mutate(fixture.database)
                self.refused(fixture.bundle(), reason)

    def test_index_reply_eleven(self):
        edits = [
            (lambda x: x.update(extra=0), "index-schema"),
            (lambda x: x["cmake"]["version"].update(patch=3), "index-version"),
            (lambda x: x["cmake"]["generator"].update(name="Ninja"), "index-generator"),
            (lambda x: x["cmake"]["generator"].update(multiConfig=0), "index-generator"),
            (lambda x: x["cmake"]["paths"].update(cmake="/other/cmake"), "index-stock"),
            (lambda x: x["objects"].append(dict(x["objects"][0])), "index-objects"),
            (lambda x: x["objects"][0].update(kind="cache"), "index-object"),
            (lambda x: x["reply"].update(other={}), "index-query"),
        ]
        for edit, reason in edits:
            fixture = Fixture()
            fixture.index_edit = edit
            self.refused(fixture.bundle(), reason)
        db, index, replies, ctx = Fixture().bundle()
        self.refused((db, index, {**replies, "extra.json": b"{}"}, ctx), "reply-count")
        first = next(name for name in replies if name.startswith("codemodel-v2-"))
        other = dict(replies)
        other[first] += b" "
        self.refused((db, index, other, ctx), "reply-content-name")
        other = dict(replies)
        other["replacement.json"] = other.pop(first)
        self.refused((db, index, other, ctx), "reply-join")

    def test_model_directory_thirteen(self):
        def config(value):
            return value["configurations"][0]

        edits = [
            (lambda x: x.update(kind="cache"), "model-schema"),
            (lambda x: x["version"].update(minor=11), "model-version"),
            (lambda x: x["paths"].update(build=SRC), "model-path"),
            (lambda x: x["configurations"].append({}), "model-config"),
            (lambda x: config(x).update(name="Debug"), "model-config"),
            (lambda x: config(x)["abstractTargets"].append({}), "model-targets"),
            (lambda x: config(x)["targets"].pop(), "model-targets"),
            (lambda x: config(x)["targets"][0].update(name="ram_fixed7_owner"), "model-target"),
            (lambda x: config(x)["targets"][0].update(directoryIndex=False), "model-target"),
            (lambda x: config(x)["directories"].append({}), "model-directory"),
            (lambda x: config(x)["directories"][0].update(targetIndexes=[0, 1, 2, 3, 3]),
             "model-directory"),
            (lambda x: config(x)["projects"][0].update(name="Other"), "model-project"),
        ]
        for edit, reason in edits:
            fixture = Fixture()
            fixture.model_edit = edit
            self.refused(fixture.bundle(), reason)
        fixture = Fixture()
        fixture.directory["installers"].append({"type": "script"})
        self.refused(fixture.bundle(), "model-installation")

    def test_targets_twenty_six(self):
        arena = "ram_fixed7_arena"
        buffer = "ram_fixed7_buffer"
        decoder = "ram_fixed7_decoder"
        owner = "ram_fixed7_owner"
        controls = [
            (arena, lambda t: t.update(imported=True), "target-schema"),
            (arena, lambda t: t["codemodelVersion"].update(minor=11), "target-version"),
            (arena, lambda t: t.update(name=owner), "target-name"),
            (buffer, lambda t: t.update(type="EXECUTABLE"), "target-kind"),
            (arena, lambda t: t.update(id=BUFFER_ID), "target-id"),
            (arena, lambda t: t["paths"].update(build="nested"), "target-path"),
            (buffer, lambda t: t["artifacts"][0].update(path="other.o"), "target-artifact"),
            (arena, lambda t: t["link"].update(commandFragments=[]), "target-link"),
            (arena, lambda t: t.pop("dependencies"), "target-dependency"),
            (arena, lambda t: t.pop("objectDependencies"), "target-dependency"),
            (arena, lambda t: t["objectDependencies"][0].update(id=owner + ID_SUFFIX),
             "target-dependency"),
            (decoder, lambda t: t.update(dependencies=[{"id": BUFFER_ID}]),
             "target-dependency"),
            (arena, lambda t: t["sources"].pop(), "target-source-count"),
            (arena, lambda t: t["sources"][1].update(path=t["sources"][0]["path"]),
             "target-source"),
            (arena, lambda t: t["sources"][0].update(isGenerated=True), "target-generated"),
            (arena, lambda t: t["sources"][0].update(compileGroupIndex=False),
             "target-compile-index"),
            (arena, lambda t: t["sources"][1].update(path=BLD + "/outside.o"),
             "target-source"),
            (arena, lambda t: t["sources"][1].update(isGenerated=False), "target-generated"),
            (arena, lambda t: t["sources"][1].update(compileGroupIndex=0),
             "target-compile-index"),
            (arena, lambda t: t["sourceGroups"][0].update(sourceIndexes=[1]),
             "target-source-group"),
            (arena, lambda t: t["compileGroups"].append({}), "target-compile-group"),
            (arena, lambda t: t["compileGroups"][0].update(language="C"), "target-language"),
            (arena, lambda t: t["compileGroups"][0].update(sourceIndexes=[1]),
             "target-compile-index"),
            (arena, lambda t: t["compileGroups"][0]["languageStandard"].update(standard="23"),
             "target-language"),
            (arena, lambda t: t["compileGroups"][0]["compileCommandFragments"][0].update(
                fragment="-O2 -Wall -Wextra -Wpedantic -Werror"), "graph-join-flags"),
            (arena, lambda t: t["backtraceGraph"]["files"].append("../CMakeLists.txt"),
             "backtrace-file"),
        ]
        for target, edit, reason in controls:
            with self.subTest(target=target, reason=reason):
                fixture = Fixture()
                edit(fixture.targets[target])
                self.refused(fixture.bundle(), reason)

    def test_stock_metadata_no_authority(self):
        receipt = m.qualified(*Fixture().bundle())
        self.assertFalse(receipt.analysis_authority)
        self.assertEqual(receipt.targets.count("ram_fixed7_buffer"), 1)
        self.assertEqual(
            sum(unit.source.endswith("owned_adaptive_buffer_contract.cpp")
                for unit in receipt.units), 1)
        # Parser owns no filesystem objects and the immutable receipt cannot
        # authorize a fourth or a subsequent execution.
        with self.assertRaises(AttributeError):
            receipt.analysis_authority = True


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Fixed7))
    if not result.wasSuccessful() or result.testsRun != 7:
        raise SystemExit(78)
    print("RAM_FIXED7_CONFIGURE_RECEIPT_PURE PASS methods=7 positives=3 "
          "context_json=16 database=17 index_reply=11 model_directory=13 targets=26 "
          "units=7 local_roles=12 local_occurrences=23 object_refs=2 analysis_authority=0")
