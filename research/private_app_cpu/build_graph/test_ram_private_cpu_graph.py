"""Pure graph and macro-shape controls. Exact source fixture is root-staged."""

import pathlib
import unittest
from types import MappingProxyType

import ram_private_cpu_graph as g

BOUND_SOURCE_BODIES = None


def bound_bodies(bound):
    names = tuple(path for path, _n, _h, _git in g.PINS)
    if (
        type(bound) is not MappingProxyType
        or not all(type(key) is str for key in bound)
        or set(bound) != set(names)
        or not all(type(value) is bytes for value in bound.values())
    ):
        raise ValueError("fixed graph fixture binding")
    return tuple(g.Body(path, bound[path]) for path in names)


def bodies():
    if BOUND_SOURCE_BODIES is not None:
        return bound_bodies(BOUND_SOURCE_BODIES)
    # The separately admitted immutable fixture directory supplies these
    # exact paths. This test is not a filesystem-custody primitive.
    root = pathlib.Path(__file__).parent
    return tuple(g.Body(path, (root / path).read_bytes()) for path, _n, _h, _git in g.PINS)


def macro(bits, newline=b"\n"):
    out = [b"FLITZ_PROBE_BEGIN_V1"]
    for name in g.MACROS:
        out.append(("FLITZ_MACRO_" + name + "_" + ("1" if name in bits else "0")).encode("ascii"))
    return newline.join(out + [b"FLITZ_PROBE_END_V1", b""])


MS = {"WIN32", "WIN64", "M_X64", "MSCVER"}
GNU = {"WIN32", "WIN64", "M_X64", "CLANG", "MINGW32", "MINGW64", "X86_64"}


class Graph(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.roles = bodies()

    def hold(self, code, function, *args):
        with self.assertRaises(g.Hold) as ctx:
            function(*args)
        self.assertEqual(str(ctx.exception), code)

    def test_exact_graph(self):
        result = g.verify_graph(self.roles)
        self.assertEqual(
            [
                result[k]
                for k in (
                    "sourceRoles",
                    "sourceBytes",
                    "quotedEdges",
                    "consoleRoles",
                    "consoleBytes",
                    "guiRoles",
                    "guiBytes",
                    "sharedRoles",
                )
            ],
            [10, 229065, 9, 6, 181127, 9, 226599, 5],
        )
        self.assertEqual(result["head"], g.HEAD)
        self.assertEqual(result["tree"], g.TREE)
        self.assertEqual(result["ownerTitle"], "UNASSESSED")
        self.assertEqual(result["commercialRights"], "UNASSESSED")
        self.assertEqual(result["buildAuthority"], "UNADMITTED")
        self.assertIs(result["invocationAuthorized"], False)
        self.assertIs(result["productActivation"], False)

    def test_roster(self):
        for value in (list(self.roles), (), self.roles[:-1], self.roles + self.roles[:1]):
            self.hold("ROSTER", g.verify_graph, value)
        # Explicit historical fixture input is immutable and exactly rostered.
        values = {row.path: row.raw for row in self.roles}
        bound = MappingProxyType(values)
        self.assertEqual(bound_bodies(bound), self.roles)
        first = self.roles[0].path
        for bad in (
            values,
            MappingProxyType({p: raw for p, raw in values.items() if p != first}),
            MappingProxyType(values | {"extra": b"x"}),
            MappingProxyType(values | {first: bytearray(values[first])}),
            MappingProxyType(values | {1: b"x"}),
        ):
            with self.assertRaisesRegex(ValueError, "^fixed graph fixture binding$"):
                bound_bodies(bad)

    def test_role(self):
        for value in (
            tuple(reversed(self.roles)),
            (self.roles[1],) + self.roles[1:],
            (g.Body("other", self.roles[0].raw),) + self.roles[1:],
        ):
            self.hold("ROLE", g.verify_graph, value)

    def test_extent(self):
        path, raw = self.roles[0].path, self.roles[0].raw
        for value in (b"", raw + b"x", raw[:-1], bytearray(raw), b"x" * (g.MAX_BODY + 1)):
            self.hold("EXTENT", g.verify_graph, (g.Body(path, value),) + self.roles[1:])

    def test_body_pin(self):
        path, raw = self.roles[0].path, self.roles[0].raw
        for offset in (0, len(raw) // 2, len(raw) - 1):
            altered = raw[:offset] + bytes([raw[offset] ^ 1]) + raw[offset + 1 :]
            self.hold("BODY_PIN", g.verify_graph, (g.Body(path, altered),) + self.roles[1:])

    def test_quote_contract(self):
        self.assertEqual(
            g.quote_target("research/private_app_cpu/h.hpp", "../adaptive_page/a.hpp"), "research/adaptive_page/a.hpp"
        )
        for q in ("./a.hpp", "a//b.hpp", "/a.hpp", "a\\b.hpp"):
            self.hold("QUOTE_SYNTAX", g.quote_target, "a/h.hpp", q)
        self.hold("QUOTE_ESCAPE", g.quote_target, "a/h.hpp", "../../a.hpp")
        self.hold("INCLUDE_SYNTAX", g.quote_edges, "a/h.hpp", b"#include UNKNOWN\n")

    def test_macro_positive_shapes(self):
        for route, bits in (("MSVC_X64", MS), ("LLVM_MINGW_X64", GNU)):
            for newline in (b"\n", b"\r\n"):
                result = g.macro_shape(macro(bits, newline), route)
                self.assertEqual(result["state"], "MACRO_SHAPE_COMPATIBLE_ONLY")
                for key in ("stockIdentity", "abi", "commercialRights"):
                    self.assertEqual(result[key], "UNASSESSED")
                for key in ("invocationAuthorized", "compiled", "productActivation"):
                    self.assertIs(result[key], False)

    def test_macro_shape_refusals(self):
        for route, bits in (("MSVC_X64", MS), ("LLVM_MINGW_X64", GNU)):
            for bad in (
                bits - {"WIN32"},
                bits - {"WIN64"},
                bits - {"M_X64"},
                bits | {"M_ARM64"},
                bits | {"M_ARM64EC"},
                bits | {"AARCH64"},
            ):
                result = g.macro_shape(macro(bad), route)
                self.assertEqual(result["state"], "HOLD_MACRO_SHAPE")
            other = GNU if route == "MSVC_X64" else MS
            self.assertEqual(g.macro_shape(macro(other), route)["state"], "HOLD_MACRO_SHAPE")

    def test_macro_parser_refusals(self):
        valid = macro(MS)
        self.hold("MACRO_ROUTE", g.macro_shape, valid, "UNKNOWN")
        for bad in (b"", b"x" * 4097, bytearray(valid)):
            self.hold("MACRO_EXTENT", g.macro_shape, bad, "MSVC_X64")
        for bad in (valid + b"\0", valid + b"\xff", valid.replace(b"\n", b"\r")):
            self.hold("MACRO_ASCII", g.macro_shape, bad, "MSVC_X64")
        for bad in (
            valid + b"EXTRA\n",
            valid.replace(b"FLITZ_PROBE_END_V1", b"WRONG"),
            valid.replace(b"FLITZ_MACRO_WIN32_1\n", b""),
        ):
            self.hold("MACRO_ROSTER", g.macro_shape, bad, "MSVC_X64")
        for bad in (
            valid.replace(b"FLITZ_MACRO_WIN32_1", b"FLITZ_MACRO_WIN64_1"),
            valid.replace(b"FLITZ_MACRO_WIN32_1", b"FLITZ_MACRO_WIN32_2"),
        ):
            self.hold("MACRO_ROW", g.macro_shape, bad, "MSVC_X64")


if __name__ == "__main__":
    unittest.main()
