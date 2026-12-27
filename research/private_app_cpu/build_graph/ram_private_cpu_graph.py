"""Exact private CPU engineering source graph and lexical predefine shape only.

This module reads no filesystem, invokes no process, grants no authority,
and does not prove a compiler, ABI, runtime, title or commercial rights.
"""

import hashlib
import re
from dataclasses import dataclass

HEAD = "dda4f48c0b6ab93ad08bc47f9e7b0bc161d633098e1c5ed75043d7dd7e83b191"
TREE = "68e9563b571f2d761a3b32e00903244593e9d01339008b36e80931b0bce6505b"
PINS = (
    (
        "research/adaptive_page/adaptive_page.hpp",
        12501,
        "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8",
        "e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9",
    ),
    (
        "research/adaptive_page/owned_adaptive_arena.hpp",
        13064,
        "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78",
        "d67ac631ffd10c3319004c95217249637b531a978c4609e20816f886a251cf79",
    ),
    (
        "research/adaptive_page/owned_adaptive_buffer.hpp",
        13051,
        "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b",
        "cec30b6693aa1afd4bdfac9a5f2952f70fe691ffee2958fb72e45ea7f100f79d",
    ),
    (
        "research/adaptive_page/owned_adaptive_page.hpp",
        122892,
        "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd",
        "d1b07efc71f41c3245512486535a74951f7f872673ce01aba77ed7273775898e",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_gui_win32.cpp",
        20025,
        "def2bd49fff38e41460426c9143efeaaf1ae444620f4bcc69fa02f8fa411c73d",
        "e334260a2e64f274eafbc4c157317c0e3edd92320787e5cfb02d1ce55600d84b",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_harness.hpp",
        17153,
        "53114f7f90649c50028378deabbb695091b1e41a87b86e64d766751a81a12528",
        "da0aeb7870677a2b7a138a6fdd8926268408d31025499c4114840361481c36cf",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_main.cpp",
        2466,
        "6b6d35c06946b65d70d2a4d7cf4fc1f7b00dfc5dd85888ed181188f81f19e734",
        "ad6a14b24713ef327fe5373a9d9de391c67b3943b66f2099e220c72c586fddcd",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_view_model.hpp",
        11385,
        "80120479ca8155aea0bca5166799774853f3a0981fe26d943bbd636ea78711a3",
        "d21bef1ef4972bb829ad3e68025fd0a23638c71589ab312461e78c5460f6229c",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
        12152,
        "65f35607d6ed3017838f3a5644e21f2a9b92e8c83087911af546fead1873fa0a",
        "afb4c347e7e5d5f0dd1651c94e4bb15f0bcc2f3e5e9828585639a1a53cb1200a",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
        4322,
        "7352665cef9340fe3568b552cac2f75611e2d72ffeff50cd8bf1d5c674e6e313",
        "cd22f805ee15a5421742bde466caab19a4633b8f18ba5f9e5c738d8923f90d2b",
    ),
)
EDGES = (
    (
        "research/adaptive_page/owned_adaptive_arena.hpp",
        "owned_adaptive_buffer.hpp",
        "research/adaptive_page/owned_adaptive_buffer.hpp",
    ),
    (
        "research/adaptive_page/owned_adaptive_buffer.hpp",
        "owned_adaptive_page.hpp",
        "research/adaptive_page/owned_adaptive_page.hpp",
    ),
    ("research/adaptive_page/owned_adaptive_page.hpp", "adaptive_page.hpp", "research/adaptive_page/adaptive_page.hpp"),
    (
        "research/private_app_cpu/ram_private_cpu_gui_win32.cpp",
        "ram_private_cpu_worker_win32.hpp",
        "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_harness.hpp",
        "../adaptive_page/owned_adaptive_arena.hpp",
        "research/adaptive_page/owned_adaptive_arena.hpp",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_main.cpp",
        "ram_private_cpu_harness.hpp",
        "research/private_app_cpu/ram_private_cpu_harness.hpp",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_view_model.hpp",
        "ram_private_cpu_harness.hpp",
        "research/private_app_cpu/ram_private_cpu_harness.hpp",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
        "ram_private_cpu_view_model.hpp",
        "research/private_app_cpu/ram_private_cpu_view_model.hpp",
    ),
    (
        "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
        "ram_private_cpu_worker_bridge.hpp",
        "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
    ),
)
CONSOLE = "research/private_app_cpu/ram_private_cpu_main.cpp"
GUI = "research/private_app_cpu/ram_private_cpu_gui_win32.cpp"
CONSOLE_ROSTER = (
    "research/adaptive_page/adaptive_page.hpp",
    "research/adaptive_page/owned_adaptive_arena.hpp",
    "research/adaptive_page/owned_adaptive_buffer.hpp",
    "research/adaptive_page/owned_adaptive_page.hpp",
    "research/private_app_cpu/ram_private_cpu_harness.hpp",
    "research/private_app_cpu/ram_private_cpu_main.cpp",
)
GUI_ROSTER = (
    "research/adaptive_page/adaptive_page.hpp",
    "research/adaptive_page/owned_adaptive_arena.hpp",
    "research/adaptive_page/owned_adaptive_buffer.hpp",
    "research/adaptive_page/owned_adaptive_page.hpp",
    "research/private_app_cpu/ram_private_cpu_gui_win32.cpp",
    "research/private_app_cpu/ram_private_cpu_harness.hpp",
    "research/private_app_cpu/ram_private_cpu_view_model.hpp",
    "research/private_app_cpu/ram_private_cpu_worker_bridge.hpp",
    "research/private_app_cpu/ram_private_cpu_worker_win32.hpp",
)
MAX_BODY = 256 * 1024
TOTAL = 229011
MACROS = (
    "WIN32",
    "WIN64",
    "M_X64",
    "M_ARM64",
    "M_ARM64EC",
    "X86_64",
    "AARCH64",
    "MSCVER",
    "CLANG",
    "MINGW32",
    "MINGW64",
)


class Hold(ValueError):
    """Finite label, not a caller-provided message."""


@dataclass(frozen=True, slots=True)
class Body:
    path: str
    raw: bytes


def need(ok, code):
    if not ok:
        raise Hold(code)


def native(raw):
    return hashlib.sha256(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def strong(raw):
    return hashlib.sha256(raw).hexdigest()


def quote_target(path, include):
    # The only relative-parent edge is an exact declared source relation.
    # This function is purely lexical and does not resolve a filesystem.
    parts = path.split("/")[:-1]
    for part in include.split("/"):
        need(part != "" and part != ".", "QUOTE_SYNTAX")
        if part == "..":
            need(bool(parts), "QUOTE_ESCAPE")
            parts.pop()
        else:
            need(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) is not None, "QUOTE_SYNTAX")
            parts.append(part)
    return "/".join(parts)


def quote_edges(path, raw):
    found = []
    for line in raw.splitlines():
        if re.match(rb"^[ \t]*#[ \t]*include\b", line) is None:
            continue
        match = re.fullmatch(rb'[ \t]*#[ \t]*include[ \t]+(?:"([^"\r\n]+)"|<([^>\r\n]+)>)[ \t]*(?://[^\r\n]*)?', line)
        need(match is not None, "INCLUDE_SYNTAX")
        if match[1] is not None:
            include = match[1].decode("ascii")
            found.append((path, include, quote_target(path, include)))
    return found


def closure(entry, paths, edges):
    known = set(paths)
    need(entry in known, "ENTRY")
    seen = set()
    todo = [entry]
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        need(len(seen) <= len(paths), "CLOSURE_CAP")
        for a, _q, b in edges:
            if a == path:
                need(b in known, "QUOTE_MISSING")
                if b not in seen:
                    todo.append(b)
        need(len(todo) <= len(edges), "CLOSURE_WORK")
    return tuple(sorted(seen))


def verify_graph(bodies):
    """Frozen exact body identities, quoted source graph, no build authority."""
    need(type(bodies) is tuple and len(bodies) == len(PINS), "ROSTER")
    total = 0
    observed = []
    sizes = {}
    for body, (path, count, digest, object_id) in zip(bodies, PINS, strict=True):
        need(type(body) is Body and type(body.path) is str and body.path == path, "ROLE")
        need(type(body.raw) is bytes and 0 < len(body.raw) <= MAX_BODY and len(body.raw) == count, "EXTENT")
        total += count
        need(total <= TOTAL, "TOTAL")
        need(strong(body.raw) == digest and native(body.raw) == object_id, "BODY_PIN")
        sizes[path] = count
        observed.extend(quote_edges(path, body.raw))
        need(len(observed) <= len(EDGES), "QUOTE_CAP")
    need(total == TOTAL and tuple(sorted(observed)) == EDGES, "QUOTE_GRAPH")
    paths = tuple(sizes)
    console = closure(CONSOLE, paths, EDGES)
    gui = closure(GUI, paths, EDGES)
    need(console == CONSOLE_ROSTER and gui == GUI_ROSTER and set(console) | set(gui) == set(paths), "TARGET_GRAPH")
    return {
        "sourceRoles": len(paths),
        "sourceBytes": total,
        "quotedEdges": len(EDGES),
        "consoleRoles": len(console),
        "consoleBytes": sum(sizes[p] for p in console),
        "guiRoles": len(gui),
        "guiBytes": sum(sizes[p] for p in gui),
        "sharedRoles": len(set(console) & set(gui)),
        "head": HEAD,
        "tree": TREE,
        "ownerTitle": "UNASSESSED",
        "commercialRights": "UNASSESSED",
        "buildAuthority": "UNADMITTED",
        "invocationAuthorized": False,
        "productActivation": False,
    }


def macro_shape(raw, route):
    """A lexical preprocessor output shape; no stock or caller authority."""
    need(type(route) is str and route in ("MSVC_X64", "LLVM_MINGW_X64"), "MACRO_ROUTE")
    need(type(raw) is bytes and 0 < len(raw) <= 4096, "MACRO_EXTENT")
    data = raw.replace(b"\r\n", b"\n")
    need(b"\r" not in data and b"\0" not in data and all(c < 128 for c in data), "MACRO_ASCII")
    lines = [line.strip(b" \t") for line in data.split(b"\n") if line.strip(b" \t")]
    need(
        len(lines) == len(MACROS) + 2 and lines[0] == b"FLITZ_PROBE_BEGIN_V1" and lines[-1] == b"FLITZ_PROBE_END_V1",
        "MACRO_ROSTER",
    )
    bits = {}
    for name, line in zip(MACROS, lines[1:-1], strict=True):
        prefix = ("FLITZ_MACRO_" + name + "_").encode("ascii")
        need(line in (prefix + b"0", prefix + b"1"), "MACRO_ROW")
        bits[name] = line[-1] == 49
    guard = bits["WIN32"] and bits["WIN64"] and bits["M_X64"] and not bits["M_ARM64"] and not bits["M_ARM64EC"]
    route_shape = (
        (bits["MSCVER"] and not bits["CLANG"] and not bits["MINGW32"] and not bits["MINGW64"] and not bits["AARCH64"])
        if route == "MSVC_X64"
        else (
            bits["CLANG"]
            and bits["MINGW32"]
            and bits["MINGW64"]
            and bits["X86_64"]
            and not bits["AARCH64"]
            and not bits["MSCVER"]
        )
    )
    return {
        "route": route,
        "lexicalExistingGuardX64": bool(guard),
        "lexicalRouteShape": bool(route_shape),
        "state": "MACRO_SHAPE_COMPATIBLE_ONLY" if guard and route_shape else "HOLD_MACRO_SHAPE",
        "stockIdentity": "UNASSESSED",
        "abi": "UNASSESSED",
        "commercialRights": "UNASSESSED",
        "invocationAuthorized": False,
        "compiled": False,
        "productActivation": False,
    }
