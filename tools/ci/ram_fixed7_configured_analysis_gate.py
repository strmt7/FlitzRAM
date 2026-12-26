"""Original distinct single public owner push gate for configured fixed-seven analysis."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import resource
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = "strmt7/FlitzRAM"
WORKFLOW = ".github/workflows/flitz-ram-fixed7-configured-analysis-pulse.yml"
BEFORE = "5c769db9132ec1c71c9d5841e0aa80bde306412a2d8b58df25cf3ee1ea65bbe0"
BEFORE_TREE = "4748675df90279ba1449d7c24a5ef927c1c441b130b90c62ddfc955e03d046f4"
SCHEMA = "flitz-ram-fixed7-configured-analysis-pulse/1"
CAP = 4 * 1024 * 1024
ZERO = "0" * 64
PYTHON = Path("/usr/bin/python3.12")
PYTHON_SHA = "e50d468e8b0adfb05733f5b87b3cff34829c4a8c1aea50c865aa8bdfe4bb150f"
GIT = Path("/usr/bin/git")
GIT_VERSION = b"git version 2.56.1\n"
PATHS = {
    ".gitattributes": "713c64ebd6877e60c0678bfac3f33b3255060270ef312659c664a1482b85bbe4",
    ".github/workflows/flitz-ram-fixed7-configured-analysis-pulse.yml": "0000000000000000000000000000000000000000000000000000000000000000",
    "LICENSING.md": "2f373cffc17545d7f197886d182a878420f442b51d7e247f60cadcc2a442e689",
    "tools/ci/ram_fixed7_configured_analysis_actor.py": "0000000000000000000000000000000000000000000000000000000000000000",
    "tools/ci/ram_fixed7_configured_analysis_gate.py": "0000000000000000000000000000000000000000000000000000000000000000",
    "tools/ci/ram_fixed7_configured_analysis_plan.py": "0000000000000000000000000000000000000000000000000000000000000000",
    "tools/ci/ram_fixed7_configured_analysis_runner.py": "0000000000000000000000000000000000000000000000000000000000000000",
    "tools/ci/test_ram_fixed7_configured_analysis_gate.py": "0000000000000000000000000000000000000000000000000000000000000000",
    "tools/ci/test_ram_fixed7_configured_analysis_plan.py": "0000000000000000000000000000000000000000000000000000000000000000",
}
SOURCE_PATHS = set(PATHS) | {
    ".github/workflows/flitz-ram-fixed7-configure-pulse.yml",
    "research/adaptive_page/adaptive_page.hpp",
    "research/adaptive_page/adaptive_page_contract.cpp",
    "research/adaptive_page/gpu_compact_predecessor.hpp",
    "research/adaptive_page/gpu_compact_predecessor_contract.cpp",
    "research/adaptive_page/link_peer.cpp",
    "research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp",
    "research/adaptive_page/owned_adaptive_arena.hpp",
    "research/adaptive_page/owned_adaptive_arena_contract.cpp",
    "research/adaptive_page/owned_adaptive_buffer.hpp",
    "research/adaptive_page/owned_adaptive_buffer_contract.cpp",
    "research/adaptive_page/owned_adaptive_page.hpp",
    "research/adaptive_page/owned_adaptive_page_contract.cpp",
    "tools/ci/clang_known_calibration.py",
    "tools/ci/clang_l0_dependency_report.py",
    "tools/ci/clang_ram_direct_analyzer.py",
    "tools/ci/clang_ram_direct_enrollment.json",
    "tools/ci/clang_ram_direct_material.py",
    "tools/ci/clang_ram_publisher_tools.py",
    "tools/ci/clang_sarif_observation.py",
    "tools/ci/fixed7_configure_receipt.py",
    "tools/ci/ram_fixed7_configure/CMakeLists.txt",
    "tools/ci/ram_fixed7_configure_actor.py",
    "tools/ci/ram_fixed7_public_pulse.py",
    "tools/ci/ram_fixed7_stock_transport.py",
    "tools/ci/test_fixed7_configure_receipt.py",
    "tools/ci/test_ram_fixed7_public_pulse.py",
}
# Exact 34 fixed source bodies. Gate/workflow native identities bind the
# reviewed source change itself without cyclic self-pins.
FIXED = {
    ".gitattributes": (
        5933, "d6d574bd3cd13608e38127e77a5fccb1a0b91bb606a5f1818c9c7cd4ee8cb04f",
        "f04a7d951bcf4beea631fa2ee698609c7880cf46985a8b048404105faf998de1",
    ),
    ".github/workflows/flitz-ram-fixed7-configure-pulse.yml": (
        7927, "56d8073d330296197467c4dcb40b02ef8680f2b809b785869e16853fdbc81132",
        "aebdc39ad7ca457bd82a8d782a26d58d8deceec3ce1ea9e3a42159fbb4495b92",
    ),
    "LICENSING.md": (
        26729, "010084ac8fc949c41afca8b00edb49025394bac4d24d15de6a7765e7bc91b0b8",
        "3dcaf21db35739f8e6a977ca6bf1395d7691f42158efa93d1f8accf9b0ef7fd4",
    ),
    "research/adaptive_page/adaptive_page.hpp": (
        12501, "66cd1e8339e6b7d66c6b940c4337a904ddbd1caa303eab2dd9e3b2638b5857a8",
        "e2b1df5a1988b23729718d82b203d9e0736b09d03122e06435373b430f6266a9",
    ),
    "research/adaptive_page/adaptive_page_contract.cpp": (
        6146, "c12b30347086667cb6dd4eebdeffba3ebae98a5684bf3c4eb58397ac5831400d",
        "062dc3240341ffa1a24b0bf927a1a38389b0860a48c5e987aea4d428d7f2caa7",
    ),
    "research/adaptive_page/gpu_compact_predecessor.hpp": (
        9504, "9994f36bfa8c01718e69e4c0a7e77fbfaef10462861cae6253f770699433d06f",
        "d9b82d28bd53d0c5718b2234b37c34ebc4162b8ee865f1679f8a85bed9bfb51f",
    ),
    "research/adaptive_page/gpu_compact_predecessor_contract.cpp": (
        10479, "245318b1308fedabf7588531c7d9e49597fb653791dbc8b5ab4447d5baca43b4",
        "3566ac0e0ced711684308f207cdf65bc2aa8b8817fc8dd67c26b1d157c56e7f1",
    ),
    "research/adaptive_page/link_peer.cpp": (
        354, "95ca9ee5c83db232ed96448e5bdc13bffd55463e0880a2caa8a2b43e760181c8",
        "5cbd05ff460b7fbe3ce4d2da5a07dce5b7b96192f35542a34155714957f0b255",
    ),
    "research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp": (
        23299, "6a03f2a5dc062558e0257a3d24ae24b484b14a244147d2431f2ecdfb811cb50a",
        "7fd34f46d4e54b85369ea56024a30f24e13c6faf43abd9f866df18e2df542c7b",
    ),
    "research/adaptive_page/owned_adaptive_arena.hpp": (
        13064, "2851f2a9956775551936722f00d269736035df136949e99829c88cd921ab4f78",
        "d67ac631ffd10c3319004c95217249637b531a978c4609e20816f886a251cf79",
    ),
    "research/adaptive_page/owned_adaptive_arena_contract.cpp": (
        10746, "9da17e988c661e82418111678989efb270f7fc8170faa23a3c900e40ba5218ec",
        "0c6b7e1ffceb68b2fae4b55552b69bad557a924261a1602967f5785e21d12599",
    ),
    "research/adaptive_page/owned_adaptive_buffer.hpp": (
        13051, "5802df0fc9d52a094521f831e35ee3710d2bbee4b9406ce51106fe118ca4586b",
        "cec30b6693aa1afd4bdfac9a5f2952f70fe691ffee2958fb72e45ea7f100f79d",
    ),
    "research/adaptive_page/owned_adaptive_buffer_contract.cpp": (
        9029, "daf375eff1d41d7ec796e9a675f2b03a36335aed279d5079cce3f3f01cbbb80d",
        "47a65edebd645b114cc4412a29f6f5af63a8420295acdc8286c4ae7ca56d6f27",
    ),
    "research/adaptive_page/owned_adaptive_page.hpp": (
        122892, "5d45e4263caccfcb6b5078176119b3eda16736abf6de8851ad63aa1f568b18bd",
        "d1b07efc71f41c3245512486535a74951f7f872673ce01aba77ed7273775898e",
    ),
    "research/adaptive_page/owned_adaptive_page_contract.cpp": (
        73677, "213c8076e59fcbd07f765c466dbfc5f3ffec0df27d6cc3a591cefda689bb5c45",
        "902ede6c4b21e08e6c3d2c3fdb881cd0a8e89c5d5638c2c86d9983d39a92abd4",
    ),
    "tools/ci/clang_known_calibration.py": (
        58410, "698f26098ac97ae267196b50def353f3206c2e31b940944d2c25da87c6860373",
        "711bd2cf5132cbcb6f767d2f176d4a1d95332f9bab8678914fc6390da38ed386",
    ),
    "tools/ci/clang_l0_dependency_report.py": (
        15773, "f8f8dbe7c028e17a797bfe94dddd46711f3413f295df543ea3faaa36490afdf7",
        "a2545e79f3f3eab9ff4ebabb8282794f52be7eb744fb59cac4e694a1d664258c",
    ),
    "tools/ci/clang_ram_direct_analyzer.py": (
        42497, "0fd9dea05581e0bd64ed393bf05be8c1e060262d87255a9f68a997e0b0a8fe7f",
        "f1a7d006061448d01ea1f67d5aaaa851d1e12093dd83a142a46a12a533d0c075",
    ),
    "tools/ci/clang_ram_direct_enrollment.json": (
        13070, "49a8b0e38a0570a4513a0cce74a42110ebfee2cf08ef51b91fb0b769e273c229",
        "f1f91a49cebd67d8a2e545265cf601f1bdb1530839ae5c04ab36037cc7961408",
    ),
    "tools/ci/clang_ram_direct_material.py": (
        15131, "5c8be23711321cbb0922f508e9b42725b55254819a6c532c0d395d5b4a69d4ef",
        "f76f367507755ce8da1d39695add858ab5932b31552edb796420ad612b4aeda1",
    ),
    "tools/ci/clang_ram_publisher_tools.py": (
        13102, "cd9f328aa9aa9e9b94674342b0982c34ae393a87e524ff5fbfaa904989eb2aca",
        "a1fbaeb0205cc65354c57f49e01e213d484f1da99859b1ce5ecd34601ae3c779",
    ),
    "tools/ci/clang_sarif_observation.py": (
        10511, "b2bd89cd7dda5cb2294a7b821b4ec428dbb076ce86161e970a321c4fded742d6",
        "2a3841955a28f977e6f3a00667e7045839d720dd29fd66a3775c98deb91cbf7f",
    ),
    "tools/ci/fixed7_configure_receipt.py": (
        21193, "ba21992435b4ffbac92dfafc1cc0e6700dd8accd1d96f348f61923bc81bb1f64",
        "aa13dd514533f2534b59021cebe4e54806fb3adf4fcf6e6cbd2e1ca287ef63cd",
    ),
    "tools/ci/ram_fixed7_configure/CMakeLists.txt": (
        6969, "4eaeee1a5e3e4be225886dcd9d65692ffa19e8bb518834db6d0186a36945a2e8",
        "16cd9fac71c5c86e80d02cbf105b585c67b6e181990d963843a258a58a7b2b75",
    ),
    "tools/ci/ram_fixed7_configure_actor.py": (
        53066, "2bfe1af2f19446ec91df9ed2e63980f745264ce5215f95ed4075894b6f773066",
        "54a03984d0b07613b2bc0e5550c110f8e1371c7d61d378f2964ac7daf0459056",
    ),
    "tools/ci/ram_fixed7_configured_analysis_actor.py": (
        63095, "dd72f95fe89e32b6a932b67df07b760d94ed0d38e7efa23fdf5b9cdf97e84f92",
        "529e7ec603fe913111d0b0bd25e0a853f9d86935ced7c16aa5a897197519a67c",
    ),
    "tools/ci/ram_fixed7_configured_analysis_plan.py": (
        7816, "1487f9f88fe7b881f55d666a8b94aad892d7e05a5a2479d91a343380de3b0bd9",
        "8a8f1fcffb41732f64ec2b049c65e22d146cb61d39ac5e35e339bb3a8f84dbb3",
    ),
    "tools/ci/ram_fixed7_configured_analysis_runner.py": (
        33744, "f25160a54dde50765a753aa5f8309c58ca9b8cca15580f33a0b3a60eadc0910b",
        "45abfc07d476a9a98a4c42c85f2c641a7b6f56c29ea328ab766aa6e67da07f28",
    ),
    "tools/ci/ram_fixed7_public_pulse.py": (
        25861, "d9965b0ec89fe7e4ed6950b876bfe97064a86c328bcae2887ae7bdae2f029136",
        "136af38d2f0f0f8fc9aa4082ea6376e23090733afc2beccd107f5344d2009aee",
    ),
    "tools/ci/ram_fixed7_stock_transport.py": (
        14004, "fd4fc8096082855b91f94c98ec94e5cb9cbb9a38f32c98814e414a92b67e1565",
        "68b224348f7a618d9ff93af11adb5068b1de6f59bb96869563901208c162acf9",
    ),
    "tools/ci/test_fixed7_configure_receipt.py": (
        19907, "bf4b3017b2f2f6e3ce6fa4ace370e63560bbbba504712e17197b5129e092a86b",
        "1dc5894b2f74f0262829969202ef62271fc76d36ed6904b152e0860abbac5260",
    ),
    "tools/ci/test_ram_fixed7_configured_analysis_gate.py": (
        14160, "8d9f5f4ea5a5f2701487bd2390c4eb69d7269af50674e8ea8ea001c2bba662a6",
        "a68dc83c340c19e66c28188b053211c990078e33bf79da60c64af76f94b86a94",
    ),
    "tools/ci/test_ram_fixed7_configured_analysis_plan.py": (
        10789, "8e7c2c4e41a403032818486420c394618cb4f0ac0eb4dd6c27598aed81346582",
        "a62a7b0f932a006efa2490bd7d76c01e133b827dc0c287adca0c5348dfdf2ac6",
    ),
    "tools/ci/test_ram_fixed7_public_pulse.py": (
        13432, "fefe37280d687016cdd02bed5e7fdeb8c97154a127888d7ae4122ff521a24a7c",
        "38123e9f0e02559245f7fbb5d7deae4b121a84128255dcae81db8dfd99d30164",
    ),
}

class Hold(ValueError):
    """Fixed typed admission refusal."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def oid(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def native(kind, raw):
    need(kind in (b"blob", b"commit", b"tree") and type(raw) is bytes and len(raw) <= CAP, "native-object")
    return hashlib.sha256(kind + b" " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def strict_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "event-extent")

    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, "event-duplicate")
            value[key] = item
        return value

    def finite(text):
        value = float(text)
        need(math.isfinite(value), "event-number")
        return value

    def invalid(_value):
        raise Hold("event-number")

    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                           parse_float=finite, parse_constant=invalid)
    except Hold:
        raise
    except (UnicodeError, ValueError, RecursionError):
        raise Hold("event-json") from None
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        need(depth <= 32 and count + len(pending) <= 200000, "event-tree")
        if type(item) is dict:
            need(all(len(key) <= 1024 for key in item), "event-tree")
            need(len(item) <= 200000 - count - len(pending), "event-tree")
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            need(len(item) <= 200000 - count - len(pending), "event-tree")
            pending.extend((child, depth + 1) for child in item)
    return value


def event_claim(raw, head, before):
    value = strict_json(raw)
    need(type(value) is dict and oid(head) and oid(before)
         and head not in (before, ZERO) and before != ZERO, "event-shape")
    repo = value.get("repository")
    need(type(repo) is dict and repo.get("full_name") == REPO and repo.get("visibility") == "public"
         and repo.get("private") is False and type(repo.get("owner")) is dict
         and repo["owner"].get("login") == "strmt7", "event-repository")
    need(value.get("ref") == "refs/heads/main" and value.get("before") == before
         and value.get("after") == head, "event-transition")
    need(all(value.get(key) is False for key in ("created", "deleted", "forced")), "event-flags")
    commits, last = value.get("commits"), value.get("head_commit")
    need(type(commits) is list and len(commits) == 1 and type(commits[0]) is dict
         and type(last) is dict, "event-singleton")
    need(all(row.get("id") == head and row.get("distinct") is True for row in (commits[0], last)), "event-identity")
    # Independently validated local fields only; unrelated event members and
    # JSON serialization are out of scope. Raw local evidence is retained separately.
    fields = (
        "flitz-ram-fixed7-configured-analysis-event-authority/1",
        "repository=" + repo["full_name"],
        "visibility=" + repo["visibility"],
        "private=" + str(repo["private"]).lower(),
        "owner=" + repo["owner"]["login"],
        "ref=" + value["ref"],
        "before=" + value["before"],
        "after=" + value["after"],
        "created=" + str(value["created"]).lower(),
        "deleted=" + str(value["deleted"]).lower(),
        "forced=" + str(value["forced"]).lower(),
        "commit_count=" + str(len(commits)),
        "commit_id=" + commits[0]["id"],
        "commit_distinct=" + str(commits[0]["distinct"]).lower(),
        "head_commit_id=" + last["id"],
        "head_commit_distinct=" + str(last["distinct"]).lower(),
    )
    body = ("\n".join(fields) + "\n").encode("ascii")
    need(0 < len(body) <= 1024, "event-authority-extent")
    return {"head": head, "before": before, "authority": hashlib.sha256(body).hexdigest()}


def context(environment):
    head = environment.get("GITHUB_SHA")
    need(oid(head) and head not in (BEFORE, ZERO), "context-head")
    expected = {
        "GITHUB_EVENT_NAME": "push", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": "strmt7", "GITHUB_TRIGGERING_ACTOR": "strmt7", "GITHUB_JOB": "qualify-fixed7-configured-analysis",
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
        "GITHUB_WORKFLOW_SHA": head, "EXPECTED_HEAD": head, "REPOSITORY_PRIVATE": "false",
    }
    need(all(environment.get(key) == value for key, value in expected.items()), "context-fixed")
    need("GH_TOKEN" not in environment and "GITHUB_TOKEN" not in environment, "context-token")
    run = environment.get("GITHUB_RUN_ID")
    need(type(run) is str and re.fullmatch(r"[1-9][0-9]{0,19}", run) is not None, "context-run")
    return head, run


def commit_fields(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "commit-extent")
    header, separator, _message = raw.partition(b"\n\n")
    rows = header.split(b"\n")
    need(separator == b"\n\n" and len(rows) >= 2 and len(rows) <= 1024
         and re.fullmatch(rb"tree [a-f0-9]{64}", rows[0]) is not None
         and sum(row.startswith(b"tree ") for row in rows) == 1, "commit-header")
    parents = []
    for row in rows[1:]:
        if not row.startswith(b"parent "):
            break
        need(re.fullmatch(rb"parent [a-f0-9]{64}", row) is not None, "commit-parent")
        parents.append(row[7:].decode("ascii"))
    need([row for row in rows[1:] if row.startswith(b"parent ")]
         == [b"parent " + p.encode("ascii") for p in parents], "commit-parent")
    return rows[0][5:].decode("ascii"), parents


def tree_fields(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "tree-extent")
    position = 0
    names = set()
    order = []
    while position < len(raw):
        space = raw.find(b" ", position, min(len(raw), position + 8))
        nul = raw.find(b"\0", position, min(len(raw), position + 1024))
        need(position < space < nul and nul + 33 <= len(raw), "tree-row")
        mode, name, identifier = raw[position:space], raw[space + 1:nul], raw[nul + 1:nul + 33]
        need(mode in (b"40000", b"100644", b"100755") and name not in (b"", b".", b"..")
             and b"/" not in name and name not in names and identifier != bytes(32), "tree-row")
        names.add(name)
        order.append(name + (b"/" if mode == b"40000" else b""))
        position = nul + 33
        need(len(order) <= 16384, "tree-count")
    need(position == len(raw) and order == sorted(order), "tree-order")
    return len(order)


def join_commits(current, previous, current_tree, previous_tree, head, before, expected_old_tree):
    need(oid(head) and oid(before) and oid(expected_old_tree) and head not in (before, ZERO)
         and before != ZERO and native(b"commit", current) == head
         and native(b"commit", previous) == before, "commit-native")
    tree, parents = commit_fields(current)
    old_tree, _old_parents = commit_fields(previous)
    need(parents == [before] and old_tree == expected_old_tree and tree not in (old_tree, ZERO), "commit-link")
    tree_fields(current_tree)
    tree_fields(previous_tree)
    need(native(b"tree", current_tree) == tree and native(b"tree", previous_tree) == old_tree, "tree-native")
    return tree


def diff_rows(raw, expected=PATHS):
    need(type(raw) is bytes and 0 < len(raw) <= 16384 and raw.endswith(b"\0"), "diff-extent")
    items = raw[:-1].split(b"\0")
    need(len(items) == 2 * len(expected), "diff-count")
    result = {}
    for meta, path_raw in zip(items[::2], items[1::2]):
        match = re.fullmatch(rb":(000000|100644) (100644) ([a-f0-9]{64}) ([a-f0-9]{64}) ([AM])", meta)
        need(match is not None, "diff-row")
        try:
            path = path_raw.decode("ascii", "strict")
        except UnicodeError:
            raise Hold("diff-path") from None
        need(path in expected and path not in result, "diff-path")
        old_mode, _new_mode, old, new, status = (item.decode("ascii") for item in match.groups())
        need(old == expected[path] and new not in (old, ZERO)
             and ((old == ZERO and status == "A" and old_mode == "000000")
                  or (old != ZERO and status == "M" and old_mode == "100644")), "diff-identity")
        result[path] = (old, new, status)
    need(set(result) == set(expected), "diff-roster")
    return result


def source_native_for(path, changed, fixed):
    if path in PATHS:
        return changed[path][1]
    need(path in SOURCE_PATHS and path in fixed, "source-unchanged-pin")
    return fixed[path][2]


def source_receipt(bodies, changed, fixed=FIXED):
    need(set(bodies) == SOURCE_PATHS and set(changed) == set(PATHS), "source-roster")
    rows = []
    total = 0
    for path in sorted(SOURCE_PATHS):
        raw = bodies[path]
        need(type(raw) is bytes and 0 < len(raw) <= 512 * 1024
             and b"\0" not in raw and b"\r" not in raw, "source-extent")
        total += len(raw)
        need(total <= 1024 * 1024, "source-extent")
        digest = hashlib.sha256(raw).hexdigest()
        identifier = native(b"blob", raw)
        need(identifier == source_native_for(path, changed, fixed), "source-native")
        if path in fixed:
            need((len(raw), digest, identifier) == fixed[path], "source-pin")
        rows.append(f"{path}\t100644\t{len(raw)}\t{digest}\t{identifier}\n")
    return hashlib.sha256("".join(rows).encode("ascii")).hexdigest()


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def root_path(path):
    item = Path(path)
    need(item.is_absolute() and item != Path("/") and item.resolve(strict=True) == item
         and item.is_dir() and not item.is_symlink(), "root-path")
    return item


def held_read(path, cap, single=True):
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and (not single or info.st_nlink == 1) and 0 <= info.st_size <= cap, "file-custody")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
        raw = stream.read(info.st_size + 1)
        need(stamp(os.fstat(stream.fileno())) == stamp(info), "file-custody")
    need(len(raw) == info.st_size and stamp(path.lstat()) == stamp(info), "file-custody")
    return raw, stamp(info)


def stock(path, expected=None):
    info = path.lstat()
    need(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022 and bool(info.st_mode & 0o111)
         and not os.access(path, os.W_OK), "stock-protected")
    raw, mark = held_read(path, 32 * 1024 * 1024, False)
    digest = hashlib.sha256(raw).hexdigest()
    need(mark == stamp(info) and (expected is None or digest == expected), "stock-pin")
    return {"bytes": len(raw), "sha256": digest, "stamp": mark}


def retired(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    return False


def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (CAP, CAP))
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))


def git_read(args, workspace, home, work, label):
    argv = [str(GIT), "-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
            "-c", "credential.helper=", "--no-replace-objects", "--no-optional-locks", *args]
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(work), "LC_ALL": "C", "LANG": "C",
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
    out, err = work / (label + ".stdout"), work / (label + ".stderr")
    rc = None
    normal = True
    with out.open("xb") as stdout, err.open("xb") as stderr:
        proc = subprocess.Popen(argv, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True,
                                preexec_fn=child_limits)
        try:
            rc = proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            normal = False
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
            rc = proc.wait(timeout=10)
        need(type(rc) is int and retired(proc.pid), "git-retirement")
    need(normal and rc == 0, "git-terminal")
    raw, _mark = held_read(out, CAP)
    errors, _errmark = held_read(err, CAP)
    need(not errors, "git-stream")
    return raw, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "rc": 0, "retired": True}


def write_output(path, temporary, receipt):
    need(path.is_absolute() and path.is_relative_to(temporary) and path.resolve(strict=True) == path, "output-path")
    fields = ("schema", "run", "attempt", "head", "before", "tree", "before_tree",
              "event_raw", "event_authority", "diff", "source")
    need(set(receipt) == set(fields), "output-fields")
    need(receipt["schema"] == SCHEMA and receipt["attempt"] == "1"
         and re.fullmatch(r"[1-9][0-9]{0,19}", receipt["run"]) is not None
         and all(oid(receipt[key]) for key in fields[3:]), "output-values")
    body = "".join(f"{key}={receipt[key]}\n" for key in fields).encode("ascii")
    need(len(body) < 2048, "output-extent")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid()
         and not before.st_mode & 0o022 and before.st_size == 0, "output-custody")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(stamp(os.fstat(fd)) == stamp(before), "output-custody")
        need(os.write(fd, body) == len(body), "output-write")
        os.fsync(fd)
        current = os.fstat(fd)
        need(current.st_dev == before.st_dev and current.st_ino == before.st_ino
             and current.st_size == len(body) and stamp(path.lstat()) == stamp(current), "output-repeat")
    finally:
        os.close(fd)


def main():
    need(len(sys.argv) == 1 and sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and sys.version_info[:3] == (3, 12, 3)
         and Path(sys.executable).resolve(strict=True) == PYTHON, "python-context")
    head, run = context(os.environ)
    workspace = root_path(os.environ["GITHUB_WORKSPACE"])
    temporary = root_path(os.environ["RUNNER_TEMP"])
    need(not workspace.is_relative_to(temporary) and not temporary.is_relative_to(workspace)
         and (workspace / ".git").is_dir() and not (workspace / ".git").is_symlink(), "workspace-context")
    event = Path(os.environ["GITHUB_EVENT_PATH"])
    need(event.is_absolute() and event.is_relative_to(temporary), "event-path")
    event_raw, event_mark = held_read(event, CAP)
    need(event_mark[4] == os.geteuid() and not event_mark[3] & 0o022, "event-custody")
    event_authority = event_claim(event_raw, head, BEFORE)["authority"]
    py, git = stock(PYTHON, PYTHON_SHA), stock(GIT)
    work = Path(tempfile.mkdtemp(prefix="flitz-ram-fixed7-configured-analysis-pulse-", dir=temporary))
    home = work / "home"
    home.mkdir(mode=0o700)
    receipts = []

    def one(label, args):
        value, row = git_read(args, workspace, home, work, label)
        receipts.append(row)
        return value

    need(one("git-version", ["--version"]) == GIT_VERSION, "git-version")
    need(one("format", ["rev-parse", "--show-object-format=storage"]) == b"sha256\n", "git-format")
    need(one("head", ["rev-parse", "--verify", "HEAD"]) == (head + "\n").encode("ascii"), "git-head")
    current = one("current-commit", ["cat-file", "commit", head])
    previous = one("previous-commit", ["cat-file", "commit", BEFORE])
    tree, _parents = commit_fields(current)
    current_tree = one("current-tree", ["cat-file", "tree", tree])
    previous_tree = one("previous-tree", ["cat-file", "tree", BEFORE_TREE])
    need(join_commits(current, previous, current_tree, previous_tree, head, BEFORE, BEFORE_TREE) == tree, "git-tree")
    changed_raw = one("changed", ["diff-tree", "--no-commit-id", "--raw", "-z", "-r", "--no-renames",
                                  "--no-ext-diff", "--no-textconv", "--no-abbrev", BEFORE, head])
    changed = diff_rows(changed_raw)
    bodies, marks = {}, {}
    for ordinal, path in enumerate(sorted(SOURCE_PATHS)):
        body = one(f"source-{ordinal}", ["cat-file", "blob", source_native_for(path, changed, FIXED)])
        held, mark = held_read(workspace / path, 512 * 1024)
        need(body == held and mark[4] == os.geteuid() and not mark[3] & 0o022, "source-custody")
        bodies[path], marks[path] = body, mark
    source = source_receipt(bodies, changed)
    need(len(FIXED) == 34 and len(receipts) == 44 and held_read(event, CAP) == (event_raw, event_mark)
         and stock(PYTHON, PYTHON_SHA) == py and stock(GIT) == git, "repeat-stock")
    for path in SOURCE_PATHS:
        need(held_read(workspace / path, 512 * 1024) == (bodies[path], marks[path]), "repeat-source")
    receipt = {"schema": SCHEMA, "run": run, "attempt": "1", "head": head, "before": BEFORE, "tree": tree,
               "before_tree": BEFORE_TREE, "event_raw": hashlib.sha256(event_raw).hexdigest(),
               "event_authority": event_authority, "diff": hashlib.sha256(changed_raw).hexdigest(),
               "source": source}
    write_output(Path(os.environ["GITHUB_OUTPUT"]), temporary, receipt)
    print("FLITZ_RAM_CONFIGURED_ANALYSIS_PUBLIC_PULSE_ADMITTED paths=9 source_rows=36 stock_git_reads=44 "
          "public=YES attempt=1 publisher=NO compiler=NO", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Hold as error:
        print("FLITZ_RAM_CONFIGURED_ANALYSIS_PUBLIC_PULSE_HOLD predicate=" + error.args[0], flush=True)
        raise SystemExit(78) from None
    except (OSError, KeyError, ValueError, subprocess.SubprocessError, RecursionError):
        print("FLITZ_RAM_CONFIGURED_ANALYSIS_PUBLIC_PULSE_HOLD predicate=fixed-runtime", flush=True)
        raise SystemExit(78) from None
