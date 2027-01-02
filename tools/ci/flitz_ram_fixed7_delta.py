"""Pure Fixed7 distinct-run same-push receipt verifier, source only."""
import base64
import hashlib
import json
import io
import math
import zipfile
import zlib
import re
import struct

MIB = 1024 * 1024
CAP = 16 * MIB
CAMPAIGN_CAP = 512 * MIB
LINE_CAP = 2_000_000
LIVE_LEAF_CAP = 1024
LIVE_DIRECTORY_CAP = 96  # includes the Git root
LIVE_COMPONENT_CAP = 8
LIVE_COMPONENT_BYTES = 96
LIVE_TREE_BODY_CAP = 128 * 1024
DURABLE_ARCHIVE_CAP = 64 * MIB
DURABLE_MEMBERS = ("ordinary-index.json", "ordinary-source-inventory.json", "ordinary-line-union.json", "ordinary-line-union.receipt.json")
REPO = "strmt7/FlitzRAM"
REPO_ID = 1519938174
ACTUAL_SCHEMA = "flitz-RAM-fixed7-Clang22-original-object-zero-actual-v1"
PLAN_SCHEMA = "flitz-RAM-fixed7-Clang22-object-zero-compatible-scope-v1"
HEAD = re.compile(r"[0-9a-f]{40}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
PATH = re.compile(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*\Z")
LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\Z")
IMAGES = ('20261214.36.1','20261220.41.1')


class Refusal(ValueError):
    """Finite source-only refusal label."""


def need(ok, label):
    if not ok:
        raise Refusal(label)


def exact(value, keys, label):
    need(type(value) is dict and set(value) == set(keys.split()), label)


def safe_path(path):
    need(type(path) is str and PATH.fullmatch(path) is not None
         and len(path) <= 512 and all(x not in (".", "..") for x in path.split("/")),
         "path")
    return path


def wire(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin4(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP, "pin-body-extent")
    framed = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    return [len(raw), digest(raw), hashlib.sha1(framed, usedforsecurity=False).hexdigest(), digest(framed)]


def hex_identity(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and value != "0"*len(value)


def pin_shape(pin):
    need(type(pin) is list and len(pin) == 4 and type(pin[0]) is int
         and 0 < pin[0] <= CAP
         and all(hex_identity(pin[i], HEAD if i == 2 else SHA) for i in (1, 2, 3)), "pin-shape")
    return pin


def exact_pin(raw, expected):
    need(pin4(raw) == pin_shape(expected), "pin-equality")


def sealed(raw, expected):
    exact_pin(raw, expected)
    value = decode_json(raw)
    need(type(value) is dict and wire(value) == raw, "canonical-document")
    return value



def uint(v):
    return type(v) is int and 0 <= v < 2**63


def nat(v):
    return uint(v) and v > 0


def decode_json(raw):
    need(type(raw) is bytes and 0 < len(raw) <= CAP and raw.endswith(b"\n"), "document-bound")
    def pairs(items):
        d = {}
        for k, v in items:
            need(k not in d, "document-duplicate")
            d[k] = v
        return d
    def bad(_):
        raise Refusal("document-nonfinite")
    def integer(token):
        need(0 < len(token) <= 20 and token.isascii() and token.isdecimal(), "document-integer")
        value = int(token)
        need(0 <= value < 2**64, "document-integer")
        return value
    def decimal(token):
        need(len(token) <= 32 and not token.startswith("-"), "document-float")
        value = float(token)
        need(math.isfinite(value) and 0 <= value <= 8, "document-float")
        return value
    try:
        value = json.loads(raw.decode("ascii", "strict"), object_pairs_hook=pairs,
                           parse_constant=bad, parse_int=integer, parse_float=decimal)
        need(type(value) is dict and wire(value) == raw, "document-canonical")
    except Refusal:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise Refusal("document-grammar") from exc
    # Finite numeric load is admitted only at the two original per-object
    # capacity observations. Other fields, including pins/line IDs, stay integral.
    seen = 0
    def geometry(item, path=()):
        nonlocal seen
        seen += 1
        need(seen <= 2_000_000 and len(path) <= 32, "document-structure-cap")
        if type(item) is float:
            need(len(path) == 5 and path[0] == "objects" and type(path[1]) is int
                 and 0 <= path[1] < 7 and path[2] in ("compile","export")
                 and path[3:] == ("capacityBefore","load"), "document-float-path")
        elif type(item) is dict:
            for key, child in item.items():
                geometry(child, path+(key,))
        elif type(item) is list:
            for index, child in enumerate(item):
                geometry(child, path+(index,))
    geometry(value)
    return value

def event_identity(event):
    # Caller independently authenticates both terminal Actions records and
    # their exact workflow path, push head, attempt, job, and source pins.
    exact(event, "repo repoId head tree parent event ref ordinaryRun fixed7Run attempt fixed7Job image", "event-fields")
    need(event["repo"] == REPO and event["event"] == "push" and event["ref"] == "refs/heads/main"
         and event["image"] in IMAGES and type(event["image"]) is str
         and all(hex_identity(event[k], HEAD) for k in ("head", "tree", "parent"))
         and event["head"] != event["parent"]
         and type(event["repoId"]) is int and event["repoId"] == REPO_ID
         and all(nat(event[k]) and event[k] < 2**53 for k in ("ordinaryRun", "fixed7Run", "fixed7Job"))
         and type(event["attempt"]) is int and event["attempt"] == 1
         and event["ordinaryRun"] != event["fixed7Run"], "event-identity")
    return event


def ordinary_event(event):
    event_identity(event)
    return {"repo": event["repo"], "repoId": event["repoId"], "head": event["head"],
            "run": event["ordinaryRun"], "attempt": event["attempt"]}

def ordinary_context(expected, context):
    exact(expected, "repo repoId head run attempt", "ordinary-expected-fields")
    need(expected["repo"] == REPO and type(expected["repoId"]) is int and expected["repoId"] == REPO_ID
         and hex_identity(expected["head"], HEAD) and nat(expected["run"]) and expected["run"] < 2**53
         and type(expected["attempt"]) is int and expected["attempt"] == 1, "ordinary-expected-identity")
    exact(context, "repo head run attempt repo_id build", "ordinary-context-fields")
    need(context["build"] == "success"
         and type(context["repo_id"]) is type(context["run"]) is type(context["attempt"]) is int
         and context["repo_id"] == expected["repoId"]
         and context["run"] == expected["run"]
         and context["attempt"] == expected["attempt"]
         and context["repo"] == expected["repo"]
         and context["head"] == expected["head"], "ordinary-context")


def line_data(data, maintained):
    need(type(data) is dict and set(data) <= set(maintained), "ordinary-paths")
    total = 0
    for path, lines in data.items():
        limit = maintained[path]["lines"]
        need(type(limit) is int and limit > 0 and type(lines) is dict and lines
             and all(type(n) is int and 1 <= n <= limit and type(hits) is int
                     and 0 <= hits < 2**64 for n, hits in lines.items()), "ordinary-lines")
        total += len(lines)
        need(total <= LINE_CAP, "ordinary-lines-cap")


def complete_ordinary(expected, context, enabled, results, maintained):
    """Only call with results locally produced by every strict verify_bundle."""
    ordinary_context(expected, context)
    need(type(enabled) is list and enabled == list(ORDINARY_ENABLED)
         and all(type(x) is str and LABEL.fullmatch(x) for x in enabled)
         and type(results) is dict and set(results) == set(enabled), "ordinary-complete")
    all_data, compiled, mapped = {}, set(), set()
    detail_count = 0
    for lane in enabled:
        row = results[lane]
        need(type(row) is dict and {"data", "compiled", "mapped", "passed", "skipped"} <= set(row)
             and type(row["data"]) is dict
             and type(row["compiled"]) is set and type(row["mapped"]) is set
             and set(row["data"]) <= row["mapped"] <= row["compiled"] <= set(maintained)
             and type(row["passed"]) is int and row["passed"] > 0 and uint(row["skipped"]),
             "ordinary-verified-shape")
        line_data(row["data"], maintained)
        need(any(hits > 0 for lines in row["data"].values() for hits in lines.values()),
             "ordinary-lane-no-hit")
        compiled.update(row["compiled"])
        mapped.update(row["mapped"])
        for path, lines in row["data"].items():
            union = all_data.setdefault(path, {})
            for line, hits in lines.items():
                union[line] = max(union.get(line, 0), hits)
            detail_count += len(lines)
            need(detail_count <= LINE_CAP, "ordinary-detail-cap")
    line_data(all_data, maintained)
    need(all_data, "ordinary-empty")

    return all_data, compiled, mapped


def verify_ordinary_artifacts(expected, ctx, config_hash, enabled, disabled,
                              inv, maintained, group_lanes, group_universe,
                              index_raw, index_sha, archives, pilot_artifact_id,
                              durable_artifact_id=None, details=False):
    """Real composition: exact index from API producer; digest-bound raw zips.

    Each archive is passed after the future caller's held regular-file
    custody gate. The imported summary actor must be independently pinned
    to this same checkout before this function is invoked. No API in here.
    """
    import flitz_coverage_summary as ordinary

    ordinary_context(expected, ctx)
    need(type(config_hash) is str and config_hash == ORDINARY_CONFIG_PIN[1]
         and type(enabled) is list and enabled == list(ORDINARY_ENABLED)
         and type(disabled) is list and disabled == list(ORDINARY_DISABLED)
         and type(group_lanes) is set and group_lanes == set(ORDINARY_GROUPS), "ordinary-reviewed-roster")
    need(type(details) is bool and ((durable_artifact_id is None and not details) or
         (nat(durable_artifact_id) and durable_artifact_id < 2**53 and durable_artifact_id != pilot_artifact_id and details)),
         "ordinary-durable-authority")
    need(nat(pilot_artifact_id) and pilot_artifact_id < 2**53 and type(archives) in (tuple,list)
         and len(archives) == len(ORDINARY_ENABLED), "ordinary-archive-roster")
    need(type(index_raw) is bytes and 0 < len(index_raw) <= MIB
         and hex_identity(index_sha, SHA)
         and digest(index_raw) == index_sha, "ordinary-index-pin")
    index = decode_json(index_raw)
    need(ordinary.decode(index_raw, canonical=True) == index, "ordinary-index-decode")
    need(index_raw == ordinary.wire(ordinary.manifest(
        ctx, config_hash, enabled, disabled, index["artifacts"])), "ordinary-index-current")
    need(len(index["artifacts"]) == len(ORDINARY_ENABLED) == len(enabled)
         and all(nat(row["id"]) and row["id"] < 2**53 and row["id"] not in (pilot_artifact_id,durable_artifact_id)
                 and hex_identity(row["sha256"], SHA) for row in index["artifacts"]), "ordinary-index-complete")
    refs = {row["sha256"]: row for row in index["artifacts"]}
    results, total, detail_count = {}, 0, 0
    for raw in archives:
        need(type(raw) is bytes and 0 < len(raw) <= ordinary.ARCHIVE_CAP
             and len(results) < len(ORDINARY_ENABLED) and total + len(raw) <= ordinary.TOTAL_ARCHIVE_CAP,
             "ordinary-archive-cap")
        total += len(raw)
        sha = digest(raw)
        need(sha in refs and len(raw) == refs[sha]["bytes"], "ordinary-archive-pin")
        lane = refs[sha]["lane"]
        need(lane not in results, "ordinary-archive-duplicate")
        row = ordinary.verify_bundle(ctx, config_hash, lane, inv, maintained,
                                     ordinary.unpack(raw), group_universe if lane in group_lanes else None)
        detail_count += sum(len(lines) for lines in row["data"].values())
        need(detail_count <= LINE_CAP, "ordinary-detail-cap")
        results[lane] = row
    data, compiled, mapped = complete_ordinary(expected, ctx, enabled, results, maintained)
    if details:
        return data, compiled, mapped, digest(index_raw), results
    return data, compiled, mapped, digest(index_raw)


def exact_native(value):
    need(type(value) is list and len(value) == 2
         and hex_identity(value[0], HEAD)
         and type(value[1]) is int and 0 < value[1] <= CAP, "native-shape")


def physical_lines(body):
    need(type(body) is bytes and body and b"\0" not in body, "source-line-body")
    return body.count(b"\n") + int(not body.endswith(b"\n"))



# These exact selected bytes are the existing source-only pilot. A future
# producer event must independently prove that this plan and actor came
# from its exact current workflow, not merely this earlier source design.
PLAN_PIN = [12808,"12115c7f72edd4611519246411cfddac1a34f09e8a110f8211f303d1c3d2fdb8","f1b75708604481b6c5f4c158e714f7659b089b1b","a62c77867bbae21c000a356e0385f596a5075ca6f672254a3de7ba52dc8cce6e"]
ACTOR_PIN = [48874,"b22777500c1c083cefcc81a3ef74ce06eb782c027b177011bee75363ed129d0b","d23cfebe4715d2190374381abed27dcf89a00da4","d1725de8b705d83d5abec2df269e46b797b5c9001cd61f47d42279add5b5de4d"]
PILOT_PATH = ".github/workflows/flitz-ram-clang-containment-stock-metadata.yml"
NATIVE_PATH = ".github/workflows/flitz-coverage.yml"
WHOLE_NATIVE_PIN = [25816,"4365796aed3c69c97b3c47e10e15a222928cd914b5bfa3d73ae77fb918d68116","2dbea5fe977685d8bb9869d7f977686ad4c61da2","a41a51faded825aed344e210dcc2f1c9422aafad43c0d1afcb42ae238a11b90b"]
CPP_MAINTAINED_ROLES = 225
SHADER_ROLES = (
    "research/adaptive_page/gpu_compact_predecessor.hlsl",
    "research/adaptive_page/gpu_compact_warp_ladder_canary.hlsl",
    "research/decimal_lane/adaptive_context/gpu_shape/adaptive_probability_shader.hlsl",
    "research/tile_rank/tile_rank_shader.hlsl",
)
WHOLE_MAINTAINED_ROLES = CPP_MAINTAINED_ROLES + len(SHADER_ROLES)
ORDINARY_HELPER_PINS = {"tools/ci/flitz_coverage_summary.py":[72510,"fb3093ea161c4ca7b88b3dfee96adb5f19392d106f9dd7df5bde97b382c7773f","bf574c149c10010f174f691cb4b62758688dc507","f902ca452bbff0bea8b2455db3e4c829e59673966ebf38ed4b782dde9f9d0426"],"tools/ci/flitz_coverage_produce.py":[127102,"3281fe3a56d9af514eb387183afb49d3f250e4e0ff8b40ad49e463119bfdc8a3","157734394ae822590ee02e898ab73f6cf74d43b9","5ed10de198a589598adccb93c529586119e0e83f5c3c75351b5b13a6580a9836"],"tools/ci/flitz_coverage_validate.py":[71427,"7ff13c5f929988fd8059dd065061719b52ecc9ca0f6110ae739c32bb89582f5c","bfb26e971039d57b9b0049f8c626c248150cef59","40230b0fc36feb47cba9e208b054adc5ecba3868ffea46ff44e4cbd808936584"],"tools/ci/test_flitz_coverage_summary.py":[30307,"ce888cc9a5036aa6516e1c6db15b0c53864d3ee209ce46870e7f0c7182b8de5b","6019153b9b62796a8ea772cc55180bf331044194","84e18e5d6fafe1a6069395edd2ccfb947706d79c549a7fc975d8197d0e9af73b"]}
ORDINARY_CONFIG_PATH = "tools/ci/flitz_coverage_config.json"
ORDINARY_CONFIG_PIN = [61760,"1e8b88b864db4be00cc518ca94c9f2cc84fcd5d4465e36fe773eccd9d1e68bf1","7d1e85e182f36b2c24f976235fcf65c03c18ee43","18b32f4282918bda80cb84dba34d9e206375f1573e0a367f79d1c93e79bc50e2"]
ORDINARY_ENABLED = (
    "linux-adaptive-context-frame",
    "linux-aead-envelope",
    "linux-common-v1-correctness",
    "linux-common-v1-fast-nomatch",
    "linux-compact-discovery",
    "linux-context-rank-frame",
    "linux-cr-joint-schedule-frame",
    "linux-distance-class",
    "linux-distance-tail-stripe",
    "linux-entropy-monotone",
    "linux-entropy-proxy",
    "linux-entropy-work-scale",
    "linux-fixed2-file-owner",
    "linux-fixed7-bridge",
    "linux-grouped-block-store-r0",
    "linux-grouped-exact-rank-full-r0",
    "linux-grouped-exact-rank-prim-r0",
    "linux-grouped-v3-dataset-r0",
    "linux-grouped-v3-owner-r0",
    "linux-grouped-workspace-r0",
    "linux-joint-residual",
    "linux-owned-buffer-facade",
    "linux-owned-buffer-ledger",
    "linux-owned-workspace-app",
    "linux-phrase-primitives",
    "linux-pressure-normal",
    "linux-pressure-probe",
    "linux-split16-normal",
    "linux-split16-probe",
    "linux-store-entitlement-adapter-r0",
    "linux-store-entitlement-gate",
    "linux-store-feature-policy",
    "linux-store-product-op-r0",
    "linux-store-provider-owner",
    "linux-suffix-proof",
    "linux-suffix-selector",
    "linux-tail-significance",
    "linux-tile-native-authority",
    "linux-tile-postcompiler-receipt",
    "linux-tiny-handoff-128",
    "linux-tiny-handoff-256",
    "linux-volatile-sparse-normal",
    "linux-volatile-sparse-probe",
)
ORDINARY_DISABLED = ("windows-native-unqualified",)
ORDINARY_GROUPS = (
    "linux-grouped-block-store-r0",
    "linux-grouped-exact-rank-full-r0",
    "linux-grouped-exact-rank-prim-r0",
    "linux-grouped-v3-dataset-r0",
    "linux-grouped-v3-owner-r0",
    "linux-grouped-workspace-r0",
)
STOCK_ROLES = ("cc", "clang", "cov", "cxx", "profdata")
EMPTY = [0, hashlib.sha256(b"").hexdigest(),
         hashlib.sha1(b"blob 0\0", usedforsecurity=False).hexdigest(), hashlib.sha256(b"blob 0\0").hexdigest()]


def capture_pin(value, cap):
    need(type(value) is list and len(value) == 4 and type(value[0]) is int
         and 0 <= value[0] <= cap
         and all(hex_identity(value[i], HEAD if i == 2 else SHA) for i in (1, 2, 3)), "capture-pin")
    if value[0] == 0:
        need(value == EMPTY, "capture-empty-pin")
    return value


def source_contract(plan_raw, native_tree, source_bodies, maintained):
    plan = sealed(plan_raw, PLAN_PIN)
    exact(plan, "donors helpers instrumentFlags maintained repo roles schema scopeIndexPin4 scopePaths scopeTreePin4 stockOptLane strictFlags toolVersion variants", "plan-fields")
    need(plan["schema"] == PLAN_SCHEMA and plan["repo"] == REPO
         and plan["toolVersion"] == "22.1.2" and plan["stockOptLane"] == "linux-adaptive-context-frame"
         and plan["instrumentFlags"] == ["-fprofile-instr-generate", "-fcoverage-mapping"]
         and len(plan["variants"]) == 7 and len(plan["roles"]) == 12
         and len(plan["donors"]) == 2 and len(plan["helpers"]) == 3,
         "plan-identity")
    need(type(native_tree) is dict and type(maintained) is dict and len(maintained) == WHOLE_MAINTAINED_ROLES
         and set(maintained) <= set(native_tree)
         and type(source_bodies) is dict, "whole-native-roster")
    exact_pin(wire({path:native_tree[path] for path in maintained}), WHOLE_NATIVE_PIN)
    need(set(SHADER_ROLES) <= set(maintained)
         and all(type(p) is str and p.endswith((".cpp",".hpp")) for p in set(maintained)-set(SHADER_ROLES))
         and len(set(maintained)-set(SHADER_ROLES)) == CPP_MAINTAINED_ROLES, "whole-native-language-roster")
    for path, row in maintained.items():
        safe_path(path)
        exact_native(native_tree[path])
        need(row["path"] == path and row["class"] == "maintained"
             and row["language"] == "native" and row["git"] == native_tree[path][0]
             and type(row["native_bytes"]) is int and row["native_bytes"] == native_tree[path][1]
             and type(row["bytes"]) is int and row["bytes"] > 0
             and type(row["lines"]) is int and 0 < row["lines"] <= row["bytes"]
             and hex_identity(row["sha256"], SHA),
             "whole-maintained-identity")
    pins = {path: row["pin4"] for path, row in {**plan["roles"], **plan["donors"]}.items()}
    pins.update(plan["helpers"])
    need(set(plan["roles"]) == set(plan["maintained"]) <= set(maintained)-set(SHADER_ROLES)
         and len(pins) == 17 and set(pins) == set(source_bodies) == set(plan["scopePaths"]),
         "plan-source-roster")
    total = 0
    for path, expected in pins.items():
        safe_path(path)
        body = source_bodies[path]
        exact_pin(body, expected)
        need(native_tree[path] == [expected[2], expected[0]], "plan-native-source")
        total += len(body)
        need(total <= 16 * MIB, "plan-source-budget")
        if path in plan["roles"]:
            row = maintained[path]
            need(plan["roles"][path]["class"] == "maintained"
                 and row["sha256"] == expected[1] and row["bytes"] == len(body)
                 and row["lines"] == physical_lines(body), "plan-maintained-source")
    return plan


def stock_closure(doc, event, plan):
    exact(doc, "schema imageLabel toolchainProfile roles preflightComplete finalFullRejoin sourceRejoin knownChildrenClosed", "stock-fields")
    need(doc["schema"] == "flitz-hosted-native-stock-closure-v1"
         and doc["imageLabel"] == event["image"] and doc["toolchainProfile"] == plan["stockOptLane"]
         and all(doc[k] is True for k in ("preflightComplete", "finalFullRejoin", "sourceRejoin", "knownChildrenClosed"))
         and type(doc["roles"]) is list and len(doc["roles"]) == 5, "stock-identity")
    checked = {}
    for expected, row in zip(STOCK_ROLES, doc["roles"], strict=True):
        exact(row, "role version binaryBytes binarySHA256", "stock-role")
        need(row["role"] == expected and row["version"] == plan["toolVersion"]
             and type(row["binaryBytes"]) is int and 0 < row["binaryBytes"] <= 2 * 1024**3
             and type(row["binarySHA256"]) is str and SHA.fullmatch(row["binarySHA256"])
             and row["binarySHA256"] != "0"*64, "stock-role")
        checked[expected] = (row["binaryBytes"], row["binarySHA256"])
    need(checked["cc"] == checked["clang"], "stock-alias")


def known_child(row, compile_only):
    exact(row, "naturalRC groupClosed stdout stderr capacityBefore", "child-fields")
    need(type(row["naturalRC"]) is int and row["naturalRC"] == 0
         and row["groupClosed"] is True and capture_pin(row["stderr"], 64*MIB) == EMPTY,
         "child-known-zero")
    out = capture_pin(row["stdout"], 64*MIB)
    if compile_only:
        need(out == EMPTY, "compile-stdout")
    c = row["capacityBefore"]
    exact(c, "disk memKiB load", "child-capacity-fields")
    need(uint(c["disk"]) and c["disk"] >= 2*1024**3
         and uint(c["memKiB"]) and c["memKiB"] >= 4*1024**2
         and type(c["load"]) in (int,float) and math.isfinite(c["load"])
         and 0 <= c["load"] <= 8, "child-capacity")
    return out


def line_ids(ids, limit):
    need(type(ids) is list and len(ids) <= limit and
         all(type(x) is int and 0 < x <= limit for x in ids) and
         ids == sorted(set(ids)), "mapped-line-ids")
    return ids


def verify_objects(doc, plan, maintained):
    need(type(doc["objects"]) is list and len(doc["objects"]) == len(plan["variants"]) == 7, "object-roster")
    union, compiled = {}, set()
    detail_count = 0
    for ordinal, (row, want) in enumerate(zip(doc["objects"], plan["variants"], strict=True)):
        exact(row, "id tu originalTarget originalObject objectPin4 dependencyPin4 actualDependencies rawCanonicalDependencies compile export compilerMappedMaintained variantMappedLineIDs variantBranchRows rawRecordCount exportState", "object-fields")
        need(type(want["ordinal"]) is int and want["ordinal"] == ordinal
             and all(row[k] == want[k] for k in ("id", "tu", "originalTarget", "originalObject")),
             "object-identity")
        closure = want["expectedLexicalClosure"]
        need(type(closure) is list and closure and closure[0] == want["tu"]
             and len(closure) == len(set(closure)) and set(closure) <= set(plan["roles"])
             and row["actualDependencies"] == row["rawCanonicalDependencies"] == closure,
             "object-dependencies")
        obj = capture_pin(row["objectPin4"],64*MIB)
        dep = capture_pin(row["dependencyPin4"],MIB)
        need(obj[0] >= 64 and dep[0] > 0, "object-data-pins")
        known_child(row["compile"], True)
        exported = known_child(row["export"], False)
        counts, ids, branches = (row[k] for k in ("compilerMappedMaintained", "variantMappedLineIDs", "variantBranchRows"))
        need(type(counts) is type(ids) is type(branches) is dict
             and set(counts) == set(ids) == set(branches) <= set(closure)
             and type(row["rawRecordCount"]) is int and row["rawRecordCount"] == len(ids),
             "object-map-roster")
        if exported[0] == 0:
            need(not ids and row["exportState"] == "NO_COMPILER_SOURCE_RECORDS", "object-no-records")
        else:
            need(bool(ids) and row["exportState"] == "COMPILER_SOURCE_RECORDS", "object-records")
        compiled.update(closure)
        for path, values in ids.items():
            limit = maintained[path]["lines"]
            line_ids(values, limit)
            need(type(counts[path]) is int and counts[path] == len(values), "object-map-count")
            if values:
                union.setdefault(path, set()).update(values)
            b = branches[path]
            need(type(b) is list and len(b) <= LINE_CAP and all(
                type(x) is list and len(x) == 4 and type(x[0]) is int and 0 < x[0] <= limit
                and all(type(i) is int and 0 <= i < 2**32 for i in x[1:3])
                and (x[3] is None or type(x[3]) is int and x[3] == 0) for x in b),
                "object-branch-zero")
            keys = [tuple(x[:3]) for x in b]
            need(keys == sorted(set(keys)), "object-branch-identity")
            detail_count += len(values)+len(b)
            need(detail_count <= LINE_CAP, "object-map-cap")
    need(compiled == set(plan["maintained"]), "object-compiled-scope")
    return union, compiled


def verify_receipt(raw, expected_pin, event, plan, maintained):
    event_identity(event)
    doc = sealed(raw, expected_pin)
    exact(doc, "schema stockClosure repo head parent roles objectVariants objects maintained wholeMaintainedNative objectOnly noLink noRuntime noProviderUpload noFabricatedZero wholeExecutableDenominatorComplete branchIdentity mappedFiles mappedLines", "receipt-fields")
    need(doc["schema"] == ACTUAL_SCHEMA and doc["repo"] == event["repo"]
         and doc["head"] == event["head"] and doc["parent"] == event["parent"]
         and type(doc["roles"]) is type(doc["objectVariants"]) is type(doc["wholeMaintainedNative"]) is int
         and doc["roles"] == 12 and doc["objectVariants"] == 7
         and doc["wholeMaintainedNative"] == len(maintained) == WHOLE_MAINTAINED_ROLES
         and all(doc[k] is True for k in ("objectOnly","noLink","noRuntime","noProviderUpload","noFabricatedZero"))
         and doc["wholeExecutableDenominatorComplete"] is False
         and doc["branchIdentity"] == "PER_ORIGINAL_OBJECT_VARIANT_ONLY", "receipt-identity")
    stock_closure(doc["stockClosure"], event, plan)
    union, compiled = verify_objects(doc, plan, maintained)
    rows = doc["maintained"]
    need(type(rows) is list and len(rows) == len(maintained), "receipt-maintained-roster")
    for path, row in zip(sorted(maintained), rows, strict=True):
        exact(row, "path git extent sourceSHA256 physicalLines lines state", "receipt-role-fields")
        inv = maintained[path]
        expected = sorted(union.get(path, set()))
        state = ("MAPPED_ZERO_BASELINE" if expected else "COMPILED_NO_EXECUTABLE_MAPPING_OBSERVED"
                 if path in compiled else "UNMEASURED_NOT_IN_FIXED7_SCOPE")
        need(row["path"] == path and row["git"] == inv["git"]
             and row["sourceSHA256"] == inv["sha256"]
             and type(row["extent"]) is int and row["extent"] == inv["bytes"]
             and type(row["physicalLines"]) is int and row["physicalLines"] == inv["lines"]
             and line_ids(row["lines"],inv["lines"]) == expected and row["state"] == state,
             "receipt-role-join")
    need(type(doc["mappedFiles"]) is type(doc["mappedLines"]) is int
         and doc["mappedFiles"] == len(union) <= 12
         and doc["mappedLines"] == sum(map(len,union.values())), "receipt-map-totals")
    return doc, union, compiled



def inflate_selected(text, expected, data_cap):
    need(type(text) is str and 0 < len(text) <= data_cap
         and re.fullmatch(r"[A-Za-z0-9+/=]+",text) is not None, "pilot-embedded-base64")
    packed = base64.b64decode(text,validate=True)
    need(base64.b64encode(packed).decode("ascii")==text, "pilot-embedded-base64")
    d=zlib.decompressobj()
    raw=d.decompress(packed,expected[0]+1)
    need(len(raw)==expected[0] and d.eof and not d.unconsumed_tail and not d.unused_data,
         "pilot-embedded-zlib")
    exact_pin(raw,expected)
    return raw


def native_tree_address(native_tree):
    need(type(native_tree) is dict and 0 < len(native_tree) <= LIVE_LEAF_CAP, "live-native-roster")
    # Validate all scalar key/leaf types and finite component geometry
    # before sorting or constructing any implicit directory groups.
    for path, leaf in native_tree.items():
        safe_path(path)
        exact_native(leaf)
        parts=path.split("/")
        need(len(parts)<=LIVE_COMPONENT_CAP and all(len(p)<=LIVE_COMPONENT_BYTES for p in parts),
             "live-native-component-bound")
    groups={}
    directories=set()
    for path, leaf in sorted(native_tree.items()):
        parent,_,name=path.rpartition("/")
        groups.setdefault(parent,{})
        need(name not in groups[parent],"live-native-duplicate")
        groups[parent][name]=(False,leaf[0])
        while parent:
            need(parent in directories or len(directories)+1<LIVE_DIRECTORY_CAP,
                 "live-native-directory-cap")
            directories.add(parent)
            grand,_,base=parent.rpartition("/")
            groups.setdefault(grand,{})
            existing=groups[grand].get(base)
            need(existing in (None,(True,parent)),"live-native-file-directory-collision")
            groups[grand][base]=(True,parent)
            parent=grand
    need(set(groups)==directories|{""},"live-native-directories")
    roots={}
    for path in sorted(groups,key=lambda x:(x.count("/")+bool(x),x),reverse=True):
        entries=[]
        total=0
        for name,(isdir,value) in sorted(groups[path].items(),key=lambda x:x[0]+("/" if x[1][0] else "")):
            member=(b"40000 " if isdir else b"100644 ")+name.encode("ascii")+b"\0"+bytes.fromhex(roots[value] if isdir else value)
            total+=len(member)
            need(total<=LIVE_TREE_BODY_CAP,"live-native-tree-body-cap")
            entries.append(member)
        body=b"".join(entries)
        need(len(body)==total,"live-native-tree-body")
        framed=b"tree "+str(len(body)).encode("ascii")+b"\0"+body
        roots[path]=hashlib.sha1(framed,usedforsecurity=False).hexdigest()
    return roots[""]


def live_source_binding(event, native_tree, ordinary_workflow_raw, pilot_workflow_raw):
    """Same-event exact source binding from independently held official/checkout authority.

    The caller must independently authenticate official API/TLS and exact
    reviewed stock, HEAD/index, normalized checkout and full official tree.
    No old accepted source coordinate stands in for a live Git address.
    """
    event_identity(event)
    need(native_tree_address(native_tree)==event["tree"],"live-native-tree-address")
    ordinary=pin4(ordinary_workflow_raw)
    pilot=pin4(pilot_workflow_raw)
    need(native_tree.get(NATIVE_PATH)==[ordinary[2],ordinary[0]] and
         native_tree.get(PILOT_PATH)==[pilot[2],pilot[0]],"live-workflow-source-role")
    tracked={path:["100644",leaf[0]] for path,leaf in sorted(native_tree.items())}
    return {"parent":event["parent"],"tree":event["tree"],"ordinaryWorkflowPin4":ordinary,
            "pilotWorkflowPin4":pilot,"trackedPin4":pin4(wire(tracked))}


def require_live_binding(event, native_tree, ordinary_workflow_raw, pilot_workflow_raw, binding):
    exact(binding,"parent tree ordinaryWorkflowPin4 pilotWorkflowPin4 trackedPin4","live-binding-fields")
    need(hex_identity(binding["parent"],HEAD) and hex_identity(binding["tree"],HEAD),
         "live-binding-git")
    for role in ("ordinaryWorkflowPin4","pilotWorkflowPin4","trackedPin4"):
        pin_shape(binding[role])
    need(binding==live_source_binding(event,native_tree,ordinary_workflow_raw,pilot_workflow_raw),
         "live-binding-source")


def verify_pilot_source(native_tree, workflow_raw, expected, actor_raw, plan_raw):
    pin_shape(expected)
    exact_pin(workflow_raw,expected)
    need(native_tree[PILOT_PATH] == [expected[2],expected[0]], "pilot-native-workflow")
    content=workflow_raw.decode("utf-8","strict")
    def literal(name):
        # Exactly three reviewed env lines; do not evaluate YAML or arbitrary input.
        rows=re.findall(r"^ +"+name+r": '([A-Za-z0-9+/=]+)'$",content,re.MULTILINE)
        need(len(rows)==1,"pilot-embedded-roster")
        return rows[0]
    actor=inflate_selected(literal("FLITZ_FIXED7_ACTOR_Z1")+literal("FLITZ_FIXED7_ACTOR_Z2"),ACTOR_PIN,24000)
    plan=inflate_selected(literal("FLITZ_FIXED7_PLAN_Z"),PLAN_PIN,24000)
    need(actor==actor_raw and plan==plan_raw,"pilot-embedded-identity")


def verify_ordinary_context_authority(event, metadata, enabled, index_sha, ordinary_workflow_pin):
    event_identity(event)
    exact(metadata,"repoId head tree parent event ref run attempt workflowPath workflowPin4 jobConclusion summaryConclusion indexSHA256 buildRows","ordinary-authority-fields")
    need(all(type(metadata[k]) is type(event[v]) and metadata[k] == event[v] for k,v in (
        ("repoId","repoId"),("head","head"),("tree","tree"),("parent","parent"),
        ("event","event"),("ref","ref"),("run","ordinaryRun"),("attempt","attempt")))
        and metadata["workflowPath"]==NATIVE_PATH
        and pin_shape(metadata["workflowPin4"])==pin_shape(ordinary_workflow_pin)
        and metadata["jobConclusion"]==metadata["summaryConclusion"]=="success"
        and hex_identity(index_sha, SHA)
        and metadata["indexSHA256"]==index_sha, "ordinary-authority-identity")
    rows=metadata["buildRows"]
    need(type(rows) is list and type(enabled) is list and enabled == list(ORDINARY_ENABLED)
         and len(rows)==len(enabled), "ordinary-authority-complete")
    ids={event["fixed7Job"]}
    for lane,row in zip(enabled,rows,strict=True):
        exact(row,"lane job producerConclusion artifactConclusion","ordinary-authority-row")
        need(row["lane"]==lane and nat(row["job"]) and row["job"] < 2**53 and row["job"] not in ids
             and row["producerConclusion"]==row["artifactConclusion"]=="success",
             "ordinary-authority-row")
        ids.add(row["job"])

def verify_pilot_archive(event, metadata, archive, actual_workflow_pin, source_actor_raw, plan_raw):
    # metadata is the future caller's independently authenticated typed
    # projection of official push/run/job/step/artifact + bounded exact logs.
    # It is NOT reconstructed from the untrusted ZIP or receipt.
    event_identity(event)
    exact(metadata, "repoId head tree parent event ref run attempt job workflowPath workflowPin4 actorPin4 planPin4 image jobConclusion producerConclusion uploadConclusion artifactId artifactName archiveBytes archiveSHA256 expired receiptPin4 terminalMarker carrierMarker stockMarkers objectMarkers", "pilot-metadata-fields")
    need(all(type(metadata[k]) is type(event[v]) and metadata[k] == event[v] for k,v in (
        ("repoId","repoId"),("head","head"),("tree","tree"),("parent","parent"),
        ("event","event"),("ref","ref"),("run","fixed7Run"),("attempt","attempt"),("job","fixed7Job"),("image","image")))
        and metadata["workflowPath"] == PILOT_PATH and pin_shape(metadata["workflowPin4"]) == pin_shape(actual_workflow_pin)
        and metadata["actorPin4"] == ACTOR_PIN and metadata["planPin4"] == PLAN_PIN
        and metadata["jobConclusion"] == metadata["producerConclusion"] == metadata["uploadConclusion"] == "success"
        and nat(metadata["artifactId"]) and metadata["artifactId"] < 2**53 and metadata["artifactName"] == f"flitz-ram-fixed7-zero-{event['fixed7Run']}-1"
        and metadata["expired"] is False, "pilot-metadata-identity")
    exact_pin(source_actor_raw,ACTOR_PIN)
    exact_pin(plan_raw,PLAN_PIN)
    need(type(archive) is bytes and 0 < len(archive) <= CAP
         and type(metadata["archiveBytes"]) is int and metadata["archiveBytes"] == len(archive)
         and hex_identity(metadata["archiveSHA256"], SHA) and digest(archive) == metadata["archiveSHA256"],
         "pilot-archive-pin")
    with zipfile.ZipFile(io.BytesIO(archive),"r") as z:
        members = z.infolist()
        need(len(members) == 1, "pilot-archive-roster")
        member = members[0]
        need(member.filename == "baseline-receipt.json" and member.orig_filename == member.filename
             and not member.is_dir() and not member.flag_bits & 1
             and member.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
             and 0 < member.file_size <= CAP and 0 < member.compress_size <= len(archive)
             and ((member.external_attr >> 16) & 0o170000) in (0,0o100000),
             "pilot-archive-member")
        with z.open(member,"r") as handle:
            raw = handle.read(member.file_size+1)
            need(len(raw) == member.file_size and handle.read(1) == b"", "pilot-member-extent")
    exact_pin(raw,metadata["receiptPin4"])
    return raw


def verify_markers(metadata, plan, doc):
    stock = ["COVERAGE_STOCK role="+p+" state=PASS observed=22.1.2"
             for p in ("cc","cxx","cov","profdata","clang")]
    objects = ["RAM_FIXED7_ZERO_OBJECT id="+v["id"]+" dependencies="+str(len(v["expectedLexicalClosure"]))+
               " mapped="+str(len(row["variantMappedLineIDs"]))+" native=NO runtime=NO"
               for v,row in zip(plan["variants"],doc["objects"],strict=True)]
    terminal = "RAM_FIXED7_ZERO_BASELINE PASS objects=7 scope=12 whole="+str(WHOLE_MAINTAINED_ROLES)+" mapped="+str(doc["mappedFiles"])+\
               " lines="+str(doc["mappedLines"])+" hits=0 execution=NO provider=NO receipt="+metadata["receiptPin4"][1]
    need(metadata["stockMarkers"] == stock and metadata["objectMarkers"] == objects
         and metadata["terminalMarker"] == terminal
         and metadata["carrierMarker"] == "RAM_FIXED7_ZERO_CARRIER PASS captureClosed=YES sourceClosed=YES artifact=receipt-only", "pilot-marker-join")

def delta_and_render(ordinary, ordinary_compiled, ordinary_mapped, fixed7,
                     compiled, maintained, all_source_roles):
    # Entire-file exclusion: do not merge distinct Clang object/ordinary line geometry for a
    # path already represented by any current ordinary DA, even at zero.
    line_data(ordinary, maintained)
    need(type(ordinary_compiled) is type(ordinary_mapped) is set
         and set(ordinary) <= ordinary_mapped <= ordinary_compiled <= set(maintained),
         "delta-ordinary-scope")
    need(set(fixed7) <= set(maintained) and set(fixed7) <= compiled, "delta-scope")
    shaders = set(SHADER_ROLES)
    need(len(maintained) == WHOLE_MAINTAINED_ROLES and shaders <= set(maintained)
         and not shaders.intersection(set(fixed7) | compiled | set(ordinary) | ordinary_mapped), "shader-unassessed")
    delta = {}
    rows = []
    for path, inv in sorted(maintained.items()):
        n = inv["lines"]
        ids = sorted(fixed7.get(path, set()))
        need(all(type(line) is int and 1 <= line <= n for line in ids), "delta-line")
        if path in shaders:
            state = "MAINTAINED_HLSL_SHADER_UNASSESSED_BY_CPU_ROUTES"
            language_role = "maintained-hlsl-shader"
        elif path in ordinary:
            state = "ORDINARY_DA_PRESERVED"
            language_role = "maintained-cpp-source-or-header"
        elif ids:
            state = "FIXED7_CLANG22_ACTUAL_ZERO_ABSENT_ORDINARY_DA"
            language_role = "maintained-cpp-source-or-header"
            delta[path] = ids
        elif path in compiled:
            state = "FIXED7_CLANG22_COMPILED_NO_EXECUTABLE_MAPPING_OBSERVED"
            language_role = "maintained-cpp-source-or-header"
        elif path in all_source_roles:
            state = "FIXED7_CLANG22_LEXICAL_ONLY_UNMEASURED"
            language_role = "maintained-cpp-source-or-header"
        else:
            state = "OUTSIDE_FIXED7_CLANG22_COHORT_UNMEASURED"
            language_role = "maintained-cpp-source-or-header"
        rows.append({"path": path, "nativeGit1": inv["git"], "state": state,
                     "languageRole":language_role,
                     "ordinaryCompiled": path in ordinary_compiled,
                     "ordinaryMapped": path in ordinary_mapped,
                     "ordinaryDA": len(ordinary.get(path, {})),
                     "fixed7ActualMappedLines": ids,
                     "supplementLines": len(delta.get(path, []))})
    report = []
    total = 0
    for path, lines in sorted(delta.items()):
        safe_path(path)
        report.append("SF:"+path)
        report.extend("DA:"+str(line)+",0" for line in lines)
        total += len(lines)
        need(total <= LINE_CAP, "delta-cap")
        report.extend(("LF:"+str(len(lines)), "LH:0", "end_of_record"))
    result = ("\n".join(report) + ("\n" if report else "")).encode("ascii")
    need(len(result) <= CAP and not set(delta).intersection(ordinary), "delta-report-cap")
    return result, rows, {
        "ordinaryFiles": len(ordinary), "ordinaryLines": sum(len(a) for a in ordinary.values()),
        "ordinaryPositiveLines": sum(hits > 0 for a in ordinary.values() for hits in a.values()),
        "fixed7MappedFiles": len(fixed7), "fixed7MappedLines": sum(len(a) for a in fixed7.values()),
        "supplementFiles": len(delta), "supplementLines": total, "supplementObservedHits": 0,
        "separateCompilerGeometry": True, "branchesUploaded": False, "functionsUploaded": False,
        "emptyDeltaSkipUpload": not bool(delta),
        "maintainedRosterCount": len(maintained),
        "cppMaintainedRoles": CPP_MAINTAINED_ROLES, "hlslMaintainedRoles":len(shaders),
        "shaderExecutableMappingAssessed":False, "shaderSupplementLines":0,
    }



def verify_ordinary_source(native_tree, workflow_raw, helper_bodies, config_raw, ordinary_workflow_pin):
    exact_pin(workflow_raw, ordinary_workflow_pin)
    exact_pin(config_raw, ORDINARY_CONFIG_PIN)
    need(native_tree[ORDINARY_CONFIG_PATH] == [ORDINARY_CONFIG_PIN[2],ORDINARY_CONFIG_PIN[0]],
         "ordinary-native-config")
    need(native_tree[NATIVE_PATH] == [ordinary_workflow_pin[2],ordinary_workflow_pin[0]]
         and type(helper_bodies) is dict and set(helper_bodies) == set(ORDINARY_HELPER_PINS), "ordinary-source-roster")
    for path, expected in ORDINARY_HELPER_PINS.items():
        exact_pin(helper_bodies[path], expected)
        need(native_tree[path] == [expected[2],expected[0]], "ordinary-native-source")


def verify_durable_identity(event, metadata, ordinary_metadata, pilot_metadata, index_sha, archive, binding):
    event_identity(event)
    need(event["parent"] == binding["parent"] and event["tree"] == binding["tree"],
         "durable-coherent-source-event")
    exact(metadata, "repoId head tree parent event ref run attempt workflowPath workflowPin4 summaryJob summaryConclusion renderConclusion retainConclusion artifactId artifactName archiveBytes archiveSHA256 expired receiptSHA256 terminalMarker indexSHA256", "durable-authority-fields")
    need(all(type(metadata[k]) is type(event[v]) and metadata[k] == event[v] for k,v in (
        ("repoId","repoId"),("head","head"),("tree","tree"),("parent","parent"),
        ("event","event"),("ref","ref"),("run","ordinaryRun"),("attempt","attempt")))
        and metadata["workflowPath"] == NATIVE_PATH and pin_shape(metadata["workflowPin4"])==pin_shape(binding["ordinaryWorkflowPin4"])
        and metadata["summaryConclusion"] == metadata["renderConclusion"] == metadata["retainConclusion"] == "success"
        and hex_identity(metadata["receiptSHA256"], SHA) and metadata["indexSHA256"] == index_sha
        and metadata["terminalMarker"] == "COVERAGE_ORDINARY_DURABLE PASS artifacts=43 members=4 receipt="+metadata["receiptSHA256"]+" provider=NO whole=NO",
        "durable-authority-identity")
    need(nat(metadata["summaryJob"]) and metadata["summaryJob"] < 2**53
         and metadata["summaryJob"] not in {event["fixed7Job"], *(r["job"] for r in ordinary_metadata["buildRows"])}
         and nat(metadata["artifactId"]) and metadata["artifactId"] < 2**53
         and metadata["artifactId"] != pilot_metadata["artifactId"]
         and metadata["artifactName"] == f"flitz-ram-ordinary-line-union-{event['ordinaryRun']}-1"
         and metadata["expired"] is False, "durable-distinct-job-artifact")
    need(type(archive) is bytes and 22 <= len(archive) <= DURABLE_ARCHIVE_CAP
         and type(metadata["archiveBytes"]) is int and metadata["archiveBytes"] == len(archive)
         and hex_identity(metadata["archiveSHA256"], SHA) and digest(archive) == metadata["archiveSHA256"],
         "durable-archive-pin")


def durable_zip_physical(archive):
    # Fixed four-member non-ZIP64 physical container, checked before any
    # member decompression. No extras, comments, split, prefix or gaps.
    need(type(archive) is bytes and 22 <= len(archive) <= DURABLE_ARCHIVE_CAP, "durable-archive-bound")
    tail=archive[-22:]
    magic,disk,cd_disk,local_count,total_count,cd_size,cd_start,comment=struct.unpack("<4s4H2LH",tail)
    cd_end=len(archive)-22
    need(magic==b"PK\x05\x06" and disk==cd_disk==comment==0
         and local_count==total_count==len(DURABLE_MEMBERS)
         and 0<cd_size<=65536 and cd_start+cd_size==cd_end,
         "durable-archive-layout")
    records={};spans=[];pos=cd_start;total=0
    for _ in range(total_count):
        need(pos+46<=cd_end,"durable-central-extent")
        (magic,made,needed,flags,method,mtime,mdate,crc,packed,size,
         name_n,extra_n,comment_n,disk0,internal,external,offset)=struct.unpack_from("<4s6H3I5H2I",archive,pos)
        need(magic==b"PK\x01\x02" and needed in (10,20)
             and method in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
             and (method==zipfile.ZIP_STORED or needed==20)
             and flags & ~0x080E==0 and (method!=zipfile.ZIP_STORED or flags&6==0)
             and extra_n==comment_n==disk0==0
             and 0<name_n<=64 and pos+46+name_n<=cd_end
             and ((external>>16)&0o170000) in (0,0o100000)
             and external&0x18==0,"durable-central-grammar")
        name=archive[pos+46:pos+46+name_n]
        need(name in tuple(v.encode("ascii") for v in DURABLE_MEMBERS) and name not in records,
             "durable-archive-roster")
        cap=MIB if name==b"ordinary-index.json" else CAP
        need(0<size<=cap and 0<packed<=DURABLE_ARCHIVE_CAP
             and (method!=zipfile.ZIP_STORED or packed==size)
             and 0<=offset and offset+30+name_n<=cd_start,"durable-central-member")
        total+=size;need(total<=DURABLE_ARCHIVE_CAP,"durable-members-total")
        (lm,ln,lf,lt,lmtime,lmdate,lc,lp,ls,lnam,lextra)=struct.unpack_from("<4s5H3I2H",archive,offset)
        need(lm==b"PK\x03\x04" and (ln,lf,lt,lmtime,lmdate)==(needed,flags,method,mtime,mdate)
             and lnam==name_n and lextra==0
             and archive[offset+30:offset+30+name_n]==name,"durable-local-grammar")
        end=offset+30+name_n+packed
        need(end<=cd_start,"durable-local-extent")
        if flags&8:
            need((lc,lp,ls) in ((0,0,0),(crc,packed,size)) and end+16<=cd_start
                 and struct.unpack_from("<4s3I",archive,end)==(b"PK\x07\x08",crc,packed,size),
                 "durable-descriptor")
            end+=16
        else:
            need((lc,lp,ls)==(crc,packed,size),"durable-local-sizes")
        spans.append((offset,end))
        records[name]=(offset,flags,method,crc,packed,size,external)
        pos+=46+name_n
    need(pos==cd_end and set(records)=={v.encode("ascii") for v in DURABLE_MEMBERS},
         "durable-archive-roster")
    next_offset=0
    for offset,end in sorted(spans):
        need(offset==next_offset and end>offset,"durable-local-contiguous")
        next_offset=end
    need(next_offset==cd_start,"durable-local-contiguous")
    return records


def unpack_durable(archive):
    try:
        physical=durable_zip_physical(archive)
        with zipfile.ZipFile(io.BytesIO(archive),"r") as z:
            infos=z.infolist()
            need(len(infos)==len(DURABLE_MEMBERS)
                 and {x.filename for x in infos}==set(DURABLE_MEMBERS) and not z.comment,
                 "durable-archive-roster")
            # Admit all parsed names and exact raw physical geometry before
            # reading any member. No normalized ZIP64 or extra-field fallback.
            for x in infos:
                need(x.orig_filename==x.filename and not x.is_dir() and not x.extra and not x.comment
                     and (x.header_offset,x.flag_bits,x.compress_type,x.CRC,x.compress_size,
                          x.file_size,x.external_attr)==physical[x.filename.encode("ascii")],
                     "durable-normalized-physical-join")
            result={}
            for x in infos:
                offset,flags,method,crc,packed,size,external=physical[x.filename.encode("ascii")]
                start=offset+30+len(x.filename.encode("ascii"))
                payload=archive[start:start+packed]
                need(len(payload)==packed,"durable-packed-extent")
                if method==zipfile.ZIP_STORED:
                    raw=payload
                    need(len(raw)==size,"durable-member-stored")
                else:
                    # Independent raw DEFLATE, not ZipExtFile's potentially
                    # truncated size-prefix. Admit one exact complete stream.
                    try:
                        decoder=zlib.decompressobj(-15)
                        raw=decoder.decompress(payload,size+1)
                    except zlib.error as exc:
                        raise Refusal("durable-member-deflate") from exc
                    need(len(raw)==size and decoder.eof and
                         decoder.unused_data==b"" and decoder.unconsumed_tail==b"",
                         "durable-member-deflate")
                need(zlib.crc32(raw)&0xffffffff==crc,"durable-member-crc")
                # The independently closed raw stream is authoritative.
                # Compare the standard reader only after exact raw admission.
                with z.open(x) as stream:
                    normal=stream.read(size+1)
                    need(normal==raw and stream.read(1)==b"","durable-member-normalized")
                result[x.filename]=raw
        return result
    except Refusal:
        raise
    except (ValueError,TypeError,RuntimeError,zipfile.BadZipFile,zipfile.LargeZipFile,struct.error,zlib.error) as exc:
        raise Refusal("durable-archive-grammar") from exc


def validate_durable_source(event, native_tree, universe, inv, push, binding):
    need(type(universe) is dict and universe.get("head")==event["head"]
         and universe.get("tree")==event["tree"] and type(universe.get("rows")) is list
         and len(universe["rows"])<=16384, "durable-current-universe")
    need(type(native_tree) is dict and type(inv) is dict, "durable-current-inventory")
    rows={}
    for row in universe["rows"]:
        exact(row,"path mode git language class","durable-tracked-row")
        path=safe_path(row["path"])
        need(path not in rows and row["mode"]=="100644" and hex_identity(row["git"],HEAD)
             and path in native_tree, "durable-tracked-source")
        leaf=native_tree[path]
        need(type(leaf) is list and len(leaf)==2 and hex_identity(leaf[0],HEAD)
             and type(leaf[1]) is int and 0<=leaf[1]<2**63 and leaf[0]==row["git"],"durable-tracked-git")
        rows[path]=[row["mode"],row["git"]]
        if path in inv:
            need(inv[path]["native_bytes"]==native_tree[path][1], "durable-native-extent")
    need(set(rows)==set(native_tree) and list(rows)==sorted(rows)
         and set(inv)<=set(rows), "durable-tracked-roster")
    need(event["tree"]==binding["tree"] and native_tree_address(native_tree)==event["tree"], "durable-current-tree-address")
    exact_pin(wire(rows),binding["trackedPin4"])
    # Reconstruct the exact raw stage0 NUL wire independently from every
    # already verified original native Git role. No Git execution/body read.
    tree_raw=b"".join((mode+" blob "+git+"\t"+path+"\0").encode("ascii")
                      for path,(mode,git) in rows.items())
    index_raw=b"".join((mode+" "+git+" 0\t"+path+"\0").encode("ascii")
                       for path,(mode,git) in rows.items())
    need(0<len(tree_raw)<=CAP and 0<len(index_raw)<=CAP
         and universe.get("tree_roster_sha256")==digest(tree_raw)
         and universe.get("index_roster_sha256")==digest(index_raw)
         and universe.get("all_tracked_head_index_exact") is True,
         "durable-raw-tree-index")
    exact(push,"ref before after forced created deleted repository","durable-push-fields")
    exact(push["repository"],"id full_name private","durable-push-repo-fields")
    need(push=={"ref":event["ref"],"before":event["parent"],"after":event["head"],
                "forced":False,"created":False,"deleted":False,
                "repository":{"id":REPO_ID,"full_name":REPO,"private":False}}
         and all(type(push[k]) is bool for k in ("forced","created","deleted"))
         and type(push["repository"]["id"]) is int and push["repository"]["private"] is False,
         "durable-push-event")


def independently_rejoin_durable(event, context, config_hash, enabled, disabled, inv,
                                 maintained, native_tree, universe, push, results,
                                 ordinary_data, compiled, mapped, index_raw, index_sha,
                                 archive_members, metadata, binding):
    import flitz_coverage_summary as ordinary
    validate_durable_source(event,native_tree,universe,inv,push,binding)
    need(set(archive_members)==set(DURABLE_MEMBERS)
         and archive_members["ordinary-index.json"]==index_raw
         and digest(archive_members["ordinary-line-union.receipt.json"])==metadata["receiptSHA256"],
         "durable-receipt-index")
    expected=ordinary.durable_ordinary_union(context,config_hash,enabled,disabled,inv,maintained,
                                              results,index_raw,index_sha,universe,push)
    need(expected==archive_members, "durable-independent-byte-rejoin")
    # Independent existing verifier's max-overlap projection must also match
    # the reconstructed all-role data; not merely a matching producer hash.
    union=decode_json(expected["ordinary-line-union.json"])
    rows=union["rows"]
    need(type(rows) is list and len(rows)==len(maintained)
         and [r["path"] for r in rows]==sorted(maintained)
         and union["maintainedRoles"]==len(maintained) and union["compiledRoles"]==len(compiled)
         and union["mappedRoles"]==len(mapped) and union["maxOverlap"] is True
         and union["branchesMerged"] is union["functionsMerged"] is union["shaderExecutableCoverageAssessed"] is union["providerEligible"] is union["wholeProjectCoverage"] is False,
         "durable-line-geometry")
    for row in rows:
        path=row["path"];source=maintained[path]
        need(row["lines"]==[[n,v] for n,v in sorted(ordinary_data.get(path,{}).items())]
             and row["compiled"] is (path in compiled) and row["mapped"] is (path in mapped)
             and row["git"]==source["git"] and row["nativeBytes"]==source["native_bytes"]
             and row["nativeSHA256"]==source["native_sha256"] and row["sourceSHA256"]==source["sha256"]
             and row["physicalLines"]==source["lines"], "durable-role-exact")
    need(union["observedLineIDs"]==sum(len(v) for v in ordinary_data.values())
         and union["positiveLineIDs"]==sum(h>0 for v in ordinary_data.values() for h in v.values()),
         "durable-totals-exact")
    return {name:pin4(expected[name]) for name in DURABLE_MEMBERS}


def verify_same_push(event, context, config_hash, enabled, disabled, inv, maintained,
                     group_lanes, group_universe, index_raw, index_sha, ordinary_archives,
                     plan_raw, native_tree, source_bodies, pilot_metadata, pilot_archive,
                     actual_workflow_pin, source_actor_raw, pilot_workflow_raw, ordinary_workflow_raw,
                     ordinary_helper_bodies, ordinary_metadata, ordinary_config_raw, source_binding, durable_join=None):
    """Sole proposed pure composition; no CLI, filesystem, network or uploader.

    Do not identify these distinct run IDs as one run. A later owner must
    independently bind current workflow bodies, exact current tree and
    inventory, terminal producer and upload job, sole official artifact and
    all ordinary archives. Receipt is not independent raw LLVM export:
    this verifier rechecks the producer's typed normalized projection.
    """
    event_identity(event)
    require_live_binding(event,native_tree,ordinary_workflow_raw,pilot_workflow_raw,source_binding)
    need(actual_workflow_pin==source_binding["pilotWorkflowPin4"],"live-pilot-workflow-pin")
    plan = source_contract(plan_raw,native_tree,source_bodies,maintained)
    verify_ordinary_source(native_tree,ordinary_workflow_raw,ordinary_helper_bodies,ordinary_config_raw,source_binding["ordinaryWorkflowPin4"])
    need(type(config_hash) is str and config_hash == ORDINARY_CONFIG_PIN[1], "ordinary-config-hash")
    verify_pilot_source(native_tree,pilot_workflow_raw,actual_workflow_pin,source_actor_raw,plan_raw)
    verify_ordinary_context_authority(event,ordinary_metadata,enabled,index_sha,source_binding["ordinaryWorkflowPin4"])
    raw = verify_pilot_archive(event,pilot_metadata,pilot_archive,actual_workflow_pin,source_actor_raw,plan_raw)
    doc, mapping, fixed_compiled = verify_receipt(raw,pilot_metadata["receiptPin4"],event,plan,maintained)
    verify_markers(pilot_metadata,plan,doc)
    durable_pins=None
    if durable_join is None:
        ordinary, ordinary_compiled, ordinary_mapped, index_pin = verify_ordinary_artifacts(
            ordinary_event(event),context,config_hash,enabled,disabled,inv,maintained,
            group_lanes,group_universe,index_raw,index_sha,ordinary_archives,pilot_metadata["artifactId"])
    else:
        exact(durable_join,"metadata archive universe push","durable-join-fields")
        metadata=durable_join["metadata"];archive=durable_join["archive"]
        universe=durable_join["universe"];push=durable_join["push"]
        need(type(group_universe) is dict and group_universe==universe,"durable-group-universe")
        verify_durable_identity(event,metadata,ordinary_metadata,pilot_metadata,index_sha,archive,source_binding)
        validate_durable_source(event,native_tree,universe,inv,push,source_binding)
        archive_members=unpack_durable(archive)
        ordinary, ordinary_compiled, ordinary_mapped, index_pin, results = verify_ordinary_artifacts(
            ordinary_event(event),context,config_hash,enabled,disabled,inv,maintained,
            group_lanes,group_universe,index_raw,index_sha,ordinary_archives,pilot_metadata["artifactId"],
            metadata["artifactId"],True)
        durable_pins=independently_rejoin_durable(event,context,config_hash,enabled,disabled,inv,maintained,
            native_tree,universe,push,results,ordinary,ordinary_compiled,ordinary_mapped,
            index_raw,index_sha,archive_members,metadata,source_binding)
    report, rows, summary = delta_and_render(ordinary,ordinary_compiled,ordinary_mapped,
        mapping,fixed_compiled,maintained,set(plan["roles"]))
    return {"identity":event,"receiptPin4":pilot_metadata["receiptPin4"],"ordinaryIndexSHA256":index_pin,
            "report":report,"rows":rows,"summary":summary,
            "normalizedReceiptRejoined":True,"rawLLVMExportIndependentlyReparsed":False,
            "runtimeExecution":False,"providerUploaded":False,
            "durableOrdinaryIndependentRejoin":durable_pins is not None,"durableOrdinaryPin4":durable_pins}
