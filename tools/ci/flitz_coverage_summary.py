"""Provider-independent coverage summary from exact current GitHub run artifacts."""

import argparse
import hashlib
import io
import json
import os
import re
import stat
import struct
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path

from flitz_coverage_produce import Hold as ProducerHold
from flitz_coverage_produce import config_read, immutable_file, inside, source_inventory, tracked_config, wire
from flitz_coverage_validate import Refusal as ValidatorRefusal
from flitz_coverage_validate import regular_read

MIB = 1024 * 1024
REPOS = {"strmt7/FlitzZip", "strmt7/FlitzFS", "strmt7/FlitzRAM"}
LANE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
HEAD = re.compile(r"[0-9a-f]{40}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
UINT = re.compile(rb"(?:0|[1-9][0-9]{0,19})\Z")
CAPS = {
    "coverage.lcov": 64 * MIB,
    "coverage.receipt.json": 16 * MIB,
    "coverage-inventory.json": 16 * MIB,
    "producer.json": 16 * MIB,
}
ARCHIVE_CAP = 128 * MIB
TOTAL_ARCHIVE_CAP = 512 * MIB
LINE_CAP = 2_000_000


class Refusal(ValueError):
    """Fixed refusal; never disclose raw artifact contents, paths or credentials."""


def need(ok, reason):
    if not ok:
        raise Refusal(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pairs(items):
    result = {}
    for key, value in items:
        need(key not in result, "json-duplicate")
        result[key] = value
    return result


def decode(raw, canonical=False):
    value = json.loads(raw.decode("ascii" if canonical else "utf-8"), object_pairs_hook=pairs)
    need(type(value) is dict, "json-object")
    if canonical:
        need(wire(value) == raw, "json-canonical")
    return value


def positive(value):
    return type(value) is int and 0 < value < 2**63


def count(value):
    return type(value) is int and 0 <= value < 2**64


def exact_keys(value, keys):
    need(type(value) is dict and set(value) == set(keys.split()), "object-fields")


def labels(values):
    need(type(values) is list and all(type(x) is str and LANE.fullmatch(x) for x in values), "lane-label")
    need(values == sorted(set(values)) and len(values) <= 64, "lane-roster")
    return values


def artifact_name(ctx, lane):
    return f"flitz-coverage-{lane}-{ctx['run']}-{ctx['attempt']}"


def context(env, *, durable=False):
    repo, head = env.get("GITHUB_REPOSITORY"), env.get("GITHUB_SHA")
    need(repo in REPOS and type(head) is str and HEAD.fullmatch(head), "context-repo-head")
    need(env.get("GITHUB_API_URL") == "https://api.github.com", "context-api")
    need(env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_REF") == "refs/heads/main", "context-event")
    for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_REPOSITORY_ID"):
        need(re.fullmatch(r"[1-9][0-9]{0,18}", env.get(key, "")), "context-id")
    ctx = {
        "repo": repo,
        "head": head,
        "run": int(env["GITHUB_RUN_ID"]),
        "attempt": int(env["GITHUB_RUN_ATTEMPT"]),
        "repo_id": int(env["GITHUB_REPOSITORY_ID"]),
        "build": env.get("FLITZ_COVERAGE_BUILD_RESULT"),
    }
    need(ctx["build"] in ("success", "failure"), "context-build")
    event_raw = immutable_file(Path(env["GITHUB_EVENT_PATH"]), 16 * MIB)
    event = decode(event_raw)
    need(
        event["ref"] == "refs/heads/main"
        and event["after"] == head
        and event["repository"]["private"] is False
        and event["repository"]["full_name"] == repo
        and type(event["repository"]["id"]) is int
        and event["repository"]["id"] == ctx["repo_id"],
        "context-event-bind",
    )
    root = Path(env["GITHUB_WORKSPACE"]).resolve(strict=True)
    source_root_mark = durable_mark(root.lstat()) if durable else None
    if durable:
        need(stat.S_ISDIR(source_root_mark[2]),"durable-source-root")
    env = dict(env)
    env.pop("FLITZ_COVERAGE_API_TOKEN", None)
    raw = tracked_config(root, "tools/ci/flitz_coverage_config.json", env)
    cfg, config_hash = config_read(inside(root, "tools/ci/flitz_coverage_config.json"), raw)
    need(cfg["repo"] == repo.split("/")[-1], "context-config")
    enabled = labels(sorted(name for name, lane in cfg["native_lanes"].items() if lane["enabled"] is True))
    disabled = labels(sorted(set(cfg["native_lanes"]) - set(enabled)))
    need(enabled and len(enabled) + len(disabled) <= 64, "context-enabled")
    matrix = decode(env["FLITZ_COVERAGE_MATRIX"].encode("ascii"))
    expected = [
        {"lane": name, "os": "ubuntu-26.04" if cfg["native_lanes"][name]["platform"] == "linux" else "windows-2025"}
        for name in enabled
    ]
    need(matrix == {"include": expected}, "context-matrix")
    actual, inv = source_inventory(root, cfg, env)
    need(actual == head, "context-checkout")
    maintained = {p: row for p, row in inv.items() if row["class"] == "maintained" and row["language"] == "native"}
    need(maintained, "context-maintained")
    group_lanes = {name for name in enabled if cfg["native_lanes"][name].get("profile_mode") == "binary-id-groups"}
    group_universe = None
    if group_lanes:
        from flitz_coverage_produce import committed_source_universe

        group_universe = committed_source_universe(root, cfg, env, head, inv)
    result = (ctx, config_hash, enabled, disabled, inv, maintained, group_lanes, group_universe)
    return (*result, event_raw, root, source_root_mark) if durable else result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def list_exact_artifact(ctx, lane, token):
    need(type(token) is str and re.fullmatch(r"[\x21-\x7e]{20,512}", token), "api-token-shape")
    name = artifact_name(ctx, lane)
    query = urllib.parse.urlencode({"name": name, "per_page": 2})
    url = f"https://api.github.com/repos/{ctx['repo']}/actions/runs/{ctx['run']}/artifacts?{query}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": "2026-03-10",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10) as response:
        need(response.status == 200 and response.geturl() == url, "api-response")
        raw = response.read(MIB + 1)
        need(0 < len(raw) <= MIB and not response.read(1), "api-size")
    return select_artifact(ctx, lane, decode(raw))


def select_artifact(ctx, lane, value):
    exact_keys(value, "total_count artifacts")
    rows = value["artifacts"]
    need(
        type(rows) is list and type(value["total_count"]) is int and value["total_count"] == len(rows) <= 1,
        "api-roster",
    )
    if not rows:
        return None
    row = rows[0]
    run = row["workflow_run"]
    need(
        row["name"] == artifact_name(ctx, lane)
        and row["expired"] is False
        and positive(row["id"])
        and positive(row["size_in_bytes"])
        and row["size_in_bytes"] <= ARCHIVE_CAP
        and type(row["digest"]) is str
        and re.fullmatch(r"sha256:[0-9a-f]{64}", row["digest"])
        and type(run["id"]) is int
        and run["id"] == ctx["run"]
        and type(run["repository_id"]) is int
        and run["repository_id"] == ctx["repo_id"]
        and type(run["head_repository_id"]) is int
        and run["head_repository_id"] == ctx["repo_id"]
        and run["head_branch"] == "main"
        and run["head_sha"] == ctx["head"],
        "api-artifact-bind",
    )
    return {"lane": lane, "id": row["id"], "bytes": row["size_in_bytes"], "sha256": row["digest"][7:]}


def manifest(ctx, config_hash, enabled, disabled, rows):
    need(type(rows) is list and all(type(row) is dict for row in rows), "manifest-rows")
    lanes, ids, hashes = set(), set(), set()
    for row in rows:
        exact_keys(row, "lane id bytes sha256")
        need(
            row["lane"] in enabled
            and row["lane"] not in lanes
            and positive(row["id"])
            and row["id"] not in ids
            and positive(row["bytes"])
            and row["bytes"] <= ARCHIVE_CAP
            and type(row["sha256"]) is str
            and SHA.fullmatch(row["sha256"])
            and row["sha256"] not in hashes,
            "manifest-role",
        )
        lanes.add(row["lane"])
        ids.add(row["id"])
        hashes.add(row["sha256"])
    need(sum(row["bytes"] for row in rows) <= TOTAL_ARCHIVE_CAP, "manifest-size")
    need(ctx["build"] != "success" or lanes == set(enabled), "missing-artifact-after-success")
    return {
        "schema": "flitz-native-coverage-summary-index-v1",
        "context": ctx,
        "config_sha256": config_hash,
        "enabled": enabled,
        "disabled": disabled,
        "artifacts": sorted(rows, key=lambda row: row["lane"]),
    }


def raw_archives(directory, records):
    expected = {row["sha256"]: row for row in records}
    files = []
    need(not directory.is_symlink(), "archive-directory")
    if directory.exists():
        need(directory.resolve(strict=True) == directory and directory.is_dir(), "archive-directory")
        for count_entries, entry in enumerate(directory.iterdir(), start=1):
            need(count_entries <= len(expected), "archive-count")
            need(entry.resolve(strict=True) == entry and not entry.is_symlink(), "archive-path")
            if entry.is_file():
                files.append(entry)
            else:
                need(entry.is_dir(), "archive-path")
                before = len(files)
                for child in entry.iterdir():
                    need(
                        child.resolve(strict=True) == child and not child.is_symlink() and child.is_file(),
                        "archive-path",
                    )
                    files.append(child)
                    need(len(files) == before + 1 and len(files) <= len(expected), "archive-count")
                need(len(files) == before + 1, "archive-count")
            need(len(files) <= len(expected), "archive-count")
    need(len(files) == len(expected), "archive-count")
    seen = set()
    for path in files:
        observed = path.lstat()
        need(observed.st_nlink == 1 and observed.st_size in {r["bytes"] for r in records}, "archive-file-shape")
        extent, sha, _, raw = regular_read(path, ARCHIVE_CAP, retain=True)
        need(
            raw is not None and sha in expected and sha not in seen and extent == expected[sha]["bytes"],
            "archive-digest-size",
        )
        seen.add(sha)
        yield expected[sha]["lane"], unpack(raw)
    need(seen == set(expected), "archive-roster")


def unpack(raw):
    need(22 <= len(raw) <= ARCHIVE_CAP, "zip-extent")
    # Standard non-split, bounded central directory. The actual hosted wire
    # must satisfy this exact grammar; no generic extraction.
    p = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557))
    need(p >= 0 and p + 22 <= len(raw), "zip-eocd")
    magic, disk, cd_disk, local_count, total_count, cd_size, cd_start, comment = struct.unpack_from("<4s4H2LH", raw, p)
    need(
        magic == b"PK\x05\x06"
        and disk == cd_disk == 0
        and local_count == total_count == len(CAPS)
        and 0 < cd_size <= 65536
        and cd_start + cd_size == p
        and comment == 0
        and p + 22 == len(raw),
        "zip-layout",
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        need(len(infos) == len(CAPS) and {i.filename for i in infos} == set(CAPS), "zip-roster")
        result = {}
        for info in infos:
            mode = (info.external_attr >> 16) & 0xFFFF
            need(
                info.orig_filename == info.filename
                and not info.is_dir()
                and stat.S_IFMT(mode) in (0, stat.S_IFREG)
                and not (info.flag_bits & 1)
                and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                and 0 < info.file_size <= CAPS[info.filename]
                and 0 < info.compress_size <= ARCHIVE_CAP
                and 0 <= info.header_offset < cd_start,
                "zip-member-shape",
            )
            with archive.open(info) as stream:
                body = stream.read(info.file_size + 1)
                need(len(body) == info.file_size and not stream.read(1), "zip-member-size")
            result[info.filename] = body
        return result


def number(raw):
    need(UINT.fullmatch(raw) is not None, "lcov-integer")
    value = int(raw)
    need(value < 2**64, "lcov-integer")
    return value


def report_lines(raw, allowed):
    need(0 < len(raw) <= CAPS["coverage.lcov"] and raw.endswith(b"\n"), "lcov-size")
    need(b"\r" not in raw and b"\x00" not in raw and raw.count(b"\n") <= LINE_CAP, "lcov-shape")
    rows = raw[:-1].split(b"\n")
    result, at = {}, 0
    while at < len(rows):
        need(rows[at].startswith(b"SF:"), "lcov-source")
        path = rows[at][3:].decode("ascii")
        need(path in allowed and path not in result, "lcov-source")
        need(not result or path > next(reversed(result)), "lcov-source-order")
        at += 1
        data = {}
        while at < len(rows) and rows[at].startswith(b"DA:"):
            pieces = rows[at][3:].split(b",")
            need(len(pieces) == 2, "lcov-detail")
            line, hits = map(number, pieces)
            need(0 < line <= allowed[path]["lines"] and (not data or line > next(reversed(data))), "lcov-detail")
            data[line] = hits
            at += 1
        need(bool(data), "lcov-empty-file")
        lf, lh = len(data), sum(value > 0 for value in data.values())
        expected = [f"LF:{lf}".encode(), f"LH:{lh}".encode(), b"end_of_record"]
        need(rows[at : at + 3] == expected, "lcov-totals")
        result[path] = data
        at += 3
    need(result and any(hits > 0 for data in result.values() for hits in data.values()), "lcov-no-hit")
    return result


def paths(values, allowed):
    need(type(values) is list and all(type(p) is str and p in allowed for p in values), "source-roster")
    need(values == sorted(set(values)), "source-roster-order")
    return set(values)


def group_counts(value, physical_lines, empty=False):
    exact_keys(value, "LF LH BRF BRH")
    need(
        all(type(n) is int and 0 <= n <= LINE_CAP for n in value.values())
        and value["LH"] <= value["LF"]
        and value["BRH"] <= value["BRF"]
        and (physical_lines is None or value["LF"] <= physical_lines)
        and (not empty or value["LH"] == value["BRH"] == 0),
        "bundle-group-counts",
    )
    return value


def group_native_partition(group, compiled_rows, tracked):
    # The raw paired LLVM summary-only JSON stays in the build-job custody.
    # This retained summary verifies its bounded compact representation and
    # the current independently joined tracked role roster; it does not
    # reparse raw reports or claim a native branch metric for the union.
    from flitz_coverage_validate import GROUP_NATIVE_FILES, GROUP_NATIVE_METRICS

    partition = group["native_source_partition"]
    need(type(partition) is list and len(partition) <= GROUP_NATIVE_FILES, "bundle-group-native-partition")
    observed = {}
    mapped = {}
    for row in partition:
        exact_keys(row, "path git class language empty measured")
        path = row["path"]
        need(
            type(path) is str
            and path in tracked
            and path not in observed
            and all(row[k] == tracked[path][k] for k in ("git", "class", "language"))
            and row["language"] == "native"
            and row["class"] in ("maintained", "test", "vendor", "generated"),
            "bundle-group-native-role",
        )
        for phase in ("empty", "measured"):
            exact_keys(row[phase], " ".join(GROUP_NATIVE_METRICS))
        for metric in GROUP_NATIVE_METRICS:
            before, after = row["empty"][metric], row["measured"][metric]
            need(
                type(before) is type(after) is list
                and len(before) == len(after) == 2
                and all(type(value) is int and 0 <= value < 2**63 for value in (*before, *after))
                and before[0] == after[0]
                and before[1] == 0
                and after[1] <= after[0],
                "bundle-group-native-pair",
            )
        observed[path] = row
        if row["class"] == "maintained":
            need(path in compiled_rows and row["git"] == compiled_rows[path]["git"], "bundle-group-native-maintained")
            mapped[path] = row
    need(
        list(observed) == sorted(observed)
        and group["mapped_maintained_sources"] == sorted(mapped)
        and group["no_maintained_mapping"] is (not mapped),
        "bundle-group-native-mapped-roster",
    )
    return mapped


def group_file_evidence(group, compiled_rows, native_partition):
    evidence = group["native_and_detail_files"]
    need(type(evidence) is list and len(evidence) <= len(compiled_rows), "bundle-group-evidence")
    names = [row["path"] for row in evidence]
    need(paths(names, compiled_rows) == set(native_partition), "bundle-group-native-lcov-roster")
    mapped, line_mapped, discrepancies = set(native_partition), set(), set()
    record_counts = [0, 0]
    line_denominators = {}
    for row in evidence:
        exact_keys(
            row,
            "path empty_records measured_records empty_unique measured_unique summary_discrepancy",
        )
        path = row["path"]
        extent = compiled_rows[path]["lines"]
        denominators = []
        mismatch = False
        for index, (phase, empty) in enumerate((("empty", True), ("measured", False))):
            unique = group_counts(row[phase + "_unique"], extent, empty)
            records = row[phase + "_records"]
            need(type(records) is list and records, "bundle-group-records")
            record_counts[index] += len(records)
            need(record_counts[index] <= LINE_CAP, "bundle-group-record-cap")
            details = []
            for rec in records:
                exact_keys(rec, "native detail")
                native = group_counts(rec["native"], None, empty)
                authoritative = native_partition[path][phase]
                expected_native = {
                    "LF": authoritative["lines"][0],
                    "LH": authoritative["lines"][1],
                    "BRF": authoritative["branches"][0],
                    "BRH": authoritative["branches"][1],
                }
                need(native == expected_native, "bundle-group-native-lcov-summary")
                detail = group_counts(rec["detail"], extent, empty)
                denominators.append((native["LF"], native["BRF"]))
                need((detail["LF"], detail["BRF"]) == (unique["LF"], unique["BRF"]), "bundle-group-geometry")
                mismatch |= native != detail
                details.append(detail)
            for key in ("LH", "BRH"):
                need(
                    max(d[key] for d in details) <= unique[key] <= sum(d[key] for d in details),
                    "bundle-group-unique",
                )
        before, after = row["empty_unique"], row["measured_unique"]
        need(
            len(set(denominators)) == 1
            and (before["LF"], before["BRF"]) == (after["LF"], after["BRF"])
            and row["summary_discrepancy"] is mismatch,
            "bundle-group-pair",
        )
        if after["LF"]:
            line_mapped.add(path)
            line_denominators[path] = (after["LF"], after["LH"])
        if mismatch:
            discrepancies.add(path)
    need(
        group["mapped_paths"] == sorted(mapped)
        and group["line_mapped_paths"] == sorted(line_mapped)
        and group["summary_discrepancy_paths"] == sorted(discrepancies)
        and all(
            type(group[key]) is int and group[key] == n
            for key, n in zip(("empty_records", "measured_records"), record_counts, strict=True)
        ),
        "bundle-group-evidence-roster",
    )
    return mapped, discrepancies, line_denominators


def grouped_scope(receipt, inventory, producer, compiled_rows):
    # Recheck the retained metadata join only. The original scope, executable
    # bodies, profiles and raw LCOV are NOT members of the summary artifact.
    # Their contents were checked by the independent build-job validator.
    from flitz_coverage_validate import (
        GROUP_LIMIT,
        GROUP_NATIVE_CAP,
        GROUP_PROFILE_CAP,
        GROUP_RAW_CAP,
        GROUP_RAW_LIMIT,
        GROUP_RAW_NAME,
        OBJECT_CAP,
        REPORT_CAP,
        ROLE_CAP,
        group_id,
        group_pin4,
        relative_name,
    )
    from flitz_coverage_validate import number as group_number

    groups = producer["groups"]
    observed = receipt["groups"]
    need(
        type(groups) is list and type(observed) is list and 0 < len(groups) == len(observed) <= GROUP_LIMIT,
        "bundle-group-roster",
    )
    base_keys = (
        "binary_path binary_pin4 build_id raw_profiles merged_profile empty_lcov measured_lcov source_whitelist "
        "native_summary_empty native_summary_measured native_source_partition mapped_maintained_sources "
        "no_maintained_mapping"
    )
    extra_keys = (
        " empty_records measured_records native_and_detail_files summary_discrepancy_paths "
        "mapped_paths line_mapped_paths"
    )
    whitelist = [{"path": p, "sha256": r["sha256"]} for p, r in sorted(compiled_rows.items())]
    # verify_group_bundle already requires exact independently derived
    # tracked_source_universe wire, not only the classified/native subset.
    tracked_rows = inventory["tracked_source_universe"]["rows"]
    tracked = {r["path"]: r for r in tracked_rows}
    need(len(tracked) == len(tracked_rows), "bundle-group-tracked-roster")
    roster, seen_paths, binary_names, group_ids = [], set(), set(), set()
    raw_count = raw_bytes = lower = 0
    mapped, discrepancies, line_bounds = set(), set(), {}
    graph = inventory["default_build_graph"]
    exact_keys(graph, "input_count input_sha256 build_ninja_sha256 instrumented_targets counts")
    need(
        positive(graph["input_count"])
        and graph["input_count"] <= 200_000
        and all(type(graph[k]) is str and SHA.fullmatch(graph[k]) for k in ("input_sha256", "build_ninja_sha256")),
        "bundle-group-build-graph",
    )
    targets = graph["instrumented_targets"]
    states = ("default-built", "configured-not-default", "object-library-deps-only")
    counts = dict.fromkeys(states, 0)
    target_hashes, built = [], 0
    code_roles = {r["path"] for r in inventory["files"] if r["class"] in ("maintained", "test")}
    need(type(targets) is list and 0 < len(targets) <= ROLE_CAP, "bundle-group-targets")
    for row in targets:
        exact_keys(row, "target_sha256 source_roles artifact_count status")
        need(
            type(row["target_sha256"]) is str
            and SHA.fullmatch(row["target_sha256"])
            and bool(paths(row["source_roles"], code_roles))
            and row["status"] in states
            and count(row["artifact_count"])
            and row["artifact_count"] <= ROLE_CAP
            and (row["artifact_count"] == 0) == (row["status"] == "object-library-deps-only"),
            "bundle-group-target",
        )
        target_hashes.append(row["target_sha256"])
        counts[row["status"]] += 1
        if row["status"] == "default-built":
            built += row["artifact_count"]
    exact_keys(graph["counts"], " ".join(states))
    need(
        target_hashes == sorted(set(target_hashes))
        and all(type(graph["counts"][key]) is int for key in states)
        and graph["counts"] == counts
        and len(groups) <= ROLE_CAP
        and len(groups) <= built <= ROLE_CAP,
        "bundle-group-target-roster",
    )

    def add_ref(ref, expected, cap, minimum=1):
        exact_keys(ref, "path pin4")
        name = relative_name(ref["path"])
        need(name == expected and name.casefold() not in seen_paths, "bundle-group-path")
        seen_paths.add(name.casefold())
        return group_pin4(ref["pin4"], cap, minimum)[0]

    for index, (group, evidence) in enumerate(zip(groups, observed, strict=True)):
        exact_keys(group, base_keys)
        exact_keys(evidence, base_keys + extra_keys)
        need(wire({k: evidence[k] for k in group}) == wire(group), "bundle-group-producer")
        name = relative_name(group["binary_path"])
        bid = group_id(group["build_id"])
        need(
            name.casefold() not in binary_names
            and (not roster or roster[-1]["binary_path"] < name)
            and bid not in group_ids
            and wire(group["source_whitelist"]) == wire(whitelist),
            "bundle-group-binary",
        )
        binary_names.add(name.casefold())
        group_ids.add(bid)
        lower += group_pin4(group["binary_pin4"], OBJECT_CAP)[0]
        roster.append({k: group[k] for k in ("binary_path", "binary_pin4", "build_id")})
        profiles = group["raw_profiles"]
        need(type(profiles) is list and 0 < len(profiles) <= GROUP_RAW_LIMIT, "bundle-group-profiles")
        raw_names = []
        for profile in profiles:
            exact_keys(profile, "path pin4 build_id")
            name = relative_name(profile["path"])
            parts = name.split("/")
            need(len(parts) == 2 and parts[0] == "profiles", "bundle-group-profile-path")
            match = GROUP_RAW_NAME.fullmatch(parts[1])
            need(match is not None and match[1] == bid == profile["build_id"], "bundle-group-profile-id")
            group_number(match[2])
            need(group_number(match[3], (1 << 31) - 1) > 0, "bundle-group-profile-pid")
            raw_bytes += add_ref({"path": name, "pin4": profile["pin4"]}, name, GROUP_RAW_CAP)
            raw_count += 1
            need(raw_count <= GROUP_RAW_LIMIT and raw_bytes <= GROUP_PROFILE_CAP, "bundle-group-profile-cap")
            raw_names.append(name)
        need(raw_names == sorted(set(raw_names)), "bundle-group-profile-roster")
        folder = f"profile-groups/group-{index:03d}/"
        lower += add_ref(group["merged_profile"], folder + "merged.profdata", GROUP_PROFILE_CAP)
        empty = add_ref(group["empty_lcov"], folder + "empty.lcov", REPORT_CAP, 0)
        measured = add_ref(group["measured_lcov"], folder + "measured.lcov", REPORT_CAP, 0)
        native = group_native_partition(group, compiled_rows, tracked)
        need((empty == 0) == (measured == 0) == (not native), "bundle-group-report-pair")
        lower += empty + measured
        lower += add_ref(group["native_summary_empty"], folder + "empty.native.json", GROUP_NATIVE_CAP)
        lower += add_ref(group["native_summary_measured"], folder + "measured.native.json", GROUP_NATIVE_CAP)
        gm, gd, bounds = group_file_evidence(evidence, compiled_rows, native)
        need(bool(evidence["native_and_detail_files"]) == bool(native), "bundle-group-report-evidence")
        mapped |= gm
        discrepancies |= gd
        for path, pair in bounds.items():
            line_bounds.setdefault(path, []).append(pair)
    need(
        digest(wire(roster)) == receipt["group_roster_sha256"]
        and all(
            type(producer[key]) is int
            and producer[key] == expected
            and type(receipt[key]) is int
            and receipt[key] == expected
            for key, expected in (("profile_count", raw_count), ("profile_bytes", raw_bytes))
        )
        and 0 < lower + raw_bytes <= producer["guard_accounted_bytes"] <= OBJECT_CAP
        and type(producer["guard_accounted_bytes"]) is type(receipt["guard_accounted_bytes"]) is int
        and producer["guard_accounted_bytes"] == receipt["guard_accounted_bytes"],
        "bundle-group-profile-totals",
    )
    return mapped, discrepancies, line_bounds


def verify_group_bundle(ctx, config_hash, lane, inv, maintained, bundle, receipt, inventory, producer, universe):
    from flitz_coverage_validate import GROUP_ATTRIBUTION, GROUP_INVENTORY_SCHEMA, GROUP_PRODUCER_SCHEMA

    exact_keys(
        receipt,
        (
            "schema repo head lane run compiler profile_sha256 group_roster_sha256 scope_sha256 producer_sha256 "
            "inventory_sha256 report_sha256 report_bytes coverage_mode branches_uploaded summary_discrepancy_paths "
            "groups files totals compiled_without_mapping mapped_without_uploaded_lines uncompiled_sources "
            "source_inventory_count compiled_source_count registered_tests passed_tests skipped_tests profile_count "
            "profile_bytes guard_accounted_bytes counts_scoped_to_one_profile group_scope test_attribution "
            "carryforward_allowed freshness_verified_here functions_uploaded build_execution_verified_here "
            "upload_performed"
        ),
    )
    exact_keys(
        inventory,
        (
            "schema repo head lane run files compiled_maintained_native uncompiled_maintained_native "
            "default_build_graph tracked_source_universe all_other_languages_and_platforms_not_counted"
        ),
    )
    exact_keys(
        producer,
        (
            "schema state repo head lane run compiler config_sha256 tools profile_count profile_bytes "
            "guard_accounted_bytes scope_sha256 inventory_sha256 groups tests actual_mount physical_gpu upload "
            "test_attribution"
        ),
    )
    repo = ctx["repo"].split("/")[-1]
    run = {"id": str(ctx["run"]), "attempt": ctx["attempt"], "job": "build"}
    for obj in (receipt, inventory, producer):
        need(
            obj["repo"] == repo
            and obj["head"] == ctx["head"]
            and obj["lane"] == lane
            and wire(obj["run"]) == wire(run),
            "bundle-group-identity",
        )
    exact_keys(receipt["compiler"], "id version flags_sha256 toolchain_sha256")
    report = bundle["coverage.lcov"]
    need(
        inventory["schema"] == GROUP_INVENTORY_SCHEMA
        and producer["schema"] == GROUP_PRODUCER_SCHEMA
        and wire(inventory["tracked_source_universe"]) == wire(universe)
        and wire(inventory["files"]) == wire([inv[p] for p in sorted(inv)])
        and inventory["all_other_languages_and_platforms_not_counted"] is True
        and producer["state"] == "CAPTURE_COMPLETE"
        and producer["config_sha256"] == config_hash
        and receipt["producer_sha256"] == digest(bundle["producer.json"])
        and receipt["inventory_sha256"] == producer["inventory_sha256"] == digest(bundle["coverage-inventory.json"])
        and receipt["scope_sha256"] == producer["scope_sha256"]
        and all(
            type(receipt[k]) is str and SHA.fullmatch(receipt[k])
            for k in ("scope_sha256", "profile_sha256", "group_roster_sha256")
        )
        and wire(receipt["compiler"]) == wire(producer["compiler"])
        and receipt["compiler"]["id"] == "clang"
        and type(receipt["compiler"]["version"]) is str
        and 0 < len(receipt["compiler"]["version"]) <= 128
        and SHA.fullmatch(receipt["compiler"]["flags_sha256"])
        and type(producer["tools"]) is dict
        and bool(producer["tools"])
        and receipt["compiler"]["toolchain_sha256"] == digest(wire(producer["tools"]))
        and receipt["group_scope"] == "per-binary-id-paired-unique-da"
        and receipt["test_attribution"] == producer["test_attribution"] == GROUP_ATTRIBUTION
        and receipt["coverage_mode"] == "line-only-unique-da"
        and all(
            receipt[k] is False
            for k in (
                "branches_uploaded",
                "functions_uploaded",
                "counts_scoped_to_one_profile",
                "carryforward_allowed",
                "freshness_verified_here",
                "build_execution_verified_here",
                "upload_performed",
            )
        )
        and producer["upload"] is producer["actual_mount"] is producer["physical_gpu"] is False
        and type(receipt["report_bytes"]) is int
        and receipt["report_bytes"] == len(report)
        and receipt["report_sha256"] == digest(report),
        "bundle-group-receipt",
    )
    compiled = paths(inventory["compiled_maintained_native"], maintained)
    uncompiled = paths(inventory["uncompiled_maintained_native"], maintained)
    need(
        compiled
        and compiled.isdisjoint(uncompiled)
        and compiled | uncompiled == set(maintained)
        and type(receipt["source_inventory_count"]) is int
        and receipt["source_inventory_count"] == len(maintained)
        and type(receipt["compiled_source_count"]) is int
        and receipt["compiled_source_count"] == len(compiled)
        and receipt["uncompiled_sources"] == sorted(uncompiled),
        "bundle-group-source-partition",
    )
    compiled_rows = {p: maintained[p] for p in compiled}
    testsets = {}
    exact_keys(producer["tests"], "registered passed skipped")
    for key in ("registered", "passed", "skipped"):
        values = receipt[key + "_tests"]
        need(
            type(values) is list
            and all(type(x) is str and 0 < len(x) <= 512 for x in values)
            and values == sorted(set(values))
            and type(producer["tests"][key]) is int
            and producer["tests"][key] == len(values),
            "bundle-group-tests",
        )
        testsets[key] = set(values)
    need(
        testsets["passed"]
        and testsets["passed"].isdisjoint(testsets["skipped"])
        and testsets["passed"] | testsets["skipped"] == testsets["registered"],
        "bundle-group-tests",
    )
    mapped, discrepancies, bounds = grouped_scope(receipt, inventory, producer, compiled_rows)
    data = report_lines(report, compiled_rows)
    need(
        set(data) == set(bounds)
        and receipt["compiled_without_mapping"] == sorted(compiled - mapped)
        and receipt["mapped_without_uploaded_lines"] == sorted(mapped - set(data))
        and receipt["summary_discrepancy_paths"] == sorted(discrepancies),
        "bundle-group-mapped-partition",
    )
    need(type(receipt["files"]) is list and len(receipt["files"]) == len(data), "bundle-group-files")
    metrics = "lines lines_hit branches branches_hit function_rows function_rows_hit"
    for row, (path, lines) in zip(receipt["files"], data.items(), strict=True):
        exact_keys(row, "path " + metrics)
        lf, lh = len(lines), sum(value > 0 for value in lines.values())
        per_group = bounds[path]
        need(
            row["path"] == path
            and type(row["lines"]) is type(row["lines_hit"]) is int
            and row["lines"] == lf
            and row["lines_hit"] == lh
            and max(x[0] for x in per_group) <= lf <= sum(x[0] for x in per_group)
            and max(x[1] for x in per_group) <= lh <= sum(x[1] for x in per_group)
            and all(row[k] is None for k in metrics.split()[2:]),
            "bundle-group-file-scalar",
        )
    totals = receipt["totals"]
    exact_keys(totals, metrics)
    need(
        all(
            type(totals[k]) is int and totals[k] == sum(row[k] for row in receipt["files"])
            for k in ("lines", "lines_hit")
        )
        and all(totals[k] is None for k in metrics.split()[2:]),
        "bundle-group-totals",
    )
    return {
        "data": data,
        "compiled": compiled,
        "mapped": mapped,
        "discrepancies": len(discrepancies),
        "passed": len(testsets["passed"]),
        "skipped": len(testsets["skipped"]),
        "groups": len(producer["groups"]),
    }


def verify_bundle(ctx, config_hash, lane, inv, maintained, bundle, group_universe=None):
    need(set(bundle) == set(CAPS), "bundle-roster")
    receipt = decode(bundle["coverage.receipt.json"], canonical=True)
    inventory = decode(bundle["coverage-inventory.json"], canonical=True)
    producer = decode(bundle["producer.json"], canonical=True)
    grouped = receipt["schema"] == "flitz-native-coverage-receipt-v3"
    need(grouped == (group_universe is not None), "bundle-config-profile-mode")
    if grouped:
        return verify_group_bundle(
            ctx, config_hash, lane, inv, maintained, bundle, receipt, inventory, producer, group_universe
        )
    report = bundle["coverage.lcov"]
    repo = ctx["repo"].split("/")[-1]
    run = {"id": str(ctx["run"]), "attempt": ctx["attempt"], "job": "build"}
    for obj in (receipt, inventory, producer):
        need(obj["repo"] == repo and obj["head"] == ctx["head"] and obj["lane"] == lane, "bundle-identity")
    need(
        receipt["run"] == inventory["run"] == run
        and type(receipt["run"]["attempt"]) is type(inventory["run"]["attempt"]) is int,
        "bundle-run",
    )
    need(
        receipt["schema"] == "flitz-native-coverage-receipt-v2"
        and inventory["schema"] == "flitz-coverage-source-inventory-v1"
        and producer["schema"] == "flitz-native-coverage-producer-v1"
        and producer["state"] == "CAPTURE_COMPLETE"
        and producer["config_sha256"] == config_hash
        and receipt["producer_sha256"] == digest(bundle["producer.json"])
        and receipt["scope_sha256"] == producer["scope_sha256"]
        and SHA.fullmatch(receipt["scope_sha256"])
        and receipt["compiler"]["id"] in ("clang", "clang-cl")
        and receipt["compiler"]["toolchain_sha256"] == digest(wire(producer["tools"]))
        and receipt["counts_scoped_to_one_profile"] is True
        and receipt["carryforward_allowed"] is False
        and receipt["functions_uploaded"] is False
        and receipt["upload_performed"] is False
        and producer["upload"] is producer["actual_mount"] is producer["physical_gpu"] is False
        and inventory["all_other_languages_and_platforms_not_counted"] is True
        and receipt["coverage_mode"] == "line-only-unique-da"
        and receipt["branches_uploaded"] is False
        and type(receipt["report_bytes"]) is int
        and receipt["report_bytes"] == len(report)
        and receipt["report_sha256"] == digest(report),
        "bundle-receipt",
    )
    # Exact current physical and native input roster must match; future
    # differing platform checkouts require separate qualified normalization.
    need(inventory["files"] == [inv[p] for p in sorted(inv)], "bundle-current-source")
    compiled = paths(inventory["compiled_maintained_native"], maintained)
    uncompiled = paths(inventory["uncompiled_maintained_native"], maintained)
    need(
        compiled and compiled.isdisjoint(uncompiled) and compiled | uncompiled == set(maintained),
        "bundle-source-scope",
    )
    need(
        type(receipt["source_inventory_count"]) is int
        and receipt["source_inventory_count"] == len(maintained)
        and type(receipt["compiled_source_count"]) is int
        and receipt["compiled_source_count"] == len(compiled)
        and receipt["uncompiled_sources"] == sorted(uncompiled),
        "bundle-source-counts",
    )
    profiles = receipt["profile_inputs"]
    need(
        type(profiles) is list
        and len(profiles) == 1
        and digest(wire(profiles)) == receipt["profile_inputs_sha256"]
        and producer["profdata"] == {k: profiles[0][k] for k in ("bytes", "sha256")}
        and positive(profiles[0]["bytes"])
        and SHA.fullmatch(profiles[0]["sha256"]),
        "bundle-profile",
    )
    for source, key in (("empty", "empty"), ("observed", "measured")):
        need(
            producer[source] == {"bytes": receipt[key + "_bytes"], "sha256": receipt[key + "_sha256"]}
            and positive(receipt[key + "_bytes"])
            and SHA.fullmatch(receipt[key + "_sha256"]),
            "bundle-raw-receipt",
        )
    testsets = {}
    for key in ("registered", "passed", "skipped"):
        values = receipt[key + "_tests"]
        need(
            type(values) is list
            and all(type(x) is str and 0 < len(x) <= 128 for x in values)
            and values == sorted(set(values))
            and type(producer["tests"][key]) is int
            and producer["tests"][key] == len(values),
            "bundle-tests",
        )
        testsets[key] = set(values)
    need(
        testsets["passed"]
        and testsets["passed"].isdisjoint(testsets["skipped"])
        and testsets["passed"] | testsets["skipped"] == testsets["registered"],
        "bundle-tests",
    )
    data = report_lines(report, {p: maintained[p] for p in compiled})
    no_map = paths(receipt["compiled_without_mapping"], maintained)
    no_lines = paths(receipt["mapped_without_uploaded_lines"], maintained)
    need(
        set(data).isdisjoint(no_map)
        and set(data).isdisjoint(no_lines)
        and no_map.isdisjoint(no_lines)
        and set(data) | no_map | no_lines == compiled,
        "bundle-mapped-scope",
    )
    need(type(receipt["files"]) is list and len(receipt["files"]) == len(data), "bundle-file-count")
    for row, (path, lines) in zip(receipt["files"], data.items(), strict=True):
        exact_keys(row, "path lines lines_hit branches branches_hit function_rows function_rows_hit")
        need(
            row["path"] == path
            and type(row["lines"]) is int
            and row["lines"] == len(lines)
            and type(row["lines_hit"]) is int
            and row["lines_hit"] == sum(value > 0 for value in lines.values())
            and row["branches"] is row["branches_hit"] is None
            and count(row["function_rows"])
            and count(row["function_rows_hit"])
            and row["function_rows_hit"] <= row["function_rows"],
            "bundle-file-scalar",
        )
    totals = receipt["totals"]
    exact_keys(totals, "lines lines_hit branches branches_hit function_rows function_rows_hit")
    need(
        totals["branches"] is totals["branches_hit"] is None
        and all(
            type(totals[key]) is int and totals[key] == sum(row[key] for row in receipt["files"])
            for key in ("lines", "lines_hit", "function_rows", "function_rows_hit")
        ),
        "bundle-totals",
    )
    discrepancies = paths(receipt["summary_discrepancy_paths"], maintained)
    need(discrepancies <= compiled, "bundle-discrepancies")
    return {
        "data": data,
        "compiled": compiled,
        "mapped": set(data) | no_lines,
        "discrepancies": len(discrepancies),
        "passed": len(testsets["passed"]),
        "skipped": len(testsets["skipped"]),
    }


def fraction(data):
    lines = sum(len(rows) for rows in data.values())
    hits = sum(value > 0 for rows in data.values() for value in rows.values())
    return hits, lines


def chart(hits, lines):
    need(0 <= hits <= lines, "summary-fraction")
    if not lines:
        return "not measured"
    # Exact floor to whole hundredths; never round up an observed percentage.
    scaled = hits * 10000 // lines
    filled = hits * 20 // lines
    return f"{hits}/{lines} ({scaled // 100}.{scaled % 100:02d}%) " + ("#" * filled + "." * (20 - filled))



DURABLE_UNION_CAP = 16 * MIB
DURABLE_MEMBERS = ("ordinary-index.json", "ordinary-source-inventory.json",
                   "ordinary-line-union.json", "ordinary-line-union.receipt.json")


def durable_pin(raw):
    need(type(raw) is bytes and 0 < len(raw) <= DURABLE_UNION_CAP, "durable-member-cap")
    framed = b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
    return [len(raw), digest(raw), hashlib.sha1(framed, usedforsecurity=False).hexdigest(),
            digest(framed)]


def durable_source_provenance(ctx,inv,universe,event):
    """Bind the complete original HEAD/index source roster and push boundary."""
    exact_keys(universe,"schema head tree tree_roster_sha256 index_roster_sha256 tracked classified suffix_exempt rows all_tracked_head_index_exact")
    need(universe["schema"]=="flitz-tracked-source-universe-v1" and universe["head"]==ctx["head"]
         and type(universe["tree"]) is str and HEAD.fullmatch(universe["tree"]) and universe["tree"]!="0"*40
         and all(type(universe[k]) is str and SHA.fullmatch(universe[k]) and universe[k]!="0"*64
                 for k in ("tree_roster_sha256","index_roster_sha256"))
         and universe["all_tracked_head_index_exact"] is True
         and all(count(universe[k]) for k in ("tracked","classified","suffix_exempt"))
         and type(universe["rows"]) is list and 0<len(universe["rows"])<=16384
         and universe["tracked"]==len(universe["rows"])
         and universe["classified"]==len(inv)
         and universe["classified"]+universe["suffix_exempt"]==universe["tracked"],
         "durable-native-universe")
    roles={}
    paths=[]
    for row in universe["rows"]:
        exact_keys(row,"path mode git language class")
        p=row["path"]
        need(type(p) is str and 0<len(p)<=512 and type(row["git"]) is str and HEAD.fullmatch(row["git"])
             and row["git"]!="0"*40 and row["mode"] in ("100644","100755","120000","160000"),
             "durable-native-row")
        paths.append(p)
        if row["class"]=="suffix-exempt":
            need(row["language"] is None and p not in inv,"durable-native-exempt")
        else:
            need(p in inv and p not in roles and
                 all(row[k]==inv[p][k] for k in ("git","class","language")),"durable-native-role")
            roles[p]=row
    need(paths==sorted(set(paths)) and set(roles)==set(inv),"durable-native-complete")
    need(type(event) is dict and event.get("ref")=="refs/heads/main" and event.get("after")==ctx["head"]
         and type(event.get("before")) is str and HEAD.fullmatch(event["before"])
         and event["before"] not in ("0"*40,ctx["head"])
         and all(event.get(k) is False for k in ("forced","created","deleted"))
         and type(event.get("repository")) is dict
         and event["repository"].get("id")==ctx["repo_id"]
         and type(event["repository"].get("id")) is int
         and event["repository"].get("full_name")==ctx["repo"]
         and event["repository"].get("private") is False,"durable-push-provenance")
    return {"pushBefore":event["before"],"pushAfter":ctx["head"],"headTree":universe["tree"],
            "fullNativeHeadIndexPin4":durable_pin(wire(universe)),
            "allTrackedHeadIndexExact":True,"directParentVerified":False}


def durable_ordinary_union(ctx, config_hash, enabled, disabled, inv, maintained,
                           results, index_raw, index_sha, universe, event):
    """Pure current complete artifact result projection, not provider authority."""
    exact_keys(ctx,"repo head run attempt repo_id build")
    need(ctx["repo"] in REPOS and type(ctx["head"]) is str and HEAD.fullmatch(ctx["head"])
         and ctx["head"] != "0"*40
         and all(type(ctx[k]) is int and 0 < ctx[k] < 2**53 for k in ("run","attempt","repo_id"))
         and (ctx["repo"] != "strmt7/FlitzRAM" or ctx["repo_id"] == 1519938174)
         and ctx["build"] == "success" and type(config_hash) is str and SHA.fullmatch(config_hash)
         and config_hash != "0"*64, "durable-current-context")
    need(type(enabled) is type(disabled) is list and enabled and len(enabled)+len(disabled)<=64
         and all(type(v) is str and LANE.fullmatch(v) for v in enabled+disabled)
         and enabled==sorted(set(enabled)) and disabled==sorted(set(disabled))
         and set(enabled).isdisjoint(disabled), "durable-lane-roster")
    need(type(index_raw) is bytes and 0 < len(index_raw) <= MIB
         and type(index_sha) is str and SHA.fullmatch(index_sha)
         and index_sha != "0"*64 and digest(index_raw) == index_sha, "durable-index")
    exact = decode(index_raw, canonical=True)
    exact_keys(exact,"schema context config_sha256 enabled disabled artifacts")
    need(exact == manifest(ctx,config_hash,enabled,disabled,exact["artifacts"])
         and enabled and len(enabled) == len(exact["artifacts"])
         and type(results) is dict and set(results) == set(enabled), "durable-complete")
    need(type(inv) is type(maintained) is dict and 0 < len(inv) <= 16384
         and all(type(p) is str and 0 < len(p) <= 512 and type(r) is dict
                 and r.get("path")==p and "class" in r and "language" in r for p,r in inv.items()),
         "durable-inventory-shape")
    need(maintained == {
        p:r for p,r in inv.items() if r["class"] == "maintained" and r["language"] == "native"
    } and maintained, "durable-maintained-roster")
    for p,r in sorted(maintained.items()):
        exact_keys(r,"path git class language sha256 bytes lines git_attributes normalization native_bytes native_sha256")
        need(r["path"] == p and type(r["git"]) is str and HEAD.fullmatch(r["git"])
             and r["git"] != "0"*40
             and all(type(r[k]) is str and SHA.fullmatch(r[k]) and r[k] != "0"*64
                     for k in ("sha256","native_sha256"))
             and type(r["bytes"]) is type(r["native_bytes"]) is type(r["lines"]) is int
             and 0 <= r["lines"] <= r["bytes"] and 0 <= r["native_bytes"] <= r["bytes"]
             and r["normalization"] in ("raw","explicit-crlf"), "durable-source-geometry")
        if r["normalization"] == "raw":
            need(r["bytes"] == r["native_bytes"] and r["sha256"] == r["native_sha256"],"durable-source-raw")
        else:
            need(r["bytes"] > r["native_bytes"] and r["git_attributes"].get("eol") == "crlf","durable-source-crlf")
    provenance=durable_source_provenance(ctx,inv,universe,event)
    data,compiled,mapped,lane_proofs={},set(),set(),[]
    total=0
    for ref in exact["artifacts"]:
        need(ref["id"] < 2**53 and ref["sha256"] != "0"*64,"durable-artifact-pin")
        lane=ref["lane"];row=results[lane]
        fields={"data","compiled","mapped","passed","skipped","discrepancies"}
        need(type(row) is dict and set(row) in (fields,fields|{"groups"})
             and type(row["data"]) is dict and type(row["compiled"]) is type(row["mapped"]) is set
             and set(row["data"]) <= row["mapped"] <= row["compiled"] <= set(maintained)
             and positive(row["passed"]) and count(row["skipped"]) and count(row["discrepancies"])
             and ("groups" not in row or positive(row["groups"])), "durable-lane-shape")
        compiled.update(row["compiled"]);mapped.update(row["mapped"])
        projected=[]
        for path,lines in sorted(row["data"].items()):
            need(Path(path).suffix.lower() not in (".hlsl",".cl",".glsl",".comp",".slang"),
                 "durable-shader-da-unassessed")
            need(type(lines) is dict and lines and all(type(n) is int and 0<n<=maintained[path]["lines"]
                   and count(hits) for n,hits in lines.items()), "durable-lane-lines")
            total+=len(lines);need(total<=LINE_CAP,"durable-detail-cap")
            target=data.setdefault(path,{})
            for line,hits in lines.items():target[line]=max(target.get(line,0),hits)
            projected.append({"path":path,"lines":[[n,v] for n,v in sorted(lines.items())]})
        typed={"lane":lane,"compiled":sorted(row["compiled"]),"mapped":sorted(row["mapped"]),
               "data":projected,"passed":row["passed"],"skipped":row["skipped"],
               "discrepancies":row["discrepancies"],"groups":row.get("groups")}
        lane_raw=wire(typed);need(len(lane_raw)<=DURABLE_UNION_CAP,"durable-lane-cap")
        lane_proofs.append({"artifact":ref,"normalizedPin4":durable_pin(lane_raw),
                            "lines":fraction(row["data"])[1],"positiveLines":fraction(row["data"])[0]})
    role_rows=[]
    for p,r in sorted(maintained.items()):
        lines=data.get(p,{})
        suffix=Path(p).suffix.lower()
        family=("shader-source" if suffix in (".hlsl",".cl",".glsl",".comp",".slang")
                else "accelerator-source" if suffix in (".hip",".cu",".cuh")
                else "cpp-source-or-header" if suffix in (".c",".cc",".cpp",".cxx",".h",".hh",".hpp",".hxx",".inc",".ipp",".inl",".tpp",".ixx",".cppm")
                else "other-native")
        state=("ORDINARY_DA_GEOMETRY_PRESENT" if lines else "MAPPED_WITHOUT_UPLOADED_LINES" if p in mapped
               else "COMPILED_NO_EXECUTABLE_MAPPING_OBSERVED" if p in compiled else "UNCOMPILED_IN_ORDINARY_SCOPES")
        role_rows.append({"path":p,"git":r["git"],"nativeBytes":r["native_bytes"],"nativeSHA256":r["native_sha256"],
                          "sourceSHA256":r["sha256"],"physicalLines":r["lines"],"languageRole":family,
                          "state":state,"compiled":p in compiled,"mapped":p in mapped,
                          "lines":[[n,v] for n,v in sorted(lines.items())]})
    hits,lines=fraction(data)
    inv_raw=wire({"schema":"flitz-native-ordinary-source-inventory-v1","context":ctx,
                  "configSHA256":config_hash,"pushProvenance":provenance,
                  "trackedNativeUniverse":universe,"roles":[inv[p] for p in sorted(inv)]})
    union_raw=wire({"schema":"flitz-native-ordinary-line-union-v1","context":ctx,"configSHA256":config_hash,
                    "indexSHA256":index_sha,"sourceInventoryPin4":durable_pin(inv_raw),
                    "maintainedRoles":len(maintained),"compiledRoles":len(compiled),"mappedRoles":len(mapped),
                    "observedLineIDs":lines,"positiveLineIDs":hits,"rows":role_rows,
                    "maxOverlap":True,"branchesMerged":False,"functionsMerged":False,
                    "shaderExecutableCoverageAssessed":False,"providerEligible":False,"wholeProjectCoverage":False})
    proof=wire({"schema":"flitz-native-ordinary-line-union-admission-v1","context":ctx,
                "configSHA256":config_hash,"pushProvenance":provenance,"indexPin4":durable_pin(index_raw),
                "sourceInventoryPin4":durable_pin(inv_raw),"lineUnionPin4":durable_pin(union_raw),
                "enabled":enabled,"disabled":disabled,"lanes":lane_proofs,"completeOrdinary":True,
                "verifiedArtifactCount":len(lane_proofs),"providerEligible":False,"providerUploaded":False,
                "externalIndependentAdmissionRequired":True})
    durable_pin(proof)
    return dict(zip(DURABLE_MEMBERS,(index_raw,inv_raw,union_raw,proof),strict=True))

def durable_source_root_rejoin(root,original):
    need(durable_mark(root.lstat())==original,"durable-source-root-original")
    need(root.resolve(strict=True)==root and durable_mark(root.lstat())==original,
         "durable-source-root-rejoin")


def durable_current_source(env,ctx,config_hash,inv,universe,event_raw,root,root_mark):
    """Repeat the existing trusted-checkout full source and HEAD/index proof."""
    need(ctx["repo"]=="strmt7/FlitzRAM" and type(universe) is dict,"durable-current-source")
    durable_source_root_rejoin(root,root_mark)
    need(immutable_file(Path(env["GITHUB_EVENT_PATH"]),16*MIB)==event_raw,"durable-event-original")
    clean=dict(env)
    clean.pop("FLITZ_COVERAGE_API_TOKEN",None)
    raw=tracked_config(root,"tools/ci/flitz_coverage_config.json",clean)
    cfg,observed=config_read(inside(root,"tools/ci/flitz_coverage_config.json"),raw)
    need(observed==config_hash and cfg["repo"]=="FlitzRAM","durable-config-rejoin")
    durable_source_root_rejoin(root,root_mark)
    head,current=source_inventory(root,cfg,clean)
    need(head==ctx["head"] and current==inv,"durable-source-rejoin")
    from flitz_coverage_produce import committed_source_universe
    need(committed_source_universe(root,cfg,clean,head,current)==universe,
         "durable-native-rejoin")
    durable_source_root_rejoin(root,root_mark)
    need(immutable_file(Path(env["GITHUB_EVENT_PATH"]),16*MIB)==event_raw,"durable-event-rejoin")


def durable_publication_input(work, documents):
    need(type(work) is type(Path("/")) and work.is_absolute()
         and work.name == "flitz-coverage-summary" and 3<=len(work.parts)<=16
         and all(part not in ("",".","..") for part in work.parts[1:]),"durable-output-root")
    need(type(documents) is dict and tuple(documents)==DURABLE_MEMBERS,
         "durable-output-roster")
    for body in documents.values():
        durable_pin(body)
    need(sum(len(body) for body in documents.values())<=4*DURABLE_UNION_CAP,
         "durable-output-cap")


def durable_mark(info):
    result=(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_nlink,
            info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    need(all(type(v) is int and v>=0 for v in result) and result[1]>0 and result[5]>0,
         "durable-mark")
    return result


def durable_close(original, named, held, closer):
    """One exact known retirement, original name checked before FD contact."""
    need(named()==original,"durable-close-named-before")
    need(held()==original,"durable-close-held-before")
    closer()
    need(named()==original,"durable-close-named-after")


class DurableOutputOwner:
    """Trusted hosted POSIX job-owned output; no hostile concurrent-write guarantee."""

    def __init__(self, work, documents):
        durable_publication_input(work,documents)
        self.work=work
        self.documents=documents
        self.uid=os.getuid()
        self.parents=[]
        self.dirflags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
        self.workmark=None
        self.output=None
        self.outputmark=None
        self.leaves={}
        self.inodes=set()
        self.phase="PARENT_OPEN"

    def named(self,parent,name):
        return durable_mark(os.stat(name,dir_fd=parent,follow_symlinks=False))

    def held(self,fd):
        return durable_mark(os.fstat(fd))

    def directory(self,m,owned=False):
        need(stat.S_ISDIR(m[2]) and m[3] in (0,self.uid) and not m[2]&0o7022,
             "durable-directory")
        if owned:
            need(m[3]==self.uid and stat.S_IMODE(m[2])==0o700,"durable-owned-directory")

    def parent_join(self,work_exact=True):
        # Root first; only original named identity enables deeper contact.
        for parent,name,fd,initial in self.parents:
            current=self.named(parent,name)
            self.directory(current,self.workmark is not None and fd==self.parents[-1][2])
            need(current[:5]==initial[:5],"durable-parent-original")
            if self.workmark is not None and fd==self.parents[-1][2] and work_exact:
                need(current==self.workmark,"durable-work-original")
            need(self.held(fd)==current,"durable-parent-held")

    def parent_open(self):
        for name in self.work.parts:
            self.parent_join()
            parent=self.parents[-1][2] if self.parents else None
            initial=self.named(parent,name)
            self.directory(initial)
            fd=os.open(name,self.dirflags,dir_fd=parent)
            need(self.held(fd)==initial==self.named(parent,name),
                 "durable-parent-birth")
            self.parents.append((parent,name,fd,initial))
        _,_,fd,mark=self.parents[-1]
        self.directory(mark,True)
        self.workmark=mark
        self.parent_join()
        return fd

    def output_join(self,exact=True):
        self.parent_join()
        fd=self.parents[-1][2]
        current=self.named(fd,"ordinary-durable")
        self.directory(current,True)
        need(current[:5]==self.outputmark[:5] and current[5]==self.outputmark[5]
             and (not exact or current==self.outputmark),"durable-output-original")
        need(self.held(self.output)==current,"durable-output-held")
        return current

    def require_absent(self,fd,name):
        try:
            self.named(fd,name)
        except FileNotFoundError:
            return
        raise Refusal("durable-output-exists")

    def output_birth(self):
        fd=self.parent_open()
        self.phase="OUTPUT_BIRTH"
        self.require_absent(fd,"ordinary-durable")
        self.parent_join()
        os.mkdir("ordinary-durable",0o700,dir_fd=fd)
        self.parent_join(False)
        parent,name,_,original=self.parents[-1]
        current=self.named(parent,name)
        need(current[:5]==original[:5] and current[5]==self.workmark[5]+1
             and self.held(fd)==current,"durable-work-birth-transition")
        self.workmark=current
        self.parent_join()
        initial=self.named(fd,"ordinary-durable")
        self.directory(initial,True)
        need(initial[5]==2,"durable-output-empty-directory")
        self.output=os.open("ordinary-durable",self.dirflags,dir_fd=fd)
        self.outputmark=initial
        self.output_join()
        self.roster(())

    def roster(self,expected):
        original=self.output_join()
        scan=os.open(".",self.dirflags,dir_fd=self.output)
        need(scan!=self.output and scan not in {x[2] for x in self.parents}
             and self.held(scan)==original,"durable-roster-scan-born")
        self.output_join()
        names=[]
        with os.scandir(scan) as entries:
            for _ in range(len(expected)+1):
                row=next(entries,None)
                if row is None:
                    break
                names.append(row.name)
        need(len(names)==len(expected) and set(names)==set(expected),
             "durable-output-exact-roster")
        durable_close(original,self.output_join,lambda:self.held(scan),lambda:os.close(scan))

    def file_join(self,name,fd,original=None,size=None):
        self.output_join()
        current=self.named(self.output,name)
        need(stat.S_ISREG(current[2]) and stat.S_IMODE(current[2])==0o400
             and current[3]==self.uid and current[5]==1 and (size is None or current[6]==size)
             and (original is None or current==original),"durable-file-original")
        if fd is not None:
            need(self.held(fd)==current,"durable-file-held")
        return current

    def write_member(self,name,body):
        self.roster(tuple(self.leaves))
        self.require_absent(self.output,name)
        self.output_join()
        flags=os.O_CREAT|os.O_EXCL|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
        fd=os.open(name,flags,0o400,dir_fd=self.output)
        self.outputmark=self.output_join(False)
        self.roster((*self.leaves,name))
        mark=self.file_join(name,fd,size=0)
        inode=mark[:2]
        need(inode not in self.inodes and fd not in {x[2] for x in self.parents}
             and fd!=self.output,"durable-file-distinct")
        self.inodes.add(inode)
        for start in range(0,len(body),MIB):
            piece=body[start:start+MIB]
            self.file_join(name,fd,mark,start)
            need(os.write(fd,piece)==len(piece),"durable-file-write")
            now=self.file_join(name,fd,size=start+len(piece))
            need(now[:6]==mark[:6],"durable-file-write-transition")
            mark=now
        self.file_join(name,fd,mark,len(body))
        os.fsync(fd)
        self.file_join(name,fd,mark,len(body))
        need(os.lseek(fd,0,os.SEEK_SET)==0,"durable-file-rewind")
        for start in range(0,len(body),MIB):
            piece=body[start:start+MIB]
            self.file_join(name,fd,mark,len(body))
            need(os.read(fd,len(piece))==piece,"durable-file-readback")
        self.file_join(name,fd,mark,len(body))
        need(os.read(fd,1)==b"","durable-file-eof")
        durable_close(mark,lambda:self.file_join(name,None,mark,len(body)),
                      lambda:self.held(fd),lambda:os.close(fd))
        self.leaves[name]=mark

    def retire(self):
        self.roster(DURABLE_MEMBERS)
        for name,mark in self.leaves.items():
            self.file_join(name,None,mark,mark[6])
        # Each directory's original identity and current full marks are
        # joined through its own retirement, deepest first.
        out=self.outputmark
        parent=self.parents[-1][2]
        self.output_join()
        os.fsync(self.output)
        self.output_join()
        durable_close(out,lambda:self.named(parent,"ordinary-durable"),
                      lambda:self.held(self.output),lambda:os.close(self.output))
        self.output=None
        while self.parents:
            self.parent_join()
            parent,name,fd,initial=self.parents[-1]
            current=self.named(parent,name)
            need(current[:5]==initial[:5],"durable-retire-original")
            durable_close(current,lambda:self.named(parent,name),lambda:self.held(fd),
                          lambda:os.close(fd))
            self.parents.pop()
            self.workmark=None

    def publish(self):
        self.output_birth()
        phases=("MEMBER_1","MEMBER_2","MEMBER_3","MEMBER_4")
        for ordinal,(name,body) in enumerate(self.documents.items()):
            self.phase=phases[ordinal]
            self.write_member(name,body)
        self.phase="RETIRE"
        self.retire()


def publish_durable_ordinary(work,documents):
    owner=DurableOutputOwner(work,documents)
    # From the first descriptor birth, an unexpected failure has no
    # successor (no retry, cleanup traversal or upload of partial output).
    try:
        owner.publish()
    except BaseException:
        try:
            print("COVERAGE_ORDINARY_DURABLE UNKNOWN phase="+owner.phase+" successor=NO",flush=True)
        finally:
            os._exit(79)


def render(ctx, enabled, disabled, maintained, results):
    need(set(results) <= set(enabled), "summary-lanes")
    all_data, compiled, mapped = {}, set(), set()
    rows = []
    for lane in enabled:
        if lane not in results:
            rows.append(f"| {lane} | NO VALIDATED ARTIFACT | — | — | — | — |")
            continue
        row = results[lane]
        hits, lines = fraction(row["data"])
        evidence = f"VALIDATED ({row['groups']} binary groups)" if "groups" in row else "VALIDATED"
        rows.append(
            f"| {lane} | {evidence} | {chart(hits, lines)} | {len(row['compiled'])} | "
            f"{row['passed']}/{row['skipped']} | {row['discrepancies']} |"
        )
        compiled |= row["compiled"]
        mapped |= row["mapped"]
        for path, data in row["data"].items():
            union = all_data.setdefault(path, {})
            for line, value in data.items():
                union[line] = max(union.get(line, 0), value)
        need(sum(len(row) for row in all_data.values()) <= LINE_CAP, "summary-union-cap")
    hits, lines = fraction(all_data)
    disabled_text = ", ".join(disabled) if disabled else "none"
    text = [
        "## First-party native coverage (this GitHub run)",
        f"- Exact commit: {ctx['head']}, run {ctx['run']}, attempt {ctx['attempt']}",
        f"- Matrix build: **{ctx['build']}**; validated {len(results)}/{len(enabled)} enabled scopes.",
        f"- Deduplicated measured lines: **{chart(hits, lines)}**.",
        f"- Maintained native roles: {len(maintained)}; compiled {len(compiled)}, mapped {len(mapped)}, "
        f"uncompiled in validated scopes {len(maintained) - len(compiled)}.",
        "- A missing artifact is not a zero coverage result. The denominator is measured instrumentable lines only, "
        "not all project lines.",
        "- Counts are unioned by exact current source path and line, taking max hits, never adding overlapping lanes.",
        "- Native branch/detail receipts are separate; no cross-profile branch merge or branch percentage is claimed. "
        "Provider upload and processing are not asserted by this summary.",
        *(
            ["- Grouped lanes retain separate per-binary native receipts; tests are attributed to the lane only."]
            if any("groups" in row for row in results.values())
            else []
        ),
        "",
        "| Scope | Evidence | Unique measured lines | Compiled roles | Tests passed/skipped | "
        "Native/detail mismatches |",
        "|---|---|---|---:|---:|---:|",
        *rows,
        "",
        f"Not enabled: {disabled_text}.",
        "",
    ]
    result = "\n".join(text).encode("utf-8")
    need(len(result) <= 65536, "summary-size")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("index", "render"), required=True)
    args = parser.parse_args()
    env = dict(os.environ)
    try:
        current_context = context(env, durable=args.mode == "render")
        ctx, config_hash, enabled, disabled, inv, maintained, group_lanes, group_universe = current_context[:8]
        if args.mode == "render":
            event_raw, source_root, source_root_mark = current_context[8:]
        temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
        work = temp / "flitz-coverage-summary"
        target = work / "index.json"
        if args.mode == "index":
            work.mkdir(mode=0o700)
            rows = []
            for lane in enabled:
                row = list_exact_artifact(ctx, lane, env.get("FLITZ_COVERAGE_API_TOKEN"))
                if row is not None:
                    rows.append(row)
            exact = manifest(ctx, config_hash, enabled, disabled, rows)
            raw = wire(exact)
            with target.open("xb") as stream:
                stream.write(raw)
            need(immutable_file(target, MIB) == raw, "manifest-readback")
            ids = ",".join(str(row["id"]) for row in exact["artifacts"])
            with Path(env["GITHUB_OUTPUT"]).open("a", encoding="ascii") as output:
                output.write(f"artifact_ids={ids}\nmanifest_sha256={digest(raw)}\n")
        else:
            need(work.resolve(strict=True) == work, "manifest-directory")
            raw = immutable_file(target, MIB)
            need(digest(raw) == env.get("FLITZ_COVERAGE_MANIFEST_SHA256"), "manifest-digest")
            exact = decode(raw, canonical=True)
            need(exact == manifest(ctx, config_hash, enabled, disabled, exact["artifacts"]), "manifest-current")
            results = {}
            total_details = 0
            for lane, bundle in raw_archives(work / "archives", exact["artifacts"]):
                need(lane not in results, "bundle-duplicate")
                row = verify_bundle(
                    ctx, config_hash, lane, inv, maintained, bundle, group_universe if lane in group_lanes else None
                )
                total_details += fraction(row["data"])[1]
                need(total_details <= LINE_CAP, "summary-total-detail-cap")
                results[lane] = row
            report = render(ctx, enabled, disabled, maintained, results)
            if ctx["build"] == "success" and ctx["repo"] == "strmt7/FlitzRAM":
                durable_current_source(env,ctx,config_hash,inv,group_universe,event_raw,
                                       source_root,source_root_mark)
                documents = durable_ordinary_union(ctx, config_hash, enabled, disabled, inv, maintained,
                                                   results, raw, env["FLITZ_COVERAGE_MANIFEST_SHA256"],
                                                   group_universe,decode(event_raw))
                publish_durable_ordinary(work,documents)
                try:
                    durable_source_root_rejoin(source_root,source_root_mark)
                    need(immutable_file(Path(env["GITHUB_EVENT_PATH"]),16*MIB)==event_raw,
                         "durable-event-final")
                except BaseException:
                    try:
                        print("COVERAGE_ORDINARY_DURABLE UNKNOWN phase=SOURCE_POST successor=NO",flush=True)
                    finally:
                        os._exit(79)
                print("COVERAGE_ORDINARY_DURABLE PASS artifacts="+str(len(results))+
                      " members=4 receipt="+durable_pin(documents["ordinary-line-union.receipt.json"])[1]+
                      " provider=NO whole=NO",flush=True)
            with Path(env["GITHUB_STEP_SUMMARY"]).open("ab") as output:
                output.write(report)
        print(f"COVERAGE_SUMMARY {args.mode.upper()} PASS", flush=True)
        return 0
    except (
        Refusal,
        ProducerHold,
        ValidatorRefusal,
        OSError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OverflowError,
        subprocess.TimeoutExpired,
        urllib.error.URLError,
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        struct.error,
        zlib.error,
    ):
        print(f"COVERAGE_SUMMARY {args.mode.upper()} HOLD", flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
