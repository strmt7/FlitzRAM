"""Original RAM direct-seven scoped SARIF projection, pure source-only.

Only the actual separately admitted same-job actor can establish the event,
immutable material, publisher calibration, direct terminal custody and
reobserved dependency identities. This pure join never launches a tool,
writes a report, reads a local source file, accesses the network or uploads.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import PurePosixPath

MIB = 1024 * 1024
MAX_STREAM = 16 * MIB
MAX_DEPENDENCY = 4 * MIB
MAX_REPORT_TOTAL = 7 * MAX_STREAM
MAX_RETAINED_RAW = 512 * MIB
BASIS = ("-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2")
DIRECT_OWNER = {
    "pidfdObservation": True,
    "knownDirectClose": True,
    "descendants": "UNASSESSED",
}
TARGET = "ram-direct-cpu-selected"
PROFILE = "ram-direct7-v1"
SCHEMA = "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0"


class ProjectionHold(ValueError):
    """Fixed typed source/projection refusal; no partial successful output."""


def need(ok, reason):
    if not ok:
        raise ProjectionHold(reason)


def identity(raw):
    need(type(raw) is bytes, "BODY")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fixed_identity(value, cap):
    need(type(value) is dict and set(value) == {"bytes", "sha256"}
         and type(value["bytes"]) is int and 0 <= value["bytes"] <= cap
         and type(value["sha256"]) is str
         and re.fullmatch(r"[a-f0-9]{64}", value["sha256"]) is not None, "IDENTITY")
    if value["bytes"] == 0:
        need(value == identity(b""), "IDENTITY")


def retained_charge(used, extents):
    """Immutable logical raw-byte admission, never a physical RSS claim."""
    need(type(used) is int and 0 <= used <= MAX_RETAINED_RAW
         and type(extents) in (tuple, list) and len(extents) <= 8195,
         "RETAINED_RAW")
    for extent in extents:
        need(type(extent) is int and 0 <= extent <= MAX_RETAINED_RAW - used,
             "RETAINED_RAW")
        used += extent
    return used


def charge_sources(material_raw, staged_bodies, current_bodies):
    need(type(material_raw) is bytes and 0 < len(material_raw) <= 256 * 1024
         and type(staged_bodies) is dict and type(current_bodies) is dict
         and len(staged_bodies) == len(current_bodies) == 12
         and all(type(name) is str for name in staged_bodies)
         and all(type(name) is str for name in current_bodies)
         and set(staged_bodies) == set(current_bodies), "RETAINED_SOURCE")
    used = retained_charge(0, [len(material_raw)])
    for bodies in (staged_bodies, current_bodies):
        extents = []
        for raw in bodies.values():
            need(type(raw) is bytes and 0 < len(raw) <= 2 * MIB, "RETAINED_SOURCE")
            extents.append(len(raw))
        need(sum(extents) <= 6 * MIB, "RETAINED_SOURCE")
        used = retained_charge(used, extents)
    return used


def charge_unit(used, unit, dep):
    need(type(unit) is dict and type(unit.get("dependency_raw")) is bytes
         and 0 < len(unit["dependency_raw"]) <= MAX_DEPENDENCY
         and type(unit.get("report_raw")) is bytes
         and 0 < len(unit["report_raw"]) <= MAX_STREAM
         and type(unit.get("diagnostic")) is bytes
         and len(unit["diagnostic"]) <= MAX_STREAM
         and type(unit.get("artifact_bodies")) is dict
         and len(unit["artifact_bodies"]) <= dep.MAX_ARTIFACTS == 8192,
         "RETAINED_UNIT")
    extents = []
    for raw in unit["artifact_bodies"].values():
        need(type(raw) is bytes and len(raw) <= dep.FILE_LIMIT == MAX_STREAM,
             "RETAINED_ARTIFACT")
        extents.append(len(raw))
    need(sum(extents) <= dep.BODY_LIMIT == 128 * MIB, "RETAINED_ARTIFACT")
    return retained_charge(used, [len(unit["dependency_raw"]), len(unit["report_raw"]),
                                  len(unit["diagnostic"]), *extents])


def absolute(value):
    need(type(value) is str and 0 < len(value) <= 4096
         and re.fullmatch(r"/[A-Za-z0-9._+@=,/-]+", value) is not None
         and all(part not in ("", ".", "..") for part in value[1:].split("/"))
         and PurePosixPath(value).as_posix() == value, "PATH")
    return value


def below(value, root):
    return value.startswith(root + "/")


def known_direct(row, argv, diagnostic):
    need(type(row) is dict and set(row) == {
        "schema", "argv", "rc", "reason", "retired", "direct_owner", "stdout", "stderr",
    } and row["schema"] == SCHEMA and row["argv"] == argv
         and type(row["rc"]) is int and row["rc"] == 0
         and row["reason"] == "natural" and row["retired"] is True
         and type(row["direct_owner"]) is dict and row["direct_owner"] == DIRECT_OWNER
         and row["direct_owner"]["pidfdObservation"] is True
         and row["direct_owner"]["knownDirectClose"] is True, "DIRECT_TERMINAL")
    fixed_identity(row["stdout"], MAX_STREAM)
    fixed_identity(row["stderr"], MAX_STREAM)
    need(row["stdout"] == identity(b"")
         and type(diagnostic) is bytes and len(diagnostic) <= MAX_STREAM
         and row["stderr"] == identity(diagnostic), "DIRECT_STREAMS")


def natural_owner(row):
    need(type(row) is dict and set(row) == {
        "schema", "argv", "rc", "reason", "retired", "direct_owner", "stdout", "stderr",
    } and row.get("schema") == SCHEMA
         and type(row.get("argv")) is list and row["argv"]
         and type(row.get("rc")) is int and row["rc"] == 0
         and row.get("reason") == "natural" and row.get("retired") is True
         and type(row.get("direct_owner")) is dict and row["direct_owner"] == DIRECT_OWNER
         and row["direct_owner"]["pidfdObservation"] is True
         and row["direct_owner"]["knownDirectClose"] is True, "DIRECT_TERMINAL")
    fixed_identity(row.get("stdout"), MAX_STREAM)
    fixed_identity(row.get("stderr"), MAX_STREAM)


def context_from_authority(head, before, run, route_receipt, material_raw, policy_raw,
                           calibration_raw, common, strict_json, *, object_format="sha256"):
    """Same-job exact receipt relation; the caller must freshly verify all
    source and physical custody. This function confers no stock authority.
    """
    need(object_format in ("sha256", "sha1"), "AUTHORITY_CONTEXT")
    width = 40 if object_format == "sha1" else 64
    need(common.hex_string(head, width) and common.hex_string(before, width)
         and head != before and head != "0" * width and before != "0" * width
         and type(run) is str and re.fullmatch(r"[1-9][0-9]{0,31}", run) is not None,
         "AUTHORITY_CONTEXT")
    need(type(route_receipt) is dict and set(route_receipt) == {
        "schema", "run", "claim", "result", "commands", "event_sha256", "git_sha256",
    } and route_receipt.get("schema") ==
         ("FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_SHA1_R1" if width == 40 else "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_R0")
         and all(type(route_receipt[key]) is str and re.fullmatch(r"[a-f0-9]{64}", route_receipt[key])
                 for key in ("event_sha256", "git_sha256"))
         and route_receipt.get("run") == run
         and route_receipt.get("claim") == {"head": head, "before": before, "commits": 1},
         "ROUTE_CONTEXT")
    result = route_receipt.get("result")
    need(type(result) is dict and result.get("schema") == ("FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_SHA1_R1" if width == 40 else "FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_R0")
         and (width != 40 or result.get("git_object_format") == "sha1")
         and result.get("head") == head and result.get("before") == before
         and result.get("decision") == "PILOT" and result.get("profile") == PROFILE
         and result.get("selected_roles") == 12 and result.get("selected_tu") == 7
         and result.get("scanner") == "NO" and result.get("upload") == "NO"
         and result.get("repository_coverage") == "UNASSESSED", "ROUTE_CONTEXT")
    commands = route_receipt.get("commands")
    need(type(commands) is list and len(commands) == 7, "ROUTE_CONTEXT")
    for row in commands:
        natural_owner(row)
    need(type(material_raw) is bytes and 0 < len(material_raw) <= 256 * 1024
         and type(policy_raw) is bytes and 0 < len(policy_raw) <= 64 * 1024
         and type(calibration_raw) is bytes and 0 < len(calibration_raw) <= MAX_STREAM,
         "AUTHORITY_EXTENT")
    material = strict_json(material_raw)
    calibration = strict_json(calibration_raw)
    policy_sha = identity(policy_raw)["sha256"]
    need(type(material) is dict and material.get("schema") == ("FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3" if width == 40 else "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2")
         and material.get("state") == "OBSERVED_IMMUTABLE_MATERIAL_ONLY"
         and material.get("source") == head and material.get("tree") == result.get("tree")
         and material.get("git_object_format") == object_format
         and material.get("enrollment_sha256") == policy_sha == result.get("material_policy_sha256")
         and material.get("selected_roles") == 12 and material.get("selected_direct_units") == 7
         and type(material.get("source_roles")) is list
         and 12 <= len(material["source_roles"]) <= 768
         and type(result.get("conventional")) is int
         and result["conventional"] == len(material["source_roles"])
         and type(result.get("outside_selected")) is int
         and result["outside_selected"] == result["conventional"] - 12
         and type(material.get("unassessed_roles")) is int
         and material["unassessed_roles"] == result["outside_selected"]
         and material.get("repository_coverage") == "UNASSESSED", "MATERIAL_CONTEXT")
    need(type(calibration) is dict
         and calibration.get("schema") == "flitz-ram-clang-calibration-private-auto/1"
         and calibration.get("head") == head and calibration.get("run") == run
         and type(calibration.get("attempt")) is int and calibration["attempt"] == 1
         and calibration.get("coverage") == "UNASSESSED"
         and calibration.get("push_admission") == route_receipt
         and calibration.get("direct_material") == identity(material_raw), "CALIBRATION_CONTEXT")
    commands = calibration.get("commands")
    need(type(commands) is list and len(commands) == 11, "CALIBRATION_CONTEXT")
    for row in commands:
        natural_owner(row)
    reports = calibration.get("reports")
    need(type(reports) is dict and type(reports.get("summary")) is dict, "CALIBRATION_CONTEXT")
    counts = reports["summary"]
    cases = calibration.get("cases")
    need(all(type(counts.get(key)) is int and counts[key] == 6 for key in
             ("selected", "attempted", "retired", "completed_reports"))
         and counts.get("reported_findings") == counts.get("reports_with_diagnostics") == 3
         and counts.get("failed_or_held") == 0
         and type(cases) is list and len(cases) == 6
         and all(type(row) is dict and type(row.get("positive")) is bool
                 and type(row.get("textminimal")) is dict
                 and type(row["textminimal"].get("warning_headers")) is int
                 and type(row["textminimal"].get("include_context_frames")) is int
                 for row in cases)
         and sum(row["positive"] is True for row in cases) == 3
         and sum(row["textminimal"]["warning_headers"] for row in cases) == 3
         and sum(row["textminimal"]["include_context_frames"] for row in cases) == 2,
         "CALIBRATION_CONTEXT")
    context = {
        "repository": "strmt7/FlitzRAM", "profile": PROFILE,
        "head": head, "tree": material["tree"], "run": run,
        "material_sha256": identity(material_raw)["sha256"],
        "policy_sha256": policy_sha, "clang_version": "23.1.8",
    }
    if width == 40:
        context["git_object_format"] = "sha1"
    common.validate_context(context)
    return context


def expected_plan(index, source, local, compiler, stage, reports):
    stem = f"flitz_ram_unit_{index:04d}"
    work = reports + "/" + stem
    report = work + "/report.sarif"
    depfile = work + "/dependencies.d"
    unit = stage + "/" + source
    dep_target = f"flitz_clang_unit_{index:04d}"
    prefix = [compiler, *BASIS]
    return {
        "ordinal": index, "relative": source, "source": unit, "directory": stage,
        "target": TARGET, "object": work + "/never-built.o", "report": report,
        "work": work, "stem": stem, "dependency_target": dep_target, "local": local,
        "dependency_argv": [*prefix, "-M", "-MF", depfile, "-MT", dep_target, unit],
        "analysis_argv": [
            *prefix, "-fno-caret-diagnostics", "--analyze", "-Xanalyzer",
            "-analyzer-output=sarif", "-o", report, unit,
        ],
    }


def basis_pin(plan, compiler, stage, reports, common):
    # Reconstruct the exact semantic argv in stable abstract role names.
    # This never normalizes arbitrary suffixes, environment or unknown paths.
    stem = plan["stem"]
    stable = expected_plan(plan["ordinal"], plan["relative"], plan["local"],
                           "/LLVM/bin/clang++", "/PROJECT", "/REPORTS")
    actual_paths = (
        (compiler, "/LLVM/bin/clang++"),
        (plan["source"], stable["source"]),
        (plan["work"] + "/dependencies.d", stable["work"] + "/dependencies.d"),
        (plan["report"], stable["report"]),
    )
    replacements = dict(actual_paths)
    need(len(replacements) == 4 and plan["source"] == stage + "/" + plan["relative"]
         and plan["work"] == reports + "/" + stem, "BASIS")
    for key in ("dependency_argv", "analysis_argv"):
        need([replacements.get(value, value) for value in plan[key]] == stable[key], "BASIS")
    shape = {"target": TARGET, "source": plan["relative"],
             "dependency_argv": stable["dependency_argv"],
             "analysis_argv": stable["analysis_argv"]}
    return hashlib.sha256(common.canonical(shape)).hexdigest()


def project(context, material_raw, direct_profile, selected, staged_bodies, current_bodies,
            compiler, stage, reports, llvm, llvm_pins, banner, units,
            common, dep, sarif, strict_json):
    """Join all seven raw reports, complete dependency and exact source roles.

    direct_profile and selected are freshly validated material inputs. The
    physical adapter independently reconstructs dependency receipts from raw
    dependency tokens, repeats current/staged source and all admitted
    artifact bodies, and supplies exact known-direct process receipts. A
    public/truncated diagnostic log is never this function's input.
    """
    need(type(context) is dict and context.get("profile") == PROFILE
         and type(context.get("repository")) is str
         and context["repository"] == "strmt7/FlitzRAM", "CONTEXT")
    width, _, _, _ = common.validate_context(context)
    object_format = "sha1" if width == 40 else "sha256"
    native_key = "git_sha1" if width == 40 else "git_sha256"
    compiler, stage, reports, llvm = (absolute(x) for x in (compiler, stage, reports, llvm))
    need(compiler == llvm + "/bin/clang++"
         and len({stage, reports, llvm}) == 3
         and not any(below(a, b) for a in (stage, reports, llvm)
                     for b in (stage, reports, llvm) if a != b), "ROOTS")
    need(type(banner) is str and re.fullmatch(r"clang version 23\.1\.8(?: [\x20-\x7e]+)?", banner),
         "BANNER")
    expected_names = sorted(common.RAM_DEPENDENCIES)
    expected_roles = {name for deps in common.RAM_DEPENDENCIES.values() for name in deps}
    need(len(expected_names) == 7 and len(expected_roles) == 12
         and type(direct_profile) is list and len(direct_profile) == 7
         and type(selected) is dict and set(selected) == expected_roles
         and type(staged_bodies) is dict and set(staged_bodies) == expected_roles
         and type(current_bodies) is dict and set(current_bodies) == expected_roles,
         "SCOPE")
    need(type(units) is list and len(units) == 7, "UNIT_COUNT")
    base_charge = charge_sources(material_raw, staged_bodies, current_bodies)
    expected_charge = base_charge
    for unit in units:
        expected_charge = charge_unit(expected_charge, unit, dep)
    # Rejoin the same exact immutable material receipt, not a separately
    # asserted pin/target set paired with an unrelated context identity.
    need(type(material_raw) is bytes and 0 < len(material_raw) <= 256 * 1024
         and identity(material_raw)["sha256"] == context["material_sha256"],
         "MATERIAL_RECEIPT")
    receipt = strict_json(material_raw)
    need(type(receipt) is dict and receipt.get("schema") == ("FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3" if width == 40 else "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2")
         and receipt.get("state") == "OBSERVED_IMMUTABLE_MATERIAL_ONLY"
         and receipt.get("source") == context["head"] and receipt.get("tree") == context["tree"]
         and receipt.get("git_object_format") == object_format
         and receipt.get("enrollment_sha256") == context["policy_sha256"]
         and receipt.get("selected_roles") == 12 and receipt.get("selected_direct_units") == 7
         and receipt.get("repository_coverage") == "UNASSESSED"
         and receipt.get("direct_profile") == direct_profile, "MATERIAL_RECEIPT")
    roster = receipt.get("source_roles")
    need(type(roster) is list and 12 <= len(roster) <= 768
         and type(receipt.get("unassessed_roles")) is int
         and receipt["unassessed_roles"] == len(roster) - 12, "MATERIAL_ROSTER")
    selected_receipt, names = {}, []
    for row in roster:
        need(type(row) is dict and set(row) == {
            "path", "mode", "kind", "disposition", "bytes", "sha256", native_key,
        }, "MATERIAL_ROLE")
        name = common.relative(row["path"])
        need(row["mode"] == "100644" and row["kind"] in ("CXX_TU", "C_TU", "CXX_HEADER", "HLSL")
             and row["disposition"] in ("SELECTED_DIRECT", "UNASSESSED")
             and type(row["bytes"]) is int and 0 < row["bytes"] <= 2 * MIB
             and common.hex_string(row["sha256"], 64) and common.hex_string(row[native_key], width),
             "MATERIAL_ROLE")
        names.append(name)
        if row["disposition"] == "SELECTED_DIRECT":
            need(name in expected_roles and row["kind"] ==
                 ("CXX_TU" if name in expected_names else "CXX_HEADER"),
                 "MATERIAL_SELECTED_ROLE")
            selected_receipt[name] = {
                "bytes": row["bytes"], "sha256": row["sha256"], "native": row[native_key],
            }
    need(names == sorted(set(names)) and selected_receipt == selected, "MATERIAL_ROSTER")
    need(type(llvm_pins) is dict and 0 < len(llvm_pins) <= 200000, "LLVM_ROSTER")
    pins, bodies = {}, {}
    total_source = 0
    for name in sorted(expected_roles):
        value = selected[name]
        need(type(value) is dict and set(value) == {"bytes", "sha256", "native"}, "PIN")
        raw = staged_bodies[name]
        current_raw = current_bodies[name]
        need(type(raw) is bytes and 0 < len(raw) <= 2 * MIB
             and type(current_raw) is bytes and raw == current_raw and identity(raw) ==
             {"bytes": value["bytes"], "sha256": value["sha256"]}
             and common.native(raw, width) == value["native"], "SOURCE_IDENTITY")
        total_source += len(raw)
        need(total_source <= 6 * MIB, "SOURCE_EXTENT")
        pins[name] = dict(value)
        bodies[name] = raw
    need(type(units) is list and len(units) == 7, "UNIT_COUNT")
    normalized, routed_bodies = [], {}
    report_total = producer_total = outside_total = 0
    retained = base_charge
    for index, (source, row, unit) in enumerate(zip(expected_names, direct_profile, units, strict=True)):
        retained = charge_unit(retained, unit, dep)
        need(type(row) is dict and set(row) == {"source", "basis", "local_dependencies"}
             and row["source"] == source and row["basis"] == list(BASIS)
             and type(row["local_dependencies"]) is list,
             "PROFILE")
        local = row["local_dependencies"]
        need(local and all(type(name) is str for name in local)
             and local[0] == source and sorted(set(local)) == list(common.RAM_DEPENDENCIES[source])
             and len(local) == len(set(local)), "LOCAL_SCOPE")
        need(type(unit) is dict and set(unit) == {
            "plan", "dependency_raw", "dependency", "reobserved_dependency",
            "occurrences", "reobserved_occurrences",
            "dependency_process", "analysis_process", "report_raw", "report_identity",
            "joined", "artifact_bodies", "diagnostic", "textminimal", "reobserved_textminimal",
        }, "UNIT_SHAPE")
        plan = expected_plan(index, source, local, compiler, stage, reports)
        need(type(unit["plan"]) is dict and unit["plan"] == plan
             and type(unit["plan"]["ordinal"]) is int, "PLAN")
        normalized_basis = basis_pin(plan, compiler, stage, reports, common)
        known_direct(unit["dependency_process"], plan["dependency_argv"], b"")
        known_direct(unit["analysis_process"], plan["analysis_argv"], unit["diagnostic"])
        dep_raw = unit["dependency_raw"]
        need(type(dep_raw) is bytes and 0 < len(dep_raw) <= MAX_DEPENDENCY,
             "DEPENDENCY_EXTENT")
        tokens = dep.parse_dependencies(dep_raw, plan["dependency_target"])
        joined_dependency = unit["dependency"]
        need(type(joined_dependency) is dict and set(joined_dependency) == {
            "state", "source", "cwd", "raw", "occurrences", "unique_requested",
            "unique_physical", "roles", "repository_coverage",
        } and joined_dependency == unit["reobserved_dependency"]
             and joined_dependency.get("state") == "LEXICAL_AND_PHYSICAL_RECEIPT_JOIN_ONLY"
             and joined_dependency.get("repository_coverage") == "UNASSESSED"
             and joined_dependency.get("source") == plan["source"]
             and joined_dependency.get("cwd") == stage
             and joined_dependency.get("raw") == identity(dep_raw)
             and type(joined_dependency.get("occurrences")) is int
             and joined_dependency["occurrences"] == len(tokens)
             and type(joined_dependency.get("unique_requested")) is int
             and 0 < joined_dependency["unique_requested"] <= len(tokens), "DEPENDENCY_REPEAT")
        roles = joined_dependency.get("roles")
        need(type(roles) is dict and 0 < len(roles) <= len(tokens)
             and type(joined_dependency.get("unique_physical")) is int
             and joined_dependency["unique_physical"] == len(roles), "DEPENDENCY_ROLE")
        public = []
        for path, role in roles.items():
            absolute(path)
            need(type(role) is dict and set(role) == {"kind", "identity"}, "DEPENDENCY_ROLE")
            fixed_identity(role["identity"], MAX_STREAM)
            kind = role["kind"]
            if below(path, stage):
                name = path[len(stage) + 1:]
                need(name in pins and kind ==
                     ("project_selected" if path == plan["source"] else "project_other")
                     and role["identity"] == identity(bodies[name]), "PROJECT_ROLE")
                public.append(name)
            elif below(path, llvm):
                need(kind == "llvm", "LLVM_ROLE")
            else:
                need(kind == "system" and any(below(path, root) for root in dep.SYSTEM_ROOTS),
                     "SYSTEM_ROLE")
        need(tuple(sorted(public)) == common.RAM_DEPENDENCIES[source], "LOCAL_SCOPE")
        # Raw tokens plus both complete physical occurrence observations.
        # The existing pure dependency helper independently ties every
        # requested spelling and exact resolved/used role to the report.
        first, second = unit["occurrences"], unit["reobserved_occurrences"]
        need(type(first) is list and type(second) is list and first == second,
             "DEPENDENCY_OCCURRENCE_REPEAT")
        project_pins = {name: identity(raw) for name, raw in bodies.items()}
        physical = {path: {
            "kind": "project" if row["kind"] in ("project_selected", "project_other") else row["kind"],
            "identity": row["identity"],
        } for path, row in roles.items()}
        roots = {"project": stage, "llvm": llvm}
        for occurrences in (first, second):
            recomputed = dep.dependency_join(
                dep_raw, plan["dependency_target"], plan["source"], stage,
                roots, occurrences, physical, project_pins, llvm_pins,
            )
            need(recomputed == joined_dependency, "DEPENDENCY_OCCURRENCE_JOIN")
        requested = {token if token.startswith("/") else stage + "/" + token for token in tokens}
        need(len(requested) == joined_dependency["unique_requested"], "DEPENDENCY_REQUESTED")
        report = unit["report_raw"]
        need(type(report) is bytes and 0 < len(report) <= MAX_STREAM
             and unit["report_identity"] == identity(report), "REPORT_IDENTITY")
        report_total += len(report)
        need(report_total <= MAX_REPORT_TOTAL, "REPORT_EXTENT")
        summary = sarif.report(report, banner)
        doc = strict_json(report)
        run = doc["runs"][0]
        need(run["columnKind"] == common.COLUMN_KIND, "COLUMN_KIND")
        # Independent producer-shaped geometry from all actual artifacts and
        # exact reobserved dependency pins, never the truncated log routes.
        artifact_bodies = unit["artifact_bodies"]
        need(type(artifact_bodies) is dict, "ARTIFACT_BODY")
        for path, raw in artifact_bodies.items():
            absolute(path)
            if below(path, stage):
                name = path[len(stage) + 1:]
                need(name in bodies and raw == bodies[name], "ARTIFACT_SOURCE")
        joined = dep.report_join(report, banner, joined_dependency, artifact_bodies, sarif.report)
        need(joined == unit["joined"]
             and joined["state"] == "OBSERVED_PRODUCER_LOCATION_JOIN", "REPORT_JOIN")
        textual = unit["textminimal"]
        need(type(textual) is dict and textual == unit["reobserved_textminimal"]
             and type(textual.get("warning_headers")) is int
             and textual["warning_headers"] == summary["findings"], "DIAGNOSTIC_JOIN")
        routes = []
        outside = 0
        for finding in run["results"]:
            location = finding["locations"][0]["physicalLocation"]
            absolute_path = dep.file_uri(location["artifactLocation"]["uri"])
            need(absolute_path in roles, "FINDING_ROLE")
            kind = roles[absolute_path]["kind"]
            if kind not in ("project_selected", "project_other"):
                need(kind in ("llvm", "system"), "OUTSIDE_ROLE")
                outside += 1
                continue
            need(below(absolute_path, stage), "FINDING_ROLE")
            name = absolute_path[len(stage) + 1:]
            need(name in public and name in pins, "FINDING_SCOPE")
            region = location["region"]
            route = {"path": name, "line": region["startLine"],
                     "column": region["startColumn"], "rule": finding["ruleId"]}
            routes.append(route)
            routed_bodies[name] = bodies[name]
        need(len(routes) == joined["primary_counts"]["project_selected"]
             + joined["primary_counts"]["project_other"]
             and outside == joined["primary_counts"]["llvm"] + joined["primary_counts"]["system"]
             and len(routes) + outside == summary["findings"], "FINDING_CONSERVATION")
        producer_total += summary["findings"]
        outside_total += outside
        normalized.append({
            "index": index, "target": TARGET, "source": source, "basis_sha256": normalized_basis,
            "report_sha256": identity(report)["sha256"], "state": joined["state"],
            "column_kind": run["columnKind"], "dependency_closed": True,
            "analyzer_closed": True, "public_dependencies": sorted(public),
            "producer_findings": summary["findings"], "outside_scope": outside, "routes": routes,
        })
    need(retained == expected_charge, "RETAINED_RAW")
    category, document = common.build(context, normalized, pins, routed_bodies)
    props = document["runs"][0]["properties"]
    need(props["selectedUnitCount"] == 7 and props["publicDependencyRoles"] == 12
         and props["producerFindings"] == producer_total
         and props["outsideSelectedFirstPartyScope"] == outside_total
         and props["firstPartyResults"] == producer_total - outside_total
         and len(document["runs"][0]["results"]) == props["firstPartyResults"]
         and props["repositoryCoverage"] == "UNASSESSED", "FINAL_CONSERVATION")
    return category, document
