"""Original RAM direct-seven same-job completion bridge, source-only.

The caller must independently own exact current material, rights, actual
direct/held lifetimes, geometry and containment. A prior producer summary is
not an accepted input. This bridge joins one finite current batch and returns
inert SARIF data only; it authenticates neither a host nor an upload.
"""

import re
from pathlib import PurePosixPath

from tools.ci import flitz_automatic_scoped_sarif as G
from tools.ci import flitz_completed_producer_projection as P
from tools.ci import flitz_producer_custody as C

PROFILE = "ram-direct7-v1"
TARGET = "ram-direct-cpu-selected"
MAX_POLICY = 64 * 1024
MAX_MATERIAL = 256 * 1024
MAX_SOURCE = 2 * P.MIB
MAX_SOURCE_TOTAL = 6 * P.MIB
MAX_MATERIAL_ROLES = 768
MAX_RETAINED_RAW = 64 * P.MIB
SOURCES = tuple(sorted(G.RAM_DEPENDENCIES))
ROLES = tuple(sorted({path for values in G.RAM_DEPENDENCIES.values() for path in values}))
ROW_KEYS = {"path", "mode", "kind", "disposition", "bytes", "sha256", "git_sha256"}
POLICY_KEYS = {"schema", "git_object_format", "basis", "reference", "conventional", "direct_roles", "scope"}
PLAN_KEYS = {
    "ordinal",
    "relative",
    "source",
    "directory",
    "target",
    "object",
    "report",
    "work",
    "stem",
    "dependency_target",
    "local",
    "dependency_argv",
    "analysis_argv",
}
ENTRY_KEYS = {
    "plan",
    "dependency_raw",
    "dependency",
    "joined",
    "report_raw",
    "final_report_raw",
    "owner",
    "finish_tick",
    "geometry_join",
    "containment",
}


class Hold(ValueError):
    """Fixed source-model refusal, not an actual runtime status."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def fields(value, expected, reason):
    need(type(value) is dict and all(type(key) is str for key in value) and set(value) == expected, reason)


def material_path(value):
    need(
        type(value) is str
        and 0 < len(value) <= 512
        and all(
            part not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9._+@=,-]{1,120}", part)
            for part in value.split("/")
        ),
        "BRIDGE_MATERIAL_PATH",
    )
    return value


def scalar_pin(value):
    return {"bytes": value["bytes"], "sha256": value["sha256"]}


def admit_material_extent(material_raw):
    """The exact receipt extent only; not material shape or upstream authority."""
    need(type(material_raw) is bytes and 0 < len(material_raw) <= MAX_MATERIAL, "BRIDGE_MATERIAL")


def exact_material(context, policy_raw, material_raw, bodies, rights):
    """Check selected shapes; never replace the native material owner.

    The upstream actual owner validates the complete current manifest, policy,
    native tree, source custody and rights. Here only their bounded selected
    relation is checked; no title, full native tree or OS proof is created.
    """
    fields(
        context,
        {"repository", "profile", "head", "tree", "run", "material_sha256", "policy_sha256", "clang_version"},
        "BRIDGE_CONTEXT",
    )
    G.validate_context(context)
    need(context["profile"] == PROFILE, "BRIDGE_PROFILE")
    need(type(policy_raw) is bytes and 0 < len(policy_raw) <= MAX_POLICY, "BRIDGE_POLICY")
    admit_material_extent(material_raw)
    need(
        P.sha(policy_raw) == context["policy_sha256"] and P.sha(material_raw) == context["material_sha256"],
        "BRIDGE_CONTEXT_PIN",
    )
    policy = P.closed_json(policy_raw)
    manifest = P.closed_json(material_raw)
    fields(policy, POLICY_KEYS, "BRIDGE_POLICY")
    need(P.canonical(manifest) == material_raw and type(manifest) is dict, "BRIDGE_MATERIAL")
    need(
        policy["schema"] == "FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R2"
        and policy["git_object_format"] == "sha256"
        and type(policy["basis"]) is list
        and policy["basis"] == list(P.RAM_BASIS)
        and manifest.get("schema") == "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2"
        and manifest.get("state") == "OBSERVED_IMMUTABLE_MATERIAL_ONLY"
        and manifest.get("source") == context["head"]
        and manifest.get("tree") == context["tree"]
        and manifest.get("git_object_format") == "sha256"
        and manifest.get("enrollment_sha256") == context["policy_sha256"]
        and manifest.get("repository_coverage") == "UNASSESSED"
        and all(manifest.get(role) == "NO" for role in ("cmake", "compile_database", "compiler", "analysis"))
        and P.integer(manifest.get("selected_roles"), 12, 12)
        and P.integer(manifest.get("selected_direct_units"), 7, 7),
        "BRIDGE_MATERIAL",
    )
    roster = manifest.get("source_roles")
    enrolled = policy["conventional"]
    need(
        type(roster) is list and type(enrolled) is list and 12 <= len(roster) == len(enrolled) <= MAX_MATERIAL_ROLES,
        "BRIDGE_ROSTER",
    )
    selected = {}
    seen = []
    total = 0
    for row, declared in zip(roster, enrolled, strict=True):
        fields(row, ROW_KEYS, "BRIDGE_ROW")
        fields(declared, {"path", "mode", "kind", "disposition"}, "BRIDGE_ROW")
        path = material_path(row["path"])
        need(
            row["mode"] == "100644"
            and row["kind"] in ("CXX_TU", "CXX_HEADER", "HLSL")
            and row["disposition"] in ("SELECTED_DIRECT", "UNASSESSED")
            and scalar_pin(row) == P.checked_identity(scalar_pin(row), MAX_SOURCE)
            and row["bytes"] > 0
            and P.hex_string(row["git_sha256"], 64)
            and declared == {key: row[key] for key in ("path", "mode", "kind", "disposition")}
            and (not seen or path > seen[-1]),
            "BRIDGE_ROW",
        )
        seen.append(path)
        total += row["bytes"]
        need(total <= MAX_SOURCE_TOTAL, "BRIDGE_SOURCE_CAP")
        if row["disposition"] == "SELECTED_DIRECT":
            P.relative(path)
            selected[path] = row
    need(
        tuple(sorted(selected)) == ROLES
        and len(ROLES) == 12
        and len(SOURCES) == 7
        and P.integer(manifest.get("source_bytes"), total, total)
        and P.integer(manifest.get("unassessed_roles"), len(roster) - 12, len(roster) - 12)
        and P.integer(
            manifest.get("selected_bytes"),
            sum(row["bytes"] for row in selected.values()),
            sum(row["bytes"] for row in selected.values()),
        ),
        "BRIDGE_ROSTER",
    )
    need(
        type(bodies) is dict
        and type(rights) is dict
        and all(type(path) is str for path in (*bodies, *rights))
        and set(bodies) == set(rights) == set(ROLES),
        "BRIDGE_RIGHTS_ROSTER",
    )
    for path in ROLES:
        row, raw, authority = selected[path], bodies[path], rights[path]
        need(row["kind"] == ("CXX_TU" if path in SOURCES else "CXX_HEADER"), "BRIDGE_SOURCE_KIND")
        need(
            type(raw) is bytes and P.identity(raw) == scalar_pin(row) and P.native(raw, 64) == row["git_sha256"],
            "BRIDGE_BODY",
        )
        # No path or license-prefix inference: every role requires an explicit
        # reviewed original-only current authority row from the actual owner.
        need(
            P.authority_row(authority, 64) == "ORIGINAL_IN_SCOPE"
            and authority["native"] == row["git_sha256"]
            and authority["canonical"] == scalar_pin(row)
            and authority["checkout"] == scalar_pin(row),
            "BRIDGE_RIGHTS",
        )
    direct = policy["direct_roles"]
    profile = manifest.get("direct_profile")
    need(type(direct) is list and type(profile) is list and len(direct) == len(profile) == 7, "BRIDGE_PROFILE")
    for index, row in enumerate(direct):
        fields(row, {"source", "local_dependencies"}, "BRIDGE_PROFILE")
        source = SOURCES[index]
        local = row["local_dependencies"]
        need(
            row["source"] == source
            and type(local) is list
            and len(local) > 0
            and local[0] == source
            and all(type(path) is str for path in local)
            and len(local) == len(set(local))
            and tuple(sorted(local)) == G.RAM_DEPENDENCIES[source]
            and profile[index] == {"source": source, "basis": list(P.RAM_BASIS), "local_dependencies": local},
            "BRIDGE_PROFILE",
        )
    return direct


def plan_row(plan, index, local, roots, compilers):
    fields(plan, PLAN_KEYS, "BRIDGE_PLAN")
    source = SOURCES[index]
    report = PurePosixPath(roots["reports"]) / f"flitz_ram_unit_{index:04d}" / "report.sarif"
    source_path = PurePosixPath(roots["source"]) / source
    stem = f"flitz_ram_unit_{index:04d}"
    dependency_target = f"flitz_clang_unit_{index:04d}"
    need(
        P.integer(plan["ordinal"], index, index)
        and all(
            type(plan[k]) is str
            for k in (
                "relative",
                "source",
                "directory",
                "target",
                "object",
                "report",
                "work",
                "stem",
                "dependency_target",
            )
        )
        and plan["relative"] == source
        and plan["source"] == str(source_path)
        and plan["directory"] == roots["source"]
        and plan["target"] == TARGET
        and plan["report"] == str(report)
        and plan["work"] == str(report.parent)
        and plan["object"] == str(report.parent / "never-built.o")
        and plan["stem"] == stem
        and plan["dependency_target"] == dependency_target
        and type(plan["local"]) is list
        and all(type(path) is str for path in plan["local"])
        and plan["local"] == local,
        "BRIDGE_PLAN",
    )
    dep = plan["dependency_argv"]
    expected = [
        compilers["cxx"],
        *P.RAM_BASIS,
        "-M",
        "-MF",
        str(report.parent / "dependencies.d"),
        "-MT",
        dependency_target,
        str(source_path),
    ]
    need(type(dep) is list and all(type(arg) is str for arg in dep) and dep == expected, "BRIDGE_DEPENDENCY_ARGV")
    row = {key: plan[key] for key in ("source", "target", "directory", "report")}
    row["argv"] = plan["analysis_argv"]
    P.command_basis(PROFILE, row, roots, compilers)
    return row


class Completion:
    """One finite same-job source-model join; HOLD cannot be retried."""

    def __init__(self):
        self.state = "READY"

    def finish(self, context, policy_raw, material_raw, bodies, rights, roots, compilers, entries, *, current_repeat):
        need(type(self.state) is str and self.state == "READY", "BRIDGE_ALREADY_CONSUMED")
        self.state = "HOLD"
        need(current_repeat is True, "BRIDGE_CURRENT_REPEAT")
        direct = exact_material(context, policy_raw, material_raw, bodies, rights)
        # The common command owner checks all absolute/disjoint root shapes.
        fields(roots, {"source", "build", "reports", "llvm"}, "BRIDGE_ROOTS")
        fields(compilers, {"cxx"}, "BRIDGE_COMPILER")
        need(all(type(v) is str for v in roots.values()) and type(compilers["cxx"]) is str, "BRIDGE_ROOTS")
        need(type(entries) is list and len(entries) == 7, "BRIDGE_COMPLETE_SEVEN")
        owners, prepared = set(), []
        total = 0
        for index, entry in enumerate(entries):
            fields(entry, ENTRY_KEYS, "BRIDGE_ENTRY")
            owner = entry["owner"]
            need(
                type(owner) is C.Unit
                and P.integer(owner.ordinal, index, index)
                and id(owner) not in owners
                and type(owner.phase) is str
                and owner.phase == "FINAL_JOIN"
                and C.integer(owner.now, 0, C.MAX_TICK)
                and C.integer(owner.deadline, owner.now + 1, C.MAX_TICK)
                and owner.actor is None
                and owner.hold is None,
                "BRIDGE_UNIT_OWNER",
            )
            owners.add(id(owner))
            # Direct-only custody is not an independent containment proof.
            # An actual external owner must establish it before this join.
            need(
                type(entry["containment"]) is str
                and entry["containment"] == "INDEPENDENTLY_QUALIFIED"
                and entry["geometry_join"] is True,
                "BRIDGE_EXTERNAL_AUTHORITY",
            )
            dep_raw, raw, repeat = entry["dependency_raw"], entry["report_raw"], entry["final_report_raw"]
            need(
                type(dep_raw) is bytes
                and 0 < len(dep_raw) <= 4 * P.MIB
                and type(raw) is bytes
                and 0 < len(raw) <= P.MAX_REPORT
                and type(repeat) is bytes
                and repeat == raw,
                "BRIDGE_REPORT_REPEAT",
            )
            total += len(dep_raw) + len(raw) + len(repeat)
            need(total <= MAX_RETAINED_RAW, "BRIDGE_RETAINED_RAW")
            dep, joined = entry["dependency"], entry["joined"]
            need(
                type(dep) is dict
                and all(type(key) is str for key in dep)
                and P.identity(dep_raw) == P.checked_identity(dep.get("raw"), 4 * P.MIB)
                and type(joined) is dict
                and all(type(key) is str for key in joined)
                and P.identity(raw) == P.checked_identity(joined.get("raw"), P.MAX_REPORT),
                "BRIDGE_RAW_IDENTITY",
            )
            need(
                type(owner.dep_file) is tuple
                and len(owner.dep_file) == 3
                and type(owner.report) is tuple
                and len(owner.report) == 3
                and C.pin(owner.dep_file[1], C.MAX_DEPENDENCY)
                and C.pin(owner.report[1], C.MAX_REPORT)
                and owner.dep_file[1] == C.identity(dep_raw)
                and owner.report[1] == C.identity(raw),
                "BRIDGE_HELD_OWNER",
            )
            row = plan_row(entry["plan"], index, direct[index]["local_dependencies"], roots, compilers)
            need(P.integer(entry["finish_tick"], owner.now, owner.deadline - 1), "BRIDGE_CLOCK")
            prepared.append((entry, row))
        projections = []
        routed = {}
        # No booleans synthesized from an old PRIVATE_SUMMARY or retired flag.
        # Consume the exact Unit owners once and join their same-job observations.
        for index, (entry, row) in enumerate(prepared):
            terminal = entry["owner"].finish(
                entry["finish_tick"],
                current_repeat=current_repeat,
                geometry_join=entry["geometry_join"],
                containment=entry["containment"],
            )
            p = P.project_unit(
                PROFILE,
                index,
                row,
                roots,
                compilers,
                entry["report_raw"],
                entry["dependency"],
                entry["joined"],
                terminal,
                rights,
            )
            projections.append(p)
            for route in p["unit"]["routes"]:
                routed[route["path"]] = bodies[route["path"]]
        units, pins, routed = P.finish(PROFILE, projections, routed)
        category, document = G.build(context, units, pins, routed)
        need(
            tuple(sorted(pins)) == ROLES and P.source_counts(PROFILE, projections)["ORIGINAL_IN_SCOPE"] == 7,
            "BRIDGE_FINAL_SCOPE",
        )
        self.state = "FINISHED"
        return category, document
