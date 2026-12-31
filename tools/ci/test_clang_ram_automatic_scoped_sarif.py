"""Invented direct-seven projection controls; no scanner, Git or upload."""
import base64
import copy
import hashlib
import json
import unittest

from tools.ci import clang_l0_dependency_report as dep
from tools.ci import clang_ram_automatic_scoped_sarif as candidate
from tools.ci import clang_sarif_observation as sarif
from tools.ci import flitz_automatic_scoped_sarif as common

STAGE = "/fixture/project"
REPORTS = "/fixture/reports"
LLVM = "/fixture/llvm"
COMPILER = LLVM + "/bin/clang++"
BANNER = "clang version 23.1.8"
BASIS = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-O2"]
EXTERNAL = "/usr/include/invented_fixture.hpp"
HEAD, BEFORE, TREE = "a"*64, "b"*64, "c"*64
RUN = "9"


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":")) + "\n").encode()


def identity(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def native(body):
    prefix = b"blob " + str(len(body)).encode() + b"\0"
    return hashlib.sha256(prefix + body).hexdigest()


def terminal(argv, err=b""):
    return {"schema": "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0", "argv": argv,
            "rc": 0, "reason": "natural", "retired": True,
            "direct_owner": {"pidfdObservation": True, "knownDirectClose": True,
                             "descendants": "UNASSESSED"},
            "stdout": identity(b""), "stderr": identity(err)}


def plan(index, source, local):
    ordinal = str(index).zfill(4)
    stem = "flitz_ram_unit_" + ordinal
    work = REPORTS + "/" + stem
    path = STAGE + "/" + source
    target = "flitz_clang_unit_" + ordinal
    report = work + "/report.sarif"
    lead = [COMPILER] + BASIS
    return {"ordinal": index, "relative": source, "source": path,
            "directory": STAGE, "target": "ram-direct-cpu-selected",
            "object": work + "/never-built.o", "report": report, "work": work,
            "stem": stem, "dependency_target": target, "local": local,
            "dependency_argv": lead + ["-M", "-MF", work + "/dependencies.d", "-MT", target, path],
            "analysis_argv": lead + ["-fno-caret-diagnostics", "--analyze", "-Xanalyzer",
                                     "-analyzer-output=sarif", "-o", report, path]}


def producer_report(by_path, findings):
    paths = sorted({path for path, _ in findings})
    rules = sorted({rule for _, rule in findings})
    artifacts = [
        {"location": {"uri": "file://" + path, "index": i}, "length": len(by_path[path]),
         "roles": ["resultFile"], "mimeType": "text/plain"}
        for i, path in enumerate(paths)
    ]
    rows = []
    for path, rule in findings:
        rows.append({
            "ruleId": rule, "ruleIndex": rules.index(rule), "level": "warning",
            "message": {"text": "invented diagnostic"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "file://" + path, "index": paths.index(path)},
                "region": {"startLine": 1, "startColumn": 1, "endColumn": 1},
            }}],
            "partialFingerprints": {"clang/issueHash/v1": "invented"},
        })
    document = {"$schema": sarif.SCHEMA, "version": "2.1.0", "runs": [{
        "columnKind": "unicodeCodePoints", "artifacts": artifacts, "results": rows,
        "tool": {"driver": {
            "name": "clang", "fullName": "clang static analyzer", "language": "en-US",
            "version": BANNER, "informationUri": "https://clang.llvm.org/docs/UsersManual.html",
            "rules": [{"id": rule, "name": rule, "defaultConfiguration": {"enabled": True}}
                      for rule in rules],
        }},
    }]}
    return canonical(document), {path: by_path[path] for path in paths}


def fixture(findings=(), *, variant=0):
    all_sources = {name for names in common.RAM_DEPENDENCIES.values() for name in names}
    bodies = {name: ("// invented " + str(variant) + "\n").encode()
              for name in all_sources}
    pins = {name: {**identity(raw), "native": native(raw)} for name, raw in bodies.items()}
    profile, units = [], []
    for index, (source, members) in enumerate(sorted(common.RAM_DEPENDENCIES.items())):
        local = [source, *(name for name in members if name != source)]
        profile.append({"source": source, "basis": list(BASIS), "local_dependencies": local})
        spec = plan(index, source, local)
        files = {STAGE + "/" + name: bodies[name] for name in local}
        files[EXTERNAL] = b"// external invented\n"
        tokens = list(files)
        raw_dep = (spec["dependency_target"] + ": " + " ".join(tokens) + "\n").encode()
        kinds = {path: "project_selected" if path == spec["source"] else
                 "project_other" if path.startswith(STAGE + "/") else "system"
                 for path in files}
        dependency = {
            "state": "LEXICAL_AND_PHYSICAL_RECEIPT_JOIN_ONLY", "source": spec["source"],
            "cwd": STAGE, "raw": identity(raw_dep), "occurrences": len(tokens),
            "unique_requested": len(tokens), "unique_physical": len(tokens),
            "roles": {path: {"kind": kinds[path], "identity": identity(files[path])}
                      for path in files}, "repository_coverage": "UNASSESSED",
        }
        selected_findings = [(spec["source"] if name == "SOURCE" else EXTERNAL, rule)
                             for order, name, rule in findings if index == order]
        report, artifacts = producer_report(files, selected_findings)
        primary = {kind: 0 for kind in ("project_selected", "project_other", "llvm", "system")}
        for path, _ in selected_findings:
            primary[kinds[path]] += 1
        joined = {
            "state": "OBSERVED_PRODUCER_LOCATION_JOIN", "repository_coverage": "UNASSESSED",
            "producer_observed_findings": len(selected_findings),
            "rules": len({rule for _, rule in selected_findings}), "artifacts": len(artifacts),
            "physical_locations": len(selected_findings), "index_order_conflicts": 0,
            "primary_counts": primary, "raw": identity(report),
        }
        text = {"warning_headers": len(selected_findings)}
        diagnostic = b"invented diagnostic\n" * len(selected_findings)
        occurrences = [{"token": path, "requested": path, "resolved": path} for path in tokens]
        units.append({
            "plan": spec, "dependency_raw": raw_dep, "dependency": dependency,
            "occurrences": occurrences, "reobserved_occurrences": copy.deepcopy(occurrences),
            "reobserved_dependency": copy.deepcopy(dependency),
            "dependency_process": terminal(spec["dependency_argv"]),
            "analysis_process": terminal(spec["analysis_argv"], diagnostic),
            "report_raw": report, "report_identity": identity(report), "joined": joined,
            "artifact_bodies": artifacts, "diagnostic": diagnostic,
            "textminimal": text, "reobserved_textminimal": dict(text),
        })
    context = {"repository": "strmt7/FlitzRAM", "profile": "ram-direct7-v1",
               "head": HEAD if not variant else "d"*64, "tree": TREE, "run": RUN,
               "material_sha256": "e"*64, "policy_sha256": "f"*64, "clang_version": "23.1.8"}
    material = canonical({
        "schema": "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2", "state": "OBSERVED_IMMUTABLE_MATERIAL_ONLY",
        "source": context["head"], "tree": context["tree"], "git_object_format": "sha256",
        "selected_roles": 12, "selected_direct_units": 7, "unassessed_roles": 0,
        "repository_coverage": "UNASSESSED", "enrollment_sha256": context["policy_sha256"],
        "direct_profile": profile,
        "source_roles": [{"path": name, "mode": "100644", "kind": "CXX_TU" if name in common.RAM_DEPENDENCIES
                          else "CXX_HEADER", "disposition": "SELECTED_DIRECT",
                          "bytes": pin["bytes"], "sha256": pin["sha256"], "git_sha256": pin["native"]}
                         for name, pin in sorted(pins.items())],
    })
    context["material_sha256"] = identity(material)["sha256"]
    return {
        "context": context, "material_raw": material, "direct_profile": profile, "selected": pins,
        "staged_bodies": bodies, "current_bodies": dict(bodies),
        "compiler": COMPILER, "stage": STAGE, "reports": REPORTS, "llvm": LLVM,
        "llvm_pins": {"bin/clang++": identity(b"invented LLVM")},
        "banner": BANNER, "units": units, "common": common, "dep": dep, "sarif": sarif,
        "strict_json": json.loads,
    }


def independent_scope(arguments):
    rows = []
    for row in arguments["direct_profile"]:
        source = row["source"]
        index = sorted(common.RAM_DEPENDENCIES).index(source)
        stem = "flitz_ram_unit_" + str(index).zfill(4)
        prefix = ["/LLVM/bin/clang++"] + BASIS
        work = "/REPORTS/" + stem
        unit = "/PROJECT/" + source
        basis = {
            "target": "ram-direct-cpu-selected", "source": source,
            "dependency_argv": prefix + ["-M", "-MF", work + "/dependencies.d",
                                         "-MT", "flitz_clang_unit_" + str(index).zfill(4), unit],
            "analysis_argv": prefix + ["-fno-caret-diagnostics", "--analyze", "-Xanalyzer",
                                       "-analyzer-output=sarif", "-o", work + "/report.sarif", unit],
        }
        rows.append({"target": "ram-direct-cpu-selected", "source": source,
                     "basis_sha256": hashlib.sha256(canonical(basis)).hexdigest(),
                     "public_dependencies": sorted(row["local_dependencies"])})
    scope = {"repository": "strmt7/FlitzRAM", "profile": "ram-direct7-v1",
             "clang_version": "23.1.8", "units": rows}
    digest = hashlib.sha256(canonical(scope)).digest()
    category = "flitz-clang-auto-v1-" + base64.b32encode(digest).decode().lower().rstrip("=")
    return category, digest.hex()


def authority():
    policy_raw = b"invented pinned policy\n"
    route = {
        "schema": "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_R0", "run": RUN,
        "event_sha256": "1"*64, "git_sha256": "2"*64,
        "claim": {"head": HEAD, "before": BEFORE, "commits": 1},
        "result": {
            "schema": "FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_R0", "head": HEAD,
            "before": BEFORE, "tree": TREE, "decision": "PILOT", "profile": "ram-direct7-v1",
            "selected_roles": 12, "selected_tu": 7, "conventional": 12, "outside_selected": 0,
            "scanner": "NO", "upload": "NO", "repository_coverage": "UNASSESSED",
            "material_policy_sha256": identity(policy_raw)["sha256"],
        },
        "commands": [terminal(["/fixture/git", str(i)]) for i in range(7)],
    }
    material = canonical({
        "schema": "FLITZ_RAM_CLANG_DIRECT_MATERIAL_R2", "state": "OBSERVED_IMMUTABLE_MATERIAL_ONLY",
        "source": HEAD, "tree": TREE, "git_object_format": "sha256",
        "selected_roles": 12, "selected_direct_units": 7, "repository_coverage": "UNASSESSED",
        "source_roles": [{"invented": i} for i in range(12)], "unassessed_roles": 0,
        "enrollment_sha256": identity(policy_raw)["sha256"],
    })
    calibration = {
        "schema": "flitz-ram-clang-calibration-private-auto/1", "head": HEAD,
        "run": RUN, "attempt": 1, "coverage": "UNASSESSED", "push_admission": route,
        "direct_material": identity(material),
        "commands": [terminal(["/fixture/tool", str(i)]) for i in range(11)],
        "reports": {"summary": {"selected": 6, "attempted": 6, "retired": 6,
                                "completed_reports": 6, "reported_findings": 3,
                                "reports_with_diagnostics": 3, "failed_or_held": 0}},
        "cases": [{"positive": i < 3, "textminimal": {"warning_headers": int(i < 3),
                   "include_context_frames": int(i < 2)}} for i in range(6)],
    }
    return {"head": HEAD, "before": BEFORE, "run": RUN, "route_receipt": route,
            "material_raw": material, "policy_raw": policy_raw,
            "calibration_raw": canonical(calibration), "common": common, "strict_json": json.loads}


class AutomaticProjectionTests(unittest.TestCase):
    def assert_hold(self, args):
        with self.assertRaises((ValueError, KeyError, TypeError)):
            candidate.project(**args)

    def test_exact_retained_raw_cap(self):
        cap = 536870912
        self.assertEqual(candidate.MAX_RETAINED_RAW, cap)
        for used, parts, expected in ((0, [0], 0), (cap - 1, [1], cap), (cap, [0], cap)):
            self.assertEqual(candidate.retained_charge(used, parts), expected)
        for used, parts in ((cap - 1, [1, 1]), (cap, [1]), (0, [-1]),
                            (0, [True]), (-1, [0])):
            with self.assertRaises(candidate.ProjectionHold):
                candidate.retained_charge(used, parts)
        args = fixture(((0, "SOURCE", "core.NullDereference"),
                        (1, "EXTERNAL", "core.DivideZero")))
        expected = len(args["material_raw"]) + sum(
            len(body) for key in ("staged_bodies", "current_bodies") for body in args[key].values())
        used = candidate.charge_sources(args["material_raw"], args["staged_bodies"], args["current_bodies"])
        self.assertEqual(used, expected)
        for unit in args["units"]:
            expected += sum(len(unit[name]) for name in ("dependency_raw", "report_raw", "diagnostic"))
            expected += sum(len(raw) for raw in unit["artifact_bodies"].values())
            used = candidate.charge_unit(used, unit, dep)
            self.assertEqual(used, expected)

    def test_exact_zero_and_stable_category(self):
        args = fixture()
        category, document = candidate.project(**args)
        expected_category, expected_sha = independent_scope(args)
        props = document["runs"][0]["properties"]
        self.assertEqual(category, expected_category)
        self.assertEqual(props["scopeSHA256"], expected_sha)
        self.assertEqual((props["selectedUnitCount"], props["publicDependencyRoles"]), (7, 12))
        self.assertEqual((props["producerFindings"], props["firstPartyResults"],
                          props["outsideSelectedFirstPartyScope"]), (0, 0, 0))
        self.assertEqual(props["repositoryCoverage"], "UNASSESSED")
        changed_category, changed_doc = candidate.project(**fixture(variant=1))
        self.assertEqual(changed_category, category)
        self.assertNotEqual(changed_doc["runs"][0]["properties"]["sourceCommit"], props["sourceCommit"])

    def test_exact_multiplicity_and_outside(self):
        args = fixture(((0, "SOURCE", "core.NullDereference"), (0, "SOURCE", "core.NullDereference"),
                        (1, "EXTERNAL", "core.DivideZero"), (1, "SOURCE", "core.DivideZero")))
        category, doc = candidate.project(**args)
        props, rows = doc["runs"][0]["properties"], doc["runs"][0]["results"]
        self.assertEqual(category, independent_scope(args)[0])
        self.assertEqual((props["producerFindings"], props["firstPartyResults"],
                          props["outsideSelectedFirstPartyScope"]), (4, 3, 1))
        self.assertEqual(len(rows), 3)
        self.assertEqual(sum(row["ruleId"] == "core.NullDereference" for row in rows), 2)
        self.assertTrue(all(not row["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                            .startswith("/") for row in rows))

    def test_refuse_exact_unit_and_source_gaps(self):
        args = fixture()
        args["units"].pop()
        self.assert_hold(args)
        args = fixture()
        args["units"][0], args["units"][1] = args["units"][1], args["units"][0]
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["report_raw"] = b""
        self.assert_hold(args)
        for key in ("dependency_process", "analysis_process"):
            args = fixture()
            args["units"][0][key]["direct_owner"]["knownDirectClose"] = False
            self.assert_hold(args)
            args = fixture()
            args["units"][0][key]["rc"] = 1
            self.assert_hold(args)
        args = fixture()
        name = next(iter(args["current_bodies"]))
        args["current_bodies"][name] += b"x"
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["dependency"]["raw"]["sha256"] = "0"*64
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["report_identity"]["sha256"] = "0"*64
        self.assert_hold(args)
        args = fixture()
        args["selected"][next(iter(args["selected"]))]["native"] = "0"*64
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["plan"]["analysis_argv"][6] = "-O1"
        self.assert_hold(args)
        args = fixture()
        args["banner"] = "clang version 23.1.7"
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["joined"]["state"] = "HOLD_INDEX_ORDER_DISAGREEMENT"
        self.assert_hold(args)
        args = fixture()
        args["units"][0]["routes"] = []
        self.assert_hold(args)

    def test_refuse_report_geometry_and_cap(self):
        args = fixture(((0, "SOURCE", "core.NullDereference"),))
        unit = args["units"][0]
        doc = json.loads(unit["report_raw"])
        doc["runs"][0]["columnKind"] = "utf16CodeUnits"
        unit["report_raw"] = canonical(doc)
        unit["report_identity"] = identity(unit["report_raw"])
        self.assert_hold(args)
        args = fixture(((0, "SOURCE", "core.NullDereference"),))
        unit = args["units"][0]
        p = next(iter(unit["artifact_bodies"]))
        unit["artifact_bodies"][p] = b"changed"
        self.assert_hold(args)
        args = fixture(((0, "SOURCE", "core.NullDereference"),))
        unit = args["units"][0]
        doc = json.loads(unit["report_raw"])
        doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 9999
        unit["report_raw"] = canonical(doc)
        unit["report_identity"] = identity(unit["report_raw"])
        self.assert_hold(args)
        args = fixture()
        unit = args["units"][0]
        unit["report_raw"] = unit["report_raw"].replace(b'"version":"2.1.0"', b'"version":"2.1.0","version":"2.1.0"')
        unit["report_identity"] = identity(unit["report_raw"])
        self.assert_hold(args)
        args = fixture(((0, "EXTERNAL", "core.DivideZero"),))
        args["units"][0]["joined"]["primary_counts"]["system"] = 0
        self.assert_hold(args)
        self.assert_hold(fixture(tuple((0, "SOURCE", "core.NullDereference") for _ in range(257))))

    def test_forged_occurrences_and_unrelated_material(self):
        args = fixture()
        unit = args["units"][0]
        role = next(iter(unit["dependency"]["roles"]))
        for key in ("dependency", "reobserved_dependency"):
            unit[key]["roles"].pop(role)
            unit[key]["unique_physical"] -= 1
        self.assert_hold(args)
        args = fixture()
        unit = args["units"][0]
        token = unit["occurrences"][0]["token"].encode()
        raw = unit["dependency_raw"].replace(token, token + b"-other", 1)
        unit["dependency_raw"] = raw
        for key in ("dependency", "reobserved_dependency"):
            unit[key]["raw"] = identity(raw)
        self.assert_hold(args)
        args = fixture()
        unit = args["units"][0]
        unit["occurrences"].pop()
        unit["reobserved_occurrences"].pop()
        self.assert_hold(args)
        args = fixture()
        unit = args["units"][0]
        first, second = unit["occurrences"][:2]
        raw = unit["dependency_raw"].replace(second["token"].encode(), first["token"].encode(), 1)
        unit["dependency_raw"] = raw
        for key in ("occurrences", "reobserved_occurrences"):
            unit[key][1]["token"] = unit[key][1]["requested"] = first["token"]
        for key in ("dependency", "reobserved_dependency"):
            unit[key]["raw"] = identity(raw)
            unit[key]["unique_requested"] -= 1
        self.assert_hold(args)
        args, variant = fixture(), fixture(variant=1)
        for key in ("selected", "staged_bodies", "current_bodies", "units"):
            args[key] = variant[key]
        self.assert_hold(args)
        for duplicate in (False, True):
            args = fixture()
            material = json.loads(args["material_raw"])
            if duplicate:
                material["source_roles"][1] = material["source_roles"][0]
            else:
                material["source_roles"][0] = {"invented": 1}
            args["material_raw"] = canonical(material)
            args["context"]["material_sha256"] = identity(args["material_raw"])["sha256"]
            self.assert_hold(args)

    def test_exact_authority_and_context_refusals(self):
        args = authority()
        result = candidate.context_from_authority(**args)
        self.assertEqual((result["head"], result["tree"], result["run"]), (HEAD, TREE, RUN))
        for field, value in (("head", "0"*64), ("before", "0"*64), ("run", "8"),
                             ("policy_raw", b"different\n")):
            args = authority()
            args[field] = value
            with self.assertRaises(ValueError):
                candidate.context_from_authority(**args)
        args = authority()
        args["route_receipt"]["result"]["decision"] = "NOT_SELECTED"
        with self.assertRaises(ValueError):
            candidate.context_from_authority(**args)
        args = authority()
        args["before"] = "0"*64
        args["route_receipt"]["claim"]["before"] = args["before"]
        args["route_receipt"]["result"]["before"] = args["before"]
        cal = json.loads(args["calibration_raw"])
        cal["push_admission"] = args["route_receipt"]
        args["calibration_raw"] = canonical(cal)
        with self.assertRaises(ValueError):
            candidate.context_from_authority(**args)
        args = authority()
        cal = json.loads(args["calibration_raw"])
        cal["commands"][0]["direct_owner"]["knownDirectClose"] = False
        args["calibration_raw"] = canonical(cal)
        with self.assertRaises(ValueError):
            candidate.context_from_authority(**args)


class NativeSha1ProjectionTests(unittest.TestCase):
    def test_explicit_sha1_same_scope_category_and_native_recheck(self):
        args = fixture()
        historical_category, _ = candidate.project(**args)
        context = args["context"]
        context.update(head="a"*40, tree="c"*40, git_object_format="sha1")
        mat = json.loads(args["material_raw"])
        mat.update(schema="FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3", source=context["head"],
                   tree=context["tree"], git_object_format="sha1")
        for row in mat["source_roles"]:
            body = args["staged_bodies"][row["path"]]
            n = hashlib.sha1(b"blob " + str(len(body)).encode() + b"\0" + body,
                             usedforsecurity=False).hexdigest()
            row.pop("git_sha256")
            row["git_sha1"] = n
            args["selected"][row["path"]]["native"] = n
        args["material_raw"] = canonical(mat)
        context["material_sha256"] = identity(args["material_raw"])["sha256"]
        category, doc = candidate.project(**args)
        self.assertEqual(category, historical_category)
        self.assertEqual(doc["runs"][0]["properties"]["nativeObjectFormat"], "sha1")
        self.assertEqual(doc["runs"][0]["properties"]["sourceCommit"], "a"*40)
        first = next(iter(args["selected"]))
        args["selected"][first]["native"] = "a"*64
        with self.assertRaises(ValueError):
            candidate.project(**args)

    def test_sha1_current_authority_requires_explicit_schemas_and_native_width(self):
        args = authority()
        args.update(head="a"*40, before="b"*40, object_format="sha1")
        rec = args["route_receipt"]
        rec["schema"] = "FLITZ_RAM_AUTOMATIC_ROUTE_RECEIPT_SHA1_R1"
        rec["claim"].update(head=args["head"], before=args["before"])
        rec["result"].update(schema="FLITZ_RAM_AUTOMATIC_NATIVE_ROUTE_SHA1_R1", head=args["head"],
                             before=args["before"], tree="c"*40, git_object_format="sha1")
        mat = json.loads(args["material_raw"])
        mat.update(schema="FLITZ_RAM_CLANG_DIRECT_MATERIAL_SHA1_R3", source=args["head"],
                   tree="c"*40, git_object_format="sha1")
        args["material_raw"] = canonical(mat)
        cal = json.loads(args["calibration_raw"])
        cal.update(head=args["head"], push_admission=rec, direct_material=identity(args["material_raw"]))
        args["calibration_raw"] = canonical(cal)
        context = candidate.context_from_authority(**args)
        self.assertEqual(context["git_object_format"], "sha1")
        self.assertEqual(common.validate_context(context)[0], 40)
        args.pop("object_format")
        with self.assertRaises(ValueError):
            candidate.context_from_authority(**args)
