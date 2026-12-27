"""Synthetic retail source-map controls; no real source, title or artifact authority."""

import hashlib
import unittest
from dataclasses import replace

import flitz_retail_source_map as M


def fixture(repo="strmt7/FlitzZip"):
    width = 64 if repo.endswith("FlitzRAM") else 40
    head = "a" * width
    tree = "b" * width
    p = "src/cli/main.cpp" if repo.endswith("FlitzZip") else "src/local.cpp"
    roster = [p]
    if repo.endswith("FlitzZip"):
        roster.append("third_party/miniz/miniz.c")
    roster = tuple(sorted(roster))
    rows = {}

    def row(path, ordinal):
        return {
            "path": path,
            "mode": "100644",
            "bytes": ordinal + 1,
            "sha256": format(ordinal + 1, "064x"),
            "native": format(ordinal + 2, "0" + str(width) + "x"),
        }

    sources = []
    notices = set(M.PENDING_RUNTIME_NOTICES[repo]) | set(M.ANCHOR_NOTICES[repo])
    for i, path in enumerate(roster):
        candidate = row(path, i)
        rows[path] = dict(candidate)
        role, refs = M.expected_role(repo, path)
        sources.append(candidate | {"role": role, "noticeRefs": list(refs)})
        notices.update(refs)
    notice_rows = []
    for i, path in enumerate(sorted(notices), len(rows)):
        candidate = row(path, i)
        rows[path] = dict(candidate)
        review = "SOURCE_GRANT_HISTORY_ONLY" if path in M.ANCHOR_NOTICES[repo] else "TEXT_ONLY_TERMS_REVIEW_REQUIRED"
        notice_rows.append(candidate | {"review": review})
    doc = {
        "schema": M.SCHEMA,
        "repository": repo,
        "head": head,
        "tree": tree,
        "profile": M.PROFILE[repo],
        "sourceRows": sources,
        "notices": notice_rows,
        "pendingRuntimeNotices": list(M.PENDING_RUNTIME_NOTICES[repo]),
        "closureGaps": list(M.GAPS[repo]),
        "authority": {
            "ownerTitle": "UNASSESSED",
            "feeClearance": "UNASSESSED",
            "commercialization": "UNASSESSED",
            "distribution": "HOLD_UNASSESSED",
            "coverage": "LEXICAL_ONLY",
            "historicalGrantsPreserved": True,
            "productActivation": False,
        },
    }
    return doc, repo, head, tree, rows, roster


def typed_fixture(repo="strmt7/FlitzZip", kind="SYNTHETIC"):
    doc, repo, head, tree, rows, roster = fixture(repo)
    P = M.provenance
    fmt = P.FORMATS[repo]
    width = 40 if fmt == "sha1" else 64
    listed = [rows[p] | {"classes": ["SYNTHETIC_SOURCE"]} for p in sorted(rows)]
    total = sum(r["bytes"] for r in listed)
    census = {
        "schema": P.CENSUS,
        "repository": repo,
        "format": fmt,
        "head": head,
        "ref": "refs/heads/main",
        "tree": tree,
        "treeObjects": 3,
        "trackedLeaves": len(listed),
        "uniqueBlobs": len(listed),
        "uniqueBytes": total,
        "roleBytes": total,
        "classCounts": {"SYNTHETIC_SOURCE": len(listed)},
        "rows": listed,
        "analyzerCoverage": "UNASSESSED",
        "rawTransport": "NO",
    }

    def pin(raw):
        return (len(raw), hashlib.sha256(raw).hexdigest())

    census["censusSHA256"] = pin(P.canonical(census))[1]
    ev = {
        "schema": "flitz-native-route-event/1",
        "repository": repo,
        "format": fmt,
        "head": head,
        "workflowSHA": head,
        "ref": "refs/heads/main",
        "event": "push",
        "run": "123",
        "attempt": 1,
        "public": True,
        "forced": False,
        "deleted": False,
        "created": False,
        "before": "3" * width,
        "after": head,
        "expectedHead": None,
    }
    relation = {
        "schema": P.RELATION,
        "state": "CURRENT_RECEIPT_RELATION",
        "event": ev,
        "repository": repo,
        "objectFormat": fmt,
        "head": head,
        "tree": tree,
        "run": "123",
        "attempt": 1,
        "receiptSHA256": "a" * 64,
        "censusSHA256": census["censusSHA256"],
        "leaves": len(listed),
        "nodes": 3,
        "uniqueBlobs": len(listed),
        "uniqueBytes": total,
        "children": 11,
        "sourceRoles": 5,
        "sourceAuthority": "EXTERNAL_PRECONDITION",
        "actualCoverage": "UNASSESSED",
        "scannerExecution": False,
        "invocationAuthorized": False,
        "uploadAuthorized": False,
        "newSkipAuthorized": False,
    }
    m, r, c = map(P.canonical, (doc, relation, census))
    a = P.SourceApproval(kind, repo, fmt, head, tree, "push", "123", 1, pin(m), pin(r), pin(c))
    return M.RetailMapApproval(a, pin(m), roster), doc, relation, census


def call_typed(approval, doc, relation, census, rebind=False):
    m, r, c = map(M.provenance.canonical, (doc, relation, census))
    if rebind:

        def pin(raw):
            return (len(raw), hashlib.sha256(raw).hexdigest())

        approval = replace(
            approval, source=replace(approval.source, relation_pin=pin(r), census_pin=pin(c)), map_pin=pin(m)
        )
    return M.evaluate(m, approval, r, c)


class RetailMapTests(unittest.TestCase):
    def assert_hold(self, items):
        with self.assertRaises(M.Hold):
            M.validate_map(*items)

    def test_exact_three_profiles(self):
        for repo in M.PROFILE:
            with self.subTest(repo=repo):
                items = fixture(repo)
                result = M.validate_map(*items)
                self.assertEqual(result["sourceRoles"], len(items[-1]))
                self.assertEqual(result["noticeRoles"], len(items[0]["notices"]))

    def test_unlinked_automation_not_owner_grant(self):
        items = fixture()
        self.assertIn("UNLINKED_AUTOMATION_REVIEW_REQUIRED", [x["role"] for x in items[0]["sourceRows"]])
        items[0]["sourceRows"][0]["role"] = "OWNER_ALTERNATIVE_GRANT_REQUIRED"
        self.assert_hold(items)

    def test_permissive_vendor_requires_exact_notices(self):
        items = fixture()
        items[0]["sourceRows"][1]["noticeRefs"] = []
        self.assert_hold(items)
        items = fixture()
        items[0]["notices"].pop()
        self.assert_hold(items)

    def test_unknown_vendor_not_whitelisted(self):
        with self.assertRaises(M.Hold):
            M.expected_role("strmt7/FlitzZip", "third_party/wimlib/legacy.c")

    def test_stale_source_native_or_sha(self):
        for key in ("native", "sha256", "bytes", "mode"):
            items = fixture()
            row = items[0]["sourceRows"][0]
            row[key] = None
            self.assert_hold(items)

    def test_exact_current_and_roster(self):
        items = list(fixture())
        items[2] = "f" * 40
        self.assert_hold(items)
        items = list(fixture())
        items[-1] = items[-1] + (items[-1][0],)
        self.assert_hold(items)

    def test_historical_and_runtime_notice_not_interchangeable(self):
        items = fixture()
        items[0]["pendingRuntimeNotices"] = []
        self.assert_hold(items)
        items = fixture()
        items[0]["notices"][0]["review"] = "TEXT_ONLY_TERMS_REVIEW_REQUIRED"
        self.assert_hold(items)

    def test_no_title_fee_activation_or_scope_promotion(self):
        for key, value in (
            ("ownerTitle", "APPROVED"),
            ("feeClearance", "APPROVED"),
            ("historicalGrantsPreserved", False),
            ("productActivation", True),
        ):
            items = fixture()
            items[0]["authority"][key] = value
            self.assert_hold(items)
        items = fixture()
        items[0]["closureGaps"].pop()
        self.assert_hold(items)
        result = M.outcome("SOURCE_MAP_COHERENT", "SOURCE_ONLY_UNASSESSED")
        self.assertEqual(result["binaryDistribution"], "HOLD_UNASSESSED")
        self.assertFalse(result["productActivation"])

    def test_typed_three_profiles_both_native_formats(self):
        for repo in M.PROFILE:
            with self.subTest(repo=repo):
                result = call_typed(*typed_fixture(repo))
                self.assertEqual(result["state"], "SOURCE_MAP_COHERENT")
                self.assertEqual(result["kind"], "SYNTHETIC")
                self.assertEqual(result["binaryDistribution"], "HOLD_UNASSESSED")

    def test_typed_external_precondition_not_title(self):
        result = call_typed(*typed_fixture(kind="SAME_JOB_EXTERNAL"))
        self.assertEqual(result["state"], "SOURCE_MAP_COHERENT")
        for key in ("ownerTitle", "feeClearance", "commercialization"):
            self.assertEqual(result[key], "UNASSESSED")
        self.assertFalse(result["productActivation"])

    def test_typed_stale_document_pin(self):
        a, d, r, c = typed_fixture()
        d["sourceRows"][0]["bytes"] += 1
        self.assertEqual(call_typed(a, d, r, c)["state"], "HOLD")
        self.assertEqual(call_typed(a, d, r, c, rebind=True)["reason"], "CURRENT_PIN")

    def test_typed_stale_census_and_fake_source_authority(self):
        a, d, r, c = typed_fixture()
        c["rows"][0]["bytes"] += 1
        self.assertEqual(call_typed(a, d, r, c)["state"], "HOLD")
        a, d, r, c = typed_fixture()
        r["sourceAuthority"] = "OBSERVED_SAME_JOB_HELD_BYTES"
        self.assertEqual(call_typed(a, d, r, c, rebind=True)["state"], "HOLD")

    def test_exact_route_three_profiles_no_authority(self):
        for repo in M.PROFILE:
            a, d, r, c = typed_fixture(repo)
            raw = M.provenance.canonical(M.route_record(repo, a.source.head, a.source.tree, a.map_pin[1]))
            ap = M.RetailRouteApproval(a, (len(raw), hashlib.sha256(raw).hexdigest()))
            result = M.evaluate_route(
                M.provenance.canonical(d), ap, M.provenance.canonical(r), M.provenance.canonical(c), raw
            )
            self.assertEqual(result["state"], "SOURCE_MAP_COHERENT")
            self.assertEqual(result["routeState"], "SOURCE_POLICY_ONLY_UNASSESSED")
            self.assertEqual(result["actualRouteFees"], "UNASSESSED")
            self.assertFalse(result["submissionAuthorized"])

    def test_route_mutations_reject_even_rebound(self):
        for key, value in (
            ("allowedPaidPrerequisites", "PAID_DRIVER"),
            ("salesShare", "OWNER_UPFRONT_FEE"),
            ("distributionPath", "DETACHED_MSI"),
            ("customKernelDriver", "ALLOWED"),
            ("wixBinaryRetailDependency", "ALLOWED"),
            ("actualPackageStoreAcceptance", "PASS"),
            ("submission", 1),
        ):
            a, d, r, c = typed_fixture()
            route = M.route_record(a.source.repository, a.source.head, a.source.tree, a.map_pin[1])
            route["common"][key] = value
            raw = M.provenance.canonical(route)
            ap = M.RetailRouteApproval(a, (len(raw), hashlib.sha256(raw).hexdigest()))
            m, rel, cen = map(M.provenance.canonical, (d, r, c))
            self.assertEqual(M.evaluate_route(m, ap, rel, cen, raw)["reason"], "ROUTE_CONTEXT")

    def test_fs_vault_recovery_required_distinct(self):
        a, d, r, c = typed_fixture("strmt7/FlitzFS")
        for key, value in (
            ("vault", "PACKAGE_CACHE_ONLY"),
            ("forcedRemovalRecovery", "PASS"),
            ("actualRecovery", "VERIFIED"),
            ("freeAccess", "LOCKED_WITHOUT_ENTITLEMENT"),
            ("uninstall", "SAFE_WITHOUT_RECOVERY"),
        ):
            route = M.route_record(a.source.repository, a.source.head, a.source.tree, a.map_pin[1])
            route["product"][key] = value
            raw = M.provenance.canonical(route)
            ap = M.RetailRouteApproval(a, (len(raw), hashlib.sha256(raw).hexdigest()))
            m, rel, cen = map(M.provenance.canonical, (d, r, c))
            self.assertEqual(M.evaluate_route(m, ap, rel, cen, raw)["reason"], "ROUTE_CONTEXT")

    def test_route_exact_pin_and_map_context(self):
        a, d, r, c = typed_fixture()
        route = M.route_record(a.source.repository, a.source.head, a.source.tree, a.map_pin[1])
        raw = M.provenance.canonical(route)
        ap = M.RetailRouteApproval(a, (len(raw), hashlib.sha256(raw).hexdigest()))
        m, rel, cen = map(M.provenance.canonical, (d, r, c))
        route["sourceMapSHA256"] = "a" * 64
        forged = M.provenance.canonical(route)
        self.assertEqual(M.evaluate_route(m, ap, rel, cen, forged)["state"], "HOLD")
        ap = M.RetailRouteApproval(a, (len(forged), hashlib.sha256(forged).hexdigest()))
        self.assertEqual(M.evaluate_route(m, ap, rel, cen, forged)["reason"], "ROUTE_CONTEXT")


if __name__ == "__main__":
    unittest.main()
