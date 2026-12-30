"""Invented source-only route controls; no Git, process, scanner or upload."""
import hashlib
import json
import unittest

from tools.ci import clang_ram_automatic_route as route
from tools.ci import clang_ram_direct_material as material


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":")) + "\n").encode("ascii")


def blob(kind, raw):
    return hashlib.sha256(kind + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def shape(names):
    return hashlib.sha256(canonical([[name, "100644"] for name in sorted(names)])).hexdigest()


def invented_tree(bodies):
    # Independent literal raw native tree assembly, not the candidate parser.
    entries = {}
    dirs = {""}
    for path, data in bodies.items():
        parent, _, name = path.rpartition("/")
        oid = blob(b"blob", data)
        entries[path] = ("100644", "blob", oid)
        while parent:
            dirs.add(parent)
            parent = parent.rpartition("/")[0]
    for directory in sorted(dirs, key=lambda x: (x.count("/"), bool(x), x), reverse=True):
        direct = []
        for path, (mode, kind, oid) in entries.items():
            parent, _, name = path.rpartition("/")
            if parent == directory:
                key = name + ("/" if kind == "tree" else "")
                prefix = "40000" if kind == "tree" else mode
                direct.append((key, prefix.encode() + b" " + name.encode()
                               + b"\0" + bytes.fromhex(oid)))
        raw = b"".join(row for _, row in sorted(direct))
        digest = blob(b"tree", raw)
        if directory:
            entries[directory] = ("040000", "tree", digest)
        else:
            root = digest
    rows = b"".join(
        (mode + " " + kind + " " + oid + "\t" + path).encode() + b"\0"
        for path, (mode, kind, oid) in sorted(entries.items())
    )
    return root, rows


def _native_cap_bodies(case):
    """Fixed invented native row fixture bodies, independent of the gate."""
    if case in ("N526_HISTORICAL", "N768_FLAT", "N769_FLAT", "N832_FLAT"):
        count = {"N526_HISTORICAL": 526, "N768_FLAT": 768, "N769_FLAT": 769, "N832_FLAT": 832}[case]
        return {f"role{index:04d}.txt": b"synthetic row\n" for index in range(count)}
    if case in ("N769_ONE_DIR", "N832_64_DIRS", "N833_65_DIRS"):
        directories = {"N769_ONE_DIR": 1, "N832_64_DIRS": 64, "N833_65_DIRS": 65}[case]
        return {
            (f"d{index:03d}/" if index < directories else "") + f"role{index:04d}.txt": b"native metadata row\n"
            for index in range(768)
        }
    if case in ("N832_LONG_512_PATH", "N833_LONG_512_PATH"):
        result = {}
        for group in range(16):
            parts = [f"d{group:02d}" + "a" * 117, "b" * 120, "c" * 120, "d" * 120]
            for member in range(48):
                path = "/".join(parts + [f"f{member:03d}" + "x" * 20 + ".txt"])
                if case == "N833_LONG_512_PATH" and group == 0 and member == 0:
                    path = "extra/role0000.txt"
                result[path] = b"long native row\n"
        return result
    if case in ("N512_PATH", "N513_PATH"):
        extent = 512 if case == "N512_PATH" else 513
        path = "/".join(["a" * 120, "b" * 120, "c" * 120, "d" * 120, "x" * (extent - 488) + ".txt"])
        return {path: b"max path\n"}
    raise AssertionError("unknown frozen native cap fixture")


def _native_cap_pin(raw):
    framed = b"blob " + str(len(raw)).encode() + b"\x00" + raw
    return (len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(framed, usedforsecurity=False).hexdigest(), hashlib.sha256(framed).hexdigest())


def commit(tree, parents=(), marker="a"):
    return (
        "tree " + tree + "\n"
        + "".join("parent " + parent + "\n" for parent in parents)
        + "author Invented <fixture@example.invalid> 1 +0000\n"
        + "committer Invented <fixture@example.invalid> 1 +0000\n\n"
        + marker + "\n"
    ).encode()


def policy_for(names, prior=None):
    value = {
        "schema": route.SCHEMA, "current_shape_sha256": shape(names),
        "selected_roles": list(route.SELECTED), "gate_inputs": list(route.GATE_INPUTS),
        "doc_only": list(route.DOC_ONLY), "transition": None,
    }
    if prior is not None:
        value["transition"] = {
            "before_shape_sha256": shape(prior), "current_shape_sha256": shape(names),
            "added": sorted(set(names) - set(prior)), "removed": sorted(set(prior) - set(names)),
        }
    return value


def fixture(edits, *, transition=False, omit_policy_change=False, mutate_policy=None):
    names = set(route.SELECTED + route.GATE_INPUTS + route.DOC_ONLY)
    names.update(("research/outside.cpp", "private-invented.txt"))
    previous = {name: ("original:" + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = b"invented material binder input\n"
    previous[route.POLICY] = canonical(policy_for(previous))
    current = dict(previous)
    for name, body in edits.items():
        if body is None:
            current.pop(name)
        else:
            current[name] = body
    if transition or mutate_policy is not None:
        proposed = policy_for(current, previous if transition else None)
        if mutate_policy is not None:
            mutate_policy(proposed)
        current[route.POLICY] = canonical(proposed)
    if omit_policy_change:
        previous[route.POLICY] = current[route.POLICY]
    prior_tree, prior_rows = invented_tree(previous)
    prior_commit = commit(prior_tree)
    before = blob(b"commit", prior_commit)
    tree, rows = invented_tree(current)
    now = commit(tree, [before], marker="b")
    head = blob(b"commit", now)
    changed = sorted(name for name in set(previous) | set(current)
                     if previous.get(name) != current.get(name))
    conventional = sorted(name for name in current if name.endswith((".cpp", ".hpp")))
    return {
        "head": head, "before": before, "current_commit": now, "previous_commit": prior_commit,
        "current_tree_raw": rows, "previous_tree_raw": prior_rows,
        "changed_raw": ("\0".join(changed) + "\0").encode() if changed else b"",
        "route_raw": current[route.POLICY], "material_raw": current[route.MATERIAL],
        "conventional": conventional, "material": material,
    }


def environment():
    return {
        "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
        "GITHUB_REPOSITORY": route.REPOSITORY, "GITHUB_REF": "refs/heads/main",
        "GITHUB_ACTOR": "strmt7", "GITHUB_TRIGGERING_ACTOR": "strmt7",
        "GITHUB_EVENT_NAME": "push", "GITHUB_JOB": route.JOB, "GITHUB_RUN_ATTEMPT": "1",
        "FLITZ_CALIBRATION_PUBLIC": "public:false", "FLITZ_RAM_AUTOMATIC_SCOPE": route.SCOPE,
        "GITHUB_WORKFLOW_REF": route.REPOSITORY + "/" + route.WORKFLOW + "@refs/heads/main",
        "GITHUB_SHA": "a" * 64, "GITHUB_WORKFLOW_SHA": "a" * 64, "EXPECTED_HEAD": "a" * 64,
        "FLITZ_AUTO_EXPECTED_BEFORE": "b" * 64, "GITHUB_RUN_ID": "7",
    }


def event():
    row = {"id": "a" * 64, "distinct": True}
    return {
        "repository": {"full_name": route.REPOSITORY, "visibility": "public", "private": False},
        "sender": {"login": "strmt7"}, "ref": "refs/heads/main",
        "before": "b" * 64, "after": "a" * 64, "created": False, "deleted": False,
        "forced": False, "commits": [dict(row)], "head_commit": dict(row),
    }


class AutomaticRouteTests(unittest.TestCase):
    def assert_hold(self, arguments):
        with self.assertRaises((route.RouteHold, material.MaterialHold)):
            route.classify(**arguments)

    def test_exact_context_and_refusals(self):
        env = environment()
        self.assertEqual(route.context(env), {"head": "a" * 64, "before": "b" * 64, "run": "7"})
        class InventedString(str):
            pass
        for bad in (dict(env, GITHUB_ACTIONS=InventedString("true")),
                    {InventedString(key) if key == "GITHUB_ACTIONS" else key: value
                     for key, value in env.items()}):
            with self.assertRaises(route.RouteHold):
                route.context(bad)
        cases = (
            ("GITHUB_WORKFLOW_REF", route.REPOSITORY + "/old.yml@refs/heads/main"),
            ("GITHUB_JOB", "qualify-direct-cpu"), ("GITHUB_ACTOR", "other"),
            ("GITHUB_TRIGGERING_ACTOR", "other"), ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"), ("GITHUB_RUN_ATTEMPT", "2"),
            ("FLITZ_CALIBRATION_PUBLIC", "private:true"), ("GITHUB_SHA", "a" * 40),
            ("FLITZ_AUTO_EXPECTED_BEFORE", "0" * 64), ("FLITZ_AUTO_EXPECTED_BEFORE", "a" * 64),
            ("GH_TOKEN", "invented"), ("CODEQL_TEST", "invented"),
        )
        for field, value in cases:
            with self.subTest(field=field, value=value):
                changed = dict(env)
                changed[field] = value
                with self.assertRaises(route.RouteHold):
                    route.context(changed)

    def test_exact_event_and_refusals(self):
        self.assertEqual(route.event_claim(canonical(event()), "a"*64, "b"*64),
                         {"head": "a"*64, "before": "b"*64, "commits": 1})
        for field in ("created", "deleted", "forced"):
            value = event()
            value[field] = True
            with self.subTest(field=field), self.assertRaises(route.RouteHold):
                route.event_claim(canonical(value), "a"*64, "b"*64)
        for edit in (
            lambda v: v["commits"].append(v["commits"][0]),
            lambda v: v["commits"][0].update(distinct=False),
            lambda v: v["head_commit"].update(distinct=False),
            lambda v: v.update(after="c"*64),
            lambda v: v.update(before="c"*64),
            lambda v: v["sender"].update(login="foreign"),
        ):
            value = event()
            edit(value)
            with self.assertRaises(route.RouteHold):
                route.event_claim(canonical(value), "a"*64, "b"*64)

    def test_native_complete_routes(self):
        self.assertEqual(len(route.GATE_INPUTS), 26)
        self.assertIn("tools/ci/clang_ram_automatic_host.py", route.GATE_INPUTS)
        self.assertIn("tools/ci/test_clang_ram_automatic_host.py", route.GATE_INPUTS)
        cases = (
            ({"README.md": b"edit"}, False, "NOT_SELECTED"),
            ({"README.md": b"edit", "docs/README.md": b"edit"}, False, "NOT_SELECTED"),
            ({route.SELECTED[0]: b"edit"}, False, "PILOT"),
            ({"research/outside.cpp": b"edited"}, False, "PILOT"),
            ({".gitattributes": b"edit"}, False, "PILOT"),
            ({"README.md": b"edit", route.SELECTED[0]: b"edit"}, False, "PILOT"),
            ({"new-invented.txt": b"new"}, True, "PILOT"),
            ({"private-invented.txt": None}, True, "PILOT"),
        )
        for edits, transition, decision in cases:
            with self.subTest(edits=tuple(edits)):
                result = route.classify(**fixture(edits, transition=transition))
                self.assertEqual(result["decision"], decision)
                self.assertEqual(result["shape_changed"], transition)
                self.assertEqual((result["selected_tu"], result["selected_roles"]), (7, 12))
                self.assertEqual((result["scanner"], result["upload"], result["repository_coverage"]),
                                 ("NO", "NO", "UNASSESSED"))

    def test_native_geometry_and_diff_refusals(self):
        edits = {route.SELECTED[0]: b"edit"}
        original = fixture(edits)
        changed = dict(original)
        changed["current_commit"] += b"x"
        self.assert_hold(changed)
        changed = dict(original)
        tree = material.commit_tree(original["current_commit"], original["head"])
        changed["current_commit"] = commit(tree, [original["before"], "c"*64])
        changed["head"] = blob(b"commit", changed["current_commit"])
        self.assert_hold(changed)
        changed = dict(original)
        changed["previous_commit"] += b"x"
        self.assert_hold(changed)
        for field in ("current_tree_raw", "previous_tree_raw"):
            changed = dict(original)
            changed[field] = changed[field][:-1]
            self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] *= 2
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] = b""
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] += b"invented.txt\0"
        self.assert_hold(changed)
        changed = dict(original)
        changed["changed_raw"] = b"../refused\0"
        self.assert_hold(changed)
        changed = dict(original)
        changed["current_tree_raw"] = changed["current_tree_raw"].replace(b"100644 blob", b"100755 blob", 1)
        self.assert_hold(changed)
        self.assert_hold(fixture({}))
        # The expanded native parser must not change this leaf or exact-path roster cap.
        self.assertEqual(material.MAX_NATIVE_ROWS, 832)
        self.assertEqual(material.MAX_ROWS, 768)
        cases = (
            (
                "N526_HISTORICAL", "8df951ce2333111b781f794722798d6c9ea91d35f56660bd0d40e97abe2cb7f4", 526,
                (
                    47340,
                    "105c7b85bbdd60df2fb9710edd422cfab9498976e33634985345945e5cd8209b",
                    "7166d15153453557c604422ee13f418addfccdb9",
                    "654ebc0b89dd2011197371cc5ba666451afb8c40dafe35843d5632981ecbd546",
                ), "PASS",
            ),
            (
                "N768_FLAT", "e747ac35e92c790ab5f821d56366b3551c9fb3cd51b5fc53c0bf0b7f49ff3917", 768,
                (
                    69120,
                    "637a00c322676144eb2bc1efe7af8a6c0734b41aa99344039551997821afbdb6",
                    "1f89d770fe337017199ac17e815f4961e7eb3974",
                    "e843886e4fd1b9cdb625ea4d057d4fd0bb59c8a23f59d5f67e31b0a283f11493",
                ), "PASS",
            ),
            (
                "N769_ONE_DIR", "0a870d581d961ce385e44d922a08dfbb78f9dbd173460446fe540e66b4064af3", 768,
                (
                    69207,
                    "4b73134fe1e815065925271e7ea195934d6e045a8830cba8162d1f51d47a05e4",
                    "65b1b54788bc67dac9c1e1ad2e55929509362115",
                    "a840e8e9ac0e1a708edb67f036c3aff09118347e2fb644b6c44375df0952c341",
                ), "PASS",
            ),
            (
                "N832_64_DIRS", "814e03b397b2562c12a282961e1c56a74b49432d081ceb8456e8a2a63c176e97", 768,
                (
                    74688,
                    "28c1203aff28274f2bc924c8332133357a609bba3b60d4fe780df7ba1cc88ec5",
                    "f2f2758aad83182eb4509b749e81621cc2a93969",
                    "647d1d624a1c2a4ec642c91837583b8dad9b018d1483fb43524a0b596d97ae05",
                ), "PASS",
            ),
            (
                "N769_FLAT", "6082147ac692c6f8b8222f2ad511e1c1dd45b41eaad531eadc233d980d08e75f", 769,
                (
                    69210,
                    "877d053c0f853b9aa6a4a77cdf34e1707cfb5ef82e9168e8949d9547b56c6fc3",
                    "67e1a29e51462841eefd288c55e3a7a89e5a3480",
                    "c06011ab0256f5512a06eff7ad074dd1b5e48f0ffbc8e2b6beda54b23c20b0f7",
                ), "LEAF_SHAPE",
            ),
            (
                "N832_FLAT", "8b76458cd55929990386193fa5acf29eb96337c9954158243e33e87a9fe5000a", 832,
                (
                    74880,
                    "e36ce1557cd4122eb6924d737886447e5877800ad58d14bae40a490a395a1623",
                    "be081116cc0914b9cbe684c385f9723dc5801a0a",
                    "6b3374403aaabf00d824aed8036ccb9f26d5ecb5c800f8316f62aa4fbc8fa8a1",
                ), "LEAF_SHAPE",
            ),
            (
                "N832_LONG_512_PATH", "a10971d5f3c6c3c18e26b1d05f758777720495029f946774005477bd08d12ff3", 768,
                (
                    477408,
                    "bc285b6a0a25a635e57c23a4acda3b1c8726af939d2c507a9835f68b22f84f37",
                    "3df0bf205e3ea2b9ef02e045d1831c5651859ed9",
                    "b57bfcf5cb9e9cb24401fffb469c3d5223f13974ef48835312d8869cf41798b7",
                ), "PASS",
            ),
            (
                "N512_PATH", "6a10ffc1aebabbb9ca9c2a653a72500677d4a7010d812671ad06c1adfac6d28a", 1,
                (
                    2108,
                    "21a809ad680e45c75ac4c2486a05d7c8191922c8a352b7e637039624814b85ac",
                    "34e41f1b8415eadd93321f12540e536eb9402aae",
                    "3b58207925252b432a11da4b4d3c0b33b251f98f906c7d9fe1d721f188d644b6",
                ), "PASS",
            ),
        )
        for case, expected_root, count, pin, result in cases:
            with self.subTest(cap_case=case):
                bodies = _native_cap_bodies(case)
                root, raw = invented_tree(bodies)
                self.assertEqual(root, expected_root)
                self.assertEqual(_native_cap_pin(raw), pin)
                self.assertEqual(len(bodies), count)
                if result == "PASS":
                    actual, actual_shape = route.leaves(raw, root, material)
                    self.assertEqual(actual, {name: ("100644", blob(b"blob", body)) for name, body in bodies.items()})
                    self.assertEqual(actual_shape, shape(bodies))
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + result + "$"):
                        route.leaves(raw, root, material)
        path_cases = (
            (768, (
                11522,
                "437e5055bb7571b05f45827bc12f971337ffb1b366a6700885211473085a78bf",
                "71f7108ae669856fe517221cc774051f81643b61",
                "e5651606732af40fbe75668715fab0e1fc7652548a8ac26eb53c0dbfefe8702d",
            ), "PASS"),
            (769, (
                11537,
                "a1d4eb5e01a1c5b3ef7cb160d3b6bbafa89aaffc2b29fbeb79ce6c701dbf0b46",
                "9700e6e24206cc33867f981f379ddce77ece7fa2",
                "83bf3afef5de25c18050c5fd2a0d03a12753cf332f5a2feb5f8d860c948caafa",
            ), "PATH_ROSTER"),
        )
        for count, pin, result in path_cases:
            with self.subTest(path_count=count):
                names = [f"role{index:04d}.txt" for index in range(count)]
                self.assertEqual(_native_cap_pin(canonical(names)), pin)
                if result == "PASS":
                    self.assertEqual(route.exact_paths(names, material), names)
                else:
                    with self.assertRaisesRegex(route.RouteHold, "^" + result + "$"):
                        route.exact_paths(names, material)

    def test_native_shape_and_policy_refusals(self):
        self.assert_hold(fixture({"new-invented.txt": b"new"}))
        self.assert_hold(fixture({"new-invented.txt": b"new"}, transition=True, omit_policy_change=True))
        self.assert_hold(fixture({"new-invented.txt": b"new"}, transition=True,
                                 mutate_policy=lambda v: v.update(current_shape_sha256="b"*64)))
        self.assert_hold(fixture({route.SELECTED[0]: None}, transition=True))
        self.assert_hold(fixture({route.GATE_INPUTS[0]: None}, transition=True))
        self.assert_hold(fixture({route.SELECTED[0]: b"edit"},
                                 mutate_policy=lambda v: v.update(extra=True)))
        self.assert_hold(fixture({route.SELECTED[0]: b"edit"},
                                 mutate_policy=lambda v: v.update(doc_only=list(route.GATE_INPUTS))))
        changed = fixture({route.SELECTED[0]: b"edit"})
        changed["material_raw"] += b"x"
        self.assert_hold(changed)
        changed = fixture({route.SELECTED[0]: b"edit"})
        changed["conventional"] = changed["conventional"][:-1]
        self.assert_hold(changed)


# Actual-actor pure injection KATs. These bodies and native objects are
# invented independently; no checkout source content, Git process or token.
ACTOR_FROZEN = json.loads(r'''[{"name":"docs-only","edit":"README.md","transition":false,"decision":"NOT_SELECTED","head":"0c7ae6f325223d23bede7f3e73293db622de3672be10e7c8155c80e2d590cf58","before":"8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","tree":"4b846a632e847b45bf53529817a36c1f1d9e4e134712e50a3b1bdc494532c760","beforeTree":"4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d","rows":367,"priorRows":367,"shape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","priorShape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","delta":["README.md"],"route":[1958,"8ebec1bf7134d70fbdedc25208942f415cac250bfd4118b8b7f2ec5ac41928e4","a65bbef34e9f53c5d39d970272d93c40df4eeab6b17f4bb6ef8af691a1d6955f"],"event":[541,"576b5a24136b7448001f117bacbdb729104a1c1d8214a3381591cd51042ff2c7","44700a184df0470a3ca115debdec29194f1159ca98fc2f133598398ba505310c"],"outputs":[[65,"d67ba8223c63b48a8be91a33eb7e07b8a2b0743479d416acde5b1fe0e385f4a0","6ffa52388da8b1d130720de4ca8575273edd341c242718d50262a202a9894361"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"05ef476fda0ace87d81209aeeaad870bb53baa0df07335de93f888c4a8ecd3a4","df4bf94c18d59ae0a54a95dbfc6a6e93adfa95b713343100db25d021ad9da141"],[188,"b8f28dfbd2991ecfe66b4b150ea6bcafc457b430ee87faf12cf3288be7595085","743b20305a999c85dc787448499329008bc9d57c490798a6f51408c6c54d7c90"],[38638,"18149eed65849028111a88368a4faad27bbfe7f8d7e3c32ef028043cf7149cf9","5e82d855d47e3c876d8a18e7238b87a2b58a1acc17d643adaa0600637393683d"],[38638,"a8d658ae238955295009edd547109ce26217ff8d582327aa48c17e52812333de","aa91f5f4a8f96200dd6bf516dc5778724aad73ef77f7ddb95aa28095fb855f21"],[10,"786036777b90bca85beb523cadc94d9b2197bf45208344304080b45cb7365df2","4ea56e8e67b5eb173e71476e94651648927682a1ef329616b5607bcacbffe578"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","0c7ae6f325223d23bede7f3e73293db622de3672be10e7c8155c80e2d590cf58"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","4b846a632e847b45bf53529817a36c1f1d9e4e134712e50a3b1bdc494532c760"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","0c7ae6f325223d23bede7f3e73293db622de3672be10e7c8155c80e2d590cf58"]]},{"name":"selected","edit":"research/adaptive_page/adaptive_page.hpp","transition":false,"decision":"PILOT","head":"99bc52b2a6404283ac2b540a40f5847a41f750c019ca723e5886d8a770eff1cc","before":"8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","tree":"f70eb5e3c750f9873e440285788b18ccacdb02f0d47dcf38a1c397ceea2b4ea6","beforeTree":"4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d","rows":367,"priorRows":367,"shape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","priorShape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","delta":["research/adaptive_page/adaptive_page.hpp"],"route":[1958,"8ebec1bf7134d70fbdedc25208942f415cac250bfd4118b8b7f2ec5ac41928e4","a65bbef34e9f53c5d39d970272d93c40df4eeab6b17f4bb6ef8af691a1d6955f"],"event":[541,"96aeaaf54861da7aa7c3f2097a876a5aec2bb555783843dd538a1fe52e0b242c","5aa3d2b825a7115f4d39cb973e6d53331d12692df81e7a12072cf4083695c284"],"outputs":[[65,"db1682a36bfce1d158b630db3cca4da37654355760f221629e6c515a2f524adb","39026181ebec2f6b79c5276c3b4cdd1010c141ad9df5ee4d9ca9e09378524f07"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[263,"4ea65163e56c16aa1aa4783791477fcddb4645d0d45bd2b4b9d35596ae6b36a6","d14b624055688ed415258f2c88f9d3458bb3eb0036dc62f474b51f7164e66da7"],[188,"b8f28dfbd2991ecfe66b4b150ea6bcafc457b430ee87faf12cf3288be7595085","743b20305a999c85dc787448499329008bc9d57c490798a6f51408c6c54d7c90"],[38638,"e98e82c95a59760487e56e817c2a38ed0d156556a58e79192455722684ed44a5","91e230c3bfa963e03067abbd42812cc48cb7788c5a306bb415a5b2da5296f4ba"],[38638,"a8d658ae238955295009edd547109ce26217ff8d582327aa48c17e52812333de","aa91f5f4a8f96200dd6bf516dc5778724aad73ef77f7ddb95aa28095fb855f21"],[41,"80357d39cd3f721b77d088324fce1ea8525da2a5d639790a52386da0de23e24a","698ebad2c1d8904c88f1a6cca30e62723cfc9536650c865dcf57b8f146b057c2"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","99bc52b2a6404283ac2b540a40f5847a41f750c019ca723e5886d8a770eff1cc"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","f70eb5e3c750f9873e440285788b18ccacdb02f0d47dcf38a1c397ceea2b4ea6"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","99bc52b2a6404283ac2b540a40f5847a41f750c019ca723e5886d8a770eff1cc"]]},{"name":"outside","edit":"research/invented/t000.cpp","transition":false,"decision":"PILOT","head":"dbec588855d24a381858681b7cf709fc68d2c0fe61927dddb92bc52355495466","before":"8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","tree":"40ebd7f5e8cd4c4ccf79995c6a9d5ecf7f9500339a1496fb7286e7cfec55bc24","beforeTree":"4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d","rows":367,"priorRows":367,"shape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","priorShape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","delta":["research/invented/t000.cpp"],"route":[1958,"8ebec1bf7134d70fbdedc25208942f415cac250bfd4118b8b7f2ec5ac41928e4","a65bbef34e9f53c5d39d970272d93c40df4eeab6b17f4bb6ef8af691a1d6955f"],"event":[541,"3afee42a547d3ed9548539f1569b36a0f8606ff769c4e93349666c85c795951b","2618e394ed45fb77a29d0bb0391e9187703b332da2fa74285f3e04f6f228ccbf"],"outputs":[[65,"61e3210549222ea9e3f2332c80ac2d1d6881806a5922f253d30e343ae855afb5","bdcf3eb0941c798c2c19af2858b83f1a67fa361bdfb1a316b9e7a6ef811817e6"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[262,"25c6543bc5f75cd3fb34e257fe38215936ec721e61c7a414be34e5e3f3e411bb","eabb14d8a4db2f8be5181d420d171d49dad93576e22d70cd1e401219234349a4"],[188,"b8f28dfbd2991ecfe66b4b150ea6bcafc457b430ee87faf12cf3288be7595085","743b20305a999c85dc787448499329008bc9d57c490798a6f51408c6c54d7c90"],[38638,"f58f3b6c2c7609077327952a128422143d20898d13791d6e5d439a696de64c9a","d1daee4c8a6dea78a4e7a6fec52c27c41f27611cbbb57293c0c593b3bd1c2d6b"],[38638,"a8d658ae238955295009edd547109ce26217ff8d582327aa48c17e52812333de","aa91f5f4a8f96200dd6bf516dc5778724aad73ef77f7ddb95aa28095fb855f21"],[27,"e21ce3a4607a9288006de2a690a22b3b8e2a65c643f81cca7e94a12d495469f2","b5fb9d088314d23ea935258ca2f70e19a432b2e6c79448de1569e75c3c279513"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","dbec588855d24a381858681b7cf709fc68d2c0fe61927dddb92bc52355495466"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","40ebd7f5e8cd4c4ccf79995c6a9d5ecf7f9500339a1496fb7286e7cfec55bc24"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","dbec588855d24a381858681b7cf709fc68d2c0fe61927dddb92bc52355495466"]]},{"name":"shape-add","edit":"fixture-new.txt","transition":true,"decision":"PILOT","head":"559ec576917a7af21a7971761c1751638c02f2808a7b7fbef662c86142077280","before":"8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","tree":"9996e5004c1b3466e728da0808d049c3b392c8be64952b8a1491436982d5d9b7","beforeTree":"4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d","rows":368,"priorRows":367,"shape":"afd8d0f9eb329af9d01864f5e3090a77e0815c71c347d79ffca1606bfaa044d2","priorShape":"a2dfd91c12cc1d6abf8c1b93933c2cf618e9c60690b5254f63152766dbc60f88","delta":["fixture-new.txt","tools/ci/clang_ram_automatic_route_policy.json"],"route":[2175,"f96a4ccb23d0835d1afbe18aace4038eb93187ace24d6e0c87ac595c0741e82a","f798451da3ac6f012a3282fa9afba65d8c639cf1a4c4c438234166cdc742f932"],"event":[541,"a061dfffd4ff8fbea6de898ceade19851cab968a4c850df9917215675b24e7b8","9d9467ff06f3b2a49e4d6aaee17901d57d53b38e78f616b47a677236fc238ff9"],"outputs":[[65,"c3f9ead9c3f3c97905503af7fda31d84d5f472aafdca352600863b32354cc5a9","0ff5b6626b2622d60ee1fdfa50214b5c8e8d11fb1e84203f4fc22d3954e646a7"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"7c15bab3bfe88eb49187ab4418102c1c2c0f08a76d003bfd54a271b369f17b47","e9e652d446ed2c3c08fc19f32f58cc7110bf4189f9698ce9b9c5003a5c9c8365"],[188,"b8f28dfbd2991ecfe66b4b150ea6bcafc457b430ee87faf12cf3288be7595085","743b20305a999c85dc787448499329008bc9d57c490798a6f51408c6c54d7c90"],[38731,"a123a248e67a6e085243de8ee2fa930a4a7023a2c685b4a8b9781b99c8683a9c","8240af22e769c8441aeeabe538cd293d0de2f212475a2d40eb13370c4124a6a8"],[38638,"a8d658ae238955295009edd547109ce26217ff8d582327aa48c17e52812333de","aa91f5f4a8f96200dd6bf516dc5778724aad73ef77f7ddb95aa28095fb855f21"],[63,"96e9ed78aeeffef6e03112ebda90b05a552bf3890e6f7e9de7da698d1f128bc4","cd9a8394c365ebe1e10c1db54a86a2eb833c992ec21b6bdce3c1def0ef8d174b"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","559ec576917a7af21a7971761c1751638c02f2808a7b7fbef662c86142077280"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","9996e5004c1b3466e728da0808d049c3b392c8be64952b8a1491436982d5d9b7"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","4f86479e1907e517bf600719cc060a8807c7ed3d5158eb0c92d7882380db026d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8335badd9b5612bc753b8ac86eba6a942a13f4a4eb3b75dfb3029473a8d23a8d","559ec576917a7af21a7971761c1751638c02f2808a7b7fbef662c86142077280"]]}]''')
ACTOR_MATERIAL_FIXED = json.loads(r'''{"schema":"FLITZ_RAM_CLANG_DIRECT_ENROLLMENT_R2","git_object_format":"sha256","basis":["-std=c++20","-Wall","-Wextra","-Wpedantic","-Werror","-O2"],"reference":{"head":"1111111111111111111111111111111111111111111111111111111111111111","tree":"2222222222222222222222222222222222222222222222222222222222222222","existing_cpu_run":1,"existing_cpu_job":2,"existing_cpu_head":"3333333333333333333333333333333333333333333333333333333333333333"},"scope":"Invented source-only complete material policy","direct_roles":[{"source":"research/adaptive_page/adaptive_page_contract.cpp","local_dependencies":["research/adaptive_page/adaptive_page_contract.cpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/gpu_compact_predecessor_contract.cpp","local_dependencies":["research/adaptive_page/gpu_compact_predecessor_contract.cpp","research/adaptive_page/gpu_compact_predecessor.hpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/link_peer.cpp","local_dependencies":["research/adaptive_page/link_peer.cpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp","local_dependencies":["research/adaptive_page/owned_adaptive_anchor_pool_contract.cpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/owned_adaptive_arena_contract.cpp","local_dependencies":["research/adaptive_page/owned_adaptive_arena_contract.cpp","research/adaptive_page/owned_adaptive_arena.hpp","research/adaptive_page/owned_adaptive_buffer.hpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/owned_adaptive_buffer_contract.cpp","local_dependencies":["research/adaptive_page/owned_adaptive_buffer_contract.cpp","research/adaptive_page/owned_adaptive_buffer.hpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]},{"source":"research/adaptive_page/owned_adaptive_page_contract.cpp","local_dependencies":["research/adaptive_page/owned_adaptive_page_contract.cpp","research/adaptive_page/owned_adaptive_page.hpp","research/adaptive_page/adaptive_page.hpp"]}]}''')
ACTOR_FAULTS = json.loads(r'''[["event-forced",0],["event-head-contradiction",0],["context-head-before-equal",0],["material-policy-count-minus-one",0],["route-policy-omits-host-gate",0],["git-sha-non-hex",0],["head-raw-other-valid-native",1],["format-sha1",2],["current-commit-body-appended",3],["current-native-parent-other",3],["previous-commit-body-appended",4],["current-tree-mode-mutated",5],["current-material-policy-valid-unrelated-native",5],["current-route-policy-valid-unrelated-native",5],["current-unenrolled-conventional-leaf",5],["previous-tree-mode-mutated",6],["diff-omitted",7],["diff-extra",7],["natural-nonzero",2],["owner-unknown",3],["argv-other",4],["stderr-nonempty",5],["stdout-sha-mismatch-ordinal-1",1],["stdout-sha-mismatch-ordinal-2",2],["stdout-sha-mismatch-ordinal-3",3],["stdout-sha-mismatch-ordinal-4",4],["stdout-sha-mismatch-ordinal-5",5],["stdout-sha-mismatch-ordinal-6",6],["stdout-sha-mismatch-ordinal-7",7]]''')
ACTOR_CAPS = (128, 32, 1048576, 1048576, 524288, 524288, 16384)
ACTOR_LABELS = ("head", "format", "current-commit", "previous-commit",
                "current-tree", "previous-tree", "changed")
ACTOR_PREFIX = ("/usr/bin/git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.allow=never", "--no-replace-objects", "--no-optional-locks")


def actor_pin(raw):
    return [len(raw), hashlib.sha256(raw).hexdigest(), blob(b"blob", raw)]


def actor_fixture(case, fault=""):
    import copy

    others = ([f"research/invented/t{i:03d}.cpp" for i in range(145)]
              + [f"research/invented/h{i:03d}.hpp" for i in range(170)]
              + [f"research/invented/s{i}.hlsl" for i in range(4)])
    conventional = sorted(set(route.SELECTED).union(others))
    names = sorted(set(conventional).union(route.GATE_INPUTS, route.DOC_ONLY))
    policy = copy.deepcopy(ACTOR_MATERIAL_FIXED)
    policy["conventional"] = [
        {"path": name, "mode": "100644",
         "kind": "CXX_TU" if name.endswith(".cpp") else "CXX_HEADER" if name.endswith(".hpp") else "HLSL",
         "disposition": "SELECTED_DIRECT" if name in route.SELECTED else "UNASSESSED"}
        for name in conventional
    ]
    material_raw = canonical(policy)
    previous = {name: ("fixture:" + name + "\n").encode() for name in names}
    previous[route.MATERIAL] = material_raw
    previous[route.POLICY] = canonical(policy_for(previous))
    current = dict(previous)
    current[case["edit"]] = ("edited:" + case["edit"] + "\n").encode()
    shape_changed = case["transition"]
    if fault == "current-unenrolled-conventional-leaf":
        current["research/invented/extra.cpp"] = b"edited:research/invented/extra.cpp\n"
        shape_changed = True
    if shape_changed:
        current[route.POLICY] = canonical(policy_for(current, previous))
    before_tree, before_rows = invented_tree(previous)
    prior_commit = commit(before_tree, marker="fixture-prior")
    before = blob(b"commit", prior_commit)
    tree, rows = invented_tree(current)
    parent = "4" * 64 if fault == "current-native-parent-other" else before
    current_commit = commit(tree, [parent], "fixture-" + case["name"])
    head = blob(b"commit", current_commit)
    changed = sorted(name for name in set(previous) | set(current) if previous.get(name) != current.get(name))
    event_data = event()
    event_data["after"], event_data["before"] = head, before
    event_data["commits"] = [{"id": head, "distinct": True}]
    event_data["head_commit"] = {"id": head, "distinct": True}
    env = environment()
    env.update(GITHUB_SHA=head, GITHUB_WORKFLOW_SHA=head, EXPECTED_HEAD=head,
               FLITZ_AUTO_EXPECTED_BEFORE=before, GITHUB_RUN_ID="7")
    outputs = [(head + "\n").encode(), b"sha256\n", current_commit, prior_commit, rows, before_rows,
               ("\0".join(changed) + "\0").encode()]
    argv = [ACTOR_PREFIX + args for args in (
        ("rev-parse", "--verify", "HEAD"), ("rev-parse", "--show-object-format=storage"),
        ("cat-file", "commit", head), ("cat-file", "commit", before),
        ("ls-tree", "-r", "-t", "-z", "--full-tree", tree),
        ("ls-tree", "-r", "-t", "-z", "--full-tree", before_tree),
        ("diff-tree", "--no-commit-id", "--name-only", "-z", "-r", "--no-renames", "--no-ext-diff",
         "--no-textconv", before, head),
    )]
    route_raw = current[route.POLICY]
    git_sha = "e" * 64
    if fault == "event-forced":
        event_data["forced"] = True
    elif fault == "event-head-contradiction":
        event_data["after"] = "4" * 64
    elif fault == "context-head-before-equal":
        env["FLITZ_AUTO_EXPECTED_BEFORE"] = head
    elif fault == "material-policy-count-minus-one":
        policy["conventional"].pop()
        material_raw = canonical(policy)
    elif fault == "route-policy-omits-host-gate":
        modified = json.loads(route_raw)
        modified["gate_inputs"].remove("tools/ci/clang_ram_automatic_host.py")
        route_raw = canonical(modified)
    elif fault == "git-sha-non-hex":
        git_sha = "g" * 64
    elif fault == "head-raw-other-valid-native":
        outputs[0] = (before + "\n").encode()
    elif fault == "format-sha1":
        outputs[1] = b"sha1\n"
    elif fault == "current-commit-body-appended":
        outputs[2] += b"x"
    elif fault == "previous-commit-body-appended":
        outputs[3] += b"x"
    elif fault == "current-tree-mode-mutated":
        outputs[4] = outputs[4].replace(b"100644 blob", b"100755 blob", 1)
    elif fault == "current-material-policy-valid-unrelated-native":
        policy["reference"]["existing_cpu_run"] = 3
        material_raw = canonical(policy)
    elif fault == "current-route-policy-valid-unrelated-native":
        modified = json.loads(route_raw)
        modified["transition"] = {"before_shape_sha256": "4" * 64,
                                  "current_shape_sha256": modified["current_shape_sha256"],
                                  "added": ["fixture-other.txt"], "removed": []}
        route_raw = canonical(modified)
    elif fault == "previous-tree-mode-mutated":
        outputs[5] = outputs[5].replace(b"100644 blob", b"100755 blob", 1)
    elif fault == "diff-omitted":
        outputs[6] = b""
    elif fault == "diff-extra":
        outputs[6] += b"private-extra.txt\0"
    elif fault == "second-event-extra":
        event_data["invented_extra"] = 1
    elif fault == "second-git-sha":
        git_sha = "f" * 64
    return {"env": env, "event": canonical(event_data), "route": route_raw, "material": material_raw,
            "git": git_sha, "outputs": outputs, "argv": argv, "head": head, "before": before,
            "tree": tree, "beforeTree": before_tree, "shape": shape(current), "priorShape": shape(previous),
            "delta": changed, "rows": rows.count(b"\0"), "priorRows": before_rows.count(b"\0")}


def actor_row(argv, raw, err=b""):
    return {"schema": "FLITZ_RAM_AUTOMATIC_KNOWN_DIRECT_R0", "argv": list(argv),
            "rc": 0, "reason": "natural", "retired": True,
            "direct_owner": {"pidfdObservation": True, "knownDirectClose": True, "descendants": "UNASSESSED"},
            "stdout": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
            "stderr": {"bytes": len(err), "sha256": hashlib.sha256(err).hexdigest()}}


class AutomaticActorTransportTests(unittest.TestCase):
    def invoke(self, case, calls, fault=""):
        from tools.ci import clang_known_calibration as calibration

        args = actor_fixture(case, fault)

        def fake(label, argv, cap):
            i = len(calls)
            self.assertLess(i, 7)
            self.assertEqual((label, tuple(argv), cap), (ACTOR_LABELS[i], args["argv"][i], ACTOR_CAPS[i]))
            calls.append(label)
            raw = args["outputs"][i]
            err = b"x" if fault == "stderr-nonempty" and i == 4 else b""
            row = actor_row(argv, raw, err)
            if fault == "natural-nonzero" and i == 1:
                row["rc"] = 7
            elif fault == "owner-unknown" and i == 2:
                row["direct_owner"]["knownDirectClose"] = False
            elif fault == "argv-other" and i == 3:
                row["argv"][0] = "/fixture/other"
            elif fault == f"stdout-sha-mismatch-ordinal-{i+1}":
                row["stdout"]["sha256"] = "0" * 64
            return row, raw, err

        return calibration.automatic_route_join(args["env"], args["event"], args["route"],
                                                args["material"], args["git"], route, material, fake)

    def test_exact_route331_four_frozen_native_transports(self):
        for case in ACTOR_FROZEN:
            with self.subTest(case=case["name"]):
                args = actor_fixture(case)
                for key in ("head", "before", "tree", "beforeTree", "shape", "priorShape",
                            "delta", "rows", "priorRows"):
                    self.assertEqual(args[key], case[key])
                self.assertEqual(actor_pin(args["event"]), case["event"])
                self.assertEqual(actor_pin(args["route"]), case["route"])
                self.assertEqual(actor_pin(args["material"]), [35457,"4dbb02861064c86c27b84d4db94ce916389b2f7dcbee12fabbc93b830bf25bea","db898672603df07a2a7b0f892031110958672af79f9c52066b23a64549274650"])
                self.assertEqual([actor_pin(raw) for raw in args["outputs"]], case["outputs"])
                self.assertEqual([list(argv) for argv in args["argv"]], case["argv"])
                calls = []
                result = self.invoke(case, calls)
                self.assertEqual(calls, list(ACTOR_LABELS))
                self.assertEqual(result["result"]["decision"], case["decision"])
                self.assertEqual((result["result"]["conventional"], result["result"]["outside_selected"]),
                                 (331, 319))
                self.assertEqual(len(result["commands"]), 7)

    def test_exact_29_prefix_refusals(self):
        from tools.ci import clang_known_calibration as calibration

        case = ACTOR_FROZEN[1]
        for fault, count in ACTOR_FAULTS:
            with self.subTest(fault=fault):
                calls = []
                with self.assertRaises((calibration.CalibrationHold, route.RouteHold, material.MaterialHold)):
                    self.invoke(case, calls, fault)
                self.assertEqual(calls, list(ACTOR_LABELS[:count]))
        self.assertEqual(sum(row[1] for row in ACTOR_FAULTS), 95)

    def test_exact_repeat_receipt_not_stitched(self):
        case = ACTOR_FROZEN[1]
        for fault, equal in (("", True), ("second-event-extra", False), ("second-git-sha", False)):
            one, two = [], []
            previous = self.invoke(case, one)
            current = self.invoke(case, two, fault)
            self.assertEqual(previous == current, equal)
            self.assertEqual(len(one) + len(two), 14)

    def test_auto_material_and_capture_before_append(self):
        import copy
        from tools.ci import clang_known_calibration as calibration
        from tools.ci import clang_ram_direct_analyzer as actor
        from tools.ci import clang_ram_automatic_scoped_sarif as projector
        from tools.ci import clang_l0_dependency_report as dep
        from tools.ci.test_clang_ram_automatic_scoped_sarif import fixture as project_fixture

        class Phase:
            def __init__(self):
                self.calls = []

            def execute(self, label, argv, env, data, cap, timeout):
                self.calls.append((label, argv, env, data, cap, timeout))
                raw = b"invented material"
                return actor_row(argv, raw), raw, b""

        phase = Phase()
        env = {"PATH": "/usr/bin:/bin"}
        for args, data in ((("check-attr", "-z", "--stdin", "text"), b"name\0"),
                           (("cat-file", "blob", "a" * 64), None)):
            raw = actor.automatic_material_read(phase, env, args, 128 * 1024, data, calibration)
            self.assertEqual(raw, b"invented material")
            self.assertEqual(phase.calls[-1], ("material-git", ACTOR_PREFIX + args, env, data, 128 * 1024, 20))
        unit = project_fixture()["units"][0]
        capture = []
        used = actor.append_automatic_capture(capture, 0, unit, projector, dep)
        self.assertIs(capture[0], unit)
        self.assertEqual(used, projector.charge_unit(0, unit, dep))
        for bad, charged in ((unit, used), (copy.deepcopy(unit), projector.MAX_RETAINED_RAW - 1)):
            before = list(capture)
            if bad is not unit:
                bad["plan"]["ordinal"] = 1
            with self.assertRaises(ValueError):
                actor.append_automatic_capture(capture, charged, bad, projector, dep)
            self.assertEqual(capture, before)
        for key in ("reobserved_occurrences", "reobserved_textminimal", "report_identity"):
            bad = copy.deepcopy(unit)
            bad[key] = None
            before = []
            with self.assertRaises(ValueError):
                actor.append_automatic_capture(before, 0, bad, projector, dep)
            self.assertEqual(before, [])
        complete = []
        total = 0
        for row in project_fixture()["units"]:
            total = actor.append_automatic_capture(complete, total, row, projector, dep)
        with self.assertRaises(ValueError):
            actor.append_automatic_capture(complete, total, unit, projector, dep)
        self.assertEqual(len(complete), 7)

    def test_command_file_and_token_literals(self):
        from tools.ci import clang_known_calibration as calibration

        category = "flitz-clang-auto-v1-" + "a" * 52
        for key, value in (("selection", "continue"), ("selection", "skip"), ("category", category)):
            self.assertEqual(calibration.automatic_output_payload(key, value), (key + "=" + value + "\n").encode())
        for key, value in (("selection", "PILOT"), ("selection", "continue\ncategory=evil"),
                           ("selection", ""), ("other", "continue"), ("category", "flitz-clang-auto-v1-" + "A" * 52),
                           ("category", category[:-1]), ("category", category + "a"),
                           ("category", "flitz-clang-auto-v1-" + "0" * 52),
                           ("category", category + "\n"), ("selection", True)):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_output_payload(key, value)
        env = {"FLITZ_RAM_AUTOMATIC_SCOPE": "RAM_DIRECT7_V1"}
        self.assertEqual(calibration.automatic_token_admission(env, "invented_token"), "invented_token")
        for token in (None, "", "a\n", "é", True, "x" * 4097):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_token_admission(env, token)
        for other in ({"GH_TOKEN": "invented"}, {"GITHUB_TOKEN": "invented"},
                      {"FLITZ_RAM_AUTOMATIC_SCOPE": "other"}):
            with self.assertRaises(calibration.CalibrationHold):
                calibration.automatic_token_admission(dict(env, **other), "invented_token")

    def test_own_disposable_actor_disposition_only(self):
        from tools.ci import clang_known_calibration as calibration

        rows = ((True, False, "RETURN"), (False, False, "NORMAL_HOLD"),
                (False, True, "OWN_DISPOSABLE_HOLD"), (False, True, "OWN_DISPOSABLE_HOLD"),
                (False, False, "NORMAL_HOLD"), (False, True, "OWN_DISPOSABLE_HOLD"),
                (False, True, "OWN_DISPOSABLE_HOLD"))
        for ok, retained, expected in rows:
            self.assertEqual(calibration.automatic_disposition(ok, retained), expected)


# Additional frozen automatic capture pre-read controls. All path metadata,
# descriptor observations and body attempts below are invented mocks.
class AutomaticPreReadTests(unittest.TestCase):
    def test_whole_capture_authority_before_any_body(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        from tools.ci import clang_l0_dependency_report as dep
        from tools.ci import clang_ram_direct_analyzer as actor

        project_root = "/fixture/project"
        llvm_root = "/fixture/llvm"
        source = project_root + "/source.cpp"
        llvm_file = llvm_root + "/include/fixture.hpp"
        system = "/usr/include/flitz-invented-fixture.hpp"
        label = "flitz_clang_unit_0000"
        bodies = {source: b"abc", llvm_file: b"xy", system: b"z"}

        def info(size, inode, *, uid=1000, mode=stat.S_IFREG | 0o444):
            return SimpleNamespace(st_dev=1, st_ino=inode, st_size=size, st_mode=mode,
                                   st_nlink=1, st_uid=uid, st_gid=uid,
                                   st_mtime_ns=1, st_ctime_ns=2)

        cases = (
            ("foreign-after-valid", "source.cpp /fixture/foreign/bad.hpp"),
            ("near-project-prefix-after-valid", "source.cpp /fixture/project-near/bad.hpp"),
            ("project-missing-pin-after-valid", "source.cpp /fixture/project/missing.hpp"),
            ("llvm-missing-pin-after-valid", "source.cpp /fixture/llvm/missing.hpp"),
            ("project-wrong-extent", "source.cpp /fixture/project/size.hpp"),
            ("llvm-wrong-extent", "source.cpp " + llvm_file),
            ("system-near-prefix", "source.cpp /usr/include-near/bad.hpp"),
            ("system-nonroot", "source.cpp " + system),
            ("system-mode-writable", "source.cpp " + system),
            ("system-effective-write", "source.cpp " + system),
            ("system-special", "source.cpp " + system),
            ("missing-source", llvm_file),
            ("unstable-requested-alias", "source.cpp source.cpp"),
            ("aggregate-plus-one", "source.cpp " + " ".join("large" + str(i) + ".hpp" for i in range(8))),
            ("root-overlap", "source.cpp"),
            ("positive-three-exact", "source.cpp ./source.cpp " + llvm_file + " " + system),
        )
        self.assertEqual(len(cases), 16)
        for case, tokens in cases:
            with self.subTest(case=case):
                roots = {"project": project_root, "llvm": llvm_root}
                project = {"source.cpp": actor.identity(b"abc"), "size.hpp": actor.identity(b"x")}
                llvm = {"include/fixture.hpp": actor.identity(b"xy")}
                facts = {
                    source: info(3, 10), llvm_file: info(2, 11),
                    project_root + "/size.hpp": info(2, 12),
                    system: info(1, 13, uid=0),
                }
                if case == "llvm-wrong-extent":
                    facts[llvm_file] = info(3, 11)
                elif case == "system-nonroot":
                    facts[system] = info(1, 13, uid=1000)
                elif case == "system-mode-writable":
                    facts[system] = info(1, 13, uid=0, mode=stat.S_IFREG | 0o666)
                elif case == "system-special":
                    facts[system] = info(1, 13, uid=0, mode=stat.S_IFIFO | 0o444)
                elif case == "aggregate-plus-one":
                    for i in range(8):
                        name = "large" + str(i) + ".hpp"
                        project[name] = {"bytes": 16 * actor.MIB, "sha256": "a" * 64}
                        facts[project_root + "/" + name] = info(16 * actor.MIB, 20 + i)
                elif case == "root-overlap":
                    roots["project"] = "/usr/include/flitz-invented"

                source_resolves = 0
                reads = []

                def resolve(path, *, strict=False):
                    nonlocal source_resolves
                    self.assertIs(strict, True)
                    if str(path) == source:
                        source_resolves += 1
                        if case == "unstable-requested-alias" and source_resolves == 2:
                            return Path(llvm_file)
                    return path

                def lstat(path):
                    self.assertIn(str(path), facts)
                    return facts[str(path)]

                def access(path, mode):
                    self.assertEqual(mode, actor.os.W_OK)
                    return case == "system-effective-write" and str(path) == system

                def read(path, cap, *, single=True, expected_mark=None):
                    # An unexpected body access is observable even if the
                    # candidate would later reject an unqualified dependency.
                    reads.append((str(path), cap, single, expected_mark))
                    self.assertIn(str(path), bodies)
                    return bodies[str(path)], actor.stamp(facts[str(path)])

                raw = (label + ": " + tokens + "\n").encode("ascii")
                unit = {"source": source, "directory": project_root, "ordinal": 0}
                with mock.patch.object(actor.Path, "resolve", autospec=True, side_effect=resolve), \
                     mock.patch.object(actor.Path, "lstat", autospec=True, side_effect=lstat), \
                     mock.patch.object(actor.os, "access", side_effect=access), \
                     mock.patch.object(actor, "read_role", side_effect=read):
                    if case != "positive-three-exact":
                        with self.assertRaises(ValueError):
                            actor.compiler_dependency(raw, label, unit, roots, project, llvm, dep, capture=True)
                        self.assertEqual(reads, [])
                    else:
                        receipt, actual, occurrences = actor.compiler_dependency(
                            raw, label, unit, roots, project, llvm, dep, capture=True)
                        self.assertEqual(reads, [
                            (name, len(bodies[name]), False, actor.stamp(facts[name]))
                            for name in (source, llvm_file, system)])
                        self.assertEqual(actual, bodies)
                        self.assertEqual((receipt["occurrences"], receipt["unique_requested"],
                                          receipt["unique_physical"]), (4, 4, 3))
                        self.assertEqual([o["token"] for o in occurrences],
                                         ["source.cpp", "./source.cpp", llvm_file, system])
                        self.assertEqual([o["resolved"] for o in occurrences],
                                         [source, source, llvm_file, system])
                        self.assertEqual([o["requested"] for o in occurrences],
                                         [source, project_root + "/./source.cpp", llvm_file, system])

    def test_expected_mark_rejects_before_body_or_foreign_open(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        from tools.ci import clang_ram_direct_analyzer as actor

        path = Path("/fixture/project/source.cpp")
        facts = SimpleNamespace(st_dev=1, st_ino=10, st_size=3, st_mode=stat.S_IFREG | 0o444,
                                st_nlink=1, st_uid=1000, st_gid=1000, st_mtime_ns=1, st_ctime_ns=2)
        drift = SimpleNamespace(**{**vars(facts), "st_ino": 11})
        expected = actor.stamp(facts)
        for held_drift in (False, True):
            with self.subTest(held_drift=held_drift):
                stream = mock.MagicMock()
                stream.__enter__.return_value = stream
                stream.__exit__.return_value = False
                stream.fileno.return_value = 17
                with mock.patch.object(actor.Path, "resolve", autospec=True,
                                       side_effect=lambda p, *, strict=False: p), \
                     mock.patch.object(actor.Path, "is_symlink", autospec=True, return_value=False), \
                     mock.patch.object(actor.Path, "lstat", autospec=True,
                                       return_value=facts if held_drift else drift), \
                     mock.patch.object(actor.os, "open", return_value=17) as opener, \
                     mock.patch.object(actor.os, "fdopen", return_value=stream) as wrapper, \
                     mock.patch.object(actor.os, "fstat", return_value=drift) as held:
                    with self.assertRaises(ValueError):
                        actor.read_role(path, 3, single=False, expected_mark=expected)
                    self.assertEqual(opener.call_count, int(held_drift))
                    self.assertEqual(wrapper.call_count, int(held_drift))
                    self.assertEqual(held.call_count, int(held_drift))
                    stream.read.assert_not_called()

    def test_automatic_stock_git_special_modes_no_launch(self):
        import stat
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        from tools.ci import clang_known_calibration as calibration

        workspace = Path("/fixture/workspace")
        temporary = Path("/fixture/temp")
        event = temporary / "event.json"
        git = Path("/usr/bin/git")
        route_body, material_body, event_body = b"invented-route", b"invented-material", b"invented-event"
        environment = {"GITHUB_WORKSPACE": str(workspace), "RUNNER_TEMP": str(temporary),
                       "GITHUB_EVENT_PATH": str(event)}
        modules = {"clang_ram_automatic_route": route, "clang_ram_direct_material": material}

        def facts(mode):
            return SimpleNamespace(st_dev=1, st_ino=10, st_size=3, st_mode=stat.S_IFREG | mode,
                                   st_uid=0, st_gid=0, st_nlink=1, st_mtime_ns=1, st_ctime_ns=2)

        def raw_for(path, cap, single=True):
            raw = {event: event_body, workspace / route.POLICY: route_body,
                   workspace / route.MATERIAL: material_body}[path]
            self.assertLessEqual(len(raw), cap)
            return raw, (1, 2, len(raw), stat.S_IFREG | 0o600, 1000, 1, 1, 2)

        for mode in (0o4755, 0o2755, 0o1755):
            with self.subTest(mode=mode):
                phase = mock.Mock()
                with mock.patch.object(calibration, "root_path", side_effect=lambda name: Path(name)), \
                     mock.patch.object(calibration.Path, "is_dir", autospec=True, return_value=True), \
                     mock.patch.object(calibration.Path, "is_symlink", autospec=True, return_value=False), \
                     mock.patch.object(calibration.Path, "resolve", autospec=True,
                                       side_effect=lambda p, *, strict=False: p), \
                     mock.patch.object(calibration.Path, "lstat", autospec=True, return_value=facts(mode)), \
                     mock.patch.object(calibration.os, "geteuid", return_value=1000), \
                     mock.patch.object(calibration.os, "access", return_value=False), \
                     mock.patch.object(calibration, "pulse_read", side_effect=raw_for), \
                     mock.patch.object(calibration, "AUTO_ROUTE_POLICY",
                                       (len(route_body), hashlib.sha256(route_body).hexdigest())), \
                     mock.patch.object(calibration, "AUTO_MATERIAL_POLICY",
                                       (len(material_body), hashlib.sha256(material_body).hexdigest())), \
                     mock.patch.object(calibration, "pulse_git_pin") as stock, \
                     mock.patch.object(calibration, "automatic_route_join") as join:
                    with self.assertRaises(ValueError):
                        calibration.automatic_route_visit(environment, workspace, temporary, phase, {}, modules)
                    stock.assert_not_called()
                    join.assert_not_called()
                    phase.execute.assert_not_called()
        ordinary = facts(0o755)
        exact = ("a" * 64, calibration.pulse_stamp(ordinary))
        with mock.patch.object(calibration.Path, "lstat", autospec=True, return_value=ordinary), \
             mock.patch.object(calibration, "pulse_git_pin", return_value=exact) as stock:
            self.assertEqual(calibration.automatic_git_preflight(git), exact)
            stock.assert_called_once_with(git)
