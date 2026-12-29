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
ACTOR_FROZEN = json.loads(r'''[{"name":"docs-only","edit":"README.md","transition":false,"decision":"NOT_SELECTED","head":"57d518d2f8200513b01f82973c1d0ee412ce59ffdda3fd1e1946f72d727efd5b","before":"9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","tree":"05863344097a322f3c2fc1ec8f7572e64b045779b71d4b597816aa10ab55e16b","beforeTree":"191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d","rows":359,"priorRows":359,"shape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","priorShape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","delta":["README.md"],"route":[1958,"1debaa0499063dcb872f88b8838b2719a3aaead131b94ef7e3968544084268d9","4d5d06a960cd625de065b163b9aaba8fd6e38008d2d5279605519c6c2abbdc41"],"event":[541,"28b9e18dcce18796c37465eb27a5d508cabaac3d65ca85332680b9ad336bb797","6f7ed98b3fb2d3c5d962a528da9409b2eaf8f83c69b123fed8e7ec1080a7ebad"],"outputs":[[65,"c188f85423c856d4c359b8ab9f5c0549f3bbf431f838be3790371291ba1d8e52","68630d03b998eb80178c15c2f49f027a921ec687b82ddfff95a064e0f0cfb5fe"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"c84c2912338f91d63a587daf7471438fa02fd8252da11aa572bc758ce3638b0c","4cfb78109560e347e6fc5afcb6cf8baa2779948b618a08324f561ec6588b6349"],[188,"d4f22907d43815aba4167d2875470c4f0ec4be40f14efa1c8727b456dab0268a","fa82952559991dc0e190d220e06e5e651c01742a5ca501855099afd0ab2de8a9"],[37806,"6fcb6efeb533ffc14cdd3b2ba4e128ddd4cc2f80000dbd918c41c90eea05a4d0","574d37bfe9939715c676f01e8785e0c42f0e88604b7b47d39408773c9284e733"],[37806,"24499a616c280e9a15de7fa1df9c21d88a37382837b1eef2b80df0cd90dcd03e","cb7dc4ea989647fc0994da5eb3a749cea234f2c08c90e6cc2bd398ea32c2fc55"],[10,"786036777b90bca85beb523cadc94d9b2197bf45208344304080b45cb7365df2","4ea56e8e67b5eb173e71476e94651648927682a1ef329616b5607bcacbffe578"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","57d518d2f8200513b01f82973c1d0ee412ce59ffdda3fd1e1946f72d727efd5b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","05863344097a322f3c2fc1ec8f7572e64b045779b71d4b597816aa10ab55e16b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","57d518d2f8200513b01f82973c1d0ee412ce59ffdda3fd1e1946f72d727efd5b"]]},{"name":"selected","edit":"research/adaptive_page/adaptive_page.hpp","transition":false,"decision":"PILOT","head":"46b15ce9cde2de618c5f7a97a135e2f23869905257fd72cd431e0a3e49bad0e8","before":"9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","tree":"1301e359ed135c4b1f34ee9cddbeea7e69ff2ecd308650f52f574c7405a654b4","beforeTree":"191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d","rows":359,"priorRows":359,"shape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","priorShape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","delta":["research/adaptive_page/adaptive_page.hpp"],"route":[1958,"1debaa0499063dcb872f88b8838b2719a3aaead131b94ef7e3968544084268d9","4d5d06a960cd625de065b163b9aaba8fd6e38008d2d5279605519c6c2abbdc41"],"event":[541,"b99b8ff13af9eabdaf4ac5133b24a3db039edb305d4a5d4c0f4c81c837ab4f94","ed197439ce849f0312de2888d326317bdb1a66b87cd7d09042bd0dac52dedd5c"],"outputs":[[65,"9996404d00e9edf177035b88614e6bee227670a7d551d2b5d2fe84a05ef5df60","eb1e21b30757fca9aea2b47b0005c1f2c954bf18c55e1a49205300b08b6a7221"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[263,"74a457f345346f48dfe2f066d6135d5009840ae82265ee62b29a59c571415a70","efb569494e49ff774185916f585760ec1c82792f2f37722e13bee0cb3d422cdb"],[188,"d4f22907d43815aba4167d2875470c4f0ec4be40f14efa1c8727b456dab0268a","fa82952559991dc0e190d220e06e5e651c01742a5ca501855099afd0ab2de8a9"],[37806,"126ba36e46db8dd2e41ea5614f7c6e8fb0ad0002a771905269ddc4821de50512","655e7d80ea95fc62a7a136d5ea47d86629d8dd6a65c59ba122342e3fb9c8487b"],[37806,"24499a616c280e9a15de7fa1df9c21d88a37382837b1eef2b80df0cd90dcd03e","cb7dc4ea989647fc0994da5eb3a749cea234f2c08c90e6cc2bd398ea32c2fc55"],[41,"80357d39cd3f721b77d088324fce1ea8525da2a5d639790a52386da0de23e24a","698ebad2c1d8904c88f1a6cca30e62723cfc9536650c865dcf57b8f146b057c2"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","46b15ce9cde2de618c5f7a97a135e2f23869905257fd72cd431e0a3e49bad0e8"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","1301e359ed135c4b1f34ee9cddbeea7e69ff2ecd308650f52f574c7405a654b4"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","46b15ce9cde2de618c5f7a97a135e2f23869905257fd72cd431e0a3e49bad0e8"]]},{"name":"outside","edit":"research/invented/t000.cpp","transition":false,"decision":"PILOT","head":"756807012d5de6e9be4076f5d8839618ac06c0767f8577fd511e37a7669636fd","before":"9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","tree":"666a87256a5678d1622d9c957a55b0dc641a5994cee9c1af82af33fb85e3bece","beforeTree":"191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d","rows":359,"priorRows":359,"shape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","priorShape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","delta":["research/invented/t000.cpp"],"route":[1958,"1debaa0499063dcb872f88b8838b2719a3aaead131b94ef7e3968544084268d9","4d5d06a960cd625de065b163b9aaba8fd6e38008d2d5279605519c6c2abbdc41"],"event":[541,"621498745b770c540b2c0c756ef84655aa40bb681938fae851d019595cd803d3","4e07fd3ae257d7c477ecef1204a2889a83f504a752f1e74b3f2d9064e430d729"],"outputs":[[65,"215c8929e50d6f4da9c8d410455da2a137b7f017cde36814d0736292aa756904","4d2ddeed7485509b78fcfc350de29c6418970327693fe210fd5bb79688711b4d"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[262,"1a4dcc11ca488fffef4fe01fd9863730f5f3d442f5ec0d0f1b3a633fc4d36259","5eee64c813de0a2de4b6f4716379877cc8dd2fac697b734e5159055a65533d42"],[188,"d4f22907d43815aba4167d2875470c4f0ec4be40f14efa1c8727b456dab0268a","fa82952559991dc0e190d220e06e5e651c01742a5ca501855099afd0ab2de8a9"],[37806,"bd3249557ba60115aebd8c4acb9df3089cc92b580e7e5fa1dcf035d3ac31c035","2c8c3f58ff630c8a7283b54556913b6d24afb8cbbb0b14970cd229f8263903e1"],[37806,"24499a616c280e9a15de7fa1df9c21d88a37382837b1eef2b80df0cd90dcd03e","cb7dc4ea989647fc0994da5eb3a749cea234f2c08c90e6cc2bd398ea32c2fc55"],[27,"e21ce3a4607a9288006de2a690a22b3b8e2a65c643f81cca7e94a12d495469f2","b5fb9d088314d23ea935258ca2f70e19a432b2e6c79448de1569e75c3c279513"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","756807012d5de6e9be4076f5d8839618ac06c0767f8577fd511e37a7669636fd"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","666a87256a5678d1622d9c957a55b0dc641a5994cee9c1af82af33fb85e3bece"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","756807012d5de6e9be4076f5d8839618ac06c0767f8577fd511e37a7669636fd"]]},{"name":"shape-add","edit":"fixture-new.txt","transition":true,"decision":"PILOT","head":"be27905912017a32b2179633275ee8f4433ab71a51fdbc01f80eb02d4de9298f","before":"9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","tree":"1273911af23d0f4150130b6185051b844bbe4010001d11ff88d05fd21ca92def","beforeTree":"191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d","rows":360,"priorRows":359,"shape":"59ad04b9a5c0a86ad4555952b6735d4dccca13b526ce857bab19adc38a6b6903","priorShape":"5e9a2c810354df08166bd2c0a68af2964c140f1266b60433d1e0b3b9252b8e63","delta":["fixture-new.txt","tools/ci/clang_ram_automatic_route_policy.json"],"route":[2175,"f3eb22f236676f6358d4a53e2c0418ad7fe95e3384d5dfb3282e659806703a2c","be4a1c3f9a2b58435fdccd6f4ad1afec72f59ea0fcd06c6fc801d31459e3cce9"],"event":[541,"1a48a4cb4ab6f9e70be6056e31ef2faf854cdd2e0f6c67027f6a506ac81df515","3a871510ac4a1d54dc0420511b488fbdbeaea3c0d031f57c17723e38f22a633c"],"outputs":[[65,"3f9c0feca63b18c3901a072bb76e6047e84451e62fbf7f07049264ad5a8b8bb6","d0c56db3b790846e5dd3832719cdb7c5c9ff021aac2885df3f3bd11e95a5c615"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"079c3cbc263f920163f0c3c0a0f33ae4b717e7f34eff23b2a0e04130d67ede3a","7c803a2cd06c73ec37d0b6fd0767508089d0f3b04bef90dd03c49d2bf5caba24"],[188,"d4f22907d43815aba4167d2875470c4f0ec4be40f14efa1c8727b456dab0268a","fa82952559991dc0e190d220e06e5e651c01742a5ca501855099afd0ab2de8a9"],[37899,"52144768cff66b76d18c1cb7bea5804758f194c50203cf02cb108b913a4e67c5","cf2097c7244860515591767d65163205a8b9fce990940d9ab9e6d88908b4108f"],[37806,"24499a616c280e9a15de7fa1df9c21d88a37382837b1eef2b80df0cd90dcd03e","cb7dc4ea989647fc0994da5eb3a749cea234f2c08c90e6cc2bd398ea32c2fc55"],[63,"96e9ed78aeeffef6e03112ebda90b05a552bf3890e6f7e9de7da698d1f128bc4","cd9a8394c365ebe1e10c1db54a86a2eb833c992ec21b6bdce3c1def0ef8d174b"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","be27905912017a32b2179633275ee8f4433ab71a51fdbc01f80eb02d4de9298f"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","1273911af23d0f4150130b6185051b844bbe4010001d11ff88d05fd21ca92def"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","191e515d00fb23fe0dabc78e15a3efcd86817aaa300a7a258f35de9d758daa2d"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","9b877acb12d5fb093785574c16d956aa8b110fa2d4daf16c0d7927e67b31c5c7","be27905912017a32b2179633275ee8f4433ab71a51fdbc01f80eb02d4de9298f"]]}]''')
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

    others = ([f"research/invented/t{i:03d}.cpp" for i in range(140)]
              + [f"research/invented/h{i:03d}.hpp" for i in range(167)]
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

    def test_exact_route323_four_frozen_native_transports(self):
        for case in ACTOR_FROZEN:
            with self.subTest(case=case["name"]):
                args = actor_fixture(case)
                for key in ("head", "before", "tree", "beforeTree", "shape", "priorShape",
                            "delta", "rows", "priorRows"):
                    self.assertEqual(args[key], case[key])
                self.assertEqual(actor_pin(args["event"]), case["event"])
                self.assertEqual(actor_pin(args["route"]), case["route"])
                self.assertEqual(actor_pin(args["material"]), [34669,"e80c9b344d8c2a5f20be863736fe59a72fb646c2000ad68b95216850cf6da3a0","25dbb924e449ffee1cdbc468bf817dffc04828ce6bcc6f7bffd408376c9662e1"])
                self.assertEqual([actor_pin(raw) for raw in args["outputs"]], case["outputs"])
                self.assertEqual([list(argv) for argv in args["argv"]], case["argv"])
                calls = []
                result = self.invoke(case, calls)
                self.assertEqual(calls, list(ACTOR_LABELS))
                self.assertEqual(result["result"]["decision"], case["decision"])
                self.assertEqual((result["result"]["conventional"], result["result"]["outside_selected"]),
                                 (323, 311))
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
