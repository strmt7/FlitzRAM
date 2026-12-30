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
ACTOR_FROZEN = json.loads(r'''[{"name":"docs-only","edit":"README.md","transition":false,"decision":"NOT_SELECTED","head":"ca36fb30d41fe924058cbb7d108ed5746f338a712463bc0dcf69b7bf67aaea17","before":"8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","tree":"84525b7ab2083b839703a54e3638aa1fff81fb0519c5b112d9beff33fd4cd786","beforeTree":"059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1","rows":365,"priorRows":365,"shape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","priorShape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","delta":["README.md"],"route":[1958,"3b64622e24e9f48dbf180c37ba0feae2faec65c967aff155d39adc6a26d3934c","c1abb105d2c207ea85bfecc322d4519433fc2ba8055f28c1647022504566e09b"],"event":[541,"83896ab4549eef5aca6f13139682634ae670fff5558f7d581fbbeb6397e71a98","4121d6b19617306f80c9d0e4ad1f7b74bc6c4e884c6e511b4e83b7a53dcb6d76"],"outputs":[[65,"eef046393c49a74e44c318778a4f023fc12889a0dbd97171ff48abeb60b0117f","050d6dc19a83c8864ca2e1d718d75e44496068f6dd8f396164e215ba9bddbcf9"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"9db8e48f76dfc6aefdacbf5699a15f79ee3a5feeea4e17f900d74e192d1adb5b","98e7b492cbcb27e6970051b8db508827d57771a6a4658bcdfd4116fe52328ff7"],[188,"f768a1d1345a094fa41a009e9a6e678db1e5506a8600a011842ba682ed6cdb71","14b3b0f44ddc8abdf29bf71a03d3c155fdce91d3d98ae31b512d7f95f10de6b3"],[38430,"46154c36ef9d43fc4462974e6492ce77533338dc4e306497523ddd25cc4d9cc9","8d6d3e15f4249c812a43f33500d45d60daa9078f0bc9d8fc41d76d7df495da13"],[38430,"b8f3b7afb8afdbea8117e7ffda5d7ac5faea271a54df1900c568531371ad663a","ba27e8cd70747f1ce5631bfa6d5868fd4fd34c5dd3323b1a8d680b51114cc925"],[10,"786036777b90bca85beb523cadc94d9b2197bf45208344304080b45cb7365df2","4ea56e8e67b5eb173e71476e94651648927682a1ef329616b5607bcacbffe578"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","ca36fb30d41fe924058cbb7d108ed5746f338a712463bc0dcf69b7bf67aaea17"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","84525b7ab2083b839703a54e3638aa1fff81fb0519c5b112d9beff33fd4cd786"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","ca36fb30d41fe924058cbb7d108ed5746f338a712463bc0dcf69b7bf67aaea17"]]},{"name":"selected","edit":"research/adaptive_page/adaptive_page.hpp","transition":false,"decision":"PILOT","head":"4175789f23b813429793c0e718aeda8ccb1d009a4db34dbee61b722870f69762","before":"8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","tree":"ea67fd45bc8812bae32cad0b138f618029423d9153d7f25be9cfa2cb2d894d31","beforeTree":"059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1","rows":365,"priorRows":365,"shape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","priorShape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","delta":["research/adaptive_page/adaptive_page.hpp"],"route":[1958,"3b64622e24e9f48dbf180c37ba0feae2faec65c967aff155d39adc6a26d3934c","c1abb105d2c207ea85bfecc322d4519433fc2ba8055f28c1647022504566e09b"],"event":[541,"13300f79324e2ed7e526bf279d789e1ee99f6af5139e57c45bcb461ab893dde1","c6a710e09253c7716f5cc5d7f5e452f58a7ff761a142a728e167fb545d6e41f2"],"outputs":[[65,"71e6b8bd1c65baca842cfacc3a6c29497c6e8f4023aff858ed5ae98211a7e4e5","0e5f5a3be169ca94b32b4347e497629ea361a8bd4d7321f5fc30eba8ac49a048"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[263,"ea83c45fc82430480039808480c61ecf05cc5a8008c357a532a6d6cd0ad8aa12","5fbff4fe83209bf9a4f14c681f3147ea885aeebb350904c6a4413cb16ac4c0d4"],[188,"f768a1d1345a094fa41a009e9a6e678db1e5506a8600a011842ba682ed6cdb71","14b3b0f44ddc8abdf29bf71a03d3c155fdce91d3d98ae31b512d7f95f10de6b3"],[38430,"e61211fd06e0a6cf4b087c4dce420e62160748de2b5f29979bc6be873230dafc","65eb18e490b500161c0e66703f1b4861d2e64c101b3ce3c85ae533bc52c2c9fe"],[38430,"b8f3b7afb8afdbea8117e7ffda5d7ac5faea271a54df1900c568531371ad663a","ba27e8cd70747f1ce5631bfa6d5868fd4fd34c5dd3323b1a8d680b51114cc925"],[41,"80357d39cd3f721b77d088324fce1ea8525da2a5d639790a52386da0de23e24a","698ebad2c1d8904c88f1a6cca30e62723cfc9536650c865dcf57b8f146b057c2"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","4175789f23b813429793c0e718aeda8ccb1d009a4db34dbee61b722870f69762"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","ea67fd45bc8812bae32cad0b138f618029423d9153d7f25be9cfa2cb2d894d31"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","4175789f23b813429793c0e718aeda8ccb1d009a4db34dbee61b722870f69762"]]},{"name":"outside","edit":"research/invented/t000.cpp","transition":false,"decision":"PILOT","head":"ccdf63d9b284c62923ee0ffa654db027fb52959e9a708327deb93d57886bf24a","before":"8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","tree":"8326c9e65512a1e2661c827a7a58319904556feba1613777d6fba82c2d50b72a","beforeTree":"059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1","rows":365,"priorRows":365,"shape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","priorShape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","delta":["research/invented/t000.cpp"],"route":[1958,"3b64622e24e9f48dbf180c37ba0feae2faec65c967aff155d39adc6a26d3934c","c1abb105d2c207ea85bfecc322d4519433fc2ba8055f28c1647022504566e09b"],"event":[541,"5348a6006365ad21c6fa42ff7a34ff9f131ebbf8d908f812156762508147c5ac","83898afe7aa2954f84101023ff7cdfb619f84e8f4ae02b6ad5687984eab36d07"],"outputs":[[65,"7e01d31a43401ee4fda9f26e707b83bfc0e6ecae906673dbaeb80053aafa17c9","2bd0da0ab3f8447a8dafe74f7d485b743e2f3c73a9f6da52f62eed5fbf0ad45d"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[262,"2188bdfab72bb4ad5830118431de508220150d45bd4fb232a1cc3fb9dbb9fc58","7bbaea4928aa6944a619816a2240786ce95df35dff973727876870492ce7d7ee"],[188,"f768a1d1345a094fa41a009e9a6e678db1e5506a8600a011842ba682ed6cdb71","14b3b0f44ddc8abdf29bf71a03d3c155fdce91d3d98ae31b512d7f95f10de6b3"],[38430,"2d4a0732f3b8b2749e95827b602290b017b7be940541c5a0f44bd878eedf1659","df404f100cd2e427a1633946742a1bb78d5447be6c42dbf1dd08033d8066b9cb"],[38430,"b8f3b7afb8afdbea8117e7ffda5d7ac5faea271a54df1900c568531371ad663a","ba27e8cd70747f1ce5631bfa6d5868fd4fd34c5dd3323b1a8d680b51114cc925"],[27,"e21ce3a4607a9288006de2a690a22b3b8e2a65c643f81cca7e94a12d495469f2","b5fb9d088314d23ea935258ca2f70e19a432b2e6c79448de1569e75c3c279513"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","ccdf63d9b284c62923ee0ffa654db027fb52959e9a708327deb93d57886bf24a"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","8326c9e65512a1e2661c827a7a58319904556feba1613777d6fba82c2d50b72a"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","ccdf63d9b284c62923ee0ffa654db027fb52959e9a708327deb93d57886bf24a"]]},{"name":"shape-add","edit":"fixture-new.txt","transition":true,"decision":"PILOT","head":"440e8a2fdb5f4d12a005d53e70374eaa94a9f1b5f2412e7d0417cc3de21b1717","before":"8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","tree":"40fdc58e31cb21b6b794ecf0fd61efab8b8dc8060bf809e00c5a6e2ba92cd459","beforeTree":"059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1","rows":366,"priorRows":365,"shape":"185e25aa321c7a5565f41ce2921c6672a3aa389f52393ad55f44d116ca0df133","priorShape":"aa308af4bc7d98a2a4eec9779acfd8f84aca26ea427ef85093b50ea40a033e0e","delta":["fixture-new.txt","tools/ci/clang_ram_automatic_route_policy.json"],"route":[2175,"ea15d38461c167c11b2b3b04dc421567d28e91243992085804f3b8ef6b87d5f1","7276878591ad41d1de1ba1907636c3cdfa314931ffd835fd553131920b08c5c3"],"event":[541,"3087e78b771c08a4d93c7426cfe5630e2d935cae373a00fc5ec17503e65d1775","6b1e968882e3a21b4fc39f07cab6f76112eb4262905ee56d7bd7ae55021a1bba"],"outputs":[[65,"9a1f3389a3b89a5966026eaf81245005b198a45506757077e819c83e59cbd58c","8d0d9a27db0c8440d2bc6126cf1e8c22a07f10adba787e9d4efe824d9dd1f9bb"],[7,"74b4147957813b62cc8987f2b711ddb31f8cb46dcbf71502033da66053c8780a","7228341094873855aab16bee01cec898a1d98688a59553d58eddd1a18a62c6e5"],[264,"a1899d00d9d764dafb2b786190bacb62fe5f11359e24cd5a9fed63cd86d80602","972eb5ce57bbd4f3ccccd5e466c783d7e61bf8c5cbb630100198abce7ad2c508"],[188,"f768a1d1345a094fa41a009e9a6e678db1e5506a8600a011842ba682ed6cdb71","14b3b0f44ddc8abdf29bf71a03d3c155fdce91d3d98ae31b512d7f95f10de6b3"],[38523,"3fe14cce5f9f95f4fc78960bbf75f6fd0895254a5c202345277f60d761c8e64b","d6fc6cbd1a71911ba9f6be3295be9c21e7f81881467bf1aa439e5df112b3f5bd"],[38430,"b8f3b7afb8afdbea8117e7ffda5d7ac5faea271a54df1900c568531371ad663a","ba27e8cd70747f1ce5631bfa6d5868fd4fd34c5dd3323b1a8d680b51114cc925"],[63,"96e9ed78aeeffef6e03112ebda90b05a552bf3890e6f7e9de7da698d1f128bc4","cd9a8394c365ebe1e10c1db54a86a2eb833c992ec21b6bdce3c1def0ef8d174b"]],"argv":[["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--verify","HEAD"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","rev-parse","--show-object-format=storage"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","440e8a2fdb5f4d12a005d53e70374eaa94a9f1b5f2412e7d0417cc3de21b1717"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","cat-file","commit","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","40fdc58e31cb21b6b794ecf0fd61efab8b8dc8060bf809e00c5a6e2ba92cd459"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","ls-tree","-r","-t","-z","--full-tree","059931f9c4b0c384a6d8ded2b9a42a5ffcfbb4d73f19fc7393318a93d65901a1"],["/usr/bin/git","-c","core.fsmonitor=false","-c","core.hooksPath=/dev/null","-c","protocol.allow=never","--no-replace-objects","--no-optional-locks","diff-tree","--no-commit-id","--name-only","-z","-r","--no-renames","--no-ext-diff","--no-textconv","8ebb0cf45347c1b59f557fa4ecb4fc3e658cbe6b0e023b094a19c022fd40134b","440e8a2fdb5f4d12a005d53e70374eaa94a9f1b5f2412e7d0417cc3de21b1717"]]}]''')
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

    others = ([f"research/invented/t{i:03d}.cpp" for i in range(144)]
              + [f"research/invented/h{i:03d}.hpp" for i in range(169)]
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

    def test_exact_route329_four_frozen_native_transports(self):
        for case in ACTOR_FROZEN:
            with self.subTest(case=case["name"]):
                args = actor_fixture(case)
                for key in ("head", "before", "tree", "beforeTree", "shape", "priorShape",
                            "delta", "rows", "priorRows"):
                    self.assertEqual(args[key], case[key])
                self.assertEqual(actor_pin(args["event"]), case["event"])
                self.assertEqual(actor_pin(args["route"]), case["route"])
                self.assertEqual(actor_pin(args["material"]), [35259,"8a4685c37216575ea4d76bc28945761c0bc347a4dc555ee04109aa6e166d3e29","692ad771d7fca047603f3c80e6a5d053b1f30543d50066f586c3444bea8063fe"])
                self.assertEqual([actor_pin(raw) for raw in args["outputs"]], case["outputs"])
                self.assertEqual([list(argv) for argv in args["argv"]], case["argv"])
                calls = []
                result = self.invoke(case, calls)
                self.assertEqual(calls, list(ACTOR_LABELS))
                self.assertEqual(result["result"]["decision"], case["decision"])
                self.assertEqual((result["result"]["conventional"], result["result"]["outside_selected"]),
                                 (329, 317))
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
