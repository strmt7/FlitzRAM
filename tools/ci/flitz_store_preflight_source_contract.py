"""Pure prepublication consistency check for the current Store source-only route.

No checkout access, workflow execution, auto-repin, package/title or release authority.
The caller supplies independently held committed source bytes and current native metadata.
"""

import ast
import hashlib
import json
import re

REPOS = {"strmt7/FlitzZip": 24, "strmt7/FlitzFS": 14, "strmt7/FlitzRAM": 41}
PREFIX = "tools/ci/"
ACTOR = PREFIX + "flitz_store_preflight_hosted.py"
HOST_TEST = PREFIX + "test_flitz_store_preflight_hosted.py"
PREFLIGHT = PREFIX + "flitz_store_preflight.py"
TEST = PREFIX + "test_flitz_store_preflight.py"
STEP = "      - name: Observe fixed source-only preflight privately"
BEGIN = "            RUNNER_TRACKING_ID=\"$RUNNER_TRACKING_ID\" /usr/bin/python3.12 -I -S -B -u - <<'PY'"
END = "          PY"
MAX_WORKFLOW = 500000
MAX_ROLE = 2 * 1024**2
MAX_SOURCE = 8 * 1024**2


class Hold(ValueError):
    """Fixed refusal category, never source contents."""


def need(ok, reason):
    if not ok:
        raise Hold(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hexid(value, width):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(width) + r"}", value) is not None


def source_path(value):
    return (
        type(value) is str
        and 0 < len(value) <= 512
        and all(
            part not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9_+.-]+", part) is not None
            for part in value.split("/")
        )
    )


def parse_body(raw, maximum):
    need(type(raw) is bytes and 0 < len(raw) <= maximum and b"\r" not in raw and b"\0" not in raw, "BODY_SHAPE")
    try:
        return ast.parse(raw.decode("utf-8", "strict"))
    except (SyntaxError, ValueError, UnicodeError, RecursionError, MemoryError):
        raise Hold("SOURCE_AST") from None


def workflow_ast(raw):
    """Recognize only the exact active current-main shell/heredoc shape; never execute it."""
    need(
        type(raw) is bytes and 0 < len(raw) <= MAX_WORKFLOW and b"\r" not in raw and b"\0" not in raw, "WORKFLOW_SHAPE"
    )
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeError:
        raise Hold("WORKFLOW_SHAPE") from None
    job = "  current-main-preflight:"
    need(lines.count(job) == 1, "ACTIVE_JOB")
    start = lines.index(job)
    end = next((i for i in range(start + 1, len(lines)) if re.fullmatch(r"  [A-Za-z0-9_-]+:", lines[i])), len(lines))
    active = lines[start + 1 : end]
    need(active.count(STEP) == 1, "ACTIVE_STEP")
    start = active.index(STEP)
    end = next((i for i in range(start + 1, len(active)) if active[i].startswith("      - ")), len(active))
    step = active[start + 1 : end]
    header = ["        shell: bash", "        run: |"]
    observed_id = "        id: observe_store_source"
    ids = [row for row in step if row.startswith("        id:")]
    need(
        ((step[:2] == header and not ids) or (step[:3] == [observed_id, *header] and ids == [observed_id]))
        and step.count(BEGIN) == step.count(END) == 1,
        "ACTIVE_HEREDOC",
    )
    left, right = step.index(BEGIN), step.index(END)
    need(
        2 < left < right and all(not row or row.startswith("          ") for row in step[left + 1 : right]),
        "ACTIVE_HEREDOC",
    )
    body = ("\n".join(row[10:] for row in step[left + 1 : right]) + "\n").encode("utf-8")
    return parse_body(body, MAX_WORKFLOW)


def assignment(tree, name):
    matches = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)
    ]
    need(len(matches) == 1 and len(matches[0].targets) == 1, "ASSIGNMENT")
    return matches[0].value


def literal(node):
    # literal_eval alone accepts duplicate dictionary keys. Prohibit them first.
    for sub in ast.walk(node):
        if isinstance(sub, ast.Dict):
            keys = [k.value for k in sub.keys if isinstance(k, ast.Constant) and type(k.value) is str]
            need(len(keys) == len(sub.keys) == len(set(keys)), "DUPLICATE_LITERAL_KEY")
    try:
        return ast.literal_eval(node)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        raise Hold("LITERAL") from None


def exact_expression(node, expression):
    return ast.dump(node) == ast.dump(ast.parse(expression, mode="eval").body)


def sorted_tuple(node):
    need(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "tuple"
        and len(node.args) == 1
        and not node.keywords,
        "SHARED_EXPRESSION",
    )
    inner = node.args[0]
    need(
        isinstance(inner, ast.Call)
        and isinstance(inner.func, ast.Name)
        and inner.func.id == "sorted"
        and len(inner.args) == 1
        and not inner.keywords,
        "SHARED_EXPRESSION",
    )
    values = literal(inner.args[0])
    need(type(values) is tuple and all(type(v) is str for v in values), "SHARED_EXPRESSION")
    return tuple(sorted(values))


def check_pin(pin):
    need(
        type(pin) in (tuple, list)
        and len(pin) == 4
        and type(pin[0]) is int
        and 0 < pin[0] <= MAX_ROLE
        and hexid(pin[1], 64)
        and hexid(pin[2], 40)
        and hexid(pin[3], 64),
        "PIN_SHAPE",
    )
    return tuple(pin)


def compare_native(native, path, pin):
    value = native.get(path)
    need(
        type(value) is tuple and len(value) == 3 and type(value[2]) is int and value == ("100644", pin[2], pin[0]),
        "CURRENT_NATIVE_PIN",
    )


def shared_predicate(core, expected):
    matches = [
        node
        for node in ast.walk(core)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "need"
        and len(node.args) == 2
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == "SHARED_TOTAL"
    ]
    need(
        len(matches) == 1
        and not matches[0].keywords
        and exact_expression(matches[0].args[0], f"policy_seen and total == {expected}"),
        "CORE_SHARED_TOTAL",
    )


def exact_compare(tree, expression, reason):
    target = ast.dump(ast.parse(expression, mode="eval").body)
    need(sum(ast.dump(node) == target for node in ast.walk(tree) if isinstance(node, ast.Compare)) == 1, reason)


def test_total(tree, expected):
    matches = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "assertEqual"
        and len(n.args) == 2
        and not n.keywords
        and exact_expression(n.args[0], 'value["sharedBytes"]')
    ]
    need(len(matches) == 1 and exact_expression(matches[0].args[1], str(expected)), "TEST_SHARED_TOTAL")


def unique_json(pairs):
    result = {}
    for key, value in pairs:
        need(type(key) is str and key not in result, "DUPLICATE_SHIPPING_KEY")
        result[key] = value
    return result


def shipping_map(actor):
    node = assignment(actor, "SHIPPING_REVIEWED")
    need(
        isinstance(node, ast.Call)
        and exact_expression(node.func, "json.loads")
        and len(node.args) == 1
        and not node.keywords
        and isinstance(node.args[0], ast.Constant)
        and type(node.args[0].value) is str
        and len(node.args[0].value) <= MAX_ROLE,
        "SHIPPING_EXPRESSION",
    )
    try:
        value = json.loads(node.args[0].value, object_pairs_hook=unique_json)
    except Hold:
        raise
    except (ValueError, RecursionError, MemoryError):
        raise Hold("SHIPPING_JSON") from None
    need(type(value) is dict and set(value) == set(REPOS), "SHIPPING_REPOS")
    for repo, count in REPOS.items():
        roles = value[repo]
        need(type(roles) is dict and len(roles) == count and all(source_path(p) for p in roles), "SHIPPING_ROSTER")
        need(sum(check_pin(pin)[0] for pin in roles.values()) <= MAX_SOURCE, "SHIPPING_EXTENT")
    return value


def check_contract(repository, workflow, source_bodies, native):
    """Current source consistency only; no release or external authority inference."""
    need(
        type(repository) is str and repository in REPOS and type(native) is dict and type(source_bodies) is dict,
        "CONTEXT",
    )
    outer = workflow_ast(workflow)
    pin_value = literal(assignment(outer, "PINS"))
    need(
        type(pin_value) is dict
        and len(pin_value) == 33
        and set(pin_value) == set(source_bodies)
        and all(source_path(p) for p in pin_value),
        "OUTER_PIN_ROSTER",
    )
    pins = {path: check_pin(pin) for path, pin in pin_value.items()}
    need(sum(pin[0] for pin in pins.values()) <= MAX_SOURCE, "OUTER_EXTENT")
    for path, pin in pins.items():
        raw = source_bodies[path]
        need(
            type(raw) is bytes
            and len(raw) == pin[0]
            and digest(raw) == pin[1]
            and digest(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw) == pin[3],
            "OUTER_BODY_PIN",
        )
        compare_native(native, path, pin)
    need({ACTOR, HOST_TEST, PREFLIGHT, TEST} <= set(pins), "CORE_ROLES")
    actor, core, tests = (parse_body(source_bodies[p], MAX_ROLE) for p in (ACTOR, PREFLIGHT, TEST))
    shared = sorted_tuple(assignment(actor, "SHARED"))
    support = literal(assignment(actor, "SUPPORT"))
    commerce = literal(assignment(actor, "COMMERCE_SOURCE_ROLES"))
    need(
        len(shared) == 18
        and len(set(shared)) == 18
        and type(support) is tuple
        and len(support) == 8
        and type(commerce) is tuple
        and len(commerce) == 5
        and all(source_path(n) and "/" not in n for n in shared + support)
        and all(source_path(n) for n in commerce),
        "ACTOR_ROSTER",
    )
    need(
        literal(assignment(actor, "ACTOR")) == ACTOR
        and literal(assignment(actor, "HOST_TEST")) == HOST_TEST
        and exact_expression(
            assignment(actor, "ROLES"),
            'tuple(sorted({*("tools/ci/" + n for n in SHARED + SUPPORT), ACTOR, HOST_TEST, *COMMERCE_SOURCE_ROLES}))',
        ),
        "ACTOR_ROLES_EXPRESSION",
    )
    names = {PREFIX + n for n in shared + support} | {ACTOR, HOST_TEST} | set(commerce)
    need(len(names) == 33 and names == set(pins), "ACTOR_PIN_ROSTER")
    shared_rows = literal(assignment(core, "SHARED_ROLES"))
    need(
        type(shared_rows) is tuple
        and len(shared_rows) == 18
        and all(type(r) is tuple and len(r) == 5 for r in shared_rows)
        and tuple(r[0] for r in shared_rows) == tuple(PREFIX + n for n in shared),
        "CORE_SHARED_ROSTER",
    )
    need(all(check_pin(row[1:]) == pins[row[0]] for row in shared_rows), "CORE_SHARED_PIN")
    total = sum(row[1] for row in shared_rows)
    shared_predicate(core, total)
    exact_compare(actor, f'result["sharedBytes"] == {total}', "ACTOR_SHARED_TOTAL")
    exact_compare(actor, 'result["sharedRoles"] == 18', "ACTOR_SHARED_COUNT")
    test_total(tests, total)
    shipping = shipping_map(actor)
    expected = {repo: (len(roles), sum(pin[0] for pin in roles.values())) for repo, roles in shipping.items()}
    outer_shipping = literal(assignment(outer, "shipping_expected"))
    need(
        type(outer_shipping) is dict
        and all(type(v) is tuple and len(v) == 2 and all(type(n) is int for n in v) for v in outer_shipping.values())
        and outer_shipping == expected,
        "OUTER_SHIPPING_TOTAL",
    )
    exact_compare(
        outer,
        '(result["shippingRoles"], result["shippingBytes"]) == shipping_expected[result["repository"]]',
        "OUTER_SHIPPING_EXPRESSION",
    )
    exact_compare(outer, 'result["shippingRelease"] == "HOLD"', "OUTER_RELEASE_HOLD")
    exact_compare(outer, 'result["shippingTitle"] == "UNASSESSED"', "OUTER_TITLE_UNASSESSED")
    for path, pin in shipping[repository].items():
        compare_native(native, path, check_pin(pin))
    return {
        "state": "SOURCE_CONSISTENCY_ONLY",
        "repository": repository,
        "sourcePins": len(pins),
        "sharedRoles": len(shared_rows),
        "sharedBytes": total,
        "shippingTotals": expected,
        "nativeShippingRows": len(shipping[repository]),
        "release": "HOLD",
        "title": "UNASSESSED",
    }
