"""Original RAM-only read-only alert rule classification; no alert detail output."""

import json
import os
import time
from collections import Counter

REPO = "strmt7/FlitzRAM"
WORKFLOW_REF = REPO + "/.github/workflows/flitz-code-alert-rule-counts.yml@refs/heads/main"
PREFIX = "FLITZ_CODE_ALERT_RULE_COUNTS "
MAX_CLASS_TEXT = 128
# Factual public audit identifiers from the exact zizmor v1.33.1 documentation.
ZIZMOR_RULES = (
    "zizmor/adhoc-packages",
    "zizmor/anonymous-definition",
    "zizmor/archived-uses",
    "zizmor/artipacked",
    "zizmor/bot-conditions",
    "zizmor/cache-poisoning",
    "zizmor/concurrency-limits",
    "zizmor/dangerous-checkout",
    "zizmor/dangerous-triggers",
    "zizmor/dependabot-cooldown",
    "zizmor/dependabot-execution",
    "zizmor/excessive-permissions",
    "zizmor/forbidden-uses",
    "zizmor/github-app",
    "zizmor/github-env",
    "zizmor/hardcoded-container-credentials",
    "zizmor/impostor-commit",
    "zizmor/insecure-commands",
    "zizmor/insecure-url-scheme",
    "zizmor/known-vulnerable-actions",
    "zizmor/misfeature",
    "zizmor/obfuscation",
    "zizmor/overprovisioned-secrets",
    "zizmor/ref-confusion",
    "zizmor/ref-version-mismatch",
    "zizmor/secrets-inherit",
    "zizmor/secrets-outside-env",
    "zizmor/self-hosted-runner",
    "zizmor/self-repository",
    "zizmor/stale-action-refs",
    "zizmor/superfluous-actions",
    "zizmor/template-injection",
    "zizmor/typosquat-uses",
    "zizmor/undocumented-permissions",
    "zizmor/unpinned-images",
    "zizmor/unpinned-tools",
    "zizmor/unpinned-uses",
    "zizmor/unredacted-secrets",
    "zizmor/unsound-condition",
    "zizmor/unsound-contains",
    "zizmor/unsound-ternary",
    "zizmor/use-trusted-publishing",
)
OTHER_TOOL = "OTHER_TOOL"
OTHER_RULE = "UNASSESSED_RULE"
MAX_GROUPS = len(ZIZMOR_RULES) + 2
MAX_RECEIPT_BYTES = 8192
EXTRA_REASONS = frozenset(("CLASSIFICATION_SHAPE", "CLASSIFICATION_LIMIT"))


def class_text(B, raw):
    B.need(
        type(raw) is str and 0 < len(raw) <= MAX_CLASS_TEXT
        and raw.isascii() and all(32 <= ord(ch) <= 126 for ch in raw),
        "CLASSIFICATION_SHAPE",
    )
    return raw


def parse_page(B, raw):
    # Reuse the exact current parser's complete strict baseline validation.
    # A second bounded decode adds just tool/rule identity. No raw detail,
    # location, code, alert number or arbitrary server string reaches output.
    expected = B.alert_ids("code", raw)
    rows = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=B.unique_pairs,
        parse_int=B.bounded_int,
        parse_float=B.bounded_float,
        parse_constant=B.bad_constant,
    )
    selected = {}
    for row in rows:
        number = row["number"]
        tool = row.get("tool")
        rule = row.get("rule")
        B.need(type(tool) is dict and type(rule) is dict, "CLASSIFICATION_SHAPE")
        name = class_text(B, tool.get("name"))
        identity = class_text(B, rule.get("id"))
        B.need(number not in selected, "ALERT_DUPLICATE")
        selected[number] = (name, identity)
    B.need(set(selected) == expected, "CLASSIFICATION_SHAPE")
    return selected


def pass_once(B, fetch, deadline, clock):
    B.repo_ok(REPO)
    pagination = None
    tokens = set()
    observed = {}
    total_bytes = 0
    page_rows = []
    page_bytes = []
    for _ in range(1, B.MAX_PAGES + 1):
        B.need(clock() < deadline, "DEADLINE")
        B.need(total_bytes < B.MAX_PASS_BYTES, "BYTE_LIMIT")
        raw, link = fetch(REPO, "code", pagination, B.MAX_PASS_BYTES - total_bytes, deadline)
        B.need(type(raw) is bytes, "JSON")
        total_bytes += len(raw)
        B.need(total_bytes <= B.MAX_PASS_BYTES, "BYTE_LIMIT")
        selected = parse_page(B, raw)
        B.need(clock() < deadline, "DEADLINE")
        B.need(not (observed.keys() & selected.keys()), "ALERT_DUPLICATE")
        observed.update(selected)
        B.need(len(observed) <= B.MAX_ALERTS, "ALERT_LIMIT")
        page_rows.append(len(selected))
        page_bytes.append(len(raw))
        next_page = B.next_link(REPO, "code", link)
        if next_page is None:
            B.need(sum(page_rows) == len(observed) and sum(page_bytes) == total_bytes, "CLASSIFICATION_SHAPE")
            return observed, page_rows, page_bytes
        B.need(bool(selected) and next_page not in tokens, "PAGINATION")
        if pagination is not None:
            B.need(next_page[0] == pagination[0], "PAGINATION")
            if next_page[0] == "page":
                B.need(int(next_page[1]) == int(pagination[1]) + 1, "PAGINATION")
        elif next_page[0] == "page":
            B.need(next_page[1] == "2", "PAGINATION")
        tokens.add(next_page)
        pagination = next_page
    raise B.Hold("PAGE_LIMIT")


def project(B, observed):
    B.need(type(observed) is dict and len(observed) <= B.MAX_ALERTS, "CLASSIFICATION_LIMIT")
    groups = Counter()
    known = 0
    for name, identity in observed.values():
        if name == "zizmor":
            if identity in ZIZMOR_RULES:
                groups[("ZIZMOR", identity)] += 1
                known += 1
            else:
                groups[("ZIZMOR", OTHER_RULE)] += 1
        else:
            groups[(OTHER_TOOL, OTHER_RULE)] += 1
    B.need(len(groups) <= MAX_GROUPS and sum(groups.values()) == len(observed), "CLASSIFICATION_LIMIT")
    return [
        {"tool": tool, "rule": rule, "count": count}
        for (tool, rule), count in sorted(groups.items())
    ], known


def result_base():
    return {
        "repo": "RAM",
        "scope": "OPEN_MAIN",
        "snapshot": "NON_ATOMIC_REPEATED_ID_TOOL_RULE_MAP",
        "coverage": "UNASSESSED",
        "dependabot": "UNASSESSED",
        "alertWrites": False,
        "detailsOutput": False,
        "credentialOutput": False,
        "privateIdentifiersOutput": False,
    }


def hold_result(B, reason):
    allowed = B.REASON_CODES | EXTRA_REASONS
    return {
        **result_base(),
        "state": "HOLD",
        "reason": reason if type(reason) is str and reason in allowed else "UNEXPECTED",
    }


def serialize(B, result):
    raw = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    B.need(len(PREFIX) + len(raw) + 1 <= MAX_RECEIPT_BYTES, "CLASSIFICATION_LIMIT")
    return PREFIX + raw


def observe(B, fetch, clock):
    deadline = clock() + B.MAX_SECONDS
    try:
        first, rows1, bytes1 = pass_once(B, fetch, deadline, clock)
        second, rows2, bytes2 = pass_once(B, fetch, deadline, clock)
        # Exact raw tool/rule identities are compared privately, even when
        # their emitted labels would be indistinguishable as OTHER.
        B.need(first == second, "UNSTABLE")
        groups, known = project(B, first)
        result = {
            **result_base(),
            "state": "OBSERVED",
            "code": {
                "count": len(first),
                "classified": known,
                "unclassified": len(first) - known,
                "groups": groups,
                "passes": 2,
                "pages": [len(rows1), len(rows2)],
                "pageRows": [rows1, rows2],
                "pageBytes": [bytes1, bytes2],
                "responseBytes": [sum(bytes1), sum(bytes2)],
                "http": 200,
            },
        }
        serialize(B, result)
        B.need(clock() < deadline, "DEADLINE")
        return result
    except B.Hold as error:
        return hold_result(B, error.args[0] if len(error.args) == 1 else "UNEXPECTED")
    except BaseException:
        return hold_result(B, "UNEXPECTED")


def job_authority(B, environ):
    B.need(
        environ.get("GITHUB_REPOSITORY") == REPO
        and environ.get("GITHUB_REPOSITORY_OWNER") == "strmt7"
        and environ.get("GITHUB_REF") == "refs/heads/main"
        and environ.get("GITHUB_REF_TYPE") == "branch"
        and environ.get("GITHUB_API_URL") == "https://" + B.API_HOST
        and environ.get("GITHUB_SERVER_URL") == "https://github.com"
        and environ.get("GITHUB_RUN_ATTEMPT") == "1"
        and environ.get("GITHUB_EVENT_NAME") == "push"
        and environ.get("GITHUB_ACTOR") == "strmt7"
        and environ.get("GITHUB_TRIGGERING_ACTOR") == "strmt7"
        and environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and environ.get("RUNNER_OS") == "Linux"
        and environ.get("RUNNER_ARCH") == "X64"
        and environ.get("GITHUB_WORKFLOW_REF") == WORKFLOW_REF
        and environ.get("FLITZ_ALERT_COUNT_PUBLIC") == "true"
        and environ.get("FLITZ_ALERT_COUNT_CREATED") == "false"
        and environ.get("FLITZ_ALERT_COUNT_DELETED") == "false"
        and environ.get("FLITZ_ALERT_COUNT_FORCED") == "false",
        "AUTHORITY",
    )
    before = environ.get("FLITZ_ALERT_COUNT_BEFORE")
    required = environ.get("FLITZ_ALERT_COUNT_REQUIRED_PARENT")
    after = environ.get("FLITZ_ALERT_COUNT_AFTER")
    sha = environ.get("GITHUB_SHA")
    workflow_sha = environ.get("GITHUB_WORKFLOW_SHA")
    B.need(
        all(
            type(value) is str and len(value) == 64 and value != "0" * 64
            and all(char in "0123456789abcdef" for char in value)
            for value in (before, required, after, sha, workflow_sha)
        ),
        "AUTHORITY",
    )
    B.need(before == required and after == sha == workflow_sha and before != after, "AUTHORITY")
    return REPO


def main(B):
    # B is only the exact separately pinned maintained count actor, supplied
    # by the future closed source wrapper. No arbitrary import or tool route.
    try:
        job_authority(B, os.environ)
        token = os.environ.pop(B.TOKEN_ENV, None)
        B.need(B.token_ok(token), "TOKEN")
        context = B.ssl.SSLContext(B.ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
        B.need(context.check_hostname is True and context.verify_mode == B.ssl.CERT_REQUIRED, "TRANSPORT")

        def factory(host, timeout):
            B.need(host == B.API_HOST, "PATH")
            return B.http.client.HTTPSConnection(B.API_HOST, port=443, timeout=timeout, context=context)

        def fetch(repo, lane, pagination, remaining, deadline):
            B.need(repo == REPO and lane == "code", "AUTHORITY")
            return B.fetch_page(repo, lane, pagination, remaining, deadline, token, factory, time.monotonic)

        result = observe(B, fetch, time.monotonic)
    except B.Hold as error:
        result = hold_result(B, error.args[0] if len(error.args) == 1 else "UNEXPECTED")
    except BaseException:
        result = hold_result(B, "UNEXPECTED")
    print(serialize(B, result), flush=True)
    return 0 if result["state"] == "OBSERVED" else 78
