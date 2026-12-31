"""Invented classifier tests: no HTTP, token, repository data, or tool execution."""

import json


def synthetic_row(number, name="zizmor", identity="zizmor/excessive-permissions"):
    return {
        "number": number,
        "state": "open",
        "most_recent_instance": {"ref": "refs/heads/main", "location": {"path": "invented/not-output"}},
        "tool": {"name": name},
        "rule": {"id": identity},
        "message": {"text": "invented-body-not-output"},
    }


def pack(rows):
    return json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def authority():
    out = {
        "GITHUB_REPOSITORY": "strmt7/FlitzRAM",
        "GITHUB_REPOSITORY_ID": "1519938174",
        "GITHUB_REPOSITORY_OWNER": "strmt7",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_REF_TYPE": "branch",
        "GITHUB_API_URL": "https://api.github.com",
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_ACTOR": "strmt7",
        "GITHUB_TRIGGERING_ACTOR": "strmt7",
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "Linux",
        "RUNNER_ARCH": "X64",
        "GITHUB_WORKFLOW_REF": "strmt7/FlitzRAM/.github/workflows/flitz-code-alert-rule-counts.yml@refs/heads/main",
        "FLITZ_ALERT_COUNT_PUBLIC": "true",
        "FLITZ_ALERT_COUNT_CREATED": "false",
        "FLITZ_ALERT_COUNT_DELETED": "false",
        "FLITZ_ALERT_COUNT_FORCED": "false",
        "FLITZ_ALERT_COUNT_BEFORE": "1" * 40,
        "FLITZ_ALERT_COUNT_REQUIRED_PARENT": "1" * 40,
        "FLITZ_ALERT_COUNT_AFTER": "2" * 40,
        "GITHUB_SHA": "2" * 40,
        "GITHUB_WORKFLOW_SHA": "2" * 40,
    }
    return out


class Fake:
    def __init__(self, B, passes):
        self.base = B
        self.responses = []
        self.calls = []
        self.clock_calls = 0
        self.expire_after = None
        for pages in passes:
            for i, rows in enumerate(pages):
                pagination = None if i == 0 else ("page", str(i + 1))
                if i + 1 == len(pages):
                    link = None
                else:
                    url = "https://" + B.API_HOST + B.request_path(
                        "strmt7/FlitzRAM", "code", ("page", str(i + 2))
                    )
                    link = '<' + url + '>; rel="next"'
                self.responses.append((pagination, rows if type(rows) is bytes else pack(rows), link))

    def clock(self):
        self.clock_calls += 1
        if self.expire_after is not None and self.clock_calls >= self.expire_after:
            return 500
        return 0

    def fetch(self, repo, lane, pagination, remaining, deadline):
        assert repo == "strmt7/FlitzRAM" and lane == "code" and deadline == 240
        assert type(remaining) is int and 0 < remaining <= self.base.MAX_PASS_BYTES
        assert self.responses
        expect, body, link = self.responses.pop(0)
        assert expect == pagination
        self.calls.append(pagination)
        return body, link


def result(B, M, passes, *, expire_after=None, links=None):
    f = Fake(B, passes)
    f.expire_after = expire_after
    for index, link in (links or {}).items():
        page, raw, _ = f.responses[index]
        f.responses[index] = (page, raw, link)
    out = M.observe(B, f.fetch, f.clock)
    text = M.serialize(B, out)
    assert "invented-body-not-output" not in text and "invented/not-output" not in text
    assert out["coverage"] == out["dependabot"] == "UNASSESSED"
    assert out["alertWrites"] is out["detailsOutput"] is out["credentialOutput"] is False
    assert out["privateIdentifiersOutput"] is False
    return out, f, text


def run(B, M):
    assert len(M.ZIZMOR_RULES) == len(set(M.ZIZMOR_RULES)) == 42
    assert tuple(sorted(M.ZIZMOR_RULES)) == M.ZIZMOR_RULES
    accepted = 0
    refused = 0
    authority_refusals = 0
    for key in authority():
        changed = authority()
        changed[key] = "x"
        try:
            M.job_authority(B, changed)
        except B.Hold as error:
            assert error.args == ("AUTHORITY",)
        else:
            raise AssertionError("authority mutated")
        authority_refusals += 1
    assert M.job_authority(B, authority()) == "strmt7/FlitzRAM"
    changed = authority()
    for key in ("FLITZ_ALERT_COUNT_BEFORE", "FLITZ_ALERT_COUNT_REQUIRED_PARENT"):
        changed[key] = "0" * 40
    for case in (changed, {**authority(), "FLITZ_ALERT_COUNT_BEFORE": "1" * 64},
                 {**authority(), "GITHUB_REPOSITORY_ID": "1494726194"}):
        try:
            M.job_authority(B, case)
        except B.Hold as error:
            assert error.args == ("AUTHORITY",)
        else:
            raise AssertionError("authority width/zero")
        authority_refusals += 1
    same = authority()
    for key in ("FLITZ_ALERT_COUNT_AFTER", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA"):
        same[key] = "1" * 40
    try:
        M.job_authority(B, same)
    except B.Hold as error:
        assert error.args == ("AUTHORITY",)
    else:
        raise AssertionError("authority equal successor")
    authority_refusals += 1

    a = synthetic_row(17001)
    b = synthetic_row(17002)
    c = synthetic_row(17003, "zizmor", "invented-rule-not-output")
    d = synthetic_row(17004, "invented-tool-not-output", "invented-identity-not-output")
    out, f, text = result(B, M, [[[a, b], [c, d]], [[d], [b, a, c]]])
    assert out["state"] == "OBSERVED" and not f.responses and len(f.calls) == 4
    code = out["code"]
    assert code["count"] == 4 and code["classified"] == 2 and code["unclassified"] == 2
    assert code["pages"] == [2, 2] and code["pageRows"] == [[2, 2], [1, 3]]
    assert code["responseBytes"] == [sum(row) for row in code["pageBytes"]]
    assert code["groups"] == [
        {"tool": "OTHER_TOOL", "rule": "UNASSESSED_RULE", "count": 1},
        {"tool": "ZIZMOR", "rule": "UNASSESSED_RULE", "count": 1},
        {"tool": "ZIZMOR", "rule": "zizmor/excessive-permissions", "count": 2},
    ]
    assert all(value not in text for value in ("17001", "17002", "17003", "17004", "invented-rule-not-output",
                                                "invented-tool-not-output", "invented-identity-not-output"))
    accepted += 1
    out, f, _ = result(B, M, [[[]], [[]]])
    assert out["state"] == "OBSERVED" and out["code"]["count"] == 0 and out["code"]["groups"] == []
    assert out["code"]["pageRows"] == [[0], [0]] and out["code"]["pageBytes"] == [[2], [2]] and not f.responses
    accepted += 1
    exact = [synthetic_row(20000 + i, "zizmor", rule) for i, rule in enumerate(M.ZIZMOR_RULES)]
    out, f, _ = result(B, M, [[exact], [list(reversed(exact))]])
    assert out["state"] == "OBSERVED" and out["code"]["count"] == out["code"]["classified"] == 42
    assert len(out["code"]["groups"]) == 42 and not f.responses
    accepted += 1

    # Whole private map stability, not just public buckets or counts.
    for left, right in (
        ([a], [b]),
        ([c], [synthetic_row(17003, "zizmor", "different-invented-rule")]),
        ([d], [synthetic_row(17004, "different-invented-tool", "invented-identity-not-output")]),
        ([a], [synthetic_row(17001, "zizmor", "zizmor/unpinned-uses")]),
        ([c, d], [d]),
    ):
        out, f, _ = result(B, M, [[left], [right]])
        assert out["state"] == "HOLD" and out["reason"] == "UNSTABLE" and "code" not in out
        assert not f.responses
        refused += 1

    malformed = []
    for field in ("tool", "rule"):
        for bad in (None, [], {}, 1, False):
            row = synthetic_row(20)
            row[field] = bad
            malformed.append(row)
    for field, key in (("tool", "name"), ("rule", "id")):
        for bad in ("", "x" * 129, "control\nvalue", "é", None, 7, True, []):
            row = synthetic_row(20)
            row[field] = {key: bad}
            malformed.append(row)
    for row in malformed:
        out, f, text = result(B, M, [[[row]], [[a]]])
        assert out["state"] == "HOLD" and out["reason"] == "CLASSIFICATION_SHAPE" and "code" not in out
        assert len(f.calls) == 1 and len(f.responses) == 1
        assert "invented-body-not-output" not in text
        refused += 1
    for bad, reason in (
        ([{**a, "state": "closed"}], "ALERT_SHAPE"),
        ([{**a, "number": True}], "ALERT_SHAPE"),
        ([{**a, "most_recent_instance": {"ref": "refs/heads/other"}}], "MAIN_REF"),
        ([a, a], "ALERT_DUPLICATE"),
        (b'[{"number":1,"number":2}]', "JSON"),
    ):
        out, f, _ = result(B, M, [[bad], [[a]]])
        assert out["state"] == "HOLD" and out["reason"] == reason and "code" not in out
        assert len(f.calls) == 1
        refused += 1
    out, f, _ = result(B, M, [[[a], [a]], [[a]]])
    assert out["state"] == "HOLD" and out["reason"] == "ALERT_DUPLICATE" and len(f.calls) == 2
    refused += 1
    out, f, _ = result(B, M, [[[a]], [[a]]], expire_after=3)
    assert out["state"] == "HOLD" and out["reason"] == "DEADLINE" and len(f.calls) == 1
    refused += 1

    page2 = "https://" + B.API_HOST + B.request_path(M.REPO, "code", ("page", "2"))
    page3 = "https://" + B.API_HOST + B.request_path(M.REPO, "code", ("page", "3"))
    for passes, links, reason, calls in (
        ([[[a]], [[a]]], {0: '<' + page3 + '>; rel="next"'}, "PAGINATION", 1),
        ([[[a], [b]], [[a]]], {1: '<' + page2 + '>; rel="next"'}, "PAGINATION", 2),
        ([[[]], [[a]]], {0: '<' + page2 + '>; rel="next"'}, "PAGINATION", 1),
        ([[[a]], [[a]]], {0: '<https://other.invalid/private>; rel="next"'}, "LINK", 1),
    ):
        out, f, _ = result(B, M, passes, links=links)
        assert out["state"] == "HOLD" and out["reason"] == reason and len(f.calls) == calls
        assert "code" not in out
        refused += 1
    cap_rows = [[synthetic_row(31000 + i)] for i in range(80)]
    page81 = "https://" + B.API_HOST + B.request_path(M.REPO, "code", ("page", "81"))
    out, f, _ = result(B, M, [cap_rows, [[a]]], links={79: '<' + page81 + '>; rel="next"'})
    assert out["state"] == "HOLD" and out["reason"] == "PAGE_LIMIT" and len(f.calls) == 80
    assert "code" not in out
    refused += 1

    # Exact worst-shaped public receipt: finite literal groups and at most
    # eighty page metadata rows in each pass. No private identifier output.
    private = {}
    for i, rule in enumerate(M.ZIZMOR_RULES):
        private[i + 1] = ("zizmor", rule)
    private[43] = ("zizmor", "invented-rule")
    private[44] = ("invented-tool", "invented-id")
    for number in range(45, 8001):
        private[number] = ("zizmor", M.ZIZMOR_RULES[0])
    groups, known = M.project(B, private)
    assert len(groups) == 44 and known == 7998 and sum(row["count"] for row in groups) == 8000
    maximum = {
        **M.result_base(),
        "state": "OBSERVED",
        "code": {
            "count": 8000,
            "classified": known,
            "unclassified": 2,
            "groups": groups,
            "passes": 2,
            "pages": [80, 80],
            "pageRows": [[100] * 80, [100] * 80],
            "pageBytes": [[838860] * 80, [838860] * 80],
            "responseBytes": [838860 * 80, 838860 * 80],
            "http": 200,
        },
    }
    serialized = M.serialize(B, maximum)
    assert len(serialized.encode("ascii")) + 1 <= M.MAX_RECEIPT_BYTES
    assert "invented-rule" not in serialized and "invented-tool" not in serialized and "invented-id" not in serialized
    accepted += 1
    return {
        "positive": accepted,
        "refused": refused,
        "authorityRefusals": authority_refusals,
        "fixedRules": 42,
        "maximumGroups": len(groups),
        "maximumReceiptBytes": len(serialized.encode("ascii")) + 1,
        "actualHTTP": False,
        "token": False,
        "scanner": False,
        "alertWrites": False,
    }
