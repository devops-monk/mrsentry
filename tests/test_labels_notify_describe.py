"""MR labels, chat notifications and the suggested MR description."""

from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from mrsentry import flows, notify
from mrsentry.config import LabelsConfig, NotifyConfig, Severity
from mrsentry.labels import label_changes
from mrsentry.review.engine import AnchoredFinding
from mrsentry.review.schema import Finding

from .conftest import ScriptedLLM, response, tool_call
from .test_review_flow import SQLI, setup  # noqa: F401  (fixture)

SLACK = "https://hooks.slack.com/services/T000/B000/secretpart"


def plain(s, **review):
    return s.model_copy(update={"review": s.review.model_copy(update={
        "summarizer": False, "guide": False, "describe": "off", "replies": False,
        "agent": s.review.agent.model_copy(update={"enabled": False}), **review})})


def submit(findings=()):
    return response(calls=[tool_call("submit_review", {"summary": "s", "findings": list(findings)})])


def review_of(verdict, findings=()):
    return SimpleNamespace(verdict=verdict, findings=[AnchoredFinding(Finding.model_validate(f), None, 5)
                                                      for f in findings])


# ---------------------------------------------------------------------------------------------- labels
def test_label_changes_swap_verdict_and_security():
    cfg = LabelsConfig()
    add, rm = label_changes(cfg, review=review_of("request_changes", [SQLI]), scan=None, current=["backend"])
    assert add == ["mrsentry-security", "mrsentry::changes-requested"] and rm == []
    add, rm = label_changes(cfg, review=review_of("approve"), scan=None,
                            current=["backend", "mrsentry-security", "mrsentry::changes-requested"])
    assert add == ["mrsentry::looks-good"] and rm == ["mrsentry-security", "mrsentry::changes-requested"]
    scan = SimpleNamespace(vulnerabilities=[object()])
    assert "mrsentry-security" in label_changes(cfg, review=None, scan=scan, current=[])[0]


def test_review_labels_the_mr(setup):  # noqa: F811
    fake, s, holder, repo = setup
    fake.mr["labels"] = ["team-a"]
    holder["script"] = ScriptedLLM([submit([SQLI])])
    res = flows.review_flow(plain(s), repo_path=str(repo.root))
    assert fake.mr["labels"] == ["mrsentry-security", "mrsentry::changes-requested", "team-a"]
    assert any(m.startswith("labels: added") for m in res.messages)


# ---------------------------------------------------------------------------------------------- notifications
def test_payload_shapes():
    a = notify.Alert("t", ["one", "two"], "https://gl/mr/1")
    assert notify.kind_of(SLACK) == "slack" and "<https://gl/mr/1|" in notify.payload("slack", a)["text"]
    teams = notify.payload("teams", a)
    assert notify.kind_of("https://x.webhook.office.com/webhookb2/abc") == "teams"
    card = teams["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and card["actions"][0]["url"] == "https://gl/mr/1"
    assert notify.payload("generic", a)["lines"] == ["one", "two"]


def test_failed_webhook_never_leaks_url(monkeypatch):
    monkeypatch.setenv("MRSENTRY_NOTIFY_WEBHOOK", SLACK)
    bad = httpx.MockTransport(lambda r: httpx.Response(403))
    note = notify.notify(NotifyConfig(), notify.Alert("t", ["x"]), transport=bad)
    assert "403" in note and "secretpart" not in note

    def boom(r):
        raise httpx.ConnectError(f"cannot connect to {r.url}")

    note = notify.notify(NotifyConfig(), notify.Alert("t", ["x"]), transport=httpx.MockTransport(boom))
    assert "ConnectError" in note and "secretpart" not in note


def test_mr_alert_only_new_items():
    cfg = NotifyConfig(min_severity=Severity.critical)
    rv = review_of("request_changes", [SQLI, {**SQLI, "severity": "medium", "evidence": "x", "title": "minor"}])
    mr = {"iid": 5, "title": "Add lookup", "web_url": "https://gl/mr/5"}
    alert, keys = notify.mr_alert(cfg, mr=mr, project="grp/app", review=rv, scan=None, already=set())
    assert alert and len(alert.lines) == 1 and "SQL injection" in alert.lines[0] and "!5" in alert.title
    assert notify.mr_alert(cfg, mr=mr, project="grp/app", review=rv, scan=None, already=keys)[0] is None


def test_review_notifies_once(setup, monkeypatch):  # noqa: F811
    fake, s, holder, repo = setup
    monkeypatch.setenv("MRSENTRY_NOTIFY_WEBHOOK", SLACK)
    sent = []
    monkeypatch.setattr(notify, "send", lambda url, alert, **kw: sent.append(alert))
    holder["script"] = ScriptedLLM([submit([SQLI])])
    flows.review_flow(plain(s), repo_path=str(repo.root))
    holder["script"] = ScriptedLLM([])          # second run: file unchanged, finding carried forward
    res = flows.review_flow(plain(s), repo_path=str(repo.root))
    assert len(sent) == 1 and "SQL injection" in sent[0].lines[0]
    assert len(res.review.findings) == 1


def test_scheduled_alert_lists_cves():
    v = SimpleNamespace(id="CVE-2024-1", severity=Severity.critical, package="jackson-databind", version="2.13.0",
                        fixed_version="2.15.2")
    a = notify.scheduled_alert(NotifyConfig(), project="grp/app", scan=SimpleNamespace(vulnerabilities=[v]),
                               delivered="https://gl/mr/9")
    assert a and a.url == "https://gl/mr/9" and "2.13.0 → 2.15.2" in a.lines[0]
    assert notify.scheduled_alert(NotifyConfig(), project="p", scan=SimpleNamespace(vulnerabilities=[]),
                                  delivered="") is None


# ---------------------------------------------------------------------------------------------- description
DESC = "## What\nAdds a user lookup.\n\n## Why\nNot stated\n\n## How to test\nCall get_user."


def guide_with_description():
    return response(calls=[tool_call("submit_guide", {"key_changes": [], "review_focus": [],
                                                      "mr_description": DESC})])


@pytest.mark.parametrize("mode", ["suggest", "fill"])
def test_empty_description_suggested_or_filled(setup, mode):  # noqa: F811
    fake, s, holder, repo = setup
    holder["script"] = ScriptedLLM([submit(), guide_with_description()])
    flows.review_flow(plain(s, describe=mode), repo_path=str(repo.root))
    guide_prompt = holder["script"].calls[1]["messages"][0]["content"]
    assert "description empty" in guide_prompt
    body = fake.overview_notes()[0]["body"]
    if mode == "suggest":
        assert "Suggested one to copy" in body and "## How to test" in body and fake.mr["description"] == ""
    else:
        assert fake.mr["description"].startswith(DESC) and "Drafted by mrsentry" in fake.mr["description"]
        assert "Suggested one" not in body


def test_written_description_is_left_alone(setup):  # noqa: F811
    fake, s, holder, repo = setup
    fake.mr["description"] = "Adds user lookup by id for the admin page; see the design doc."
    holder["script"] = ScriptedLLM([submit()])
    flows.review_flow(plain(s, describe="fill"), repo_path=str(repo.root))
    assert fake.mr["description"].startswith("Adds user lookup") and len(holder["script"].calls) == 1
    assert json.dumps(fake.overview_notes()[0]["body"]).count("Suggested") == 0
