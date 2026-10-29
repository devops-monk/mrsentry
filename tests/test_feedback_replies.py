"""Learning from reactions (feedback) and answering replies in mrsentry threads."""

from __future__ import annotations

from mrsentry import flows
from mrsentry.config import FeedbackConfig
from mrsentry.review.engine import AnchoredFinding
from mrsentry.review.feedback import Feedback, finding_key, note_key, suppress
from mrsentry.review.publisher import render_finding
from mrsentry.review.replies import pending
from mrsentry.review.schema import Finding

from .conftest import ScriptedLLM, response, tool_call
from .test_review_flow import SQLI, setup  # noqa: F401  (fixture)

NIT = {"file": "app.py", "side": "new", "start_line": 4, "severity": "medium", "category": "maintainability",
       "title": "Add a docstring to get_user", "body": "Document it.", "evidence": "def get_user(db, user_id):",
       "confidence": 0.9}
HUMAN = {"id": 7, "username": "alice"}


def anchored(d, origin="llm"):
    return AnchoredFinding(Finding.model_validate(d), None, d["start_line"], "new", origin=origin)


def bot_thread(fake, finding, *, replies=(), resolved=False):
    a = anchored(finding)
    body = render_finding(a)
    pos = {"position_type": "text", "new_path": "app.py", "old_path": "app.py", "new_line": finding["start_line"],
           **fake.refs}
    nid = next(fake._ids)
    notes = [{"id": nid, "body": body, "author": fake.bot, "resolvable": True, "resolved": resolved,
              "position": pos, "type": "DiffNote"}]
    for i, (who, text) in enumerate(replies):
        notes.append({"id": nid + 100 + i, "body": text, "author": who, "resolvable": True, "resolved": resolved})
    fake.discussions.append({"id": f"d{nid}", "notes": notes})
    return nid, a.fingerprint


def plain(s):
    return s.model_copy(update={"review": s.review.model_copy(update={
        "summarizer": False, "guide": False, "agent": s.review.agent.model_copy(update={"enabled": False})})})


def submit(findings=()):
    return response(calls=[tool_call("submit_review", {"summary": "s", "findings": list(findings)})])


# ---------------------------------------------------------------------------------------------- feedback
def test_note_key_reads_rule_id_or_title():
    rule = anchored({**NIT, "guideline_id": "PY-005"})
    assert note_key(render_finding(rule)) == ("rule:PY-005", NIT["title"])
    assert note_key(render_finding(anchored(NIT)))[0] == finding_key("", NIT["title"]) == \
        "title:add a docstring to get user"


def test_votes_threshold_and_change_of_mind():
    cfg = FeedbackConfig(min_votes=2, reject_ratio=0.6)
    fb = Feedback()
    fb.vote("k", "T", "1", accept=False)
    assert fb.suppressed(cfg) == set()
    fb.vote("k", "T", "2", accept=False)
    fb.vote("k", "T", "3", accept=True)
    assert fb.suppressed(cfg) == {"k"} and fb.hints() == ["T"]
    fb.vote("k", "T", "2", accept=True)  # user 2 changed their mind
    assert fb.suppressed(cfg) == set()


def test_suppress_spares_serious_secret_and_posted():
    fb = Feedback()
    for key in (finding_key("", NIT["title"]), finding_key("", SQLI["title"])):
        for u in "abc":
            fb.vote(key, "t", u, accept=False)
    nit, sqli = anchored(NIT), anchored(SQLI)
    secret = anchored({**NIT, "start_line": 5}, origin="secret")
    kept, dropped = suppress([nit, sqli, secret], fb, FeedbackConfig(), posted=set())
    assert dropped == [nit] and kept == [sqli, secret]
    kept, dropped = suppress([nit], fb, FeedbackConfig(), posted={nit.fingerprint})
    assert dropped == []


def test_review_learns_from_thumbs_down(setup):  # noqa: F811
    fake, s, holder, repo = setup
    fake.mrs = [fake.mr]
    nid, _ = bot_thread(fake, NIT, resolved=True)
    fake.awards[nid] = [{"name": "thumbsdown", "user": {"id": u}} for u in (1, 2, 3)] + \
        [{"name": "thumbsdown", "user": {"id": fake.bot["id"]}}]
    # A fresh, differently worded copy of the same kind of comment on a re-review:
    again = {**NIT, "evidence": "def get_user(db, user_id):", "body": "Please document."}
    holder["script"] = ScriptedLLM([submit([again])])
    fake.discussions[0]["notes"][0]["body"] = fake.discussions[0]["notes"][0]["body"].replace(
        "fp=", "fp=0000")  # different fingerprint: an older comment of the same kind
    res = flows.review_flow(plain(s), repo_path=str(repo.root))
    system = holder["script"].calls[0]["messages"][0]["content"]
    assert "Comments this team rejected" in system and NIT["title"] in system
    assert res.review.findings == []
    assert any("usually rejects" in why for _, why in res.review.dropped)


# ---------------------------------------------------------------------------------------------- replies
def test_pending_only_when_a_person_spoke_last(setup):  # noqa: F811
    fake, *_ = setup
    bot_thread(fake, SQLI, replies=[(HUMAN, "Why?")])
    bot_thread(fake, NIT, replies=[(HUMAN, "Why?"), (fake.bot, "Because.")])
    bot_thread(fake, {**NIT, "start_line": 5, "evidence": "x"}, replies=[(HUMAN, "ok")], resolved=True)
    assert len(pending(fake.discussions, fake.bot["id"])) == 1


def test_concede_replies_resolves_and_drops_finding(setup):  # noqa: F811
    fake, s, holder, repo = setup
    _, fp = bot_thread(fake, SQLI, replies=[(HUMAN, "user_id is an int validated by the router, see routes.py")])
    decision = {"outcome": "concede", "reply": "You're right, thanks @alice. Resolving."}
    holder["script"] = ScriptedLLM([response(calls=[tool_call("submit_reply", decision)]), submit([SQLI])])
    res = flows.review_flow(plain(s), repo_path=str(repo.root))
    thread = fake.discussions[0]
    assert "outcome=concede" in thread["notes"][-1]["body"] and thread["notes"][0]["resolved"]
    prompt = holder["script"].calls[0]["messages"][1]["content"]
    assert "validated by the router" in prompt and "Current code" in prompt
    assert all(a.fingerprint != fp for a in res.review.findings)
    assert ("d" + str(thread["notes"][0]["id"]), "concede") in res.replies.answered


def test_stand_replies_but_keeps_thread_open(setup):  # noqa: F811
    fake, s, holder, repo = setup
    bot_thread(fake, SQLI, replies=[(HUMAN, "Is this really a problem?")])
    decision = {"outcome": "stand", "reply": "Yes: user_id comes straight from the request."}
    holder["script"] = ScriptedLLM([response(calls=[tool_call("submit_reply", decision)]), submit([SQLI])])
    res = flows.review_flow(plain(s), repo_path=str(repo.root))
    thread = fake.discussions[0]
    assert "outcome=stand" in thread["notes"][-1]["body"] and not thread["notes"][0]["resolved"]
    assert len(res.review.findings) == 1 and len(fake.finding_threads()) == 1  # not posted twice
