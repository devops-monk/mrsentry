"""Reviewer-thread check: open human threads compared with the current code."""

from __future__ import annotations

from mrsentry import flows
from mrsentry.review.threads import open_human_threads

from .conftest import ScriptedLLM, response, tool_call
from .test_review_flow import setup  # noqa: F401  (fixture)

HUMAN = {"id": 7, "username": "alice"}


def human_thread(fake, did, sha, line=5, body="Use a parameterized query here.", resolved=False):
    pos = {"position_type": "text", "new_path": "app.py", "old_path": "app.py", "new_line": line,
           "head_sha": sha, "base_sha": sha, "start_sha": sha}
    note = {"id": int(did[1:]), "body": body, "author": HUMAN, "resolvable": True, "resolved": resolved,
            "position": pos, "type": "DiffNote"}
    fake.discussions.append({"id": did, "notes": [note]})


def verdict(addressed, why):
    return response(calls=[tool_call("submit_verdict", {"addressed": addressed, "explanation": why})])


def test_open_human_threads_filters():
    pos = {"new_path": "a.py", "new_line": 1}
    ds = [
        {"id": "a", "notes": [{"author": {"id": 1}, "resolvable": True, "resolved": False, "position": pos}]},
        {"id": "bot", "notes": [{"author": {"id": 99}, "resolvable": True, "resolved": False, "position": pos}]},
        {"id": "done", "notes": [{"author": {"id": 1}, "resolvable": True, "resolved": True, "position": pos}]},
        {"id": "general", "notes": [{"author": {"id": 1}, "resolvable": True, "resolved": False}]},
        {"id": "sys", "notes": [{"author": {"id": 1}, "system": True, "resolvable": False}]},
    ]
    assert [d["id"] for d in open_human_threads(ds, bot_id=99)] == ["a"]


def test_threads_flow_gates_on_unaddressed(setup):  # noqa: F811
    fake, s, holder, repo = setup
    human_thread(fake, "d1", repo.base)                # commented on the older version, code changed since
    human_thread(fake, "d2", repo.head, line=6)        # commented on the current head: nothing changed since
    holder["script"] = ScriptedLLM([verdict(False, "Still concatenates user_id into SQL.")])
    res = flows.threads_flow(s, repo_path=str(repo.root))
    assert res.exit_code == 1
    by_id = {c.discussion_id: c for c in res.threads}
    assert by_id["d1"].status == "open" and "concatenates" in by_id["d1"].explanation
    assert by_id["d2"].status == "open" and "No commits" in by_id["d2"].explanation
    prompt = holder["script"].calls[0]["messages"][1]["content"]
    assert "Changes to this file since the comment" in prompt and "@alice" in prompt
    assert not any(m != "GET" for m, _ in fake.requests), "threads check must not write to GitLab"


def test_review_flow_reports_threads_in_overview(setup):  # noqa: F811
    fake, s, holder, repo = setup
    s = s.model_copy(update={"review": s.review.model_copy(update={"enabled": False, "human_threads": "report"})})
    human_thread(fake, "d1", repo.base)
    holder["script"] = ScriptedLLM([verdict(True, "Now uses db.execute on the built query.")])
    res = flows.review_flow(s, repo_path=str(repo.root))
    assert res.exit_code == 0
    body = fake.overview_notes()[0]["body"]
    assert "Reviewer threads" in body and "look addressed" in body
    assert not fake.discussions[0]["notes"][0]["resolved"], "human threads are never resolved by the bot"
