"""End-to-end review flow: real git checkout + fake GitLab + scripted LLM."""

from __future__ import annotations

import json
import subprocess

import pytest

from mrsentry import flows
from mrsentry.config import Settings
from mrsentry.gitlab import GitLabClient
from mrsentry.llm import LLM

from .conftest import ScriptedLLM, response, tool_call
from .fake_gitlab import FakeGitLab


def gitlab_changes(root, base, head):
    out = subprocess.run(["git", "diff", base, head], cwd=root, capture_output=True, text=True).stdout
    changes = []
    for chunk in out.split("diff --git ")[1:]:
        header = chunk.splitlines()[0]
        a, b = header.split(" b/")
        diff = chunk[chunk.index("@@"):]
        changes.append({"old_path": a[2:], "new_path": b, "diff": diff, "new_file": False, "deleted_file": False,
                        "renamed_file": False})
    return changes


SQLI = {"file": "app.py", "side": "new", "start_line": 5, "end_line": 5, "severity": "critical",
        "category": "security", "title": "SQL injection via string concatenation",
        "body": "user_id is concatenated into SQL. Use a parameterized query.",
        "evidence": 'q = "SELECT * FROM users WHERE id = " + user_id', "confidence": 0.95, "cwe": "CWE-89",
        "verified_by_tools": True,
        "suggestion": {"code": '    q = "SELECT * FROM users WHERE id = %s"', "ready_for_replacement": False}}
HALLUCINATED = {"file": "app.py", "side": "new", "start_line": 6, "severity": "high", "category": "bug",
                "title": "Fake", "body": "x", "evidence": "this code does not exist anywhere", "confidence": 0.9}
CONTEXT_LINE = {"file": "app.py", "side": "new", "start_line": 4, "severity": "medium", "category": "reliability",
                "title": "No validation of user_id", "body": "Validate user_id type before use.",
                "evidence": "def get_user(db, user_id):", "confidence": 0.8}


@pytest.fixture
def setup(git_repo, monkeypatch, tmp_path):
    refs = {"base_sha": git_repo.base, "start_sha": git_repo.base, "head_sha": git_repo.head}
    fake = FakeGitLab(refs=refs, changes=gitlab_changes(git_repo.root, git_repo.base, git_repo.head))
    monkeypatch.setattr(flows, "gitlab_client",
                        lambda s: GitLabClient("https://gl.test", "tok", transport=fake.transport(), max_retries=0))
    holder = {}

    def make_llm(s, out_dir=None):
        holder["llm"] = LLM(s.llm, completion_fn=holder["script"])
        return holder["llm"]

    monkeypatch.setattr(flows, "make_llm", make_llm)
    s = Settings.model_validate({
        "gitlab": {"url": "https://gl.test", "token": "tok", "project": "1", "mr_iid": 5},
        "llm": {"max_retries": 0},
        "output": {"dir": str(tmp_path / "out"), "formats": ["json", "codequality", "dotenv", "markdown", "sarif"]},
        "review": {"concurrency": 1},
    })
    return fake, s, holder, git_repo


def test_review_posts_inline_and_overview(setup):
    fake, s, holder, repo = setup
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("grep", {"pattern": "get_user"})]),
        response(calls=[tool_call("submit_review", {"summary": "Adds SQL lookup.",
                                                    "findings": [SQLI, HALLUCINATED, CONTEXT_LINE]}, id="c2")]),
        response(calls=[tool_call("submit_critique", {"decisions": [{"index": 0, "keep": True},
                                                                    {"index": 1, "keep": True}],
                                                      "overall_summary": "Introduces SQL injection.",
                                                      "verdict": "request_changes"})]),
    ])
    res = flows.review_flow(s, repo_path=str(repo.root))
    threads = fake.finding_threads()
    assert len(threads) == 2, [t["notes"][0]["body"][:80] for t in threads]
    pos = {t["notes"][0]["position"]["new_line"]: t["notes"][0]["position"] for t in threads}
    assert set(pos) == {4, 5}
    assert "old_line" not in pos[5]                  # added line
    assert pos[4]["old_line"] == 4                   # context line carries both
    assert not fake.rejected_positions
    assert [r.reason for r in []] == []
    assert any("hallucination" in why for _, why in res.review.dropped)
    ov = fake.overview_notes()
    assert len(ov) == 1 and "SQL injection" in ov[0]["body"] and "Changes requested" in ov[0]["body"]
    out = json.loads((res.artifacts[0]).read_text())
    assert out["review"]["counts"]["critical"] == 1
    env = next(p for p in res.artifacts if p.name == "mrsentry.env").read_text()
    assert "MRSENTRY_REVIEW_MAX_SEVERITY=critical" in env
    # tool call reached the sandbox and was answered
    tool_msgs = [m for m in holder["script"].calls[1]["messages"] if m.get("role") == "tool"]
    assert any("app.py" in json.dumps(m["content"]) for m in tool_msgs)
    # default model is Claude: the agent's newest turn carries a prompt-cache breakpoint
    assert tool_msgs[-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}


def test_rerun_is_idempotent_and_resolves_fixed(setup):
    fake, s, holder, repo = setup
    review = response(calls=[tool_call("submit_review", {"summary": "s", "findings": [SQLI]})])
    critic = response(calls=[tool_call("submit_critique", {"decisions": [], "overall_summary": "o",
                                                           "verdict": "request_changes"})])
    holder["script"] = ScriptedLLM([review, critic])
    flows.review_flow(s, repo_path=str(repo.root))
    assert len(fake.finding_threads()) == 1

    # Second run: same diff -> incremental skip, no LLM calls, no duplicates, overview updated in place.
    holder["script"] = ScriptedLLM([])
    res = flows.review_flow(s, repo_path=str(repo.root))
    assert len(fake.finding_threads()) == 1 and len(fake.overview_notes()) == 1
    # ...and the still-open finding is carried forward instead of the overview flipping to "Looks good"
    assert len(res.review.findings) == 1
    body = fake.overview_notes()[0]["body"]
    assert "Looks good" not in body and SQLI["title"] in body and res.review.verdict == "request_changes"

    # Third run, full re-review, model no longer reports it -> thread resolved, still no duplicates.
    s.review.incremental = False
    holder["script"] = ScriptedLLM([response(calls=[tool_call("submit_review", {"summary": "s", "findings": []})])])
    res = flows.review_flow(s, repo_path=str(repo.root))
    t = fake.finding_threads()
    assert len(t) == 1 and t[0]["notes"][0]["resolved"] is True
    assert res.publish.resolved and len(fake.overview_notes()) == 1


def test_direct_discussions_when_drafts_unsupported(setup):
    fake, s, holder, repo = setup
    fake.drafts_supported = False
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("submit_review", {"summary": "s", "findings": [SQLI]})]),
        response(calls=[tool_call("submit_critique", {"decisions": [], "overall_summary": "o", "verdict": "comment"})]),
    ])
    flows.review_flow(s, repo_path=str(repo.root))
    assert len(fake.finding_threads()) == 1


def test_dry_run_writes_nothing(setup):
    fake, s, holder, repo = setup
    s.dry_run = True
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("submit_review", {"summary": "s", "findings": [SQLI]})]),
        response(calls=[tool_call("submit_critique", {"decisions": [], "overall_summary": "o", "verdict": "comment"})]),
    ])
    res = flows.review_flow(s, repo_path=str(repo.root))
    assert not fake.discussions and len(res.review.findings) == 1


def test_fail_on_threshold(setup):
    fake, s, holder, repo = setup
    s.output.fail_on = "high"
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("submit_review", {"summary": "s", "findings": [SQLI]})]),
        response(calls=[tool_call("submit_critique", {"decisions": [], "overall_summary": "o", "verdict": "comment"})]),
    ])
    assert flows.review_flow(s, repo_path=str(repo.root)).exit_code == 1
