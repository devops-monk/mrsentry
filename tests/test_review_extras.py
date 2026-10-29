"""Secret detection + redaction, pattern rules, linked issues and the reviewer guide."""

from __future__ import annotations

import json

import httpx

from mrsentry import flows
from mrsentry.config import IssuesConfig, ReviewConfig
from mrsentry.diff import from_gitlab_change
from mrsentry.gitlab import GitLabClient
from mrsentry.guidelines import Guideline, check_guidelines, load_guidelines
from mrsentry.issues import JiraClient, jira_keys, linked_issues
from mrsentry.llm import LLM
from mrsentry.report import guide_markdown
from mrsentry.review.engine import ReviewEngine, clean_mermaid
from mrsentry.review.publisher import render_finding
from mrsentry.review.schema import ReviewerGuide
from mrsentry.review.secrets import redact, scan_line

from .conftest import ScriptedLLM, response, tool_call
from .fake_gitlab import FakeGitLab
from .test_review_flow import setup  # noqa: F401  (fixture)

TOKEN = "glpat-Zx81kQm2Lp0Vb7Nc4Rt9"


def change(path, added):
    body = "".join(f"+{ln}\n" for ln in added)
    return from_gitlab_change({"old_path": path, "new_path": path, "new_file": True, "deleted_file": False,
                               "renamed_file": False, "diff": f"@@ -0,0 +1,{len(added)} @@\n{body}"})


def engine(tmp_path, script, **cfg):
    conf = ReviewConfig.model_validate({"concurrency": 1, "agent": {"enabled": False}, "summarizer": False,
                                        "guide": False, **cfg})
    return ReviewEngine(conf, LLM.__new__(LLM) if script is None else _llm(script), tmp_path)


def _llm(script):
    from mrsentry.config import LLMConfig

    return LLM(LLMConfig(max_retries=0), completion_fn=script)


def submit(findings=(), summary="ok"):
    return response(calls=[tool_call("submit_review", {"summary": summary, "findings": list(findings)})])


# ---------------------------------------------------------------------------------------------- secrets
def test_scan_line_kinds_and_placeholders():
    assert scan_line(f'token = "{TOKEN}"') == [("GitLab token", TOKEN)]
    assert scan_line("db = postgres://app:S3cr3tPw@db:5432/x")[0][0] == "credentials in URL"
    assert scan_line('password = "hunter2_Xy9!q"')[0][0] == "hard-coded credential"
    for safe in ['password = "${DB_PASS}"', 'api_key = "changeme123"', "key = AKIAIOSFODNN7EXAMPLE",
                 f'token = "{TOKEN}"  # gitleaks:allow', 'password = os.environ["DB_PASSWORD"]']:
        assert scan_line(safe) == [], safe


def test_redact_hides_values_even_with_pragma():
    out = redact(f'a = "{TOKEN}"  # gitleaks:allow\nb = 1')
    assert TOKEN not in out and "[REDACTED-SECRET-" in out and out.endswith("b = 1")


def test_secret_becomes_masked_finding_and_never_reaches_llm(tmp_path):
    script = ScriptedLLM([submit()])
    fd = change("app/settings.py", ["import os", f'GITLAB = "{TOKEN}"', "DEBUG = False"])
    res = engine(tmp_path, script).run([fd], title="settings")
    [a] = res.findings
    assert a.origin == "secret" and a.line == 2 and a.finding.severity.value == "critical"
    assert TOKEN not in a.finding.evidence and TOKEN not in a.finding.body
    assert TOKEN not in json.dumps(script.calls[0]["messages"])
    assert "secret scan" in render_finding(a) and TOKEN not in render_finding(a)
    assert res.verdict == "request_changes"


def test_secrets_scanned_in_excluded_files_too(tmp_path):
    fd = change("dist/config.min.json", [f'{{"token": "{TOKEN}"}}'])
    res = engine(tmp_path, ScriptedLLM([]), exclude=["dist/**"]).run([fd])
    assert [a.origin for a in res.findings] == ["secret"]


# ---------------------------------------------------------------------------------------------- pattern rules
def test_pattern_rule_finds_without_llm_and_skips_comments(tmp_path):
    (tmp_path / ".mrsentry").mkdir()
    (tmp_path / ".mrsentry" / "guidelines.yml").write_text(
        "- id: ACME-1\n  title: No System.exit in services\n  severity: high\n  category: reliability\n"
        "  files: ['**/*.java']\n  pattern: 'System\\.exit\\('\n  description: Kills the whole JVM.\n"
        "  bad: System.exit(1);\n  good: throw new IllegalStateException();\n")
    fd = change("src/A.java", ["class A {", "  // System.exit(1) is banned", "  void f() { System.exit(1); }", "}"])
    res = engine(tmp_path, ScriptedLLM([submit()]),
                 guidelines=["repo:.mrsentry/guidelines.yml"]).run([fd])
    [a] = res.findings
    assert (a.origin, a.line, a.finding.guideline_id) == ("rule", 3, "ACME-1")
    assert "IllegalStateException" in a.finding.body and "matched rule `ACME-1`" in render_finding(a)


def test_llm_duplicate_of_rule_finding_is_merged(tmp_path):
    (tmp_path / "rules.yml").write_text(
        "- id: R1\n  title: verify off\n  severity: high\n  category: security\n  pattern: 'verify=False'\n"
        "  bad: get(u, verify=False)\n")
    dup = {"file": "a.py", "side": "new", "start_line": 1, "severity": "high", "category": "security",
           "title": "TLS verification disabled", "body": "x", "evidence": "requests.get(u, verify=False)",
           "confidence": 0.9}
    fd = change("a.py", ["requests.get(u, verify=False)"])
    res = engine(tmp_path, ScriptedLLM([submit([dup])]), guidelines=[str(tmp_path / "rules.yml")]).run([fd])
    assert [a.origin for a in res.findings] == ["rule"]


def test_guideline_self_tests():
    bundled = load_guidelines(["bundled:general", "bundled:java", "bundled:python", "bundled:typescript"], None)
    assert any(g.pattern for g in bundled) and check_guidelines(bundled) == []
    bad = [Guideline("X1", "t", pattern="foo", bad="bar()", good="foo()"), Guideline("X2", "t", pattern="(")]
    msgs = [m for _, m in check_guidelines(bad)]
    assert any("does not match its `bad`" in m for m in msgs)
    assert any("matches its `good`" in m for m in msgs)
    assert any("does not compile" in m for m in msgs)


# ---------------------------------------------------------------------------------------------- linked issues
def test_jira_keys_filter():
    cfg = IssuesConfig()
    assert jira_keys(cfg, "PAY-12: fix refunds (UTF-8, CVE-2024-1)", "feature/PAY-12-x", "see CORE-7") == \
        ["PAY-12", "CORE-7"]
    assert jira_keys(IssuesConfig(jira_projects=["CORE"]), "PAY-12 CORE-7") == ["CORE-7"]


def test_linked_issues_from_gitlab_and_jira():
    refs = {"base_sha": "a", "start_sha": "a", "head_sha": "b"}
    fake = FakeGitLab(refs=refs, changes=[])
    fake.issues = {4: {"iid": 4, "title": "Refunds", "description": "Refund within 30 days", "web_url": "u4"},
                   9: {"iid": 9, "title": "Audit log", "description": "Log every refund", "web_url": "u9"}}
    fake.closes = [4]
    gl = GitLabClient("https://gl.test", "tok", transport=fake.transport(), max_retries=0)
    seen = {}

    def jira_handler(req: httpx.Request) -> httpx.Response:
        seen["auth"] = req.headers.get("authorization")
        if req.url.path.endswith("/PAY-1"):
            return httpx.Response(200, json={"fields": {"summary": "Partial refunds", "description": "Allow partial",
                                                        "issuetype": {"name": "Story"},
                                                        "customfield_1": "Given a paid order..."}})
        return httpx.Response(404, json={})

    jira = JiraClient("https://jira.test", "pat", transport=httpx.MockTransport(jira_handler))
    mr = {"iid": 5, "title": "PAY-1 partial refunds", "source_branch": "9-audit", "description": "Closes #4"}
    issues, notes = linked_issues(IssuesConfig(jira_fields=["customfield_1"]), gl, 1, mr, jira=jira)
    assert notes == []
    assert [i.key for i in issues] == ["#4", "#9", "PAY-1"]
    assert issues[2].url == "https://jira.test/browse/PAY-1" and "Given a paid order" in issues[2].body
    assert seen["auth"] == "Bearer pat"


def test_review_prompt_and_overview_get_linked_issue(setup):  # noqa: F811
    fake, s, holder, repo = setup
    fake.issues = {3: {"iid": 3, "title": "Look up users by id", "description": "Must use parameterized SQL",
                       "web_url": "https://gl.test/grp/app/-/issues/3"}}
    fake.closes = [3]
    s = s.model_copy(update={"review": s.review.model_copy(update={"summarizer": False, "guide": False,
                                                                     "agent": s.review.agent.model_copy(
                                                                         update={"enabled": False})})})
    holder["script"] = ScriptedLLM([submit()])
    flows.review_flow(s, repo_path=str(repo.root))
    prompt = holder["script"].calls[0]["messages"][1]["content"]
    assert "Linked issues" in prompt and "Must use parameterized SQL" in prompt
    assert "[#3](https://gl.test/grp/app/-/issues/3)" in fake.overview_notes()[0]["body"]


# ---------------------------------------------------------------------------------------------- reviewer guide
def test_guide_is_generated_and_rendered(tmp_path):
    guide = {"key_changes": [{"title": "New lookup", "files": ["a.py"], "detail": "Adds get_user."}],
             "review_focus": ["a.py query building"],
             "diagram": '```mermaid\nflowchart LR\n A["api"] --> B["db"]\n click A "http://x"\n```'}
    script = ScriptedLLM([submit(), response(calls=[tool_call("submit_guide", guide)])])
    fd = change("a.py", ["def get_user(db, i):", "    return db.find(i)"])
    res = engine(tmp_path, script, guide=True, guide_diagram_min_files=1).run([fd], title="lookup")
    assert res.guide and res.guide.diagram == 'flowchart LR\n A["api"] --> B["db"]'
    md = guide_markdown(res.guide)
    assert "Reviewer guide" in md and "**New lookup**" in md and "```mermaid" in md and "click" not in md


def test_guide_failure_never_breaks_review(tmp_path):
    fd = change("a.py", ["x = 1"])
    res = engine(tmp_path, ScriptedLLM([submit()]), guide=True).run([fd])  # no response left for the guide
    assert res.guide is None and res.summary


def test_clean_mermaid_rejects_non_diagrams():
    assert clean_mermaid("hello world") == ""
    assert clean_mermaid("graph TD\n%%{init: {}}%%\nA-->B") == "graph TD\nA-->B"
    assert guide_markdown(ReviewerGuide()) == ""


def test_guidelines_test_command(tmp_path):
    from typer.testing import CliRunner

    from mrsentry.cli import app

    (tmp_path / ".mrsentry").mkdir()
    (tmp_path / ".mrsentry" / "guidelines.yml").write_text(
        "- id: T1\n  title: t\n  pattern: 'eval\\('\n  bad: x = 1\n")
    out = CliRunner().invoke(app, ["guidelines", "test", "--repo-dir", str(tmp_path)])
    assert out.exit_code == 1 and "T1: pattern does not match its `bad` example" in out.output
