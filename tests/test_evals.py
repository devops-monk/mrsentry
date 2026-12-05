"""The eval harness: case loading, judging, scoring, and the --no-ai gate."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from mrsentry.cli import app
from mrsentry.config import Severity
from mrsentry.errors import ConfigError
from mrsentry.evals import Case, judge, load_cases, summarize

EXAMPLES = Path(__file__).parent.parent / "docs" / "examples" / "evals"


def finding(sev="high", title="Strategy would remove this switch", body="", rule=""):
    return SimpleNamespace(finding=SimpleNamespace(severity=Severity.parse(sev), title=title, body=body,
                                                    guideline_id=rule))


def case(**kw):
    base = {"name": "c", "file_path": "a.java", "code": "x"}
    return Case(**{**base, **kw})


def test_positive_case_needs_severity_keyword_and_rule():
    c = case(min_severity=Severity.high, keywords=["strategy"], rule="R1")
    assert judge(c, [finding("high", rule="R1")])[0]
    assert not judge(c, [finding("medium", rule="R1")])[0]           # too mild
    assert not judge(c, [finding("high", title="Naming", rule="R1")])[0]  # wrong topic
    assert not judge(c, [finding("high", rule="R2")])[0]             # wrong rule
    assert not judge(c, [])[0]


def test_keywords_match_the_body_too_and_ignore_case():
    assert judge(case(keywords=["polymorphism"]), [finding(title="x", body="Use POLYMORPHISM here")])[0]


def test_clean_case_fails_only_on_findings_at_or_above_its_floor():
    c = case(find=False)                                             # default floor: medium
    assert judge(c, [finding("low")])[0]
    ok, why = judge(c, [finding("medium", title="Noisy")])
    assert not ok and "false positive" in why and "Noisy" in why
    assert not judge(case(find=False, min_severity=Severity.low), [finding("low")])[0]


def test_example_cases_load():
    cases = load_cases(EXAMPLES)
    assert len(cases) == 5 and {c.via for c in cases} == {"secret", "rule", "ai"}
    assert [c.name for c in cases if not c.find] == ["placeholder secret is left alone",
                                                     "well-formed small class is not flagged"]


def test_bad_case_files_give_a_clear_error(tmp_path):
    f = tmp_path / "x.yml"
    f.write_text("cases:\n  - name: no code\n    expect: {find: true}\n")
    with pytest.raises(ConfigError, match="needs file_path, code and expect"):
        load_cases(f)
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(ConfigError, match="no eval case files"):
        load_cases(empty)
    with pytest.raises(ConfigError, match="cannot read eval cases"):
        load_cases(tmp_path / "missing.yml")


def test_summary_rates():
    from mrsentry.evals import CaseResult

    rs = [CaseResult(case(), True, ""), CaseResult(case(), False, ""), CaseResult(case(find=False), True, ""),
          CaseResult(case(), True, "skipped", skipped=True)]
    s = summarize(rs)
    assert (s["ran"], s["skipped"], s["passed"], s["failed"]) == (3, 1, 2, 1)
    assert s["recall"] == 0.5 and s["clean"] == 1.0


# ---- end to end through the CLI, no model -----------------------------------------------------------------
def run(*args):
    return CliRunner().invoke(app, ["eval", *args])


def test_no_ai_runs_only_deterministic_cases_and_passes(tmp_path):
    out = tmp_path / "r.json"
    res = run(str(EXAMPLES), "--no-ai", "--json", str(out))
    assert res.exit_code == 0, res.output
    data = json.loads(out.read_text())
    assert data["summary"]["ran"] == 3 and data["summary"]["skipped"] == 2 and data["summary"]["failed"] == 0
    assert "recall 100%" in res.output and "clean 100%" in res.output


def test_no_ai_fails_the_gate_when_a_rule_stops_firing(tmp_path):
    f = tmp_path / "bad.yml"
    f.write_text("cases:\n  - name: claims a rule that never fires\n    file_path: a.py\n    via: rule\n"
                 "    code: |\n      x = 1\n    expect: {find: true, rule: PY-008}\n")
    res = run(str(f), "--no-ai")
    assert res.exit_code == 1 and "missed" in res.output


# ---- the model path, with a scripted model through the real engine ---------------------------------------
def _engine_factory(script):
    from mrsentry.config import LLMConfig, ReviewConfig
    from mrsentry.llm import LLM
    from mrsentry.review.engine import ReviewEngine

    def make(root):
        cfg = ReviewConfig.model_validate({"concurrency": 1, "agent": {"enabled": False}, "summarizer": False,
                                           "guide": False})
        return ReviewEngine(cfg, LLM(LLMConfig(max_retries=0), completion_fn=script), root)
    return make


def test_model_cases_are_judged_on_what_the_engine_verifies():
    from mrsentry.evals import run_cases

    from .conftest import ScriptedLLM
    from .test_review_extras import submit

    code = "class P {\n  double price(String t) {\n    if (t.equals(\"VIP\")) return 1;\n    return 2;\n  }\n}\n"
    found = {"file": "P.java", "side": "new", "start_line": 3, "end_line": 3, "severity": "medium",
             "category": "maintainability", "title": "Type-string branching; use a Strategy",
             "body": "Every new customer type edits this method.", "evidence": 'if (t.equals("VIP")) return 1;',
             "confidence": 0.9}
    positive = Case(name="p", file_path="P.java", code=code, keywords=["strategy"], min_severity=Severity.low)
    clean = Case(name="clean", file_path="P.java", code=code, find=False)
    res = run_cases([positive], _engine_factory(ScriptedLLM([submit([found])])), no_ai=False)
    assert res[0].passed, res[0].reason
    res = run_cases([clean], _engine_factory(ScriptedLLM([submit([found])])), no_ai=False)
    assert not res[0].passed and "false positive" in res[0].reason
    # a hallucinated quote never reaches the judge: the engine drops it, so the positive case is missed
    bad = {**found, "evidence": "this text is not in the file"}
    res = run_cases([positive], _engine_factory(ScriptedLLM([submit([bad])])), no_ai=False)
    assert not res[0].passed and "missed" in res[0].reason
