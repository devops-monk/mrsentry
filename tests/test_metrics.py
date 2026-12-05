"""Run metrics: the per-run artifact and the roll-up."""

from __future__ import annotations

import json
from types import SimpleNamespace

from typer.testing import CliRunner

from mrsentry import flows
from mrsentry.cli import app
from mrsentry.config import Severity
from mrsentry.metrics import aggregate, load_runs, review_metrics, to_markdown

from .conftest import ScriptedLLM, response, tool_call
from .test_review_flow import SQLI, setup  # noqa: F401  (fixture)


def af(sev, origin="llm", rule="", category="bug"):
    return SimpleNamespace(origin=origin, finding=SimpleNamespace(severity=Severity.parse(sev), category=category,
                                                                   guideline_id=rule))


def fake_review(findings, dropped=1):
    return SimpleNamespace(findings=findings, reviewed_files=["a", "b"], skipped_files=[("c", "x")],
                           verdict="request_changes", dropped=[None] * dropped, unit_errors=[])


def test_review_metrics_counts_what_happened():
    m = review_metrics(fake_review([af("high", rule="R1"), af("low", "rule", "R1"), af("high", "secret")]),
                       {"calls": 4, "input_tokens": 10, "output_tokens": 5, "cost_usd": 0.5, "by_model": {}},
                       duration_s=12.34, project="g/p", mr_iid=7, head_sha="abcdef1234567890", model="m")
    assert m["duration_s"] == 12.3 and m["head_sha"] == "abcdef123456" and m["mr"] == 7
    assert m["files"] == {"reviewed": 2, "skipped": 1}
    f = m["findings"]
    assert f["total"] == 3 and f["by_severity"] == {"high": 2, "low": 1} and f["dropped"] == 1
    assert f["by_origin"] == {"llm": 1, "rule": 1, "secret": 1} and f["by_rule"] == {"R1": 2}
    assert m["llm"] == {"calls": 4, "input_tokens": 10, "output_tokens": 5, "cost_usd": 0.5}


def test_rollup_across_runs_and_unreadable_files_are_ignored(tmp_path):
    for i, (sev, dur) in enumerate([("high", 10), ("critical", 30)]):
        d = tmp_path / f"job{i}"
        d.mkdir()
        (d / "mrsentry-metrics.json").write_text(json.dumps(review_metrics(
            fake_review([af(sev, rule="R9")]), {"input_tokens": 100, "output_tokens": 50, "cost_usd": 0.25},
            duration_s=dur)))
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "mrsentry-metrics.json").write_text("{not json")
    agg = aggregate(load_runs([str(tmp_path)]))
    assert agg["runs"] == 2 and agg["avg_duration_s"] == 20 and agg["max_duration_s"] == 30
    assert agg["input_tokens"] == 200 and agg["cost_usd"] == 0.5
    assert agg["by_severity"] == {"high": 1, "critical": 1} and agg["top_rules"] == [("R9", 2)]
    assert "2 run(s)" in to_markdown(agg) and "| R9 | 2 |" in to_markdown(agg)


def test_metrics_command(tmp_path):
    (tmp_path / "mrsentry-metrics.json").write_text(json.dumps(review_metrics(fake_review([af("high")]), {},
                                                                                duration_s=5)))
    res = CliRunner().invoke(app, ["metrics", str(tmp_path)])
    assert res.exit_code == 0 and "1 run(s)" in res.output
    assert CliRunner().invoke(app, ["metrics", str(tmp_path / "nothing")]).exit_code == 1


def test_review_flow_writes_the_metrics_artifact(setup):  # noqa: F811
    fake, s, holder, repo = setup
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("submit_review", {"summary": "s", "findings": [SQLI]})]),
        response(calls=[tool_call("submit_critique", {"decisions": [{"index": 0, "keep": True}],
                                                      "overall_summary": "s", "verdict": "request_changes"})]),
    ])
    res = flows.review_flow(s, repo_path=str(repo.root))
    path = next(p for p in res.artifacts if p.name == "mrsentry-metrics.json")
    m = json.loads(path.read_text())
    assert m["schema"] == 1 and m["findings"]["total"] >= 1 and m["files"]["reviewed"] >= 1
    assert m["llm"]["calls"] >= 1 and m["duration_s"] >= 0
