"""Per-run metrics (`mrsentry-metrics.json`) and a roll-up across runs (`mrsentry metrics`)."""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__

SCHEMA = 1


def review_metrics(review: Any, usage: dict, *, duration_s: float, project: str = "", mr_iid: int | None = None,
                   head_sha: str = "", model: str = "") -> dict:
    """A small, stable summary of one review run. `review` is a ReviewResult (or None when the run produced none)."""
    findings = review.findings if review else []
    return {
        "schema": SCHEMA, "mrsentry": __version__, "at": datetime.now(UTC).isoformat(timespec="seconds"),
        "project": project, "mr": mr_iid, "head_sha": head_sha[:12], "model": model,
        "duration_s": round(duration_s, 1),
        "files": {"reviewed": len(review.reviewed_files) if review else 0,
                  "skipped": len(review.skipped_files) if review else 0},
        "verdict": review.verdict if review else "",
        "findings": {
            "total": len(findings),
            "by_severity": dict(Counter(a.finding.severity.value for a in findings)),
            "by_origin": dict(Counter(a.origin for a in findings)),
            "by_category": dict(Counter(a.finding.category for a in findings)),
            "by_rule": dict(Counter(a.finding.guideline_id for a in findings if a.finding.guideline_id)),
            "dropped": len(review.dropped) if review else 0,
            "unit_errors": len(review.unit_errors) if review else 0,
        },
        "llm": {k: usage.get(k, 0) for k in ("calls", "input_tokens", "output_tokens", "cost_usd")},
    }


def write_metrics(out_dir: str | Path, doc: dict) -> Path:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / "mrsentry-metrics.json"
    p.write_text(json.dumps(doc, indent=2))
    return p


def load_runs(paths: list[str]) -> list[dict]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        files += sorted(p.rglob("mrsentry-metrics.json")) if p.is_dir() else [p]
    runs = []
    for f in files:
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(d, dict) and d.get("schema") == SCHEMA:
            runs.append(d)
    return runs


def aggregate(runs: list[dict]) -> dict:
    sev: Counter[str] = Counter()
    origin: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    for r in runs:
        f = r.get("findings", {})
        sev.update(f.get("by_severity", {}))
        origin.update(f.get("by_origin", {}))
        rules.update(f.get("by_rule", {}))
    n = len(runs)
    llm = [r.get("llm", {}) for r in runs]
    return {
        "runs": n,
        "avg_duration_s": round(sum(r.get("duration_s", 0) for r in runs) / n, 1) if n else 0,
        "max_duration_s": max((r.get("duration_s", 0) for r in runs), default=0),
        "input_tokens": sum(x.get("input_tokens", 0) for x in llm),
        "output_tokens": sum(x.get("output_tokens", 0) for x in llm),
        "cost_usd": round(sum(x.get("cost_usd", 0) for x in llm), 4),
        "findings": sum(r.get("findings", {}).get("total", 0) for r in runs),
        "dropped": sum(r.get("findings", {}).get("dropped", 0) for r in runs),
        "by_severity": dict(sev), "by_origin": dict(origin), "top_rules": rules.most_common(10),
        "verdicts": dict(Counter(r.get("verdict", "") for r in runs)),
    }


def to_markdown(a: dict) -> str:
    if not a["runs"]:
        return "No metrics found."
    sev = ", ".join(f"{k} {v}" for k, v in sorted(a["by_severity"].items())) or "none"
    lines = [f"**{a['runs']} run(s)** · avg {a['avg_duration_s']}s (max {a['max_duration_s']}s) · "
             f"{a['input_tokens']:,} in / {a['output_tokens']:,} out tokens · ${a['cost_usd']:.4f}",
             f"**{a['findings']} finding(s)** ({sev}) · {a['dropped']} dropped by verification · "
             f"origin: {', '.join(f'{k} {v}' for k, v in a['by_origin'].items()) or 'none'}",
             "verdicts: " + ", ".join(f"{k or 'n/a'} {v}" for k, v in a["verdicts"].items())]
    if a["top_rules"]:
        lines += ["", "| Rule | Findings |", "|---|---|"] + [f"| {r} | {c} |" for r, c in a["top_rules"]]
    return "\n".join(lines)
