"""`mrsentry eval`: score the reviewer against hand-written cases, so prompt, rule and model changes are measured.

A case file is YAML:

    cases:
      - name: hard-coded password is caught
        file_path: src/main/java/Db.java
        code: |
          class Db { String pw = "hunter2_Xy9!q"; }
        via: secret             # optional: secret | rule | ai. Cases with via secret/rule also run under --no-ai.
        expect:
          find: true            # false = clean code that must NOT be flagged
          min_severity: high    # a positive needs a finding at least this severe (default low); a clean case
                                # fails on any finding at least this severe (default medium)
          keywords: [password]  # optional: any of these in a finding's title or body (case-insensitive)
          rule: GEN-SEC-001     # optional: the finding must cite this guideline id

Scores: recall = positive cases caught / positive cases; clean = clean cases left alone / clean cases.
"""

from __future__ import annotations

import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .config import Severity
from .diff import from_gitlab_change
from .errors import ConfigError

DETERMINISTIC = ("secret", "rule")


@dataclass
class Case:
    name: str
    file_path: str
    code: str
    find: bool = True
    min_severity: Severity | None = None
    keywords: list[str] = field(default_factory=list)
    rule: str = ""
    via: str = "ai"
    source: str = ""


@dataclass
class CaseResult:
    case: Case
    passed: bool
    reason: str
    findings: list[str] = field(default_factory=list)
    skipped: bool = False
    seconds: float = 0.0


def load_cases(path: str | Path) -> list[Case]:
    p = Path(path)
    files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
    if not files:
        raise ConfigError(f"no eval case files under {p}")
    cases: list[Case] = []
    for f in files:
        try:
            data = yaml.safe_load(f.read_text()) or {}
        except (OSError, yaml.YAMLError) as e:
            raise ConfigError(f"cannot read eval cases {f}: {e}") from e
        for i, raw in enumerate(data.get("cases", []) if isinstance(data, dict) else data):
            try:
                exp = raw.get("expect") or {}
                ms = exp.get("min_severity")
                cases.append(Case(
                    name=raw.get("name") or f"{f.stem}#{i + 1}", file_path=raw["file_path"], code=raw["code"],
                    find=bool(exp.get("find", True)), min_severity=Severity.parse(ms) if ms else None,
                    keywords=[str(k).lower() for k in exp.get("keywords", [])], rule=exp.get("rule", ""),
                    via=raw.get("via", "ai"), source=f.name))
            except (KeyError, AttributeError, ValueError) as e:
                raise ConfigError(f"{f}: case {i + 1} is invalid ({e!r}); needs file_path, code and expect") from e
    return cases


def judge(case: Case, findings: list[Any]) -> tuple[bool, str]:
    """`findings` are AnchoredFinding-like objects with `.finding` (severity, title, body, guideline_id)."""
    if case.find:
        floor = (case.min_severity or Severity.low).rank
        for a in findings:
            f = a.finding
            text = f"{f.title} {f.body}".lower()
            if f.severity.rank < floor:
                continue
            if case.keywords and not any(k in text for k in case.keywords):
                continue
            if case.rule and f.guideline_id != case.rule:
                continue
            return True, f"caught: [{f.severity.value}] {f.title}"
        return False, "missed: no finding met the expectation"
    floor = (case.min_severity or Severity.medium).rank
    noisy = [a.finding for a in findings if a.finding.severity.rank >= floor]
    if noisy:
        return False, "false positive: " + "; ".join(f"[{f.severity.value}] {f.title}" for f in noisy[:3])
    return True, "left alone"


def run_cases(cases: list[Case], make_engine, *, no_ai: bool) -> list[CaseResult]:
    """`make_engine(root: Path)` returns a ReviewEngine rooted at a scratch repo."""
    out: list[CaseResult] = []
    for c in cases:
        if no_ai and c.via not in DETERMINISTIC:
            out.append(CaseResult(c, True, "skipped (needs the model)", skipped=True))
            continue
        t0 = time.monotonic()
        with tempfile.TemporaryDirectory(prefix="mrsentry-eval-") as tmp:
            root = Path(tmp)
            target = root / c.file_path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(c.code)
            lines = c.code.splitlines()
            body = "".join(f"+{ln}\n" for ln in lines)
            fd = from_gitlab_change({"old_path": c.file_path, "new_path": c.file_path, "new_file": True,
                                     "deleted_file": False, "renamed_file": False,
                                     "diff": f"@@ -0,0 +1,{len(lines)} @@\n{body}"})
            result = make_engine(root).run([fd], title=c.name, deterministic_only=no_ai)
        ok, why = judge(c, result.findings)
        out.append(CaseResult(c, ok, why, [f"[{a.finding.severity.value}] {a.finding.title}" for a in result.findings],
                              seconds=time.monotonic() - t0))
    return out


def summarize(results: list[CaseResult]) -> dict:
    ran = [r for r in results if not r.skipped]
    pos = [r for r in ran if r.case.find]
    neg = [r for r in ran if not r.case.find]

    def rate(rs: list[CaseResult]) -> float | None:
        return round(sum(r.passed for r in rs) / len(rs), 3) if rs else None

    return {"cases": len(results), "ran": len(ran), "skipped": len(results) - len(ran),
            "passed": sum(r.passed for r in ran), "failed": sum(not r.passed for r in ran),
            "recall": rate(pos), "clean": rate(neg), "positives": len(pos), "negatives": len(neg)}


def to_markdown(results: list[CaseResult], s: dict) -> str:
    lines = ["| Result | Case | Detail |", "|---|---|---|"]
    for r in results:
        mark = "➖" if r.skipped else ("✅" if r.passed else "❌")
        lines.append(f"| {mark} | {r.case.name} | {r.reason} |")
    fmt = lambda v: "n/a" if v is None else f"{v:.0%}"  # noqa: E731
    lines += ["", f"**{s['passed']}/{s['ran']} passed** ({s['skipped']} skipped) · recall {fmt(s['recall'])} "
                  f"({s['positives']} positive) · clean {fmt(s['clean'])} ({s['negatives']} clean)"]
    return "\n".join(lines)
