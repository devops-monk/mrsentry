"""Overview note + machine-readable artifacts (JSON, SARIF, GitLab Code Quality, dotenv)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import Severity
from ..review.engine import AnchoredFinding, ReviewResult
from ..review.publisher import SEV_EMOJI, PublishReport
from ..review.style import bulletize

VERDICT = {"approve": "✅ Looks good", "comment": "💬 Minor issues", "request_changes": "⛔ Changes requested"}


def _esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def guide_markdown(g) -> str:
    if not (g.key_changes or g.review_focus or g.requirements):
        return ""
    lines = ["### 🧭 Reviewer guide", ""]
    if g.key_changes:
        lines += ["| Change | Files | What and why |", "|---|---|---|"]
        for c in g.key_changes:
            files = ", ".join(f"`{_esc(f)}`" for f in c.files[:4]) + (" …" if len(c.files) > 4 else "")
            lines.append(f"| **{_esc(c.title)}** | {files} | {_esc(c.detail)} |")
        lines.append("")
    if g.review_focus:
        lines += ["**Look closely at:**", *[f"- {_esc(x)}" for x in g.review_focus], ""]
    if g.requirements:
        icon = {"met": "✅ met", "partial": "🟡 partial", "missing": "❌ missing", "unclear": "❔ unclear"}
        lines += ["### 📋 Requirements check", "", "| Requirement | Status | Evidence |", "|---|---|---|"]
        lines += [f"| {_esc(r.requirement)} | {icon.get(r.status, r.status)} | {_esc(r.evidence)} |"
                  for r in g.requirements]
        lines += ["", "<sub>Judged from this MR's findings and a search of the whole repository, "
                      "so code merged earlier counts. Not a line-by-line trace: "
                      "a ✅ is a good sign, not a proof.</sub>", ""]
    if g.diagram:
        note = ["<sub>Blue boxes are classes this MR changes, dashed boxes are existing classes they connect to. "
                "Solid arrows: extends, creates, uses. Dashed arrow: implements. Read from the code.</sub>", ""] \
            if "classDef changed" in g.diagram else []
        lines += ["<details><summary>How the changed parts fit together</summary>", "", "```mermaid", g.diagram,
                  "```", "", *note, "</details>", ""]
    return "\n".join(lines).rstrip()


def render_overview(*, review: ReviewResult | None, publish: PublishReport | None, head_sha: str,
                    security_md: str = "", usage: dict | None = None, models: list[str] | None = None,
                    pipeline_status: str | None = None, notes: list[str] | None = None, threads_md: str = "",
                    issues: list | None = None, suggested_description: str = "") -> str:
    lines = ["## 🛡️ mrsentry review", ""]
    if review is not None:
        counts = review.counts()
        lines.append(f"**Verdict:** {VERDICT.get(review.verdict, review.verdict)} · reviewed "
                     f"`{head_sha[:10]}` · {len(review.reviewed_files)} file(s)")
        lines.append("")
        if review.summary:
            lines += [bulletize(review.summary) if review.bullets else review.summary.strip(), ""]
        if issues:
            lines += ["**Linked:** " + " · ".join(f"[{_esc(i.key)}]({i.url}) {_esc(i.title)}" if i.url else
                                                 f"{_esc(i.key)} {_esc(i.title)}" for i in issues), ""]
        lines += ["| " + " | ".join(f"{SEV_EMOJI[s.value]} {s.value.capitalize()}" for s in Severity) + " |",
                  "|" + "---|" * len(Severity),
                  "| " + " | ".join(str(counts[s.value]) for s in Severity) + " |", ""]
        if review.findings:
            lines += ["### Findings", "", "| Severity | Location | Issue |", "|---|---|---|"]
            links = publish.thread_links if publish else {}
            for a in review.findings[:40]:
                f = a.finding
                loc = f"`{f.file}:{a.line or f.start_line}`"
                title = _esc(f.title)
                if a.fingerprint in links:
                    title = f"[{title}]({links[a.fingerprint]})"
                lines.append(f"| {SEV_EMOJI[f.severity.value]} {f.severity.value} | {loc} | {title} |")
            if len(review.findings) > 40:
                lines.append(f"| | | … {len(review.findings) - 40} more |")
            lines.append("")
        if review.guide:
            lines += [guide_markdown(review.guide), ""]
        if suggested_description:
            fence = "````" if "```" in suggested_description else "```"
            lines += ["<details><summary>✍️ This MR has no description. Suggested one to copy</summary>", "",
                      f"{fence}markdown", suggested_description.strip(), fence, "", "</details>", ""]
        if publish and publish.overview_only:
            lines += ["<details><summary>Findings not attachable to a diff line "
                      f"({len(publish.overview_only)})</summary>", ""]
            for a in publish.overview_only:
                f = a.finding
                lines += [f"- {SEV_EMOJI[f.severity.value]} **{_esc(f.title)}** — `{f.file}:{f.start_line}`: "
                          f"{f.body.strip()[:600]}"]
            lines += ["", "</details>", ""]
        if publish and publish.resolved:
            lines += [f"✅ {len(publish.resolved)} previously reported issue(s) no longer detected and resolved.", ""]
    if threads_md:
        lines += [threads_md.strip(), ""]
    if security_md:
        lines += [security_md.strip(), ""]
    if pipeline_status in ("failed", "canceled"):
        lines += [f"⚠️ The latest pipeline for this MR is **{pipeline_status}**.", ""]
    extra: list[str] = list(notes or [])
    if review is not None and review.skipped_files:
        extra.append(f"Skipped {len(review.skipped_files)} file(s): " + ", ".join(
            f"`{p}` ({why})" for p, why in review.skipped_files[:30]))
    if review is not None and review.unit_errors:
        extra.append("Partial review — some units failed: " + "; ".join(review.unit_errors[:5]))
    if review is not None and review.dropped:
        extra.append(f"{len(review.dropped)} candidate finding(s) were filtered by verification/critic.")
    meta = []
    if models:
        meta.append("model(s): " + ", ".join(sorted(set(models))))
    if usage:
        meta.append(f"tokens in/out: {usage.get('input_tokens', 0):,}/{usage.get('output_tokens', 0):,}")
        if usage.get("cost_usd"):
            meta.append(f"est. cost: ${usage['cost_usd']:.3f}")
    meta.append(f"mrsentry {__version__}")
    lines += ["<details><summary>Run details</summary>", ""]
    lines += [f"- {e}" for e in extra]
    lines += [f"- {' · '.join(meta)}", "", "</details>"]
    return "\n".join(lines)


# ---- artifacts ------------------------------------------------------------------------------------------------
def codequality(findings: list[AnchoredFinding]) -> list[dict]:
    sev_map = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}
    out = []
    for a in findings:
        f = a.finding
        out.append({
            "description": f"{f.title} — {f.body[:300]}",
            "check_name": f.guideline_id or f"mrsentry/{f.category}",
            "fingerprint": hashlib.md5(a.fingerprint.encode()).hexdigest(),
            "severity": sev_map[f.severity.value],
            "location": {"path": f.file, "lines": {"begin": a.line or f.start_line}},
        })
    return out


def sarif(findings: list[AnchoredFinding]) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules: dict[str, dict] = {}
    results = []
    for a in findings:
        f = a.finding
        rid = f.guideline_id or f"mrsentry.{f.category}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": rid}})
        results.append({"ruleId": rid, "level": level[f.severity.value],
                        "message": {"text": f"{f.title}: {f.body}"},
                        "partialFingerprints": {"mrsentry": a.fingerprint},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                            "region": {"startLine": a.line or f.start_line}}}]})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "mrsentry", "version": __version__,
                                          "rules": list(rules.values())}}, "results": results}]}


def review_json(review: ReviewResult) -> dict:
    return {
        "summary": review.summary, "verdict": review.verdict, "counts": review.counts(),
        "findings": [{**a.finding.model_dump(mode="json"), "anchored_line": a.line, "fingerprint": a.fingerprint}
                     for a in review.findings],
        "dropped": [{"title": f.title, "file": f.file, "line": f.start_line, "reason": why}
                    for f, why in review.dropped],
        "reviewed_files": review.reviewed_files,
        "skipped_files": [{"path": p, "reason": r} for p, r in review.skipped_files],
        "errors": review.unit_errors,
    }


def write_artifacts(out_dir: str | Path, formats: list[str], *, review: ReviewResult | None = None,
                    scan: dict | None = None, overview_md: str = "", dotenv: dict[str, Any] | None = None,
                    extra: dict[str, Any] | None = None) -> list[Path]:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    findings = review.findings if review else []

    def w(name: str, content: str) -> None:
        p = d / name
        p.write_text(content)
        written.append(p)

    if "json" in formats:
        payload: dict[str, Any] = {"version": __version__}
        if review:
            payload["review"] = review_json(review)
        if scan is not None:
            payload["scan"] = scan
        if extra:
            payload.update(extra)
        w("mrsentry-report.json", json.dumps(payload, indent=2, default=str))
    if "markdown" in formats and overview_md:
        w("mrsentry-overview.md", overview_md)
    if "codequality" in formats:
        w("gl-code-quality-report.json", json.dumps(codequality(findings), indent=2))
    if "sarif" in formats:
        w("mrsentry.sarif", json.dumps(sarif(findings), indent=2))
    if "dotenv" in formats and dotenv:
        w("mrsentry.env", "".join(f"{k}={v}\n" for k, v in dotenv.items()))
    return written
