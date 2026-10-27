"""High-level flows used by the CLI: review, scan, fix, and the orchestrated `run mr` / `run scheduled`."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Settings, Severity, apply_repo_config
from .context import (
    fill_local_diffs,
    gitlab_client,
    head_is_bot_fix,
    load_mr,
    make_llm,
    open_or_clone,
    require_mr,
    require_project,
)
from .report import render_overview, write_artifacts
from .review.engine import ReviewEngine, ReviewResult
from .review.publisher import Publisher, PublishReport

log = logging.getLogger(__name__)


@dataclass
class FlowResult:
    exit_code: int = 0
    review: ReviewResult | None = None
    publish: PublishReport | None = None
    scan: Any = None
    fix: Any = None
    artifacts: list[Path] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)


def _fails(sev: Severity | None, threshold: Severity | None) -> bool:
    return bool(sev and threshold and sev.rank >= threshold.rank)


def review_flow(s: Settings, *, repo_path: str | None = None, scan_result: Any = None,
                publish: bool = True) -> FlowResult:
    res = FlowResult()
    gl = gitlab_client(s)
    project, iid = require_project(s), require_mr(s)
    ctx = load_mr(gl, project, iid)
    mr = ctx.mr
    if mr.get("state") != "opened":
        res.messages.append(f"MR !{iid} is {mr.get('state')}; skipping review")
        return res
    if s.review.skip_draft_mr and (mr.get("draft") or mr.get("work_in_progress")):
        res.messages.append(f"MR !{iid} is a draft; skipping review (review.skip_draft_mr)")
        return res

    repo, temp = open_or_clone(s, ctx.project, repo_path=repo_path, mr_iid=iid)
    try:
        repo.checkout_mr_head(ctx.head_sha, iid)
        fill_local_diffs(repo, ctx)
        # Apply the repo's own (trusted-subset) .mrsentry.yml now that we have the checkout.
        s, warns = apply_repo_config(s, repo.path)
        res.messages += warns

        bot = gl.current_user()
        publisher = Publisher(gl, ctx.project["id"], iid, ctx.refs, bot_user_id=bot.get("id"),
                              dry_run=s.dry_run or not publish, mr_web_url=mr.get("web_url", ""))
        prev = publisher.previous_state() if s.review.enabled else {}
        # A file whose diff (vs. the merge base) is byte-identical to the last reviewed one would get the same
        # review, and its threads are still on the MR -> skip it.
        prev_hashes = prev.get("diff_hashes", {}) if s.review.incremental else {}

        llm = make_llm(s)
        review: ReviewResult | None = None
        rep: PublishReport | None = None
        if s.review.enabled:
            engine = ReviewEngine(s.review, llm, repo.path, head_sha=ctx.head_sha, previous_hashes=prev_hashes)
            review = engine.run(ctx.files, title=mr.get("title", ""), description=mr.get("description") or "")
            # carry forward hashes for files skipped as unchanged
            merged_hashes = {**prev.get("diff_hashes", {}), **review.diff_hashes}
            review.diff_hashes = merged_hashes
            current = gl.mr(ctx.project["id"], iid).get("sha")
            rep = publisher.publish(review.findings, reviewed_files=review.reviewed_files,
                                    max_inline=s.review.max_inline_comments, resolve_fixed=s.review.resolve_fixed,
                                    suggestions=s.review.suggestions, current_head=current)
        security_md = scan_result.to_markdown() if scan_result is not None else ""
        pipeline_status = None
        try:
            pipes = gl.mr_pipelines(ctx.project["id"], iid)
            pipeline_status = pipes[0]["status"] if pipes else None
        except Exception:
            pass
        overview = render_overview(review=review, publish=rep, head_sha=ctx.head_sha, security_md=security_md,
                                   usage=llm.usage.as_dict(), models=list(llm.usage.by_model),
                                   pipeline_status=pipeline_status, notes=res.messages)
        if review is None or review.findings or s.review.post_lgtm or security_md or (rep and rep.resolved):
            state = {"head_sha": ctx.head_sha, "diff_hashes": review.diff_hashes if review else {}}
            publisher.upsert_overview(overview, state)
        res.review, res.publish = review, rep
        dotenv = {"MRSENTRY_REVIEW_FINDINGS": len(review.findings) if review else 0,
                  "MRSENTRY_REVIEW_MAX_SEVERITY": (review.max_severity().value if review and review.max_severity()
                                                   else "none"),
                  "MRSENTRY_HEAD_IS_BOT_FIX": str(head_is_bot_fix(repo)).lower()}
        if scan_result is not None:
            dotenv.update(scan_result.dotenv())
        res.artifacts = write_artifacts(s.output.dir, s.output.formats, review=review,
                                        scan=scan_result.to_json() if scan_result is not None else None,
                                        overview_md=overview, dotenv=dotenv,
                                        extra={"llm_usage": llm.usage.as_dict()})
        if review and _fails(review.max_severity(), s.output.fail_on):
            res.exit_code = 1
        return res
    finally:
        if temp:
            repo.cleanup()
        gl.close()

