"""High-level flows used by the CLI: review, scan, fix, and the orchestrated `run mr` / `run scheduled`."""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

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
from .errors import ConfigError
from .issues import jira_client, linked_issues
from .labels import apply_labels
from .notify import mr_alert, notify, scheduled_alert
from .report import render_overview, write_artifacts
from .report.security import scan_markdown
from .review.engine import AnchoredFinding, ReviewEngine, ReviewResult
from .review.feedback import Feedback, collect, suppress
from .review.publisher import Publisher, PublishReport
from .review.replies import ReplyReport, conceded_fingerprints, run_replies
from .review.schema import Finding, ReviewerGuide
from .review.threads import ThreadCheck, check_threads, threads_markdown

log = logging.getLogger(__name__)


@dataclass
class FlowResult:
    exit_code: int = 0
    review: ReviewResult | None = None
    publish: PublishReport | None = None
    scan: Any = None
    fix: Any = None
    artifacts: list[Path] = field(default_factory=list)
    threads: list[ThreadCheck] | None = None
    replies: ReplyReport | None = None
    usage: dict = field(default_factory=dict)
    messages: list[str] = field(default_factory=list)


def _fails(sev: Severity | None, threshold: Severity | None) -> bool:
    return bool(sev and threshold and sev.rank >= threshold.rank)


UNCHANGED = "unchanged since last review"
MAX_STATE_FINDINGS = 100


def _state_findings(review: ReviewResult) -> dict:
    """Compact copy of the current findings, so later incremental runs can carry them forward."""
    out = []
    for a in review.findings[:MAX_STATE_FINDINGS]:
        f = a.finding.model_dump(mode="json", exclude={"suggestion"})
        f["body"] = f["body"][:500]
        out.append({"finding": f, "line": a.line, "side": a.side})
    state: dict[str, Any] = {"findings": out, "summary": review.summary[:2000], "verdict": review.verdict}
    if review.guide:
        state["guide"] = review.guide.model_dump(mode="json")
    return state


def _carry_forward(review: ReviewResult, prev: dict, publisher: Publisher) -> None:
    """Files skipped as unchanged keep their earlier findings in the overview (counts, verdict, fail-on), unless a
    human resolved the thread. Same fingerprints -> the publisher neither re-posts nor auto-resolves them."""
    unchanged = {p for p, why in review.skipped_files if why == UNCHANGED}
    if not unchanged or not prev.get("findings"):
        return
    resolved = {t.fingerprint for t in publisher.existing()[0] if t.resolved}
    have = {a.fingerprint for a in review.findings}
    carried = 0
    for item in prev["findings"]:
        try:
            a = AnchoredFinding(Finding.model_validate(item["finding"]), None, item.get("line"),
                                item.get("side", "new"))
        except (KeyError, TypeError, ValueError):
            continue
        if a.finding.file in unchanged and a.fingerprint not in resolved and a.fingerprint not in have:
            review.findings.append(a)
            have.add(a.fingerprint)
            carried += 1
    if not carried:
        return
    if not review.reviewed_files:  # nothing re-reviewed: the previous summary still describes the MR
        review.summary = prev.get("summary") or review.summary
        review.verdict = prev.get("verdict") or "comment"
    elif prev.get("verdict") == "request_changes" or review.verdict == "approve":
        pv = prev.get("verdict")
        review.verdict = pv if pv and pv != "approve" else "comment"


def review_flow(s: Settings, *, repo_path: str | None = None, scan_result: Any = None,
                publish: bool = True, source_scan_repo: bool = False) -> FlowResult:
    res = FlowResult()
    t_flow = time.monotonic()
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
    kit: ToolKit | None = None
    try:
        repo.checkout_mr_head(ctx.head_sha, iid)
        fill_local_diffs(repo, ctx)
        # Apply the repo's own (trusted-subset) .mrsentry.yml now that we have the checkout.
        s, warns = apply_repo_config(s, repo.path)
        res.messages += warns
        if source_scan_repo and scan_result is None:
            # The whole repository is scanned, not just this MR's files: the report is its own overview section.
            try:
                scan_result = scan_and_map(s, repo.path, use_source_scan=True)
                res.scan = scan_result
            except Exception as e:  # a failed scan must not stop the code review
                res.messages.append(f"dependency scan skipped: {str(e)[:200]}")

        bot = gl.current_user()
        publisher = Publisher(gl, ctx.project["id"], iid, ctx.refs, bot_user_id=bot.get("id"),
                              dry_run=s.dry_run or not publish, mr_web_url=mr.get("web_url", ""))
        prev = publisher.previous_state()
        # A file whose diff (vs. the merge base) is byte-identical to the last reviewed one would get the same
        # review, and its threads are still on the MR -> skip it.
        prev_hashes = prev.get("diff_hashes", {}) if s.review.incremental else {}

        llm = make_llm(s)
        jira = jira_client(s.issues)
        try:
            issues, issue_notes = linked_issues(s.issues, gl, ctx.project["id"], mr, jira=jira)
        finally:
            if jira:
                jira.close()
        kit = review_tools(s)
        res.messages += kit.errors
        res.messages += issue_notes
        review: ReviewResult | None = None
        rep: PublishReport | None = None
        fb = Feedback()
        if s.review.enabled and s.review.feedback.enabled:
            try:
                fb = collect(gl, ctx.project["id"], bot.get("id"), s.review.feedback)
            except Exception as e:  # learning is a bonus; never fail the review over it
                res.messages.append(f"could not read feedback from recent MRs: {str(e)[:160]}")
        replies = ReplyReport()
        discussions = gl.mr_discussions(ctx.project["id"], iid)
        if s.review.replies:
            replies = run_replies(gl, ctx.project["id"], iid, repo, llm, discussions=discussions,
                                  bot_id=bot.get("id"), head_sha=ctx.head_sha, language=s.review.language,
                                  max_replies=s.review.max_replies, dry_run=s.dry_run or not publish)
            res.replies = replies
            if replies.answered:
                n = sum(1 for _, o in replies.answered if o == "concede")
                res.messages.append(f"answered {len(replies.answered)} reply(ies) in mrsentry threads"
                                    + (f", conceded {n}" if n else ""))
            res.messages += replies.errors
        conceded = conceded_fingerprints(discussions, bot.get("id")) | replies.conceded
        needs_desc = (s.review.describe != "off"
                      and len((mr.get("description") or "").strip()) < s.review.describe_min_chars)
        if s.review.enabled:
            engine = ReviewEngine(s.review, llm, repo.path, head_sha=ctx.head_sha, previous_hashes=prev_hashes,
                                  extra_tools=kit.tools)
            review = engine.run(ctx.files, title=mr.get("title", ""), description=mr.get("description") or "",
                                issues="\n\n".join(i.prompt() for i in issues), rejected=fb.hints(),
                                describe=needs_desc)
            gone = [a for a in review.findings if a.fingerprint in conceded]
            review.findings = [a for a in review.findings if a.fingerprint not in conceded]
            review.dropped += [(a.finding, "conceded after the author's reply") for a in gone]
            posted = {t.fingerprint for t in publisher.existing()[0]}
            review.findings, quiet = suppress(review.findings, fb, s.review.feedback, posted)
            review.dropped += [(a.finding, "your team usually rejects this kind of comment") for a in quiet]
            if quiet:
                res.messages.append(f"left out {len(quiet)} comment(s) of a kind your team usually rejects "
                                    f"(👎 on mrsentry comments in {fb.mrs} recent MR(s))")
            # carry forward hashes for files skipped as unchanged
            merged_hashes = {**prev.get("diff_hashes", {}), **review.diff_hashes}
            review.diff_hashes = merged_hashes
            _carry_forward(review, prev, publisher)
            if review.guide is not None and issues and any(why == UNCHANGED for _, why in review.skipped_files):
                # An incremental run only re-read the changed files, but the ticket is about the whole MR: judge it
                # again from every finding (carried ones included) and the earlier description of the change.
                old = ReviewerGuide.model_validate(prev["guide"]) if prev.get("guide") else review.guide
                review.guide.requirements = engine.check_requirements(
                    ctx.files, [prev.get("summary") or review.summary], review, mr.get("title", ""),
                    "\n\n".join(i.prompt() for i in issues), old) or review.guide.requirements
            if review.guide is None and not review.reviewed_files and prev.get("guide"):
                review.guide = ReviewerGuide.model_validate(prev["guide"])  # nothing re-reviewed: keep the old one
            if needs_desc and not review.description and not review.reviewed_files:
                review.description = prev.get("description", "")
            current = gl.mr(ctx.project["id"], iid).get("sha")
            rep = publisher.publish(review.findings, reviewed_files=review.reviewed_files,
                                    max_inline=s.review.max_inline_comments, resolve_fixed=s.review.resolve_fixed,
                                    suggestions=s.review.suggestions, current_head=current,
                                    bullets=s.review.comment_style == "bullets")
        if s.review.human_threads != "off":
            res.threads = check_threads(gl, ctx.project["id"], iid, repo, llm, bot_id=bot.get("id"),
                                        head_sha=ctx.head_sha, mr_web_url=mr.get("web_url", ""),
                                        max_threads=s.review.max_human_threads)
        suggested = ""
        if review is not None and review.description and needs_desc:
            if s.review.describe == "fill" and publish and not s.dry_run:
                fresh = gl.mr(ctx.project["id"], iid)
                if len((fresh.get("description") or "").strip()) < s.review.describe_min_chars:
                    gl.update_mr(ctx.project["id"], iid, description=review.description
                                 + "\n\n<sub>Drafted by mrsentry from the code and linked issues. Edit freely.</sub>")
                    res.messages.append("filled in the empty MR description")
            else:
                suggested = review.description
        writes = publish and not s.dry_run
        try:
            note = apply_labels(gl, ctx.project["id"], mr, s.labels, review=review, scan=scan_result,
                                dry_run=not writes)
            if note:
                res.messages.append(note)
        except Exception as e:
            res.messages.append(f"could not update labels: {str(e)[:160]}")
        notified = set(prev.get("notified") or [])
        if s.notify.review:
            alert, notified = mr_alert(s.notify, mr=mr, project=ctx.project.get("path_with_namespace", ""),
                                       review=review, scan=scan_result, already=notified)
            note = notify(s.notify, alert) if writes else ""
            if note:
                res.messages.append(note)
        security_md = (scan_markdown(scan_result, changed={f.path for f in ctx.files})
                       if scan_result is not None else "")
        pipeline_status = None
        try:
            pipes = gl.mr_pipelines(ctx.project["id"], iid)
            pipeline_status = pipes[0]["status"] if pipes else None
        except Exception:
            pass
        overview = render_overview(review=review, publish=rep, head_sha=ctx.head_sha, security_md=security_md,
                                   usage=llm.usage.as_dict(), models=list(llm.usage.by_model),
                                   pipeline_status=pipeline_status, notes=res.messages,
                                   threads_md=threads_markdown(res.threads or []), issues=issues,
                                   suggested_description=suggested)
        open_threads = [c for c in res.threads or [] if c.status == "open"]
        if (review is None or review.findings or s.review.post_lgtm or security_md or (rep and rep.resolved)
                or open_threads):
            state = {"head_sha": ctx.head_sha, "diff_hashes": review.diff_hashes if review else {},
                     **(_state_findings(review) if review else {}), "notified": sorted(notified)[:500]}
            if review is not None and review.description:
                state["description"] = review.description[:3000]
            publisher.upsert_overview(overview, state)
        res.review, res.publish = review, rep
        top = review.max_severity() if review else None
        dotenv = {"MRSENTRY_REVIEW_FINDINGS": len(review.findings) if review else 0,
                  "MRSENTRY_REVIEW_MAX_SEVERITY": top.value if top else "none",
                  "MRSENTRY_HEAD_IS_BOT_FIX": str(head_is_bot_fix(repo)).lower()}
        if scan_result is not None:
            dotenv.update(scan_result.dotenv())
        res.artifacts = write_artifacts(s.output.dir, s.output.formats, review=review,
                                        scan=scan_result.to_json() if scan_result is not None else None,
                                        overview_md=overview, dotenv=dotenv,
                                        extra={"llm_usage": llm.usage.as_dict()})
        from .metrics import review_metrics, write_metrics

        res.artifacts.append(write_metrics(s.output.dir, review_metrics(
            review, llm.usage.as_dict(), duration_s=time.monotonic() - t_flow, project=str(project), mr_iid=iid,
            head_sha=ctx.head_sha, model=next(iter(llm.usage.by_model), ""))))
        if review and _fails(review.max_severity(), s.output.fail_on):
            res.exit_code = 1
        if open_threads and s.review.human_threads == "fail":
            res.messages.append(f"{len(open_threads)} reviewer thread(s) still look unaddressed")
            res.exit_code = 1
        return res
    finally:
        if kit is not None:
            kit.close()
        if temp:
            repo.cleanup()
        gl.close()


def local_review_flow(s: Settings, *, repo_path: str | None = None, base: str = "",
                      staged: bool = False) -> tuple[FlowResult, Any]:
    """Review local changes (no GitLab): returns the result and the LocalChanges that were reviewed."""
    from .local import local_changes, toplevel
    from .repo import Repo

    res = FlowResult()
    root = toplevel(repo_path or ".")
    changes = local_changes(Repo.open(root), base=base, staged=staged)
    s, warns = apply_repo_config(s, root)
    res.messages += warns
    if not changes.files:
        res.messages.append(f"nothing to review: no {'staged ' if staged else ''}changes against {changes.base}")
        return res, changes
    cfg = s.review.model_copy(update={"guide": False, "incremental": False})
    llm = make_llm(s)
    title = changes.commits[0] if changes.commits else changes.branch
    desc = "Commits on this branch:\n" + "\n".join(f"- {c}" for c in changes.commits) if changes.commits else ""
    kit = review_tools(s)
    try:
        res.review = ReviewEngine(cfg, llm, root, extra_tools=kit.tools).run(changes.files, title=title,
                                                                              description=desc)
    finally:
        kit.close()
    res.usage = llm.usage.as_dict()
    if _fails(res.review.max_severity(), s.output.fail_on):
        res.exit_code = 1
    return res, changes


def threads_flow(s: Settings, *, repo_path: str | None = None) -> FlowResult:
    """Only the reviewer-thread check (no review, nothing posted). Exit 1 if any thread still looks open."""
    res = FlowResult()
    gl = gitlab_client(s)
    project, iid = require_project(s), require_mr(s)
    ctx = load_mr(gl, project, iid)
    repo, temp = open_or_clone(s, ctx.project, repo_path=repo_path, mr_iid=iid)
    try:
        repo.checkout_mr_head(ctx.head_sha, iid)
        res.threads = check_threads(gl, ctx.project["id"], iid, repo, make_llm(s), bot_id=gl.current_user().get("id"),
                                    head_sha=ctx.head_sha, mr_web_url=ctx.mr.get("web_url", ""),
                                    max_threads=s.review.max_human_threads)
        if any(c.status == "open" for c in res.threads):
            res.exit_code = 1
        return res
    finally:
        if temp:
            repo.cleanup()
        gl.close()



# ================================================================================================ scan / fix
def ecr_scanner(s: Settings):
    from .ecr import ECRScanner

    return ECRScanner(s.ecr)


def load_scan_report(path: str | Path, s: Settings | None = None, root: Path | None = None):
    """Load a previous mrsentry report, or an OSV-Scanner / Trivy / Grype JSON report (auto-detected)."""
    import json

    from .ecr import ScanResult, filter_findings
    from .ecr.importers import detect_format, load_external_report
    from .errors import ConfigError

    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read scan report {path}: {e}") from e
    if detect_format(data) != "mrsentry":
        scan = load_external_report(path, name=os.environ.get("CI_PROJECT_NAME", "") or (root.name if root else ""),
                                    root=root)
        if s is not None:
            filter_findings(scan, s.ecr)
        return scan
    scan_json = data.get("scan") if "scan" in data else data
    if not scan_json:
        raise ConfigError(f"{path} contains no scan section")
    return ScanResult.from_json(scan_json)


def source_scan(s: Settings, repo_root: Path):
    """Scan the checkout with OSV-Scanner (installing the pinned build if needed) and apply the ecr.* filters."""
    from .ecr import filter_findings
    from .ecr.importers import parse_osv, result_from
    from .scanners import osv_source_scan

    data = osv_source_scan(repo_root)
    name = (os.environ.get("CI_PROJECT_NAME", "") or (s.gitlab.project or "").rstrip("/").rsplit("/", 1)[-1]
            or repo_root.name)
    scan = result_from("osv", parse_osv(data, repo_root), label="source scan", name=name)
    filter_findings(scan, s.ecr)
    return scan


def latest_versions(scan, s: Settings) -> dict[str, str]:
    """Newest release of each vulnerable package, from the public registries. Best effort, no model involved."""
    from .fix.registry import Registry

    pkgs = sorted({(v.ecosystem, v.package) for v in scan.vulnerabilities
                   if v.ecosystem in ("maven", "npm", "pypi")})
    out: dict[str, str] = {}
    if not pkgs:
        return out
    from .steps import step

    step("registry", "checking public registries (no LLM) for the newest release of %d vulnerable package(s), "
         "because a model's own knowledge of versions is out of date", len(pkgs[:60]))
    reg = Registry(s.fix.registry_mirrors, timeout=8.0)
    try:
        for eco, pkg in pkgs[:60]:
            ver = reg.latest(eco, pkg)
            if ver:
                out[f"{eco}:{pkg}"] = ver
    except Exception as e:  # never fail a scan because a registry was unreachable
        log.debug("latest-version lookup stopped: %s", e)
    finally:
        reg.close()
    return out


class ToolKit:
    """Extra tools for the reviewing model, and whatever must be closed when the run ends."""

    def __init__(self) -> None:
        self.tools: list = []
        self.errors: list[str] = []
        self._closers: list = []

    def close(self) -> None:
        for c in self._closers:
            try:
                c()
            except Exception as e:  # never fail a run while cleaning up
                log.debug("tool cleanup failed: %s", e)


def review_tools(s: Settings) -> ToolKit:
    """The online tools and the allowlisted external MCP tools the reviewing model may call."""
    from .mcp_client import McpBridge
    from .steps import step
    from .tools.online import online_tools

    kit = ToolKit()
    if not s.review.agent.enabled:
        return kit
    jira = jira_client(s.issues) if "tickets" in s.mcp.internal else None
    if jira:
        kit._closers.append(jira.close)
    kit.tools = online_tools(s, jira)
    bridge = McpBridge(s.mcp.servers)
    kit._closers.append(bridge.close)
    kit.tools += bridge.start()
    kit.errors = bridge.errors
    if kit.tools:
        step("tools", "besides the read-only repo tools, the model can call: %s", ", ".join(t.name for t in kit.tools))
    return kit


def _log_mapping(scan, graphs) -> None:
    from .steps import step

    step("map", "build files read: %s", ", ".join(sorted({g.manifest for g in graphs})) or "none found")
    m = scan.mapping
    for x in m.mappings:
        from .deps.versions import Ver

        fixed = sorted({c for v in x.vulns for c in (v.fixed_version or "").replace(" ", "").split(",") if c},
                       key=Ver)
        more = f" (+{len(fixed) - 4} more)" if len(fixed) > 4 else ""
        fixed = fixed[:4]
        if x.direct:
            where = "a direct dependency"
        elif x.paths:
            where = "pulled in by " + " > ".join(n.name for n in x.paths[0][:-1][-2:]) if len(x.paths[0]) > 1 \
                else "a transitive dependency"
        else:
            where = "transitive (parent not traced)"
        step("map", "%s %s: %d vulnerabilit(ies) (%s), %s; fixed in %s; chosen target: %s%s", x.package,
             x.installed, len(x.vulns), ", ".join(x.ids[:3]), where,
             (", ".join(fixed) + more) if fixed else "no fixed version known",
             x.target_version or "none", f" ({x.note})" if x.note else "")
    for x in m.unmapped:
        step("map", "%s %s: not found in any build file (%s)", x.package, x.installed, x.note)


def scan_and_map(s: Settings, repo_root: Path | None, image: str | None = None, scan_report: str | None = None,
                 use_source_scan: bool = False):
    """Run the ECR scan, scan the source with OSV-Scanner, or load a report; map findings to code dependencies."""
    from .deps import discover, map_vulnerabilities

    if use_source_scan:
        if repo_root is None:
            raise ConfigError("--source-scan needs a repository checkout (--repo-path)")
        scan = source_scan(s, repo_root)
    elif scan_report:
        scan = load_scan_report(scan_report, s, repo_root)
    else:
        scan = ecr_scanner(s).scan(image or s.ecr.image)
    if repo_root is not None:
        graphs, notes = discover(repo_root, env_keep=set(s.fix.build_env_passthrough))
        scan.mapping = map_vulnerabilities(scan.vulnerabilities, graphs, allow_major=s.fix.allow_major_upgrades)
        scan.mapping.notes += notes
        _log_mapping(scan, graphs)
    if s.ecr.lookup_latest:
        scan.latest = latest_versions(scan, s)
        if repo_root is not None:
            from .deps.images import check_images, find_images

            try:
                scan.images = check_images(find_images(repo_root), allow_major=s.fix.allow_major_upgrades)
            except Exception as e:  # image tags are a bonus; never fail the scan over them
                log.debug("image check skipped: %s", e)
    return scan


def scan_flow(s: Settings, *, repo_path: str | None = None, image: str | None = None,
              scan_report: str | None = None, source_scan: bool = False) -> FlowResult:
    """Standalone scan: report only (optionally against a local checkout for dependency mapping)."""
    res = FlowResult()
    root = Path(repo_path).resolve() if repo_path else None
    scan = scan_and_map(s, root, image, scan_report, source_scan)
    res.scan = scan
    md = scan.to_markdown()
    res.artifacts = write_artifacts(s.output.dir, s.output.formats, scan=scan.to_json(), overview_md=md,
                                    dotenv=scan.dotenv())
    if _fails(scan.max_severity(), s.output.fail_on):
        res.exit_code = 1
    return res


def apply_image_updates(s: Settings, root: Path, scan, fix) -> None:
    """Bump newer image tags in the working tree so they ride along in the same fix MR."""
    import hashlib

    from .deps.images import apply_updates
    from .fix import VerifyOutcome

    ups = [i for i in scan.images if i.newer] if s.fix.update_images else []
    if not ups:
        return
    files = apply_updates(root, ups)
    if not files:
        return
    fix.image_updates = ups
    fix.changed_files += [f for f in files if f not in fix.changed_files]
    fix.fingerprint = hashlib.sha1((fix.fingerprint + "|".join(f"{i.ref}>{i.newer}" for i in ups)).encode()
                                   ).hexdigest()[:12]
    if fix.nothing_to_do:
        fix.nothing_to_do = False
        fix.verify = VerifyOutcome(ok=True)   # tag-only change: there is no dependency graph to re-resolve


def fix_flow(s: Settings, *, mode: str | None = None, repo_path: str | None = None,
             image: str | None = None, scan_report: str | None = None, source_scan: bool = False) -> FlowResult:
    from .fix import run_fix
    from .fix.deliver import deliver_existing_mr, deliver_new_mr

    mode = mode or s.fix.mode
    res = FlowResult()
    gl = gitlab_client(s)
    project = gl.project(require_project(s))
    ctx = None
    if mode == "existing-mr":
        iid = require_mr(s)
        ctx = load_mr(gl, project["id"], iid)
        if ctx.mr.get("state") != "opened":
            res.messages.append(f"MR !{iid} is {ctx.mr.get('state')}; nothing to do")
            return res
        repo, temp = open_or_clone(s, project, repo_path=repo_path, mr_iid=iid)
    else:
        repo, temp = open_or_clone(s, project, repo_path=repo_path, ref=s.fix.target_branch or None)
    try:
        if mode == "existing-mr":
            assert ctx is not None
            repo.checkout_mr_head(ctx.head_sha, ctx.mr["iid"])
            expected_head = ctx.head_sha
        else:
            base = s.fix.target_branch or project.get("default_branch") or "main"
            repo.checkout_branch_head(base)
            expected_head = repo.head_sha()
        if not repo.is_clean():
            from .errors import GitError

            raise GitError("working tree is not clean; refusing to build a fix on top of local changes")
        scan = scan_and_map(s, repo.path, image, scan_report, source_scan)
        res.scan = scan
        if mode == "existing-mr" and head_is_bot_fix(repo):
            from .fix import fix_fingerprint

            fp = fix_fingerprint(scan.mapping.fixable()) if scan.mapping else ""
            if fp and f"Mrsentry-Fix: {fp}" in repo.last_commit_message():
                res.messages.append("head commit is already the mrsentry fix for this vulnerability set; skipping")
                return res
        llm = make_llm(s) if s.fix.allow_llm_repair else None
        fix = run_fix(repo.path, scan, s, llm)
        res.fix = fix
        apply_image_updates(s, repo.path, scan, fix)
        if fix.nothing_to_do:
            res.messages.append("no automatically fixable vulnerabilities")
        elif mode == "existing-mr":
            assert ctx is not None
            fix.delivered = deliver_existing_mr(gl, project, ctx.mr, repo, fix, scan, s, expected_head=expected_head)
        else:
            fix.delivered = deliver_new_mr(gl, project, repo, fix, scan, s)
        if s.notify.fix and not s.dry_run:
            from .fix.outcome import build_outcome
            from .notify import fix_alert

            link = fix.delivered if (fix.delivered or "").startswith("http") else ""
            alert = fix_alert(s.notify, project=s.gitlab.project or scan.repository,
                              outcome=build_outcome(fix, scan, allow_major=s.fix.allow_major_upgrades),
                              mr_url=link, verified=bool(fix.verify and fix.verify.ok),
                              needs_human=s.fix.draft_mr, images=fix.image_updates)
            note = notify(s.notify, alert)
            if note:
                res.messages.append(note)
        res.artifacts = write_artifacts(
            s.output.dir, s.output.formats, scan=scan.to_json(), overview_md=scan.to_markdown(),
            dotenv={**scan.dotenv(), "MRSENTRY_FIX_DELIVERED": fix.delivered or "",
                    "MRSENTRY_FIX_VERIFIED": str(bool(fix.verify and fix.verify.ok)).lower()},
            extra={"fix": _fix_json(fix)})
        if fix.verify is not None and not fix.verify.ok and not fix.nothing_to_do:
            res.messages.append("fix delivered but verification failed (MR marked needs-human)")
        return res
    finally:
        if temp:
            repo.cleanup()
        gl.close()


def _fix_json(fix) -> dict:
    return {"fingerprint": fix.fingerprint, "mode": fix.mode, "delivered": fix.delivered, "commit": fix.commit_sha,
            "changes": [vars(c) for c in fix.changes], "changed_files": fix.changed_files, "skipped": fix.skipped,
            "verified": bool(fix.verify and fix.verify.ok), "repaired": fix.repaired,
            "remaining": fix.verify.remaining if fix.verify else [],
            "verify_failures": [c for c, _, _ in fix.verify.command_failures] if fix.verify else []}


# ================================================================================================ orchestration
CHILD_FIX = """# generated by mrsentry
{include}mrsentry:fix:
{extends}  image: {image}
  stage: test
{runner}  variables:
    GIT_DEPTH: "0"
    MRSENTRY_GITLAB__PROJECT: "{project}"
    MRSENTRY_GITLAB__MR_IID: "{iid}"
  needs:
    - pipeline: "{parent_pipeline}"
      job: "{parent_job}"
      artifacts: true
  script:
    # reuses the parent job's scan report: no AWS credentials needed here, same findings as the review
    - mrsentry fix --mode existing-mr --scan-report mrsentry-out/mrsentry-report.json
  artifacts:
    when: always
    paths: [mrsentry-out/]
    reports:
      dotenv: mrsentry-out/mrsentry.env
{when}"""
CHILD_NOOP = """# generated by mrsentry: nothing to fix
mrsentry:no-fix-needed:
  image: {image}
  stage: test
{runner}  variables:
    GIT_STRATEGY: none
  script:
    - echo "{reason}"
"""


def _child_runner_yaml(tags: str = "", before_script: str = "") -> str:
    """`tags:` and `before_script:` for generated jobs: a child pipeline doesn't inherit the parent's `default:`."""
    out = ""
    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    if tag_list:
        out += "  tags:\n" + "".join(f"    - {json.dumps(t)}\n" for t in tag_list)
    steps = [ln for ln in before_script.splitlines() if ln.strip()]
    if steps:
        out += "  before_script:\n" + "".join(f"    - {json.dumps(ln)}\n" for ln in steps)
    return out


def _child_include_yaml(include: str = "", extends: str = "") -> tuple[str, str]:
    """`include:` (YAML list or single mapping) and `extends:` so the fix job can reuse a hidden job from your CI
    library, e.g. one that sets up OIDC and private registries."""
    inc = ""
    if include.strip():
        try:
            entries = yaml.safe_load(include)
        except yaml.YAMLError as e:
            raise ConfigError(f"MRSENTRY_CHILD_INCLUDE is not valid YAML: {e}") from e
        entries = entries if isinstance(entries, list) else [entries]
        inc = "include:\n" + "".join(f"  - {json.dumps(e)}\n" for e in entries)
    ext = f"  extends: {json.dumps(extends.strip())}\n" if extends.strip() else ""
    return inc, ext


def child_pipeline_yaml(scan, *, head_is_fix: bool, fix_enabled: bool, image: str, when: str,
                        project: str | int = "", iid: int = 0, parent_pipeline: str = "",
                        parent_job: str = "mrsentry:review", tags: str = "", before_script: str = "",
                        include: str = "", extends: str = "") -> str:
    runner = _child_runner_yaml(tags, before_script)
    fixable = scan is not None and scan.fixable_count() > 0
    if not fixable or head_is_fix or not fix_enabled:
        reason = ("head commit is an mrsentry fix" if head_is_fix else
                  "fix disabled" if not fix_enabled else "no fixable High/Critical vulnerabilities")
        return CHILD_NOOP.format(image=image, reason=reason, runner=runner)
    w = "  when: manual\n  allow_failure: true\n" if when == "manual" else ""
    inc, ext = _child_include_yaml(include, extends)
    return CHILD_FIX.format(image=image, when=w, project=project, iid=iid, parent_pipeline=parent_pipeline,
                            parent_job=parent_job, runner=runner, include=inc, extends=ext)


def run_mr_flow(s: Settings, *, repo_path: str | None = None, image: str | None = None,
                child_image: str = "", fix_when: str = "on_success",
                source_scan: bool = False) -> FlowResult:
    """MR pipeline: (optional) ECR scan + mapping against the MR head, AI review, overview, child fix pipeline."""
    import os

    image = image or s.ecr.image
    scan = None
    repo_dir = repo_path
    head_fix = False
    temp_repo = None
    if image and s.ecr.enabled:
        gl = gitlab_client(s)
        try:
            project = gl.project(require_project(s))
            ctx = load_mr(gl, project["id"], require_mr(s))
            repo, temp = open_or_clone(s, project, repo_path=repo_path, mr_iid=ctx.mr["iid"])
            repo.checkout_mr_head(ctx.head_sha, ctx.mr["iid"])
            head_fix = head_is_bot_fix(repo)
            scan = scan_and_map(s, repo.path, image)
            repo_dir = str(repo.path)
            temp_repo = repo if temp else None
        finally:
            gl.close()
    try:
        res = review_flow(s, repo_path=repo_dir, scan_result=scan, source_scan_repo=source_scan)
    finally:
        if temp_repo is not None:
            temp_repo.cleanup()
    res.scan = scan
    child = child_pipeline_yaml(scan, head_is_fix=head_fix, fix_enabled=s.fix.enabled,
                                image=child_image or os.environ.get("MRSENTRY_IMAGE", "mrsentry:full"),
                                when=fix_when, project=s.gitlab.project, iid=s.gitlab.mr_iid,
                                parent_pipeline=os.environ.get("CI_PIPELINE_ID", ""),
                                parent_job=os.environ.get("CI_JOB_NAME", "mrsentry:review"),
                                tags=os.environ.get("MRSENTRY_CHILD_TAGS", ""),
                                before_script=os.environ.get("MRSENTRY_CHILD_BEFORE_SCRIPT", ""),
                                include=os.environ.get("MRSENTRY_CHILD_INCLUDE", ""),
                                extends=os.environ.get("MRSENTRY_CHILD_EXTENDS", ""))
    out = Path(s.output.dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "fix-pipeline.yml").write_text(child)
    res.artifacts.append(out / "fix-pipeline.yml")
    if scan is not None and _fails(scan.max_severity(), s.output.fail_on):
        res.exit_code = 1
    return res


def run_scheduled_flow(s: Settings, *, repo_path: str | None = None, image: str | None = None) -> FlowResult:
    """Scheduled pipeline: no review; scan the latest image and open/refresh a fix MR, then send a digest."""
    res = fix_flow(s, mode="new-mr", repo_path=repo_path, image=image)
    if s.notify.scheduled and res.scan is not None and not s.dry_run:
        alert = scheduled_alert(s.notify, project=s.gitlab.project, scan=res.scan,
                                delivered=res.fix.delivered if res.fix is not None else "")
        note = notify(s.notify, alert)
        if note:
            res.messages.append(note)
    return res
