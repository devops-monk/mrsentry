"""Deliver a fix: new MR (idempotent per CVE set) or a commit pushed into an existing MR."""

from __future__ import annotations

import logging
import re

from ..config import Settings
from ..ecr import ScanResult
from ..errors import GitError, GitLabError, HeadMovedError
from ..gitlab import GitLabClient
from ..repo import Repo
from ..report.security import scan_markdown
from ..steps import step
from . import FixResult
from .outcome import build_outcome, outcome_markdown

log = logging.getLogger(__name__)
FIX_MARK = "<!-- mrsentry:fix fp={fp} -->"


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:40] or "image"


def _target(scan: ScanResult) -> str:
    if scan.kind == "source":
        return f"`{scan.repository}`"
    return f"image `{scan.repository}:{scan.tag}`"


def _scan_origin(scan: ScanResult) -> str:
    if scan.kind == "source":
        return f"imported {scan.source} report"
    return f"ECR scanning: {scan.profile.describe()}"


def commit_message(res: FixResult, scan: ScanResult) -> str:
    n = len({i for c in res.changes for i in c.ids})
    lines = [f"fix(security): remediate {n} vulnerabilities in {scan.repository}" if n else
             f"chore(deps): update container image tags in {scan.repository}", ""]
    for c in res.changes:
        lines.append(f"- {c.package} {c.from_version or '?'} -> {c.to_version} ({c.kind}; {c.because()})")
    for i in res.image_updates:
        lines.append(f"- image {i.repo} {i.tag} -> {i.newer} ({i.file})")
    lines += ["", f"Image: {scan.image_uri}", "", f"Mrsentry-Fix: {res.fingerprint}"]
    return "\n".join(lines)


def mr_description(res: FixResult, scan: ScanResult, extra: str = "", *, allow_major: bool = False) -> str:
    kinds = {"direct": "direct upgrade", "pin": "pinned transitive", "parent": "upgraded parent"}
    lines = [f"## 🛡️ mrsentry: {'dependency' if scan.kind == 'source' else 'container'} vulnerability fix", "",
             f"Remediates **High/Critical** findings for {_target(scan)} "
             f"({_scan_origin(scan)}, source `{scan.source}`).", "",
             "| Package | From → To | How | Fixes |", "|---|---|---|---|"]
    for c in res.changes:
        how = kinds.get(c.kind, c.kind) + (f" (brings `{c.via}` to a fixed version)" if c.via else "")
        lines.append(f"| `{c.package}` | {c.from_version or '—'} → **{c.to_version}** | {how} | {c.because()} |")
    lines += ["", *outcome_markdown(build_outcome(res, scan, allow_major=allow_major)), ""]
    if res.image_updates:
        lines += ["### 🐳 Container image tags updated", "", "| Image | From → To | File |", "|---|---|---|"]
        lines += [f"| `{i.repo}` | {i.tag} → **{i.newer}** | `{i.file}:{i.line}` |" for i in res.image_updates]
        lines += ["", "<sub>Tags only: same flavour and major version. Image contents are not scanned.</sub>", ""]
    v = res.verify
    if v is None:
        lines.append("⚪ Verification not run.")
    elif v.ok and not res.changes:
        lines.append("⚪ Image tags only: there is no dependency graph to re-resolve or build to run.")
    elif v.ok:
        lines.append("✅ **Verified**: dependency graph re-resolved, target versions confirmed"
                     + (", build/tests passed." if not v.command_failures else "."))
    else:
        if v.remaining:
            lines.append("⚠️ Still resolving vulnerable versions: " + ", ".join(f"`{r}`" for r in v.remaining))
        for cmd, pdir, out in v.command_failures:
            lines += [f"❌ `{cmd}` failed in `{pdir or '.'}`:", "", "<details><summary>output</summary>", "",
                      "```", out[-3000:], "```", "</details>"]
    if res.repaired:
        lines += ["", f"🤖 Build was repaired by the AI after the upgrade: {res.repair_summary}"]
    elif res.repair_summary:
        lines += ["", f"🤖 AI repair attempted but did not succeed: {res.repair_summary}"]
    if res.skipped:
        lines += ["", "<details><summary>Not fixed automatically</summary>", ""]
        lines += [f"- {s}" for s in res.skipped[:40]]
        lines += ["", "</details>"]
    lines += ["", scan_markdown(scan, max_rows=20), ""]
    if extra:
        lines += [extra, ""]
    lines.append(FIX_MARK.format(fp=res.fingerprint))
    return "\n".join(lines)


def _title(res: FixResult, scan: ScanResult, needs_human: bool) -> str:
    ids = sorted({i for c in res.changes for i in c.ids})
    if not res.changes and res.image_updates:
        return ("Draft: " if needs_human else "") + f"Update {len(res.image_updates)} container image tag(s)"
    t = f"Security: upgrade {len(res.changes)} dependenc{'y' if len(res.changes) == 1 else 'ies'} " \
        f"({', '.join(ids[:3])}{'…' if len(ids) > 3 else ''})"
    return ("Draft: " if needs_human else "") + t


def deliver_new_mr(gl: GitLabClient, project: dict, repo: Repo, res: FixResult, scan: ScanResult, s: Settings,
                   *, target_branch: str | None = None) -> str:
    cfg = s.fix
    base = target_branch or cfg.target_branch or project.get("default_branch") or "main"
    family = f"{cfg.branch_prefix}/{_slug(scan.repository)}"
    branch = f"{family}-{res.fingerprint}"
    needs_human = cfg.draft_mr or not (res.verify and res.verify.ok)
    title = _title(res, scan, needs_human)
    desc = mr_description(res, scan, allow_major=s.fix.allow_major_upgrades)
    labels = list(cfg.labels) + (["mrsentry::needs-human"] if needs_human else [])
    if s.dry_run:
        return f"(dry-run) would open MR {branch} -> {base}"
    repo.git("checkout", "-q", "-B", branch)
    res.commit_sha = repo.commit(commit_message(res, scan), res.changed_files, cfg.commit_author_name,
                                 cfg.commit_author_email)
    step("deliver", "committed %s and pushing branch %s (a branch owned by mrsentry)", res.commit_sha[:10], branch)
    repo.push(f"HEAD:refs/heads/{branch}", force=True)  # bot-owned branch
    pid = project["id"]
    existing = gl.list_mrs(pid, state="opened", source_branch=branch)
    if existing:
        mr = gl.update_mr(pid, existing[0]["iid"], title=title, description=desc, labels=",".join(labels))
    else:
        mr = gl.create_mr(pid, source_branch=branch, target_branch=base, title=title, description=desc,
                          labels=",".join(labels), remove_source_branch=True, squash=False)
    # Close older fix MRs for the same image that this one supersedes.
    for old in gl.list_mrs(pid, state="opened"):
        sb = old.get("source_branch", "")
        if sb.startswith(family + "-") and sb != branch:
            try:
                gl.create_note(pid, old["iid"], f"Superseded by !{mr.get('iid')} (newer vulnerability set).")
                gl.update_mr(pid, old["iid"], state_event="close")
            except GitLabError as e:
                log.warning("could not close superseded MR !%s: %s", old.get("iid"), e)
    return mr.get("web_url", "")


def deliver_existing_mr(gl: GitLabClient, project: dict, mr: dict, repo: Repo, res: FixResult, scan: ScanResult,
                        s: Settings, *, expected_head: str) -> str:
    cfg = s.fix
    pid, iid = project["id"], mr["iid"]
    source = mr["source_branch"]
    if s.dry_run:
        return f"(dry-run) would push fix commit to {source} (!{iid})"
    # Fork MRs: the bot normally cannot push to the fork -> post the patch for the author.
    if mr.get("source_project_id") != mr.get("target_project_id"):
        patch = repo.git("diff", "--", *res.changed_files)
        body = (f"🛡️ mrsentry found fixable vulnerabilities, but this MR comes from a fork so the fix cannot be "
                f"pushed. Apply this patch:\n\n<details><summary>patch</summary>\n\n```diff\n{patch[:60000]}\n```\n"
                f"</details>\n\n" + mr_description(res, scan, allow_major=s.fix.allow_major_upgrades))
        gl.create_note(pid, iid, body)
        return f"posted patch on !{iid} (fork MR)"
    protected = {b.get("name") for b in gl.protected_branches(pid)}
    current = gl.mr(pid, iid).get("sha")
    if current != expected_head:
        raise HeadMovedError(f"MR !{iid} head moved ({expected_head[:10]} -> {(current or '')[:10]}); re-run fix")
    if source in protected:
        url = deliver_new_mr(gl, project, repo, res, scan, s, target_branch=source)
        gl.create_note(pid, iid, f"🛡️ Source branch `{source}` is protected; opened {url} with the fix.")
        return url
    res.commit_sha = repo.commit(commit_message(res, scan), res.changed_files, cfg.commit_author_name,
                                 cfg.commit_author_email)
    step("deliver", "committed %s and pushing it to the MR's own branch %s", res.commit_sha[:10], source)
    try:
        repo.push(f"HEAD:refs/heads/{source}")
    except GitError as e:
        if "rejected" in str(e) or "non-fast-forward" in str(e) or "fetch first" in str(e):
            raise HeadMovedError(f"push to {source} rejected (branch moved); re-run fix") from e
        raise
    gl.create_note(pid, iid, f"🛡️ Pushed `{res.commit_sha[:10]}` to `{source}` fixing "
                             f"{len({i for c in res.changes for i in c.ids})} vulnerabilities.\n\n"
                   + mr_description(res, scan, allow_major=s.fix.allow_major_upgrades))
    try:
        gl.update_mr(pid, iid, add_labels=",".join(cfg.labels))
    except GitLabError:
        pass
    return mr.get("web_url", "")
