"""Run context: builds clients, resolves the MR, prepares the clone. Shared by all flows."""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from .config import Settings
from .diff import FileDiff, from_gitlab_change, parse_unified
from .errors import ConfigError, GitError
from .gitlab import GitLabClient
from .llm import LLM
from .repo import Repo

log = logging.getLogger(__name__)
FIX_TRAILER = "Mrsentry-Fix:"


def gitlab_client(s: Settings) -> GitLabClient:
    verify: bool | str = s.gitlab.ca_bundle or s.gitlab.verify_ssl
    return GitLabClient(s.gitlab.url, s.gitlab.token, verify=verify, timeout=s.gitlab.timeout_s,
                        max_retries=s.gitlab.max_retries)


def make_llm(s: Settings, out_dir: Path | None = None) -> LLM:
    base = Path(out_dir or s.output.dir)
    return LLM(s.llm, transcript_dir=base / "llm-transcripts" if s.output.save_llm_transcripts else None,
               audit_dir=base / "tool-audit" if s.output.save_tool_audit else None)


def require_project(s: Settings) -> str:
    if not s.gitlab.project:
        raise ConfigError("GitLab project is not set (--project / gitlab.project / CI_PROJECT_ID)")
    return s.gitlab.project


def require_mr(s: Settings) -> int:
    if not s.gitlab.mr_iid:
        raise ConfigError("merge request IID is not set (--mr / gitlab.mr_iid / CI_MERGE_REQUEST_IID)")
    return s.gitlab.mr_iid


def parse_mr_url(url: str, configured_base: str = "") -> tuple[str, str, int]:
    """https://gitlab.x/group/sub/proj/-/merge_requests/12 -> (base_url, 'group/sub/proj', 12).

    If GitLab is served under a relative root (https://x/gitlab), pass `configured_base` to strip it.
    """
    import re
    from urllib.parse import urlsplit

    m = re.match(r"^(.+?)/-/merge_requests/(\d+)", url.strip())
    if not m:
        raise ConfigError(f"not a GitLab MR URL: {url}")
    parts = urlsplit(m.group(1))
    if not parts.scheme or not parts.netloc:
        raise ConfigError(f"not a GitLab MR URL: {url}")
    base = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.strip("/")
    if configured_base:
        cb = urlsplit(configured_base)
        prefix = cb.path.strip("/")
        if cb.netloc == parts.netloc and prefix and path.startswith(prefix + "/"):
            base, path = configured_base.rstrip("/"), path[len(prefix) + 1:]
    return base, path, int(m.group(2))


def open_or_clone(s: Settings, project: dict, *, repo_path: str | None, ref: str | None = None,
                  mr_iid: int | None = None) -> tuple[Repo, bool]:
    """Return (repo, is_temporary). Reuse the CI checkout when it is the same project."""
    kw = {"token": s.gitlab.token, "ssl_verify": s.gitlab.verify_ssl, "ca_bundle": s.gitlab.ca_bundle}
    candidate = repo_path or (os.environ.get("CI_PROJECT_DIR") if
                              str(os.environ.get("CI_PROJECT_ID", "")) == str(project.get("id")) else None)
    if candidate and (Path(candidate) / ".git").exists():
        repo = Repo.open(candidate, **kw)
        if project.get("http_url_to_repo"):
            repo.use_clean_remote(project["http_url_to_repo"])
        return repo, False
    url = project.get("http_url_to_repo")
    if not url:
        raise GitError("project has no http_url_to_repo")
    fetch_ref = f"refs/merge-requests/{mr_iid}/head" if mr_iid else (ref or project.get("default_branch"))
    log.info("cloning %s (%s)", project.get("path_with_namespace"), fetch_ref)
    return Repo.clone(url, token=s.gitlab.token, ssl_verify=s.gitlab.verify_ssl, ca_bundle=s.gitlab.ca_bundle,
                      ref=fetch_ref), True


@dataclass
class MRContext:
    project: dict
    mr: dict
    refs: dict[str, str]
    files: list[FileDiff] = field(default_factory=list)

    @property
    def head_sha(self) -> str:
        return self.refs["head_sha"]


VERSION_WAIT_S = 60.0


def load_mr(gl: GitLabClient, project: str | int, iid: int) -> MRContext:
    proj = gl.project(project)
    mr = gl.mr(proj["id"], iid)
    versions = gl.mr_versions(proj["id"], iid)
    # Right after a push GitLab updates the MR's sha first and computes the new diff version asynchronously.
    deadline = time.monotonic() + VERSION_WAIT_S
    while mr.get("sha") and (not versions or versions[0]["head_commit_sha"] != mr["sha"]) \
            and time.monotonic() < deadline:
        time.sleep(2)
        mr = gl.mr(proj["id"], iid)
        versions = gl.mr_versions(proj["id"], iid)
    if versions:
        v = versions[0]
        refs = {"base_sha": v["base_commit_sha"], "start_sha": v["start_commit_sha"],
                "head_sha": v["head_commit_sha"]}
    else:
        dr = mr.get("diff_refs") or {}
        if not dr.get("head_sha"):
            raise GitError("MR has no diff refs yet (still preparing?)")
        refs = {"base_sha": dr["base_sha"], "start_sha": dr["start_sha"], "head_sha": dr["head_sha"]}
    changes = gl.mr_diffs(proj["id"], iid)
    files = [from_gitlab_change(c) for c in changes]
    for fd, c in zip(files, changes, strict=False):
        fd.binary = not c.get("diff") and not (c.get("too_large") or c.get("collapsed"))
        if c.get("too_large") or c.get("collapsed"):
            fd.binary = False
            fd.raw = "__LOCAL__"  # fill from local git
    return MRContext(proj, mr, refs, files)


def fill_local_diffs(repo: Repo, ctx: MRContext) -> None:
    """GitLab truncates big diffs; recompute those from the clone so nothing is silently skipped."""
    need = [fd for fd in ctx.files if fd.raw == "__LOCAL__"]
    if not need:
        return
    text = repo.diff(ctx.refs["base_sha"], ctx.refs["head_sha"], [fd.new_path for fd in need])
    local = {f.new_path: f for f in parse_unified(text)}
    for fd in need:
        lf = local.get(fd.new_path)
        if lf:
            fd.hunks = lf.hunks
            fd.raw = lf.raw
        else:
            fd.raw = ""


def head_is_bot_fix(repo: Repo) -> bool:
    try:
        return FIX_TRAILER in repo.last_commit_message()
    except GitError:
        return False
