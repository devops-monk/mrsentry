"""Local review: the developer's branch (committed, uncommitted and untracked changes) against the base branch,
before anything is pushed. No GitLab access is needed. Also installs git hooks that run it."""

from __future__ import annotations

import shutil
import subprocess
import sys
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

import typer

from .diff import FileDiff, parse_unified
from .errors import GitError
from .repo import Repo

MAX_UNTRACKED = 200
MAX_UNTRACKED_BYTES = 1_000_000
HOOK_MARK = "# mrsentry-hook"
SEV_COLOR = {"critical": "red", "high": "red", "medium": "yellow", "low": "blue", "info": "white"}


@dataclass
class LocalChanges:
    files: list[FileDiff]
    base: str             # what we compared against, e.g. origin/main
    base_sha: str
    branch: str
    head_sha: str = ""
    commits: list[str] = field(default_factory=list)   # subjects of the commits since the base


def toplevel(path: str | Path = ".") -> Path:
    p = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=path, capture_output=True, text=True)
    if p.returncode != 0:
        raise GitError(f"{Path(path).resolve()} is not inside a git repository")
    return Path(p.stdout.strip())


def default_base(repo: Repo) -> str:
    head = repo.git("symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD", check=False).strip()
    if head:
        return head
    for cand in ("origin/main", "origin/master", "main", "master"):
        if repo.git("rev-parse", "--verify", "-q", f"{cand}^{{commit}}", check=False).strip():
            return cand
    raise GitError("cannot find a base branch (origin/main, main, ...); pass --base")


def _untracked(repo: Repo) -> list[FileDiff]:
    names = [n for n in repo.git("ls-files", "--others", "--exclude-standard", "-z").split("\0") if n]
    out: list[FileDiff] = []
    for name in names[:MAX_UNTRACKED]:
        p = repo.path / name
        if not p.is_file() or p.stat().st_size > MAX_UNTRACKED_BYTES:
            continue
        text = repo.git("diff", "--no-color", "--no-index", "--", "/dev/null", name, check=False)
        out += parse_unified(text)
    return out


def local_changes(repo: Repo, *, base: str = "", staged: bool = False) -> LocalChanges:
    base = base or default_base(repo)
    base_sha = repo.git("merge-base", base, "HEAD").strip()
    branch = repo.git("rev-parse", "--abbrev-ref", "HEAD", check=False).strip()
    if staged:
        files = parse_unified(repo.git("diff", "--cached", "--no-color", "--no-ext-diff", "-M"))
    else:  # merge base -> working tree: commits not on the base yet, plus uncommitted and new files
        files = parse_unified(repo.git("diff", "--no-color", "--no-ext-diff", "-M", base_sha)) + _untracked(repo)
    commits = [c for c in repo.git("log", "--format=%s", f"{base_sha}..HEAD", check=False).splitlines() if c]
    head = repo.git("rev-parse", "HEAD").strip()
    return LocalChanges(files, base, base_sha, branch, head, commits[:30])


# ---------------------------------------------------------------------------------------------- terminal output
def render_terminal(review, changes: LocalChanges, *, usage: dict | None = None) -> str:
    verdict = {"approve": "looks good", "comment": "minor issues",
               "request_changes": "changes requested"}.get(review.verdict, review.verdict)
    head = typer.style(f"mrsentry · {len(review.reviewed_files)} file(s) vs {changes.base} "
                       f"({changes.base_sha[:8]}) · {verdict}", bold=True)
    lines = [head, ""]
    for a in sorted(review.findings, key=lambda a: (a.finding.file, a.line or a.finding.start_line)):
        f = a.finding
        sev = typer.style(f"{f.severity.value.upper():8}", fg=SEV_COLOR[f.severity.value], bold=True)
        lines.append(f"{typer.style(f'{f.file}:{a.line or f.start_line}', bold=True)}  {sev} {f.category}  "
                     f"{f.title}")
        lines += textwrap.wrap(f.body.strip(), 100, initial_indent="    ", subsequent_indent="    ")
        if f.suggestion and f.suggestion.code.strip():
            lines.append("    Possible fix:")
            lines += ["      " + ln for ln in f.suggestion.code.rstrip("\n").splitlines()]
        lines.append("")
    if not review.findings:
        lines += ["No issues found.", ""]
    if review.summary:
        lines += textwrap.wrap(f"Summary: {review.summary.strip()}", 100) + [""]
    c = {k: v for k, v in review.counts().items() if v}
    tail = f"{len(review.findings)} finding(s)" + (f" ({', '.join(f'{k}={v}' for k, v in c.items())})" if c else "")
    if usage:
        tail += f" · tokens {usage.get('input_tokens', 0):,}/{usage.get('output_tokens', 0):,}"
        if usage.get("cost_usd"):
            tail += f" · ${usage['cost_usd']:.3f}"
    if review.skipped_files:
        tail += f" · {len(review.skipped_files)} file(s) skipped"
    lines.append(typer.style(tail, dim=True))
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------------- git hooks
HOOK_TEMPLATE = """#!/bin/sh
{mark} (remove with: mrsentry hook uninstall). Skip once with --no-verify.
MRSENTRY="${{MRSENTRY:-{exe}}}"
command -v "$MRSENTRY" >/dev/null 2>&1 || MRSENTRY=mrsentry
"$MRSENTRY" review --local{staged} --fail-on {fail_on}
code=$?
if [ "$code" -eq 1 ]; then
  echo "mrsentry: {fail_on} or worse findings above. Fix them, or skip once with: git {verb} --no-verify" >&2
  exit 1
fi
if [ "$code" -ne 0 ]; then
  echo "mrsentry: review did not run (exit $code); not blocking the {verb}" >&2
fi
exit 0
"""


def hook_path(repo_root: Path, kind: str) -> Path:
    p = subprocess.run(["git", "rev-parse", "--git-path", f"hooks/{kind}"], cwd=repo_root, capture_output=True,
                       text=True, check=True).stdout.strip()
    return (repo_root / p).resolve()


def install_hook(repo_root: Path, kind: str, *, fail_on: str, force: bool = False) -> Path:
    path = hook_path(repo_root, kind)
    if path.exists() and HOOK_MARK not in path.read_text(errors="replace") and not force:
        raise GitError(f"{path} already exists and was not written by mrsentry; use --force to replace it")
    exe = shutil.which("mrsentry") or str(Path(sys.argv[0]).resolve())
    verb = "commit" if kind == "pre-commit" else "push"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(HOOK_TEMPLATE.format(mark=HOOK_MARK, exe=exe, staged=" --staged" if kind == "pre-commit" else "",
                                         fail_on=fail_on, verb=verb))
    path.chmod(0o755)
    return path


def uninstall_hook(repo_root: Path, kind: str) -> bool:
    path = hook_path(repo_root, kind)
    if path.exists() and HOOK_MARK in path.read_text(errors="replace"):
        path.unlink()
        return True
    return False
