"""Git operations on a local clone. Credentials go through GIT_CONFIG_* env (never argv, never URLs)."""

from __future__ import annotations

import base64
import logging
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .errors import GitError, HeadMovedError

log = logging.getLogger(__name__)

STACK_MARKERS = {
    "maven": ["pom.xml"],
    "gradle": ["build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"],
    "npm": ["package-lock.json"],
    "yarn": ["yarn.lock"],
    "pnpm": ["pnpm-lock.yaml"],
    "node": ["package.json"],
    "poetry": ["poetry.lock"],
    "uv": ["uv.lock"],
    "pip": ["requirements.txt", "requirements.in"],
    "python": ["pyproject.toml", "setup.py", "setup.cfg"],
}

SKIP_DIRS = {".git", "node_modules", "target", "build", "dist", ".venv", "venv", "__pycache__", ".gradle",
             ".idea", ".mvn", "out", "coverage", ".next", ".tox"}


def strip_credentials(url: str) -> str:
    parts = urlsplit(url)
    if "@" in parts.netloc:
        parts = parts._replace(netloc=parts.netloc.split("@", 1)[1])
    return urlunsplit(parts)


@dataclass
class Repo:
    path: Path
    token: str = ""
    ssl_verify: bool = True
    ca_bundle: str = ""
    remote: str = "origin"

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["GIT_TERMINAL_PROMPT"] = "0"
        cfg: list[tuple[str, str]] = []
        if self.token:
            basic = base64.b64encode(f"oauth2:{self.token}".encode()).decode()
            cfg.append(("http.extraHeader", f"Authorization: Basic {basic}"))
        if not self.ssl_verify:
            cfg.append(("http.sslVerify", "false"))
        if self.ca_bundle:
            cfg.append(("http.sslCAInfo", self.ca_bundle))
        base = int(env.get("GIT_CONFIG_COUNT", "0") or 0)
        for i, (k, v) in enumerate(cfg):
            env[f"GIT_CONFIG_KEY_{base + i}"] = k
            env[f"GIT_CONFIG_VALUE_{base + i}"] = v
        if cfg:
            env["GIT_CONFIG_COUNT"] = str(base + len(cfg))
        return env

    def git(self, *args: str, check: bool = True, input: str | None = None, timeout: int = 600) -> str:
        try:
            p = subprocess.run(["git", *args], cwd=self.path, env=self._env(), capture_output=True, text=True,
                               input=input, timeout=timeout)
        except FileNotFoundError as e:
            raise GitError("git executable not found") from e
        except subprocess.TimeoutExpired as e:
            raise GitError(f"git {args[0]} timed out") from e
        if check and p.returncode != 0:
            raise GitError(f"git {' '.join(args[:2])} failed: {self._scrub(p.stderr.strip())[:800]}")
        return p.stdout

    def _scrub(self, s: str) -> str:
        return s.replace(self.token, "***") if self.token else s

    # --- clone / fetch ---------------------------------------------------------------------------------------
    @classmethod
    def clone(cls, url: str, dest: Path | None = None, *, token: str = "", ssl_verify: bool = True,
              ca_bundle: str = "", ref: str | None = None) -> Repo:
        dest = dest or Path(tempfile.mkdtemp(prefix="mrsentry-"))
        dest.mkdir(parents=True, exist_ok=True)
        repo = cls(dest, token=token, ssl_verify=ssl_verify, ca_bundle=ca_bundle)
        repo.git("init", "-q")
        repo.git("remote", "add", "origin", strip_credentials(url))
        if ref:
            repo.git("fetch", "-q", "--filter=blob:none", "origin", ref)
            repo.git("checkout", "-q", "FETCH_HEAD")
        return repo

    @classmethod
    def open(cls, path: str | Path, **kw) -> Repo:
        p = Path(path).resolve()
        if not (p / ".git").exists():
            raise GitError(f"{p} is not a git repository")
        return cls(p, **kw)

    def head_sha(self) -> str:
        return self.git("rev-parse", "HEAD").strip()

    def has_commit(self, sha: str) -> bool:
        return subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"], cwd=self.path,
                              capture_output=True).returncode == 0

    def ensure_commits(self, *shas: str, mr_iid: int | None = None) -> None:
        missing = [s for s in shas if s and not self.has_commit(s)]
        if not missing:
            return
        refspecs = list(missing)
        if mr_iid:
            refspecs.append(f"refs/merge-requests/{mr_iid}/head")
        # Unshallow enough history to compute merge-base diffs.
        if (self.path / ".git" / "shallow").exists():
            self.git("fetch", "-q", "--unshallow", self.remote, check=False)
        self.git("fetch", "-q", "--filter=blob:none", self.remote, *refspecs, check=False)
        still = [s for s in shas if s and not self.has_commit(s)]
        if still:
            raise GitError(f"commits not reachable after fetch: {', '.join(s[:10] for s in still)}")

    def checkout_mr_head(self, head_sha: str, mr_iid: int) -> None:
        if self.head_sha() == head_sha:
            return
        self.ensure_commits(head_sha, mr_iid=mr_iid)
        self.git("checkout", "-q", "--detach", head_sha)
        if self.head_sha() != head_sha:
            raise HeadMovedError("checked-out HEAD does not match MR head_sha")

    def diff(self, base: str, head: str, paths: list[str] | None = None, context: int = 3) -> str:
        args = ["diff", "--no-color", "--no-ext-diff", f"-U{context}", "-M", f"{base}", f"{head}"]
        if paths:
            args += ["--", *paths]
        return self.git(*args)

    def show_file(self, sha: str, path: str) -> str | None:
        out = subprocess.run(["git", "show", f"{sha}:{path}"], cwd=self.path, capture_output=True)
        if out.returncode != 0:
            return None
        try:
            return out.stdout.decode()
        except UnicodeDecodeError:
            return None

    def read_text(self, rel: str) -> str | None:
        p = (self.path / rel).resolve()
        if not p.is_relative_to(self.path) or not p.is_file():
            return None
        try:
            return p.read_text()
        except (UnicodeDecodeError, OSError):
            return None

    # --- write ops -------------------------------------------------------------------------------------------
    def create_branch(self, name: str, start: str = "HEAD") -> None:
        self.git("checkout", "-q", "-B", name, start)

    def commit(self, message: str, paths: list[str], author_name: str, author_email: str) -> str:
        if not paths:
            raise GitError("nothing to commit")
        self.git("add", "--", *paths)
        if not self.git("diff", "--cached", "--name-only").strip():
            raise GitError("no staged changes")
        self.git("-c", f"user.name={author_name}", "-c", f"user.email={author_email}",
                 "commit", "-q", "-F", "-", input=message)
        return self.head_sha()

    def push(self, refspec: str, *, force: bool = False) -> None:
        args = ["push", "-q", self.remote, refspec]
        if force:
            # Explicit lease against the tip we see on the remote now: a bare --force-with-lease compares with the
            # remote-tracking ref, which the credential-free push remote never has ("stale info").
            dst = refspec.split(":", 1)[-1]
            tip = self.git("ls-remote", self.remote, dst, timeout=300).split()
            args.insert(2, f"--force-with-lease={dst}:{tip[0] if tip else ''}")
        self.git(*args, timeout=900)

    def use_clean_remote(self, url: str, name: str = "mrsentry") -> None:
        """Add a credential-free remote (CI checkouts embed the job token in `origin`, which cannot push)."""
        clean = strip_credentials(url)
        existing = self.git("remote", check=False).split()
        if name in existing:
            self.git("remote", "set-url", name, clean)
        else:
            self.git("remote", "add", name, clean)
        self.remote = name

    def checkout_branch_head(self, branch: str, work_branch: str = "mrsentry-work") -> str:
        self.git("fetch", "-q", self.remote, f"+refs/heads/{branch}:refs/remotes/{self.remote}/{branch}")
        self.git("checkout", "-q", "-B", work_branch, f"{self.remote}/{branch}")
        return self.head_sha()

    def is_clean(self) -> bool:
        return not self.git("status", "--porcelain").strip()

    def changed_files(self) -> list[str]:
        out = self.git("status", "--porcelain", "-uall")
        files = []
        for line in out.splitlines():
            path = line[3:]
            if " -> " in path:
                path = path.split(" -> ", 1)[1]
            files.append(path.strip('"'))
        return files

    def last_commit_message(self) -> str:
        return self.git("log", "-1", "--format=%B")

    # --- repo facts ------------------------------------------------------------------------------------------
    def detect_stacks(self) -> dict[str, list[str]]:
        """Return ecosystem -> list of directories (relative) that contain its marker files."""
        found: dict[str, list[str]] = {}
        for root, dirs, files in os.walk(self.path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
            rel = os.path.relpath(root, self.path)
            rel = "" if rel == "." else rel
            if rel.count(os.sep) > 6:
                dirs[:] = []
                continue
            for eco, markers in STACK_MARKERS.items():
                if any(m in files for m in markers):
                    found.setdefault(eco, []).append(rel)
        return found

    def cleanup(self) -> None:
        shutil.rmtree(self.path, ignore_errors=True)
