"""Sandboxed tools the LLM agent can call.

Toolsets:
  read  - read_file, list_dir, glob, grep, find_symbol, git (read-only subcommands)
  write - write_file, edit_file, delete_file
  shell - run_shell (allow-listed executables, scrubbed env, timeout)

Every path is resolved and must stay inside the sandbox root; symlinks escaping the root and anything under
.git/ are rejected for writes. Calls are recorded for audit.
"""

from __future__ import annotations

import fnmatch
import os
import re
import shlex
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SENSITIVE_ENV = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|KEY|CREDENTIAL|AWS_|AZURE_|GITLAB|CI_JOB_JWT|"
                           r"ANTHROPIC|OPENAI|LITELLM|SESSION|WEBHOOK)", re.I)
SAFE_ENV_KEEP = {"PATH", "HOME", "LANG", "LC_ALL", "TERM", "JAVA_HOME", "MAVEN_OPTS", "GRADLE_USER_HOME",
                 "NODE_OPTIONS", "npm_config_cache", "PIP_INDEX_URL", "UV_INDEX_URL", "TMPDIR", "M2_HOME",
                 "MAVEN_HOME", "GRADLE_OPTS", "PYTHONPATH", "VIRTUAL_ENV", "NPM_CONFIG_REGISTRY", "CI"}
GIT_READ_SUBCOMMANDS = {"show", "log", "diff", "blame", "ls-files", "rev-parse", "status", "grep"}


class ToolError(Exception):
    pass


HARD_DENY = re.compile(r"^(MRSENTRY_GITLAB_TOKEN|GITLAB_TOKEN|CI_JOB_TOKEN|CI_JOB_JWT.*|AWS_SECRET_ACCESS_KEY|"
                       r"AWS_SESSION_TOKEN|AWS_ACCESS_KEY_ID|AWS_WEB_IDENTITY_TOKEN_FILE|.*_ID_TOKEN)$")
_EXTRA_DENY: set[str] = set()


def deny_env(name: str) -> None:
    """Add a variable (e.g. a custom gitlab.token_env) to the hard-deny list."""
    _EXTRA_DENY.add(name)


def scrubbed_env(extra_keep: set[str] | None = None) -> dict[str, str]:
    """Environment for subprocesses running repo-controlled code: secrets removed (passthrough can't override
    the hard-deny list of GitLab/AWS credentials)."""
    keep = SAFE_ENV_KEEP | (extra_keep or set())
    env = {k: v for k, v in os.environ.items()
           if not HARD_DENY.match(k) and k not in _EXTRA_DENY and (k in keep or not SENSITIVE_ENV.search(k))}
    env = {k: v for k, v in env.items() if not k.startswith("GIT_CONFIG_")}
    return env


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict
    func: Callable[..., str]
    toolset: str

    def schema(self) -> dict:
        return {"type": "function", "function": {"name": self.name, "description": self.description,
                                                 "parameters": self.parameters}}


@dataclass
class Sandbox:
    root: Path
    max_output_chars: int = 20_000
    timeout_s: int = 20
    shell_timeout_s: int = 1800
    shell_allowlist: list[str] = field(default_factory=list)
    # Exact-command mode: {command line: [directories to run it in]}. When set, run_shell runs only these commands
    # (the failing verify commands) and `shell_allowlist` is ignored. None = allow-list mode.
    shell_commands: dict[str, list[str]] | None = None
    # Wraps an argv for OS-level isolation (see tools.isolation); None = run directly.
    wrap: Callable[[list[str], Path], list[str]] | None = None
    # Files/dirs the agent may not write, so a poisoned model can't edit CI config that later runs with secrets.
    protected: tuple[str, ...] = ()
    changed: set[str] = field(default_factory=set)
    log: list[dict] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()

    def resolve(self, rel: str, *, for_write: bool = False) -> Path:
        if not isinstance(rel, str) or not rel.strip():
            raise ToolError("path is required")
        p = (self.root / rel.lstrip("/")).resolve() if not Path(rel).is_absolute() else Path(rel).resolve()
        if p != self.root and not p.is_relative_to(self.root):
            raise ToolError(f"path {rel!r} is outside the repository")
        relp = p.relative_to(self.root)
        if for_write and (relp.parts[:1] == (".git",)):
            raise ToolError("writing inside .git is not allowed")
        if for_write:
            rp = relp.as_posix()
            for prot in self.protected:
                prot = prot.rstrip("/")
                if rp == prot or rp.startswith(prot + "/"):
                    raise ToolError(f"{rp} is protected (CI and mrsentry config cannot be changed by the agent)")
        return p

    def rel(self, p: Path) -> str:
        return str(p.relative_to(self.root))

    def clip(self, s: str) -> str:
        if len(s) <= self.max_output_chars:
            return s
        return s[: self.max_output_chars] + f"\n... [truncated {len(s) - self.max_output_chars} chars]"


def _ignored(rel: str) -> bool:
    parts = rel.split("/")
    return any(p in {".git", "node_modules", "target", "build", "dist", ".venv", "venv", "__pycache__",
                     ".gradle", ".next", "coverage"} for p in parts)


def build_tools(sb: Sandbox, toolsets: set[str]) -> ToolRegistry:
    tools: list[Tool] = []

    # ---------------- read -----------------------------------------------------------------------------
    def read_file(path: str, start_line: int = 1, end_line: int = 0) -> str:
        p = sb.resolve(path)
        if not p.is_file():
            raise ToolError(f"{path} is not a file")
        try:
            lines = p.read_text(errors="replace").splitlines()
        except OSError as e:
            raise ToolError(str(e)) from e
        start = max(1, int(start_line or 1))
        end = int(end_line or 0) or min(len(lines), start + 399)
        body = "\n".join(f"{i:>5}| {lines[i - 1]}" for i in range(start, min(end, len(lines)) + 1))
        return sb.clip(f"{sb.rel(p)} (lines {start}-{min(end, len(lines))} of {len(lines)})\n{body}")

    def list_dir(path: str = ".", depth: int = 1) -> str:
        p = sb.resolve(path or ".")
        if not p.is_dir():
            raise ToolError(f"{path} is not a directory")
        out: list[str] = []
        base_depth = len(p.parts)
        for root, dirs, files in os.walk(p):
            rp = Path(root)
            dirs[:] = sorted(d for d in dirs if not _ignored(d))
            if len(rp.parts) - base_depth >= max(1, int(depth)):
                dirs[:] = []
            for d in dirs:
                out.append(sb.rel(rp / d) + "/")
            for f in sorted(files):
                out.append(sb.rel(rp / f))
            if len(out) > 2000:
                break
        return sb.clip("\n".join(out) or "(empty)")

    def glob(pattern: str) -> str:
        matches = []
        for root, dirs, files in os.walk(sb.root):
            dirs[:] = [d for d in dirs if not _ignored(d)]
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), sb.root)
                if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(f, pattern):
                    matches.append(rel)
                    if len(matches) >= 500:
                        break
        return sb.clip("\n".join(sorted(matches)) or "(no matches)")

    def grep(pattern: str, path_glob: str = "", context: int = 0, max_results: int = 200) -> str:
        rg = shutil.which("rg")
        ctx = max(0, min(int(context or 0), 5))
        if rg:
            cmd = [rg, "--no-heading", "-n", "--color=never", "-S", f"-C{ctx}", "-m", "50", "-e", pattern]
            if path_glob:
                cmd += ["-g", path_glob]
            try:
                p = subprocess.run(cmd, cwd=sb.root, capture_output=True, text=True, timeout=sb.timeout_s,
                                   env=scrubbed_env())
            except subprocess.TimeoutExpired as e:
                raise ToolError("grep timed out") from e
            lines = p.stdout.splitlines()[: int(max_results)]
            return sb.clip("\n".join(lines) or "(no matches)")
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ToolError(f"bad regex: {e}") from e
        hits: list[str] = []
        for root, dirs, files in os.walk(sb.root):
            dirs[:] = [d for d in dirs if not _ignored(d)]
            for f in files:
                rel = os.path.relpath(os.path.join(root, f), sb.root)
                if path_glob and not fnmatch.fnmatch(rel, path_glob) and not fnmatch.fnmatch(f, path_glob):
                    continue
                try:
                    with open(os.path.join(root, f), errors="ignore") as fh:
                        for i, line in enumerate(fh, 1):
                            if rx.search(line):
                                hits.append(f"{rel}:{i}:{line.rstrip()}")
                                if len(hits) >= int(max_results):
                                    return sb.clip("\n".join(hits))
                except OSError:
                    continue
        return sb.clip("\n".join(hits) or "(no matches)")

    def find_symbol(name: str) -> str:
        if not re.fullmatch(r"[A-Za-z_$][\w$]*", name or ""):
            raise ToolError("name must be an identifier")
        pat = (rf"(class|interface|enum|record|def|function|func|fun|const|let|var|type)\s+{re.escape(name)}\b"
               rf"|\b{re.escape(name)}\s*[:=]\s*(async\s+)?(\(|function)"
               rf"|(public|private|protected|static|final|\w+)\s+[\w<>\[\],\s]*\b{re.escape(name)}\s*\(")
        return grep(pat, "", 0, 50)

    def git(args: str) -> str:
        parts = shlex.split(args or "")
        if not parts or parts[0] not in GIT_READ_SUBCOMMANDS:
            raise ToolError(f"only read-only git subcommands allowed: {sorted(GIT_READ_SUBCOMMANDS)}")
        if any(a.startswith("--output") or a in ("--ext-diff", "-o") for a in parts):
            raise ToolError("option not allowed")
        try:
            p = subprocess.run(["git", "--no-pager", *parts], cwd=sb.root, capture_output=True, text=True,
                               timeout=sb.timeout_s, env=scrubbed_env())
        except subprocess.TimeoutExpired as e:
            raise ToolError("git timed out") from e
        return sb.clip((p.stdout or p.stderr) or "(no output)")

    if "read" in toolsets:
        tools += [
            Tool("read_file", "Read a file from the repository with line numbers. Use start_line/end_line for "
                 "large files (max 400 lines per call).",
                 {"type": "object", "properties": {"path": {"type": "string"},
                                                   "start_line": {"type": "integer"},
                                                   "end_line": {"type": "integer"}},
                  "required": ["path"]}, read_file, "read"),
            Tool("list_dir", "List files/directories (dependency/build dirs hidden).",
                 {"type": "object", "properties": {"path": {"type": "string"}, "depth": {"type": "integer"}}},
                 list_dir, "read"),
            Tool("glob", "Find files by glob, e.g. '**/*Service.java'.",
                 {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]},
                 glob, "read"),
            Tool("grep", "Search file contents with a regex across the repository. Returns path:line:text.",
                 {"type": "object", "properties": {"pattern": {"type": "string"},
                                                   "path_glob": {"type": "string"},
                                                   "context": {"type": "integer"}},
                  "required": ["pattern"]}, grep, "read"),
            Tool("find_symbol", "Locate definitions of a class/function/variable by name.",
                 {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
                 find_symbol, "read"),
            Tool("git", "Run a read-only git command (show, log, diff, blame, ls-files, grep), e.g. "
                 "'log -n 5 --oneline -- src/app.py'.",
                 {"type": "object", "properties": {"args": {"type": "string"}}, "required": ["args"]},
                 git, "read"),
        ]

    # ---------------- write ----------------------------------------------------------------------------
    def write_file(path: str, content: str) -> str:
        p = sb.resolve(path, for_write=True)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        sb.changed.add(sb.rel(p))
        return f"wrote {sb.rel(p)} ({len(content)} chars)"

    def edit_file(path: str, old_string: str, new_string: str, replace_all: bool = False) -> str:
        p = sb.resolve(path, for_write=True)
        if not p.is_file():
            raise ToolError(f"{path} does not exist")
        text = p.read_text()
        n = text.count(old_string)
        if n == 0:
            raise ToolError("old_string not found; read the file and copy the exact text")
        if n > 1 and not replace_all:
            raise ToolError(f"old_string occurs {n} times; add more context or set replace_all")
        p.write_text(text.replace(old_string, new_string) if replace_all else text.replace(old_string, new_string, 1))
        sb.changed.add(sb.rel(p))
        return f"edited {sb.rel(p)} ({n if replace_all else 1} replacement)"

    def delete_file(path: str) -> str:
        p = sb.resolve(path, for_write=True)
        if not p.is_file():
            raise ToolError(f"{path} is not a file")
        p.unlink()
        sb.changed.add(sb.rel(p))
        return f"deleted {sb.rel(p)}"

    if "write" in toolsets:
        tools += [
            Tool("write_file", "Create or overwrite a file with the given content.",
                 {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                  "required": ["path", "content"]}, write_file, "write"),
            Tool("edit_file", "Replace an exact string in a file. old_string must match exactly (incl. "
                 "whitespace) and be unique unless replace_all is true.",
                 {"type": "object", "properties": {"path": {"type": "string"}, "old_string": {"type": "string"},
                                                   "new_string": {"type": "string"},
                                                   "replace_all": {"type": "boolean"}},
                  "required": ["path", "old_string", "new_string"]}, edit_file, "write"),
            Tool("delete_file", "Delete a file.",
                 {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
                 delete_file, "write"),
        ]

    # ---------------- shell ----------------------------------------------------------------------------
    def run_shell(command: str, timeout_s: int = 0) -> str:
        try:
            argv = shlex.split(command)
        except ValueError as e:
            raise ToolError(f"cannot parse command: {e}") from e
        if not argv:
            raise ToolError("empty command")
        if sb.shell_commands is not None:
            dirs = sb.shell_commands.get(shlex.join(argv))
            if dirs is None:
                raise ToolError("only these exact commands can be run: " + "; ".join(sb.shell_commands))
        else:
            if any(tok in command for tok in ("`", "$(", ">", "<", "|", ";", "&&", "||")):
                raise ToolError("shell operators are not allowed; run one command at a time")
            if argv[0] not in sb.shell_allowlist:
                raise ToolError(f"{argv[0]!r} is not allowed. Allowed: {', '.join(sb.shell_allowlist)}")
            dirs = [""]
        t = min(int(timeout_s or sb.shell_timeout_s), sb.shell_timeout_s)
        parts: list[str] = []
        code = 0
        for d in dirs:
            cwd = sb.resolve(d or ".")
            full = sb.wrap(argv, cwd) if sb.wrap else argv
            try:
                p = subprocess.run(full, cwd=cwd, capture_output=True, text=True, timeout=t, env=scrubbed_env())
            except FileNotFoundError:
                return f"exit=127\n{argv[0]}: command not found"
            except subprocess.TimeoutExpired:
                return f"exit=124\ncommand timed out after {t}s"
            out = (p.stdout or "") + ("\n[stderr]\n" + p.stderr if p.stderr else "")
            # Keep the tail: build errors are usually at the end.
            if len(out) > sb.max_output_chars:
                out = "... [head truncated]\n" + out[-sb.max_output_chars:]
            code = code or p.returncode
            parts.append(f"[in {d or '.'}]\n{out}" if len(dirs) > 1 else out)
        return f"exit={code}\n" + "\n".join(parts)

    if "shell" in toolsets:
        what = ("Re-run one of these exact commands (the failing verification): "
                + "; ".join(sb.shell_commands) + "." if sb.shell_commands else
                "Run ONE allow-listed command (build/test tools) in the repo root. No pipes or redirects.")
        tools.append(Tool("run_shell", f"{what} Returns exit code and output tail.",
                          {"type": "object", "properties": {"command": {"type": "string"},
                                                            "timeout_s": {"type": "integer"}},
                           "required": ["command"]}, run_shell, "shell"))

    return ToolRegistry(sb, tools)


class ToolRegistry:
    def __init__(self, sandbox: Sandbox, tools: list[Tool]):
        self.sandbox = sandbox
        self.tools = {t.name: t for t in tools}

    def add(self, tool: Tool) -> None:
        self.tools[tool.name] = tool

    def schemas(self) -> list[dict]:
        return [t.schema() for t in self.tools.values()]

    def call(self, name: str, args: dict[str, Any]) -> str:
        tool = self.tools.get(name)
        if not tool:
            return f"ERROR: unknown tool {name!r}. Available: {', '.join(self.tools)}"
        entry: dict[str, Any] = {"tool": name, "toolset": tool.toolset,
                                 "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                 "args": {k: (v if len(str(v)) < 300 else str(v)[:300] + "...")
                                          for k, v in (args or {}).items()}}
        t0 = time.monotonic()
        try:
            out = tool.func(**(args or {}))
            entry["ok"] = True
        except ToolError as e:
            out = f"ERROR: {e}"
            entry["ok"] = False
            entry["error"] = str(e)[:300]
        except TypeError as e:
            out = f"ERROR: bad arguments: {e}"
            entry["ok"] = False
            entry["error"] = f"bad arguments: {e}"[:300]
        entry["ms"] = round((time.monotonic() - t0) * 1000)
        if name == "run_shell" and (m := re.match(r"exit=(-?\d+)", out)):
            entry["exit"] = int(m.group(1))
        entry["output_chars"] = len(out)
        self.sandbox.log.append(entry)
        return out

    def audit_log(self) -> list[dict]:
        """Every call made through this registry, in order (arguments clipped, outputs not stored)."""
        return self.sandbox.log
