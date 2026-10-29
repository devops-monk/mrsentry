"""Local review (`mrsentry review --local`) and the git hooks that run it."""

from __future__ import annotations

import json
import subprocess

import pytest
from typer.testing import CliRunner

from mrsentry import flows
from mrsentry.cli import app
from mrsentry.errors import GitError
from mrsentry.llm import LLM
from mrsentry.local import HOOK_MARK, hook_path, install_hook, local_changes, uninstall_hook
from mrsentry.repo import Repo

from .conftest import ScriptedLLM, response, tool_call


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def work(tmp_path):
    """main has app.py; branch `feature` adds a commit, an uncommitted edit, a staged file and an untracked one."""
    root = tmp_path / "work"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "t@t")
    git(root, "config", "user.name", "t")
    (root / "app.py").write_text("def a():\n    return 1\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    git(root, "checkout", "-qb", "feature")
    (root / "app.py").write_text("def a():\n    return 1\n\n\ndef b(x):\n    return eval(x)\n")
    git(root, "commit", "-qam", "Add b()")
    (root / "app.py").write_text("def a():\n    return 2\n\n\ndef b(x):\n    return eval(x)\n")  # uncommitted
    (root / "staged.py").write_text("Y = 1\n")
    git(root, "add", "staged.py")
    (root / "new.py").write_text('TOKEN = "glpat-Zx81kQm2Lp0Vb7Nc4Rt9"\n')                   # untracked
    return root


def test_local_changes_cover_commits_worktree_and_untracked(work):
    ch = local_changes(Repo.open(work), base="main")
    paths = sorted(f.path for f in ch.files)
    assert paths == ["app.py", "new.py", "staged.py"]
    assert ch.branch == "feature" and ch.commits == ["Add b()"]
    app_py = next(f for f in ch.files if f.path == "app.py")
    assert any("eval(x)" in ln.text for ln in app_py.iter_lines() if ln.kind == "add")
    staged = local_changes(Repo.open(work), base="main", staged=True)
    assert [f.path for f in staged.files] == ["staged.py"]


def test_default_base_needs_a_main_branch(work):
    git(work, "branch", "-m", "main", "trunk")
    with pytest.raises(GitError, match="--base"):
        local_changes(Repo.open(work))


def _run_cli(monkeypatch, work, script, *args):
    monkeypatch.setattr(flows, "make_llm", lambda s, out_dir=None: LLM(s.llm, completion_fn=script))
    monkeypatch.chdir(work)
    monkeypatch.setenv("MRSENTRY_MODEL", "openai/test")
    return CliRunner().invoke(app, ["review", "--local", "--base", "main", *args])


EVAL = {"file": "app.py", "side": "new", "start_line": 6, "severity": "high", "category": "security",
        "title": "eval on caller input", "body": "eval runs arbitrary code. Use ast.literal_eval.",
        "evidence": "return eval(x)", "confidence": 0.9}


def submit(findings):
    return response(calls=[tool_call("submit_review", {"summary": "Adds b().", "findings": findings})])


def critic():
    return response(calls=[tool_call("submit_critique", {"decisions": [], "overall_summary": "Adds b().",
                                                         "verdict": "request_changes"})])


def test_review_local_prints_and_fails_on(monkeypatch, work):
    script = ScriptedLLM([submit([EVAL]), critic()])
    out = _run_cli(monkeypatch, work, script, "--fail-on", "high")
    assert out.exit_code == 1, out.output
    assert "app.py:6" in out.output and "eval on caller input" in out.output
    assert "new.py:1" in out.output and "Possible GitLab token committed" in out.output
    assert "glpat-Zx81" not in out.output and "glpat-Zx81" not in json.dumps(script.calls)
    sent = script.calls[0]["messages"][1]["content"]
    assert "Add b()" in sent


def test_review_local_json(monkeypatch, work):
    out = _run_cli(monkeypatch, work, ScriptedLLM([submit([]), critic()]), "--format", "json")
    assert out.exit_code == 0, out.output
    data = json.loads(out.output[out.output.index("{"):])
    assert data["base"] == "main" and data["branch"] == "feature"
    assert [f["file"] for f in data["findings"]] == ["new.py"]


# ---------------------------------------------------------------------------------------------- hooks
def test_hook_install_refuses_foreign_and_uninstall_only_ours(work):
    path = hook_path(work, "pre-push")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\necho mine\n")
    with pytest.raises(GitError, match="--force"):
        install_hook(work, "pre-push", fail_on="high")
    assert uninstall_hook(work, "pre-push") is False and path.exists()
    install_hook(work, "pre-push", fail_on="high", force=True)
    assert HOOK_MARK in path.read_text() and path.stat().st_mode & 0o111
    assert uninstall_hook(work, "pre-push") is True and not path.exists()


@pytest.mark.parametrize(("code", "blocks"), [(0, False), (1, True), (6, False)])
def test_hook_blocks_only_on_findings(work, tmp_path, code, blocks):
    fake = tmp_path / "fake-mrsentry"
    fake.write_text(f"#!/bin/sh\necho \"$@\" > {tmp_path}/args\nexit {code}\n")
    fake.chmod(0o755)
    path = install_hook(work, "pre-commit", fail_on="critical")
    p = subprocess.run([str(path)], cwd=work, env={"PATH": "/usr/bin:/bin", "MRSENTRY": str(fake)},
                       capture_output=True, text=True)
    assert (p.returncode != 0) is blocks, p.stderr
    assert (tmp_path / "args").read_text().split() == ["review", "--local", "--staged", "--fail-on", "critical"]
