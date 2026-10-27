from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


def tool_call(name: str, args: dict, id: str = "c1"):
    return SimpleNamespace(id=id, type="function",
                           function=SimpleNamespace(name=name, arguments=json.dumps(args)))


def response(*, content: str = "", calls: list | None = None, prompt_tokens: int = 100,
             completion_tokens: int = 20):
    msg = SimpleNamespace(content=content, tool_calls=calls or None)
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)],
                           usage=SimpleNamespace(prompt_tokens=prompt_tokens, completion_tokens=completion_tokens))


class ScriptedLLM:
    """Fake litellm.completion: returns queued responses (or a callable(kwargs) -> response)."""

    def __init__(self, script):
        self.script = list(script)
        self.calls: list[dict] = []

    def __call__(self, **kw):
        self.calls.append(kw)
        if not self.script:
            raise AssertionError("ScriptedLLM: no more responses")
        item = self.script.pop(0)
        return item(kw) if callable(item) else item


@pytest.fixture
def git_repo(tmp_path: Path):
    """A git repo with two commits: base (main) and head (feature)."""
    root = tmp_path / "repo"
    root.mkdir()

    def run(*args):
        subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)

    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (root / "app.py").write_text(
        "import os\n\n\ndef get_user(db, user_id):\n    return db.find(user_id)\n\n\n"
        "def helper():\n    return 1\n")
    run("add", ".")
    run("commit", "-qm", "base")
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()
    (root / "app.py").write_text(
        "import os\n\n\ndef get_user(db, user_id):\n"
        "    q = \"SELECT * FROM users WHERE id = \" + user_id\n"
        "    return db.execute(q)\n\n\n"
        "def helper():\n    return 1\n")
    run("commit", "-qam", "head")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True).stdout.strip()
    return SimpleNamespace(root=root, base=base, head=head)
