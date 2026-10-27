import os

import pytest

from mrsentry.tools import Sandbox, build_tools, scrubbed_env


@pytest.fixture
def reg(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("def foo():\n    return 1\n\nclass Bar:\n    pass\n")
    (tmp_path / ".git").mkdir()
    sb = Sandbox(tmp_path, shell_allowlist=["python3", "echo"])
    return build_tools(sb, {"read", "write", "shell"})


def test_read_and_grep(reg):
    out = reg.call("read_file", {"path": "src/a.py"})
    assert "    1| def foo():" in out
    assert "src/a.py:1:" in reg.call("grep", {"pattern": "def foo"})
    assert "Bar" in reg.call("find_symbol", {"name": "Bar"})


def test_path_escape_blocked(reg, tmp_path):
    assert reg.call("read_file", {"path": "../../etc/passwd"}).startswith("ERROR")
    assert reg.call("read_file", {"path": "/etc/passwd"}).startswith("ERROR")
    assert reg.call("write_file", {"path": ".git/config", "content": "x"}).startswith("ERROR")


def test_symlink_escape_blocked(reg, tmp_path):
    os.symlink("/etc", tmp_path / "link")
    assert reg.call("read_file", {"path": "link/hosts"}).startswith("ERROR")


def test_edit_file(reg, tmp_path):
    assert "edited" in reg.call("edit_file", {"path": "src/a.py", "old_string": "return 1",
                                              "new_string": "return 2"})
    assert "return 2" in (tmp_path / "src" / "a.py").read_text()
    assert reg.call("edit_file", {"path": "src/a.py", "old_string": "nope", "new_string": "x"}).startswith("ERROR")
    assert reg.sandbox.changed == {"src/a.py"}


def test_shell_allowlist(reg):
    assert reg.call("run_shell", {"command": "rm -rf /"}).startswith("ERROR")
    assert reg.call("run_shell", {"command": "echo hi | sh"}).startswith("ERROR")
    out = reg.call("run_shell", {"command": "python3 -c \"print(6*7)\""})
    assert out.startswith("exit=0") and "42" in out


def test_shell_env_scrubbed(reg, monkeypatch):
    monkeypatch.setenv("MRSENTRY_GITLAB_TOKEN", "supersecret")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws")
    env = scrubbed_env()
    assert "MRSENTRY_GITLAB_TOKEN" not in env and "AWS_SECRET_ACCESS_KEY" not in env and "PATH" in env
    out = reg.call("run_shell", {"command": "python3 -c \"import os;print(os.environ.get('MRSENTRY_GITLAB_TOKEN'))\""})
    assert "supersecret" not in out


def test_git_readonly(reg):
    assert reg.call("git", {"args": "push origin main"}).startswith("ERROR")
