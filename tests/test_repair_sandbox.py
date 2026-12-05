import pytest

from mrsentry.config import FixConfig
from mrsentry.fix import VerifyOutcome, repair_sandbox
from mrsentry.tools import Sandbox, build_tools, isolation


def _reg(tmp_path, **kw):
    (tmp_path / ".git").mkdir(exist_ok=True)
    return build_tools(Sandbox(tmp_path, **kw), {"read", "write", "shell"})


# ----------------------------------------------------------------------------------------- exact-command mode
def test_exact_mode_runs_only_listed_commands(tmp_path):
    (tmp_path / "svc").mkdir()
    reg = _reg(tmp_path, shell_commands={"echo hi": ["svc"]})
    out = reg.call("run_shell", {"command": "echo   hi"})  # whitespace is normalised
    assert out.startswith("exit=0") and "hi" in out
    for bad in ("echo bye", "python3 -c 'print(1)'", "echo hi; id", "id"):
        assert reg.call("run_shell", {"command": bad}).startswith("ERROR: only these exact commands"), bad


def test_exact_mode_runs_in_every_listed_dir_and_reports_failure(tmp_path):
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
    reg = _reg(tmp_path, shell_commands={"ls missing.txt": ["a", "b"]})
    out = reg.call("run_shell", {"command": "ls missing.txt"})
    assert not out.startswith("exit=0")
    assert "[in a]" in out and "[in b]" in out


def test_exact_mode_dir_cannot_escape_checkout(tmp_path):
    reg = _reg(tmp_path, shell_commands={"echo hi": ["../.."]})
    assert reg.call("run_shell", {"command": "echo hi"}).startswith("ERROR")


def test_allowlist_mode_unchanged(tmp_path):
    reg = _reg(tmp_path, shell_allowlist=["echo"])
    assert reg.call("run_shell", {"command": "echo ok"}).startswith("exit=0")
    assert reg.call("run_shell", {"command": "python3 -c 1"}).startswith("ERROR: 'python3' is not allowed")
    assert reg.call("run_shell", {"command": "echo a | cat"}).startswith("ERROR: shell operators")


def test_wrap_is_applied(tmp_path):
    reg = _reg(tmp_path, shell_commands={"echo hi": [""]},
               wrap=lambda argv, cwd: ["echo", f"wrapped-in:{cwd.name}", *argv])
    out = reg.call("run_shell", {"command": "echo hi"})
    assert f"wrapped-in:{tmp_path.name} echo hi" in out


# ----------------------------------------------------------------------------------------- protected paths
@pytest.mark.parametrize("path", [".gitlab-ci.yml", ".github/workflows/ci.yml", ".mrsentry/guidelines.yml",
                                  "./.gitlab/ci/build.yml", ".gitlab-ci.yml/"])
def test_protected_paths_cannot_be_written(tmp_path, path):
    reg = _reg(tmp_path, protected=(".gitlab-ci.yml", ".gitlab", ".github/", ".mrsentry"))
    assert "protected" in reg.call("write_file", {"path": path, "content": "x"})
    assert not (tmp_path / ".gitlab-ci.yml").exists()


def test_unprotected_paths_still_writable(tmp_path):
    reg = _reg(tmp_path, protected=(".gitlab-ci.yml", ".github"))
    assert reg.call("write_file", {"path": "src/app.js", "content": "x"}).startswith("wrote")
    assert (tmp_path / "src" / "app.js").exists()
    # a file that merely shares a prefix with a protected name is not protected
    assert reg.call("write_file", {"path": ".github-notes.md", "content": "x"}).startswith("wrote")


# ----------------------------------------------------------------------------------------- repair_sandbox wiring
def _failures(*items):
    return VerifyOutcome(ok=False, command_failures=[(c, d, "boom") for c, d in items])


def test_repair_sandbox_default_is_verify_only(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation, "available", lambda *a, **k: False)
    sb, shell_ok = repair_sandbox(tmp_path, FixConfig(), _failures(("mvn -q  verify", "svc"), ("mvn -q verify", "svc"),
                                                                    ("npm test", "")))
    assert shell_ok  # sandbox=auto falls back (with a warning) when bubblewrap is missing
    assert sb.shell_commands == {"mvn -q verify": ["svc"], "npm test": [""]}
    assert sb.wrap is None
    assert ".gitlab-ci.yml" in sb.protected


def test_repair_sandbox_allowlist_mode_has_no_interpreters():
    cfg = FixConfig(shell_mode="allowlist")
    for exe in ("python", "python3", "node", "java", "javac", "npx", "pip"):
        assert exe not in cfg.shell_allowlist


def test_repair_sandbox_required_but_unavailable_withholds_shell(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation, "available", lambda *a, **k: False)
    _, shell_ok = repair_sandbox(tmp_path, FixConfig(sandbox="bwrap"), _failures(("npm test", "")))
    assert shell_ok is False


def test_repair_sandbox_uses_bwrap_when_available(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation, "available", lambda *a, **k: True)
    sb, shell_ok = repair_sandbox(tmp_path, FixConfig(), _failures(("npm test", "")))
    assert shell_ok and sb.wrap is not None
    argv = sb.wrap(["npm", "test"], tmp_path)
    assert argv[0] == "bwrap" and argv[-2:] == ["npm", "test"]


def test_repair_sandbox_off_skips_isolation(tmp_path, monkeypatch):
    monkeypatch.setattr(isolation, "available", lambda *a, **k: True)
    sb, shell_ok = repair_sandbox(tmp_path, FixConfig(sandbox="off"), _failures(("npm test", "")))
    assert shell_ok and sb.wrap is None


# ----------------------------------------------------------------------------------------- bubblewrap argv
def _has(argv, *seq):
    """True when `seq` appears as consecutive items of argv."""
    return any(argv[i:i + len(seq)] == list(seq) for i in range(len(argv)))


def _setup(tmp_path, monkeypatch, *caches):
    home = tmp_path / "home"
    for c in caches:
        (home / c).mkdir(parents=True)
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    repo = tmp_path / "repo"
    repo.mkdir()
    return home, repo


def test_bwrap_argv_defaults_are_offline_and_hide_home(tmp_path, monkeypatch):
    home, repo = _setup(tmp_path, monkeypatch, ".m2")
    a = isolation.Isolation(repo).argv(["mvn", "-q", "verify"], repo / "svc")
    assert "--unshare-all" in a and "--share-net" not in a
    assert _has(a, "--tmpfs", str(home))
    assert _has(a, "--ro-bind", str(home / ".m2"), str(home / ".m2"))
    assert _has(a, "--bind", str(repo.resolve()), str(repo.resolve()))
    assert _has(a, "--chdir", str(repo / "svc"), "--", "mvn", "-q", "verify")
    # $HOME is blanked BEFORE the caches and the checkout are bound back in (later mounts layer on top)
    assert a.index(str(home)) < a.index(str(home / ".m2")) < a.index(str(repo.resolve()))
    # a cache that does not exist is skipped (bwrap fails on a missing source)
    assert not any(x.endswith(".gradle") for x in a)


def test_bwrap_argv_network_and_rw_binds(tmp_path, monkeypatch):
    home, repo = _setup(tmp_path, monkeypatch, ".gradle")
    a = isolation.Isolation(repo, network=True, ro_binds=(), rw_binds=(str(home / ".gradle"),)).argv(["x"], repo)
    assert "--share-net" in a
    assert _has(a, "--bind", str(home / ".gradle"), str(home / ".gradle"))
    assert not _has(a, "--ro-bind", str(home / ".gradle"), str(home / ".gradle"))


def test_available_false_without_bwrap(monkeypatch):
    isolation.available.cache_clear()
    monkeypatch.setattr(isolation.shutil, "which", lambda _: None)
    assert isolation.available("bwrap-nope") is False
    isolation.available.cache_clear()


def test_repo_config_cannot_loosen_the_sandbox():
    from mrsentry.config import filter_repo_config

    kept, dropped = filter_repo_config({"fix": {"sandbox": "off", "shell_mode": "allowlist", "sandbox_network": True,
                                                "protected_paths": [], "sandbox_rw_binds": ["/"],
                                                "labels": ["x"]}})
    assert kept == {"fix": {"labels": ["x"]}}
    assert {"fix.sandbox", "fix.shell_mode"} <= set(dropped)
