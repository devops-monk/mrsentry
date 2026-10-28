"""End-to-end fix flows against a local bare git "remote", fake GitLab and a fake ECR scan."""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mrsentry import flows
from mrsentry.config import Settings, Severity
from mrsentry.ecr import ScanProfile, ScanResult, Vulnerability
from mrsentry.fix import editors
from mrsentry.fix.registry import Registry
from mrsentry.gitlab import GitLabClient
from mrsentry.llm import LLM

from .conftest import ScriptedLLM, response, tool_call
from .fake_gitlab import FakeGitLab

FX = Path(__file__).parent / "fixtures" / "deps" / "npm"


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def remote(tmp_path):
    bare = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    work = tmp_path / "seed"
    work.mkdir()
    git(work, "init", "-q", "-b", "main")
    git(work, "config", "user.email", "d@d")
    git(work, "config", "user.name", "dev")
    shutil.copy(FX / "package.json", work / "package.json")
    shutil.copy(FX / "package-lock.json", work / "package-lock.json")
    (work / "check.py").write_text("import sys\nsys.exit(0 if 'fixed' in open('app.js').read() else 1)\n")
    (work / "app.js").write_text("console.log('hi')\n")
    git(work, "add", ".")
    git(work, "commit", "-qm", "init")
    git(work, "remote", "add", "origin", str(bare))
    git(work, "push", "-q", "origin", "main")
    git(work, "checkout", "-q", "-b", "feature")
    (work / "app.js").write_text("console.log('feature')\n")
    git(work, "commit", "-qam", "feature work")
    git(work, "push", "-q", "origin", "feature")
    head = git(work, "rev-parse", "HEAD")
    git(work, "push", "-q", "origin", "HEAD:refs/merge-requests/5/head")
    base = git(work, "rev-parse", "main")
    return bare, work, base, head


def fake_scan():
    v = Vulnerability(id="CVE-2021-44906", severity=Severity.critical, package="minimist", version="0.0.8",
                      fixed_version="0.2.4, 1.2.6", ecosystem="npm", package_manager="NPM",
                      file_path="/app/node_modules/minimist/package.json", source="ecr-enhanced")
    return ScanResult(image_uri="123456789012.dkr.ecr.us-east-1.amazonaws.com/team-api@sha256:" + "a" * 64,
                      repository="team-api", tag="latest", digest="sha256:" + "a" * 64,
                      profile=ScanProfile("ENHANCED", "SCAN_ON_PUSH", "*", "registry"), source="ecr-enhanced",
                      scan_completed_at=datetime.now(UTC), status="COMPLETE", vulnerabilities=[v])


def lock_sim(monkeypatch):
    """Simulate `npm install --package-lock-only`: apply overrides / direct versions into package-lock.json."""
    real_run = editors.run
    seen = []

    def fake(cmd, cwd, env_keep, timeout=1200):
        seen.append(cmd)
        if cmd[:2] == ["npm", "install"]:
            pkg = json.loads((cwd / "package.json").read_text())
            lock = json.loads((cwd / "package-lock.json").read_text())
            for name, ver in (pkg.get("overrides") or {}).items():
                if f"node_modules/{name}" in lock["packages"]:
                    lock["packages"][f"node_modules/{name}"]["version"] = ver
            (cwd / "package-lock.json").write_text(json.dumps(lock, indent=2))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real_run(cmd, cwd, env_keep, timeout)

    monkeypatch.setattr(editors, "run", fake)
    return seen


@pytest.fixture
def env(remote, monkeypatch, tmp_path):
    bare, work, base, head = remote
    fake = FakeGitLab(refs={"base_sha": base, "start_sha": base, "head_sha": head}, changes=[],
                      http_url=str(bare))
    monkeypatch.setattr(flows, "gitlab_client",
                        lambda s: GitLabClient("https://gl.test", "tok", transport=fake.transport(), max_retries=0))
    monkeypatch.setattr(flows, "ecr_scanner", lambda s: type("S", (), {"scan": lambda self, image=None: fake_scan()})())
    holder = {"script": ScriptedLLM([])}
    monkeypatch.setattr(flows, "make_llm", lambda s, out_dir=None: LLM(s.llm, completion_fn=holder["script"]))
    monkeypatch.delenv("CI_PROJECT_DIR", raising=False)
    s = Settings.model_validate({
        "gitlab": {"url": "https://gl.test", "token": "tok", "project": "1", "mr_iid": 5},
        "llm": {"max_retries": 0},
        "ecr": {"image": "team-api:latest"},
        "fix": {"strategy": "pin-transitive", "verify": {"npm": "python3 -c \"print('ok')\""}},
        "output": {"dir": str(tmp_path / "out")},
    })
    return fake, s, bare, holder, head


def test_new_mr_flow_and_idempotent_refresh(env, monkeypatch):
    fake, s, bare, holder, _ = env
    lock_sim(monkeypatch)
    res = flows.run_scheduled_flow(s)
    fix = res.fix
    assert fix.verify.ok, fix.verify
    assert [(c.package, c.to_version, c.kind) for c in fix.changes] == [("minimist", "0.2.4", "pin")]
    assert len(fake.mrs) == 1
    mr = fake.mrs[0]
    assert mr["source_branch"].startswith("mrsentry/vuln-fix/team-api-") and mr["target_branch"] == "main"
    assert "CVE-2021-44906" in mr["title"] and "Verified" in mr["description"] and "scan on push" in mr["description"]
    branch = mr["source_branch"]
    pkg = json.loads(git(bare, "show", f"{branch}:package.json"))
    assert pkg["overrides"] == {"minimist": "0.2.4"}
    msg = git(bare, "log", "-1", "--format=%B", branch)
    assert "Mrsentry-Fix: " in msg and "Co-Authored-By" not in msg
    assert git(bare, "log", "-1", "--format=%an", branch) == "mrsentry-bot"
    # second scheduled run with the same CVE set updates the same MR instead of opening a duplicate; a later
    # commit date guarantees a new commit, so the force-with-lease refresh of the bot branch is exercised
    first = git(bare, "rev-parse", branch)
    monkeypatch.setenv("GIT_COMMITTER_DATE", "2030-01-01T00:00:00Z")
    monkeypatch.setenv("GIT_AUTHOR_DATE", "2030-01-01T00:00:00Z")
    flows.run_scheduled_flow(s)
    assert len([m for m in fake.mrs if m["state"] == "opened"]) == 1
    assert git(bare, "rev-parse", branch) != first


def test_existing_mr_push_with_parent_bump_fallback(env, monkeypatch):
    fake, s, bare, holder, head = env
    lock_sim(monkeypatch)
    s.fix.strategy = "prefer-direct-upgrade"
    # registry says mkdirp 0.5.6 fixes it, but our simulated lock keeps minimist old -> fallback to pin
    monkeypatch.setattr(Registry, "parent_upgrade", lambda self, *a, **k: "0.5.6")
    res = flows.fix_flow(s, mode="existing-mr")
    fix = res.fix
    kinds = {(c.package, c.kind) for c in fix.changes}
    assert ("mkdirp", "parent") in kinds and ("minimist", "pin") in kinds
    assert fix.verify.ok
    feature = git(bare, "rev-parse", "feature")
    assert feature != head and git(bare, "rev-parse", f"{feature}~1") == head  # fast-forward, no force push
    assert any("Pushed" in d["notes"][0]["body"] for d in fake.discussions)


def test_existing_mr_head_moved(env, monkeypatch):
    fake, s, bare, holder, head = env
    lock_sim(monkeypatch)
    fake.mr["sha"] = "f" * 40
    from mrsentry.errors import HeadMovedError

    with pytest.raises(HeadMovedError):
        flows.fix_flow(s, mode="existing-mr")


def test_llm_repair_when_verify_fails(env, monkeypatch):
    fake, s, bare, holder, _ = env
    lock_sim(monkeypatch)
    s.fix.verify = {"npm": "python3 check.py"}
    holder["script"] = ScriptedLLM([
        response(calls=[tool_call("read_file", {"path": "app.js"})]),
        response(calls=[tool_call("edit_file", {"path": "app.js", "old_string": "'hi'", "new_string": "'fixed'"},
                                  id="c2")]),
        response(calls=[tool_call("run_shell", {"command": "python3 check.py"}, id="c3")]),
        response(calls=[tool_call("submit_repair", {"summary": "adapted app.js", "believes_fixed": True}, id="c4")]),
    ])
    res = flows.run_scheduled_flow(s)
    assert res.fix.repaired and res.fix.verify.ok
    assert "app.js" in res.fix.changed_files
    branch = fake.mrs[0]["source_branch"]
    assert "fixed" in git(bare, "show", f"{branch}:app.js")
    assert "repaired by the AI" in fake.mrs[0]["description"]


def test_verify_failure_opens_needs_human_mr(env, monkeypatch):
    fake, s, bare, holder, _ = env
    lock_sim(monkeypatch)
    s.fix.verify = {"npm": "python3 check.py"}
    s.fix.allow_llm_repair = False
    res = flows.run_scheduled_flow(s)
    mr = fake.mrs[0]
    assert not res.fix.verify.ok and mr["title"].startswith("Draft:") and "mrsentry::needs-human" in mr["labels"]


def test_child_pipeline_generation(env):
    scan = fake_scan()
    from mrsentry.deps import discover, map_vulnerabilities

    graphs, _ = discover(FX.parent, run_build_tools=False)
    scan.mapping = map_vulnerabilities(scan.vulnerabilities, graphs, allow_major=False)
    y = flows.child_pipeline_yaml(scan, head_is_fix=False, fix_enabled=True, image="reg/mrsentry:full",
                                  when="manual", project="1", iid=5)
    assert "mrsentry fix --mode existing-mr" in y and "when: manual" in y and 'MRSENTRY_GITLAB__MR_IID: "5"' in y
    import yaml

    assert "mrsentry:fix" in yaml.safe_load(y)
    noop = flows.child_pipeline_yaml(scan, head_is_fix=True, fix_enabled=True, image="i", when="on_success")
    assert "mrsentry:no-fix-needed" in yaml.safe_load(noop)


def test_existing_mr_from_parent_scan_report(env, monkeypatch, tmp_path):
    fake, s, bare, holder, head = env
    lock_sim(monkeypatch)
    report = tmp_path / "parent-report.json"
    report.write_text(json.dumps({"scan": fake_scan().to_json()}))
    monkeypatch.setattr(flows, "ecr_scanner", lambda s: (_ for _ in ()).throw(AssertionError("must not hit ECR")))
    res = flows.fix_flow(s, mode="existing-mr", scan_report=str(report))
    assert res.fix.verify.ok and res.scan.profile.frequency == "SCAN_ON_PUSH"


def test_child_pipeline_runner_tags_and_setup():
    import yaml

    y = flows.child_pipeline_yaml(None, head_is_fix=False, fix_enabled=True, image="i", when="on_success",
                                  tags="eks, shared", before_script="pip install mrsentry\nmrsentry version")
    job = yaml.safe_load(y)["mrsentry:no-fix-needed"]
    assert job["tags"] == ["eks", "shared"] and job["before_script"] == ["pip install mrsentry", "mrsentry version"]


def test_child_pipeline_include_and_extends(env):
    import yaml

    scan = fake_scan()
    from mrsentry.deps import discover, map_vulnerabilities

    graphs, _ = discover(FX.parent, run_build_tools=False)
    scan.mapping = map_vulnerabilities(scan.vulnerabilities, graphs, allow_major=False)
    inc = "- project: platform/mrsentry\n  ref: v1\n  file: /docs/gitlab-ci/java.gitlab-ci.yml\n"
    y = yaml.safe_load(flows.child_pipeline_yaml(scan, head_is_fix=False, fix_enabled=True, image="i",
                                                 when="on_success", include=inc, extends=".mrsentry_fix_base"))
    assert y["include"] == [{"project": "platform/mrsentry", "ref": "v1", "file": "/docs/gitlab-ci/java.gitlab-ci.yml"}]
    assert y["mrsentry:fix"]["extends"] == ".mrsentry_fix_base"
