#!/usr/bin/env python3
"""End-to-end test against a real (disposable) self-managed GitLab.

Exercises the real GitLab API and git-over-HTTP paths that unit tests can only fake:
  1. seed a project + MR with an SQL injection
  2. `mrsentry review` twice -> exactly one inline DiffNote on the right line + one overview note (idempotent)
  3. `mrsentry fix --mode new-mr` twice from a scan report -> exactly one fix MR with the bumped requirement
  4. `mrsentry fix --mode existing-mr` -> fix commit (with loop-guard trailer) pushed onto the MR source branch
  5. `mrsentry run mr --dry-run` -> generated child pipeline YAML
  6. GitLab CI lint of templates/ci/mrsentry.gitlab-ci.yml

The LLM is LiteLLM's `mock_response`, so no provider credentials are needed.

Environment:
  MRSENTRY_E2E_GITLAB_URL       GitLab base URL (default http://gitlab, the CI service alias)
  MRSENTRY_E2E_GITLAB_TOKEN     admin/bot PAT; otherwise one is minted for root via the password grant
  GITLAB_ROOT_PASSWORD          root password for the password grant
  MRSENTRY_E2E_BOOT_TIMEOUT     seconds to wait for GitLab to become ready (default 900)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import httpx
import yaml

ROOT = Path(__file__).resolve().parent.parent
URL = os.environ.get("MRSENTRY_E2E_GITLAB_URL", "http://gitlab").rstrip("/")
PROJECT = f"e2e-app-{int(time.time())}"

BASE_DB = "import sqlite3\n"
FEATURE_DB = '''import sqlite3


def find_user(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()
'''
SQLI_LINE = 6
SQLI_EVIDENCE = '''cur.execute("SELECT * FROM users WHERE name = '" + name + "'")'''


def log(msg: str) -> None:
    print(f"[e2e] {msg}", flush=True)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise SystemExit(f"[e2e] FAIL: {msg}")
    log(f"ok: {msg}")


# --- GitLab bootstrap ---------------------------------------------------------------------------------------
def wait_ready(timeout: int) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = httpx.get(f"{URL}/users/sign_in", timeout=10)
            if r.status_code == 200:
                log("GitLab is up")
                return
        except httpx.HTTPError:
            pass
        time.sleep(10)
    raise SystemExit(f"[e2e] GitLab at {URL} not ready after {timeout}s")


def mint_token() -> str:
    if tok := os.environ.get("MRSENTRY_E2E_GITLAB_TOKEN"):
        return tok
    password = os.environ.get("GITLAB_ROOT_PASSWORD")
    if not password:
        raise SystemExit("[e2e] set MRSENTRY_E2E_GITLAB_TOKEN or GITLAB_ROOT_PASSWORD")
    # The API may come up shortly after the sign-in page; retry the password grant for a while.
    for _ in range(30):
        r = httpx.post(f"{URL}/oauth/token", data={"grant_type": "password", "username": "root",
                                                   "password": password}, timeout=30)
        if r.status_code == 200:
            break
        if r.status_code in (400, 401) and "unsupported_grant_type" in r.text:
            break
        time.sleep(10)
    if r.status_code != 200:
        # GitLab 18+ removed the password grant without OAuth client credentials.
        raise SystemExit(f"[e2e] password grant failed ({r.status_code}); set MRSENTRY_E2E_GITLAB_TOKEN to an admin "
                         "PAT, e.g. via `gitlab-rails runner` inside the GitLab container")
    oauth ={"Authorization": f"Bearer {r.json()['access_token']}"}
    expires = (date.today() + timedelta(days=2)).isoformat()
    r = httpx.post(f"{URL}/api/v4/users/1/personal_access_tokens", headers=oauth, timeout=30,
                   json={"name": "mrsentry-e2e", "scopes": ["api", "write_repository"], "expires_at": expires})
    r.raise_for_status()
    return r.json()["token"]


class API:
    def __init__(self, token: str):
        self.c = httpx.Client(base_url=f"{URL}/api/v4", headers={"PRIVATE-TOKEN": token}, timeout=60)

    def __call__(self, method: str, path: str, **kw):
        r = self.c.request(method, path, **kw)
        if r.status_code >= 400:
            raise SystemExit(f"[e2e] {method} {path} -> {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else None

    def all(self, path: str, **params):
        out, page = [], 1
        while True:
            r = self.c.get(path, params={**params, "per_page": 100, "page": page})
            r.raise_for_status()
            out += r.json()
            if not r.headers.get("X-Next-Page"):
                return out
            page = int(r.headers["X-Next-Page"])


def commit(api: API, pid: int, branch: str, message: str, files: dict[str, str], start: str | None = None,
           action: str = "create") -> None:
    body = {"branch": branch, "commit_message": message,
            "actions": [{"action": action, "file_path": p, "content": c} for p, c in files.items()]}
    if start:
        body["start_branch"] = start
    api("POST", f"/projects/{pid}/repository/commits", json=body)


# --- mrsentry invocation ------------------------------------------------------------------------------------
def write_config(tmp: Path) -> Path:
    review = {"summary": "Adds a user lookup helper.", "findings": [{
        "file": "app/db.py", "side": "new", "start_line": SQLI_LINE, "end_line": SQLI_LINE,
        "severity": "high", "category": "security", "title": "SQL injection via string concatenation",
        "body": "`name` is concatenated into the query. Use a parameterized query: "
                "`cur.execute(\"SELECT * FROM users WHERE name = ?\", (name,))`.",
        "evidence": SQLI_EVIDENCE, "confidence": 0.97, "cwe": "CWE-89"}]}
    critic = {"decisions": [{"index": 0, "keep": True}], "verdict": "request_changes",
              "overall_summary": "Introduces an SQL injection in `find_user`."}

    def mock(payload: dict) -> dict:
        return {"model": "openai/gpt-4o-mini",
                "extra": {"mock_response": json.dumps(payload), "api_key": "dummy"}}

    cfg = {"gitlab": {"url": URL},
           "llm": {"profiles": {"default": mock(review), "critic": mock(critic)},
                   "roles": {"review": "default", "summarize": "critic", "fix_repair": "default"}}}
    path = tmp / "mrsentry-e2e.yml"
    path.write_text(yaml.safe_dump(cfg, sort_keys=False))
    return path


def mrsentry(token: str, cfg: Path, out: Path, *args: str, ok_codes=(0, 1)) -> int:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CI_", "GITLAB_"))}
    env["MRSENTRY_GITLAB_TOKEN"] = token
    cmd = [sys.executable, "-m", "mrsentry.cli", *args, "-c", str(cfg), "-o", str(out)]
    log("$ mrsentry " + " ".join(args))
    p = subprocess.run(cmd, env=env, cwd=out.parent, text=True, capture_output=True)
    print(p.stdout[-4000:], p.stderr[-4000:], sep="\n", flush=True)
    if p.returncode not in ok_codes:
        raise SystemExit(f"[e2e] mrsentry {args[0]} exited {p.returncode}")
    return p.returncode


def scan_report(path: Path) -> Path:
    from mrsentry.config import Severity
    from mrsentry.ecr import ScanProfile, ScanResult, Vulnerability

    v = Vulnerability(id="CVE-2024-35195", severity=Severity.high, package="requests", version="2.25.0",
                      fixed_version="2.32.0", ecosystem="pypi", package_manager="PYTHONPKG",
                      file_path="/app/requirements.txt", source="ecr-enhanced")
    scan = ScanResult(image_uri="123456789012.dkr.ecr.eu-west-1.amazonaws.com/e2e-app@sha256:" + "b" * 64,
                      repository="e2e-app", tag="latest", digest="sha256:" + "b" * 64,
                      profile=ScanProfile("ENHANCED", "CONTINUOUS_SCAN", "*", "registry"), source="ecr-enhanced",
                      scan_completed_at=datetime.now(UTC), status="ACTIVE", vulnerabilities=[v])
    path.write_text(json.dumps({"scan": scan.to_json()}))
    return path


def marker_notes(api: API, pid: int, iid: int) -> tuple[list[dict], list[dict]]:
    notes = [n for d in api.all(f"/projects/{pid}/merge_requests/{iid}/discussions") for n in d["notes"]]
    findings = [n for n in notes if "mrsentry:finding" in n["body"]]
    overview = [n for n in notes if "mrsentry:overview" in n["body"]]
    return findings, overview


# --- scenario -----------------------------------------------------------------------------------------------
def main() -> None:
    wait_ready(int(os.environ.get("MRSENTRY_E2E_BOOT_TIMEOUT", "900")))
    token = mint_token()
    api = API(token)
    proj = api("POST", "/projects", json={"name": PROJECT, "initialize_with_readme": True,
                                          "default_branch": "main", "visibility": "private"})
    pid, path = proj["id"], proj["path_with_namespace"]
    log(f"project {path} (id {pid})")
    commit(api, pid, "main", "base", {"requirements.txt": "requests==2.25.0\n", "app/db.py": BASE_DB})
    commit(api, pid, "feature/user-lookup", "add find_user", {"app/db.py": FEATURE_DB}, start="main",
           action="update")
    mr = api("POST", f"/projects/{pid}/merge_requests", json={"source_branch": "feature/user-lookup",
                                                              "target_branch": "main", "title": "Add user lookup"})
    iid = mr["iid"]
    for _ in range(30):  # diff versions are computed asynchronously
        if api("GET", f"/projects/{pid}/merge_requests/{iid}/versions"):
            break
        time.sleep(2)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cfg = write_config(tmp)
        report = scan_report(tmp / "scan-report.json")
        target = ["--project", path, "--gitlab-url", URL]

        # 1-2. review, twice
        for i in (1, 2):
            mrsentry(token, cfg, tmp / f"review{i}", "review", *target, "--mr", str(iid))
            findings, overview = marker_notes(api, pid, iid)
            check(len(findings) == 1, f"run {i}: exactly one inline finding (got {len(findings)})")
            check(len(overview) == 1, f"run {i}: exactly one overview note (got {len(overview)})")
        pos = findings[0].get("position") or {}
        check(findings[0]["type"] == "DiffNote" and pos.get("new_path") == "app/db.py"
              and pos.get("new_line") == SQLI_LINE, f"finding anchored at app/db.py:{SQLI_LINE}")
        check("SQL injection" in overview[0]["body"], "overview mentions the finding")
        check((tmp / "review1" / "gl-code-quality-report.json").exists(), "code quality artifact written")

        # 3. fix -> new MR, twice (idempotent per CVE set)
        for i in (1, 2):
            mrsentry(token, cfg, tmp / f"fixnew{i}", "fix", *target, "--mode", "new-mr", "--target-branch", "main",
                     "--scan-report", str(report), "--no-llm-repair", ok_codes=(0,))
            bot_mrs = [m for m in api.all(f"/projects/{pid}/merge_requests", state="opened")
                       if m["source_branch"].startswith("mrsentry/vuln-fix/")]
            check(len(bot_mrs) == 1, f"run {i}: exactly one open fix MR (got {len(bot_mrs)})")
        fix_branch = bot_mrs[0]["source_branch"]
        raw = api.c.get(f"/projects/{pid}/repository/files/requirements.txt/raw", params={"ref": fix_branch}).text
        check("requests==2.32.0" in raw, f"fix MR bumps requests (requirements.txt: {raw.strip()!r})")
        check("CVE-2024-35195" in bot_mrs[0]["description"], "fix MR description lists the CVE")

        # 4. fix -> existing MR
        mrsentry(token, cfg, tmp / "fixexisting", "fix", *target, "--mr", str(iid), "--mode", "existing-mr",
                 "--scan-report", str(report), "--no-llm-repair", ok_codes=(0,))
        head = api("GET", f"/projects/{pid}/repository/commits/feature%2Fuser-lookup")
        check("Mrsentry-Fix:" in head["message"], "fix commit pushed to MR source branch with loop-guard trailer")
        raw = api.c.get(f"/projects/{pid}/repository/files/requirements.txt/raw",
                        params={"ref": "feature/user-lookup"}).text
        check("requests==2.32.0" in raw, "MR branch now has the bumped requirement")

        # 5. orchestrated MR flow writes the child pipeline
        mrsentry(token, cfg, tmp / "runmr", "run", "mr", *target, "--mr", str(iid), "--dry-run")
        child = tmp / "runmr" / "fix-pipeline.yml"
        check(child.exists() and isinstance(yaml.safe_load(child.read_text()), dict), "child pipeline YAML valid")

        # 6. the consumer CI template passes GitLab's own linter
        lint = api("POST", f"/projects/{pid}/ci/lint",
                   json={"content": (ROOT / "templates/ci/mrsentry.gitlab-ci.yml").read_text()})
        check(lint.get("valid") is True, f"CI template lint {lint.get('errors') or ''}")

    log("ALL PASSED")


if __name__ == "__main__":
    main()
