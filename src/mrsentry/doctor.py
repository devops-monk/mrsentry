"""`mrsentry doctor`: pre-flight checks so pipeline failures are diagnosed in seconds."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Callable

from .config import Settings

TOOLS = ["git", "rg", "java", "mvn", "gradle", "node", "npm", "pnpm", "yarn", "python3", "pip", "poetry",
         "uv", "trivy", "grype", "osv-scanner", "docker"]


def run_doctor(s: Settings, *, offline: bool, llm_check: bool, echo: Callable[[str], None]) -> bool:
    ok = True

    def res(good: bool, label: str, detail: str = "", required: bool = True) -> None:
        nonlocal ok
        mark = "✔" if good else ("✘" if required else "!")
        echo(f"{mark} {label}{': ' + detail if detail else ''}")
        if required and not good:
            ok = False

    res(True, "configuration", "loaded")
    for t in TOOLS:
        if t == "osv-scanner":
            from .scanners import find_osv

            path = find_osv()
        else:
            path = shutil.which(t)
        detail = path or "not found"
        if path and t in ("git", "java", "node", "mvn"):
            try:
                v = subprocess.run([t, "--version" if t != "java" else "-version"], capture_output=True,
                                   text=True, timeout=15)
                detail = (v.stdout or v.stderr).splitlines()[0] if (v.stdout or v.stderr) else path
            except Exception:
                pass
        res(bool(path), f"tool {t}", detail, required=t == "git")

    if offline:
        return ok

    # GitLab
    if s.gitlab.url and s.gitlab.token:
        from .context import gitlab_client

        try:
            gl = gitlab_client(s)
            gl_ver = gl.version()
            res(True, "gitlab", f"{s.gitlab.url} v{gl_ver.get('version')}")
            u = gl.current_user()
            res(True, "gitlab identity", f"@{u.get('username')} (bot={u.get('bot', False)})")
            info = gl.token_info()
            if info:
                scopes = set(info.get("scopes") or [])
                need = {"api", "write_repository"}
                res(need <= scopes or "api" in scopes, "gitlab token scopes", ", ".join(sorted(scopes)))
                if info.get("expires_at"):
                    res(True, "gitlab token expires", str(info["expires_at"]), required=False)
            if s.gitlab.project:
                p = gl.project(s.gitlab.project)
                lvl = max(((p.get("permissions") or {}).get(k) or {}).get("access_level", 0)
                          for k in ("project_access", "group_access")) if p.get("permissions") else 0
                res(lvl >= 30 or lvl == 0, "project access", f"{p.get('path_with_namespace')} level={lvl} "
                    "(need Developer=30+)")
            gl.close()
        except Exception as e:
            res(False, "gitlab", str(e)[:300])
    else:
        res(False, "gitlab", "gitlab.url or token not set (MRSENTRY_GITLAB_TOKEN / GITLAB_TOKEN / gitlab.token_env)",
            required=False)

    # LLM
    if llm_check:
        from .llm import LLM

        try:
            llm = LLM(s.llm)
            out = llm.text("review", [{"role": "user", "content": "Reply with the single word: pong"}])
            res("pong" in out.lower(), "llm", f"{llm.model_name('review')} -> {out.strip()[:40]!r}")
        except Exception as e:
            res(False, "llm", str(e)[:300])

    # AWS / ECR
    if s.ecr.enabled and s.ecr.image:
        try:
            import boto3

            sess = boto3.session.Session(region_name=s.ecr.region or None)
            ident = sess.client("sts").get_caller_identity()
            res(True, "aws identity", ident.get("Arn", ""))
            from .ecr import ECRScanner

            prof = ECRScanner(s.ecr, session=sess).scan_profile(ECRScanner.parse_image(s.ecr.image)[1])
            res(True, "ecr scanning", prof.describe())
        except Exception as e:
            res(False, "aws/ecr", str(e)[:300])
    return ok
