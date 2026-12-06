"""Linked issues: the GitLab issues an MR closes or is named after, and Jira tickets named in its title, branch or
description. They are given to the reviewer so it can check the change against what was asked for."""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass

import httpx

from .config import IssuesConfig
from .gitlab import GitLabClient

log = logging.getLogger(__name__)

JIRA_KEY = re.compile(r"\b([A-Z][A-Z0-9_]{1,9}-\d{1,7})\b")
BRANCH_ISSUE = re.compile(r"^(\d+)-")
NOT_JIRA = {"UTF", "ISO", "SHA", "TLS", "RFC", "CVE", "CWE", "GHSA", "AES", "HTTP"}


@dataclass
class LinkedIssue:
    key: str
    title: str
    url: str
    body: str
    source: str  # "gitlab" | "jira"

    def prompt(self) -> str:
        return f"[{self.key}] {self.title}\n{self.body}".strip()


def jira_keys(cfg: IssuesConfig, *texts: str) -> list[str]:
    keys: list[str] = []
    for text in texts:
        for k in JIRA_KEY.findall(text or ""):
            prefix = k.split("-", 1)[0]
            if (prefix in cfg.jira_projects if cfg.jira_projects else prefix not in NOT_JIRA) and k not in keys:
                keys.append(k)
    return keys


def _text(v: object) -> str:
    """Jira v2 returns wiki text; some fields are objects or Atlassian document trees: keep their text."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        if "text" in v and isinstance(v["text"], str):
            return v["text"]
        if "value" in v and isinstance(v["value"], str):
            return v["value"]
        return " ".join(_text(c) for c in v.get("content") or [])
    if isinstance(v, list):
        return "\n".join(_text(x) for x in v)
    return str(v)


class JiraClient:
    def __init__(self, url: str, token: str, user: str = "", *, timeout: float = 15.0,
                 transport: httpx.BaseTransport | None = None):
        auth = httpx.BasicAuth(user, token) if user else None
        headers = {"Accept": "application/json", "User-Agent": "mrsentry"}
        if not user:
            headers["Authorization"] = f"Bearer {token}"
        self.base = url.rstrip("/")
        self._http = httpx.Client(base_url=self.base, auth=auth, headers=headers, timeout=timeout,
                                  transport=transport)

    def issue(self, key: str, extra_fields: list[str]) -> dict | None:
        fields = ",".join(["summary", "description", "issuetype", "status", *extra_fields])
        r = self._http.get(f"/rest/api/2/issue/{key}", params={"fields": fields})
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    def close(self) -> None:
        self._http.close()


def jira_client(cfg: IssuesConfig, env: dict[str, str] | None = None) -> JiraClient | None:
    env = dict(os.environ) if env is None else env
    url = cfg.jira_url or env.get("JIRA_URL", "")
    token = env.get(cfg.jira_token_env, "")
    if not url or not token:
        return None
    return JiraClient(url, token, env.get(cfg.jira_user_env, ""))


def linked_issues(cfg: IssuesConfig, gl: GitLabClient, project_id: int | str, mr: dict, *,
                  jira: JiraClient | None = None) -> tuple[list[LinkedIssue], list[str]]:
    """Return (issues, notes). Lookup failures are notes, never errors: the review goes on without them."""
    if not cfg.enabled:
        return [], []
    out: list[LinkedIssue] = []
    notes: list[str] = []
    if cfg.gitlab:
        try:
            found = list(gl.mr_closes_issues(project_id, mr["iid"]))
            m = BRANCH_ISSUE.match(mr.get("source_branch") or "")
            if m and not any(str(i.get("iid")) == m.group(1) for i in found):
                extra = gl.issue(project_id, int(m.group(1)))
                if extra:
                    found.append(extra)
            for i in found:
                out.append(LinkedIssue(f"#{i.get('iid')}", i.get("title") or "", i.get("web_url") or "",
                                       (i.get("description") or "")[:cfg.max_chars], "gitlab"))
        except Exception as e:
            notes.append(f"could not read linked GitLab issues: {str(e)[:160]}")
    try:  # commit messages such as "feat(SCRUM-5): add cancel" name the ticket too
        commits = "\n".join(f"{c.get('title', '')}\n{c.get('message') or ''}"
                            for c in gl.mr_commits(project_id, mr["iid"]))
    except Exception:
        commits = ""
    keys = jira_keys(cfg, mr.get("title", ""), mr.get("source_branch", ""), mr.get("description") or "", commits)
    if keys and jira is None:
        what = "JIRA_API_TOKEN" if cfg.jira_url else "issues.jira_url (or JIRA_URL), JIRA_USER and JIRA_API_TOKEN"
        notes.append(f"Jira ticket(s) {', '.join(keys[:3])} are named in this MR, but Jira is not configured: set "
                     f"{what} so the review can check the change against them")
    if keys and jira is not None:
        for key in keys[:cfg.max_issues]:
            try:
                data = jira.issue(key, cfg.jira_fields)
            except Exception as e:
                notes.append(f"could not read Jira {key}: {str(e)[:160]}")
                continue
            if not data:
                notes.append(f"Jira {key} was not found, or the token cannot see it")
                continue
            f = data.get("fields") or {}
            body = _text(f.get("description"))
            for name in cfg.jira_fields:
                if f.get(name):
                    body += f"\n\n{name}:\n{_text(f[name])}"
            kind = _text((f.get("issuetype") or {}).get("name"))
            title = f"{f.get('summary', '')}" + (f" ({kind})" if kind else "")
            out.append(LinkedIssue(key, title, f"{jira.base}/browse/{key}", body.strip()[:cfg.max_chars], "jira"))
    return out[:cfg.max_issues], notes
