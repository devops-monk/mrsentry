"""Thin GitLab REST v4 client: pagination, retries, typed errors. No token ever appears in logs or URLs."""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import quote

import httpx

from ..errors import AuthError, GitLabError

log = logging.getLogger(__name__)


def project_ref(project: str | int) -> str:
    s = str(project)
    return s if s.isdigit() else quote(s, safe="")


class GitLabClient:
    def __init__(self, url: str, token: str, *, verify: bool | str = True, timeout: float = 30.0,
                 max_retries: int = 4, transport: httpx.BaseTransport | None = None):
        if not url:
            raise GitLabError("GitLab URL is not configured (gitlab.url / CI_SERVER_URL)")
        if not token:
            raise AuthError("GitLab token is not configured: set MRSENTRY_GITLAB_TOKEN or GITLAB_TOKEN, "
                            "or point gitlab.token_env at your own variable")
        self.base_url = url.rstrip("/")
        self.max_retries = max_retries
        self._http = httpx.Client(
            base_url=f"{self.base_url}/api/v4",
            headers={"PRIVATE-TOKEN": token, "User-Agent": "mrsentry"},
            verify=verify, timeout=timeout, transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    # --- core ----------------------------------------------------------------------------------------------
    def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        delay = 1.0
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._http.request(method, path, **kw)
            except httpx.TransportError as e:
                if attempt >= self.max_retries:
                    raise GitLabError(f"{method} {path}: {e}") from e
                time.sleep(delay)
                delay *= 2
                continue
            if resp.status_code == 429 or resp.status_code >= 500:
                if attempt >= self.max_retries:
                    break
                wait = float(resp.headers.get("Retry-After", delay))
                log.debug("GitLab %s %s -> %s, retrying in %.1fs", method, path, resp.status_code, wait)
                time.sleep(min(wait, 60))
                delay *= 2
                continue
            break
        if resp.status_code in (401, 403):
            raise AuthError(f"GitLab {method} {path}: {resp.status_code} {self._msg(resp)}")
        if resp.status_code >= 400:
            raise GitLabError(f"GitLab {method} {path}: {resp.status_code} {self._msg(resp)}", resp.status_code)
        return resp

    @staticmethod
    def _msg(resp: httpx.Response) -> str:
        try:
            body = resp.json()
            return str(body.get("message") or body.get("error") or body)[:500]
        except Exception:
            return resp.text[:500]

    def get(self, path: str, **params: Any) -> Any:
        return self.request("GET", path, params=params or None).json()

    def post(self, path: str, json: dict | None = None) -> Any:
        r = self.request("POST", path, json=json or {})
        return r.json() if r.content else {}

    def put(self, path: str, json: dict | None = None) -> Any:
        r = self.request("PUT", path, json=json or {})
        return r.json() if r.content else {}

    def delete(self, path: str) -> None:
        self.request("DELETE", path)

    def paginate(self, path: str, per_page: int = 100, max_pages: int = 200, **params: Any) -> list[Any]:
        items: list[Any] = []
        page = 1
        while page and page <= max_pages:
            r = self.request("GET", path, params={**params, "per_page": per_page, "page": page})
            data = r.json()
            if not isinstance(data, list):
                return [data]
            items.extend(data)
            if "X-Next-Page" in r.headers:
                nxt = r.headers["X-Next-Page"]
                page = int(nxt) if nxt.isdigit() else 0
            else:  # keyset pagination / header stripped by a proxy
                page = page + 1 if len(data) == per_page else 0
        return items

    # --- identity --------------------------------------------------------------------------------------------
    def current_user(self) -> dict:
        return self.get("/user")

    def token_info(self) -> dict | None:
        try:
            return self.get("/personal_access_tokens/self")
        except GitLabError:
            return None

    def version(self) -> dict:
        return self.get("/version")

    # --- projects / MRs --------------------------------------------------------------------------------------
    def project(self, project: str | int) -> dict:
        return self.get(f"/projects/{project_ref(project)}")

    def mr(self, project: str | int, iid: int) -> dict:
        return self.get(f"/projects/{project_ref(project)}/merge_requests/{iid}")

    def mr_versions(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/versions")

    def mr_diffs(self, project: str | int, iid: int) -> list[dict]:
        p = f"/projects/{project_ref(project)}/merge_requests/{iid}/diffs"
        try:
            return self.paginate(p)
        except GitLabError as e:
            if e.status != 404:
                raise
            # GitLab < 15.7 has no /diffs; fall back to deprecated /changes.
            return self.get(f"/projects/{project_ref(project)}/merge_requests/{iid}/changes",
                            access_raw_diffs=True).get("changes", [])

    def mr_discussions(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/discussions")

    def mr_commits(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/commits", max_pages=3)

    def mr_closes_issues(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/closes_issues")

    def issue(self, project: str | int, issue_iid: int) -> dict | None:
        try:
            return self.get(f"/projects/{project_ref(project)}/issues/{issue_iid}")
        except GitLabError as e:
            if e.status == 404:
                return None
            raise

    def note_awards(self, project: str | int, iid: int, note_id: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/notes/{note_id}/award_emoji")

    def mr_notes(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/notes", sort="asc")

    def create_note(self, project: str | int, iid: int, body: str) -> dict:
        return self.post(f"/projects/{project_ref(project)}/merge_requests/{iid}/notes", {"body": body})

    def update_note(self, project: str | int, iid: int, note_id: int, body: str) -> dict:
        return self.put(f"/projects/{project_ref(project)}/merge_requests/{iid}/notes/{note_id}", {"body": body})

    def delete_note(self, project: str | int, iid: int, note_id: int) -> None:
        self.delete(f"/projects/{project_ref(project)}/merge_requests/{iid}/notes/{note_id}")

    def create_discussion(self, project: str | int, iid: int, body: str, position: dict | None = None) -> dict:
        payload: dict[str, Any] = {"body": body}
        if position:
            payload["position"] = position
        return self.post(f"/projects/{project_ref(project)}/merge_requests/{iid}/discussions", payload)

    def reply_discussion(self, project: str | int, iid: int, discussion_id: str, body: str) -> dict:
        return self.post(
            f"/projects/{project_ref(project)}/merge_requests/{iid}/discussions/{discussion_id}/notes",
            {"body": body})

    def resolve_discussion(self, project: str | int, iid: int, discussion_id: str, resolved: bool = True) -> dict:
        return self.put(f"/projects/{project_ref(project)}/merge_requests/{iid}/discussions/{discussion_id}",
                        {"resolved": resolved})

    # Draft notes (GitLab >= 13.2 premium/ce 15.x): batch publish -> single notification.
    def list_draft_notes(self, project: str | int, iid: int) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests/{iid}/draft_notes")

    def create_draft_note(self, project: str | int, iid: int, body: str, position: dict | None = None) -> dict:
        payload: dict[str, Any] = {"note": body}
        if position:
            payload["position"] = position
        return self.post(f"/projects/{project_ref(project)}/merge_requests/{iid}/draft_notes", payload)

    def delete_draft_note(self, project: str | int, iid: int, draft_id: int) -> None:
        self.delete(f"/projects/{project_ref(project)}/merge_requests/{iid}/draft_notes/{draft_id}")

    def bulk_publish_drafts(self, project: str | int, iid: int) -> None:
        self.request("POST", f"/projects/{project_ref(project)}/merge_requests/{iid}/draft_notes/bulk_publish")

    def mr_pipelines(self, project: str | int, iid: int) -> list[dict]:
        return self.get(f"/projects/{project_ref(project)}/merge_requests/{iid}/pipelines")

    def list_mrs(self, project: str | int, **params: Any) -> list[dict]:
        return self.paginate(f"/projects/{project_ref(project)}/merge_requests", **params)

    def create_mr(self, project: str | int, **payload: Any) -> dict:
        return self.post(f"/projects/{project_ref(project)}/merge_requests", payload)

    def update_mr(self, project: str | int, iid: int, **payload: Any) -> dict:
        return self.put(f"/projects/{project_ref(project)}/merge_requests/{iid}", payload)

    def protected_branches(self, project: str | int) -> list[dict]:
        try:
            return self.paginate(f"/projects/{project_ref(project)}/protected_branches")
        except (GitLabError, AuthError):
            return []

    def branch(self, project: str | int, name: str) -> dict | None:
        try:
            return self.get(f"/projects/{project_ref(project)}/repository/branches/{quote(name, safe='')}")
        except GitLabError as e:
            if e.status == 404:
                return None
            raise

    def ci_lint(self, project: str | int, content: str) -> dict:
        return self.post(f"/projects/{project_ref(project)}/ci/lint", {"content": content})
