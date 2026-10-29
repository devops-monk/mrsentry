"""In-memory GitLab API (the subset mrsentry uses) served through httpx.MockTransport.

It enforces GitLab's position rules so tests catch the classic `line_code can't be blank` bug.
"""

from __future__ import annotations

import json
import re
from itertools import count

import httpx

from mrsentry.diff import from_gitlab_change


class FakeGitLab:
    def __init__(self, *, project_id=1, iid=5, refs, changes, http_url="", bot_id=99, drafts_supported=True,
                 title="Add user lookup", description=""):
        self.project = {"id": project_id, "path_with_namespace": "grp/app", "default_branch": "main",
                        "http_url_to_repo": http_url, "web_url": "https://gl.test/grp/app",
                        "permissions": {"project_access": {"access_level": 40}}}
        self.iid = iid
        self.refs = refs
        self.changes = changes
        self.bot = {"id": bot_id, "username": "mrsentry-bot", "bot": True}
        self.mr = {"iid": iid, "id": 500, "state": "opened", "title": title, "description": description,
                   "sha": refs["head_sha"], "source_branch": "feature", "target_branch": "main",
                   "web_url": f"https://gl.test/grp/app/-/merge_requests/{iid}", "author": {"id": 7},
                   "source_project_id": project_id, "target_project_id": project_id, "draft": False,
                   "diff_refs": refs}
        self.discussions: list[dict] = []
        self.drafts: list[dict] = []
        self.drafts_supported = drafts_supported
        self.mrs: list[dict] = []
        self._ids = count(1000)
        self.requests: list[tuple[str, str]] = []
        self.rejected_positions: list[dict] = []
        self.issues: dict[int, dict] = {}      # iid -> issue
        self.closes: list[int] = []            # iids the MR closes
        self.awards: dict[int, list[dict]] = {}  # note id -> award emoji

    # ------------------------------------------------------------------------------------------------------
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _validate_position(self, pos: dict | None) -> str | None:
        if not pos or pos.get("position_type") == "file":
            return None
        for c in self.changes:
            if c["new_path"] == pos.get("new_path"):
                fd = from_gitlab_change(c)
                for ln in fd.iter_lines():
                    if ln.kind == "add" and pos.get("new_line") == ln.new and "old_line" not in pos:
                        return None
                    if ln.kind == "del" and pos.get("old_line") == ln.old and "new_line" not in pos:
                        return None
                    if ln.kind == "ctx" and pos.get("new_line") == ln.new and pos.get("old_line") == ln.old:
                        return None
                return "line_code can't be blank"
        return "file not in diff"

    def _discussion(self, body: str, position: dict | None) -> dict:
        nid = next(self._ids)
        note = {"id": nid, "body": body, "author": self.bot, "resolved": False, "resolvable": bool(position),
                "position": position, "type": "DiffNote" if position else None}
        d = {"id": f"d{nid}", "notes": [note]}
        self.discussions.append(d)
        return d

    def handle(self, request: httpx.Request) -> httpx.Response:
        m, path = request.method, request.url.path
        self.requests.append((m, path))
        body = json.loads(request.content or b"{}") if request.content else {}
        P = rf"/api/v4/projects/{self.project['id']}"
        MR = rf"{P}/merge_requests/{self.iid}"

        def ok(data, status=200, headers=None):
            return httpx.Response(status, json=data, headers=headers or {})

        if path == "/api/v4/user":
            return ok(self.bot)
        if path == "/api/v4/version":
            return ok({"version": "17.5.0"})
        if path == "/api/v4/personal_access_tokens/self":
            return ok({"scopes": ["api", "write_repository"]})
        if re.fullmatch(r"/api/v4/projects/[^/]+", path) and m == "GET":
            return ok(self.project)
        if path == MR and m == "GET":
            return ok(self.mr)
        if path == MR and m == "PUT":
            self._update_mr(self.mr, body)
            return ok(self.mr)
        if path == f"{MR}/versions":
            return ok([{"id": 1, "base_commit_sha": self.refs["base_sha"], "start_commit_sha": self.refs["start_sha"],
                        "head_commit_sha": self.refs["head_sha"]}])
        if path == f"{MR}/diffs":
            return ok(self.changes, headers={"X-Next-Page": ""})
        if path == f"{MR}/pipelines":
            return ok([{"id": 1, "status": "success"}])
        if path == f"{MR}/discussions" and m == "GET":
            return ok(self.discussions, headers={"X-Next-Page": ""})
        if path == f"{MR}/discussions" and m == "POST":
            err = self._validate_position(body.get("position"))
            if err:
                self.rejected_positions.append(body.get("position"))
                return ok({"message": {"base": [err]}}, 400)
            return ok(self._discussion(body["body"], body.get("position")), 201)
        mm = re.fullmatch(rf"{MR}/discussions/([^/]+)/notes", path)
        if mm and m == "POST":
            d = next(d for d in self.discussions if d["id"] == mm.group(1))
            note = {"id": next(self._ids), "body": body["body"], "author": self.bot}
            d["notes"].append(note)
            return ok(note, 201)
        mm = re.fullmatch(rf"{MR}/discussions/([^/]+)", path)
        if mm and m == "PUT":
            d = next(d for d in self.discussions if d["id"] == mm.group(1))
            for n in d["notes"]:
                n["resolved"] = body.get("resolved", True)
            return ok(d)
        if path == f"{MR}/notes" and m == "GET":
            return ok([n for d in self.discussions for n in d["notes"]], headers={"X-Next-Page": ""})
        if path == f"{MR}/notes" and m == "POST":
            return ok(self._discussion(body["body"], None)["notes"][0], 201)
        mm = re.fullmatch(rf"{MR}/notes/(\d+)", path)
        if mm:
            nid = int(mm.group(1))
            for d in list(self.discussions):
                for n in d["notes"]:
                    if n["id"] == nid:
                        if m == "PUT":
                            n["body"] = body["body"]
                            return ok(n)
                        if m == "DELETE":
                            d["notes"].remove(n)
                            if not d["notes"]:
                                self.discussions.remove(d)
                            return httpx.Response(204)
            return ok({"message": "404 Not found"}, 404)
        if path.startswith(f"{MR}/draft_notes"):
            if not self.drafts_supported:
                return ok({"message": "404 Not Found"}, 404)
            if path == f"{MR}/draft_notes" and m == "GET":
                return ok(self.drafts, headers={"X-Next-Page": ""})
            if path == f"{MR}/draft_notes" and m == "POST":
                err = self._validate_position(body.get("position"))
                if err:
                    self.rejected_positions.append(body.get("position"))
                    return ok({"message": err}, 400)
                d = {"id": next(self._ids), "note": body["note"], "position": body.get("position")}
                self.drafts.append(d)
                return ok(d, 201)
            if path == f"{MR}/draft_notes/bulk_publish":
                for d in self.drafts:
                    self._discussion(d["note"], d["position"])
                self.drafts = []
                return httpx.Response(204)
            mm = re.fullmatch(rf"{MR}/draft_notes/(\d+)", path)
            if mm and m == "DELETE":
                self.drafts = [d for d in self.drafts if d["id"] != int(mm.group(1))]
                return httpx.Response(204)
        if path == f"{P}/merge_requests" and m == "GET":
            state = request.url.params.get("state")
            src = request.url.params.get("source_branch")
            return ok([x for x in self.mrs if (not state or x["state"] == state)
                       and (not src or x["source_branch"] == src)], headers={"X-Next-Page": ""})
        if path == f"{P}/merge_requests" and m == "POST":
            new = {"iid": 100 + len(self.mrs), "state": "opened", "web_url": f"https://gl.test/mr/{len(self.mrs)}",
                   **body}
            self.mrs.append(new)
            return ok(new, 201)
        mm = re.fullmatch(rf"{P}/merge_requests/(\d+)", path)
        if mm and m == "PUT":
            x = next(x for x in self.mrs if x["iid"] == int(mm.group(1)))
            self._update_mr(x, body)
            if body.get("state_event") == "close":
                x["state"] = "closed"
            return ok(x)
        mm = re.fullmatch(rf"{MR}/notes/(\d+)/award_emoji", path)
        if mm and m == "GET":
            return ok(self.awards.get(int(mm.group(1)), []), headers={"X-Next-Page": ""})
        if path == f"{MR}/closes_issues" and m == "GET":
            return ok([self.issues[i] for i in self.closes], headers={"X-Next-Page": ""})
        mm = re.fullmatch(rf"{P}/issues/(\d+)", path)
        if mm and m == "GET":
            i = self.issues.get(int(mm.group(1)))
            return ok(i) if i else ok({"message": "404 Issue Not Found"}, 404)
        if path == f"{P}/protected_branches":
            return ok([{"name": "main"}], headers={"X-Next-Page": ""})
        if path.startswith(f"{P}/repository/branches/"):
            return ok({"message": "404 Branch Not Found"}, 404)
        return ok({"message": f"unhandled {m} {path}"}, 404)

    @staticmethod
    def _update_mr(x: dict, body: dict) -> None:
        body = dict(body)
        labels = set(x.get("labels") or [])
        labels |= set(filter(None, (body.pop("add_labels", "") or "").split(",")))
        labels -= set((body.pop("remove_labels", "") or "").split(","))
        x["labels"] = sorted(labels)
        x.update(body)

    # helpers for assertions
    def finding_threads(self):
        return [d for d in self.discussions if "mrsentry:finding" in d["notes"][0]["body"]]

    def overview_notes(self):
        return [d["notes"][0] for d in self.discussions if "mrsentry:overview" in d["notes"][0]["body"]]
