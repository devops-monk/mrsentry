"""Publish findings to a GitLab MR idempotently.

* Every bot note carries a hidden marker with the finding fingerprint.
* Re-runs skip findings already posted, resolve threads whose finding disappeared (for re-reviewed files only),
  and update the single overview note in place.
* Inline comments go through draft notes + bulk publish (one notification); falls back to direct discussions.
* Position fallback chain: text position -> file position -> listed in overview.
"""

from __future__ import annotations

import base64
import json
import logging
import re
from dataclasses import dataclass, field

from ..config import Severity
from ..diff import gitlab_file_position, gitlab_position
from ..errors import AuthError, GitLabError, HeadMovedError
from ..gitlab import GitLabClient
from .engine import AnchoredFinding
from .style import bulletize

log = logging.getLogger(__name__)

FINDING_MARK = "<!-- mrsentry:finding fp={fp}{g} -->"
FINDING_RE = re.compile(r"<!-- mrsentry:finding fp=([0-9a-f]{8,40})(?: g=[^ ]+)? -->")
OVERVIEW_MARK = "<!-- mrsentry:overview -->"
STATE_RE = re.compile(r"<!-- mrsentry:state ([A-Za-z0-9+/=]+) -->")
SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def encode_state(state: dict) -> str:
    return f"<!-- mrsentry:state {base64.b64encode(json.dumps(state).encode()).decode()} -->"


def decode_state(body: str) -> dict:
    m = STATE_RE.search(body or "")
    if not m:
        return {}
    try:
        return json.loads(base64.b64decode(m.group(1)))
    except Exception:
        return {}


def render_finding(a: AnchoredFinding, *, suggestions: bool = True, bullets: bool = True) -> str:
    f = a.finding
    sev = f.severity.value
    parts = [f"{SEV_EMOJI[sev]} **{sev.upper()}** · {f.category}"
             + (f" · `{f.guideline_id}`" if f.guideline_id else "") + (f" · {f.cwe}" if f.cwe else ""),
             "", f"**{f.title.strip()}**", "", bulletize(f.body) if bullets else f.body.strip()]
    if a.line is None:
        parts.insert(0, f"`{f.file}:{f.start_line}`")
    if suggestions and f.suggestion and a.line is not None and a.side == "new":
        span = max(0, (f.end_line or f.start_line) - f.start_line)
        fence = "````" if "```" in f.suggestion.code else "```"
        if f.suggestion.ready_for_replacement:
            parts += ["", f"{fence}suggestion:-0+{span}", f.suggestion.code.rstrip("\n"), fence]
        else:
            lang = ""
            parts += ["", "Possible fix:", f"{fence}{lang}", f.suggestion.code.rstrip("\n"), fence]
    origin = {"secret": "secret scan", "rule": f"matched rule `{f.guideline_id}`"}.get(a.origin)
    parts += ["", "<sub>mrsentry · " + (origin or f"confidence {f.confidence:.0%}"
                                        + (" · verified with repo tools" if f.verified_by_tools else "")) + "</sub>",
              FINDING_MARK.format(fp=a.fingerprint, g=f" g={f.guideline_id}" if f.guideline_id else "")]
    return "\n".join(parts)


@dataclass
class ExistingThread:
    discussion_id: str
    note_id: int
    fingerprint: str
    resolved: bool
    path: str


@dataclass
class PublishReport:
    posted: list[str] = field(default_factory=list)
    skipped_existing: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    file_level: list[str] = field(default_factory=list)
    overview_only: list[AnchoredFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    overview_note_id: int | None = None
    thread_links: dict[str, str] = field(default_factory=dict)


class Publisher:
    def __init__(self, gl: GitLabClient, project: str | int, mr_iid: int, refs: dict[str, str], *,
                 bot_user_id: int | None = None, dry_run: bool = False, use_drafts: bool = True,
                 mr_web_url: str = ""):
        self.gl = gl
        self.project = project
        self.iid = mr_iid
        self.refs = refs
        self.bot_user_id = bot_user_id
        self.dry_run = dry_run
        self.use_drafts = use_drafts
        self.mr_web_url = mr_web_url

    # ---- discovery ------------------------------------------------------------------------------------------
    def _mine(self, note: dict) -> bool:
        return self.bot_user_id is None or (note.get("author") or {}).get("id") == self.bot_user_id

    def existing(self) -> tuple[list[ExistingThread], dict | None]:
        threads: list[ExistingThread] = []
        overview: dict | None = None
        for d in self.gl.mr_discussions(self.project, self.iid):
            notes = d.get("notes") or []
            if not notes:
                continue
            first = notes[0]
            body = first.get("body") or ""
            if OVERVIEW_MARK in body and self._mine(first):
                overview = first
                continue
            m = FINDING_RE.search(body)
            if m and self._mine(first):
                pos = first.get("position") or {}
                threads.append(ExistingThread(d["id"], first["id"], m.group(1),
                                              bool(first.get("resolved")), pos.get("new_path") or
                                              pos.get("old_path") or ""))
        return threads, overview

    def previous_state(self) -> dict:
        _, ov = self.existing()
        return decode_state(ov.get("body", "")) if ov else {}

    # ---- publish --------------------------------------------------------------------------------------------
    def publish(self, findings: list[AnchoredFinding], *, reviewed_files: list[str], max_inline: int,
                resolve_fixed: bool, suggestions: bool, current_head: str | None = None,
                bullets: bool = True) -> PublishReport:
        rep = PublishReport()
        threads, _ = self.existing()
        by_fp = {t.fingerprint: t for t in threads}
        current_fps = {a.fingerprint for a in findings}

        to_post: list[AnchoredFinding] = []
        for a in findings:
            if a.fingerprint in by_fp:
                rep.skipped_existing.append(a.fingerprint)
                continue
            if a.line is None or a.fd is None:
                rep.overview_only.append(a)
                continue
            to_post.append(a)
        to_post.sort(key=lambda a: -a.finding.severity.rank)
        overflow = to_post[max_inline:]
        to_post = to_post[:max_inline]
        rep.overview_only.extend(overflow)

        if current_head and current_head != self.refs["head_sha"]:
            raise HeadMovedError(f"MR head moved to {current_head[:10]} during review; re-run on the new head")

        if self.dry_run:
            rep.posted = [a.fingerprint for a in to_post]
            return rep

        if to_post:
            if self.use_drafts:
                try:
                    self._publish_drafts(to_post, rep, suggestions, bullets)
                except (GitLabError, AuthError) as e:
                    log.info("draft notes unavailable (%s); posting discussions directly", e)
                    self._publish_direct(to_post, rep, suggestions, bullets)
            else:
                self._publish_direct(to_post, rep, suggestions, bullets)

        if resolve_fixed:
            reviewed = set(reviewed_files)
            for t in threads:
                if t.resolved or t.fingerprint in current_fps or (t.path and t.path not in reviewed):
                    continue
                try:
                    self.gl.reply_discussion(self.project, self.iid, t.discussion_id,
                                             f"✅ No longer detected at `{self.refs['head_sha'][:10]}`. "
                                             "Resolving.\n<!-- mrsentry:reply -->")
                    self.gl.resolve_discussion(self.project, self.iid, t.discussion_id, True)
                    rep.resolved.append(t.fingerprint)
                except (GitLabError, AuthError) as e:
                    rep.errors.append(f"resolve {t.discussion_id}: {e}")
        # Links to threads for the overview.
        try:
            for t in self.existing()[0]:
                if self.mr_web_url:
                    rep.thread_links[t.fingerprint] = f"{self.mr_web_url}#note_{t.note_id}"
        except (GitLabError, AuthError):
            pass
        return rep

    def _publish_drafts(self, items: list[AnchoredFinding], rep: PublishReport, suggestions: bool,
                        bullets: bool = True) -> None:
        # Remove stale drafts of ours (bulk_publish would publish them too).
        for d in self.gl.list_draft_notes(self.project, self.iid):
            if FINDING_RE.search(d.get("note") or ""):
                self.gl.delete_draft_note(self.project, self.iid, d["id"])
        created = 0
        for a in items:
            body = render_finding(a, suggestions=suggestions, bullets=bullets)
            assert a.fd is not None and a.line is not None
            ln = a.fd.find(a.line, a.side)  # type: ignore[arg-type]
            try:
                if ln is None:
                    raise GitLabError("line not in diff")
                self.gl.create_draft_note(self.project, self.iid, body, gitlab_position(a.fd, ln, self.refs))
                rep.posted.append(a.fingerprint)
                created += 1
            except GitLabError as e:
                if e.status in (404, 405) and created == 0:
                    raise  # API missing -> caller falls back to direct mode
                self._fallback(a, body, rep, str(e))
        if created:
            self.gl.bulk_publish_drafts(self.project, self.iid)

    def _publish_direct(self, items: list[AnchoredFinding], rep: PublishReport, suggestions: bool,
                        bullets: bool = True) -> None:
        for a in items:
            if a.fingerprint in rep.posted:
                continue
            body = render_finding(a, suggestions=suggestions, bullets=bullets)
            assert a.fd is not None and a.line is not None
            ln = a.fd.find(a.line, a.side)  # type: ignore[arg-type]
            try:
                if ln is None:
                    raise GitLabError("line not in diff")
                self.gl.create_discussion(self.project, self.iid, body, gitlab_position(a.fd, ln, self.refs))
                rep.posted.append(a.fingerprint)
            except GitLabError as e:
                self._fallback(a, body, rep, str(e))

    def _fallback(self, a: AnchoredFinding, body: str, rep: PublishReport, why: str) -> None:
        log.debug("inline position rejected for %s:%s (%s); trying file-level", a.finding.file, a.line, why)
        try:
            assert a.fd is not None
            prefixed = f"`{a.finding.file}:{a.finding.start_line}`\n\n{body}"
            self.gl.create_discussion(self.project, self.iid, prefixed, gitlab_file_position(a.fd, self.refs))
            rep.posted.append(a.fingerprint)
            rep.file_level.append(a.fingerprint)
        except GitLabError:
            rep.overview_only.append(a)

    # ---- overview -------------------------------------------------------------------------------------------
    def upsert_overview(self, body: str, state: dict) -> int | None:
        full = f"{OVERVIEW_MARK}\n{body}\n{encode_state(state)}"
        if self.dry_run:
            return None
        _, ov = self.existing()
        if ov:
            self.gl.update_note(self.project, self.iid, ov["id"], full)
            return ov["id"]
        note = self.gl.create_note(self.project, self.iid, full)
        return note.get("id")

    def clear(self) -> int:
        n = 0
        for d in self.gl.mr_discussions(self.project, self.iid):
            for note in d.get("notes") or []:
                body = note.get("body") or ""
                if (FINDING_RE.search(body) or OVERVIEW_MARK in body or "<!-- mrsentry:" in body) and \
                        self._mine(note):
                    if not self.dry_run:
                        self.gl.delete_note(self.project, self.iid, note["id"])
                    n += 1
        try:
            for dn in self.gl.list_draft_notes(self.project, self.iid):
                if "<!-- mrsentry:" in (dn.get("note") or "") and not self.dry_run:
                    self.gl.delete_draft_note(self.project, self.iid, dn["id"])
                    n += 1
        except (GitLabError, AuthError):
            pass
        return n


def severity_at_least(findings: list[AnchoredFinding], sev: Severity) -> bool:
    return any(a.finding.severity.rank >= sev.rank for a in findings)
