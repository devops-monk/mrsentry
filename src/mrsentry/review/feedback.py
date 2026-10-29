"""Learn from the team's reactions to mrsentry comments.

Before a review, the bot's finding threads on the project's recently updated MRs are read. 👍 counts as accepted
and 👎 as rejected (one vote per person per comment); a thread where mrsentry conceded after a reply counts as
rejected too. Kinds of comments the team keeps rejecting are then dropped (below high severity only) and listed
to the reviewer as things not to raise again. Nothing is stored: the MR threads are the memory.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from ..config import FeedbackConfig, Severity
from ..gitlab import GitLabClient
from ..gitlab.client import project_ref

log = logging.getLogger(__name__)

FINDING_KEY_RE = re.compile(r"<!-- mrsentry:finding fp=([0-9a-f]{8,40})(?: g=([^ ]+))? -->")
REPLY_RE = re.compile(r"<!-- mrsentry:reply outcome=(\w+) -->")
TITLE_RE = re.compile(r"^\*\*(.+?)\*\*\s*$", re.M)
ACCEPT = {"thumbsup", "+1", "white_check_mark", "heavy_check_mark"}
REJECT = {"thumbsdown", "-1", "x", "no_entry_sign"}


def finding_key(guideline_id: str, title: str) -> str:
    """Rule id when the finding cites one, else the first words of its title."""
    if guideline_id:
        return f"rule:{guideline_id}"
    return "title:" + " ".join(re.findall(r"[a-z0-9]+", title.lower())[:6])


def note_key(body: str) -> tuple[str, str] | None:
    m = FINDING_KEY_RE.search(body or "")
    if not m:
        return None
    t = TITLE_RE.search(body)
    title = t.group(1).strip() if t else ""
    return finding_key(m.group(2) or "", title), title


@dataclass
class Votes:
    title: str
    rejects: set[str] = field(default_factory=set)
    accepts: set[str] = field(default_factory=set)


@dataclass
class Feedback:
    votes: dict[str, Votes] = field(default_factory=dict)
    mrs: int = 0
    comments: int = 0

    def vote(self, key: str, title: str, voter: str, accept: bool) -> None:
        v = self.votes.setdefault(key, Votes(title))
        (v.accepts if accept else v.rejects).add(voter)
        (v.rejects if accept else v.accepts).discard(voter)  # a later opposite vote by the same person wins

    def suppressed(self, cfg: FeedbackConfig) -> set[str]:
        return {k for k, v in self.votes.items()
                if len(v.rejects) >= cfg.min_votes
                and len(v.rejects) / (len(v.rejects) + len(v.accepts)) >= cfg.reject_ratio}

    def hints(self, limit: int = 15) -> list[str]:
        """Titles of comments the team rejected more often than accepted, most rejected first."""
        bad = [(len(v.rejects), v.title) for v in self.votes.values() if v.title and len(v.rejects) > len(v.accepts)]
        return [t for _, t in sorted(bad, key=lambda x: -x[0])[:limit]]


def collect(gl: GitLabClient, project_id: int | str, bot_id: int | None, cfg: FeedbackConfig) -> Feedback:
    fb = Feedback()
    since = (datetime.now(UTC) - timedelta(days=cfg.lookback_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    mrs = gl.paginate(f"/projects/{project_ref(project_id)}/merge_requests", per_page=cfg.max_mrs, max_pages=1,
                      updated_after=since, order_by="updated_at", sort="desc")
    for mr in mrs[:cfg.max_mrs]:
        fb.mrs += 1
        for d in gl.mr_discussions(project_id, mr["iid"]):
            notes = [n for n in d.get("notes") or [] if not n.get("system")]
            if not notes or (bot_id is not None and (notes[0].get("author") or {}).get("id") != bot_id):
                continue
            k = note_key(notes[0].get("body") or "")
            if k is None:
                continue
            key, title = k
            fb.comments += 1
            for n in notes[1:]:
                m = REPLY_RE.search(n.get("body") or "")
                if m and m.group(1) == "concede" and (n.get("author") or {}).get("id") == bot_id:
                    fb.vote(key, title, f"reply:{d['id']}", accept=False)
            if fb.comments > cfg.max_comments:
                return fb
            try:
                awards = gl.note_awards(project_id, mr["iid"], notes[0]["id"])
            except Exception as e:  # reactions are a bonus signal; never fail the review over them
                log.debug("award emoji for note %s: %s", notes[0].get("id"), e)
                continue
            for a in awards:
                user = (a.get("user") or {}).get("id")
                if user is None or user == bot_id:
                    continue
                if a.get("name") in ACCEPT:
                    fb.vote(key, title, str(user), accept=True)
                elif a.get("name") in REJECT:
                    fb.vote(key, title, str(user), accept=False)
    return fb


def suppress(findings: list, fb: Feedback, cfg: FeedbackConfig, posted: set[str]) -> tuple[list, list]:
    """Split findings into (kept, suppressed). Never suppresses high/critical, secrets, or already-posted ones."""
    keys = fb.suppressed(cfg)
    if not keys:
        return findings, []
    kept, dropped = [], []
    for a in findings:
        f = a.finding
        if (a.origin == "secret" or f.severity.rank >= Severity.high.rank or a.fingerprint in posted
                or finding_key(f.guideline_id, f.title) not in keys):
            kept.append(a)
        else:
            dropped.append(a)
    return kept, dropped
