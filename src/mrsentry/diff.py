"""Unified-diff parsing, LLM-friendly annotation and GitLab line resolution.

GitLab position rules (learned the hard way by several reference projects):
  * added line    -> new_line only
  * removed line  -> old_line only
  * context line  -> BOTH old_line and new_line (else "line_code can't be blank")
  * line outside every hunk -> not commentable as a text position; use a file-level note or the overview.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")

Kind = Literal["add", "del", "ctx"]
Side = Literal["new", "old"]


@dataclass(frozen=True)
class DiffLine:
    kind: Kind
    old: int | None
    new: int | None
    text: str


@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    header: str
    lines: list[DiffLine] = field(default_factory=list)


@dataclass
class FileDiff:
    old_path: str
    new_path: str
    hunks: list[Hunk] = field(default_factory=list)
    new_file: bool = False
    deleted_file: bool = False
    renamed_file: bool = False
    binary: bool = False
    raw: str = ""

    @property
    def path(self) -> str:
        return self.old_path if self.deleted_file else self.new_path

    @property
    def added(self) -> int:
        return sum(1 for h in self.hunks for ln in h.lines if ln.kind == "add")

    @property
    def removed(self) -> int:
        return sum(1 for h in self.hunks for ln in h.lines if ln.kind == "del")

    def iter_lines(self):
        for h in self.hunks:
            yield from h.lines

    # --- line lookup -------------------------------------------------------------------------------------
    def find(self, line: int, side: Side = "new") -> DiffLine | None:
        for ln in self.iter_lines():
            if side == "new" and ln.new == line and ln.kind != "del":
                return ln
            if side == "old" and ln.old == line and ln.kind != "add":
                return ln
        return None

    def changed_new_lines(self) -> set[int]:
        return {ln.new for ln in self.iter_lines() if ln.kind == "add" and ln.new is not None}

    def resolve(self, line: int, side: Side = "new", max_snap: int = 3) -> DiffLine | None:
        """Return the diff line to anchor on: exact match, then other side, then nearest within max_snap."""
        hit = self.find(line, side)
        if hit:
            return hit
        other: Side = "old" if side == "new" else "new"
        hit = self.find(line, other)
        if hit:
            return hit
        best: tuple[int, DiffLine] | None = None
        for ln in self.iter_lines():
            num = ln.new if side == "new" else ln.old
            if num is None or (side == "new" and ln.kind == "del") or (side == "old" and ln.kind == "add"):
                continue
            dist = abs(num - line)
            if dist <= max_snap and (best is None or dist < best[0] or (dist == best[0] and ln.kind != "ctx")):
                best = (dist, ln)
        return best[1] if best else None

    def annotated(self, max_lines: int | None = None) -> str:
        """Render the diff with explicit `(old,new)` line numbers the model must cite."""
        out = [f"--- a/{self.old_path}", f"+++ b/{self.new_path}"]
        count = 0
        for h in self.hunks:
            out.append(f"@@ -{h.old_start},{h.old_len} +{h.new_start},{h.new_len} @@{h.header}")
            for ln in h.lines:
                o = "" if ln.old is None else str(ln.old)
                n = "" if ln.new is None else str(ln.new)
                sign = {"add": "+", "del": "-", "ctx": " "}[ln.kind]
                out.append(f"({o:>4},{n:>4}) {sign}{ln.text}")
                count += 1
                if max_lines and count >= max_lines:
                    out.append("... (diff truncated)")
                    return "\n".join(out)
        return "\n".join(out)


def parse_hunks(diff_text: str) -> list[Hunk]:
    hunks: list[Hunk] = []
    cur: Hunk | None = None
    old_no = new_no = 0
    for raw in diff_text.splitlines():
        m = HUNK_RE.match(raw)
        if m:
            cur = Hunk(int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1), m.group(5))
            hunks.append(cur)
            old_no, new_no = cur.old_start, cur.new_start
            continue
        if cur is None:
            continue
        if raw.startswith("\\"):  # "\ No newline at end of file"
            continue
        if raw.startswith("+"):
            cur.lines.append(DiffLine("add", None, new_no, raw[1:]))
            new_no += 1
        elif raw.startswith("-"):
            cur.lines.append(DiffLine("del", old_no, None, raw[1:]))
            old_no += 1
        else:
            cur.lines.append(DiffLine("ctx", old_no, new_no, raw[1:] if raw.startswith(" ") else raw))
            old_no += 1
            new_no += 1
    return hunks


def parse_unified(text: str) -> list[FileDiff]:
    """Parse a multi-file `git diff` output."""
    files: list[FileDiff] = []
    chunks = re.split(r"(?m)^(?=diff --git )", text)
    for chunk in chunks:
        if not chunk.startswith("diff --git "):
            continue
        header = chunk.splitlines()[0]
        m = re.match(r"diff --git a/(.*?) b/(.*)$", header)
        old_path, new_path = (m.group(1), m.group(2)) if m else ("", "")
        fd = FileDiff(old_path=old_path, new_path=new_path, raw=chunk)
        for line in chunk.splitlines()[1:]:
            if line.startswith("@@"):
                break
            if line.startswith("new file mode"):
                fd.new_file = True
            elif line.startswith("deleted file mode"):
                fd.deleted_file = True
            elif line.startswith("rename from "):
                fd.old_path, fd.renamed_file = line[len("rename from "):], True
            elif line.startswith("rename to "):
                fd.new_path = line[len("rename to "):]
            elif line.startswith("Binary files") or line.startswith("GIT binary patch"):
                fd.binary = True
            elif line.startswith("--- ") and line[4:] != "/dev/null":
                fd.old_path = line[4:].removeprefix("a/")
            elif line.startswith("+++ ") and line[4:] != "/dev/null":
                fd.new_path = line[4:].removeprefix("b/")
        fd.hunks = parse_hunks(chunk)
        files.append(fd)
    return files


def from_gitlab_change(change: dict) -> FileDiff:
    """Build a FileDiff from a GitLab /diffs entry."""
    return FileDiff(
        old_path=change.get("old_path", ""),
        new_path=change.get("new_path", ""),
        hunks=parse_hunks(change.get("diff", "")),
        new_file=bool(change.get("new_file")),
        deleted_file=bool(change.get("deleted_file")),
        renamed_file=bool(change.get("renamed_file")),
        raw=change.get("diff", ""),
    )


def gitlab_position(fd: FileDiff, ln: DiffLine, refs: dict[str, str]) -> dict:
    pos: dict = {
        "position_type": "text",
        "base_sha": refs["base_sha"],
        "start_sha": refs["start_sha"],
        "head_sha": refs["head_sha"],
        "old_path": fd.old_path or fd.new_path,
        "new_path": fd.new_path or fd.old_path,
    }
    if ln.kind == "add":
        pos["new_line"] = ln.new
    elif ln.kind == "del":
        pos["old_line"] = ln.old
    else:
        pos["old_line"], pos["new_line"] = ln.old, ln.new
    return pos


def gitlab_file_position(fd: FileDiff, refs: dict[str, str]) -> dict:
    return {
        "position_type": "file",
        "base_sha": refs["base_sha"],
        "start_sha": refs["start_sha"],
        "head_sha": refs["head_sha"],
        "old_path": fd.old_path or fd.new_path,
        "new_path": fd.new_path or fd.old_path,
    }


def normalize_code(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def evidence_matches(fd: FileDiff, file_lines: list[str] | None, line: int, side: Side, evidence: str,
                     window: int = 3) -> int | None:
    """Return the actual line number (on `side`) where `evidence` appears near `line`, else None.

    Lets us correct off-by-a-few line numbers and reject hallucinated quotes.
    """
    ev = normalize_code(evidence)
    if not ev:
        return line
    ev_first = normalize_code(evidence.strip().splitlines()[0]) if evidence.strip() else ev
    candidates: list[tuple[int, str]] = []
    if side == "new" and file_lines is not None:
        lo, hi = max(1, line - window), min(len(file_lines), line + window)
        candidates = [(i, file_lines[i - 1]) for i in range(lo, hi + 1)]
    else:
        for ln in fd.iter_lines():
            num = ln.new if side == "new" else ln.old
            if num is not None and abs(num - line) <= window:
                candidates.append((num, ln.text))
    candidates.sort(key=lambda c: abs(c[0] - line))
    for num, text in candidates:
        t = normalize_code(text)
        if t and (ev_first in t or t in ev_first) and len(t) >= min(8, len(ev_first)):
            return num
    return None
