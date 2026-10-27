"""Cheap, deterministic context gathering (no LLM): enclosing blocks, imports, repo conventions."""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path

from ..diff import FileDiff

log = logging.getLogger(__name__)

LANG_BY_EXT = {
    ".py": "python", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx", ".go": "go", ".rb": "ruby",
    ".cs": "c_sharp", ".scala": "scala", ".groovy": "groovy", ".vue": "vue", ".sql": "sql", ".sh": "bash",
    ".yml": "yaml", ".yaml": "yaml", ".tf": "hcl", ".xml": "xml", ".gradle": "groovy",
}
BLOCK_NODE_TYPES = {
    "function_definition", "class_definition", "decorated_definition",  # python
    "method_declaration", "constructor_declaration", "class_declaration", "interface_declaration",
    "enum_declaration", "record_declaration",  # java
    "function_declaration", "method_definition", "arrow_function", "function_expression", "function",
    "class", "lexical_declaration", "export_statement",  # js/ts
    "function_declaration_kotlin", "object_declaration",
}
DEF_LINE = re.compile(
    r"^\s*(?:@\w+.*|(?:public|private|protected|static|final|abstract|async|export|default|override|"
    r"suspend|open|internal|synchronized)\s+)*(?:def|class|interface|enum|record|function|fun|func|"
    r"[\w<>\[\],.? ]+\s+\w+\s*\([^;]*\)\s*(?:throws [\w., ]+)?\s*\{?\s*$|(?:const|let|var)\s+\w+\s*=\s*"
    r"(?:async\s*)?(?:\(|function))")
IMPORT_LINE = re.compile(r"^\s*(?:import\s|from\s+\S+\s+import\s|package\s|using\s|require\(|const\s+\w+\s*="
                         r"\s*require\(|#include)")
MAX_BLOCK_LINES = 150


def language_of(path: str) -> str:
    return LANG_BY_EXT.get(Path(path).suffix.lower(), "")


@lru_cache(maxsize=16)
def _ts_parser(lang: str):
    try:
        from tree_sitter_language_pack import get_parser  # optional extra
    except Exception:
        return None
    try:
        return get_parser(lang)  # type: ignore[arg-type]
    except Exception:
        return None


def _ts_blocks(source: str, lang: str, lines: list[int]) -> list[tuple[int, int]] | None:
    parser = _ts_parser(lang)
    if parser is None:
        return None
    try:
        tree = parser.parse(source.encode())
    except Exception:
        return None
    spans: list[tuple[int, int]] = []
    for line in lines:
        row = line - 1
        node = tree.root_node.descendant_for_point_range((row, 0), (row, 0))
        best = None
        while node is not None:
            if node.type in BLOCK_NODE_TYPES:
                s, e = node.start_point[0] + 1, node.end_point[0] + 1
                if e - s + 1 <= MAX_BLOCK_LINES:
                    best = (s, e)
                else:
                    break
            node = node.parent
        if best:
            spans.append(best)
    return spans


def _heuristic_block(file_lines: list[str], line: int) -> tuple[int, int]:
    """Walk up to the nearest definition line, then down until the block closes (indent or braces)."""
    n = len(file_lines)
    idx = min(max(line - 1, 0), n - 1) if n else 0
    start = idx
    for i in range(idx, max(-1, idx - MAX_BLOCK_LINES), -1):
        if DEF_LINE.match(file_lines[i]):
            start = i
            break
    else:
        start = max(0, idx - 15)
    indent = len(file_lines[start]) - len(file_lines[start].lstrip())
    depth = 0
    end = start
    seen_brace = False
    for j in range(start, min(n, start + MAX_BLOCK_LINES)):
        text = file_lines[j]
        depth += text.count("{") - text.count("}")
        seen_brace = seen_brace or "{" in text
        end = j
        if j > start:
            if seen_brace and depth <= 0:
                break
            if not seen_brace and text.strip() and (len(text) - len(text.lstrip())) <= indent and j > idx:
                end = j - 1
                break
    return start + 1, max(end + 1, line)


def merge_spans(spans: list[tuple[int, int]], gap: int = 3) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1] + gap:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def enclosing_blocks(fd: FileDiff, source: str | None, budget_lines: int = 400) -> str:
    """Return numbered snippets of the functions/classes surrounding the changed lines (new revision)."""
    if not source or fd.deleted_file:
        return ""
    file_lines = source.splitlines()
    changed = sorted(fd.changed_new_lines()) or [h.new_start for h in fd.hunks]
    if not changed:
        return ""
    # sample at most ~40 anchor lines to keep it cheap
    anchors = changed[:: max(1, len(changed) // 40)]
    spans = _ts_blocks(source, language_of(fd.new_path), anchors)
    if not spans:
        spans = [_heuristic_block(file_lines, ln) for ln in anchors]
    spans = merge_spans([(max(1, s), min(len(file_lines), e)) for s, e in spans])
    out: list[str] = []
    used = 0
    for s, e in spans:
        if used >= budget_lines:
            out.append("... (more context omitted; use read_file)")
            break
        e = min(e, s + (budget_lines - used) - 1)
        out.append(f"--- {fd.new_path} lines {s}-{e} ---")
        out.extend(f"{i:>5}| {file_lines[i - 1]}" for i in range(s, e + 1))
        used += e - s + 1
    return "\n".join(out)


def imports_of(source: str | None, limit: int = 60) -> str:
    if not source:
        return ""
    lines = [ln.rstrip() for ln in source.splitlines()[:400] if IMPORT_LINE.match(ln)]
    return "\n".join(lines[:limit])


def repo_conventions(root: Path, max_chars: int = 6000) -> str:
    """Team conventions the reviewer should respect (AGENTS.md, CONTRIBUTING, review guide ...)."""
    names = ["AGENTS.md", "CLAUDE.md", ".mrsentry/REVIEW.md", "CONTRIBUTING.md", "docs/CONTRIBUTING.md",
             ".github/CONTRIBUTING.md", "CODING_GUIDELINES.md", "docs/architecture.md"]
    chunks: list[str] = []
    used = 0
    for n in names:
        p = root / n
        if p.is_file():
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            take = text[: max(0, max_chars - used)]
            if take:
                chunks.append(f"### {n}\n{take}")
                used += len(take)
        if used >= max_chars:
            break
    return "\n\n".join(chunks)


def estimate_tokens(text: str) -> int:
    return len(text) // 4 + 1
