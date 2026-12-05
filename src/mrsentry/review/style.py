"""Comment style: short bullet points are easier to scan than a paragraph.

The prompt asks the model for bullets, but a model does not always follow a format rule, so everything that is shown
to people also goes through `bulletize`, which guarantees the shape without changing the words.
"""

from __future__ import annotations

import re

_LIST_ITEM = re.compile(r"^\s*(?:[-*+•]|\d+[.)])\s+", re.M)
# a sentence ends at . ! or ? followed by a space and something that starts a new sentence
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`*\[(\"'])")


def bulletize(text: str, *, max_bullets: int = 6) -> str:
    """Turn a paragraph into a bullet list, one sentence per bullet.

    Text that is already a list, contains a code block, or is a single sentence is returned as it is. Anything beyond
    `max_bullets` is kept, joined onto the last bullet, so no information is lost."""
    t = (text or "").strip()
    if not t or "```" in t or _LIST_ITEM.search(t):
        return t
    flat = " ".join(t.split())
    parts = [p.strip() for p in _SENTENCE_END.split(flat) if p.strip()]
    if len(parts) < 2:
        return t
    if len(parts) > max_bullets:
        parts = parts[:max_bullets - 1] + [" ".join(parts[max_bullets - 1:])]
    return "\n".join(f"- {p}" for p in parts)
