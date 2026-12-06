"""Plain-language progress lines for CI logs: what is happening now, and why.

Every line starts with an area tag so a reader can follow a run top to bottom:
[scan] [map] [registry] [plan] [edit] [verify] [repair] [images] [llm] [deliver] [notify].
"""
from __future__ import annotations

import logging

_log = logging.getLogger("mrsentry.steps")


def step(area: str, msg: str, *args: object) -> None:
    _log.info("[%s] " + msg, area, *args)


def short(value: object, limit: int = 120) -> str:
    s = " ".join(str(value).split())
    return s if len(s) <= limit else s[: limit - 1] + "…"
