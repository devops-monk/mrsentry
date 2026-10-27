"""Ecosystem-agnostic version comparison good enough for picking minimal fixed versions."""

from __future__ import annotations

import re
from functools import total_ordering


@total_ordering
class Ver:
    """Numeric-first version: 2.15.0 < 2.15.0.1 < 2.16; pre-releases (rc, beta, alpha, M1, SNAPSHOT) sort lower."""

    PRE = re.compile(r"(alpha|beta|rc|cr|m\d|milestone|snapshot|preview|dev|a\d|b\d|-pre)", re.I)

    def __init__(self, raw: str):
        self.raw = raw.strip().lstrip("vV=^~ ")
        core = re.split(r"[+]", self.raw, maxsplit=1)[0]
        nums = re.findall(r"\d+", re.split(r"[-_]", core, maxsplit=1)[0]) or ["0"]
        self.nums = tuple(int(n) for n in nums)
        self.pre = bool(self.PRE.search(core))
        # ".Final"/".RELEASE"/".GA" are releases.

    def _key(self) -> tuple:
        n = self.nums + (0,) * (6 - len(self.nums))
        return (n[:6], 0 if self.pre else 1)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Ver) and self._key() == other._key()

    def __lt__(self, other: Ver) -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    @property
    def major(self) -> int:
        return self.nums[0] if self.nums else 0

    def __repr__(self) -> str:
        return f"Ver({self.raw})"


def candidates(fixed: str) -> list[str]:
    if not fixed:
        return []
    parts = re.split(r"\s*(?:,|\|\||\bor\b|;)\s*", fixed)
    out = []
    for p in parts:
        p = p.strip().lstrip(">=~^ ").strip()
        if p and re.search(r"\d", p) and p.lower() not in ("none", "n/a", "notavailable"):
            out.append(p)
    return out


def choose_fix(installed: str, fixed: str, allow_major: bool) -> tuple[str | None, str]:
    """Return (target_version, note). Prefers the smallest fixed version on the same major line."""
    cands = candidates(fixed)
    if not cands:
        return None, "no fixed version published"
    cur = Ver(installed) if installed else Ver("0")
    higher = sorted({Ver(c) for c in cands if Ver(c) > cur and not Ver(c).pre})
    if not higher:
        higher = sorted({Ver(c) for c in cands if Ver(c) > cur})
    if not higher:
        return None, f"installed {installed} is not below any fixed version ({fixed})"
    same = [v for v in higher if v.major == cur.major]
    if same:
        return same[0].raw, ""
    if allow_major:
        return higher[0].raw, f"major upgrade {cur.major} -> {higher[0].major}"
    return None, f"fix requires a major upgrade to {higher[0].raw} (fix.allow_major_upgrades=false)"


def max_version(vs: list[str]) -> str:
    return max(vs, key=Ver)
