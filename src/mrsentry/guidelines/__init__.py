"""Guideline packs: bundled YAML rules + repo/org overrides. Rules with the same id override earlier ones.

Optional metadata: `owner`, `version`, `tags` (governance, shown by `mrsentry guidelines list`) and `keywords`. A rule
with keywords is sent to the model only for files whose added lines contain one of them (case-insensitive), which keeps
the prompt small as packs grow. Keywords never affect the deterministic pattern check.

A rule with a `pattern` (regex) is also checked deterministically: every added line it matches becomes a finding
without an LLM call. `bad` must match the pattern and `good` must not (`mrsentry guidelines test`).
"""

from __future__ import annotations

import fnmatch
import logging
import re
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

import yaml

log = logging.getLogger(__name__)
BUNDLED_DIR = Path(__file__).parent


@dataclass
class Guideline:
    id: str
    title: str
    severity: str = "medium"
    category: str = "bug"
    files: list[str] = field(default_factory=lambda: ["**"])
    description: str = ""
    bad: str = ""
    good: str = ""
    disabled: bool = False
    pattern: str = ""
    owner: str = ""
    version: str = ""
    tags: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)

    @cached_property
    def regex(self) -> re.Pattern[str] | None:
        if not self.pattern:
            return None
        try:
            return re.compile(self.pattern)
        except re.error as e:
            log.warning("guideline %s: invalid pattern %r: %s", self.id, self.pattern, e)
            return None

    def matches(self, line: str) -> bool:
        rx = self.regex
        return bool(rx and rx.search(line))

    def applies_to(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) or (g.startswith("**/") and fnmatch.fnmatch(path, g[3:]))
                   for g in self.files)

    def triggered_by(self, added_text: str) -> bool:
        """True when the rule has no keywords, or one of them appears in the added code."""
        if not self.keywords:
            return True
        low = added_text.lower()
        return any(k.lower() in low for k in self.keywords)

    def render(self) -> str:
        s = f"- [{self.id}] ({self.severity}/{self.category}) {self.title}: {self.description}".rstrip()
        if self.bad:
            s += f"\n  Bad: {self.bad.strip()}"
        if self.good:
            s += f"\n  Good: {self.good.strip()}"
        return s


def _load_file(path: Path) -> list[Guideline]:
    try:
        return _parse(path.read_text(), str(path))
    except OSError as e:
        log.warning("cannot load guidelines %s: %s", path, e)
        return []


def fetch_remote(spec: str, timeout: float = 20.0, max_bytes: int = 1_000_000) -> str:
    """Download a shared rule pack: `https://host/path.yml#sha256=<hex>`. The pin is required and checked, because the
    text goes into the model's prompt: an unpinned or changed file would let whoever controls the URL steer reviews."""
    import hashlib

    import httpx

    from ..errors import ConfigError

    url, _, frag = spec.partition("#")
    pin = frag[len("sha256="):].lower() if frag.startswith("sha256=") else ""
    if not url.startswith("https://"):
        raise ConfigError(f"remote guideline pack {url!r} must use https://")
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin):
        raise ConfigError(f"remote guideline pack {url!r} needs a pin: append #sha256=<64 hex chars> "
                          "(`sha256sum pack.yml`)")
    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=True)
        resp.raise_for_status()
    except httpx.HTTPError as e:
        log.warning("cannot fetch guideline pack %s: %s (skipping it)", url, e)
        return ""
    body = resp.content
    if len(body) > max_bytes:
        raise ConfigError(f"remote guideline pack {url!r} is larger than {max_bytes} bytes")
    got = hashlib.sha256(body).hexdigest()
    if got != pin:
        raise ConfigError(f"remote guideline pack {url!r} does not match its pin (expected {pin[:12]}..., got "
                          f"{got[:12]}...). Review the change, then update the pin.")
    return body.decode("utf-8", errors="replace")


def _parse(text: str, label: str) -> list[Guideline]:
    try:
        data = yaml.safe_load(text) or []
    except yaml.YAMLError as e:
        log.warning("cannot load guidelines %s: %s", label, e)
        return []
    if isinstance(data, dict):
        data = data.get("rules") or data.get("guidelines") or []
    out = []
    for item in data:
        if not isinstance(item, dict) or "id" not in item:
            continue
        known = {k: v for k, v in item.items() if k in Guideline.__dataclass_fields__}
        known.setdefault("title", known["id"])
        if isinstance(known.get("files"), str):
            known["files"] = [known["files"]]
        for key in ("tags", "keywords"):
            if isinstance(known.get(key), str):
                known[key] = [known[key]]
            known[key] = [str(x) for x in known.get(key) or []]
        for key in ("owner", "version"):
            if key in known:
                known[key] = str(known[key])
        out.append(Guideline(**known))
    return out


def load_guidelines(specs: list[str], repo_root: Path | None) -> list[Guideline]:
    by_id: dict[str, Guideline] = {}
    for spec in specs:
        if spec.startswith("https://") or spec.startswith("http://"):
            for g in _parse(fetch_remote(spec), spec.partition("#")[0]):
                by_id[g.id] = g
            continue
        if spec.startswith("bundled:"):
            path = BUNDLED_DIR / f"{spec.split(':', 1)[1]}.yml"
        elif spec.startswith("repo:"):
            if not repo_root:
                continue
            path = (repo_root / spec.split(":", 1)[1]).resolve()
            if not path.is_relative_to(repo_root.resolve()):
                continue
        else:
            path = Path(spec)
        if not path.is_file():
            if not spec.startswith("repo:"):
                log.warning("guideline pack not found: %s", spec)
            continue
        for g in _load_file(path):
            by_id[g.id] = g
    return [g for g in by_id.values() if not g.disabled]


def check_guidelines(guidelines: list[Guideline]) -> list[tuple[Guideline, str]]:
    """Check every pattern rule against its own examples: some `bad` line must match, no `good` line may."""
    problems: list[tuple[Guideline, str]] = []
    for g in guidelines:
        if not g.pattern:
            continue
        if g.regex is None:
            problems.append((g, f"pattern does not compile: {g.pattern!r}"))
            continue
        if not g.bad:
            problems.append((g, "pattern rule has no `bad` example to test against"))
        elif not any(g.matches(ln) for ln in g.bad.splitlines()):
            problems.append((g, "pattern does not match its `bad` example"))
        hit = next((ln for ln in g.good.splitlines() if g.matches(ln)), None)
        if hit is not None:
            problems.append((g, f"pattern matches its `good` example: {hit.strip()!r}"))
    return problems


def for_file(guidelines: list[Guideline], path: str) -> list[Guideline]:
    return [g for g in guidelines if g.applies_to(path)]
