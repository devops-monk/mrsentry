"""Guideline packs: bundled YAML rules + repo/org overrides. Rules with the same id override earlier ones."""

from __future__ import annotations

import fnmatch
import logging
from dataclasses import dataclass, field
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

    def applies_to(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, g) or (g.startswith("**/") and fnmatch.fnmatch(path, g[3:]))
                   for g in self.files)

    def render(self) -> str:
        s = f"- [{self.id}] ({self.severity}/{self.category}) {self.title}: {self.description}".rstrip()
        if self.bad:
            s += f"\n  Bad: {self.bad.strip()}"
        if self.good:
            s += f"\n  Good: {self.good.strip()}"
        return s


def _load_file(path: Path) -> list[Guideline]:
    try:
        data = yaml.safe_load(path.read_text()) or []
    except (OSError, yaml.YAMLError) as e:
        log.warning("cannot load guidelines %s: %s", path, e)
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
        out.append(Guideline(**known))
    return out


def load_guidelines(specs: list[str], repo_root: Path | None) -> list[Guideline]:
    by_id: dict[str, Guideline] = {}
    for spec in specs:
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


def for_file(guidelines: list[Guideline], path: str) -> list[Guideline]:
    return [g for g in guidelines if g.applies_to(path)]
