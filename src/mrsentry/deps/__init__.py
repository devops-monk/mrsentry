"""Map image vulnerabilities to the code dependencies (direct or transitive) that bring them in."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..ecr import Vulnerability
from . import adapters
from .graph import Graph, Node, norm_name
from .versions import Ver, choose_fix

log = logging.getLogger(__name__)
SKIP = {".git", "node_modules", "target", "build", "dist", ".venv", "venv", "__pycache__", ".gradle", "vendor"}


def discover(root: Path, *, env_keep: set[str] | None = None, run_build_tools: bool = True) -> tuple[list[Graph],
                                                                                                   list[str]]:
    """Find every project in the repo and build its dependency graph."""
    graphs: list[Graph] = []
    notes: list[str] = []
    maven_roots: list[Path] = []
    gradle_roots: list[Path] = []
    for dirpath, dirs, files in os.walk(root):
        d = Path(dirpath)
        dirs[:] = [x for x in dirs if x not in SKIP and not x.startswith(".")]
        if len(d.relative_to(root).parts) > 6:
            dirs[:] = []
            continue
        fs = set(files)

        def attempt(fn, *args, d: Path = d) -> None:
            try:
                res = fn(root, d, *args)
                graphs.extend(res if isinstance(res, list) else [res])
            except Exception as e:  # malformed lockfile etc.
                notes.append(f"{os.path.relpath(d, root)}: {fn.__name__} failed: {e}")

        if "package-lock.json" in fs:
            attempt(adapters.npm_graph)
        elif "pnpm-lock.yaml" in fs:
            attempt(adapters.pnpm_graph)
        elif "yarn.lock" in fs:
            attempt(adapters.yarn_graph)
        elif "package.json" in fs:
            notes.append(f"{os.path.relpath(d, root)}: package.json without lockfile; transitive deps unknown")
        if "poetry.lock" in fs:
            attempt(adapters.poetry_graph)
        elif "uv.lock" in fs:
            attempt(adapters.uv_graph)
        else:
            for req in sorted(f for f in fs if f.startswith("requirements") and f.endswith(".txt")):
                attempt(adapters.requirements_graph, req)
        if "pom.xml" in fs and not any(d.is_relative_to(m) for m in maven_roots):
            maven_roots.append(d)
        if fs & {"settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts"} and \
                not any(d.is_relative_to(m) for m in gradle_roots):
            gradle_roots.append(d)
    if run_build_tools:
        for d in maven_roots:
            try:
                graphs.extend(adapters.maven_graphs(root, d, env_keep or set()))
            except Exception as e:
                notes.append(f"{os.path.relpath(d, root)}: maven dependency tree unavailable: {e}")
        for d in gradle_roots:
            try:
                graphs.extend(adapters.gradle_graphs(root, d, env_keep or set()))
            except Exception as e:
                notes.append(f"{os.path.relpath(d, root)}: gradle dependency tree unavailable: {e}")
    return graphs, notes


@dataclass
class VulnMapping:
    package: str
    ecosystem: str
    installed: str
    vulns: list[Vulnerability]
    graph: Graph | None = None
    node: Node | None = None
    paths: list[list[Node]] = field(default_factory=list)
    target_version: str | None = None
    note: str = ""

    @property
    def direct(self) -> bool:
        return bool(self.graph and self.node and self.node in self.graph.direct)

    @property
    def severity(self):
        return max((v.severity for v in self.vulns), key=lambda s: s.rank)

    @property
    def ids(self) -> list[str]:
        return sorted({v.id for v in self.vulns})

    def path_strings(self) -> list[str]:
        return [" → ".join(n.label() for n in p) for p in self.paths]

    def to_json(self) -> dict:
        return {"package": self.package, "ecosystem": self.ecosystem, "installed": self.installed,
                "ids": self.ids, "severity": self.severity.value, "direct": self.direct,
                "project_dir": self.graph.project_dir if self.graph else None,
                "manager": self.graph.manager if self.graph else None,
                "manifest": self.graph.manifest if self.graph else None,
                "paths": self.path_strings(), "target_version": self.target_version, "note": self.note}


@dataclass
class MappingResult:
    mappings: list[VulnMapping] = field(default_factory=list)
    unmapped: list[VulnMapping] = field(default_factory=list)
    os_packages: list[Vulnerability] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    graphs: list[Graph] = field(default_factory=list)

    def fixable(self) -> list[VulnMapping]:
        return [m for m in self.mappings if m.target_version]

    def to_json(self) -> dict:
        return {"mapped": [m.to_json() for m in self.mappings], "unmapped": [m.to_json() for m in self.unmapped],
                "os_packages": len(self.os_packages), "notes": self.notes,
                "projects": [{"dir": g.project_dir, "manager": g.manager, "nodes": len(g.nodes)} for g in self.graphs]}


def map_vulnerabilities(vulns: list[Vulnerability], graphs: list[Graph], *, allow_major: bool) -> MappingResult:
    res = MappingResult(graphs=graphs)
    groups: dict[tuple[str, str, str], list[Vulnerability]] = {}
    for v in vulns:
        if v.ecosystem not in ("maven", "npm", "pypi"):
            res.os_packages.append(v)
            continue
        groups.setdefault((v.ecosystem, norm_name(v.ecosystem, v.package), v.version), []).append(v)
    for (eco, name, version), vs in groups.items():
        target, note = _target(version, vs, allow_major)
        hits: list[tuple[Graph, Node]] = []
        for g in graphs:
            if g.ecosystem != eco:
                continue
            nodes = g.find(name, version) or g.find(name)
            hits += [(g, n) for n in nodes]
        if not hits:
            res.unmapped.append(VulnMapping(vs[0].package, eco, version, vs, target_version=None,
                                            note="not found in any lockfile/dependency tree of this repo "
                                                 "(base image or vendored artifact?)"))
            continue
        for g, n in hits:
            t, nt = (target, note) if n.version == version or not version else _target(n.version, vs, allow_major)
            res.mappings.append(VulnMapping(n.name, eco, n.version, vs, g, n, g.paths_to(n), t, nt))
    res.mappings.sort(key=lambda m: (-m.severity.rank, m.package))
    return res


def _target(installed: str, vulns: list[Vulnerability], allow_major: bool) -> tuple[str | None, str]:
    targets: list[str] = []
    notes: list[str] = []
    for v in vulns:
        t, note = choose_fix(installed, v.fixed_version, allow_major)
        if t:
            targets.append(t)
        elif note:
            notes.append(f"{v.id}: {note}")
    if notes and not targets:
        return None, "; ".join(notes)
    if notes:  # some CVEs unfixable on this line: still upgrade for the fixable ones
        return max(targets, key=Ver), "partially fixable: " + "; ".join(notes)
    return (max(targets, key=Ver) if targets else None), ""
