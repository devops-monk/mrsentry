from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field


def norm_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "maven":
        return name.strip().lower()
    return name.strip()


@dataclass(frozen=True)
class Node:
    ecosystem: str
    name: str
    version: str
    scope: str = ""

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    def label(self) -> str:
        return f"{self.name} {self.version}".strip()


@dataclass
class Graph:
    """Dependency graph of one project/module. `root` is a synthetic node for the project itself."""

    ecosystem: str
    manager: str                 # maven | gradle | npm | yarn | pnpm | poetry | uv | pip
    project_dir: str             # relative to repo root
    manifest: str                # e.g. pom.xml, package.json, pyproject.toml, requirements.txt
    root: Node = field(default_factory=lambda: Node("", "(root)", ""))
    children: dict[Node, list[Node]] = field(default_factory=dict)
    direct: set[Node] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)

    def add_edge(self, parent: Node | None, child: Node) -> None:
        p = parent or self.root
        lst = self.children.setdefault(p, [])
        if child not in lst:
            lst.append(child)
        self.children.setdefault(child, [])
        if p == self.root:
            self.direct.add(child)

    @property
    def nodes(self) -> list[Node]:
        return [n for n in self.children if n != self.root]

    def find(self, name: str, version: str | None = None) -> list[Node]:
        want = norm_name(self.ecosystem, name)
        out = []
        for n in self.nodes:
            nn = norm_name(self.ecosystem, n.name)
            match = nn == want
            if not match and self.ecosystem == "maven":
                # vuln may give "artifactId" only, or "group:artifact" vs node "group:artifact"
                match = nn.split(":")[-1] == want.split(":")[-1] and (":" not in want or ":" not in nn)
            if match and (version is None or n.version == version):
                out.append(n)
        return out

    def paths_to(self, target: Node, limit: int = 5) -> list[list[Node]]:
        """BFS shortest paths from root to target (each path excludes root)."""
        paths: list[list[Node]] = []
        q: deque[list[Node]] = deque([[self.root]])
        seen_depth: dict[Node, int] = {}
        while q and len(paths) < limit:
            path = q.popleft()
            last = path[-1]
            if last == target and len(path) > 1:
                paths.append(path[1:])
                continue
            if len(path) > 25:
                continue
            for c in self.children.get(last, []):
                if c in path:
                    continue
                d = len(path)
                if seen_depth.get(c, 99) < d and c != target:
                    continue
                seen_depth[c] = min(seen_depth.get(c, 99), d)
                q.append([*path, c])
        return paths
