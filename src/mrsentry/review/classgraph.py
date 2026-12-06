"""A class diagram of an MR drawn from the code itself, not from the model's memory.

For Java it reads the declarations (`extends`, `implements`) and the type names used in each class body, over the
whole checkout. The diagram shows the classes the MR changes and the existing classes they connect to, one hop out.
No model call is involved, so every arrow is a fact in the source.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", "build", "target", "out", "node_modules", ".gradle", ".idea", "mrsentry-out"}
MAX_FILES = 4000
MAX_BYTES = 400_000

_COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)
_STRINGS = re.compile(r'"""(?:.|\n)*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])\'')
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
_IMPORT = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+?)(\.\*)?\s*;", re.M)
_DECL = re.compile(r"\b(class|interface|enum|record)\s+(\w+)\s*(?:\([^)]*\))?\s*"
                   r"(?:extends\s+([\w.,\s]+?))?\s*(?:implements\s+([\w.,\s]+?))?\s*(?:permits\s+[\w.,\s]+?)?\s*\{")
_NEW = re.compile(r"\bnew\s+([A-Z]\w*)")
_TYPE_WORD = re.compile(r"\b[A-Z][A-Za-z0-9_]*\b")


@dataclass
class JType:
    name: str
    kind: str                      # class | interface | enum | record
    package: str
    path: str
    imports: list[str] = field(default_factory=list)       # fully qualified names
    wildcard: list[str] = field(default_factory=list)      # packages imported with .*
    extends: list[str] = field(default_factory=list)
    implements: list[str] = field(default_factory=list)
    mentions: set[str] = field(default_factory=set)
    creates: set[str] = field(default_factory=set)

    @property
    def fqn(self) -> str:
        return f"{self.package}.{self.name}" if self.package else self.name


def _plain(text: str) -> str:
    """Source without comments and string contents."""
    return _STRINGS.sub('""', _COMMENTS.sub(" ", text))


def _clean(text: str) -> str:
    text = _plain(text)
    prev = None
    while prev != text:  # drop generic arguments, innermost first: List<Map<A, B>> -> List
        prev = text
        text = re.sub(r"<[^<>]*>", "", text)
    return text


def _names(csv: str | None) -> list[str]:
    return [n.strip().split(".")[-1] for n in (csv or "").split(",") if n.strip()]


def parse_java(text: str, path: str) -> JType | None:
    """The main type of a file (the one named like the file), with its relationships."""
    clean = _clean(text)
    stem = Path(path).stem
    decls = list(_DECL.finditer(clean))
    main = next((m for m in decls if m.group(2) == stem), None)
    if main is None:
        return None
    pkg = _PACKAGE.search(clean)
    kind = main.group(1)
    imports = [m.group(1) for m in _IMPORT.finditer(clean) if not m.group(2)]
    wild = [m.group(1) for m in _IMPORT.finditer(clean) if m.group(2)]
    ext, impl = _names(main.group(3)), _names(main.group(4))
    if kind == "interface":      # an interface "extends" other interfaces; show it as such
        ext, impl = ext, []
    # Type names are collected before generic arguments are dropped, so List<OrderItem> still counts as a use.
    plain = _IMPORT.sub(" ", _PACKAGE.sub(" ", _plain(text)))
    t = JType(stem, kind, pkg.group(1) if pkg else "", path, imports, wild, ext, impl)
    t.mentions = {w for w in _TYPE_WORD.findall(plain) if w != stem}
    t.creates = {m for m in _NEW.findall(plain) if m != stem}
    return t


class Index:
    def __init__(self, types: list[JType]):
        self.types = {t.fqn: t for t in types}
        self.by_name: dict[str, list[JType]] = {}
        for t in types:
            self.by_name.setdefault(t.name, []).append(t)

    def resolve(self, ref: str, frm: JType) -> JType | None:
        """The class `ref` means inside `frm`: explicit import, same package, wildcard import, or a unique name."""
        cands = self.by_name.get(ref)
        if not cands:
            return None
        for imp in frm.imports:
            if imp.endswith("." + ref) and imp in self.types:
                return self.types[imp]
        for c in cands:
            if c.package == frm.package and c is not frm:
                return c
        for c in cands:
            if c.package in frm.wildcard:
                return c
        return cands[0] if len(cands) == 1 and cands[0] is not frm else None


def load_java(root: Path) -> list[JType]:
    out: list[JType] = []
    n = 0
    for p in sorted(root.rglob("*.java")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        n += 1
        if n > MAX_FILES:
            break
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            t = parse_java(p.read_text(errors="replace"), rel.as_posix())
        except OSError:
            continue
        if t:
            out.append(t)
    return out


_ORDER = {"extends": 0, "implements": 0, "creates": 1, "uses": 2}


def edges_of(t: JType, idx: Index) -> list[tuple[str, str, str]]:
    """(from fqn, to fqn, kind) with kind extends | implements | creates | uses, once per pair."""
    out: dict[str, tuple[str, str, str]] = {}

    def add(ref: str, kind: str) -> None:
        dst = idx.resolve(ref, t)
        if dst and dst is not t and (dst.fqn not in out or _ORDER[kind] < _ORDER[out[dst.fqn][2]]):
            out[dst.fqn] = (t.fqn, dst.fqn, kind)   # the strongest relationship wins: extends > creates > uses

    for r in t.mentions:
        add(r, "uses")
    for r in t.creates:
        add(r, "creates")
    for r in t.extends:
        add(r, "extends")
    for r in t.implements:
        add(r, "implements")
    return list(out.values())


def java_class_diagram(root: Path, changed_paths: list[str], max_nodes: int = 15) -> str:
    """Mermaid `flowchart LR` of the changed Java classes and what they connect to ('' if nothing to draw)."""
    paths = {p for p in changed_paths if p.endswith(".java")}
    if not paths:
        return ""
    types = load_java(root)
    idx = Index(types)
    changed = [t for t in types if t.path in paths]
    if not changed:
        return ""
    edges: list[tuple[str, str, str]] = []
    for t in types:
        edges += edges_of(t, idx)
    cset = {t.fqn for t in changed}
    # edges that touch a changed class: both ends changed first, then one end, with structure before usage
    touching = [e for e in edges if e[0] in cset or e[1] in cset]
    touching.sort(key=lambda e: ((e[0] not in cset) + (e[1] not in cset), _ORDER[e[2]], e[0], e[1]))
    nodes: list[str] = [t.fqn for t in changed][:max_nodes]
    chosen: list[tuple[str, str, str]] = []
    for e in touching:
        new = [n for n in (e[0], e[1]) if n not in nodes]
        if len(nodes) + len(new) > max_nodes:
            continue
        nodes += new
        chosen.append(e)
    if not chosen:
        return ""
    ids = {n: f"N{i}" for i, n in enumerate(nodes)}
    lines = ["flowchart LR"]
    for n in nodes:
        t = idx.types[n]
        label = t.name + ("<br/>«interface»" if t.kind == "interface" else "<br/>«enum»" if t.kind == "enum" else "")
        lines.append(f'{ids[n]}["{label}"]')
    arrows = {"extends": "-->|extends|", "implements": "-.->|implements|", "creates": "-->|creates|",
              "uses": "-->|uses|"}
    for a, b, k in chosen:
        lines.append(f"{ids[a]} {arrows[k]} {ids[b]}")
    lines.append("classDef changed fill:#dbeafe,stroke:#1d4ed8,color:#111")
    lines.append("classDef context fill:#fff,stroke:#6b7280,stroke-dasharray:4 3,color:#111")
    lines.append("class " + ",".join(ids[n] for n in nodes if n in cset) + " changed")
    rest = [ids[n] for n in nodes if n not in cset]
    if rest:
        lines.append("class " + ",".join(rest) + " context")
    return "\n".join(lines)
