"""A class diagram of an MR drawn from the code itself, not from the model's memory.

Java, TypeScript and Python are read: the declarations (`extends`, `implements`, base classes) and the type names
used in each class body, over the whole checkout. The diagram shows the classes the MR changes and the existing
classes they connect to, one hop out. No model call is involved, so every arrow is a fact in the source.
"""

from __future__ import annotations

import ast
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
    key: str = ""                                          # unique id; Java uses the fully qualified name

    @property
    def fqn(self) -> str:
        return self.key or (f"{self.package}.{self.name}" if self.package else self.name)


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


@dataclass
class Graph:
    types: dict[str, JType]
    edges: list[tuple[str, str, str]]
    changed: list[JType]


def java_graph(root: Path, changed_paths: set[str]) -> Graph | None:
    types = load_java(root)
    idx = Index(types)
    edges: list[tuple[str, str, str]] = []
    for t in types:
        edges += edges_of(t, idx)
    return Graph(idx.types, edges, [t for t in types if t.path in changed_paths])


# ---- TypeScript / JavaScript -----------------------------------------------------------------------------------
TS_EXT = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs")
_TS_STRINGS = re.compile(r"`(?:\\.|[^`\\])*`|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'")
_TS_DECL = re.compile(r"\b(class|interface|enum)\s+([A-Za-z_$][\w$]*)\s*(?:extends\s+([\w$.,\s]+?))?\s*"
                      r"(?:implements\s+([\w$.,\s]+?))?\s*\{")
_TS_IMPORT = re.compile(r"import\s+(?:type\s+)?([\w$]+\s*,?\s*)?(\{[^}]*\}|\*\s+as\s+[\w$]+)?"
                        r"\s*from\s*['\"]([^'\"]+)['\"]")
_TS_WORD = re.compile(r"(?<![\w$.])[A-Z][A-Za-z0-9_$]*")


def _blank_generics(text: str) -> str:
    """Same text with <...> replaced by spaces of equal length, so offsets still line up."""
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r"<[^<>]*>", lambda m: " " * len(m.group(0)), text)
    return text


def _match_brace(text: str, open_at: int) -> int:
    depth = 0
    for i in range(open_at, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _ts_resolve_module(files: set[str], frm: str, spec: str) -> str | None:
    if not spec.startswith("."):
        return None
    base = (Path(frm).parent / spec).as_posix()
    parts: list[str] = []
    for seg in base.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg not in ("", "."):
            parts.append(seg)
    base = "/".join(parts)
    for cand in [base, *[base + e for e in TS_EXT], *[f"{base}/index{e}" for e in TS_EXT]]:
        if cand in files:
            return cand
    return None


def ts_graph(root: Path, changed_paths: set[str]) -> Graph | None:
    texts: dict[str, str] = {}
    n = 0
    for p in sorted(root.rglob("*")):
        if p.suffix not in TS_EXT or p.name.endswith(".d.ts"):
            continue
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        n += 1
        if n > MAX_FILES:
            break
        try:
            if p.stat().st_size <= MAX_BYTES:
                texts[rel.as_posix()] = p.read_text(errors="replace")
        except OSError:
            continue
    types: dict[str, JType] = {}
    bodies: dict[str, str] = {}
    imports: dict[str, dict[str, tuple[str, str]]] = {}      # path -> local name -> (target file, original name)
    files = set(texts)
    for path, raw in texts.items():
        nocomment = _COMMENTS.sub(" ", raw)
        plain = _TS_STRINGS.sub('""', nocomment)
        decl = _blank_generics(plain)
        imap: dict[str, tuple[str, str]] = {}
        for m in _TS_IMPORT.finditer(nocomment):
            target = _ts_resolve_module(files, path, m.group(3))
            if not target:
                continue
            if m.group(1):
                imap[m.group(1).strip(" ,")] = (target, "default")
            if m.group(2) and m.group(2).startswith("{"):
                for part in m.group(2).strip("{} \n").split(","):
                    bits = [b.strip() for b in part.replace("type ", "").split(" as ")]
                    if bits and bits[0]:
                        imap[bits[-1]] = (target, bits[0])
        imports[path] = imap
        for m in _TS_DECL.finditer(decl):
            kind, name = m.group(1), m.group(2)
            end = _match_brace(decl, m.end() - 1)
            body = plain[m.end():end]
            t = JType(name, kind, "", path, key=f"{path}::{name}")
            t.extends = _names(m.group(3))
            t.implements = _names(m.group(4))
            if kind == "interface":
                t.extends, t.implements = t.extends, []
            t.mentions = {w for w in _TS_WORD.findall(body) if w != name}
            t.creates = {w for w in re.findall(r"\bnew\s+([A-Z][\w$]*)", body) if w != name}
            types[t.key] = t
            bodies[t.key] = body
    by_name: dict[str, list[JType]] = {}
    in_file: dict[str, dict[str, JType]] = {}
    for t in types.values():
        by_name.setdefault(t.name, []).append(t)
        in_file.setdefault(t.path, {})[t.name] = t

    def resolve(ref: str, frm: JType) -> JType | None:
        hit = imports.get(frm.path, {}).get(ref)
        if hit:
            target, orig = hit
            found = in_file.get(target, {})
            if orig in found:
                return found[orig]
            if orig == "default":
                return found.get(ref) or (next(iter(found.values())) if len(found) == 1 else None)
        local = in_file.get(frm.path, {}).get(ref)
        if local and local is not frm:
            return local
        c = by_name.get(ref, [])
        return c[0] if len(c) == 1 and c[0] is not frm else None

    return Graph(types, _edges(types.values(), resolve), [t for t in types.values() if t.path in changed_paths])


def _edges(all_types, resolve) -> list[tuple[str, str, str]]:
    """(from, to, kind) for every type, once per pair, the strongest relationship winning."""
    out: list[tuple[str, str, str]] = []
    for t in all_types:
        best: dict[str, tuple[str, str, str]] = {}

        def add(ref: str, kind: str, t=t, best=best) -> None:
            dst = resolve(ref, t)
            if dst and dst is not t and (dst.fqn not in best or _ORDER[kind] < _ORDER[best[dst.fqn][2]]):
                best[dst.fqn] = (t.fqn, dst.fqn, kind)

        for r in t.mentions:
            add(r, "uses")
        for r in t.creates:
            add(r, "creates")
        for r in t.extends:
            add(r, "extends")
        for r in t.implements:
            add(r, "implements")
        out += best.values()
    return out


# ---- Python ----------------------------------------------------------------------------------------------------
def _py_dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return _py_dotted(node.value)
    return ""


def py_graph(root: Path, changed_paths: set[str]) -> Graph | None:
    trees: dict[str, ast.Module] = {}
    n = 0
    for p in sorted(root.rglob("*.py")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS or part in ("venv", ".venv", "site-packages", "__pycache__") for part in rel.parts):
            continue
        n += 1
        if n > MAX_FILES:
            break
        try:
            if p.stat().st_size <= MAX_BYTES:
                trees[rel.as_posix()] = ast.parse(p.read_text(errors="replace"))
        except (OSError, SyntaxError, ValueError):
            continue
    modules: dict[str, list[str]] = {}                         # dotted suffixes -> files
    for path in trees:
        parts = path[:-3].split("/")
        if parts[-1] == "__init__":
            parts = parts[:-1]
        for i in range(len(parts)):
            modules.setdefault(".".join(parts[i:]), []).append(path)
    types: dict[str, JType] = {}
    imports: dict[str, dict[str, tuple[str | None, str]]] = {}
    for path, tree in trees.items():
        imap: dict[str, tuple[str | None, str]] = {}
        pkg = path.rsplit("/", 1)[0].replace("/", ".") if "/" in path else ""
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level:
                    up = pkg.split(".") if pkg else []
                    up = up[: len(up) - (node.level - 1)] if node.level > 1 else up
                    mod = ".".join([*up, mod]) if mod else ".".join(up)
                files = modules.get(mod, [])
                near = [f for f in files if f.startswith(pkg.replace(".", "/"))]
                target = files[0] if len(files) == 1 else (near[0] if near else None)
                for a in node.names:
                    imap[a.asname or a.name] = (target, a.name)
        imports[path] = imap
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            bases = [_py_dotted(b) for b in node.bases if _py_dotted(b)]
            kind = "interface" if "Protocol" in bases else "enum" if {"Enum", "IntEnum", "StrEnum"} & set(bases) \
                else "class"
            t = JType(node.name, kind, "", path, key=f"{path}::{node.name}")
            t.extends = [b for b in bases if b not in ("object", "ABC", "Protocol", "Generic", "Enum", "IntEnum",
                                                       "StrEnum", "BaseModel", "TypedDict", "NamedTuple")]
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id[:1].isupper() and sub.id != node.name:
                    t.mentions.add(sub.id)
                elif isinstance(sub, ast.Attribute) and sub.attr[:1].isupper() and sub.attr != node.name:
                    t.mentions.add(sub.attr)
                if isinstance(sub, ast.Call):
                    f = _py_dotted(sub.func)
                    if f[:1].isupper() and f != node.name:
                        t.creates.add(f)
            types[t.key] = t
    by_name: dict[str, list[JType]] = {}
    in_file: dict[str, dict[str, JType]] = {}
    for t in types.values():
        by_name.setdefault(t.name, []).append(t)
        in_file.setdefault(t.path, {})[t.name] = t

    def resolve(ref: str, frm: JType) -> JType | None:
        hit = imports.get(frm.path, {}).get(ref)
        if hit and hit[0]:
            found = in_file.get(hit[0], {})
            if hit[1] in found:
                return found[hit[1]]
        local = in_file.get(frm.path, {}).get(ref)
        if local and local is not frm:
            return local
        c = by_name.get(ref, [])
        return c[0] if len(c) == 1 and c[0] is not frm else None

    for t in types.values():     # subclassing a Protocol is implementing it
        keep: list[str] = []
        impl: list[str] = []
        for b in t.extends:
            tgt = resolve(b, t)
            (impl if tgt is not None and tgt.kind == "interface" else keep).append(b)
        t.extends, t.implements = keep, impl
    return Graph(types, _edges(types.values(), resolve), [t for t in types.values() if t.path in changed_paths])


# ---- the diagram -----------------------------------------------------------------------------------------------
def class_diagram(root: Path, changed_paths: list[str], max_nodes: int = 15) -> str:
    """Mermaid `flowchart LR` of the changed classes and what they connect to ('' if nothing to draw)."""
    builders = (((".java",), java_graph), (TS_EXT, ts_graph), ((".py",), py_graph))
    types: dict[str, JType] = {}
    edges: list[tuple[str, str, str]] = []
    changed: list[JType] = []
    for exts, build in builders:
        paths = {p for p in changed_paths if p.endswith(exts)}
        if not paths:
            continue
        g = build(root, paths)
        if g:
            types.update(g.types)
            edges += g.edges
            changed += g.changed
    if not changed:
        return ""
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
        t = types[n]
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


java_class_diagram = class_diagram
