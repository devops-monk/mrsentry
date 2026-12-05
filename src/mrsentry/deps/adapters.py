"""Build dependency graphs per ecosystem.

Lockfile-based (no tooling needed): npm package-lock.json (v1-v3), pnpm-lock.yaml (v5-v9), yarn.lock (v1 + berry),
poetry.lock, uv.lock, pip-compile style requirements.txt.
Tool-based (needs the build tool on PATH): Maven `dependency:tree`, Gradle `dependencies`.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import yaml

from ..tools import scrubbed_env
from .graph import Graph, Node, norm_name

log = logging.getLogger(__name__)


def _manifest(root: Path, d: Path, name: str) -> str:
    return str(Path(_rel(root, d)) / name)


def _rel(root: Path, d: Path) -> str:
    r = os.path.relpath(d, root)
    return "" if r == "." else r


# ---------------------------------------------------------------------------------------------------- npm
def npm_graph(root: Path, d: Path) -> Graph:
    lock = json.loads((d / "package-lock.json").read_text())
    g = Graph("npm", "npm", _rel(root, d), _manifest(root, d, "package.json"))
    pkgs = lock.get("packages")
    if pkgs:  # lockfile v2/v3
        def resolve(from_path: str, name: str) -> str | None:
            base = from_path
            while True:
                cand = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
                if cand in pkgs:
                    return cand
                if not base:
                    return None
                idx = base.rfind("/node_modules/")
                base = base[:idx] if idx >= 0 else ""

        def node_for(path: str) -> Node:
            meta = pkgs[path]
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            scope = "dev" if meta.get("dev") else ("optional" if meta.get("optional") else "")
            return Node("npm", name, meta.get("version", ""), scope)

        root_meta = pkgs.get("", {})
        stack: list[tuple[str, Node | None]] = []
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name in root_meta.get(section, {}) or {}:
                p = resolve("", name)
                if p:
                    stack.append((p, None))
        visited: set[str] = set()
        while stack:
            path, parent = stack.pop()
            if path.startswith("../") or pkgs[path].get("link"):
                continue
            n = node_for(path)
            g.add_edge(parent, n)
            if path in visited:
                continue
            visited.add(path)
            meta = pkgs[path]
            for section in ("dependencies", "optionalDependencies", "peerDependencies"):
                for name in meta.get(section, {}) or {}:
                    cp = resolve(path, name)
                    if cp:
                        stack.append((cp, n))
        return g
    # lockfile v1: nested "dependencies"
    def walk(deps: dict, parent: Node | None, scope_chain: list[dict]) -> None:
        for name, meta in (deps or {}).items():
            n = Node("npm", name, meta.get("version", ""), "dev" if meta.get("dev") else "")
            g.add_edge(parent, n)
        for name, meta in (deps or {}).items():
            n = Node("npm", name, meta.get("version", ""), "dev" if meta.get("dev") else "")
            chain = [meta.get("dependencies") or {}, *scope_chain]
            for req in (meta.get("requires") or {}):
                for scope in chain:
                    if req in scope:
                        m = scope[req]
                        g.add_edge(n, Node("npm", req, m.get("version", ""), "dev" if m.get("dev") else ""))
                        break
            if meta.get("dependencies"):
                walk(meta["dependencies"], n, chain)

    top = lock.get("dependencies", {})
    pkg_json = json.loads((d / "package.json").read_text()) if (d / "package.json").exists() else {}
    direct = set(pkg_json.get("dependencies", {})) | set(pkg_json.get("devDependencies", {}))
    walk({k: v for k, v in top.items() if k in direct} or top, None, [top])
    # attach non-direct top-level packages to their requirers
    for name, meta in top.items():
        if name in direct:
            continue
        n = Node("npm", name, meta.get("version", ""))
        g.children.setdefault(n, [])
    return g


# ---------------------------------------------------------------------------------------------------- pnpm
def _pnpm_ver(v: str) -> str:
    return re.sub(r"\(.*$", "", str(v)).strip()


def _pnpm_key(key: str) -> tuple[str, str]:
    """'/lodash@4.17.21' (v6), 'lodash@4.17.21(peer)' (v9), '/@types/node/20.1.0' (v5) -> (name, version)."""
    k = re.sub(r"\(.*$", "", key.lstrip("/"))
    if "@" in k[1:]:
        i = k.rindex("@")
        return k[:i], k[i + 1:]
    name, _, ver = k.rpartition("/")
    return (name, ver) if name else (k, "")


def pnpm_graph(root: Path, d: Path) -> Graph:
    data = yaml.safe_load((d / "pnpm-lock.yaml").read_text()) or {}
    g = Graph("npm", "pnpm", _rel(root, d), _manifest(root, d, "package.json"))
    snaps = data.get("snapshots") or data.get("packages") or {}
    index: dict[tuple[str, str], dict] = {}
    for key, meta in snaps.items():
        name, ver = _pnpm_key(key)
        index[(name, ver)] = meta or {}
    importers = data.get("importers") or {".": data}
    imp: dict[str, Any] = importers.get(".") or next(iter(importers.values()), {})
    stack: list[tuple[str, str, Node | None]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (imp.get(section) or {}).items():
            spec_ver = spec.get("version") if isinstance(spec, dict) else spec
            if spec_ver and not str(spec_ver).startswith("link:"):
                stack.append((name, _pnpm_ver(spec_ver), None))
    seen: set[tuple[str, str]] = set()
    while stack:
        name, ver, parent = stack.pop()
        n = Node("npm", name, ver)
        g.add_edge(parent, n)
        if (name, ver) in seen:
            continue
        seen.add((name, ver))
        meta = index.get((name, ver)) or next((m for (nm, v), m in index.items() if nm == name and v == ver), {})
        for section in ("dependencies", "optionalDependencies"):
            for cname, cver in (meta.get(section) or {}).items():
                cver = _pnpm_ver(cver)
                if cver.startswith("/") or "@" in cver[1:]:
                    cname, cver = _pnpm_key(cver)
                stack.append((cname, cver, n))
    return g


# ---------------------------------------------------------------------------------------------------- yarn
def _yarn_v1(text: str) -> dict[str, dict]:
    entries: dict[str, dict] = {}
    cur: dict | None = None
    in_deps = False
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if not line.startswith(" "):
            specs = [s.strip().strip('"') for s in line.rstrip(":").split(",")]
            cur = {"version": "", "dependencies": {}}
            for s in specs:
                entries[s] = cur
            in_deps = False
            continue
        s = line.strip()
        if line.startswith("    ") and in_deps and cur is not None:
            k, _, v = s.partition(" ")
            cur["dependencies"][k.strip('"')] = v.strip().strip('"')
            continue
        in_deps = s.startswith("dependencies:") or s.startswith("optionalDependencies:")
        if s.startswith("version ") and cur is not None:
            cur["version"] = s.split(" ", 1)[1].strip('"')
    return entries


def yarn_graph(root: Path, d: Path) -> Graph:
    text = (d / "yarn.lock").read_text()
    g = Graph("npm", "yarn", _rel(root, d), _manifest(root, d, "package.json"))
    if "__metadata:" in text:  # berry
        raw = yaml.safe_load(text) or {}
        entries: dict[str, dict] = {}
        for key, meta in raw.items():
            if key == "__metadata" or not isinstance(meta, dict):
                continue
            for spec in key.split(","):
                spec = spec.strip().strip('"')
                entries[spec] = {"version": str(meta.get("version", "")),
                                 "dependencies": {k: str(v) for k, v in (meta.get("dependencies") or {}).items()}}

        def lookup(name: str, rng: str) -> dict | None:
            for cand in (f"{name}@{rng}", f"{name}@npm:{rng}", f"{name}@{rng.replace('npm:', '')}"):
                if cand in entries:
                    return entries[cand]
            return None
    else:
        entries = _yarn_v1(text)

        def lookup(name: str, rng: str) -> dict | None:
            return entries.get(f"{name}@{rng}")

    pkg = json.loads((d / "package.json").read_text()) if (d / "package.json").exists() else {}
    stack: list[tuple[str, str, Node | None]] = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, rng in (pkg.get(section) or {}).items():
            stack.append((name, rng, None))
    seen: set[tuple[str, str]] = set()
    while stack:
        name, rng, parent = stack.pop()
        e = lookup(name, rng)
        if e is None:
            continue
        n = Node("npm", name, e["version"])
        g.add_edge(parent, n)
        if (name, e["version"]) in seen:
            continue
        seen.add((name, e["version"]))
        for cname, crng in e["dependencies"].items():
            stack.append((cname, crng, n))
    return g


# ---------------------------------------------------------------------------------------------------- python
def _pep508_name(spec: str) -> str:
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    return m.group(1) if m else spec


def _pyproject_direct(d: Path) -> set[str]:
    p = d / "pyproject.toml"
    if not p.exists():
        return set()
    data = tomllib.loads(p.read_text())
    names: set[str] = set()
    for spec in (data.get("project") or {}).get("dependencies", []) or []:
        names.add(norm_name("pypi", _pep508_name(spec)))
    for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
        names |= {norm_name("pypi", _pep508_name(s)) for s in group}
    for group in (data.get("dependency-groups") or {}).values():
        names |= {norm_name("pypi", _pep508_name(s)) for s in group if isinstance(s, str)}
    poetry = (data.get("tool") or {}).get("poetry") or {}
    for k in (poetry.get("dependencies") or {}):
        names.add(norm_name("pypi", k))
    for k in (poetry.get("dev-dependencies") or {}):
        names.add(norm_name("pypi", k))
    for grp in (poetry.get("group") or {}).values():
        for k in (grp.get("dependencies") or {}):
            names.add(norm_name("pypi", k))
    for spec in ((data.get("tool") or {}).get("uv") or {}).get("dev-dependencies", []) or []:
        names.add(norm_name("pypi", _pep508_name(spec)))
    names.discard("python")
    return names


def _python_graph(g: Graph, packages: dict[str, tuple[str, list[str]]], direct: set[str]) -> Graph:
    nodes = {k: Node("pypi", k, v[0]) for k, v in packages.items()}
    for k, (_, deps) in packages.items():
        for dep in deps:
            dn = norm_name("pypi", dep)
            if dn in nodes:
                g.add_edge(nodes[k], nodes[dn])
    for k in direct:
        if k in nodes:
            g.add_edge(None, nodes[k])
    if not direct:  # unknown roots: treat packages nobody depends on as direct
        depended = {c for kids in g.children.values() for c in kids}
        for n in nodes.values():
            if n not in depended:
                g.add_edge(None, n)
    return g


def poetry_graph(root: Path, d: Path) -> Graph:
    data = tomllib.loads((d / "poetry.lock").read_text())
    g = Graph("pypi", "poetry", _rel(root, d), _manifest(root, d, "pyproject.toml"))
    packages = {norm_name("pypi", p["name"]): (str(p.get("version", "")), list((p.get("dependencies") or {}).keys()))
                for p in data.get("package", [])}
    return _python_graph(g, packages, _pyproject_direct(d))


def uv_graph(root: Path, d: Path) -> Graph:
    data = tomllib.loads((d / "uv.lock").read_text())
    g = Graph("pypi", "uv", _rel(root, d), _manifest(root, d, "pyproject.toml"))
    packages: dict[str, tuple[str, list[str]]] = {}
    direct: set[str] = set()
    for p in data.get("package", []):
        name = norm_name("pypi", p["name"])
        deps = [x["name"] for x in p.get("dependencies", []) or []]
        for grp in list((p.get("optional-dependencies") or {}).values()) + list(
                (p.get("dev-dependencies") or {}).values()):
            deps += [x["name"] for x in grp]
        src = p.get("source") or {}
        if src.get("editable") == "." or src.get("virtual") == ".":
            direct |= {norm_name("pypi", x) for x in deps}
            continue
        packages[name] = (str(p.get("version", "")), deps)
    return _python_graph(g, packages, direct or _pyproject_direct(d))


REQ_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;#\\]+)")


def requirements_graph(root: Path, d: Path, filename: str = "requirements.txt") -> Graph:
    g = Graph("pypi", "pip", _rel(root, d), str(Path(_rel(root, d)) / filename).removeprefix("./"))
    lines = (d / filename).read_text().splitlines()
    pkgs: dict[str, str] = {}
    via: dict[str, list[str]] = {}
    current = None
    collecting = False
    for raw in lines:
        m = REQ_LINE.match(raw)
        if m:
            current = norm_name("pypi", m.group(1))
            pkgs[current] = m.group(2)
            via[current] = []
            collecting = False
            continue
        s = raw.strip()
        if current and s.startswith("# via"):
            rest = s[len("# via"):].strip()
            if rest:
                via[current].append(rest)
            collecting = not rest
            continue
        if current and collecting and s.startswith("#"):
            via[current].append(s.lstrip("# ").strip())
            continue
        collecting = False
    nodes = {k: Node("pypi", k, v) for k, v in pkgs.items()}
    for k, parents in via.items():
        real = [norm_name("pypi", p) for p in parents if not p.startswith("-r") and not p.startswith("-c")]
        if not parents or any(p.startswith("-r") for p in parents) or not real:
            g.add_edge(None, nodes[k])
        for p in real:
            if p in nodes:
                g.add_edge(nodes[p], nodes[k])
    return g


# ---------------------------------------------------------------------------------------------------- maven
TREE_RE = re.compile(r"^(?P<indent>[| ]*)(?:[+\\]-\s)(?P<coord>\S+)")


def parse_maven_tree(text: str, root_dir: str = "", manifest: str = "pom.xml") -> Graph:
    g = Graph("maven", "maven", root_dir, manifest)
    stack: list[Node] = []
    for raw in text.splitlines():
        line = re.sub(r"^\[INFO\]\s?", "", raw.rstrip())
        m = TREE_RE.match(line)
        if not m:
            continue
        depth = len(m.group("indent")) // 3
        parts = m.group("coord").split(":")
        if len(parts) < 4:
            continue
        group, art = parts[0], parts[1]
        if len(parts) >= 6:
            version, scope = parts[4], parts[5]
        elif len(parts) == 5:
            version, scope = parts[3], parts[4]
        else:
            version, scope = parts[3], ""
        n = Node("maven", f"{group}:{art}", version, scope)
        del stack[depth:]
        g.add_edge(stack[-1] if stack else None, n)
        stack.append(n)
    return g


GRADLE_RE = re.compile(r"^(?P<indent>[| ]*)[+\\]---\s(?P<rest>.+)$")


def parse_gradle_tree(text: str, root_dir: str = "", manifest: str = "build.gradle") -> Graph:
    g = Graph("maven", "gradle", root_dir, manifest)
    stack: list[Node | None] = []
    for raw in text.splitlines():
        m = GRADLE_RE.match(raw.rstrip())
        if not m:
            continue
        depth = len(m.group("indent")) // 5
        if re.search(r"\s\(c\)$", m.group("rest")):
            continue  # a constraint, not a dependency that is pulled in
        rest = re.sub(r"\s\((?:\*|c|n|r)\)$", "", m.group("rest")).strip()
        if rest.startswith("project "):
            del stack[depth:]
            stack.append(None if depth == 0 else stack[-1] if stack else None)
            continue
        req, _, resolved = rest.partition(" -> ")
        parts = req.split(":")
        if len(parts) < 2:
            continue
        version = resolved.strip() or (parts[2] if len(parts) > 2 else "")
        n = Node("maven", f"{parts[0]}:{parts[1]}", version)
        del stack[depth:]
        parent = stack[-1] if stack else None
        g.add_edge(parent, n)
        stack.append(n)
    return g


def _run(cmd: list[str], cwd: Path, env_keep: set[str], timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env=scrubbed_env(env_keep))


def maven_graphs(root: Path, d: Path, env_keep: set[str]) -> list[Graph]:
    exe = "./mvnw" if (d / "mvnw").exists() else "mvn"
    out_name = "target/mrsentry-deptree.txt"
    p = _run([exe, "-B", "-q", "dependency:tree", f"-DoutputFile={out_name}", "-DappendOutput=false"], d, env_keep)
    if p.returncode != 0:
        raise RuntimeError(f"mvn dependency:tree failed: {(p.stdout + p.stderr)[-800:]}")
    graphs = []
    for f in sorted(d.rglob(out_name)):
        mod_dir = f.parent.parent
        manifest = _manifest(root, mod_dir, "pom.xml")
        g = parse_maven_tree(_maven_file_to_tree(f.read_text()), _rel(root, mod_dir), manifest)
        graphs.append(g)
    return graphs


def _maven_file_to_tree(text: str) -> str:
    # first line is the module itself (g:a:packaging:version); the rest are +- / \- lines
    return "\n".join(text.splitlines()[1:])


def gradle_graphs(root: Path, d: Path, env_keep: set[str], configuration: str = "runtimeClasspath") -> list[Graph]:
    exe = "./gradlew" if (d / "gradlew").exists() else "gradle"
    projects = [""]
    settings = next((d / n for n in ("settings.gradle", "settings.gradle.kts") if (d / n).exists()), None)
    if settings:
        for m in re.finditer(r"""include\s*\(?\s*((?:["'][^"']+["']\s*,?\s*)+)""", settings.read_text()):
            projects += [x.strip(":") for x in re.findall(r"""["']([^"']+)["']""", m.group(1))]
    graphs = []
    for proj in projects:
        task = f":{proj}:dependencies" if proj else "dependencies"
        p = _run([exe, "-q", "--console=plain", task, "--configuration", configuration], d, env_keep)
        if p.returncode != 0:
            log.warning("gradle %s failed: %s", task, (p.stdout + p.stderr)[-400:])
            continue
        pdir = d / proj.replace(":", "/") if proj else d
        manifest = next((_manifest(root, pdir, n) for n in ("build.gradle.kts", "build.gradle")
                         if (pdir / n).exists()), _manifest(root, pdir, "build.gradle"))
        graphs.append(parse_gradle_tree(p.stdout, _rel(root, pdir), manifest))
    return graphs
