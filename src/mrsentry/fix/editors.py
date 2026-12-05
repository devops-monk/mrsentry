"""Format-preserving manifest edits + lockfile regeneration per package manager.

Each editor receives the project directory and a list of Change objects and returns the files it touched.
Edits are textual (not re-serialisation) so diffs in the fix MR stay minimal and reviewable.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import tomlkit

from ..deps.graph import norm_name
from ..errors import FixError
from ..tools import scrubbed_env

log = logging.getLogger(__name__)


@dataclass
class Change:
    package: str              # maven g:a, npm name, pypi name
    from_version: str
    to_version: str
    kind: str                 # direct | pin | parent
    ids: list[str]
    via: str = ""             # for kind=parent: the vulnerable child it fixes

    def because(self) -> str:
        return ", ".join(self.ids[:5])


def run(cmd: list[str], cwd: Path, env_keep: set[str], timeout: int = 1200) -> subprocess.CompletedProcess:
    log.info("$ %s (in %s)", " ".join(cmd), cwd)
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                              env=scrubbed_env(env_keep))
    except FileNotFoundError as e:
        raise FixError(f"{cmd[0]} is not installed (needed to regenerate the lockfile)") from e
    except subprocess.TimeoutExpired as e:
        raise FixError(f"{' '.join(cmd)} timed out") from e


def _must(p: subprocess.CompletedProcess, what: str) -> None:
    if p.returncode != 0:
        raise FixError(f"{what} failed:\n{(p.stdout + p.stderr)[-1500:]}")


# =========================================================================================== npm / yarn / pnpm
def _keep_prefix(old_spec: str, new_version: str) -> str:
    m = re.match(r"^(\^|~|>=|=)?", old_spec.strip())
    return f"{m.group(1) or ''}{new_version}" if m else new_version


def _json_edit(path: Path, mutate) -> None:
    text = path.read_text()
    indent = 2
    m = re.search(r'\n(\s+)"', text)
    if m:
        indent = len(m.group(1).replace("\t", "    "))
    data = json.loads(text)
    mutate(data)
    path.write_text(json.dumps(data, indent=indent, ensure_ascii=False) + ("\n" if text.endswith("\n") else ""))


def edit_node(project: Path, manager: str, changes: list[Change], env_keep: set[str]) -> list[str]:
    pkg = project / "package.json"
    if not pkg.exists():
        raise FixError(f"{pkg} not found")

    def mutate(data: dict) -> None:
        for c in changes:
            if c.kind in ("direct", "parent"):
                hit = False
                for section in ("dependencies", "devDependencies", "optionalDependencies"):
                    if c.package in (data.get(section) or {}):
                        data[section][c.package] = _keep_prefix(data[section][c.package], c.to_version)
                        hit = True
                if not hit:
                    c.kind = "pin"
            if c.kind == "pin":
                if manager == "yarn":
                    data.setdefault("resolutions", {})[c.package] = c.to_version
                elif manager == "pnpm":
                    data.setdefault("pnpm", {}).setdefault("overrides", {})[c.package] = c.to_version
                else:
                    data.setdefault("overrides", {})[c.package] = c.to_version

    _json_edit(pkg, mutate)
    files = [pkg]
    if manager == "npm":
        _must(run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"],
                  project, env_keep), "npm install --package-lock-only")
        files.append(project / "package-lock.json")
    elif manager == "pnpm":
        _must(run(["pnpm", "install", "--lockfile-only", "--ignore-scripts"], project, env_keep),
              "pnpm install --lockfile-only")
        files.append(project / "pnpm-lock.yaml")
    elif manager == "yarn":
        berry = "__metadata:" in (project / "yarn.lock").read_text()
        cmd = ["yarn", "install", "--mode", "update-lockfile"] if berry else \
            ["yarn", "install", "--ignore-scripts", "--non-interactive", "--no-progress"]
        _must(run(cmd, project, env_keep), "yarn install")
        files.append(project / "yarn.lock")
    return [str(f) for f in files]


# =========================================================================================== python
def edit_poetry(project: Path, changes: list[Change], env_keep: set[str]) -> list[str]:
    py = project / "pyproject.toml"
    doc = tomlkit.parse(py.read_text())
    poetry_deps = doc.get("tool", {}).get("poetry", {}).get("dependencies")
    pep621 = doc.get("project", {}).get("dependencies")
    for c in changes:
        name = norm_name("pypi", c.package)
        done = False
        if poetry_deps is not None:
            for k in list(poetry_deps.keys()):
                if norm_name("pypi", k) == name:
                    v = poetry_deps[k]
                    if isinstance(v, str):
                        poetry_deps[k] = f">={c.to_version}" if not re.match(r"^[\d.]+$", v) else c.to_version
                    else:
                        v["version"] = f">={c.to_version}"
                    done = True
        if not done and pep621 is not None:
            done = _pep621_set(pep621, name, c.to_version)
        if not done:  # transitive: add an explicit lower bound
            if poetry_deps is not None:
                poetry_deps[c.package] = f">={c.to_version}"
                poetry_deps[c.package].comment(f"mrsentry: {c.because()}")
            elif pep621 is not None:
                pep621.append(f"{c.package}>={c.to_version}")
            else:
                raise FixError("pyproject.toml has no dependency table to pin into")
    py.write_text(tomlkit.dumps(doc))
    p = run(["poetry", "lock", "--no-update"], project, env_keep)
    if p.returncode != 0 and "no-update" in (p.stdout + p.stderr):
        p = run(["poetry", "lock"], project, env_keep)  # poetry 2.x: --no-update removed (default)
    _must(p, "poetry lock")
    return [str(py), str(project / "poetry.lock")]


def _pep621_set(deps, name: str, version: str) -> bool:
    for i, spec in enumerate(list(deps)):
        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$", str(spec))
        if m and norm_name("pypi", m.group(1)) == name:
            rest = m.group(3)
            marker = ""
            if ";" in rest:
                rest, marker = rest.split(";", 1)
                marker = ";" + marker
            new = f"{m.group(1)}{m.group(2) or ''}{'==' if rest.strip().startswith('==') else '>='}{version}{marker}"
            deps[i] = new
            return True
    return False


def edit_uv(project: Path, changes: list[Change], env_keep: set[str]) -> list[str]:
    py = project / "pyproject.toml"
    doc = tomlkit.parse(py.read_text())
    deps = doc.get("project", {}).get("dependencies")
    for c in changes:
        name = norm_name("pypi", c.package)
        if deps is not None and _pep621_set(deps, name, c.to_version):
            continue
        tool = doc.setdefault("tool", tomlkit.table())
        uv = tool.setdefault("uv", tomlkit.table())
        cons = uv.get("constraint-dependencies")
        if cons is None:
            cons = tomlkit.array()
            uv["constraint-dependencies"] = cons
        cons = uv["constraint-dependencies"]
        for i, existing in enumerate(list(cons)):
            if norm_name("pypi", re.split(r"[<>=!~ ;\[]", str(existing), maxsplit=1)[0]) == name:
                del cons[i]
                break
        cons.append(f"{c.package}>={c.to_version}")
    py.write_text(tomlkit.dumps(doc))
    cmd = ["uv", "lock"]
    for c in changes:
        cmd += ["--upgrade-package", c.package]
    _must(run(cmd, project, env_keep), "uv lock")
    return [str(py), str(project / "uv.lock")]


def edit_requirements(project: Path, filename: str, changes: list[Change]) -> list[str]:
    path = project / filename
    text = path.read_text()
    for c in changes:
        name_pat = "[-_.]".join(re.escape(p) for p in re.split(r"[-_.]", c.package))
        pat = re.compile(rf"(?im)^({name_pat}(?:\[[^\]]*\])?\s*==\s*)([^\s;#\\]+)")
        if pat.search(text):
            text = pat.sub(lambda m: m.group(1) + c.to_version, text, count=1)  # noqa: B023
        else:
            text = text.rstrip("\n") + f"\n{c.package}=={c.to_version}  # mrsentry: {c.because()}\n"
    path.write_text(text)
    return [str(path)]


# =========================================================================================== maven
def _find_dep_blocks(xml: str, group: str, artifact: str) -> list[re.Match]:
    out = []
    for m in re.finditer(r"<dependency>(.*?)</dependency>", xml, re.S):
        body = m.group(1)
        if re.search(rf"<artifactId>\s*{re.escape(artifact)}\s*</artifactId>", body) and \
                re.search(rf"<groupId>\s*{re.escape(group)}\s*</groupId>", body):
            out.append(m)
    return out


def _indent_at(xml: str, pos: int) -> str:
    line_start = xml.rfind("\n", 0, pos) + 1
    m = re.match(r"[ \t]*", xml[line_start:])
    return m.group(0) if m else ""


def _set_property(xml: str, prop: str, value: str) -> tuple[str, bool]:
    pat = re.compile(rf"(<{re.escape(prop)}>)([^<]*)(</{re.escape(prop)}>)")
    if pat.search(xml):
        return pat.sub(lambda m: m.group(1) + value + m.group(3), xml, count=1), True
    return xml, False


def edit_maven_pom(pom: Path, changes: list[Change]) -> list[str]:
    xml = pom.read_text()
    for c in changes:
        group, artifact = c.package.split(":", 1)
        blocks = _find_dep_blocks(xml, group, artifact)
        updated = False
        for m in reversed(blocks):
            body = m.group(1)
            vm = re.search(r"<version>\s*([^<]+?)\s*</version>", body)
            if not vm:
                continue
            ver = vm.group(1)
            if ver.startswith("${"):
                xml, ok = _set_property(xml, ver[2:-1], c.to_version)
                updated = updated or ok
            else:
                start = m.start(1) + vm.start(1)
                xml = xml[:start] + c.to_version + xml[start + len(ver):]
                updated = True
        if updated:
            continue
        # Pin via <dependencyManagement> (wins over parent/BOM-managed versions).
        ind = "    "
        entry = (f"<dependency>\n{ind * 3}<groupId>{group}</groupId>\n{ind * 3}<artifactId>{artifact}</artifactId>\n"
                 f"{ind * 3}<version>{c.to_version}</version><!-- mrsentry: {c.because()} -->\n{ind * 2}</dependency>")
        dm = re.search(r"<dependencyManagement>\s*<dependencies>", xml)
        if dm:
            xml = xml[:dm.end()] + f"\n{ind * 2}{entry}" + xml[dm.end():]
            continue
        block = (f"<dependencyManagement>\n{ind}{ind}<dependencies>\n{ind}{ind}{entry}\n{ind}{ind}</dependencies>\n"
                 f"{ind}</dependencyManagement>\n{ind}")
        top = _top_level_dependencies(xml)
        if top is not None:
            xml = xml[:top] + block + xml[top:]
        else:
            end = xml.rfind("</project>")
            if end < 0:
                raise FixError(f"{pom}: cannot locate </project>")
            xml = xml[:end] + f"{ind}{block.rstrip()}\n" + xml[end:]
    pom.write_text(xml)
    return [str(pom)]


def _top_level_dependencies(xml: str) -> int | None:
    """Offset of the project-level <dependencies> tag (not inside build/plugins/profiles/dependencyManagement)."""
    depth_tags = ("dependencyManagement", "build", "plugins", "plugin", "profiles", "profile", "reporting")
    for m in re.finditer(r"<dependencies>", xml):
        before = xml[:m.start()]
        if all(before.count(f"<{t}>") + len(re.findall(rf"<{t}\s[^>]*>", before)) == before.count(f"</{t}>")
               for t in depth_tags):
            return m.start()
    return None


# =========================================================================================== gradle
def edit_gradle(build_file: Path, changes: list[Change], repo_root: Path) -> list[str]:
    text = build_file.read_text()
    kotlin = build_file.suffix == ".kts"
    touched = [build_file]
    pins: list[Change] = []
    catalog = repo_root / "gradle" / "libs.versions.toml"
    cat_text = catalog.read_text() if catalog.exists() else None
    for c in changes:
        group, artifact = c.package.split(":", 1)
        lit = re.compile(rf"""(["']){re.escape(group)}:{re.escape(artifact)}:([^"'$]+)(["'])""")
        if c.kind in ("direct", "parent") and lit.search(text):
            text = lit.sub(lambda m: f"{m.group(1)}{group}:{artifact}:{c.to_version}{m.group(3)}", text)  # noqa: B023
            continue
        if c.kind in ("direct", "parent") and cat_text is not None:
            new_cat, ok = _catalog_bump(cat_text, group, artifact, c.to_version)
            if ok:
                cat_text = new_cat
                if catalog not in touched:
                    touched.append(catalog)
                continue
        pins.append(c)
    if pins:
        lines = []
        for c in pins:
            if kotlin:
                lines.append(f'        implementation("{c.package}:{c.to_version}") {{ because("{c.because()}") }}')
            else:
                lines.append(f"        implementation('{c.package}:{c.to_version}') {{ because '{c.because()}' }}")
        marker = "// mrsentry: security constraints"
        if marker in text:
            idx = text.index(marker)
            nl = text.index("\n", text.index("constraints", idx))
            text = text[:nl + 1] + "\n".join(lines) + "\n" + text[nl + 1:]
        else:
            text = text.rstrip("\n") + (f"\n\n{marker}\ndependencies {{\n    constraints {{\n" + "\n".join(lines) +
                                        "\n    }\n}\n")
    build_file.write_text(text)
    if cat_text is not None and catalog in touched:
        catalog.write_text(cat_text)
    return [str(p) for p in touched]


def regenerate_gradle_locks(root: Path, project_dir: Path, env_keep: set[str]) -> list[Path]:
    """If the project uses Gradle dependency locking (a `gradle.lockfile` next to its build file), rewrite the lock
    state after a version change. Without this the build fails: the resolved version no longer matches the lock."""
    lock = project_dir / "gradle.lockfile"
    if not lock.is_file():
        return []
    build_root = project_dir
    for d in (project_dir, *project_dir.parents):
        if any((d / n).exists() for n in ("settings.gradle", "settings.gradle.kts")):
            build_root = d
            break
        if d == root:
            break
    rel = project_dir.relative_to(build_root).as_posix()
    task = (":" + rel.replace("/", ":") + ":dependencies") if rel != "." else "dependencies"
    exe = "./gradlew" if (build_root / "gradlew").exists() else "gradle"
    _must(run([exe, "-q", "--console=plain", "--write-locks", task], build_root, env_keep),
          f"{exe} --write-locks {task}")
    return [lock]


def _catalog_bump(text: str, group: str, artifact: str, version: str) -> tuple[str, bool]:
    # module = "g:a", version.ref = "x"   |   "g:a:1.2"   |   group = "g", name = "a", version = "1.2"
    m = re.search(rf"""^\s*[\w.-]+\s*=\s*\{{[^}}]*module\s*=\s*"{re.escape(group)}:{re.escape(artifact)}"[^}}]*"""
                  rf"""version\.ref\s*=\s*"([^"]+)"[^}}]*\}}""", text, re.M) or \
        re.search(rf"""^\s*[\w.-]+\s*=\s*\{{[^}}]*group\s*=\s*"{re.escape(group)}"[^}}]*name\s*=\s*"""
                  rf""""{re.escape(artifact)}"[^}}]*version\.ref\s*=\s*"([^"]+)"[^}}]*\}}""", text, re.M)
    if m:
        ref = m.group(1)
        pat = re.compile(rf"""^(\s*{re.escape(ref)}\s*=\s*")([^"]+)(")""", re.M)
        if pat.search(text):
            return pat.sub(lambda x: x.group(1) + version + x.group(3), text, count=1), True
    pat = re.compile(rf'''("{re.escape(group)}:{re.escape(artifact)}:)([^"]+)(")''')
    if pat.search(text):
        return pat.sub(lambda x: x.group(1) + version + x.group(3), text), True
    return text, False
