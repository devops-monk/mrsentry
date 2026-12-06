"""Container images named in the build files, and whether a newer tag exists.

Looks only at the files that name an image (Dockerfiles, compose files, CI files, Gradle/Maven Jib or Docker
plugin settings). No model is involved: tags come from the registry's public API. Registries that need a login are
reported as "not checked", never guessed.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

from ..steps import step
from .versions import Ver

log = logging.getLogger(__name__)

SKIP_DIRS = {".git", "node_modules", "build", "target", ".gradle", ".venv", "venv", "dist", "mrsentry-out"}
FILE_PATTERNS = ("Dockerfile", "Dockerfile.*", "*.dockerfile", "docker-compose*.y*ml", "compose*.y*ml",
                 ".gitlab-ci.yml", "*.gitlab-ci.yml", "build.gradle", "build.gradle.kts", "pom.xml")
FROM_RE = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(?P<ref>\S+)", re.I)
YAML_RE = re.compile(r"^\s*-?\s*image:\s*['\"]?(?P<ref>[^\s'\"#]+)['\"]?\s*(?:#.*)?$")
GRADLE_RE = re.compile(r"""\b(?:image|baseImage)\s*(?:=|\s)\s*['"](?P<ref>[^'"\s]+)['"]""")
POM_RE = re.compile(r"<image>\s*(?P<ref>[^<\s]+)\s*</image>")


@dataclass
class ImageUpdate:
    file: str
    line: int
    ref: str            # as written, e.g. gradle:8.10-jdk21
    repo: str           # e.g. library/gradle or ghcr.io/org/app
    tag: str
    newer: str = ""     # newest tag of the same flavour on the same major line ("" = up to date / unknown)
    note: str = ""      # why nothing is proposed, e.g. "needs a login"

    @property
    def new_ref(self) -> str:
        return self.ref[: len(self.ref) - len(self.tag)] + self.newer if self.newer else self.ref


def _split(ref: str) -> tuple[str, str] | None:
    """(repository, tag) of an image reference, or None when it is a variable, a digest pin or `scratch`."""
    if "$" in ref or "{" in ref or "@" in ref or ref.lower() == "scratch" or "/" not in ref and ":" not in ref:
        return None
    name, _, tag = ref.rpartition(":") if ":" in ref.rsplit("/", 1)[-1] else (ref, "", "")
    return (name, tag) if tag else None


def find_images(root: Path, *, limit: int = 100) -> list[ImageUpdate]:
    out: list[ImageUpdate] = []
    seen: set[Path] = set()
    for pat in FILE_PATTERNS:
        for f in sorted(root.rglob(pat)):
            if f in seen or not f.is_file() or SKIP_DIRS & set(f.relative_to(root).parts):
                continue
            seen.add(f)
            name = f.name.lower()
            rx = FROM_RE if "dockerfile" in name else POM_RE if name == "pom.xml" else \
                GRADLE_RE if name.startswith("build.gradle") else YAML_RE
            try:
                lines = f.read_text(errors="ignore").splitlines()
            except OSError:
                continue
            for i, text in enumerate(lines, 1):
                m = rx.search(text) if rx is not FROM_RE else rx.match(text)
                sp = _split(m.group("ref")) if m else None
                if sp:
                    out.append(ImageUpdate(str(f.relative_to(root)), i, m.group("ref"), *sp))  # type: ignore[union-attr]
    return out[:limit]


_TAG = re.compile(r"^(?P<ver>\d+(?:\.\d+)*)(?P<suffix>(?:[-_.][A-Za-z][\w.-]*|-\d[\w.-]*)?)$")


def _shape(tag: str) -> tuple[Ver, str] | None:
    m = _TAG.match(tag)
    return (Ver(m.group("ver")), m.group("suffix")) if m else None


def newest_tag(current: str, tags: list[str], *, allow_major: bool = False) -> str:
    """The highest tag with the same suffix (jdk21, alpine, ...) and, unless allowed, the same major version."""
    cur = _shape(current)
    if cur is None:
        return ""
    best, best_v = "", cur[0]
    for t in tags:
        sh = _shape(t)
        if sh is None or sh[1] != cur[1] or (not allow_major and sh[0].major != cur[0].major):
            continue
        if sh[0] > best_v and not sh[0].pre:
            best, best_v = t, sh[0]
    return best


def _docker_hub_tags(repo: str, http: httpx.Client, pages: int = 3) -> list[str] | None:
    ns, _, name = repo.partition("/") if "/" in repo else ("library", "", repo)
    if not name:
        ns, name = "library", repo
    url = f"https://hub.docker.com/v2/repositories/{ns}/{name}/tags?page_size=100&ordering=last_updated"
    tags: list[str] = []
    for _ in range(pages):
        r = http.get(url)
        if r.status_code != 200:
            return None
        d = r.json()
        tags += [x["name"] for x in d.get("results", [])]
        url = d.get("next") or ""
        if not url:
            break
    return tags


def _v2_tags(host: str, path: str, http: httpx.Client) -> list[str] | None:
    """Anonymous registry v2 `tags/list`, following the token challenge. None if the registry wants a login."""
    url = f"https://{host}/v2/{path}/tags/list?n=1000"
    r = http.get(url)
    if r.status_code == 401:
        ch = r.headers.get("www-authenticate", "")
        realm = re.search(r'realm="([^"]+)"', ch)
        if not realm:
            return None
        params = dict(re.findall(r'(service|scope)="([^"]+)"', ch))
        t = http.get(realm.group(1), params=params)
        tok = t.json().get("token") or t.json().get("access_token") if t.status_code == 200 else None
        if not tok:
            return None
        r = http.get(url, headers={"Authorization": f"Bearer {tok}"})
    return r.json().get("tags") if r.status_code == 200 else None


def check_images(images: list[ImageUpdate], *, allow_major: bool = False, timeout: float = 8.0,
                 max_repos: int = 25) -> list[ImageUpdate]:
    """Fill in `newer` or `note` for each image. Best effort: a registry that cannot be reached is just a note."""
    cache: dict[str, list[str] | None] = {}
    with httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "mrsentry"}) as http:
        for im in images:
            if _shape(im.tag) is None:
                im.note = "tag is not a version (latest or a named tag); pin a version to track updates"
                continue
            if im.repo not in cache and len(cache) >= max_repos:
                im.note = "not checked (too many images)"
                continue
            if im.repo not in cache:
                step("images", "checking the registry for newer tags of %s (now %s)", im.repo, im.tag)
                try:
                    first = im.repo.split("/", 1)[0]
                    if "." in first or ":" in first:        # a registry host such as ghcr.io or quay.io
                        host, _, path = im.repo.partition("/")
                        cache[im.repo] = _v2_tags("registry-1.docker.io" if host == "docker.io" else host, path, http)
                    else:
                        cache[im.repo] = _docker_hub_tags(im.repo, http)
                except (httpx.HTTPError, ValueError) as e:
                    log.debug("image lookup failed for %s: %s", im.repo, e)
                    cache[im.repo] = None
            tags = cache[im.repo]
            if tags is None:
                im.note = "not checked (registry needs a login or could not be reached)"
                continue
            im.newer = newest_tag(im.tag, tags, allow_major=allow_major)
            step("images", "%s:%s -> %s", im.repo, im.tag, im.newer or "already the newest of its flavour")
    return images


def apply_updates(root: Path, images: list[ImageUpdate]) -> list[str]:
    """Rewrite the tag in place for every image that has a newer tag. Returns the changed files."""
    changed: dict[str, list[str]] = {}
    for im in images:
        if not im.newer:
            continue
        f = root / im.file
        lines = changed.get(im.file) or f.read_text().split("\n")
        if im.line - 1 < len(lines) and im.ref in lines[im.line - 1]:
            lines[im.line - 1] = lines[im.line - 1].replace(im.ref, im.new_ref, 1)
            changed[im.file] = lines
    for name, lines in changed.items():
        (root / name).write_text("\n".join(lines))
    return sorted(changed)


def images_markdown(images: list[ImageUpdate]) -> list[str]:
    """A table of images with a newer tag, and a short note about the ones that could not be checked."""
    outdated = [i for i in images if i.newer]
    lines = [f"### 🐳 Container images in the build files: {len(outdated)} with a newer tag", ""]
    if outdated:
        lines += ["| Image | Current | Newer tag | Where |", "|---|---|---|---|"]
        lines += [f"| `{i.repo}` | {i.tag} | **{i.newer}** | `{i.file}:{i.line}` |" for i in outdated]
    else:
        lines.append("Every pinned image is on its newest tag for the same major version.")
    other = [i for i in images if i.note]
    if other:
        lines += ["", "<details><summary>Not checked</summary>", ""]
        lines += [f"- `{i.ref}` (`{i.file}:{i.line}`): {i.note}" for i in other[:20]]
        lines += ["", "</details>"]
    lines.append("")
    lines.append("<sub>Tags only: this does not scan the image contents for vulnerabilities. A newer tag of the same "
                 "major version usually carries the latest patches.</sub>")
    return lines
