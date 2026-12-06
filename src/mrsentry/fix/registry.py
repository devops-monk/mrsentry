"""Registry metadata lookups used to prefer bumping a direct parent over pinning a transitive dependency."""

from __future__ import annotations

import logging
import re
from functools import lru_cache

import httpx

from ..deps.versions import Ver
from ..steps import step

log = logging.getLogger(__name__)

DEFAULTS = {"npm": "https://registry.npmjs.org", "pypi": "https://pypi.org", "maven": "https://repo1.maven.org/maven2"}


# ---- npm semver ranges (subset sufficient for dependency specs) ------------------------------------------------
def _cmp_ok(op: str, v: Ver, ref: Ver) -> bool:
    return {"": v == ref, "=": v == ref, ">": v > ref, ">=": v >= ref, "<": v < ref, "<=": v <= ref}[op]


def _expand(token: str) -> list[tuple[str, Ver]]:
    m = re.match(r"^(\^|~|>=|<=|>|<|=)?v?([0-9xX*]+)(?:\.([0-9xX*]+))?(?:\.([0-9xX*]+))?(-[\w.]+)?$", token)
    if not m:
        return []
    op, *parts, pre = m.groups()
    nums = []
    for p in parts:
        if p is None or p in ("x", "X", "*"):
            break
        nums.append(int(p))

    def ver(ns: list[int]) -> Ver:
        return Ver(".".join(str(n) for n in (ns + [0, 0, 0])[:3]) + (pre or ""))
    if op in (None, "=") and len(nums) < 3:  # x-range
        if not nums:
            return [(">=", Ver("0"))]
        upper = nums[:-1] + [nums[-1] + 1]
        return [(">=", ver(nums)), ("<", ver(upper))]
    if op == "^":
        m3 = (nums + [0, 0, 0])[:3]
        if m3[0] > 0 or len(nums) == 1:
            up = [m3[0] + 1, 0, 0]
        elif m3[1] > 0 or len(nums) == 2:
            up = [0, m3[1] + 1, 0]
        else:
            up = [0, 0, m3[2] + 1]
        return [(">=", ver(nums)), ("<", ver(up))]
    if op == "~":
        lo = ver(nums)
        if len(nums) >= 2:
            return [(">=", lo), ("<", ver([nums[0], nums[1] + 1]))]
        return [(">=", lo), ("<", ver([nums[0] + 1]))]
    return [(op or "=", ver(nums))]


def npm_satisfies(spec: str, version: str) -> bool:
    v = Ver(version)
    spec = (spec or "*").strip()
    if spec in ("*", "", "latest", "x"):
        return True
    for alt in spec.split("||"):
        alt = alt.strip()
        if " - " in alt:
            a, b = [x.strip() for x in alt.split(" - ", 1)]
            if Ver(a) <= v <= Ver(b):
                return True
            continue
        tokens = re.findall(r"(?:\^|~|>=|<=|>|<|=)?\s*v?[0-9xX*][\w.\-]*", alt)
        conds = [c for t in tokens for c in _expand(t.replace(" ", ""))]
        if conds and all(_cmp_ok(op, v, ref) for op, ref in conds):
            return True
    return False


def _clean(url: str) -> str:
    """A mirror URL may carry credentials (https://user:pass@host): never print them."""
    return re.sub(r"//[^/@]+@", "//", url)


class Registry:
    def __init__(self, mirrors: dict[str, str] | None = None, timeout: float = 20.0):
        self.base = {**DEFAULTS, **{k: v.rstrip("/") for k, v in (mirrors or {}).items()}}
        self.http = httpx.Client(timeout=timeout, follow_redirects=True, headers={"User-Agent": "mrsentry"})

    @lru_cache(maxsize=256)  # noqa: B019 - instance lives for one run
    def _get_json(self, url: str) -> dict | None:
        try:
            r = self.http.get(url, headers={"Accept": "application/json"})
            step("registry", "GET %s -> HTTP %d", _clean(url), r.status_code)
            return r.json() if r.status_code == 200 else None
        except (httpx.HTTPError, ValueError) as e:
            log.debug("registry lookup failed %s: %s", url, e)
            return None

    @lru_cache(maxsize=256)  # noqa: B019
    def _get_text(self, url: str) -> str | None:
        try:
            r = self.http.get(url)
            step("registry", "GET %s -> HTTP %d", _clean(url), r.status_code)
            return r.text if r.status_code == 200 else None
        except httpx.HTTPError:
            return None

    def latest(self, ecosystem: str, package: str) -> str | None:
        """The newest stable release of a package on its public registry, or None if it cannot be found."""
        v = self._latest(ecosystem, package)
        step("registry", "%s (%s): newest stable release is %s", package, ecosystem, v or "not found")
        return v

    def _latest(self, ecosystem: str, package: str) -> str | None:
        b = self.base.get(ecosystem)
        if not b:
            return None
        if ecosystem == "npm":
            d = self._get_json(f"{b}/{package.replace('/', '%2F')}/latest")
            return d.get("version") if d else None
        if ecosystem == "pypi":
            d = self._get_json(f"{b}/pypi/{package}/json")
            return (d or {}).get("info", {}).get("version") or None
        if ecosystem == "maven" and ":" in package:
            g, a = package.split(":", 1)
            xml = self._get_text(f"{b}/{g.replace('.', '/')}/{a}/maven-metadata.xml")
            if not xml:
                return None
            stable = [v for v in re.findall(r"<version>([^<]+)</version>", xml) if not Ver(v).pre]
            if stable:
                return max(stable, key=Ver)
            m = re.search(r"<release>([^<]+)</release>", xml) or re.search(r"<latest>([^<]+)</latest>", xml)
            return m.group(1) if m else None
        return None

    def parent_upgrade(self, ecosystem: str, parent: str, parent_version: str, child: str, child_target: str,
                       allow_major: bool, max_candidates: int = 25) -> str | None:
        """Smallest newer version of `parent` whose dependency on `child` admits `child_target`."""
        step("registry", "looking for the smallest newer %s (now %s) whose dependency on %s allows %s", parent,
             parent_version, child, child_target)
        found: str | None = None
        try:
            if ecosystem == "npm":
                found = self._npm_parent(parent, parent_version, child, child_target, allow_major, max_candidates)
            elif ecosystem == "pypi":
                found = self._pypi_parent(parent, parent_version, child, child_target, allow_major, max_candidates)
            elif ecosystem == "maven":
                found = self._maven_parent(parent, parent_version, child, child_target, allow_major, max_candidates)
        except Exception as e:
            log.debug("parent upgrade lookup failed: %s", e)
        step("registry", "%s: %s", parent, f"upgrade to {found} also fixes {child}" if found else
             f"no newer version fixes {child}, so {child} will be pinned instead")
        return found

    def _newer(self, versions: list[str], current: str, allow_major: bool, n: int) -> list[str]:
        cur = Ver(current)
        vs = sorted({v for v in versions if Ver(v) > cur and not Ver(v).pre}, key=Ver)
        if not allow_major:
            vs = [v for v in vs if Ver(v).major == cur.major]
        return vs[:n]

    def _npm_parent(self, parent, pv, child, target, allow_major, n):
        meta = self._get_json(f"{self.base['npm']}/{parent.replace('/', '%2F')}")
        if not meta:
            return None
        for v in self._newer(list(meta.get("versions", {})), pv, allow_major, n):
            deps = meta["versions"][v].get("dependencies") or {}
            if child in deps and npm_satisfies(deps[child], target):
                return v
            if child not in deps:
                return v  # newer parent dropped the vulnerable dependency entirely
        return None

    def _pypi_parent(self, parent, pv, child, target, allow_major, n):
        from packaging.requirements import Requirement
        from packaging.utils import canonicalize_name

        meta = self._get_json(f"{self.base['pypi']}/pypi/{parent}/json")
        if not meta:
            return None
        for v in self._newer(list(meta.get("releases", {})), pv, allow_major, n):
            vm = self._get_json(f"{self.base['pypi']}/pypi/{parent}/{v}/json") or {}
            reqs = (vm.get("info") or {}).get("requires_dist") or []
            found = False
            for r in reqs:
                try:
                    req = Requirement(r)
                except Exception:
                    continue
                if canonicalize_name(req.name) == canonicalize_name(child) and not req.marker:
                    found = True
                    if req.specifier.contains(target, prereleases=False):
                        return v
            if not found:
                return v
        return None

    def _maven_parent(self, parent, pv, child, target, allow_major, n):
        g, a = parent.split(":", 1)
        cg, ca = child.split(":", 1) if ":" in child else ("", child)
        base = f"{self.base['maven']}/{g.replace('.', '/')}/{a}"
        md = self._get_text(f"{base}/maven-metadata.xml")
        if not md:
            return None
        versions = re.findall(r"<version>([^<]+)</version>", md)
        for v in self._newer(versions, pv, allow_major, n):
            pom = self._get_text(f"{base}/{v}/{a}-{v}.pom") or ""
            for dep in re.findall(r"<dependency>(.*?)</dependency>", pom, re.S):
                if f"<artifactId>{ca}</artifactId>" in dep and (not cg or f"<groupId>{cg}</groupId>" in dep):
                    m = re.search(r"<version>([^<$]+)</version>", dep)
                    if m and Ver(m.group(1)) >= Ver(target):
                        return v
        return None

    def close(self) -> None:
        self.http.close()
