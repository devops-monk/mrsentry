"""Import vulnerability reports produced outside ECR so the fixer can act on them.

Supported inputs (auto-detected from the JSON shape):
  * OSV-Scanner JSON      `osv-scanner --format json ...`   (lockfiles, SBOMs, source trees)
  * Trivy JSON            `trivy image|fs --format json`
  * Grype JSON            `grype ... -o json`
  * mrsentry's own report (handled by the caller)

SARIF is deliberately not accepted: it carries rule text, not package/version/fixed-version fields, so a fix cannot
be derived from it reliably. Re-run the scanner with its JSON output instead.
"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..config import Severity
from ..errors import ConfigError
from . import ScanProfile, ScanResult, Vulnerability, parse_grype, parse_trivy

OSV_ECOSYSTEM = {"maven": "maven", "npm": "npm", "pypi": "pypi", "go": "go", "nuget": "nuget", "rubygems": "gem",
                 "crates.io": "cargo", "packagist": "composer"}
OS_ECOSYSTEMS = ("debian", "alpine", "ubuntu", "red hat", "rocky", "almalinux", "suse", "opensuse", "wolfi",
                 "chainguard", "mageia", "photon", "echo", "bellsoft")
PACKAGE_MANAGER_BY_FILE = {
    "gradle.lockfile": "GRADLE", "verification-metadata.xml": "GRADLE", "pom.xml": "POM", "buildscript-gradle.lockfile":
    "GRADLE", "package-lock.json": "NPM", "yarn.lock": "YARN", "pnpm-lock.yaml": "PNPM", "requirements.txt": "PIP",
    "poetry.lock": "POETRY", "pipfile.lock": "PIPENV", "uv.lock": "UV", "go.mod": "GOMOD", "cargo.lock": "CARGO",
    "composer.lock": "COMPOSER", "gemfile.lock": "BUNDLER",
}


def detect_format(data: Any) -> str:
    """Return mrsentry | osv | trivy | grype, or raise ConfigError with a pointer to what is supported."""
    if isinstance(data, dict):
        if "scan" in data or ("vulnerabilities" in data and "image" in data):
            return "mrsentry"
        results = data.get("results")
        if isinstance(results, list) and all(isinstance(r, dict) and "packages" in r for r in results):
            return "osv"
        if "Results" in data or data.get("SchemaVersion") is not None:
            return "trivy"
        if "matches" in data:
            return "grype"
        if "runs" in data and ("$schema" in data or "version" in data):
            raise ConfigError("SARIF reports are not supported (no package or fixed-version data). Re-run the scanner "
                              "with JSON output, e.g. `osv-scanner scan --format json -L gradle.lockfile`.")
    raise ConfigError("unrecognised scan report: expected OSV-Scanner, Trivy, Grype or mrsentry JSON")


def _ecosystem(raw: str) -> str:
    low = (raw or "").lower()
    if low.split(":", 1)[0].strip() in OS_ECOSYSTEMS or ":" in low:
        return "os"
    return OSV_ECOSYSTEM.get(low, low or "os")


def _severity_from_score(score: float) -> Severity:
    return (Severity.critical if score >= 9 else Severity.high if score >= 7 else
            Severity.medium if score >= 4 else Severity.low if score > 0 else Severity.info)


def _fixed_versions(vuln: dict, name: str, ecosystem: str) -> list[str]:
    out: list[str] = []
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package") or {}
        if pkg.get("name", "").lower() != name.lower() or (pkg.get("ecosystem") or "").lower() != ecosystem.lower():
            continue
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            out += [e["fixed"] for e in rng.get("events", []) or [] if e.get("fixed")]
    return list(dict.fromkeys(out))


def _relative(path: str, root: Path | None) -> str:
    if not path or not os.path.isabs(path):
        return path
    base = (root or Path.cwd()).resolve()
    try:
        return str(Path(path).resolve().relative_to(base))
    except ValueError:
        return path


def parse_osv(data: dict, root: Path | None = None) -> list[Vulnerability]:
    """OSV-Scanner JSON -> Vulnerability list. One finding per advisory group per package (GHSA/CVE/PYSEC duplicates
    of the same issue collapse). Severity: group max score, else the advisory's own label, else medium."""
    out: list[Vulnerability] = []
    for res in data.get("results", []) or []:
        src_path = _relative((res.get("source") or {}).get("path", ""), root)
        pm = PACKAGE_MANAGER_BY_FILE.get(os.path.basename(src_path).lower(), "")
        for pk in res.get("packages", []) or []:
            pkg = pk.get("package") or {}
            name, version, eco_raw = pkg.get("name", ""), pkg.get("version", ""), pkg.get("ecosystem", "")
            eco = _ecosystem(eco_raw)
            vulns = {v.get("id", ""): v for v in pk.get("vulnerabilities", []) or []}
            score_of: dict[str, float] = {}
            group_of: dict[str, int] = {}
            for gi, g in enumerate(pk.get("groups", []) or []):
                try:
                    score = float(g.get("max_severity") or 0)
                except ValueError:
                    score = 0.0
                for i in [*g.get("ids", []), *g.get("aliases", [])]:
                    score_of.setdefault(i, score)
                    group_of.setdefault(i, gi)
            seen_groups: set[int] = set()
            for vid, v in vulns.items():
                grp = group_of.get(vid)
                if grp is not None:
                    if grp in seen_groups:
                        continue
                    seen_groups.add(grp)
                ids = [vid, *v.get("aliases", [])]
                cve = next((i for i in ids if i.startswith("CVE-")), "")
                main = cve or vid
                score = max([score_of.get(i, 0.0) for i in ids] or [0.0])
                label = ((v.get("database_specific") or {}).get("severity") or "").strip()
                if score:
                    sev, cvss = _severity_from_score(score), score
                elif label:
                    try:
                        sev = Severity.parse(label)
                    except ValueError:
                        sev = Severity.medium
                    cvss = None
                else:
                    sev, cvss = Severity.medium, None
                refs = v.get("references", []) or []
                url = next((r.get("url", "") for r in refs if r.get("type") == "ADVISORY"),
                           f"https://osv.dev/{vid}")
                out.append(Vulnerability(
                    id=main, severity=sev, package=name, version=version,
                    fixed_version=", ".join(_fixed_versions(v, name, eco_raw)), ecosystem=eco,
                    package_manager=pm or eco.upper(), file_path=src_path,
                    title=(v.get("summary") or (v.get("details") or "").split("\n", 1)[0])[:200], url=url,
                    cvss=cvss, source="osv", related=[i for i in ids if i != main]))
    return out


def load_external_report(path: str | Path, *, name: str = "", root: Path | None = None) -> ScanResult:
    """Read an OSV-Scanner / Trivy / Grype JSON file into a ScanResult (unfiltered; caller applies filter_findings)."""
    import json

    p = Path(path)
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError) as e:
        raise ConfigError(f"cannot read scan report {p}: {e}") from e
    kind = detect_format(data)
    if kind == "osv":
        vulns = parse_osv(data, root)
    elif kind == "trivy":
        vulns = parse_trivy(data)
    elif kind == "grype":
        vulns = parse_grype(data)
    else:
        raise ConfigError(f"{p} is already an mrsentry report")  # callers route these elsewhere
    try:
        done = datetime.fromtimestamp(p.stat().st_mtime, UTC)
    except OSError:
        done = None
    return result_from(kind, vulns, label=p.name, name=name, done=done)


def result_from(kind: str, vulns: list[Vulnerability], *, label: str, name: str = "",
                done: datetime | None = None) -> ScanResult:
    repo = re.sub(r"[^A-Za-z0-9._/-]+", "-", name).strip("-") or "source"
    return ScanResult(image_uri=f"{kind} report: {label}", repository=repo, tag="", digest="",
                      profile=ScanProfile(), source=kind, scan_completed_at=done or datetime.now(UTC),
                      status="imported", kind="source", vulnerabilities=vulns)
