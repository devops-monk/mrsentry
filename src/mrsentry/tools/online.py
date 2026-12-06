"""Online tools the reviewing model can call, so it checks facts instead of trusting its memory.

  latest_version          newest stable release of a package (Maven Central, npm, PyPI)
  known_vulnerabilities   known CVEs for one package version (OSV database)
  jira_issue              read a Jira ticket (only when Jira is configured)

Only package names, versions and ticket keys leave the machine. Each call is logged as a step.
"""

from __future__ import annotations

import httpx

from ..config import Settings
from ..steps import step
from . import Tool, ToolError

OSV_ECOSYSTEM = {"maven": "Maven", "npm": "npm", "pypi": "PyPI", "go": "Go", "cargo": "crates.io",
                 "nuget": "NuGet", "rubygems": "RubyGems", "composer": "Packagist"}
ECOSYSTEMS = {"type": "string", "enum": ["maven", "npm", "pypi"], "description": "maven | npm | pypi"}


def _latest(s: Settings):
    def latest_version(ecosystem: str, package: str) -> str:
        from ..fix.registry import Registry

        reg = Registry(s.fix.registry_mirrors, timeout=10.0)
        try:
            v = reg.latest(ecosystem.lower(), package)
        finally:
            reg.close()
        return f"{package} ({ecosystem}): newest stable release is {v}" if v else \
            f"{package} ({ecosystem}): not found on the public registry"

    return latest_version


def known_vulnerabilities(ecosystem: str, package: str, version: str) -> str:
    eco = OSV_ECOSYSTEM.get(ecosystem.lower())
    if not eco:
        raise ToolError(f"unsupported ecosystem {ecosystem!r}; use one of: {', '.join(OSV_ECOSYSTEM)}")
    step("tools", "OSV query: %s %s %s", ecosystem, package, version)
    try:
        r = httpx.post("https://api.osv.dev/v1/query", timeout=15.0, headers={"User-Agent": "mrsentry"},
                       json={"package": {"name": package, "ecosystem": eco}, "version": version})
        r.raise_for_status()
    except httpx.HTTPError as e:
        raise ToolError(f"OSV lookup failed: {type(e).__name__}") from e
    vulns = r.json().get("vulns") or []
    if not vulns:
        return f"{package} {version}: no known vulnerabilities in OSV"
    lines = []
    for v in vulns[:12]:
        fixed = sorted({e["fixed"] for a in v.get("affected", []) for rg in a.get("ranges", [])
                        for e in rg.get("events", []) if e.get("fixed")})
        ids = ", ".join([v["id"], *[a for a in v.get("aliases", []) if a.startswith("CVE-")][:2]])
        tail = f" (fixed in {', '.join(fixed[:4])})" if fixed else ""
        lines.append(f"- {ids}: {(v.get('summary') or '')[:140]}{tail}")
    more = f"\n(+{len(vulns) - 12} more)" if len(vulns) > 12 else ""
    return f"{package} {version}: {len(vulns)} known vulnerabilit(ies)\n" + "\n".join(lines) + more


def online_tools(s: Settings, jira=None) -> list[Tool]:
    want = set(s.mcp.internal)
    out: list[Tool] = []
    if "versions" in want:
        out.append(Tool("latest_version",
                        "Newest stable release of a package on its public registry. Use it instead of guessing which "
                        "version is current.",
                        {"type": "object", "properties": {"ecosystem": ECOSYSTEMS, "package": {
                            "type": "string", "description": "maven: group:artifact; npm: name; pypi: name"}},
                         "required": ["ecosystem", "package"]}, _latest(s), "online"))
    if "vulnerabilities" in want:
        out.append(Tool("known_vulnerabilities",
                        "Known vulnerabilities (CVE/GHSA) for one version of a package, from the OSV database, with "
                        "the versions that fix them. Use it when a change adds or upgrades a dependency.",
                        {"type": "object", "properties": {"ecosystem": ECOSYSTEMS, "package": {"type": "string"},
                                                          "version": {"type": "string"}},
                         "required": ["ecosystem", "package", "version"]}, known_vulnerabilities, "online"))
    if "tickets" in want and jira is not None:
        fields = s.issues.jira_fields

        def jira_issue(key: str) -> str:
            from ..issues import JIRA_KEY, _text

            if not JIRA_KEY.fullmatch(key.strip()):
                raise ToolError("not a Jira key like PROJ-123")
            step("tools", "reading Jira ticket %s", key)
            data = jira.issue(key.strip(), fields)
            if not data:
                return f"{key}: not found, or the token cannot see it"
            f = data.get("fields") or {}
            return f"[{key}] {f.get('summary', '')}\n{_text(f.get('description'))}"[:6000]

        out.append(Tool("jira_issue", "Read a Jira ticket (summary and description) by key, for example PROJ-123.",
                        {"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]},
                        jira_issue, "online"))
    return out
