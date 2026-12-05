"""`mrsentry mcp`: a stdio MCP server, so an IDE agent (Claude Code, Cursor, Copilot, ...) can ask for a review.

Tools (both local and read-only; nothing is posted anywhere):
  review_local  review the checkout's commits and uncommitted edits against its base branch
  list_rules    the active guideline rules, with owner, version and tags
  scan_deps     vulnerable dependencies of a checkout (OSV-Scanner on the lockfiles/manifests), with the fixed
                version, the direct dependency that pulls each one in, and the latest release. No model, no tokens
  latest_version  the newest release of a package on Maven Central, npm or PyPI (live, not from model memory)
  check_images  container images named in Dockerfiles/compose/CI/Gradle, and whether a newer tag exists

Works with both generations of the `mcp` package (2.x `MCPServer`, 1.x `FastMCP`). stdout carries the protocol, so
nothing here may print to it.
"""

from __future__ import annotations

from pathlib import Path

from .config import Settings


def _server_class():
    try:
        from mcp.server.mcpserver import MCPServer  # mcp 2.x

        return MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # mcp 1.x

        return FastMCP


def review_local(settings: Settings, repo_path: str = ".", base: str = "", staged: bool = False) -> str:
    from .flows import local_review_flow
    from .report import render_overview

    res, changes = local_review_flow(settings, repo_path=repo_path, base=base, staged=staged)
    if res.review is None:
        return "\n".join(res.messages) or "Nothing to review."
    return render_overview(review=res.review, publish=None, head_sha=changes.head_sha, usage=res.usage)


def list_rules(settings: Settings, repo_path: str = ".") -> str:
    from .guidelines import load_guidelines

    rules = load_guidelines(settings.review.guidelines, Path(repo_path).resolve())
    return "\n".join(f"{g.id} [{g.severity}] {g.title}" + (f" (owner: {g.owner})" if g.owner else "")
                     + (f" v{g.version}" if g.version else "") for g in rules) or "No rules loaded."


def scan_deps(settings: Settings, repo_path: str = ".") -> str:
    from .flows import scan_and_map

    scan = scan_and_map(settings, Path(repo_path).resolve(), use_source_scan=True)
    return scan.to_markdown()


def latest_version(settings: Settings, ecosystem: str, package: str) -> str:
    from .fix.registry import Registry

    reg = Registry(settings.fix.registry_mirrors, timeout=10.0)
    try:
        v = reg.latest(ecosystem.lower(), package)
    finally:
        reg.close()
    return v or f"No release found for {package} ({ecosystem}). Ecosystems: maven (group:artifact), npm, pypi."


def check_images_tool(settings: Settings, repo_path: str = ".") -> str:
    from .deps.images import check_images, find_images, images_markdown

    found = check_images(find_images(Path(repo_path).resolve()), allow_major=settings.fix.allow_major_upgrades)
    return "\n".join(images_markdown(found)) if found else "No container images found in the build files."


def build_server(settings: Settings):
    server = _server_class()("mrsentry")

    @server.tool()
    def review(repo_path: str = ".", base: str = "", staged: bool = False) -> str:
        """Review the local branch (commits, uncommitted edits, new files) against its base branch and return the
        findings as Markdown. `base` defaults to the repository's default branch; `staged` limits it to staged
        changes. Uses the model configured for mrsentry, so it costs tokens."""
        return review_local(settings, repo_path, base, staged)

    @server.tool()
    def rules(repo_path: str = ".") -> str:
        """List the active review rules (id, severity, title, owner, version) for a repository."""
        return list_rules(settings, repo_path)

    @server.tool()
    def dependency_vulnerabilities(repo_path: str = ".") -> str:
        """Scan a checkout's dependency files (lockfiles, build.gradle, pom.xml, package.json ...) with OSV-Scanner
        and return a table: package, installed version, direct or transitive (and which parent), the version that
        fixes it, the latest release, and CVE details. Reads only dependency files; costs no model tokens."""
        return scan_deps(settings, repo_path)

    @server.tool()
    def package_latest_version(ecosystem: str, package: str) -> str:
        """Newest release of a package from its public registry. ecosystem: maven | npm | pypi. For maven use
        group:artifact. Use this instead of guessing: model memory of versions is out of date."""
        return latest_version(settings, ecosystem, package)

    @server.tool()
    def container_images(repo_path: str = ".") -> str:
        """List container images named in Dockerfiles, compose files, CI files and Gradle/Maven Jib settings, and
        say which have a newer tag of the same flavour and major version."""
        return check_images_tool(settings, repo_path)

    return server


def serve(settings: Settings) -> None:
    build_server(settings).run("stdio")
