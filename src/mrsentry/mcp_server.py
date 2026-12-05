"""`mrsentry mcp`: a stdio MCP server, so an IDE agent (Claude Code, Cursor, Copilot, ...) can ask for a review.

Tools (both local and read-only; nothing is posted anywhere):
  review_local  review the checkout's commits and uncommitted edits against its base branch
  list_rules    the active guideline rules, with owner, version and tags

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

    return server


def serve(settings: Settings) -> None:
    build_server(settings).run("stdio")
