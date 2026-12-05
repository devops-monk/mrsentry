"""The MCP server, exercised over a real stdio connection with the `mcp` client."""

from __future__ import annotations

import asyncio
import subprocess
import sys

import pytest

pytest.importorskip("mcp")

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402

from mrsentry.config import Settings  # noqa: E402
from mrsentry.mcp_server import list_rules  # noqa: E402

LAUNCH = ["-c", "from mrsentry.cli import app; app()", "mcp"]


def text_of(result) -> str:
    return "".join(getattr(c, "text", "") for c in result.content)


async def session_calls(repo, calls):
    params = StdioServerParameters(command=sys.executable, args=LAUNCH, cwd=str(repo))
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        names = sorted(t.name for t in (await session.list_tools()).tools)
        outs = [text_of(await session.call_tool(name, args)) for name, args in calls]
        return names, outs


def test_list_rules_includes_metadata(tmp_path):
    (tmp_path / ".mrsentry").mkdir()
    (tmp_path / ".mrsentry" / "guidelines.yml").write_text("- id: Z-1\n  title: Zed\n  owner: sec\n  version: 2\n")
    out = list_rules(Settings.model_validate({}), str(tmp_path))
    assert "Z-1 [medium] Zed (owner: sec) v2" in out and "JAVA-001" in out


def test_server_speaks_mcp_over_stdio(tmp_path):
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True)
    names, outs = asyncio.run(session_calls(tmp_path, [("rules", {"repo_path": str(tmp_path)})]))
    assert names == ["container_images", "dependency_vulnerabilities", "package_latest_version", "review",
                     "rules"]
    assert "JAVA-001" in outs[0]


def test_review_reports_nothing_to_review_on_a_clean_checkout(tmp_path):
    for args in (["init", "-q", "-b", "main"], ["-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                                                "--allow-empty", "-m", "init"]):
        subprocess.run(["git", *args], cwd=tmp_path, check=True)
    _, outs = asyncio.run(session_calls(tmp_path, [("review", {"repo_path": str(tmp_path)})]))
    assert "nothing to review" in outs[0].lower()
