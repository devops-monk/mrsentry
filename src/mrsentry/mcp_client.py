"""Use external MCP servers as tools for the reviewing model.

Each server in `mcp.servers` is started on stdio for the length of the run. Only the tools listed in its `tools`
allowlist are shown to the model (as <server>__<tool>); everything else the server offers stays hidden. A server is a
program, so it can only come from org or pipeline config, never from the repository being reviewed. It gets a scrubbed
environment plus the variables named in `env` (GitLab and AWS credentials can never be passed).
"""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import logging
import os
import threading
from typing import Any

from .config import McpServerConfig
from .steps import short, step
from .tools import HARD_DENY, Tool, ToolError, scrubbed_env

log = logging.getLogger(__name__)
MAX_CHARS = 20_000


def server_env(sv: McpServerConfig) -> dict[str, str]:
    env = scrubbed_env()
    for name in sv.env:
        if HARD_DENY.match(name):
            log.warning("mcp server %s: %s is a protected credential and is not passed", sv.name, name)
        elif name in os.environ:
            env[name] = os.environ[name]
    return env


def _text(result: Any) -> str:
    parts = [getattr(c, "text", None) or "" for c in (getattr(result, "content", None) or [])]
    out = "\n".join(p for p in parts if p)
    return out[:MAX_CHARS] + ("\n[truncated]" if len(out) > MAX_CHARS else "")


class McpBridge:
    def __init__(self, servers: list[McpServerConfig]):
        self.servers = servers
        self.errors: list[str] = []
        self._tools: list[Tool] = []
        self._sessions: dict[str, Any] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stop: asyncio.Event | None = None

    # -- lifecycle ------------------------------------------------------------------------------------
    def start(self) -> list[Tool]:
        if not self.servers:
            return []
        self._thread = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True, name="mcp-bridge")
        self._thread.start()
        self._ready.wait(timeout=60 + 30 * len(self.servers))
        return self._tools

    def close(self) -> None:
        if self._loop and self._stop:
            self._loop.call_soon_threadsafe(self._stop.set)
        if self._thread:
            self._thread.join(timeout=10)

    async def _main(self) -> None:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        self._loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        try:
            async with contextlib.AsyncExitStack() as stack:
                for sv in self.servers:
                    try:
                        step("mcp", "starting MCP server %s: %s %s", sv.name, sv.command, " ".join(sv.args))
                        params = StdioServerParameters(command=sv.command, args=sv.args, env=server_env(sv))
                        r, w = await stack.enter_async_context(stdio_client(params))
                        sess = await stack.enter_async_context(ClientSession(r, w))
                        await asyncio.wait_for(sess.initialize(), timeout=sv.timeout_s * 2)
                        listed = (await sess.list_tools()).tools
                    except Exception as e:  # one broken server must not stop the review
                        self.errors.append(f"MCP server {sv.name} could not start: {short(e, 160)}")
                        step("mcp", "server %s could not start: %s", sv.name, short(e, 160))
                        continue
                    self._sessions[sv.name] = sess
                    shown = [t for t in listed if any(fnmatch.fnmatchcase(t.name, p) for p in sv.tools)]
                    step("mcp", "server %s offers %d tool(s); exposing %d from the allowlist: %s", sv.name,
                         len(listed), len(shown), ", ".join(t.name for t in shown) or "none (add names to `tools`)")
                    for t in shown:
                        self._tools.append(self._wrap(sv, t))
                self._ready.set()
                await self._stop.wait()
        finally:
            self._ready.set()

    # -- tools ----------------------------------------------------------------------------------------
    def _wrap(self, sv: McpServerConfig, t: Any) -> Tool:
        name = f"{sv.name}__{t.name}"

        def call(**args: Any) -> str:
            assert self._loop is not None
            step("mcp", "calling %s on server %s", t.name, sv.name)
            fut = asyncio.run_coroutine_threadsafe(self._sessions[sv.name].call_tool(t.name, args), self._loop)
            try:
                res = fut.result(timeout=sv.timeout_s)
            except Exception as e:
                fut.cancel()
                raise ToolError(f"{sv.name}.{t.name} failed: {short(e, 160)}") from e
            if getattr(res, "is_error", False) or getattr(res, "isError", False):
                raise ToolError(_text(res) or "tool returned an error")
            return _text(res)

        desc = f"[external MCP server {sv.name}] {t.description or t.name}"
        return Tool(name, desc[:900], (getattr(t, "input_schema", None) or getattr(t, "inputSchema", None)
                           or {"type": "object", "properties": {}}), call, "mcp")
