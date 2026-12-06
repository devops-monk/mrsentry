import sys
from pathlib import Path

import httpx
import pytest

from mrsentry.config import McpServerConfig, Settings
from mrsentry.mcp_client import McpBridge, server_env
from mrsentry.tools import ToolError
from mrsentry.tools.online import known_vulnerabilities, online_tools

SERVER = str(Path(__file__).parent / "data" / "fake_mcp_server.py")


def test_only_allowlisted_tools_are_exposed_and_callable():
    sv = McpServerConfig(name="owners", command=sys.executable, args=[SERVER], tools=["get_*"])
    bridge = McpBridge([sv])
    try:
        tools = bridge.start()
        assert [t.name for t in tools] == ["owners__get_owner"]
        assert "team-payments" in tools[0].func(service="billing")
    finally:
        bridge.close()
    assert not bridge.errors


def test_empty_allowlist_exposes_nothing():
    bridge = McpBridge([McpServerConfig(name="owners", command=sys.executable, args=[SERVER])])
    try:
        assert bridge.start() == []
    finally:
        bridge.close()


def test_broken_server_is_reported_not_raised():
    bridge = McpBridge([McpServerConfig(name="bad", command="/nonexistent/program", tools=["*"])])
    try:
        assert bridge.start() == []
    finally:
        bridge.close()
    assert bridge.errors and "bad" in bridge.errors[0]


def test_credentials_are_never_passed_to_a_server(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "glpat-secret")
    monkeypatch.setenv("MY_API_KEY", "ok-to-pass")
    env = server_env(McpServerConfig(name="x", command="x", env=["GITLAB_TOKEN", "MY_API_KEY"]))
    assert "GITLAB_TOKEN" not in env and env["MY_API_KEY"] == "ok-to-pass"


def test_repo_config_cannot_add_servers():
    from mrsentry.config import REPO_TRUSTED_KEYS

    assert "mcp" not in REPO_TRUSTED_KEYS


def test_online_tools_follow_the_config():
    s = Settings()
    assert {t.name for t in online_tools(s)} == {"latest_version", "known_vulnerabilities"}  # no Jira -> no ticket tool
    s.mcp.internal = []
    assert online_tools(s) == []


def test_known_vulnerabilities_formats_osv(monkeypatch):
    body = {"vulns": [{"id": "GHSA-x", "aliases": ["CVE-2021-44228"], "summary": "Remote code injection",
                       "affected": [{"ranges": [{"events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}]}]}
    reply = httpx.Response(200, json=body, request=httpx.Request("POST", "u"))
    monkeypatch.setattr(httpx, "post", lambda *a, **k: reply)
    out = known_vulnerabilities("maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert "CVE-2021-44228" in out and "fixed in 2.15.0" in out
    with pytest.raises(ToolError):
        known_vulnerabilities("cobol", "x", "1")
