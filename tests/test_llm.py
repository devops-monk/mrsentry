import pytest
from pydantic import BaseModel

from mrsentry.config import LLMConfig, LLMProfile
from mrsentry.errors import LLMError
from mrsentry.llm import LLM, BudgetExceeded
from mrsentry.llm.client import _clean_schema, profile_kwargs

from .conftest import ScriptedLLM, response, tool_call


class Out(BaseModel):
    answer: int


class FakeTools:
    def __init__(self):
        self.called = []

    def schemas(self):
        return [{"type": "function", "function": {"name": "grep", "parameters": {"type": "object"}}}]

    def call(self, name, args):
        self.called.append((name, args))
        return "src/x.py:1:match"


def cfg(**kw):
    return LLMConfig(profiles={"default": LLMProfile(model="openai/x"), "backup": LLMProfile(model="openai/y")},
                     max_retries=0, **kw)


def test_structured_direct():
    fake = ScriptedLLM([response(calls=[tool_call("submit", {"answer": 42})])])
    llm = LLM(cfg(), completion_fn=fake)
    assert llm.structured("review", [{"role": "user", "content": "q"}], Out).answer == 42
    assert fake.calls[0]["tool_choice"]["function"]["name"] == "submit"
    assert llm.usage.input_tokens == 100


def test_agent_loop_uses_tools_then_submits():
    fake = ScriptedLLM([response(calls=[tool_call("grep", {"pattern": "x"})]),
                        response(calls=[tool_call("submit", {"answer": 1}, id="c2")])])
    tools = FakeTools()
    out = LLM(cfg(), completion_fn=fake).structured("review", [{"role": "user", "content": "q"}], Out,
                                                    tools=tools, max_steps=3)
    assert out.answer == 1 and tools.called == [("grep", {"pattern": "x"})]
    # tool result was fed back
    assert any(m.get("role") == "tool" for m in fake.calls[1]["messages"])


def test_validation_repair():
    fake = ScriptedLLM([response(calls=[tool_call("submit", {"answer": "nope"})]),
                        response(calls=[tool_call("submit", {"answer": 3}, id="c2")])])
    assert LLM(cfg(), completion_fn=fake).structured("review", [], Out, tools=FakeTools(),
                                                     max_steps=3).answer == 3


def test_text_json_fallback():
    fake = ScriptedLLM([response(content='Sure ```json\n{"answer": 5}\n```')])
    assert LLM(cfg(), completion_fn=fake).structured("review", [], Out).answer == 5


def test_fallback_profile():
    def boom(kw):
        raise RuntimeError("bad request")

    fake = ScriptedLLM([boom, response(calls=[tool_call("submit", {"answer": 9})])])
    llm = LLM(cfg(fallbacks=["backup"]), completion_fn=fake)
    assert llm.structured("review", [], Out).answer == 9
    assert [c["model"] for c in fake.calls] == ["openai/x", "openai/y"]


def test_all_fail():
    def boom(kw):
        raise RuntimeError("bad request")

    with pytest.raises(LLMError):
        LLM(cfg(), completion_fn=ScriptedLLM([boom])).text("review", [])


def test_budget():
    llm = LLM(cfg(input_token_budget=50), completion_fn=ScriptedLLM([response(content="a")]))
    llm.text("review", [])
    with pytest.raises(BudgetExceeded):
        llm.text("review", [])


def test_api_key_env(monkeypatch):
    p = LLMProfile(model="azure/dep", api_key_env="AZ_KEY", api_base="https://a", api_version="2024")
    with pytest.raises(LLMError):
        profile_kwargs(p)
    monkeypatch.setenv("AZ_KEY", "k")
    kw = profile_kwargs(p)
    assert kw["api_key"] == "k" and kw["api_version"] == "2024" and kw["api_base"] == "https://a"


def test_clean_schema_inlines_refs():
    class Inner(BaseModel):
        x: int

    class Outer(BaseModel):
        inner: Inner

    s = _clean_schema(Outer.model_json_schema())
    assert "$defs" not in s and s["properties"]["inner"]["properties"]["x"]["type"] == "integer"


def test_litellm_missing_mcp_module_is_bypassed():
    seen = []

    def fn(**kw):
        seen.append(kw.get("_skip_mcp_handler"))
        if not kw.get("_skip_mcp_handler"):
            raise ModuleNotFoundError("No module named 'mcp'", name="mcp")
        return response(calls=[tool_call("submit", {"answer": 1})])

    assert LLM(cfg(), completion_fn=fn).structured("review", [], Out).answer == 1
    assert seen == [None, True]


def test_tool_audit_written_per_session(tmp_path):
    import json

    from mrsentry.tools import Sandbox, build_tools

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    tools = build_tools(Sandbox(repo, shell_allowlist=["python3"]), {"read", "shell"})
    fake = ScriptedLLM([
        response(calls=[tool_call("read_file", {"path": "a.py"}),
                        tool_call("read_file", {"path": "../outside"}, id="c2"),
                        tool_call("run_shell", {"command": "python3 -c 'raise SystemExit(3)'"}, id="c3"),
                        tool_call("grep", {"pattern": "AKIAABCDEFGHIJKLMNOP"}, id="c4")]),
        response(calls=[tool_call("submit", {"answer": 1}, id="c5")])])
    audit = tmp_path / "out" / "tool-audit"
    llm = LLM(cfg(), completion_fn=fake, audit_dir=audit)
    assert llm.structured("fix_repair", [], Out, tools=tools, max_steps=3).answer == 1

    doc = json.loads((audit / "0001-fix_repair.json").read_text())
    assert doc["outcome"] == "submitted" and doc["tool_calls"] == 4
    read, escape, shell, grep = doc["calls"]
    assert read["tool"] == "read_file" and read["ok"] and read["toolset"] == "read" and "ms" in read
    assert not escape["ok"] and escape["error"]
    assert shell["exit"] == 3 and shell["toolset"] == "shell"
    assert "AKIAABCDEFGHIJKLMNOP" not in json.dumps(grep)      # secrets are redacted in the audit

    # a second session only records its own calls, and a failed session is still written
    llm._completion = ScriptedLLM([response(calls=[tool_call("list_dir", {})]), response(content="no")])
    with pytest.raises(LLMError):
        llm.structured("fix_repair", [], Out, tools=tools, max_steps=2)
    doc2 = json.loads((audit / "0002-fix_repair.json").read_text())
    assert doc2["outcome"] == "error" and [c["tool"] for c in doc2["calls"]] == ["list_dir"]


def test_no_audit_without_dir(tmp_path):
    from mrsentry.tools import Sandbox, build_tools

    tools = build_tools(Sandbox(tmp_path), {"read"})
    fake = ScriptedLLM([response(calls=[tool_call("list_dir", {})]),
                        response(calls=[tool_call("submit", {"answer": 2}, id="c2")])])
    assert LLM(cfg(), completion_fn=fake).structured("review", [], Out, tools=tools, max_steps=3).answer == 2
    assert not list(tmp_path.rglob("tool-audit"))
