"""Guards the slice of litellm that mrsentry depends on.

litellm breaks internals in minor releases, so pyproject.toml caps the version. Run this file on a new litellm
before raising the cap (`uv pip install "litellm[mcp]==X.Y.Z" && pytest tests/test_litellm_surface.py`).
Offline: litellm's `mock_response` runs the real completion path without a provider or key.
"""

import importlib.metadata
import os
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")  # no network fetch of the price map

TOOLS = [{"type": "function", "function": {"name": "submit", "description": "d",
                                           "parameters": {"type": "object", "properties": {}}}}]


@pytest.fixture(scope="module")
def litellm():
    from mrsentry.llm.client import _litellm

    return _litellm()  # also applies the drop_params / suppress_debug_info flags the client sets


def test_installed_version_is_inside_declared_range():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    deps = tomllib.loads(pyproject.read_text())["project"]["dependencies"]
    req = next(Requirement(d) for d in deps if Requirement(d).name == "litellm")
    installed = importlib.metadata.version("litellm")
    assert req.specifier.contains(installed, prereleases=True), (
        f"litellm {installed} is outside the range pyproject.toml declares ({req.specifier}). "
        f"Run this file on that version, then widen the range.")


def test_declared_range_is_bounded_above():
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    deps = tomllib.loads(pyproject.read_text())["project"]["dependencies"]
    req = next(Requirement(d) for d in deps if Requirement(d).name == "litellm")
    assert any(s.operator in ("<", "<=", "~=", "==") for s in req.specifier), "litellm needs an upper bound"
    assert "mcp" in req.extras, "recent litellm imports `mcp` on the completion path"


def test_completion_with_tools_and_usage(litellm):
    r = litellm.completion(model="openai/gpt-4o", messages=[{"role": "user", "content": "hi"}], tools=TOOLS,
                           tool_choice="auto", temperature=0.1, max_tokens=50, mock_response="hello")
    assert r.choices[0].message.content == "hello"
    # the client reads these two fields, by attribute or by key
    assert int(r.usage.prompt_tokens) >= 0 and int(r.usage.completion_tokens) >= 0


def test_completion_cost_accepts_the_response(litellm):
    r = litellm.completion(model="openai/gpt-4o", messages=[{"role": "user", "content": "hi"}],
                           mock_response="hello")
    cost = litellm.completion_cost(completion_response=r)
    assert cost is None or float(cost) >= 0


def test_unsupported_params_are_dropped_not_raised(litellm):
    # drop_params=True is how the client tolerates models that reject temperature (o-series and similar)
    r = litellm.completion(model="openai/o3-mini", messages=[{"role": "user", "content": "hi"}], temperature=0.1,
                           mock_response="ok")
    assert r.choices[0].message.content == "ok"
