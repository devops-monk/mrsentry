"""Progress logging: a long review must not look like a hang."""

from __future__ import annotations

import logging
import re
import time

from pydantic import BaseModel

from mrsentry.config import LLMConfig, LLMProfile
from mrsentry.llm import LLM
from mrsentry.llm.client import call_label

from .conftest import response, tool_call
from .test_review_extras import change, engine, submit


class Out(BaseModel):
    answer: int


def llm(fn, **kw):
    return LLM(LLMConfig(profiles={"default": LLMProfile(model="openai/x")}, **kw), completion_fn=fn)


def ok(**kw):
    return response(calls=[tool_call("submit", {"answer": 1})], **kw)


def messages(caplog, needle=""):
    return [r.getMessage() for r in caplog.records if needle in r.getMessage()]


# ------------------------------------------------------------------------------------------------ per call
def test_call_logs_label_model_time_and_tokens(caplog):
    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")
    with call_label("review unit 2/3"):
        llm(lambda **kw: ok(prompt_tokens=45317, completion_tokens=2477)).structured("review", [], Out,
                                                                                   tool_name="submit")
    [line] = messages(caplog, "LLM [")
    assert line.startswith("LLM [review unit 2/3] openai/x: ")
    assert re.search(r": \d+\.\ds, 45,317 in / 2,477 out tokens$", line), line


def test_label_defaults_to_the_role_and_resets_after_the_block(caplog):
    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")
    model = llm(lambda **kw: ok())
    with call_label("critic pass"):
        model.structured("review", [], Out, tool_name="submit")
    model.structured("review", [], Out, tool_name="submit")
    labels = [re.match(r"LLM \[(.+?)\]", m).group(1) for m in messages(caplog, "LLM [")]
    assert labels == ["critic pass", "review"]


def test_labels_are_per_thread(caplog):
    from concurrent.futures import ThreadPoolExecutor

    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")
    model = llm(lambda **kw: ok())

    def run(n):
        with call_label(f"review unit {n}/2"):
            model.structured("review", [], Out, tool_name="submit")

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(run, [1, 2]))
    assert sorted(re.match(r"LLM \[(.+?)\]", m).group(1) for m in messages(caplog, "LLM [")) == [
        "review unit 1/2", "review unit 2/2"]


# ------------------------------------------------------------------------------------------------ heartbeat
def test_heartbeat_logs_while_a_call_is_slow_and_stops_after(caplog):
    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")

    def slow(**kw):
        time.sleep(0.35)
        return ok()

    with call_label("review unit 1/1"):
        llm(slow, progress_interval_s=0.1).structured("review", [], Out, tool_name="submit")
    waiting = messages(caplog, "still waiting")
    assert len(waiting) >= 2 and "review unit 1/1" in waiting[0] and "so far" in waiting[0]
    time.sleep(0.3)  # the heartbeat thread must be gone: no new lines after the call returned
    assert len(messages(caplog, "still waiting")) == len(waiting)


def test_heartbeat_can_be_turned_off(caplog):
    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")

    def slow(**kw):
        time.sleep(0.25)
        return ok()

    llm(slow, progress_interval_s=0).structured("review", [], Out, tool_name="submit")
    assert messages(caplog, "still waiting") == []


# ------------------------------------------------------------------------------------------------ retries
def test_retry_is_logged_instead_of_a_silent_wait(caplog, monkeypatch):
    caplog.set_level(logging.INFO, logger="mrsentry.llm.client")
    monkeypatch.setattr("mrsentry.llm.client.time.sleep", lambda s: None)
    calls = {"n": 0}

    def flaky(**kw):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("429 rate limit")
        return ok()

    assert llm(flaky, max_retries=2).structured("review", [], Out, tool_name="submit").answer == 1
    [line] = messages(caplog, "retry")
    assert "RuntimeError, retry 1/2 in 2s" in line


# ------------------------------------------------------------------------------------------------ engine
def test_engine_logs_units_and_phases(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    from .conftest import ScriptedLLM

    fd = change("src/App.java", ["class App {", "  void run() {}", "}"])
    res = engine(tmp_path, ScriptedLLM([submit()])).run([fd], title="t")
    assert res.verdict
    text = "\n".join(messages(caplog))
    assert "Reviewing 1 file(s) in 1 unit(s) with " in text
    assert "unit 1/1 started: src/App.java" in text
    assert re.search(r"unit 1/1 done in \d+s: 0 candidate finding\(s\)", text)
    assert "Checking 0 candidate finding(s) against the diff" in text
    assert re.search(r"Review finished in \d+s: \d+ finding\(s\)", text)
    # the model call inside the unit is tagged with the unit it belongs to
    assert "LLM [review unit 1/1]" in text


# ------------------------------------------------------------------------------------------------ prose fallback
def test_prose_answer_falls_back_to_plain_json_instead_of_failing():
    """A model that ignores the forced tool (GLM on the critic pass) is asked once more for plain JSON."""
    seen = []

    def prose_then_json(**kw):
        seen.append(kw)
        text = "Here is my analysis, no tool." if len(seen) == 1 else '{"answer": 7}'
        return response(content=text)

    assert llm(prose_then_json).structured("review", [], Out, tool_name="submit").answer == 7
    assert len(seen) == 2


def test_still_fails_when_even_the_json_retry_is_unusable():
    import pytest

    from mrsentry.llm.client import LLMError

    with pytest.raises(LLMError, match="did not call submit"):
        llm(lambda **kw: response(content="no json here")).structured("review", [], Out, tool_name="submit")
