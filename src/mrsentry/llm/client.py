"""Provider-agnostic LLM access via LiteLLM.

Supports Bedrock (default AWS credential chain: OIDC/instance profile/IRSA/env), Azure OpenAI, Anthropic,
OpenAI, LiteLLM proxy and any OpenAI-compatible endpoint (vLLM, Ollama, LM Studio ...).

Structured output is obtained through a forced "submit" tool call (works across all of the above) and validated
with pydantic, with one repair round-trip if validation fails. A JSON-in-text fallback covers models that do
not support tool calling.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from ..config import LLMConfig, LLMProfile
from ..errors import LLMError
from ..steps import short
from ..steps import step as say

log = logging.getLogger(__name__)

_LABEL: contextvars.ContextVar[str] = contextvars.ContextVar("mrsentry_llm_label", default="")


@contextlib.contextmanager
def call_label(label: str) -> Iterator[None]:
    """Tag the model calls made inside this block (e.g. "review unit 2/3") so progress lines say what they are for.

    A ContextVar is per thread, so units running in the engine's thread pool each keep their own label."""
    token = _LABEL.set(label)
    try:
        yield
    finally:
        _LABEL.reset(token)


class _Heartbeat:
    """Logs "still waiting" every `every` seconds while one model call is in flight (0 = off)."""

    def __init__(self, what: str, every: float):
        self.what, self.every = what, every
        self._stop = threading.Event()
        self._t0 = time.monotonic()

    def __enter__(self) -> _Heartbeat:
        if self.every > 0:
            threading.Thread(target=self._run, daemon=True, name="mrsentry-heartbeat").start()
        return self

    def _run(self) -> None:
        while not self._stop.wait(self.every):
            log.info("%s: still waiting for the model (%.0fs so far)", self.what, time.monotonic() - self._t0)

    def __exit__(self, *exc: object) -> None:
        self._stop.set()
T = TypeVar("T", bound=BaseModel)

os.environ.setdefault("LITELLM_LOG", "ERROR")


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    by_model: dict[str, dict[str, float]] = field(default_factory=dict)

    def add(self, model: str, inp: int, out: int, cost: float) -> None:
        self.calls += 1
        self.input_tokens += inp
        self.output_tokens += out
        self.cost_usd += cost
        m = self.by_model.setdefault(model, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0})
        m["calls"] += 1
        m["input_tokens"] += inp
        m["output_tokens"] += out
        m["cost_usd"] += cost

    def as_dict(self) -> dict:
        return {"calls": self.calls, "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cost_usd": round(self.cost_usd, 4), "by_model": self.by_model}


class BudgetExceeded(LLMError):
    pass


def _litellm():
    import litellm  # imported lazily: heavy import, and unit tests inject a fake completion fn

    litellm.drop_params = True  # silently drop params a provider doesn't support (e.g. temperature on o-series)
    litellm.suppress_debug_info = True
    return litellm


def profile_kwargs(p: LLMProfile) -> dict[str, Any]:
    kw: dict[str, Any] = {"model": p.model, "temperature": p.temperature, "max_tokens": p.max_tokens,
                          "timeout": p.timeout_s}
    if p.api_base:
        kw["api_base"] = p.api_base
    if p.api_key_env:
        key = os.environ.get(p.api_key_env)
        if not key:
            raise LLMError(f"env var {p.api_key_env} (api_key_env for model {p.model}) is not set")
        kw["api_key"] = key
    if p.api_version:
        kw["api_version"] = p.api_version
    if p.aws_region:
        kw["aws_region_name"] = p.aws_region
    kw.update(p.extra)
    return kw


class LLM:
    def __init__(self, cfg: LLMConfig, transcript_dir: Path | None = None,
                 completion_fn: Callable[..., Any] | None = None, audit_dir: Path | None = None):
        self.cfg = cfg
        self.usage = Usage()
        self.transcript_dir = transcript_dir
        self.audit_dir = audit_dir
        self._audit_seq = 0
        self._completion = completion_fn
        self._lock = threading.Lock()
        self._seq = 0

    def _profile(self, name: str) -> LLMProfile:
        if name not in self.cfg.profiles:
            raise LLMError(f"LLM profile {name!r} is not defined (llm.profiles)")
        return self.cfg.profiles[name]

    def profile_for(self, role: str) -> str:
        return getattr(self.cfg.roles, role, role)

    def model_name(self, role: str) -> str:
        return self._profile(self.profile_for(role)).model

    def _check_budget(self) -> None:
        if self.usage.cost_usd >= self.cfg.max_cost_usd_per_run:
            raise BudgetExceeded(f"LLM cost budget reached (${self.usage.cost_usd:.2f} >= "
                                 f"${self.cfg.max_cost_usd_per_run:.2f})")
        if self.usage.input_tokens >= self.cfg.input_token_budget:
            raise BudgetExceeded(f"LLM input-token budget reached ({self.usage.input_tokens})")

    def complete(self, role: str, messages: list[dict], **kw: Any) -> Any:
        """Call the model for `role`, trying fallback profiles in order."""
        self._check_budget()
        chain = [self.profile_for(role), *[f for f in self.cfg.fallbacks if f != self.profile_for(role)]]
        last: Exception | None = None
        for name in chain:
            prof = self._profile(name)
            args = {**profile_kwargs(prof), "messages": messages, **kw}
            what = f"LLM [{_LABEL.get() or role}] {prof.model}"
            for attempt in range(self.cfg.max_retries + 1):
                try:
                    fn = self._completion or _litellm().completion
                    t0 = time.monotonic()
                    with _Heartbeat(what, self.cfg.progress_interval_s):
                        resp = _call(fn, args)
                    inp, out = self._account(prof.model, resp)
                    log.info("%s: %.1fs, %s in / %s out tokens", what, time.monotonic() - t0, f"{inp:,}", f"{out:,}")
                    self._transcript(role, prof.model, args, resp)
                    return resp
                except BudgetExceeded:
                    raise
                except Exception as e:  # provider errors are heterogeneous
                    last = e
                    msg = str(e).lower()
                    transient = any(s in msg for s in ("rate", "429", "timeout", "overloaded", "503", "502",
                                                       "500", "throttl", "connection"))
                    if "tool" in msg and "not support" in msg:
                        raise
                    if not transient or attempt >= self.cfg.max_retries:
                        log.warning("LLM %s failed (%s): %s", prof.model, type(e).__name__, str(e)[:300])
                        break
                    wait = min(2 ** attempt * 2, 30)
                    log.info("%s: %s, retry %d/%d in %ds", what, type(e).__name__, attempt + 1,
                             self.cfg.max_retries, wait)
                    time.sleep(wait)
        raise LLMError(f"all LLM profiles failed for role {role}: {last}")

    def _account(self, model: str, resp: Any) -> tuple[int, int]:
        usage = getattr(resp, "usage", None) or {}

        def get(k: str) -> int:
            return getattr(usage, k, None) or (usage.get(k) if isinstance(usage, dict) else 0) or 0

        inp, out = int(get("prompt_tokens")), int(get("completion_tokens"))
        cost = 0.0
        if self._completion is None:
            try:
                cost = float(_litellm().completion_cost(completion_response=resp) or 0.0)
            except Exception:
                cost = 0.0
        with self._lock:
            self.usage.add(model, inp, out, cost)
        return inp, out

    def _transcript(self, role: str, model: str, args: dict, resp: Any) -> None:
        if not self.transcript_dir:
            return
        with self._lock:
            self._seq += 1
            seq = self._seq
        self.transcript_dir.mkdir(parents=True, exist_ok=True)
        safe = {k: v for k, v in args.items() if k not in ("api_key",)}
        try:
            out = resp.model_dump() if hasattr(resp, "model_dump") else str(resp)
        except Exception:
            out = str(resp)
        (self.transcript_dir / f"{seq:04d}-{role}.json").write_text(
            json.dumps({"model": model, "request": safe, "response": out}, default=str, indent=1))

    def _audit(self, role: str, calls: list[dict], outcome: str) -> None:
        """One JSON file per agent session in audit_dir: the tools the model called, with what, and the outcome."""
        if not self.audit_dir or not calls:
            return
        from ..review.secrets import redact  # late import: review imports llm
        with self._lock:
            self._audit_seq += 1
            seq = self._audit_seq
        try:
            self.audit_dir.mkdir(parents=True, exist_ok=True)
            doc = {"role": role, "outcome": outcome, "tool_calls": len(calls), "calls": calls}
            (self.audit_dir / f"{seq:04d}-{role}.json").write_text(redact(json.dumps(doc, default=str, indent=1)))
        except OSError as e:   # the audit must never break the run
            log.warning("could not write tool audit: %s", e)

    # --- structured output -----------------------------------------------------------------------------------
    def structured(self, role: str, messages: list[dict], schema: type[T], *,
                   tool_name: str = "submit", tool_description: str = "Submit the final result.",
                   tools: Any = None, max_steps: int = 1) -> T:
        """Run an (optionally agentic) loop that must end with a call to `tool_name` matching `schema`.

        `tools` is a ToolRegistry-like object exposing `.schemas()` and `.call(name, args) -> str`, and
        optionally `.audit_log()`; the calls made in this session are then written to `audit_dir`.
        """
        audited = self.audit_dir is not None and hasattr(tools, "audit_log")
        start = len(tools.audit_log()) if audited else 0
        outcome = "error"
        try:
            result = self._structured(role, messages, schema, tool_name=tool_name,
                                      tool_description=tool_description, tools=tools, max_steps=max_steps)
            outcome = "submitted"
            return result
        finally:
            if audited:
                self._audit(role, tools.audit_log()[start:], outcome)

    def _structured(self, role: str, messages: list[dict], schema: type[T], *, tool_name: str,
                    tool_description: str, tools: Any, max_steps: int) -> T:
        submit = {"type": "function", "function": {"name": tool_name, "description": tool_description,
                                                   "parameters": _clean_schema(schema.model_json_schema())}}
        msgs = list(messages)
        tool_specs = ([*tools.schemas(), submit] if tools else [submit])
        repair_left = 1
        for step in range(max(1, max_steps)):
            final = step == max_steps - 1 or not tools
            choice: Any = {"type": "function", "function": {"name": tool_name}} if final else "auto"
            try:
                resp = self.complete(role, msgs, tools=tool_specs if not final else [submit], tool_choice=choice)
            except LLMError as e:
                if "tool" in str(e).lower():
                    return self._json_fallback(role, msgs, schema)
                raise
            msg = resp.choices[0].message
            calls = getattr(msg, "tool_calls", None) or []
            if not calls:
                text = getattr(msg, "content", "") or ""
                parsed = _try_parse(text, schema)
                if parsed is not None:
                    return parsed
                msgs.append({"role": "assistant", "content": text or "(no content)"})
                msgs.append({"role": "user", "content": f"Call the `{tool_name}` tool with your final answer."})
                continue
            msgs.append(_assistant_msg(msg, calls))
            for call in calls:
                name = call.function.name
                raw_args = call.function.arguments or "{}"
                if name == tool_name:
                    try:
                        return schema.model_validate(_loads(raw_args))
                    except (ValidationError, ValueError) as e:
                        if repair_left <= 0:
                            raise LLMError(f"model returned invalid {tool_name} payload: {e}") from e
                        repair_left -= 1
                        msgs.append({"role": "tool", "tool_call_id": call.id,
                                     "content": f"Validation error, fix and call {tool_name} again:\n{e}"[:4000]})
                        continue
                args = _loads(raw_args)
                try:
                    result = tools.call(name, args) if tools else f"unknown tool {name}"
                except Exception as e:  # tool errors are reported back to the model, not raised
                    result = f"ERROR: {e}"
                say("llm", "tool call by the model: %s(%s) -> %s", name,
                     ", ".join(f"{k}={short(v, 60)}" for k, v in (args or {}).items()),
                     f"error: {short(result, 80)}" if str(result).startswith("ERROR")
                     else f"{len(str(result)):,} chars")
                msgs.append({"role": "tool", "tool_call_id": call.id, "content": result})
        # The model never produced a usable tool call (some models answer in prose even when the tool is forced).
        # One last attempt that asks for plain JSON before giving up.
        log.warning("model did not call %s within %d step(s); asking for plain JSON instead", tool_name, max_steps)
        try:
            return self._json_fallback(role, msgs, schema)
        except LLMError as e:
            raise LLMError(f"model did not call {tool_name} within {max_steps} steps ({e})") from e

    def _json_fallback(self, role: str, msgs: list[dict], schema: type[T]) -> T:
        sys = ("Respond ONLY with a JSON object matching this JSON schema, no prose:\n"
               + json.dumps(_clean_schema(schema.model_json_schema())))
        resp = self.complete(role, [*msgs, {"role": "user", "content": sys}])
        text = resp.choices[0].message.content or ""
        parsed = _try_parse(text, schema)
        if parsed is None:
            raise LLMError("model output was not valid JSON for the expected schema")
        return parsed

    def text(self, role: str, messages: list[dict]) -> str:
        resp = self.complete(role, messages)
        return resp.choices[0].message.content or ""


def _call(fn: Any, args: dict) -> Any:
    try:
        return fn(**args)
    except ModuleNotFoundError as e:
        # Some LiteLLM releases import the optional `mcp` package for every call with tools; their own switch
        # skips that path. `args` keeps the flag, so retries of this call skip it too.
        if e.name != "mcp" or "_skip_mcp_handler" in args:
            raise
        args["_skip_mcp_handler"] = True
        return fn(**args)


def _assistant_msg(msg: Any, calls: list[Any]) -> dict:
    return {
        "role": "assistant",
        "content": getattr(msg, "content", None) or "",
        "tool_calls": [{"id": c.id, "type": "function",
                        "function": {"name": c.function.name, "arguments": c.function.arguments or "{}"}}
                       for c in calls],
    }


def _loads(s: str | dict) -> dict:
    if isinstance(s, dict):
        return s
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        # Some models wrap arguments in fences or add trailing commas.
        s2 = re.sub(r"^```(?:json)?|```$", "", s.strip()).strip()
        s2 = re.sub(r",\s*([}\]])", r"\1", s2)
        return json.loads(s2)


def _try_parse(text: str, schema: type[T]) -> T | None:
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S) or re.search(r"(\{.*\})", text, re.S)
    if not m:
        return None
    try:
        return schema.model_validate(_loads(m.group(1)))
    except (ValidationError, ValueError):
        return None


def _clean_schema(schema: dict) -> dict:
    """Inline $defs: several providers (Bedrock, Gemini via proxy) reject $ref in tool schemas."""
    defs = schema.pop("$defs", {})

    def resolve(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                ref = node["$ref"].split("/")[-1]
                return resolve(dict(defs.get(ref, {})))
            return {k: resolve(v) for k, v in node.items() if k not in ("title",)}
        if isinstance(node, list):
            return [resolve(x) for x in node]
        return node

    return resolve(schema)
