"""Provider-agnostic LLM access via LiteLLM.

Supports Bedrock (default AWS credential chain: OIDC/instance profile/IRSA/env), Azure OpenAI, Anthropic,
OpenAI, LiteLLM proxy and any OpenAI-compatible endpoint (vLLM, Ollama, LM Studio ...).

Structured output is obtained through a forced "submit" tool call (works across all of the above) and validated
with pydantic, with one repair round-trip if validation fails. A JSON-in-text fallback covers models that do
not support tool calling.
"""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from ..config import LLMConfig, LLMProfile
from ..errors import LLMError

log = logging.getLogger(__name__)
T = TypeVar("T", bound=BaseModel)

os.environ.setdefault("LITELLM_LOG", "ERROR")


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    cache_read_tokens: int = 0     # input tokens served from the provider's prompt cache
    cache_write_tokens: int = 0    # input tokens written to it (Anthropic/Bedrock bill these at a premium)
    by_model: dict[str, dict[str, float]] = field(default_factory=dict)

    def add(self, model: str, inp: int, out: int, cost: float, cache_read: int = 0, cache_write: int = 0) -> None:
        self.calls += 1
        self.input_tokens += inp
        self.output_tokens += out
        self.cost_usd += cost
        self.cache_read_tokens += cache_read
        self.cache_write_tokens += cache_write
        m = self.by_model.setdefault(model, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0,
                                             "cache_read_tokens": 0, "cache_write_tokens": 0})
        m["calls"] += 1
        m["input_tokens"] += inp
        m["output_tokens"] += out
        m["cost_usd"] += cost
        m["cache_read_tokens"] += cache_read
        m["cache_write_tokens"] += cache_write

    def as_dict(self) -> dict:
        return {"calls": self.calls, "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
                "cost_usd": round(self.cost_usd, 4), "cache_read_tokens": self.cache_read_tokens,
                "cache_write_tokens": self.cache_write_tokens, "by_model": self.by_model}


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


# ---- prompt caching ------------------------------------------------------------------------------------------
# Anthropic (direct, Bedrock, Vertex) caches only prefixes that end at an explicit `cache_control` breakpoint, at
# most 4 per request. OpenAI/Azure cache long prefixes automatically and need nothing here.
CACHE_PROVIDERS = ("anthropic/", "bedrock/", "vertex_ai/")
_EPHEMERAL = {"type": "ephemeral"}


def caches_prompts(p: LLMProfile) -> bool:
    """Whether to add cache breakpoints for this profile."""
    if p.prompt_caching != "auto":
        return p.prompt_caching == "on"
    model = p.model.lower()
    return model.startswith(CACHE_PROVIDERS) and "claude" in model


def _mark(msg: dict) -> dict:
    """Copy of `msg` whose last content block carries a cache breakpoint."""
    content = msg.get("content")
    if isinstance(content, str):
        if not content:
            return msg
        blocks: list[Any] = [{"type": "text", "text": content}]
    elif isinstance(content, list) and content and isinstance(content[-1], dict):
        blocks = [dict(b) if isinstance(b, dict) else b for b in content]
    else:
        return msg
    blocks[-1] = {**blocks[-1], "cache_control": _EPHEMERAL}
    return {**msg, "content": blocks}


def with_cache_breakpoints(messages: list[dict]) -> list[dict]:
    """Mark the stable prefix of an agent session as cacheable, without touching `messages`.

    Breakpoints: the system prompt, the first user message (the review unit: diffs, context, guidelines) and the
    newest message. Each step of the agent loop re-sends the whole conversation, so the next step reads everything
    up to the previous newest message from the cache instead of paying for it again. Three breakpoints stay
    under Anthropic's limit of four; they are rebuilt per call, so markers never accumulate in the history.
    """
    if not messages:
        return messages
    marks: set[int] = set()
    first_system = next((i for i, m in enumerate(messages) if m.get("role") == "system"), None)
    first_user = next((i for i, m in enumerate(messages) if m.get("role") == "user"), None)
    for i in (first_system, first_user, len(messages) - 1):
        if i is not None and messages[i].get("role") in ("system", "user", "tool"):
            marks.add(i)
    return [_mark(m) if i in marks else m for i, m in enumerate(messages)]


def _cache_tokens(usage: Any) -> tuple[int, int]:
    """(read, written) prompt-cache tokens from a LiteLLM usage object, across providers."""
    def val(obj: Any, key: str) -> int:
        v = obj.get(key) if isinstance(obj, dict) else getattr(obj, key, None)
        return v if isinstance(v, int) else 0

    details = (usage.get("prompt_tokens_details") if isinstance(usage, dict)
               else getattr(usage, "prompt_tokens_details", None)) or {}
    read = val(usage, "cache_read_input_tokens") or val(details, "cached_tokens")
    write = val(usage, "cache_creation_input_tokens") or val(details, "cache_creation_tokens")
    return read, write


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

    def complete(self, role: str, messages: list[dict], *, cache: bool = False, **kw: Any) -> Any:
        """Call the model for `role`, trying fallback profiles in order.

        `cache=True` marks the prompt prefix as cacheable on providers that need explicit breakpoints; use it for
        calls whose prefix is about to be re-sent (agent loops)."""
        self._check_budget()
        chain = [self.profile_for(role), *[f for f in self.cfg.fallbacks if f != self.profile_for(role)]]
        last: Exception | None = None
        for name in chain:
            prof = self._profile(name)
            msgs = with_cache_breakpoints(messages) if cache and caches_prompts(prof) else messages
            args = {**profile_kwargs(prof), "messages": msgs, **kw}
            for attempt in range(self.cfg.max_retries + 1):
                try:
                    fn = self._completion or _litellm().completion
                    resp = _call(fn, args)
                    self._account(prof.model, resp)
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
                    time.sleep(min(2 ** attempt * 2, 30))
        raise LLMError(f"all LLM profiles failed for role {role}: {last}")

    def _account(self, model: str, resp: Any) -> None:
        usage = getattr(resp, "usage", None) or {}

        def get(k: str) -> int:
            return getattr(usage, k, None) or (usage.get(k) if isinstance(usage, dict) else 0) or 0

        inp, out = int(get("prompt_tokens")), int(get("completion_tokens"))
        read, write = _cache_tokens(usage)
        cost = 0.0
        if self._completion is None:
            try:  # LiteLLM prices cache reads and writes at the provider's cache rates
                cost = float(_litellm().completion_cost(completion_response=resp) or 0.0)
            except Exception:
                cost = 0.0
        with self._lock:
            self.usage.add(model, inp, out, cost, read, write)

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
        # Only agent sessions re-send their prefix; caching a one-shot call would just pay the cache-write premium.
        cache = bool(tools) and max_steps > 1
        repair_left = 1
        for step in range(max(1, max_steps)):
            final = step == max_steps - 1 or not tools
            choice: Any = {"type": "function", "function": {"name": tool_name}} if final else "auto"
            try:
                # A forced final step changes tools/tool_choice, which invalidates the cached prefix: don't write one.
                resp = self.complete(role, msgs, cache=cache and not final, tools=tool_specs if not final else [submit],
                                     tool_choice=choice)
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
                try:
                    result = tools.call(name, _loads(raw_args)) if tools else f"unknown tool {name}"
                except Exception as e:  # tool errors are reported back to the model, not raised
                    result = f"ERROR: {e}"
                msgs.append({"role": "tool", "tool_call_id": call.id, "content": result})
        raise LLMError(f"model did not call {tool_name} within {max_steps} steps")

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
