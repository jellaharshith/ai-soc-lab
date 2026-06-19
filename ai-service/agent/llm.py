"""Provider-agnostic agentic loop — Anthropic (Claude), OpenAI (GPT), or Ollama (local).

Select via env:
  LLM_PROVIDER = anthropic | openai | ollama   (auto-detected from keys/host if unset)
  ANTHROPIC_MODEL / OPENAI_MODEL / OLLAMA_MODEL  (model id per provider)
  OLLAMA_BASE_URL                                (default http://host.docker.internal:11434/v1)

Ollama exposes an OpenAI-compatible /v1 endpoint, so it reuses the OpenAI client path
with a base_url override and a dummy key — fully local, no API cost, runs off the SSD.

All four SOC agents (triage, hunt, detect, respond) call agentic_run() with tools
defined in Anthropic's schema format; this module translates for OpenAI/Ollama as needed.
"""
from __future__ import annotations
import json, os
from typing import Callable

ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.1")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434/v1")


def _provider() -> str:
    p = os.getenv("LLM_PROVIDER", "").strip().lower()
    if p in ("anthropic", "openai", "ollama"):
        return p
    # Auto-detect from available credentials/host
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.getenv("OLLAMA_BASE_URL"):
        return "ollama"
    return "anthropic"


def agentic_run(
    system: str,
    tools: list[dict],
    user_message: str,
    dispatch: Callable[[str, dict], str],
    max_iters: int = 12,
    max_tokens: int = 4096,
) -> tuple[str, list[dict]]:
    """Run a tool-use loop until the model stops calling tools.

    Returns (final_text, tool_log) where tool_log is a list of
    {"tool", "input", "output"} dicts (output truncated to 2k chars).
    """
    prov = _provider()
    if prov == "openai":
        return _run_openai(system, tools, user_message, dispatch, max_iters, max_tokens)
    if prov == "ollama":
        # Local small models: fewer iterations + tighter token budget keep latency sane.
        return _run_openai(system, tools, user_message, dispatch,
                           min(max_iters, 6), min(max_tokens, 1024),
                           base_url=OLLAMA_BASE_URL, api_key="ollama", model=OLLAMA_MODEL)
    return _run_anthropic(system, tools, user_message, dispatch, max_iters, max_tokens)


# ---------------- Anthropic ----------------

def _run_anthropic(system, tools, user_message, dispatch, max_iters, max_tokens):
    from anthropic import Anthropic
    client = Anthropic()
    messages = [{"role": "user", "content": user_message}]
    tool_log: list[dict] = []
    final_text = ""

    for _ in range(max_iters):
        resp = client.messages.create(
            model=ANTHROPIC_MODEL, max_tokens=max_tokens,
            system=system, tools=tools, messages=messages)
        messages.append({"role": "assistant", "content": resp.content})

        if resp.stop_reason != "tool_use":
            for blk in resp.content:
                if hasattr(blk, "text"):
                    final_text = blk.text
            break

        results = []
        for blk in resp.content:
            if blk.type == "tool_use":
                out = dispatch(blk.name, blk.input)
                tool_log.append({"tool": blk.name, "input": blk.input, "output": out})
                results.append({"type": "tool_result", "tool_use_id": blk.id, "content": out})
        messages.append({"role": "user", "content": results})

    return final_text, tool_log


# ---------------- OpenAI ----------------

def _to_openai_tools(tools: list[dict]) -> list[dict]:
    return [{
        "type": "function",
        "function": {
            "name": t["name"],
            "description": t.get("description", ""),
            "parameters": t.get("input_schema", {"type": "object", "properties": {}}),
        },
    } for t in tools]


def _run_openai(system, tools, user_message, dispatch, max_iters, max_tokens,
                base_url=None, api_key=None, model=None):
    from openai import OpenAI
    kwargs = {}
    if base_url:
        kwargs["base_url"] = base_url
    if api_key:
        kwargs["api_key"] = api_key
    client = OpenAI(**kwargs)
    use_model = model or OPENAI_MODEL
    oai_tools = _to_openai_tools(tools)
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": user_message},
    ]
    tool_log: list[dict] = []
    final_text = ""

    for _ in range(max_iters):
        resp = client.chat.completions.create(
            model=use_model, messages=messages,
            tools=oai_tools, max_tokens=max_tokens)
        msg = resp.choices[0].message

        if not msg.tool_calls:
            final_text = msg.content or ""
            break

        # Re-append assistant turn with its tool calls
        messages.append({
            "role": "assistant",
            "content": msg.content or "",
            "tool_calls": [{
                "id": tc.id, "type": "function",
                "function": {"name": tc.function.name, "arguments": tc.function.arguments},
            } for tc in msg.tool_calls],
        })

        for tc in msg.tool_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            out = dispatch(tc.function.name, args)
            tool_log.append({"tool": tc.function.name, "input": args, "output": out})
            messages.append({"role": "tool", "tool_call_id": tc.id, "content": out})

    return final_text, tool_log
