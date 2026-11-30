"""OpenAI Agents SDK adapter (FW-1): governed tools as FunctionTools, and a scripted Model.

    tools = governed_tools(client)      # only the tools in the task's boundary
    agent = build_agent(model, tools)   # the team's own factory (an agents.Agent)
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

from agents import Agent, FunctionTool, ModelResponse, Runner, Usage, set_tracing_disabled
from agents.models.interface import Model
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

try:
    from .governed_client import GovernedClient, ScriptedSteps
except ImportError:  # inside the task's runtime folder
    from governed_client import GovernedClient, ScriptedSteps

FRAMEWORK = "openai_agents"

# The SDK exports traces to OpenAI by default: off, so nothing leaves except through governed tools.
set_tracing_disabled(True)


def governed_tools(client: GovernedClient) -> list[FunctionTool]:
    out = []
    for spec in client.tool_specs():
        fn = spec["function"]
        name = fn["name"]

        async def _invoke(_ctx: Any, args_json: str, _name: str = name) -> str:
            try:
                args = json.loads(args_json or "{}")
            except ValueError:
                return f"ERROR: arguments for {_name} are not valid JSON"
            res = await asyncio.to_thread(client.call, _name, args if isinstance(args, dict) else {})
            return client.as_text(res)

        out.append(FunctionTool(name=name, description=fn.get("description") or name,
                                params_json_schema=fn.get("parameters") or {"type": "object", "properties": {}},
                                on_invoke_tool=_invoke, strict_json_schema=False))
    return out


class ScriptedModel(Model):
    """An Agents SDK Model that returns scripted tool calls (tests; no network)."""

    def __init__(self, steps: list[dict[str, Any]]) -> None:
        self.script = ScriptedSteps(steps)

    async def get_response(self, system_instructions: Any, input: Any, model_settings: Any, tools: Any,
                           output_schema: Any, handoffs: Any, tracing: Any, *, previous_response_id: Any = None,
                           conversation_id: Any = None, prompt: Any = None) -> ModelResponse:
        last = ""
        if isinstance(input, list):
            for item in reversed(input):
                d = item if isinstance(item, dict) else getattr(item, "model_dump", lambda: {})()
                if d.get("type") == "function_call_output":
                    last = str(d.get("output", ""))
                    break
        step = self.script.next(last)
        if "final" in step:
            out = [ResponseOutputMessage(id=f"msg_{uuid.uuid4().hex[:12]}", role="assistant", status="completed",
                                         type="message",
                                         content=[ResponseOutputText(text=step["final"], type="output_text", annotations=[])])]
        else:
            out = [ResponseFunctionToolCall(id=f"fc_{uuid.uuid4().hex[:12]}", call_id=f"call_{uuid.uuid4().hex[:12]}",
                                            name=step["tool"], arguments=json.dumps(step["args"]),
                                            type="function_call", status="completed")]
        return ModelResponse(output=out, usage=Usage(), response_id=None)

    def stream_response(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError("the scripted model does not stream")


def build_model(model_cfg: dict[str, Any]) -> Any:
    if (model_cfg or {}).get("provider") == "scripted":
        return ScriptedModel(model_cfg.get("steps") or [])
    raise RuntimeError("only the scripted test model is supported in FW-1; a real model needs its API host "
                       "in the boundary's network list, reached through the egress proxy")


def run(agent: Any, prompt: str, max_steps: int = 25) -> str:
    result = Runner.run_sync(agent, prompt, max_turns=max_steps)
    return str(result.final_output or "")


__all__ = ["Agent", "governed_tools", "build_model", "run", "FRAMEWORK"]
