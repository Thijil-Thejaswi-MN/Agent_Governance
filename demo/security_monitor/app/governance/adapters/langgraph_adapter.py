"""LangGraph adapter (FW-1): governed tools as LangChain tools, and a scripted fake chat model.

    tools = governed_tools(client)      # only the tools in the task's boundary
    graph = build_agent(model, tools)   # the team's own factory
"""
from __future__ import annotations

import uuid
from typing import Any

from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.tools import StructuredTool

try:
    from .governed_client import GovernedClient, ScriptedSteps
except ImportError:  # inside the task's runtime folder
    from governed_client import GovernedClient, ScriptedSteps

FRAMEWORK = "langgraph"


def governed_tools(client: GovernedClient) -> list[StructuredTool]:
    """One LangChain tool per governed tool in the boundary, with the broker's name and schema.
    A refusal is returned to the model as tool output ("REFUSED by governance: <reason>")."""
    out = []
    for spec in client.tool_specs():
        fn = spec["function"]
        name = fn["name"]

        def _call(_name: str = name, **kwargs: Any) -> str:
            return client.as_text(client.call(_name, kwargs))

        out.append(StructuredTool.from_function(
            func=_call, name=name, description=fn.get("description") or name,
            args_schema=fn.get("parameters") or {"type": "object", "properties": {}},
            infer_schema=False,
        ))
    return out


class ScriptedChatModel(GenericFakeChatModel):
    """LangChain's fake chat model, scripted to emit tool calls (tests; no network)."""

    script: Any = None

    def _generate(self, messages: list[Any], stop: Any = None, run_manager: Any = None, **kwargs: Any) -> ChatResult:
        last = next((m for m in reversed(messages) if isinstance(m, ToolMessage)), None)
        step = self.script.next(str(last.content) if last is not None else "")
        if "final" in step:
            msg = AIMessage(content=step["final"])
        else:
            msg = AIMessage(content="", tool_calls=[{"name": step["tool"], "args": step["args"],
                                                     "id": f"call_{uuid.uuid4().hex[:12]}", "type": "tool_call"}])
        return ChatResult(generations=[ChatGeneration(message=msg)])

    def bind_tools(self, tools: Any, **kwargs: Any) -> "ScriptedChatModel":
        return self


def build_model(model_cfg: dict[str, Any]) -> Any:
    if (model_cfg or {}).get("provider") == "scripted":
        return ScriptedChatModel(messages=iter(()), script=ScriptedSteps(model_cfg.get("steps") or []))
    raise RuntimeError("only the scripted test model is supported in FW-1; a real model needs its API host "
                       "in the boundary's network list, reached through the egress proxy")


def run(agent: Any, prompt: str, max_steps: int = 25) -> str:
    out = agent.invoke({"messages": [HumanMessage(content=prompt)]}, config={"recursion_limit": max_steps * 2 + 2})
    msgs = out.get("messages", []) if isinstance(out, dict) else []
    final = next((m for m in reversed(msgs) if isinstance(m, AIMessage) and not m.tool_calls), None)
    return str(final.content) if final is not None else ""
