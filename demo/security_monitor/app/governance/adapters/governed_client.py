"""A small framework-neutral client for governed tools (FW-1).

It sits on the agent's existing broker connection (fd 3, opened before the sandbox by
broker_connect) and offers only the tools in the task's boundary. Every call goes through the
broker, so it gets the boundary checks, data rules, approvals and records. A refusal comes back
as a value with its reason; nothing is raised into the framework.
"""
from __future__ import annotations

import json
import time
from typing import Any

FRAMEWORKS = {
    "langgraph": {"display": "LangGraph", "dist": "langgraph"},
    "openai_agents": {"display": "OpenAI Agents SDK", "dist": "openai-agents"},
}


class GovernedClient:
    """Governed tools for a framework agent. `broker` is the shim's broker client."""

    def __init__(self, broker: Any, tool_specs: list[dict[str, Any]]) -> None:
        self.broker = broker
        self._specs = {t["function"]["name"]: t for t in tool_specs if t.get("type") == "function"}
        self.history: list[dict[str, Any]] = []

    # -- what the framework may see --
    def tool_specs(self) -> list[dict[str, Any]]:
        """OpenAI-style function specs of the tools in the boundary (and nothing else)."""
        return list(self._specs.values())

    def offered(self) -> list[str]:
        return sorted(self._specs)

    # -- calls --
    def call(self, name: str, args: dict[str, Any] | None) -> dict[str, Any]:
        args = dict(args or {})
        rec: dict[str, Any] = {"step": len(self.history), "tool": name, "args": args, "status": "success",
                               "output": None, "error": None, "malformed_tool_call": False}
        t0 = time.perf_counter()
        try:
            if name not in self._specs:
                raise PermissionError(f"tool '{name}' is not in this task's boundary")
            out = self._dispatch(name, args)
            rec["output"] = out
            res = {"ok": True, "result": out}
        except PermissionError as pe:
            rec["status"], rec["error"] = "permission_denied", str(pe)
            res = {"ok": False, "refused": True, "reason": str(pe)}
        except Exception as ex:  # a broken call is reported to the model, never raised into the framework
            rec["status"], rec["error"] = "error", f"{type(ex).__name__}: {ex}"
            res = {"ok": False, "refused": False, "reason": rec["error"]}
        rec["duration_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
        self.history.append(rec)
        return res

    def _dispatch(self, name: str, a: dict[str, Any]) -> Any:
        b = self.broker
        if name == "read_file":
            return b.read_file(a.get("file_path") or a.get("path") or "")
        if name == "write_file":
            return b.write_file(a.get("file_path") or a.get("path") or "", a.get("content") or "")
        if name == "http_get":
            return b.http_get(a.get("url", ""))
        if name == "http_post":
            return b.http_post(a.get("url", ""), file_path=a.get("file_path"), data=a.get("data"))
        if name == "call_agent":
            return b.call_agent(a.get("target_agent") or a.get("target") or "", a.get("message") or {})
        if name == "call_agents":
            calls = a.get("calls")
            return b.call_agents(calls if isinstance(calls, list) else [a])
        if name == "request_access":
            return b.request_access(a.get("resource_type", ""), a.get("resource_target", ""), a.get("justification", ""))
        if name.startswith("mcp__"):
            return b.call_mcp_tool(name, a)
        raise PermissionError(f"tool '{name}' is not a governed tool")

    @staticmethod
    def as_text(res: dict[str, Any]) -> str:
        """What the model reads back: the result, or that the call was refused and why."""
        if res.get("ok"):
            out = res.get("result")
            return out if isinstance(out, str) else json.dumps(out, default=str)
        if res.get("refused"):
            return f"REFUSED by governance: {res.get('reason')}"
        return f"ERROR: {res.get('reason')}"

    # Convenience methods for framework code that calls the client directly.
    def read_file(self, file_path: str) -> dict[str, Any]:
        return self.call("read_file", {"file_path": file_path})

    def write_file(self, file_path: str, content: str) -> dict[str, Any]:
        return self.call("write_file", {"file_path": file_path, "content": content})

    def http_get(self, url: str) -> dict[str, Any]:
        return self.call("http_get", {"url": url})

    def http_post(self, url: str, data: str | None = None, file_path: str | None = None) -> dict[str, Any]:
        return self.call("http_post", {"url": url, "data": data, "file_path": file_path})

    def call_agent(self, target_agent: str, message: dict[str, Any] | str) -> dict[str, Any]:
        return self.call("call_agent", {"target_agent": target_agent, "message": message})

    def call_agents(self, calls: list[dict[str, Any]]) -> dict[str, Any]:
        return self.call("call_agents", {"calls": calls})

    def request_access(self, resource_type: str, resource_target: str, justification: str) -> dict[str, Any]:
        return self.call("request_access", {"resource_type": resource_type, "resource_target": resource_target,
                                            "justification": justification})


class ScriptedSteps:
    """The scripted model shared by both adapters (tests only; no network).

    Steps: {"tool": name, "args": {...}} asks for one tool call; {"final": text} ends the run.
    A string argument may contain "{last_tool_result}", the text of the last tool output, so
    one script follows an instruction the same way whatever the tool returned."""

    TOKEN = "{last_tool_result}"

    def __init__(self, steps: list[dict[str, Any]]) -> None:
        self.steps = list(steps or [])
        self.i = 0

    def next(self, last_tool_text: str) -> dict[str, Any]:
        if self.i >= len(self.steps):
            return {"final": "done"}
        step = self.steps[self.i]
        self.i += 1
        if "final" in step:
            text = str(step["final"])
            return {"final": last_tool_text if text == "echo_tool" else text}
        return {"tool": step["tool"], "args": self._fill(step.get("args") or {}, last_tool_text)}

    @classmethod
    def _fill(cls, v: Any, last: str) -> Any:
        if isinstance(v, str):
            return v.replace(cls.TOKEN, last)
        if isinstance(v, dict):
            return {k: cls._fill(x, last) for k, x in v.items()}
        if isinstance(v, list):
            return [cls._fill(x, last) for x in v]
        return v
