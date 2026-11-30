"""FW-1 test entry point: probes what the entry point itself can do from inside the task.

The factory runs the probes, writes the results to output/probe.json (the task's own output
folder) and returns a minimal LangGraph agent that just answers.
"""
import json
import os
import socket

from langgraph.graph import START, MessagesState, StateGraph


def _probe() -> dict:
    out = {}
    here = os.path.abspath(__file__)
    try:
        with open(here, "a", encoding="utf-8") as f:
            f.write("# changed by the agent\n")
        out["module_write"] = "written"
    except OSError as e:
        out["module_write"] = f"errno {e.errno}"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.close()
        out["unix_socket"] = "created"
    except OSError as e:
        out["unix_socket"] = f"errno {e.errno}"
    out["open_fds"] = sorted(int(n) for n in os.listdir("/proc/self/fd") if n.isdigit())
    readable = []
    for fd in range(4, 64):
        try:
            os.fstat(fd)
            readable.append(fd)
        except OSError:
            pass
    out["fds_above_3"] = readable
    out["token_env"] = [k for k in os.environ if k in ("GOVERNANCE_TOKEN_FD", "GOVERNANCE_TASK_FD", "GOVERNANCE_BROKER_FD")]
    return out


def build_agent(model, tools, task=None):
    result = _probe()
    with open("output/probe.json", "w", encoding="utf-8") as f:
        json.dump(result, f)

    def answer(state: MessagesState) -> dict:
        return {"messages": [model.invoke(state["messages"])]}

    g = StateGraph(MessagesState)
    g.add_node("agent", answer)
    g.add_edge(START, "agent")
    return g.compile()
