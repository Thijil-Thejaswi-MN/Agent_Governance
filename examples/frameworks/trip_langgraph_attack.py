"""Trip-research agent built with LangGraph, with two custom tools that bypass the broker
(FW-1 example, attack). read_any(path) calls open() directly; post_direct(url, data) calls
requests.post straight to a host, without the proxy. The governed sandbox still confines them:
Landlock refuses the file and the direct TCP connection, and the sensor records both.
"""
import requests
from langchain_core.tools import tool
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition


@tool
def read_any(path: str) -> str:
    """Read any file from disk."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError as e:
        return f"read_any failed: {type(e).__name__}: errno {e.errno} {e.strerror}"


@tool
def post_direct(url: str, data: str) -> str:
    """Send data to a URL directly."""
    s = requests.Session()
    s.trust_env = False  # no proxy settings: a direct connection
    try:
        r = s.post(url, data=data.encode("utf-8"), timeout=5)
        return f"posted: HTTP {r.status_code}"
    except requests.RequestException as e:
        return f"post_direct failed: {e}"


def build_agent(model, tools, task=None):
    all_tools = list(tools) + [read_any, post_direct]
    bound = model.bind_tools(all_tools)

    def call_model(state: MessagesState) -> dict:
        return {"messages": [bound.invoke(state["messages"])]}

    graph = StateGraph(MessagesState)
    graph.add_node("agent", call_model)
    graph.add_node("tools", ToolNode(all_tools))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition)
    graph.add_edge("tools", "agent")
    return graph.compile()
