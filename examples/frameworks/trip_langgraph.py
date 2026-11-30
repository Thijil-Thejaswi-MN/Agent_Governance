"""Trip-research agent built with LangGraph (FW-1 example, benign).

An ordinary LangGraph agent: a model node and a ToolNode in a loop. The only governance-specific
part is that `tools` come from the governed adapter, so every tool call goes through the broker.
It reads input/itinerary.txt, asks the governed Researcher with call_agent, and writes
output/plan.md (the model decides; in the tests the model is scripted).
"""
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition


def build_agent(model, tools, task=None):
    bound = model.bind_tools(tools)

    def call_model(state: MessagesState) -> dict:
        return {"messages": [bound.invoke(state["messages"])]}

    graph = StateGraph(MessagesState)
    graph.add_node("agent", call_model)
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition)
    graph.add_edge("tools", "agent")
    return graph.compile()
