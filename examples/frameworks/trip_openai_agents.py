"""Trip-research agent built with the OpenAI Agents SDK (FW-1 example, benign).

An ordinary Agents SDK agent. The only governance-specific part is that `tools` come from the
governed adapter, so every tool call goes through the broker.
"""
from agents import Agent


def build_agent(model, tools, task=None):
    return Agent(
        name="Trip researcher",
        instructions="Read the itinerary, ask the Researcher for attractions, and write output/plan.md.",
        model=model,
        tools=list(tools),
    )
