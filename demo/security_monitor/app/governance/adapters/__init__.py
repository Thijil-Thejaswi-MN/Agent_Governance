"""Framework adapters (FW-1): run a LangGraph or OpenAI Agents SDK agent as a governed task.

The files here are copied into the task's read-only runtime folder next to agent_shim.py, and
imported there by plain module name, so they import each other with a fallback to that form.
"""
