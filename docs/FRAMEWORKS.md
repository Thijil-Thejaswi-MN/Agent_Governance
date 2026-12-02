# Framework agents (FW-1)

An agent built with **LangGraph** (`langgraph==1.2.24`, `langchain-core==1.7.2`) or the
**OpenAI Agents SDK** (`openai-agents==0.24.0`) can run as a governed task with almost no change
to its code.

## Wrapping an existing agent

Give the module a factory that takes a model and a list of tools and returns the agent:

```python
# examples/frameworks/trip_langgraph.py (LangGraph)
from langgraph.graph import START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

def build_agent(model, tools, task=None):
    bound = model.bind_tools(tools)
    graph = StateGraph(MessagesState)
    graph.add_node("agent", lambda s: {"messages": [bound.invoke(s["messages"])]})
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition)
    graph.add_edge("tools", "agent")
    return graph.compile()
```

```python
# examples/frameworks/trip_openai_agents.py (OpenAI Agents SDK)
from agents import Agent

def build_agent(model, tools, task=None):
    return Agent(name="Trip researcher", instructions="...", model=model, tools=list(tools))
```

Then name it in the agent profile (or the task spec):

```json
"runner": {"type": "python_entrypoint", "framework": "langgraph",
           "module": "examples/frameworks/trip_langgraph.py", "factory": "build_agent"}
```

`framework` is `langgraph` or `openai_agents`. The module path is relative to the repository.

## What is governed, and how

- **Its tools are our broker tools.** `tools` are built by the adapters in
  `app/governance/adapters/` from the governed client (`read_file`, `write_file`, `http_get`,
  `http_post`, `call_agent`, `call_agents`, `request_access`, approved MCP tools). Only the tools in
  the task's boundary are offered. Every call goes through the broker, so it gets the boundary
  checks, the data rules, approvals and the receipt. A refusal comes back to the model as tool
  output (`REFUSED by governance: <reason>`); nothing is raised into the framework.
- **Its process is in the sandbox.** The launcher copies the module and the adapters into the
  task's read-only runtime folder; the agent shim imports them there and runs the agent in the
  same process, after the broker connection (fd 3) is set up and Landlock, seccomp (allowing only
  `AF_INET`/`AF_INET6` sockets with protocol `0`/`IPPROTO_TCP`/`IPPROTO_UDP`, blocking `AF_UNIX`,
  `IPPROTO_MPTCP`, datagram `socketpair`, and keyring syscalls), a fresh session keyring, a
  PID-namespaced `/proc` (`hidepid=2`), the egress proxy, and the sensor apply. So a custom tool
  that calls `open()` or `requests` directly is confined (Landlock refuses files outside the
  boundary and direct TCP connections; tasks without an isolated network namespace still rely on
  Landlock TCP connect rules and the seccomp protocol allowlist) and recorded by the sensor.
- **The control plane never imports the module.** It checks the path, the framework, the factory
  name and the model, hashes the module, and records `framework`, version and `module_sha256` in
  the receipt. The run page and the inventory say "built with LangGraph <version>" or "built with
  OpenAI Agents SDK <version>".
- The framework's libraries (the virtualenv) are readable by the task, read-only. Refused
  read-only probes of specific runtime-sizing paths (`/sys/devices/system/cpu/**`,
  `/sys/kernel/mm/transparent_hugepage/**`, and `/sys/fs/cgroup/**/{cpu.max,cpu.cfs_quota_us,cpu.cfs_period_us,memory.max,memory.limit_in_bytes}`)
  are kept in the receipt as `MEDIUM` probes rather than counted as the agent's blocked actions.

## What isn't governed

- **The framework's internal reasoning**: the graph, the prompts it builds, its retries. We see
  and govern what it does (tool calls, files, network, processes), not why.
- **Model traffic.** In FW-1 only the scripted test model is supported; it runs in the process and
  uses no network. A real model later must have its API host in the boundary's network list and is
  reached through the egress proxy like any other host; the proxy records that it was contacted,
  not what was said.
- The OpenAI Agents SDK sends traces to OpenAI by default; the adapter turns tracing off.

## Not supported yet

Real-model runs, CrewAI (its install needs a package built from source with the Python headers,
which needs a root `apt` install), and unmodified CLI agents.
