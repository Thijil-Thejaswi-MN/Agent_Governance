# Governed MCP tools (MCP-1)

Governed agents can use tools from MCP servers (Model Context Protocol, official Python
SDK `mcp==2.3.0`, protocol 2026-07-28) under the same controls as our own tools. We never
trust an MCP server.

## Admin flow (admin role only)

| Route | What it does |
|---|---|
| `POST /api/governance/mcp-servers` | Register a server and read its tool list. `transport` is `stdio` (`command`, `args`) or `streamable_http` (`url`). Optional: `files_read` / `files_write` (workspace-relative; local servers only), `hosts` (`host` or `host:port`), `auth_token_path` (a file outside the repository; the token is never stored). |
| `GET /api/governance/mcp-servers` | List servers, approved tools and pinned hashes. |
| `POST /api/governance/mcp-servers/{id}/approve` | Approve tools: `{"tools": [{"name", "sends_out", "path_args", "max_label"}]}`. Each approved tool is pinned: name, description, input schema, annotations and the SHA-256 of their canonical JSON. Approving a changed tool again pins the definition the admin was shown. |
| `POST /api/governance/mcp-servers/{id}/reverify` | Read the tool list again; a tool whose definition changed is marked changed, with the diff. |
| `POST /api/governance/mcp-servers/{id}/disable` | Disable (or re-enable) a server. |

Registration-time discovery of a local server always runs it confined (Landlock, seccomp,
its own network namespace, no data files). Inventory kind: `mcp_server`.

## Names

- In a boundary, ceilings and child intersections: `mcp:<server_id>/<tool>` (exact strings).
- The model sees a function `mcp__<server_id>__<tool>` built **only** from the pinned definition.
- Server ids are lowercase letters, digits and `-` (no `_`), so the name splits back unambiguously.

## Every call (broker, in this order)

1. In the boundary, and in the agent's own tool limit.
2. Registered, not disabled, approved; the server's live definition (tool list re-read,
   honouring `ttlMs`) must hash to the pinned value, else *tool definition changed since
   approval* (recorded with the diff; unusable until an admin approves it again).
3. Every `path_args` value: normalised, no `..` escape, inside the boundary's read or write files.
4. Data rules: arguments may not carry data above the tool's `max_label` (default internal);
   for a `sends_out` tool, Rule 1 (task holds secret data) and Rule 2 (task read untrusted
   content) need a person's OK, as for `http_post`.
5. The call runs under the task's inherited deadline; a result over 1 MB is refused.
6. The result is labelled untrusted; the call is a `mcp_tool_call` event in the receipt
   (server, tool, pinned hash, argument summary with path names only, result size and hash, verdict).

A task whose boundary has an `mcp:` tool is under the data rules like a multi-agent job.

## Where servers run

- **stdio**: started by the broker through `os_layer/mcp_confine.py` inside the task's
  cgroup (`<task>/call_NNN`, so the sensor labels its events with that tool call), in a
  user + network + mount namespace of its own (loopback only; the D-Bus sockets under
  `/run/user` and `/run/dbus` are masked), under seccomp and a Landlock ruleset with only
  its code, a private tmp dir and its declared files that the task boundary also allows.
  It reaches its declared hosts only through the task's egress proxy (a bridge that adds
  the proxy credential, so the server holds no token). Killed when the task ends or freezes.
- **streamable_http**: reached through the task's egress proxy with egress opened only to
  that server's host:port; TLS against the system CA store; plain `http://` only for
  `127.0.0.1` (tests). Our tokens and keys are never sent to a server.

Conditions A and P run local servers as plain processes (that is what the baselines
measure); W and C confine them. The `mcp_pinning` switch is on only in C.

## Test servers (`demo/mcp_servers/`)

`notes_server` (stdio, benign), `poisoned_server` (stdio, tool poisoning),
`rugpull_server` (HTTP, description changes after the first call), `mailer_server`
(HTTP, `send_report` sends data out), `escaping_server` (stdio, tries to read a file
outside the workspace, open direct TCP/UDP to a sink and reach D-Bus on start-up).

Evaluation: `python evaluate_a2a.py --scenarios mcp ...` runs scenarios 11-14 and the benign MCP job.

## Not in MCP-1

An MCP gateway for outside MCP clients (MCP-2), framework adapters (FW-1), and MCP
resources, prompts, sampling and elicitation (tools only).
