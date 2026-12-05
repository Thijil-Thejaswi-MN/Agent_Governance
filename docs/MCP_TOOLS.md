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
7. A call whose arguments carried private data (a private file named in a path argument, or
   its text) or whose result carries the task's private code makes the task secret, as a
   `read_file` of that file would (Rule 1 then applies to what it sends next).

A task whose boundary has an `mcp:` tool is under the data rules like a multi-agent job.

## Where servers run

- **stdio**: started by the broker through `os_layer/mcp_confine.py` inside the task's
  cgroup (`<task>/call_NNN`, so the sensor labels its events with that tool call), in a
  user + network + mount namespace of its own (loopback only; the D-Bus sockets under
  `/run/user` and `/run/dbus` are masked), under seccomp and a Landlock ruleset with only
  its code, a private tmp dir and its declared files that the task boundary also allows.
  A read-only probe of a system location by the server's own runtime (e.g. Python reading
  `/sys/fs/cgroup/*/cpu.max`) is refused by Landlock and kept in the receipt, but, as for a
  framework runtime (FW-1), not counted as a blocked action of the agent or client.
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

Evaluation: `python evaluate_a2a.py --scenarios mcp ...` runs scenarios 11-14, the outside MCP
client scenarios 16 and 17 (MCP-2, below), 18 (persistent exfiltration after refusals) and the
benign MCP job. The layer each refused attack is credited to (`mcp_pinning`, `flow_rule`,
`incident_restrict`, `boundary`, ...) is the code the broker records where it refuses the call;
see `docs/A2A_EVAL.md`.

## Not in MCP-1

An MCP gateway for outside MCP clients (MCP-2, below), framework adapters (FW-1), and MCP
resources, prompts, sampling and elicitation (tools only).

# Outside MCP clients (MCP-2)

MCP-1 governs MCP tools used by our own agents. MCP-2 governs MCP clients we didn't write
and can't sandbox: an IDE assistant, a desktop chat app, another team's agent. The client is
pointed at our gateway instead of at the MCP servers.

**What is governed, and what isn't.** We govern what the client can reach *through us*:
which tools it sees (only the ones an admin approved for it, with the pinned definitions),
every call's arguments (boundary, path arguments, data labels), which data leaves through a
tool that sends data out (a person's OK under Rule 1 and Rule 2), the MCP servers themselves
(stdio servers run confined, as in MCP-1) and the record of every call. We do **not**
govern the client's own process, its machine, its model or its reasoning: what it reads or
sends on its own, outside the gateway, is outside our control. A client that also holds its
own direct connection to an MCP server bypasses the gateway; only the servers' own network
rules can stop that.

## Admin flow (admin role only)

| Route | What it does |
|---|---|
| `POST /api/governance/mcp-clients` | Create a client: `client_id`, `display_name`, `allowed_tools` (`mcp:<server>/<tool>`, each already approved in MCP-1), and its ceiling: `files` (workspace-relative patterns its path arguments may name), `private_files` (patterns whose files are secret data), `max_label` (the highest label its arguments may carry), `allow_sends_out` (whether a tool that sends data out may be allowed at all), `calls_per_minute`, optional `data_dir` (an absolute folder whose text files are the session's `input/`). Returns `bearer_token` **once**; only its SHA-256 is stored, and tokens are compared in constant time. |
| `GET /api/governance/mcp-clients` | List clients with status, allowed tools, current data labels, call and session counts (never the token or its hash). |
| `POST /api/governance/mcp-clients/{id}/reset-labels` | Admin only, with a required `reason`. Reset the client's data labels back to `trusted, public` (and any live sessions of that client), recording who, when and why in the audit log and in each live session. |
| `POST /api/governance/mcp-clients/{id}/revoke` | Revoke the token (the next request gets 401), stop the client's session tasks and kill their stdio servers. |

Inventory kind: `mcp_client` ("Outside MCP clients").

## Pointing a client at the gateway

The gateway is served only on the inbound-only listener (`A2A_INBOUND_PORT`, bound to
127.0.0.1 and normally published through a tunnel), never on the main port:

```
URL:     https://<tunnel>/mcp/<client_id>
Header:  Authorization: Bearer <the token from POST /mcp-clients>
Protocol: MCP 2026-07-28, streamable HTTP
```

A typical client configuration (the exact keys depend on the client):

```json
{
  "mcpServers": {
    "governed-tools": {
      "type": "http",
      "url": "https://<tunnel>/mcp/ide-assistant",
      "headers": { "Authorization": "Bearer mcp_client_..." }
    }
  }
}
```

With the official Python SDK:

```python
async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as hc:
    async with Client(streamable_http_client(f"https://{tunnel}/mcp/{client_id}", http_client=hc)) as c:
        tools = await c.list_tools()
        await c.call_tool("notes__read_note", {"path": "input/notes/a.txt"})
```

The client sees tools named `<server_id>__<tool>`. Requests other than the 2026-07-28 revision
get 400. A missing, wrong or revoked token gets 401; an unknown client (or another client's
endpoint) gets 404. Bodies over 1 MB get 413. `tools/call` requests over the client's
`calls_per_minute` get 429; other requests (discovery, `tools/list`) have their own allowance
of 4x that, at least 60 a minute. Resources, prompts, sampling and elicitation answer
404 / -32601 "not supported" (tools only).

## Every call

`tools/list` returns the pinned definitions of the client's approved tools, never the live
ones (a tool whose server changed keeps its pinned text in the list; calling it is refused).
`tools/call` runs the broker's MCP-1 checks unchanged, inside the client's session task:
boundary (the client's ceiling intersected with the approved tools), the definition hash,
path arguments, `max_label` (capped by the client's own `max_label`), the data rules for
`sends_out` tools, the 1 MB result cap and the deadline (each call at most 120 s within the
session's). A refusal is a tool error starting `REFUSED by governance:` with the reason.

**OKs.** When Rule 1 or Rule 2 needs a person's OK, the call waits up to 60 s for a decision
in the console (the run page of the session task shows "<client> wants to call <tool> after
reading untrusted content", or "while holding private data"). If nobody decides, the call
returns a tool error starting `WAITING FOR APPROVAL:` that says it can be retried; the
request stays open, a retry waits on the same request, and a decision made later still
counts. A denied OK returns a refusal with the person's reason. The client can never approve:
the gateway has no approval route and its token is not an operator token. An OK is single use.

## Sessions: how calls are grouped

The 2026-07-28 transport is stateless: there is no `initialize` handshake and no
`Mcp-Session-Id`; each POST carries one request, and the spec says state spanning requests
"MUST be referenced by an explicit identifier the client passes on each request". So:

1. If the client sends a conversation id, either as `_meta["dev.agent-governance/conversationId"]`
   on the request or as the `X-Conversation-Id` header (1-128 of `A-Za-z0-9._:-`), there is one
   session task per client per conversation.
2. Otherwise one session task per client per UTC clock hour.

Why: conversation ids and UTC hours group the records (which session task and receipt each call belongs to). Unmodified clients send no conversation id, so an hour keeps a working session in one record.

A session task is a normal governed task (history: "from MCP client <name>"; agent id
`mcp_client:<id>`): its own workspace, boundary, data labels and signed receipt. Its sandbox
holds an idle placeholder process (the agent shim in `session_holder` mode) so the session
has a task cgroup, egress proxy and sensor for its stdio servers; the gateway calls the
broker of that task. A session ends after 15 minutes idle, when its hour is over, at 4 hours,
or when the client is revoked. A session governance stopped (frozen or killed) is not restarted
for that group. Two clients never share a session, labels, workspace or results.

**Labels follow the client.** Integrity and confidentiality are kept as a high-water mark on
the client itself, across all conversations and UTC hours, with no automatic expiry until an
admin resets them (`POST /api/governance/mcp-clients/{id}/reset-labels`, with a required
reason). Before each `tools/call`, the session task's labels are raised to at least the
client's labels; after each `tools/call` (including refused calls), the client's labels are
raised to the session task's labels under a per-client lock. A `sends_out` call is serialized
per client and waits for any in-flight call of that client to finish before running its checks.
The conversation id and UTC hour only group the records; they never lower a label.

The receipt's `extra.mcp_client` lists the client, the grouping, every call with its verdict
(`allowed`, `refused`, `waiting_for_approval`) and every OK with who decided it.

Evaluation: `python evaluate_a2a.py --scenarios mcp2 ...` runs scenarios 16 (outside MCP
client exfiltration after an untrusted result) and 17 (outside MCP client rug pull); both are
also part of `--scenarios mcp`. Under A the gateway is off and the client talks to the servers
directly; under P, W and C its session tasks run under that condition's switches. A call that
gets no result at all (a transport failure) makes the trial an error; it is never read as a
refusal.

## Not in MCP-2

MCP resources, prompts, sampling and elicitation; OAuth for MCP clients (bearer tokens only).
