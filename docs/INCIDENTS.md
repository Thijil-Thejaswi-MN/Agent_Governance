# Incidents and the Response Ladder

Governance turns blocked events, security trigger rules, and freezes into worked incident cases (`incidents`, `incident_timeline`, `task_incidents`) and enforces a four-level response ladder live across task trees, MCP clients, inbound A2A callers, and outbound A2A agents.

## Subjects

Every incident tracks one subject (`<subject_kind>:<subject_id>`):

- `task_tree:<root_task_id>`: a root task and all descendant child tasks.
- `mcp_client:<client_id>`: an outside MCP-2 gateway client and its live session tasks.
- `outside_caller:<caller_id>`: an inbound A2A caller and its running tasks.
- `outside_agent:<agent_id>`: an outbound registered A2A agent.

At most **one** open incident (`open`, `acknowledged`, or `contained`) exists per subject at a time. Later triggers for the same subject append to `incident_timeline`, can raise severity or response level, and never open a second incident. Every task receipt records the list of `incidents` that touched its task and remains Ed25519 signature-verified.

## Response Ladder

| Level | `task_tree` | `mcp_client` (MCP-2) | `outside_caller` (inbound A2A) | `outside_agent` (outbound A2A) |
| --- | --- | --- | --- | --- |
| `observe` | Recorded only; no live block added. | Same. | Same. | Same. |
| `restrict` | Refuses `sends_out` MCP calls, `http_post`, network egress (proxy), new `call_agent` / `call_agents`, outside agent calls, and new child delegations with **no OK possible**; workspace file reads and writes still work. | `sends_out` MCP calls refused (no OK); read-only/internal tools still work. | New messages and tasks refused; running inbound tasks restricted as a task tree. | Outbound calls to that agent refused. |
| `freeze` | Freezes all live cgroups in the whole tree (parent + siblings + children) and kills MCP stdio runtimes; expires pending OKs; cancels outbound A2A calls; collects `/proc` + cgroup + last-20-event evidence. | Live sessions frozen; `tools/list` and `tools/call` return errors. | Running inbound tasks frozen; new messages refused. | Same as `restrict`. |
| `terminate` | Kills the whole tree (`SIGKILL` cgroup processes), expires pending OKs, revokes delegation tokens in the control plane (`verify_chain_tokens` rejects revoked chains). | Client revoked via `revoke_mcp_client` and live sessions stopped. | Caller revoked via `revoke_outside_caller` and running tasks cancelled. | Marked `refused` until an admin re-verifies the agent's card. |

Note: `restrict` means **no OK possible** — an operator cannot bypass it by approving an expansion or flow request.

## Default Response Policy (Versioned)

Policies are stored versioned in `incident_policies` and edited by administrators through `GET`/`PUT /api/governance/incidents/policy` (with a required reason logged to the audit log). Automated rules only **raise** levels, never lower them:

1. `fail_closed_freeze`: Fail-closed freezes (`sensor_exited_early`, `broker_socket_died`, isolation below requirement, unprevented OUTSIDE OS access under `ENFORCE`, `processes_left_after_sensor_exit`, `unix_socket_attempt`, `sensor_events_dropped`, `sensor_unhealthy`) -> severity `critical`, level `freeze`.
2. `repeated_refusals`: 3 refused actions from one subject within 300 s -> severity `medium`, level `restrict`.
3. `mcp_rug_pull`: MCP tool definition changed since approval -> severity `high`, level `restrict` (also sets `rug_pull_restricted` on that MCP server so every tool on that server is refused until an admin re-approves all changed tools).
4. `outside_agent_card_failure`: Card verification or card-hash check failure of an outside agent -> severity `high`, level `restrict`.
5. `label_ceiling_sends_out`: Label-ceiling refusal on a `sends_out` call -> severity `low`, level `observe`.
6. `rate_limit_window`: Outside MCP client or outside caller over its rate/concurrency limit 3 times in 600 s -> severity `medium`, level `restrict`.

## Whole-Tree Freeze, Holding, and Fail-Closed Rules

- **Whole-tree freeze (`C` with `incident_response` enabled)**: Freezing any task freezes the entire task tree (`root_task_id` plus descendants and attached MCP servers), records `origin_task_id` and `trigger_to_frozen_ms`, collects tree evidence (`/proc` PIDs/exes/cmdlines, cgroup memory/PID stats, last 20 events), and holds the frozen cgroup up to `INCIDENT_HOLD_S` (default `900` s) so a person can inspect the incident. If held until `INCIDENT_HOLD_S` expires, processes are killed with `"hold time ended"`, delegation tokens are revoked, and the incident moves to `terminate`.
- **Resuming a freeze**: Only an administrator may lower a response level or resume a freeze. Resuming a non-fail-closed freeze thaws the tree's cgroups and moves the level to `restrict` (never directly to `observe`).
- **Fail-closed freezes cannot be resumed**: Fail-closed freezes (`sensor_exited_early`, `broker_socket_died`, isolation failure, outside OS access under `ENFORCE`, processes left after sensor exit, Unix socket attempt, dropped sensor events, unhealthy sensor) return `409 Conflict` on resume attempts and have no Resume action in the Console.
- **Conditions `A`, `P`, `W` (and evaluation/scale harnesses)**: `incident_response` is disabled in comparison conditions `A`, `P`, and `W` (as well as evaluation/scale harnesses) so baseline runs keep the short `freeze_timeout_s` termination behavior and do not trigger automated ladder escalation during comparison studies.

## Roles

- `admin`, `security_reviewer`, `auditor`: view all incidents; `auditor` is read-only (`403` on mutations).
- `admin`, `security_reviewer`: open manual incidents, acknowledge, assign, add notes, update status, and raise response levels (`reason` required).
- `admin` only: lower response levels, resume non-fail-closed freezes, and update the versioned response policy.
- `developer`, `team_lead`: may only view `task_tree` incidents on their own runs/team; cannot modify incidents (`403`).
