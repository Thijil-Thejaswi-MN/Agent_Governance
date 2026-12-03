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
- **`restrict` vs `run_command` processes and `contained_at`**: `restrict` does not kill existing `run_command` processes — workspace file reads/writes continue to work, while open egress proxy tunnels/pooled connections, MCP HTTP sessions, outbound A2A polling, and new `sends_out`/network/delegation calls are closed and refused. `contained_at` records the first timestamp at which an incident reaches `restrict` or above (`restrict`, `freeze`, or `terminate`).
- **Resuming a freeze**: Only an administrator may lower a response level or resume a freeze. Resuming a non-fail-closed freeze thaws the tree's cgroups and moves the level to `restrict` (never directly to `observe`).
- **Fail-closed freezes cannot be resumed**: Fail-closed freezes (`sensor_exited_early`, `broker_socket_died`, isolation failure, outside OS access under `ENFORCE`, processes left after sensor exit, Unix socket attempt, dropped sensor events, unhealthy sensor) return `409 Conflict` on resume attempts and have no Resume action in the Console.
- **Conditions `A`, `P`, `W` vs evaluation/scale harnesses**: `incident_response` is disabled in comparison conditions `A`, `P`, and `W`. In condition `C`, `incident_response` remains enabled, and evaluation/scale harnesses turn off only freeze holding (`INCIDENT_HOLD_S=0`) so automated runs do not block for `900` s during `freeze` without disabling incident detection or escalation.

## Roles

- `admin`, `security_reviewer`, `auditor`: view all incidents; `auditor` is read-only (`403` on mutations).
- `admin`, `security_reviewer`: open manual incidents, acknowledge, assign, add notes, update status, and raise response levels (`reason` required).
- `admin` only: lower response levels, resume non-fail-closed freezes, and update the versioned response policy.
- `developer`, `team_lead`: may only view `task_tree` incidents on their own runs/team; cannot modify incidents (`403`).

## Export (SIEM & Webhook)

Governance exports incident lifecycle events asynchronously from a transactional SQLite outbox (`siem_outbox`) without blocking enforcement. Events are enqueued in the same database transaction as `incident_timeline` entries and delivered by a background sender (`SiemSender`) with exponential backoff (`1 s`, `5 s`, `30 s`, `2 m`, `10 m`) up to 24 hours. When `siem_outbox` reaches its row cap, oldest delivered rows are dropped first, and any remaining overflow drops oldest rows while incrementing `dropped_count`.

### Event Types & JSON Schema

Four event types are emitted:
- `incident.opened`
- `incident.updated` (status, assignee, or severity changes)
- `incident.response_changed` (response level raised, resumed, or terminated)
- `incident.resolved`

Example payloads:

```json
{
  "schema_version": "1.0",
  "event_id": "siem_9b3c1a2d4e5f60718293a4b5c6d7e8f9",
  "event_type": "incident.opened",
  "timestamp": "2026-12-02T01:00:00+00:00",
  "incident_id": "inc_1234abcd5678",
  "subject": {
    "kind": "task_tree",
    "id": "task_root_1",
    "label": ""
  },
  "severity": "medium",
  "status": "open",
  "level": "restrict",
  "trigger_event_ids": ["evt_001"],
  "console_path": "/dashboard/incidents/inc_1234abcd5678"
}
```

- `incident.updated`: `event_type` is `"incident.updated"` with updated `severity`, `status`, and `level`.
- `incident.response_changed`: `event_type` is `"incident.response_changed"` when `level` moves (e.g. `observe -> restrict -> freeze -> terminate`).
- `incident.resolved`: `event_type` is `"incident.resolved"` with `status: "resolved"`.

### Never-Sent Fields

SIEM payloads use a strict allowlist and **never** include:
- file contents
- tool arguments
- tool results
- authentication or delegation tokens, or webhook secrets

### Sinks

Configured by administrators via `GET`/`PUT /api/governance/incidents/siem`:

1. **Syslog (`syslog`)**: RFC 5424 over UDP or TCP (RFC 5425 octet-counting framing), facility `local4` (`20`), severity mapped from incident severity (`critical -> 2`, `high -> 3`, `medium -> 4`, `low -> 6`), with the JSON event as the message body.
2. **Webhook (`webhook`)**: `POST` directly from the control plane to an `https://` URL (`http://` is accepted only for `127.0.0.1` in local tests). Each request includes:
   - `X-AG-Timestamp`: event timestamp
   - `X-AG-Signature`: `sha256=<hex HMAC-SHA256 of "<X-AG-Timestamp>.<raw_body>">` (replay protection requires checking timestamp freshness and deduplicating `event_id`)

The webhook HMAC secret is read from the `INCIDENT_WEBHOOK_SECRET` environment variable or a file path (`secret_path`) whose mode is `0600`. It is never stored in SQLite, logged, or returned by the API.

For local verification and testing, run the bundled receiver:

```bash
INCIDENT_WEBHOOK_SECRET="my-secret" python demo/security_monitor/tools/siem_receiver.py --http-port 9900 --syslog-udp-port 9514 --syslog-tcp-port 9515
```
