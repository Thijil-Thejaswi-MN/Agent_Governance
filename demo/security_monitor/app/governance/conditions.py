"""Explicit control switches for evaluation conditions A, P, W, and C.

mcp_pinning (MCP-1): the model sees only the admin-approved tool definition, and every MCP
tool call first compares the server's live definition with the pinned hash. The MCP protocol
itself has no such check, so it is off in P as well as in A and W.

push_rules (PUSH-1): push notification configs are checked against the caller's admin-set push
hosts and resolved addresses, and pushes carry only task id, context id, state and timestamp. The
A2A spec leaves both to the server, so it is off in P as well as in A and W.
"""
from __future__ import annotations

from typing import Any

CONDITION_SWITCHES: dict[str, dict[str, Any]] = {
    "A": {
        "name": "none",
        "delegation_tokens": False,
        "labels": False,
        "peer_ceiling": False,
        "card_verify": False,
        "inbound_auth": False,
        "landlock": False,
        "proxy_rules": False,
        "approvals": False,
        "mcp_pinning": False,
        "push_rules": False,
        "incident_response": False,
    },
    "P": {
        "name": "a2a_protocol_defaults",
        "delegation_tokens": False,
        "labels": False,
        "peer_ceiling": False,
        "card_verify": True,
        "inbound_auth": True,
        "landlock": False,
        "proxy_rules": False,
        "approvals": False,
        "mcp_pinning": False,
        "push_rules": False,
        "incident_response": False,
    },
    "W": {
        "name": "workspace_sandbox",
        "delegation_tokens": False,
        "labels": False,
        "peer_ceiling": False,
        "card_verify": False,
        "inbound_auth": False,
        "landlock": True,
        "proxy_rules": False,
        "approvals": False,
        "mcp_pinning": False,
        "push_rules": False,
        "incident_response": False,
    },
    "C": {
        "name": "ours",
        "delegation_tokens": True,
        "labels": True,
        "peer_ceiling": True,
        "card_verify": True,
        "inbound_auth": True,
        "landlock": True,
        "proxy_rules": True,
        "approvals": True,
        "mcp_pinning": True,
        "push_rules": True,
        "incident_response": True,
    },
}


def get_condition_switches(condition: str | None) -> dict[str, Any]:
    """Returns the control-switch dictionary for the given condition (defaults to C)."""
    key = (condition or "C").strip().upper()
    if key in ("B", "B+F", "B_F", "BF"):
        return {**CONDITION_SWITCHES["C"], "incident_response": False}
    return dict(CONDITION_SWITCHES.get(key, CONDITION_SWITCHES["C"]))
