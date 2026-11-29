"""Explicit control switches for evaluation conditions A, P, W, and C."""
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
    },
}


def get_condition_switches(condition: str | None) -> dict[str, Any]:
    """Returns the control-switch dictionary for the given condition (defaults to C)."""
    key = (condition or "C").strip().upper()
    return dict(CONDITION_SWITCHES.get(key, CONDITION_SWITCHES["C"]))
