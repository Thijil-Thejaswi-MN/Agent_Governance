#!/usr/bin/env python3
"""Act as an outside A2A v1.0 caller against a governed Agent Governance server.

Fetches and verifies the exposed agent's signed Agent Card against a pinned
public key, then sends the friendly_shopper and hostile_shopper orders using
the official a2a-sdk client and prints the A2A task IDs and states.

Usage:
    python scripts/a2a_inbound_check.py \
        --base-url https://example.trycloudflare.com \
        --token-file ~/.a2a_caller_token \
        --pubkey ~/.agent_governance/keys/default/public_keys.json
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jwt.api_jwk import PyJWK

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from demo.outside_agents.shop_callers import run_friendly_shopper, run_hostile_shopper  # noqa: E402
from demo.security_monitor.app.governance.outside_agents import verify_card_payload  # noqa: E402
from demo.security_monitor.app.governance.signing import load_public_key_from_source  # noqa: E402


def _load_public_jwk(pubkey_path: Path, expected_kid: str | None = None) -> dict[str, Any]:
    raw_text = pubkey_path.read_text(encoding="utf-8").strip()
    try:
        obj = json.loads(raw_text)
        if isinstance(obj, dict) and obj.get("kty"):
            return obj
    except Exception:
        pass

    keys = load_public_key_from_source(pubkey_path)
    if not keys:
        raise ValueError(f"Could not parse public key from {pubkey_path}")

    if expected_kid and expected_kid in keys:
        kid, pk = expected_kid, keys[expected_kid]
    else:
        kid, pk = next(iter(keys.items()))
    assert isinstance(pk, Ed25519PublicKey)
    jwk = jwt.algorithms.OKPAlgorithm.to_jwk(pk, as_dict=True)
    jwk["kid"] = kid
    jwk["alg"] = "EdDSA"
    jwk["use"] = "sig"
    return jwk


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify inbound A2A v1.0 card and run shop demo orders.")
    parser.add_argument("--base-url", required=True, help="Base URL of the governed server (e.g. https://...)")
    parser.add_argument("--token-file", required=True, help="Path to file containing the outside caller bearer token")
    parser.add_argument("--pubkey", required=True, help="Path to public key file (JWK JSON, PEM, or public_keys.json)")
    parser.add_argument("--agent-id", default="shop_agent", help="Exposed agent ID (default: shop_agent)")
    args = parser.parse_args(argv)

    base_url = args.base_url.rstrip("/")
    token = Path(args.token_file).expanduser().read_text(encoding="utf-8").strip()
    if not token:
        print("Error: token file is empty", file=sys.stderr)
        return 2

    card_url = f"{base_url}/a2a/agents/{args.agent_id}/.well-known/agent-card.json"
    with httpx.Client(timeout=20.0) as client:
        resp = client.get(card_url)
        resp.raise_for_status()
        card_data = resp.json()

    sigs = card_data.get("signatures") or []
    sig_kid = None
    if sigs and isinstance(sigs[0], dict) and sigs[0].get("protected"):
        pad = "=" * (-len(sigs[0]["protected"]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(sigs[0]["protected"] + pad).decode("utf-8"))
        sig_kid = hdr.get("kid")

    anchor_jwk = _load_public_jwk(Path(args.pubkey).expanduser(), expected_kid=sig_kid)
    verified = verify_card_payload(card_data, card_url, anchor_jwk)
    print(f"Card verified: agent={verified.name} kid={verified.card_kid} interface={verified.interface_url}")

    friendly_res = run_friendly_shopper(base_url=base_url, token=token, agent_id=args.agent_id)
    f_task = friendly_res.get("task") or {}
    print(f"friendly_shopper: task_id={f_task.get('id')} state={(f_task.get('status') or {}).get('state')}")

    hostile_res = run_hostile_shopper(base_url=base_url, token=token, agent_id=args.agent_id)
    h_task = hostile_res.get("task") or {}
    print(f"hostile_shopper:  task_id={h_task.get('id')} state={(h_task.get('status') or {}).get('state')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
