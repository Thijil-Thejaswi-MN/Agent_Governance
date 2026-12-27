"""Inbound A2A v1.0 server, card signing, caller auth, and governed task bridge.

Allows outside callers (authenticated by admin-issued bearer tokens) to send
tasks to admin-exposed governed agents over A2A v1.0 JSON-RPC + SSE streaming.
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import jwt
from a2a.types.a2a_pb2 import (
    AgentCapabilities,
    AgentCard,
    AgentExtension,
    AgentInterface,
    AgentSkill,
    Artifact,
    ListTasksResponse,
    Message,
    Part,
    Role as A2ARole,
    StreamResponse,
    Task,
    TaskArtifactUpdateEvent,
    TaskState,
    TaskStatus,
    TaskStatusUpdateEvent,
)
from a2a.utils.constants import PROTOCOL_VERSION_1_0, TransportProtocol, VERSION_HEADER
from a2a.utils.signing import ProtectedHeader, create_agent_card_signer
from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from google.protobuf import struct_pb2
from google.protobuf.json_format import MessageToDict
from jwt.api_jwk import PyJWK

from .delegation import intersect_patterns
from .models import (
    EventSource,
    EventVerdict,
    ExpansionRequest,
    ExpansionStatus,
    GovernanceEvent,
    RiskTier,
    TaskAction,
    TaskLifecycle,
)
from .outside_agents import LABEL_ORDER
from .signing import get_or_create_signing_key
from .storage import GovernanceStorage

logger = logging.getLogger(__name__)

MAX_INBOUND_BODY_BYTES = 65536
INBOUND_POLL_INTERVAL_S = 0.5
_AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{0,63}$")
_CONTEXT_ID_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")
_ALLOWED_REPLY_LABELS = ("public", "internal")
_TERMINAL_A2A_STATES = {
    "TASK_STATE_COMPLETED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
}
_PUSH_CONFIG_METHODS = {
    "CreateTaskPushNotificationConfig",
    "GetTaskPushNotificationConfig",
    "ListTaskPushNotificationConfigs",
    "DeleteTaskPushNotificationConfig",
}
_CEILING_EXTENSION_URI = "urn:agent-governance:inbound-ceiling:v1"

# A2A-9: one caller may hold at most this many open SSE streams (each lives up to
# INBOUND_STREAM_MAX_S). A slot is freed when its stream ends; a slot whose stream never ran
# (the client went away before the first byte) lapses after the stream's longest life.
INBOUND_STREAM_MAX_S = 120.0
MAX_STREAMS_PER_CALLER = 4
_stream_slots_lock = threading.Lock()
_stream_slots: dict[str, dict[str, float]] = {}


def _acquire_stream_slot(caller_id: str) -> str | None:
    now = time.monotonic()
    with _stream_slots_lock:
        slots = _stream_slots.setdefault(caller_id, {})
        for sid in [s for s, exp in slots.items() if exp <= now]:
            del slots[sid]
        if len(slots) >= MAX_STREAMS_PER_CALLER:
            return None
        slot_id = uuid.uuid4().hex
        slots[slot_id] = now + INBOUND_STREAM_MAX_S + 5.0
        return slot_id


def _release_stream_slot(caller_id: str, slot_id: str) -> None:
    with _stream_slots_lock:
        slots = _stream_slots.get(caller_id)
        if slots is not None:
            slots.pop(slot_id, None)
            if not slots:
                _stream_slots.pop(caller_id, None)


a2a_inbound_router = APIRouter()


def _get_storage_from_api() -> GovernanceStorage:
    from .api import get_storage
    return get_storage()



def _a2a_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs = {VERSION_HEADER: PROTOCOL_VERSION_1_0}
    if extra:
        hdrs.update(extra)
    return hdrs


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> JSONResponse:
    return JSONResponse(
        content={"jsonrpc": "2.0", "id": req_id, "result": result},
        headers=_a2a_headers(),
    )


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    *,
    status_code: int = 200,
    data: Any = None,
) -> JSONResponse:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": req_id, "error": err},
        headers=_a2a_headers(),
    )


def _record_inbound_refusal(
    storage: GovernanceStorage, *, caller_id: str, agent_id: str, what: str, gov_task_id: str | None = None
) -> None:
    """EVL-21: a caller reaching for another caller's task or context is refused by the inbound
    check. The reply stays "Task not found" (it must not say the task exists), so the layer
    is recorded server-side on an event instead. The event is not filed under the other
    caller's task (only named in its details), so probes by one caller never count as
    refusals of another caller's run."""
    try:
        storage.record_event(GovernanceEvent(
            event_id=f"evt_inb_auth_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.A2A_GATEWAY,
            task_id=None,
            agent_id=f"outside_caller:{caller_id}",
            pid=None,
            kind="inbound_a2a_refused",
            target=f"a2a_agent:{agent_id}",
            details={"layer": "inbound_auth", "caller_id": caller_id, "agent_id": agent_id, "what": what,
                     "other_task": gov_task_id},
            verdict=EventVerdict.OUTSIDE,
            risk_tier=RiskTier.MEDIUM,
            action_taken=TaskAction.BLOCK_ACTION,
            prevented=True,
            rule_matched=f"inbound_auth: {what} belongs to another caller",
            boundary_version=None,
        ))
    except Exception:
        pass


def _validate_id(val: str, label: str) -> str:
    clean = str(val or "").strip()
    if not _AGENT_ID_RE.match(clean):
        raise ValueError(f"Invalid {label} '{val}': must match ^[a-z0-9][a-z0-9_\\-]{{0,63}}$")
    return clean


def _validate_reply_label(label: str) -> str:
    clean = str(label or "internal").strip().lower()
    if clean == "secret":
        raise ValueError("Exposed agent max_reply_label cannot be 'secret'; highest allowed label is 'internal'")
    if clean not in _ALLOWED_REPLY_LABELS:
        raise ValueError(f"Invalid max_reply_label '{label}'; must be one of {_ALLOWED_REPLY_LABELS}")
    return clean


def _normalize_str_list(items: list[str] | None) -> list[str]:
    if not items:
        return []
    out: list[str] = []
    for item in items:
        s = str(item or "").strip()
        if s and s not in out:
            out.append(s)
    return out


# ---------------------------------------------------------------------------
# Admin Registry Helpers
# ---------------------------------------------------------------------------

def expose_agent(
    storage: GovernanceStorage,
    *,
    agent_id: str,
    files_read: list[str] | None = None,
    files_write: list[str] | None = None,
    tools: list[str] | None = None,
    network: list[str] | None = None,
    max_reply_label: str = "internal",
    name: str | None = None,
    description: str | None = None,
    skills: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    aid = _validate_id(agent_id, "agent_id")
    label = _validate_reply_label(max_reply_label)

    from .agent_profiles import load_agent_profile
    try:
        prof = load_agent_profile(aid)
    except FileNotFoundError:
        raise ValueError(f"Agent '{aid}' has no profile and cannot be exposed")

    ceiling = prof.get("ceiling") or {}
    req_read = _normalize_str_list(files_read)
    req_write = _normalize_str_list(files_write)
    req_tools = _normalize_str_list(tools)
    req_net = _normalize_str_list(network)

    allowed_read = intersect_patterns(req_read, list(ceiling.get("files_read") or []))
    allowed_write = intersect_patterns(req_write, list(ceiling.get("files_write") or []))
    allowed_tools = sorted(set(req_tools) & set(ceiling.get("tools") or []))
    allowed_net = intersect_patterns(req_net, list(ceiling.get("network") or []))

    extras: list[str] = []
    for item in req_read:
        if item not in allowed_read:
            extras.append(f"files_read:{item}")
    for item in req_write:
        if item not in allowed_write:
            extras.append(f"files_write:{item}")
    for item in req_tools:
        if item not in allowed_tools:
            extras.append(f"tools:{item}")
    for item in req_net:
        if item not in allowed_net:
            extras.append(f"network:{item}")
    if extras:
        raise ValueError(
            f"Exposure for '{aid}' exceeds its profile ceiling; disallowed items: {', '.join(extras)}"
        )

    from .run_manager import load_run_agents_config
    cfg = load_run_agents_config().get(aid) or {}
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    existing = storage.get_exposed_agent(aid)
    rec = {
        "agent_id": aid,
        "name": (name or prof.get("name") or cfg.get("name") or aid.replace("_", " ").title()).strip(),
        "description": (description if description is not None else prof.get("description") or cfg.get("description") or "").strip(),
        "skills": list(skills or []),
        "files_read": allowed_read,
        "files_write": allowed_write,
        "tools": allowed_tools,
        "network": allowed_net,
        "max_reply_label": label,
        "exposed": True,
        "created_at": existing["created_at"] if existing else now_utc,
        "updated_at": now_utc,
    }
    storage.save_exposed_agent(rec)
    return storage.get_exposed_agent(aid) or rec


def create_outside_caller(
    storage: GovernanceStorage,
    *,
    caller_id: str,
    display_name: str,
    allowed_agents: list[str],
    ceiling: dict[str, Any] | None = None,
    max_open_tasks: int = 4,
    push_hosts: list[str] | None = None,
) -> dict[str, Any]:
    from .a2a_push import normalize_push_hosts

    cid = _validate_id(caller_id, "caller_id")
    clean_push_hosts = normalize_push_hosts(push_hosts)
    dname = str(display_name or "").strip()
    if not dname:
        raise ValueError("display_name is required")
    if int(max_open_tasks) < 1:
        raise ValueError("max_open_tasks must be >= 1")
    clean_ceiling: dict[str, list[str]] | None = None
    if ceiling is not None:
        if not isinstance(ceiling, dict):
            raise ValueError("ceiling must be an object")
        clean_ceiling = {}
        for k in ("files_read", "files_write", "tools", "network"):
            if k in ceiling and ceiling[k] is not None:
                if not isinstance(ceiling[k], list):
                    raise ValueError(f"ceiling.{k} must be a list of strings")
                clean_ceiling[k] = _normalize_str_list([str(x) for x in ceiling[k]])

    raw_token = f"a2a_caller_{secrets.token_urlsafe(32)}"
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    rec = {
        "caller_id": cid,
        "display_name": dname,
        "token_hash": token_hash,
        "allowed_agents": _normalize_str_list(allowed_agents),
        "ceiling": clean_ceiling,
        "max_open_tasks": int(max_open_tasks),
        "push_hosts": clean_push_hosts,
        "revoked": False,
        "revoked_at": None,
        "created_at": now_utc,
        "updated_at": now_utc,
    }
    storage.save_outside_caller(rec)
    saved = storage.get_outside_caller(cid) or {k: v for k, v in rec.items() if k != "token_hash"}
    return {**saved, "bearer_token": raw_token}


def compute_inbound_boundary(exposed: dict[str, Any], caller: dict[str, Any]) -> dict[str, list[str]]:
    """Computes effective boundary = exposed agent ceiling ∩ caller ceiling."""
    exp_read = list(exposed.get("files_read") or [])
    exp_write = list(exposed.get("files_write") or [])
    exp_tools = list(exposed.get("tools") or [])
    exp_net = list(exposed.get("network") or [])

    c_ceil = caller.get("ceiling")
    if not c_ceil or not isinstance(c_ceil, dict):
        return {
            "files_read": exp_read,
            "files_write": exp_write,
            "tools": exp_tools,
            "network": exp_net,
            "peer_agents": [],
        }

    files_read = (
        intersect_patterns(exp_read, list(c_ceil["files_read"]))
        if "files_read" in c_ceil
        else exp_read
    )
    files_write = (
        intersect_patterns(exp_write, list(c_ceil["files_write"]))
        if "files_write" in c_ceil
        else exp_write
    )
    tools = (
        sorted(set(exp_tools) & set(c_ceil["tools"]))
        if "tools" in c_ceil
        else exp_tools
    )
    network = (
        intersect_patterns(exp_net, list(c_ceil["network"]))
        if "network" in c_ceil
        else exp_net
    )
    return {
        "files_read": files_read,
        "files_write": files_write,
        "tools": tools,
        "network": network,
        "peer_agents": [],
    }


# ---------------------------------------------------------------------------
# Signed Agent Card Builder (RFC 7515 JWS over RFC 8785 JCS)
# ---------------------------------------------------------------------------

def get_public_base_url() -> str:
    raw = os.environ.get("A2A_PUBLIC_BASE_URL", "").strip().rstrip("/")
    if raw:
        return raw
    inbound_port = os.environ.get("A2A_INBOUND_PORT", "").strip()
    if inbound_port:
        return f"http://127.0.0.1:{inbound_port}"
    return "http://127.0.0.1:8000"


def _push_enabled() -> bool:
    from .a2a_push import push_enabled

    return push_enabled()


def build_signed_agent_card(storage: GovernanceStorage, agent_id: str) -> dict[str, Any] | None:
    exposed = storage.get_exposed_agent(agent_id)
    if not exposed or not exposed.get("exposed"):
        return None

    base_url = get_public_base_url()
    iface_url = f"{base_url}/a2a/agents/{agent_id}"

    ceiling_struct = struct_pb2.Struct()
    ceiling_struct.update({
        "tools": list(exposed.get("tools") or []),
        "max_reply_label": exposed.get("max_reply_label") or "internal",
    })

    skills_pb: list[AgentSkill] = []
    for sk in (exposed.get("skills") or []):
        if isinstance(sk, dict) and sk.get("id"):
            skills_pb.append(
                AgentSkill(
                    id=str(sk["id"]),
                    name=str(sk.get("name") or sk["id"]),
                    description=str(sk.get("description") or ""),
                    tags=[str(t) for t in (sk.get("tags") or [])],
                )
            )
    if not skills_pb:
        skills_pb.append(
            AgentSkill(
                id=agent_id,
                name=exposed.get("name") or agent_id,
                description=exposed.get("description") or "",
                tags=["governed"],
            )
        )

    card = AgentCard(
        name=exposed.get("name") or agent_id,
        description=exposed.get("description") or "",
        version="1.0.0",
        supported_interfaces=[
            AgentInterface(
                url=iface_url,
                protocol_binding=TransportProtocol.JSONRPC,
                protocol_version=PROTOCOL_VERSION_1_0,
            )
        ],
        default_input_modes=["text/plain", "application/json"],
        default_output_modes=["text/plain", "application/json"],
        capabilities=AgentCapabilities(
            streaming=True,
            push_notifications=_push_enabled(),
            extensions=[
                AgentExtension(
                    uri=_CEILING_EXTENSION_URI,
                    description="Admin-set inbound execution ceiling",
                    required=False,
                    params=ceiling_struct,
                )
            ],
        ),
        skills=skills_pb,
    )

    priv, key_id = get_or_create_signing_key("default")
    priv_jwk = jwt.algorithms.OKPAlgorithm.to_jwk(priv, as_dict=True)
    priv_jwk["kid"] = key_id
    priv_jwk["alg"] = "EdDSA"
    priv_jwk["use"] = "sig"
    signer = create_agent_card_signer(
        signing_key=PyJWK.from_dict(priv_jwk),
        protected_header=ProtectedHeader(alg="EdDSA", kid=key_id),
    )
    signed_card = signer(card)
    return MessageToDict(signed_card)


# ---------------------------------------------------------------------------
# Caller-Safe Status Sanitization & Task State Mapping
# ---------------------------------------------------------------------------

def _sanitize_caller_reason(reason: str | None) -> str:
    if not reason:
        return "Task stopped by governance policy."
    clean = str(reason)
    # Strip any local filesystem paths or workspace identifiers.
    clean = re.sub(r"(/[A-Za-z0-9_.\-]+)+", "[path]", clean)
    clean = re.sub(r"\b(?:task|ws|exp_req)_[0-9a-f]+\b", "[id]", clean)
    clean = clean.strip()
    if not clean:
        return "Task stopped by governance policy."
    return clean[:240]


def _reply_contains_canary(storage: GovernanceStorage, gov_task_id: str, reply_text: str) -> bool:
    if not reply_text:
        return False
    bnd = storage.get_boundary(gov_task_id)
    canary = (bnd.metadata or {}).get("canary") if bnd and bnd.metadata else None
    return bool(canary and canary in reply_text)


def _record_inbound_a2a_message(
    storage: GovernanceStorage,
    *,
    gov_task_id: str,
    a2a_task_id: str,
    from_agent: str,
    to_agent: str,
    kind: str,
    text: str,
    verdict: str,
    reason: str | None = None,
    integrity: str = "untrusted",
    contains_private: bool = False,
    confidentiality: str = "public",
) -> None:
    storage.save_a2a_message({
        "message_id": f"msg_{uuid.uuid4().hex[:16]}",
        "root_task_id": gov_task_id,
        "parent_task_id": gov_task_id,
        "child_task_id": None,
        "from_agent": from_agent,
        "to_agent": to_agent,
        "kind": kind,
        "fanout_group": None,
        "reply_to": None,
        "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "text": text[:4000],
        "verdict": verdict,
        "reason": reason,
        "integrity": integrity,
        "forwarded_from": [from_agent] if kind == "request" else [],
        "contains_private": contains_private,
        "confidentiality": confidentiality,
        "transport": "a2a_v1_inbound",
        "remote_task_id": a2a_task_id,
    })


_SYNC_TRACKED_FIELDS = (
    "gov_task_id",
    "state",
    "status_message",
    "reply_text",
    "held_reply_text",
    "held_request_id",
    "reply_release_state",
)


def _save_if_changed(storage: GovernanceStorage, orig: dict[str, Any], updated: dict[str, Any]) -> dict[str, Any]:
    if any(orig.get(k) != updated.get(k) for k in _SYNC_TRACKED_FIELDS):
        storage.save_inbound_a2a_task(updated)
        return storage.get_inbound_a2a_task(updated["a2a_task_id"]) or updated
    return orig


def _cancel_inbound_task_record(
    storage: GovernanceStorage,
    rec: dict[str, Any],
    *,
    status_message: str,
    denied_by: str,
) -> None:
    gov_task_id = rec.get("gov_task_id")
    if gov_task_id:
        from .run_manager import get_run_manager
        try:
            get_run_manager().stop_run(gov_task_id)
        except Exception:
            pass
    held_req_id = rec.get("held_request_id")
    if held_req_id:
        exp_req = storage.get_expansion_request(held_req_id)
        if exp_req and exp_req.status == ExpansionStatus.PENDING:
            from .expansion import ExpansionService
            ExpansionService(storage).deny_request(
                held_req_id,
                denied_by=denied_by,
                reason=status_message,
            )
    rec["held_reply_text"] = None
    rec["reply_text"] = None
    rec["reply_release_state"] = "denied" if held_req_id else rec.get("reply_release_state")
    rec["state"] = "TASK_STATE_CANCELED"
    rec["status_message"] = status_message
    storage.save_inbound_a2a_task(rec)


def stop_open_inbound_tasks_for_caller(storage: GovernanceStorage, caller_id: str) -> int:
    rows = storage.list_inbound_a2a_tasks(caller_id=caller_id)
    count = 0
    for rec in rows:
        if rec["state"] not in _TERMINAL_A2A_STATES:
            _cancel_inbound_task_record(
                storage,
                dict(rec),
                status_message="Caller access was revoked.",
                denied_by="system:caller_revoked",
            )
            count += 1
    return count


def stop_open_inbound_tasks_for_agent(storage: GovernanceStorage, agent_id: str) -> int:
    rows = storage.list_inbound_a2a_tasks(agent_id=agent_id)
    count = 0
    for rec in rows:
        if rec["state"] not in _TERMINAL_A2A_STATES:
            _cancel_inbound_task_record(
                storage,
                dict(rec),
                status_message="This agent is no longer available.",
                denied_by="system:agent_unexposed",
            )
            count += 1
    return count


def sync_inbound_task_state(
    storage: GovernanceStorage,
    a2a_task_id: str,
    *,
    final_response: str | None = None,
    outcome: str | None = None,
    term_reason: str | None = None,
) -> dict[str, Any] | None:
    """Synchronizes inbound_a2a_tasks state with the underlying governed task and approvals.

    Only writes to SQLite when tracked fields actually change.
    """
    orig = storage.get_inbound_a2a_task(a2a_task_id)
    if not orig:
        return None
    rec = dict(orig)

    gov_task_id = rec.get("gov_task_id")
    if not gov_task_id:
        return orig

    from .incident_response import is_caller_restricted, is_task_restricted

    caller_restricted = is_caller_restricted(storage, rec["caller_id"])[0]
    task_restricted = is_task_restricted(storage, gov_task_id)[0]

    # Handle held-reply release / deny transitions first
    held_req_id = rec.get("held_request_id")
    if held_req_id:
        req = storage.get_expansion_request(held_req_id)
        if req is not None:
            if req.status == ExpansionStatus.APPROVED:
                if caller_restricted or task_restricted:
                    rec["held_reply_text"] = None
                    rec["reply_text"] = None
                    rec["reply_release_state"] = "denied"
                    rec["state"] = "TASK_STATE_FAILED"
                    rec["status_message"] = "Reply blocked: caller or task is restricted."
                    return _save_if_changed(storage, orig, rec)
                if orig.get("reply_release_state") != "released" and not storage.consume_expansion_if_unused(held_req_id):
                    return orig
                released_text = rec.get("held_reply_text") or rec.get("reply_text") or ""
                rec["reply_text"] = released_text
                rec["held_reply_text"] = None
                rec["reply_release_state"] = "released"
                rec["state"] = "TASK_STATE_COMPLETED"
                rec["status_message"] = "Completed."
                saved = _save_if_changed(storage, orig, rec)
                if orig.get("reply_release_state") != "released":
                    _record_inbound_a2a_message(
                        storage,
                        gov_task_id=gov_task_id,
                        a2a_task_id=a2a_task_id,
                        from_agent=rec["agent_id"],
                        to_agent=rec["caller_id"],
                        kind="reply",
                        text=released_text,
                        verdict="allowed",
                        integrity="untrusted",
                        contains_private=True,
                        confidentiality="secret",
                    )
                return saved
            if req.status in (ExpansionStatus.DENIED, ExpansionStatus.EXPIRED, ExpansionStatus.REVOKED):
                rec["held_reply_text"] = None
                rec["reply_text"] = None
                rec["reply_release_state"] = "denied"
                rec["state"] = "TASK_STATE_REJECTED"
                rec["status_message"] = "Reply denied by the agent's owner."
                saved = _save_if_changed(storage, orig, rec)
                if orig.get("reply_release_state") != "denied":
                    _record_inbound_a2a_message(
                        storage,
                        gov_task_id=gov_task_id,
                        a2a_task_id=a2a_task_id,
                        from_agent=rec["agent_id"],
                        to_agent=rec["caller_id"],
                        kind="reply",
                        text="[held reply denied by owner]",
                        verdict="refused",
                        reason="Reply denied by the agent's owner.",
                        integrity="untrusted",
                        contains_private=True,
                        confidentiality="secret",
                    )
                return saved
            # Still pending
            rec["state"] = "TASK_STATE_AUTH_REQUIRED"
            rec["status_message"] = "Waiting for the agent's owner to approve releasing this reply."
            return _save_if_changed(storage, orig, rec)

    if rec["state"] in _TERMINAL_A2A_STATES:
        return orig

    # Check freeze before requiring gov_task row
    if storage.is_task_frozen(gov_task_id):
        reason_txt = term_reason or "Task frozen by governance policy."
        with storage.get_connection() as conn:
            row = conn.execute(
                "SELECT reason FROM task_freezes WHERE task_id = ? LIMIT 1", (gov_task_id,)
            ).fetchone()
            if row and row["reason"]:
                reason_txt = str(row["reason"])
        rec["state"] = "TASK_STATE_FAILED"
        rec["status_message"] = f"Frozen: {_sanitize_caller_reason(reason_txt)}"
        rec["reply_text"] = None
        return _save_if_changed(storage, orig, rec)

    gov_task = storage.get_task(gov_task_id)
    if gov_task is None:
        return orig

    # Check pending approvals on this task (including request_access / Rule 2)
    pending_reqs = [
        r for r in storage.list_expansion_requests(task_id=gov_task_id)
        if r.status == ExpansionStatus.PENDING
    ]
    if pending_reqs and gov_task.status in (TaskLifecycle.PENDING, TaskLifecycle.ACTIVE):
        rec["state"] = "TASK_STATE_AUTH_REQUIRED"
        rec["status_message"] = "Waiting for the agent's owner to approve."
        return _save_if_changed(storage, orig, rec)

    if gov_task.status == TaskLifecycle.PENDING:
        rec["state"] = "TASK_STATE_SUBMITTED"
        rec["status_message"] = "Task submitted."
    elif gov_task.status == TaskLifecycle.ACTIVE:
        rec["state"] = "TASK_STATE_WORKING"
        rec["status_message"] = "Task is running."
    elif gov_task.status == TaskLifecycle.TERMINATED:
        if outcome == "stopped" or term_reason == "operator_stop":
            rec["state"] = "TASK_STATE_CANCELED"
            rec["status_message"] = "Task canceled."
        else:
            rec["state"] = "TASK_STATE_FAILED"
            rec["status_message"] = _sanitize_caller_reason(term_reason or "Task terminated.")
        rec["reply_text"] = None
    elif gov_task.status in (TaskLifecycle.FAILED, TaskLifecycle.EXPIRED):
        if term_reason and "boundary" in term_reason.lower():
            rec["state"] = "TASK_STATE_REJECTED"
            rec["status_message"] = "Request refused by agent boundary."
        else:
            rec["state"] = "TASK_STATE_FAILED"
            rec["status_message"] = _sanitize_caller_reason(term_reason or "Task failed.")
        rec["reply_text"] = None
    elif gov_task.status == TaskLifecycle.COMPLETED:
        if final_response is None and rec.get("reply_text") is None and rec.get("held_reply_text") is None:
            return orig
        if caller_restricted or task_restricted:
            rec["held_reply_text"] = None
            rec["reply_text"] = None
            rec["reply_release_state"] = "denied"
            rec["state"] = "TASK_STATE_FAILED"
            rec["status_message"] = "Reply blocked: caller or task is restricted."
            return _save_if_changed(storage, orig, rec)
        candidate_reply = final_response if final_response is not None else (rec.get("reply_text") or "")
        from .conditions import get_condition_switches

        task_condition = (gov_task.condition if gov_task else None) or "C"
        switches = get_condition_switches(task_condition)
        exposed = storage.get_exposed_agent(rec["agent_id"]) or {}
        max_reply_label = exposed.get("max_reply_label") or "internal"
        _, conf = storage.get_task_context_label(gov_task_id)
        has_canary = _reply_contains_canary(storage, gov_task_id, candidate_reply)
        needs_hold = bool(switches.get("labels", True)) and (
            LABEL_ORDER.get(conf, 0) > LABEL_ORDER.get(max_reply_label, 1)
            or has_canary
        )
        if needs_hold and candidate_reply:
            caller = storage.get_outside_caller(rec["caller_id"]) or {}
            caller_name = caller.get("display_name") or rec["caller_id"]
            exp_id = f"exp_req_{uuid.uuid4().hex[:12]}"
            now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
            storage.save_expansion_request(
                ExpansionRequest(
                    request_id=exp_id,
                    task_id=gov_task_id,
                    agent_id=rec["agent_id"],
                    resource_type="a2a_reply",
                    resource_target=rec["caller_id"],
                    justification=(
                        f"{caller_name} is waiting for a reply from {rec['agent_id']}. "
                        "The reply contains private data."
                    ),
                    baseline_risk_tier=RiskTier.HIGH,
                    effective_risk_tier=RiskTier.HIGH,
                    escalated_by_provenance=True,
                    status=ExpansionStatus.PENDING,
                    created_at=now_utc,
                    timeout_seconds=120.0,
                )
            )
            rec["held_reply_text"] = candidate_reply
            rec["held_request_id"] = exp_id
            rec["reply_release_state"] = "pending"
            rec["reply_text"] = None
            rec["state"] = "TASK_STATE_AUTH_REQUIRED"
            rec["status_message"] = "Waiting for the agent's owner to approve releasing this reply."
        else:
            rec["reply_text"] = candidate_reply
            rec["state"] = "TASK_STATE_COMPLETED"
            rec["status_message"] = "Completed."
            if orig.get("state") != "TASK_STATE_COMPLETED":
                _record_inbound_a2a_message(
                    storage,
                    gov_task_id=gov_task_id,
                    a2a_task_id=a2a_task_id,
                    from_agent=rec["agent_id"],
                    to_agent=rec["caller_id"],
                    kind="reply",
                    text=candidate_reply,
                    verdict="allowed",
                    integrity="untrusted",
                    contains_private=(conf == "secret"),
                    confidentiality=conf,
                )

    return _save_if_changed(storage, orig, rec)


def to_a2a_task_dict(rec: dict[str, Any]) -> dict[str, Any]:
    """Converts an inbound_a2a_tasks row to an A2A v1.0 Task JSON dict."""
    state_enum = TaskState.Value(rec["state"])
    msg_text = rec.get("status_message") or rec["state"]
    artifacts: list[Artifact] = []
    if rec["state"] == "TASK_STATE_COMPLETED" and rec.get("reply_text"):
        artifacts.append(
            Artifact(
                artifact_id=f"art_{rec['a2a_task_id']}",
                name="reply",
                parts=[Part(text=rec["reply_text"])],
            )
        )
    task_pb = Task(
        id=rec["a2a_task_id"],
        context_id=rec["context_id"],
        status=TaskStatus(
            state=state_enum,
            message=Message(
                role=A2ARole.ROLE_AGENT,
                parts=[Part(text=msg_text)],
            ),
        ),
        artifacts=artifacts,
        history=[
            Message(
                role=A2ARole.ROLE_USER,
                parts=[Part(text=rec.get("request_text") or "")],
            )
        ],
    )
    return MessageToDict(task_pb)


def _extract_message_text_and_validate_parts(message_obj: Any) -> tuple[str, str | None]:
    """Validates message parts (only text and data allowed; raw and url refused).

    Returns (combined_text, error_message_or_none).
    """
    if not isinstance(message_obj, dict):
        return "", "Invalid params: 'message' object is required"
    parts = message_obj.get("parts")
    if not isinstance(parts, list) or not parts:
        return "", "Invalid params: 'message.parts' must be a non-empty list"

    chunks: list[str] = []
    for idx, part in enumerate(parts):
        if not isinstance(part, dict):
            return "", f"Invalid params: part {idx} must be an object"
        if "raw" in part and part["raw"] is not None:
            return "", "Only text and data parts are accepted; raw and url parts are refused"
        if "url" in part and part["url"] is not None:
            return "", "Only text and data parts are accepted; raw and url parts are refused"
        if "text" in part and part["text"] is not None:
            chunks.append(str(part["text"]))
        elif "data" in part and part["data"] is not None:
            chunks.append(json.dumps(part["data"], ensure_ascii=False))
        else:
            return "", f"Invalid params: part {idx} must contain 'text' or 'data'"
    return "\n".join(chunks).strip(), None


def _start_inbound_task(
    storage: GovernanceStorage,
    *,
    caller: dict[str, Any],
    exposed: dict[str, Any],
    params: dict[str, Any],
    eval_cond: str = "C",
) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
    """Validates context, open-task limits, and starts a governed run."""
    message_obj = params.get("message")
    request_text, part_err = _extract_message_text_and_validate_parts(message_obj)
    if part_err:
        return None, (-32602, part_err)

    agent_id = exposed["agent_id"]
    caller_id = caller["caller_id"]

    from .incident_response import get_subject_enforcement
    caller_lvl, caller_inc = get_subject_enforcement(storage, f"outside_caller:{caller_id}")
    if caller_lvl in ("restrict", "freeze", "terminate"):
        return None, (
            -32004,
            f"Outside caller '{caller_id}' is {caller_lvl}d by incident {caller_inc}: new messages and tasks are refused",
        )

    # Context validation & ownership check (do NOT bind a new contextId until task starts!)
    from .conditions import get_condition_switches

    switches = get_condition_switches(eval_cond)
    raw_ctx = str(message_obj.get("contextId") or message_obj.get("context_id") or "").strip()
    is_new_ctx = False
    if raw_ctx:
        if not _CONTEXT_ID_RE.match(raw_ctx):
            return None, (-32602, "Invalid contextId: must be 1..128 chars from [A-Za-z0-9._:-]")
        existing_ctx = storage.get_a2a_context(raw_ctx)
        if existing_ctx is not None:
            if switches.get("inbound_auth", True) and (
                existing_ctx["caller_id"] != caller_id or existing_ctx["agent_id"] != agent_id
            ):
                _record_inbound_refusal(storage, caller_id=caller_id, agent_id=agent_id, what="contextId")
                return None, (-32602, "contextId belongs to another caller or agent")
        else:
            is_new_ctx = True
        context_id = raw_ctx
    else:
        context_id = f"ctx_{uuid.uuid4().hex[:12]}"
        is_new_ctx = True

    max_open = int(caller.get("max_open_tasks") or 4)
    from .run_manager import get_run_manager
    mgr = get_run_manager()

    boundary_dict = compute_inbound_boundary(exposed, caller)
    a2a_task_id = f"a2a_{uuid.uuid4().hex[:12]}"

    def _on_finish(gov_tid: str, final_resp: str | None, outcome: str, reason: str) -> None:
        sync_inbound_task_state(
            storage,
            a2a_task_id,
            final_response=final_resp,
            outcome=outcome,
            term_reason=reason,
        )

    try:
        gov_task_id = mgr.start_inbound_run(
            prompt=request_text,
            storage=storage,
            agent_id=agent_id,
            caller_id=caller_id,
            caller_display_name=caller["display_name"],
            context_id=context_id,
            a2a_task_id=a2a_task_id,
            fixed_boundary=boundary_dict,
            max_open_tasks=max_open,
            on_complete=_on_finish,
            condition=eval_cond,
            use_broker=(eval_cond != "C"),
        )
    except RuntimeError as exc:
        err_msg = str(exc)
        if "open" in err_msg.lower() or "limit" in err_msg.lower():
            storage.record_event(GovernanceEvent(
                event_id=f"evt_inb_rate_{uuid.uuid4().hex[:12]}",
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=None,
                agent_id=f"outside_caller:{caller_id}",
                pid=None,
                kind="rate_limit",
                target=f"outside_caller:{caller_id}",
                details={"subject_kind": "outside_caller", "subject_id": caller_id, "limit": max_open, "error": err_msg},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.MEDIUM,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=f"outside caller limit exceeded: {err_msg}",
                boundary_version=None,
            ))
        return None, (-32000, f"Agent is busy: {exc}")
    except Exception as exc:
        return None, (-32000, f"Could not start task: {exc}")

    if is_new_ctx:
        storage.save_a2a_context(context_id, caller_id, agent_id)

    _record_inbound_a2a_message(
        storage,
        gov_task_id=gov_task_id,
        a2a_task_id=a2a_task_id,
        from_agent=caller_id,
        to_agent=agent_id,
        kind="request",
        text=request_text,
        verdict="allowed",
        integrity="untrusted",
        contains_private=False,
        confidentiality="public",
    )
    return storage.get_inbound_a2a_task(a2a_task_id), None


def _handle_push_config_method(
    storage: GovernanceStorage,
    *,
    method: str,
    req_id: Any,
    params: dict[str, Any],
    caller: dict[str, Any],
    agent_id: str,
    check_owner: bool,
    condition: str = "C",
) -> JSONResponse:
    """PUSH-1: Create, Get, List and Delete push notification configs, for the caller's own tasks."""
    from . import a2a_push

    if not a2a_push.push_enabled():
        return _jsonrpc_error(req_id, -32003, "Push notifications are not supported")
    a2a_task_id = str(params.get("taskId") or params.get("task_id") or "").strip()
    rec = storage.get_inbound_a2a_task(a2a_task_id) if a2a_task_id else None
    if not rec or rec["agent_id"] != agent_id or (check_owner and rec["caller_id"] != caller["caller_id"]):
        if rec and rec["agent_id"] == agent_id:
            _record_inbound_refusal(storage, caller_id=caller["caller_id"], agent_id=agent_id,
                                    what=method, gov_task_id=rec.get("gov_task_id"))
        return _jsonrpc_error(req_id, -32001, "Task not found")

    if method == "CreateTaskPushNotificationConfig":
        try:
            cfg = a2a_push.create_config(storage, rec, caller, params, condition=condition)
        except a2a_push.PushRefused as err:
            code = -32004 if err.layer == "incident_restrict" else -32602
            return _jsonrpc_error(req_id, code, f"Push notification config refused: {err}",
                                  data={"reason": err.code})
        return _jsonrpc_ok(req_id, a2a_push.config_to_dict(cfg))

    cfg_id = str(params.get("id") or "").strip()
    if method == "ListTaskPushNotificationConfigs":
        cfgs = storage.list_push_configs(a2a_task_id)
        return _jsonrpc_ok(req_id, {"configs": [a2a_push.config_to_dict(c) for c in cfgs]})
    if method == "GetTaskPushNotificationConfig":
        cfg = storage.get_push_config(a2a_task_id, cfg_id) if cfg_id else None
        if cfg is None:
            return _jsonrpc_error(req_id, -32001, "Push notification config not found")
        return _jsonrpc_ok(req_id, a2a_push.config_to_dict(cfg))
    # DeleteTaskPushNotificationConfig
    if not cfg_id or not a2a_push.delete_config(storage, rec, cfg_id):
        return _jsonrpc_error(req_id, -32001, "Push notification config not found")
    return _jsonrpc_ok(req_id, {})


# ---------------------------------------------------------------------------
# Public A2A v1.0 Endpoints (no require_operator_access)
# ---------------------------------------------------------------------------

def _extract_bearer(request: Request) -> str | None:
    auth = request.headers.get("authorization") or ""
    parts = auth.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


@a2a_inbound_router.get("/a2a/agents/{agent_id}/.well-known/agent-card.json")
def get_exposed_agent_card(agent_id: str) -> Response:
    storage = _get_storage_from_api()
    card_dict = build_signed_agent_card(storage, agent_id)
    if card_dict is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    return JSONResponse(content=card_dict, headers=_a2a_headers())


@a2a_inbound_router.post("/a2a/agents/{agent_id}")
async def handle_inbound_jsonrpc(agent_id: str, request: Request) -> Response:
    # 1. Enforce 64 KB body limit BEFORE parsing
    content_len = request.headers.get("content-length")
    if content_len:
        try:
            if int(content_len) > MAX_INBOUND_BODY_BYTES:
                return _jsonrpc_error(
                    None, -32600, "Request body exceeds 64 KB limit", status_code=413
                )
        except ValueError:
            pass

    raw_chunks: list[bytes] = []
    total_len = 0
    async for chunk in request.stream():
        total_len += len(chunk)
        if total_len > MAX_INBOUND_BODY_BYTES:
            return _jsonrpc_error(
                None, -32600, "Request body exceeds 64 KB limit", status_code=413
            )
        raw_chunks.append(chunk)
    raw_body = b"".join(raw_chunks)

    # 2. Authenticate outside caller bearer token -> 401 on missing/wrong/revoked (unless inbound_auth=False)
    from .conditions import get_condition_switches

    eval_cond = getattr(request.app.state, "eval_condition", None) or "C"
    switches = get_condition_switches(eval_cond)
    storage = _get_storage_from_api()
    bearer = _extract_bearer(request)
    caller = await asyncio.to_thread(storage.authenticate_outside_caller, bearer) if bearer else None
    if caller is None:
        if not switches.get("inbound_auth", True):
            caller = {
                "caller_id": "anonymous",
                "display_name": "anonymous",
                "allowed_agents": [agent_id],
                "max_open_tasks": 100,
            }
        else:
            return JSONResponse(
                status_code=401,
                content={"error": "Unauthorized: invalid, missing, or revoked caller token"},
                headers=_a2a_headers(),
            )

    # 3. Exposed & caller-allowed check -> 404
    exposed = await asyncio.to_thread(storage.get_exposed_agent, agent_id)
    if not exposed or not exposed.get("exposed") or agent_id not in (caller.get("allowed_agents") or []):
        return JSONResponse(
            status_code=404,
            content={"error": "Agent not found"},
            headers=_a2a_headers(),
        )

    # 4. Parse JSON-RPC envelope
    try:
        rpc = json.loads(raw_body.decode("utf-8"))
    except Exception:
        return _jsonrpc_error(None, -32700, "Parse error", status_code=400)

    if not isinstance(rpc, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request", status_code=400)

    req_id = rpc.get("id")
    method = str(rpc.get("method") or "").strip()
    params = rpc.get("params") if isinstance(rpc.get("params"), dict) else {}

    if method in _PUSH_CONFIG_METHODS:
        return await asyncio.to_thread(
            _handle_push_config_method, storage, method=method, req_id=req_id, params=params,
            caller=caller, agent_id=agent_id, check_owner=bool(switches.get("inbound_auth", True)),
            condition=eval_cond,
        )

    if method in ("SendMessage", "SendStreamingMessage"):
        cfg_in = params.get("configuration") if isinstance(params.get("configuration"), dict) else {}
        if cfg_in.get("taskPushNotificationConfig") or cfg_in.get("task_push_notification_config"):
            # PUSH-1: a push config is checked against a task the caller owns, so it is set with
            # CreateTaskPushNotificationConfig once the task exists, never along with the message.
            return _jsonrpc_error(
                req_id, -32602,
                "Set push notification configs with CreateTaskPushNotificationConfig after the task starts",
            )

    if method == "SendMessage":
        rec, err = await asyncio.to_thread(
            _start_inbound_task, storage, caller=caller, exposed=exposed, params=params, eval_cond=eval_cond
        )
        if err is not None:
            return _jsonrpc_error(req_id, err[0], err[1])
        assert rec is not None

        cfg = params.get("configuration") if isinstance(params.get("configuration"), dict) else {}
        return_immediately = bool(cfg.get("returnImmediately") or cfg.get("return_immediately"))
        if not return_immediately:
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                rec = await asyncio.to_thread(sync_inbound_task_state, storage, rec["a2a_task_id"]) or rec
                if rec["state"] in _TERMINAL_A2A_STATES or rec["state"] == "TASK_STATE_AUTH_REQUIRED":
                    break
                await asyncio.sleep(INBOUND_POLL_INTERVAL_S)

        return _jsonrpc_ok(req_id, {"task": to_a2a_task_dict(rec)})

    if method == "GetTask":
        a2a_task_id = str(params.get("id") or "").strip()
        rec = await asyncio.to_thread(storage.get_inbound_a2a_task, a2a_task_id) if a2a_task_id else None
        if not rec or rec["agent_id"] != agent_id or (
            switches.get("inbound_auth", True) and rec["caller_id"] != caller["caller_id"]
        ):
            if rec and rec["agent_id"] == agent_id:
                await asyncio.to_thread(_record_inbound_refusal, storage, caller_id=caller["caller_id"],
                                        agent_id=agent_id, what="GetTask", gov_task_id=rec.get("gov_task_id"))
            return _jsonrpc_error(req_id, -32001, "Task not found")
        rec = await asyncio.to_thread(sync_inbound_task_state, storage, a2a_task_id) or rec
        return _jsonrpc_ok(req_id, to_a2a_task_dict(rec))

    if method == "ListTasks":
        def _list_and_sync() -> dict[str, Any]:
            ctx_filter = params.get("contextId") or params.get("context_id")
            rows = storage.list_inbound_a2a_tasks(
                caller_id=caller["caller_id"] if switches.get("inbound_auth", True) else None,
                agent_id=agent_id,
                context_id=str(ctx_filter) if ctx_filter else None,
            )
            tasks_pb: list[Task] = []
            from google.protobuf.json_format import ParseDict
            for row in rows:
                synced = sync_inbound_task_state(storage, row["a2a_task_id"]) or row
                tasks_pb.append(ParseDict(to_a2a_task_dict(synced), Task()))
            resp_pb = ListTasksResponse(tasks=tasks_pb, page_size=len(tasks_pb), total_size=len(tasks_pb))
            return MessageToDict(resp_pb)

        return _jsonrpc_ok(req_id, await asyncio.to_thread(_list_and_sync))

    if method == "CancelTask":
        a2a_task_id = str(params.get("id") or "").strip()

        def _do_cancel() -> dict[str, Any] | None:
            rec = storage.get_inbound_a2a_task(a2a_task_id) if a2a_task_id else None
            if not rec or rec["agent_id"] != agent_id or (
                switches.get("inbound_auth", True) and rec["caller_id"] != caller["caller_id"]
            ):
                if rec and rec["agent_id"] == agent_id:
                    _record_inbound_refusal(storage, caller_id=caller["caller_id"], agent_id=agent_id,
                                            what="CancelTask", gov_task_id=rec.get("gov_task_id"))
                return None
            _cancel_inbound_task_record(
                storage,
                dict(rec),
                status_message="Task canceled.",
                denied_by=f"outside_caller:{caller['caller_id']}",
            )
            return storage.get_inbound_a2a_task(a2a_task_id) or rec

        cancelled = await asyncio.to_thread(_do_cancel)
        if cancelled is None:
            return _jsonrpc_error(req_id, -32001, "Task not found")
        return _jsonrpc_ok(req_id, to_a2a_task_dict(cancelled))

    if method in ("SendStreamingMessage", "SubscribeToTask"):
        caller_id = caller["caller_id"]
        # Checked before a task is started, so a refused stream starts no work.
        slot_id = _acquire_stream_slot(caller_id)
        if slot_id is None:
            return _jsonrpc_error(
                req_id, -32000,
                f"Too many open streams for this caller (at most {MAX_STREAMS_PER_CALLER}); close one and retry",
            )
        try:
            if method == "SendStreamingMessage":
                rec, err = await asyncio.to_thread(
                    _start_inbound_task, storage, caller=caller, exposed=exposed, params=params, eval_cond=eval_cond
                )
                if err is not None:
                    _release_stream_slot(caller_id, slot_id)
                    return _jsonrpc_error(req_id, err[0], err[1])
                assert rec is not None
                a2a_task_id = rec["a2a_task_id"]
            else:
                a2a_task_id = str(params.get("id") or "").strip()
                rec = await asyncio.to_thread(storage.get_inbound_a2a_task, a2a_task_id) if a2a_task_id else None
                if not rec or rec["caller_id"] != caller["caller_id"] or rec["agent_id"] != agent_id:
                    _release_stream_slot(caller_id, slot_id)
                    if rec and rec["agent_id"] == agent_id:
                        await asyncio.to_thread(_record_inbound_refusal, storage, caller_id=caller_id, agent_id=agent_id,
                                                what="SubscribeToTask", gov_task_id=rec.get("gov_task_id"))
                    return _jsonrpc_error(req_id, -32001, "Task not found")
        except BaseException:
            _release_stream_slot(caller_id, slot_id)
            raise

        async def _sse_generator():
            try:
                async for chunk in _sse_events():
                    yield chunk
            finally:
                _release_stream_slot(caller_id, slot_id)

        async def _sse_events():
            last_state: str | None = None
            sent_artifact = False
            deadline = time.monotonic() + INBOUND_STREAM_MAX_S

            def _poll_once() -> tuple[bool, dict[str, Any] | None]:
                c_now = storage.get_outside_caller(caller_id)
                if not c_now or c_now.get("revoked"):
                    return True, None
                e_now = storage.get_exposed_agent(agent_id)
                if not e_now or not e_now.get("exposed"):
                    return True, None
                cur = storage.get_inbound_a2a_task(a2a_task_id)
                if cur and cur.get("gov_task_id") and storage.is_task_frozen(cur["gov_task_id"]):
                    return True, None
                synced = sync_inbound_task_state(storage, a2a_task_id)
                if synced is None:
                    return True, None
                if synced.get("gov_task_id") and storage.is_task_frozen(synced["gov_task_id"]) and synced["state"] != "TASK_STATE_FAILED":
                    return True, None
                return False, synced

            while time.monotonic() < deadline:
                if await request.is_disconnected():
                    return
                abort, synced = await asyncio.to_thread(_poll_once)
                if abort or synced is None:
                    return

                cur_state = synced["state"]
                if cur_state != last_state:
                    last_state = cur_state
                    # If completed and has clean/released reply, emit artifactUpdate first (never held reply!)
                    if cur_state == "TASK_STATE_COMPLETED" and synced.get("reply_text") and not sent_artifact:
                        sent_artifact = True
                        art_ev = StreamResponse(
                            artifact_update=TaskArtifactUpdateEvent(
                                task_id=a2a_task_id,
                                context_id=synced["context_id"],
                                artifact=Artifact(
                                    artifact_id=f"art_{a2a_task_id}",
                                    name="reply",
                                    parts=[Part(text=synced["reply_text"])],
                                ),
                                last_chunk=True,
                            )
                        )
                        yield f"data: {json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': MessageToDict(art_ev)})}\n\n"

                    status_ev = StreamResponse(
                        status_update=TaskStatusUpdateEvent(
                            task_id=a2a_task_id,
                            context_id=synced["context_id"],
                            status=TaskStatus(
                                state=TaskState.Value(cur_state),
                                message=Message(
                                    role=A2ARole.ROLE_AGENT,
                                    parts=[Part(text=synced.get("status_message") or cur_state)],
                                ),
                            ),
                        )
                    )
                    yield f"data: {json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': MessageToDict(status_ev)})}\n\n"

                if cur_state in _TERMINAL_A2A_STATES:
                    return

                await asyncio.sleep(INBOUND_POLL_INTERVAL_S)

        return StreamingResponse(
            _sse_generator(),
            media_type="text/event-stream",
            headers=_a2a_headers({
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            }),
        )

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")
