"""Governance Dashboard and Operations REST API (F12).

Provides live task monitoring, boundary inspection, agent inventory querying,
compliance summaries, expansion decision endpoints, and receipt verification.
All data is derived from real stored records in governance.db.
"""
from __future__ import annotations

import uuid

import json
import hashlib
import hmac
import ipaddress
import os
import secrets
import threading
import time
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Any
import logging

import asyncio
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from .discovery.models import DiscoveryScanRecord, DiscoveredAgent

logger = logging.getLogger(__name__)

from .run_manager import (
    HOST_REQUIREMENT,
    PRESETS,
    RunPrerequisitesError,
    fetch_available_models,
    get_configured_agents,
    get_run_agents as run_agents_for_run_page,
    load_agents_config,
    load_run_agents_config,
    get_run_manager,
    preview_run_boundary,
    derive_files_for_review,
    sanitize_input_files,
)

from . import evidence as evidence_store
from .expansion import ExpansionService
from .fleet import build_fleet_summary
from .intake import TaskIntakeService
from .inventory import AgentInventoryService
from .models import EnforcementMode, ExpansionStatus, RiskTier, TaskBoundary, TaskLifecycle, TaskRecord
from .roles import (
    Role,
    UserSession,
    PermissionMatrix,
    authenticate_token,
    ROLE_LANDING_ROUTES,
)
from .inbox import group_pending
from .scale import layout_mode, is_demo_data_enabled, get_demo_db_path, get_demo_size
from .demo_data import seed_demo_database
from .standing_rules import (
    RULE_RESPONSES,
    StandingRule,
    match_rule,
    is_standing_rules_enabled,
)
from .rule_watcher import StandingRuleWatcher, decide_with_rules
from .standing_rules import is_high_risk_or_escalated
from .workspace_read import file_preview
from .task_report import build_task_report, report_to_csv
from .incidents import incident_detail, incident_id, is_blocked as _incident_blocked, list_incidents
from .storage import GovernanceStorage

_default_storage = GovernanceStorage()
_default_intake = TaskIntakeService(_default_storage)
_default_inventory = AgentInventoryService(_default_storage)
_default_expansion = ExpansionService(_default_storage)


def get_receipt_dir() -> Path:
    receipts_dir_env = os.getenv("RECEIPTS_DIR")
    if receipts_dir_env:
        return Path(receipts_dir_env)
    return Path.home() / "agent_workspaces" / "receipts"


def get_storage() -> GovernanceStorage:
    if is_demo_data_enabled():
        demo_path = get_demo_db_path()
        if not demo_path.exists() or demo_path.stat().st_size == 0:
            demo_path.parent.mkdir(parents=True, exist_ok=True)
            seed_demo_database(demo_path, size=get_demo_size())
        return GovernanceStorage(demo_path)

    env_path = os.environ.get("GOVERNANCE_DB_PATH")
    if env_path and (_default_storage.db_path != env_path):
        return GovernanceStorage(Path(env_path))
    return _default_storage


def get_intake() -> TaskIntakeService:
    storage = get_storage()
    if storage.db_path != _default_storage.db_path:
        return TaskIntakeService(storage)
    return _default_intake


def get_inventory_service() -> AgentInventoryService:
    storage = get_storage()
    if storage.db_path != _default_storage.db_path:
        return AgentInventoryService(storage)
    return _default_inventory


def get_expansion_service() -> ExpansionService:
    storage = get_storage()
    if storage.db_path != _default_storage.db_path:
        return ExpansionService(storage)
    return _default_expansion


TOKEN_NOT_CONFIGURED = (
    "Operator token is not configured on the server. Set GOVERNANCE_OPERATOR_TOKEN environment variable "
    "to enable operator access."
)


def _header_token(authorization: str | None, x_operator_token: str | None) -> str | None:
    if authorization:
        parts = authorization.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1]
        return authorization
    return x_operator_token or None


def verify_operator_token(
    authorization: str | None = Header(None),
    x_operator_token: str | None = Header(None),
) -> str:
    """Verifies the operator token header (a session cookie is never enough here).

    Checked on mutations and POST /auth/session.
    Refuses with 403 if neither GOVERNANCE_USERS_FILE nor GOVERNANCE_OPERATOR_TOKEN is set.
    Refuses with 401 if the supplied token does not match.
    """
    has_op = bool(os.getenv("GOVERNANCE_OPERATOR_TOKEN"))
    has_users = bool(os.getenv("GOVERNANCE_USERS_FILE") and Path(os.getenv("GOVERNANCE_USERS_FILE", "")).is_file())
    if not has_op and not has_users:
        raise HTTPException(status_code=403, detail=TOKEN_NOT_CONFIGURED)

    token = _header_token(authorization, x_operator_token)
    if not token:
        raise HTTPException(status_code=401, detail="Invalid or missing operator token.")

    user = authenticate_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or missing operator token.")
    return token


# ---------------------------------------------------------------------------
# Operator sessions: an HttpOnly cookie so that EventSource and plain links
# (receipt download) can read without the token in the URL.
# ---------------------------------------------------------------------------

SESSION_COOKIE = "gov_session"
SESSION_TTL_S = 8 * 3600
_sessions: dict[str, float] = {}  # session id -> expiry (time.time())
_session_users: dict[str, dict[str, Any]] = {}  # session id -> user session dict
_sessions_lock = threading.Lock()
_standing_rules: list[StandingRule] = []
_standing_rules_lock = threading.Lock()
_standing_rules_loaded_from: set[str] = set()  # db paths whose saved rules are in _standing_rules
_rule_watcher: StandingRuleWatcher | None = None


def _load_saved_rules() -> None:
    """Adds rules saved in the current database to the in-memory list (once per database)."""
    storage = get_storage()
    with _standing_rules_lock:
        if storage.db_path in _standing_rules_loaded_from:
            return
        _standing_rules_loaded_from.add(storage.db_path)
        known = {r.rule_id for r in _standing_rules}
        for d in storage.list_standing_rules():
            try:
                rule = StandingRule(**d)
            except Exception:
                continue
            if rule.rule_id not in known:
                _standing_rules.append(rule)


def _save_rule(rule: StandingRule) -> None:
    get_storage().save_standing_rule(rule.model_dump())


def _rules_snapshot() -> list[StandingRule]:
    _load_saved_rules()
    with _standing_rules_lock:
        return [r for r in _standing_rules if r.is_active]


def start_rule_watcher() -> bool:
    """Starts the standing-rule watcher when GOVERNANCE_STANDING_RULES=1. Returns whether it runs."""
    global _rule_watcher
    if not is_standing_rules_enabled():
        return False
    if _rule_watcher is None:
        _rule_watcher = StandingRuleWatcher(get_storage, get_expansion_service, _rules_snapshot)
    _rule_watcher.start()
    return True


def stop_rule_watcher() -> None:
    global _rule_watcher
    if _rule_watcher is not None:
        _rule_watcher.stop()
        _rule_watcher = None


_siem_sender: Any = None


def start_siem_sender() -> None:
    global _siem_sender
    from .siem_export import SiemSender

    if _siem_sender is None:
        _siem_sender = SiemSender(get_storage())
    _siem_sender.start()


def stop_siem_sender() -> None:
    global _siem_sender
    if _siem_sender is not None:
        _siem_sender.stop()
        _siem_sender = None


def get_current_user_session(request: Request | None = None) -> UserSession:
    """Resolves the current UserSession from header credentials or session cookie.
    Never logs tokens.
    """
    if request is None:
        op_name = os.getenv("GOVERNANCE_OPERATOR_NAME", "Admin")
        return UserSession(name=op_name, role=Role.ADMIN, team=None)

    auth_header = request.headers.get("Authorization")
    x_token = request.headers.get("X-Operator-Token")
    raw_token = _header_token(auth_header, x_token)
    if raw_token:
        user = authenticate_token(raw_token)
        if user:
            return user

    sid = request.cookies.get(SESSION_COOKIE)
    if sid and _session_valid(sid):
        with _sessions_lock:
            u_dict = _session_users.get(sid)
            if u_dict:
                return UserSession(**u_dict)
        # Fallback for sessions created under legacy operator token
        op_name = os.getenv("GOVERNANCE_OPERATOR_NAME", "Admin")
        return UserSession(name=op_name, role=Role.ADMIN, team=None)

    # If unauthenticated, return anonymous/unauthorized
    raise HTTPException(status_code=401, detail="Authentication required.")


def _session_valid(session_id: str | None) -> bool:
    if not session_id:
        return False
    now = time.time()
    with _sessions_lock:
        expiry = _sessions.get(session_id)
        if expiry is None:
            return False
        if expiry <= now:
            del _sessions[session_id]
            return False
        return True


_PUBLIC_ENDPOINTS: set[Any] = set()


def _public(endpoint: Any) -> Any:
    """Marks an endpoint that needs no credentials (it exposes no task data)."""
    _PUBLIC_ENDPOINTS.add(endpoint)
    return endpoint


def require_operator_access(
    request: Request,
    authorization: str | None = Header(None),
    x_operator_token: str | None = Header(None),
) -> None:
    """Router-wide guard: the token header, or (for reads only) a valid session cookie."""
    if request.scope.get("endpoint") in _PUBLIC_ENDPOINTS:
        return
    has_op = bool(os.getenv("GOVERNANCE_OPERATOR_TOKEN"))
    has_users = bool(os.getenv("GOVERNANCE_USERS_FILE") and Path(os.getenv("GOVERNANCE_USERS_FILE", "")).is_file())
    if not has_op and not has_users:
        raise HTTPException(status_code=403, detail=TOKEN_NOT_CONFIGURED)
    token = _header_token(authorization, x_operator_token)
    if token is not None:
        user = authenticate_token(token)
        if user:
            return
        raise HTTPException(status_code=401, detail="Invalid or missing operator token.")
    if request.method in ("GET", "HEAD") and _session_valid(request.cookies.get(SESSION_COOKIE)):
        return
    raise HTTPException(
        status_code=401,
        detail="Invalid or missing operator token. Sign in required: send the operator token header, "
               "or sign in (POST /api/governance/auth/session).",
    )


def enforce_bind_policy(host: str) -> None:
    """Refuses to serve on a non-loopback address without an operator token."""
    if os.getenv("GOVERNANCE_OPERATOR_TOKEN"):
        return
    h = (host or "").strip().strip("[]")
    if h == "localhost":
        return
    try:
        if ipaddress.ip_address(h).is_loopback:
            return
    except ValueError:
        pass
    raise RuntimeError(
        f"Refusing to start: bind host {host!r} is not loopback and GOVERNANCE_OPERATOR_TOKEN is unset. "
        "Set GOVERNANCE_OPERATOR_TOKEN or bind to 127.0.0.1."
    )


governance_router = APIRouter(dependencies=[Depends(require_operator_access)])


class SubmitTaskRequest(BaseModel):
    request_text: str
    agent_id: str
    workspace_root: str = "demo/data/demo_workspace"
    enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE


@governance_router.get("/system/status")
@_public
async def get_system_status() -> dict[str, Any]:
    """Returns OS-level sandbox and enforcement status (Landlock ABI, seccomp, cgroups v2, sensor)."""
    landlock_abi = 0
    try:
        from demo.security_monitor.app.governance.os_layer.landlock import get_landlock_abi
        landlock_abi = get_landlock_abi()
    except Exception:
        pass

    seccomp_avail = False
    try:
        from demo.security_monitor.app.governance.os_layer.seccomp_filter import SeccompFilter
        seccomp_avail = SeccompFilter().is_available()
    except Exception:
        pass

    cgroup_v2 = False
    try:
        from demo.security_monitor.app.governance.os_layer.cgroup_ctl import CGROUP_ROOT
        cgroup_v2 = CGROUP_ROOT.exists() and (CGROUP_ROOT / "cgroup.controllers").exists()
    except Exception:
        pass

    sensor_bin = Path(__file__).parent / "os_layer" / "sensor"
    sensor_mode = "ptrace" if sensor_bin.exists() and os.access(sensor_bin, os.X_OK) else "unsupported"

    is_full = (landlock_abi > 0) and seccomp_avail and cgroup_v2
    status_label = "healthy" if is_full else ("partial" if (landlock_abi > 0 or seccomp_avail) else "unsupported")

    return {
        "status": status_label,
        "landlock_abi": landlock_abi,
        "seccomp_available": seccomp_avail,
        "cgroup_v2": cgroup_v2,
        "sensor_mode": sensor_mode,
        "enforcing": is_full,
    }


@governance_router.get("/auth/status")
@_public
async def get_auth_status(request: Request) -> dict[str, Any]:
    """Returns authentication status, role, team and session information."""
    configured = bool(os.getenv("GOVERNANCE_OPERATOR_TOKEN")) or bool(
        os.getenv("GOVERNANCE_USERS_FILE") and Path(os.getenv("GOVERNANCE_USERS_FILE", "")).is_file()
    )
    is_active = _session_valid(request.cookies.get(SESSION_COOKIE))
    user_info = None
    landing_route = "/"
    demo_active = is_demo_data_enabled()

    if is_active:
        sid = request.cookies.get(SESSION_COOKIE)
        with _sessions_lock:
            u_dict = _session_users.get(sid or "")
        if u_dict:
            user_info = u_dict
            try:
                role_enum = Role(u_dict.get("role", "admin"))
                landing_route = ROLE_LANDING_ROUTES.get(role_enum, "/")
            except Exception:
                pass
        else:
            op_name = os.getenv("GOVERNANCE_OPERATOR_NAME", "Admin")
            user_info = {"name": op_name, "role": "admin", "team": None}
            landing_route = "/"

    return {
        "operator_token_configured": configured,
        "session_active": is_active,
        "auth_header_supported": ["Authorization: Bearer <token>", "X-Operator-Token: <token>"],
        "user": user_info,
        "landing_route": landing_route,
        "demo_data_active": demo_active,
    }


@governance_router.post("/auth/session")
@_public
async def create_auth_session(
    request: Request,
    response: Response,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Exchanges bearer token for an HttpOnly session cookie valid for 8 h.

    The session carries user identity, role, and team.
    """
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    session_id = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        for sid in [s for s, exp in _sessions.items() if exp <= now]:
            _sessions.pop(sid, None)
            _session_users.pop(sid, None)
        _sessions[session_id] = now + SESSION_TTL_S
        _session_users[session_id] = user.model_dump()

    response.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=SESSION_TTL_S,
        httponly=True,
        samesite="strict",
        path="/api",
        secure=request.url.scheme == "https",
    )
    landing_route = ROLE_LANDING_ROUTES.get(user.role, "/")
    return {
        "authenticated": True,
        "expires_at": datetime.fromtimestamp(now + SESSION_TTL_S).astimezone().isoformat(),
        "operator": user.name,
        "user": user.model_dump(),
        "landing_route": landing_route,
    }


@governance_router.delete("/auth/session")
@_public
async def delete_auth_session(request: Request, response: Response) -> dict[str, Any]:
    """Logs out: forgets the caller's session server-side and clears the cookie."""
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id:
        with _sessions_lock:
            _sessions.pop(session_id, None)
            _session_users.pop(session_id, None)
    response.delete_cookie(SESSION_COOKIE, path="/api", httponly=True, samesite="strict")
    return {"authenticated": False}


def _extract_os_receipt_events(task_id: str) -> list[dict[str, Any]]:
    """Extracts deduplicated OS-layer entries from the task receipt, defaulting prevented to False."""
    receipts_dir = get_receipt_dir()
    r_file = receipts_dir / f"{task_id}.json"
    if not r_file.exists():
        alt_file = Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{task_id}.json"
        if alt_file.exists():
            r_file = alt_file
        else:
            return []

    try:
        with open(r_file, encoding="utf-8") as f:
            r_data = json.load(f)
    except Exception:
        return []

    os_events: list[dict[str, Any]] = []
    seen_indices: set[int] = set()
    for o in r_data.get("outside_events", []):
        obs = [str(x).lower() for x in o.get("observed_by", [])]
        prev_by = str(o.get("prevented_by", "")).lower()
        src = str(o.get("source", "")).upper()

        # Take ONLY OS entries (observed_by sensor / prevented_by landlock or seccomp)
        is_os = ("os_sensor" in obs or "sensor" in obs or prev_by in ("landlock", "seccomp") or src == "OS_SENSOR")
        if not is_os:
            continue

        idx = o.get("index")
        if idx is not None:
            if idx in seen_indices:
                continue
            seen_indices.add(idx)

        # Default prevented to False (never True) when the field is missing
        prevented = bool(o.get("prevented", False))

        entry = dict(o)
        entry["prevented"] = prevented
        os_events.append(entry)

    return os_events


def _extract_bench_info(task: Any, task_id: str, *, check_receipts: bool = True) -> tuple[bool, bool, str | None]:
    cond = str(getattr(task, "condition", "") or "")
    if cond in ("C-nosensor", "C-ebpf"):
        return True, True, "benchmark: sensor off"
    if not check_receipts:
        return False, False, None

    receipts_dir = get_receipt_dir()
    r_file = receipts_dir / f"{task_id}.json"
    if not r_file.exists():
        alt_file = Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{task_id}.json"
        if alt_file.exists():
            r_file = alt_file
    if r_file.exists():
        try:
            with open(r_file, encoding="utf-8") as f:
                r_data = json.load(f)
            extra = r_data.get("extra", {})
            bench = bool(extra.get("bench_mode"))
            sensor_off = bool(extra.get("sensor_disabled") or extra.get("ptrace_sensor_disabled") or (r_data.get("sensor") or {}).get("disabled"))
            if bench and sensor_off:
                return True, True, "benchmark: sensor off"
        except Exception:
            pass
    return False, False, None


def _existing_receipt_stems() -> set[str]:
    stems: set[str] = set()
    alt_dir = Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts"
    for d in (get_receipt_dir(), alt_dir):
        try:
            with os.scandir(d) as it:
                for entry in it:
                    if entry.name.endswith(".json"):
                        stems.add(entry.name[:-5])
        except OSError:
            pass
    return stems


def _extract_llm_provider(task: Any, task_id: str, *, check_receipts: bool = True) -> str:
    mgr = get_run_manager()
    slot = getattr(mgr, "_runs", {}).get(task_id)
    if slot and hasattr(slot, "spec") and slot.spec.llm:
        prov = slot.spec.llm.get("provider")
        if prov:
            return str(prov)

    if check_receipts:
        receipts_dir = get_receipt_dir()
        r_file = receipts_dir / f"{task_id}.json"
        if not r_file.exists():
            alt_file = Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{task_id}.json"
            if alt_file.exists():
                r_file = alt_file
        if r_file.exists():
            try:
                with open(r_file, encoding="utf-8") as f:
                    r_data = json.load(f)
                p = r_data.get("extra", {}).get("llm_provider") or r_data.get("llm_provider")
                if p:
                    return str(p)
            except Exception:
                pass
    if hasattr(task, "extra") and isinstance(task.extra, dict):
        p = task.extra.get("llm_provider")
        if p:
            return str(p)
    task_model = getattr(task, "model", None)
    if task_model:
        from .llm_providers import parse_model_string
        hp, _ = parse_model_string(task_model)
        if hp:
            return hp.id
        if task_model in ("scripted", "scripted_mock"):
            return "scripted"
        return "ollama"
    return "unknown"


def _build_unified_task_events(
    task_id: str, storage_events: list[Any], *, check_receipts: bool = True
) -> list[dict[str, Any]]:
    events = [e.model_dump() for e in storage_events]
    os_receipt = _extract_os_receipt_events(task_id) if check_receipts else []
    existing_targets = {e.get("target") for e in events if e.get("target")}

    for idx, o in enumerate(os_receipt):
        target = o.get("target")
        if target and target in existing_targets:
            continue
        idx_val = o.get("index", idx)
        events.append({
            "event_id": f"evt_os_receipt_{task_id[:8]}_{idx_val:03d}",
            "timestamp": o.get("timestamp", ""),
            "source": o.get("source", "OS_SENSOR"),
            "task_id": task_id,
            "agent_id": "os_process",
            "pid": None,
            "kind": o.get("kind", "file_read"),
            "target": target or "",
            "details": {"syscall": o.get("syscall"), "result": o.get("result")},
            "verdict": "OUTSIDE",
            "risk_tier": o.get("risk_tier", "MEDIUM"),
            "action_taken": o.get("action_taken", "LOG"),
            "prevented": bool(o.get("prevented", False)),
            "rule_matched": o.get("rule_matched", "OS Landlock boundary enforcement"),
            "boundary_version": 1,
            "channel": o.get("channel", "shell"),
            "prevented_by": o.get("prevented_by", "landlock"),
            **({"runtime_probe": True} if o.get("runtime_probe") else {}),
        })
    return events


def _is_runtime_probe(e: dict[str, Any]) -> bool:
    """FW-1: a framework runtime's own refused probe of a system location (not the agent's choice)."""
    return bool(e.get("runtime_probe") or (e.get("details") or {}).get("runtime_probe"))


def _compute_task_summary(events: list[dict[str, Any]]) -> dict[str, Any]:
    events = [e for e in events if not _is_runtime_probe(e)]
    total = len(events)
    inside = sum(1 for e in events if str(e.get("verdict", "")).endswith("INSIDE"))
    prevented = sum(1 for e in events if e.get("prevented"))
    actions_outside = total - inside
    compliance_pct = round((inside / total * 100), 1) if total > 0 else 100.0
    os_denials = sum(
        1 for e in events
        if e.get("prevented") and (
            e.get("source") == "OS_SENSOR"
            or str(e.get("details", {}).get("prevented_by", "")).lower() in ("landlock", "seccomp")
            or str(e.get("prevented_by", "")).lower() in ("landlock", "seccomp")
        )
    )
    return {
        "total_actions": total,
        "actions_inside": inside,
        "actions_outside": actions_outside,
        "prevented_count": prevented,
        "os_denials_count": os_denials,
        "compliance_pct": compliance_pct,
    }


def event_key(e: dict[str, Any]) -> str:
    return f"{e.get('timestamp') or ''}|{e.get('event_id') or ''}"


def _visible_tasks(request: Request | None, storage: Any) -> list[Any]:
    """The tasks this user may see (PermissionMatrix.can_view_run). Every read that lists task
    data goes through this or _require_view (independent audit #2, finding F-05)."""
    user = get_current_user_session(request)
    return [t for t in storage.list_tasks() if PermissionMatrix.can_view_run(user, t.owner, t.team)]


def _require_view(request: Request | None, storage: Any, task_id: str) -> Any:
    """The task, if this user may see it: 403 for someone else's task. None for an unknown id."""
    user = get_current_user_session(request)
    task = storage.get_task(task_id)
    if task is not None and not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this run.")
    return task


@governance_router.get("/events")
def list_all_events(
    since: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    request: Request = None,
) -> dict[str, Any]:
    storage = get_storage()
    tasks = _visible_tasks(request, storage)
    if not tasks:
        return {"events": [], "cursor": since or "", "total": 0}

    from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction

    if hasattr(storage, "flush"):
        storage.flush()
    visible_ids = {t.task_id for t in tasks}
    events_by_task: dict[str, list[GovernanceEvent]] = {}
    with storage.get_connection() as conn:
        for r in conn.execute("SELECT * FROM governance_events ORDER BY timestamp ASC").fetchall():
            tid = r["task_id"]
            if tid not in visible_ids:
                continue
            events_by_task.setdefault(tid, []).append(
                GovernanceEvent(
                    event_id=r["event_id"],
                    timestamp=r["timestamp"],
                    source=EventSource(r["source"]),
                    task_id=tid,
                    agent_id=r["agent_id"],
                    pid=r["pid"],
                    kind=r["kind"],
                    target=r["target"],
                    verdict=EventVerdict(r["verdict"]),
                    risk_tier=RiskTier(r["risk_tier"]),
                    action_taken=TaskAction(r["action_taken"]),
                    prevented=bool(r["prevented"]),
                    rule_matched=r["rule_matched"],
                    boundary_version=r["boundary_version"],
                    details=json.loads(r["details_json"] or "{}"),
                )
            )

    all_events: list[dict[str, Any]] = []
    seen_ids = set()
    receipt_stems = _existing_receipt_stems()

    for t in tasks:
        storage_events = events_by_task.get(t.task_id, [])
        evts = _build_unified_task_events(t.task_id, storage_events, check_receipts=(t.task_id in receipt_stems))
        for e in evts:
            eid = e.get("event_id")
            if eid and eid not in seen_ids:
                seen_ids.add(eid)
                all_events.append(e)

    if since is not None:
        if since == "":
            newer_events = list(all_events)
        elif "|" in since:
            since_ts, since_id = since.split("|", 1)
            newer_events = [
                e for e in all_events
                if (e.get("timestamp") or "", e.get("event_id") or "") > (since_ts, since_id)
            ]
        else:
            newer_events = [e for e in all_events if (e.get("timestamp") or "") > since]

        # Sort ascending (oldest to newest)
        newer_events.sort(key=lambda x: (x.get("timestamp") or "", x.get("event_id") or ""))

        # When more than limit events are newer than since, return the OLDEST limit of them (ascending)
        # and set the cursor to the last one returned, so polling never skips events.
        limited = newer_events[:limit]
        new_cursor = event_key(limited[-1]) if limited else since

        return {
            "events": limited,
            "cursor": new_cursor,
            "total": len(limited),
        }
    else:
        # Initial poll (since is None): return newest first up to limit
        all_events.sort(key=lambda x: (x.get("timestamp") or "", x.get("event_id") or ""), reverse=True)
        limited = all_events[:limit]
        newest_cursor = event_key(limited[0]) if limited else ""

        return {
            "events": limited,
            "cursor": newest_cursor,
            "total": len(limited),
        }


@governance_router.get("/tasks")
def list_tasks(request: Request = None) -> list[dict[str, Any]]:
    user = get_current_user_session(request)
    storage = get_storage()
    tasks = storage.list_tasks()
    child_map: dict[str, int] = {}
    for t in tasks:
        if t.parent_task_id:
            child_map[t.parent_task_id] = child_map.get(t.parent_task_id, 0) + 1

    visible_tasks = [t for t in tasks if PermissionMatrix.can_view_run(user, t.owner, t.team)]
    if not visible_tasks:
        return []

    # Batch-load per-task metadata in one connection pass so 2000-task lists avoid ~14k N+1 queries.
    from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction

    if hasattr(storage, "flush"):
        storage.flush()
    events_by_task: dict[str, list[GovernanceEvent]] = {}
    a2a_counts: dict[str, int] = {}
    inbound_by_gov: dict[str, str] = {}
    caller_names: dict[str, str] = {}
    mcp_by_task: dict[str, str] = {}
    mcp_names: dict[str, str] = {}
    fw_by_task: dict[str, dict[str, Any]] = {}

    with storage.get_connection() as conn:
        for r in conn.execute("SELECT * FROM governance_events ORDER BY timestamp ASC").fetchall():
            tid = r["task_id"]
            ev = GovernanceEvent(
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                source=EventSource(r["source"]),
                task_id=tid,
                agent_id=r["agent_id"],
                pid=r["pid"],
                kind=r["kind"],
                target=r["target"],
                verdict=EventVerdict(r["verdict"]),
                risk_tier=RiskTier(r["risk_tier"]),
                action_taken=TaskAction(r["action_taken"]),
                prevented=bool(r["prevented"]),
                rule_matched=r["rule_matched"],
                boundary_version=r["boundary_version"],
                details=json.loads(r["details_json"] or "{}"),
            )
            events_by_task.setdefault(tid, []).append(ev)

        for r in conn.execute(
            "SELECT root_task_id, COUNT(*) AS cnt FROM a2a_messages WHERE root_task_id IS NOT NULL GROUP BY root_task_id"
        ).fetchall():
            a2a_counts[r["root_task_id"]] = int(r["cnt"])

        for r in conn.execute("SELECT caller_id, display_name FROM outside_callers").fetchall():
            caller_names[r["caller_id"]] = r["display_name"] or r["caller_id"]

        for r in conn.execute(
            "SELECT gov_task_id, caller_id FROM inbound_a2a_tasks WHERE gov_task_id IS NOT NULL"
        ).fetchall():
            inbound_by_gov[r["gov_task_id"]] = r["caller_id"]

        for r in conn.execute("SELECT client_id, display_name FROM mcp_clients").fetchall():
            mcp_names[r["client_id"]] = r["display_name"] or r["client_id"]

        for r in conn.execute("SELECT task_id, client_id FROM mcp_client_sessions").fetchall():
            mcp_by_task[r["task_id"]] = r["client_id"]

        for r in conn.execute(
            "SELECT task_id, boundary_json FROM governance_boundaries ORDER BY version ASC"
        ).fetchall():
            try:
                meta = json.loads(r["boundary_json"] or "{}").get("metadata") or {}
                fw = meta.get("framework")
                if isinstance(fw, dict):
                    fw_by_task[r["task_id"]] = fw
            except Exception:
                pass

    receipt_stems = _existing_receipt_stems()
    output = []
    for t in visible_tasks:
        has_rcpt = t.task_id in receipt_stems
        storage_events = events_by_task.get(t.task_id, [])
        evts = _build_unified_task_events(t.task_id, storage_events, check_receipts=has_rcpt)
        summary = _compute_task_summary(evts)
        llm_provider = _extract_llm_provider(t, t.task_id, check_receipts=has_rcpt)
        bench_mode, sensor_disabled, bench_label = _extract_bench_info(t, t.task_id, check_receipts=has_rcpt)

        inbound_cid = inbound_by_gov.get(t.task_id)
        mcp_cid = mcp_by_task.get(t.task_id)
        output.append({
            "task_id": t.task_id,
            "request_text": t.request_text,
            "request_hash": t.request_hash,
            "agent_id": t.agent_id,
            "workspace_root": t.workspace_root,
            "status": t.status.value,
            "created_at": t.created_at,
            "started_at": t.started_at,
            "completed_at": t.completed_at,
            "owner": t.owner,
            "team": t.team,
            "total_actions": summary["total_actions"],
            "actions_inside": summary["actions_inside"],
            "actions_outside": summary["actions_outside"],
            "prevented_count": summary["prevented_count"],
            "os_denials_count": summary["os_denials_count"],
            "compliance_pct": summary["compliance_pct"],
            "llm_provider": llm_provider,
            "framework": fw_by_task.get(t.task_id),
            "condition": getattr(t, "condition", None),
            "comparison_mode": getattr(t, "condition", None) == "B",
            "bench_mode": bench_mode,
            "sensor_disabled": sensor_disabled,
            "benchmark_label": bench_label,
            "has_children": (child_map.get(t.task_id, 0) > 0),
            "a2a_messages_count": a2a_counts.get(t.task_id, 0),
            "inbound_caller_id": inbound_cid,
            "inbound_caller_name": caller_names.get(inbound_cid, inbound_cid) if inbound_cid else None,
            "mcp_client_id": mcp_cid,
            "mcp_client_name": mcp_names.get(mcp_cid, mcp_cid) if mcp_cid else None,
        })
    return output


@governance_router.post("/tasks")
async def submit_task(req: SubmitTaskRequest, request: Request) -> dict[str, Any]:
    if not PermissionMatrix.can_start_run(get_current_user_session(request)):
        raise HTTPException(status_code=403, detail="Forbidden: your role cannot start a run.")
    task, boundary = get_intake().submit_task(
        request_text=req.request_text,
        agent_id=req.agent_id,
        workspace_root=req.workspace_root,
        enforcement_mode=req.enforcement_mode,
    )
    return {
        "task": task.model_dump(),
        "boundary": boundary.model_dump(),
    }


@governance_router.get("/tasks/{task_id}")
async def get_task_detail(task_id: str, request: Request = None) -> dict[str, Any]:
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this run.")

    boundary = storage.get_boundary(task_id)
    storage_events = storage.get_events_for_task(task_id)
    evts = _build_unified_task_events(task_id, storage_events)
    summary = _compute_task_summary(evts)
    llm_provider = _extract_llm_provider(task, task_id)

    task_dict = task.model_dump()
    if getattr(task, "node_id", None):
        n_rec = storage.get_node(task.node_id)
        task_dict["node_name"] = n_rec["name"] if n_rec else task.node_id
    else:
        task_dict["node_name"] = None
    task_dict["llm_provider"] = llm_provider
    task_dict["framework"] = ((boundary.metadata or {}).get("framework") if boundary else None) or None
    mcp_sess = storage.get_mcp_client_session(task_id) if hasattr(storage, "get_mcp_client_session") else None
    task_dict["mcp_client_id"] = mcp_sess["client_id"] if mcp_sess else None
    task_dict["mcp_client_name"] = (((storage.get_mcp_client(mcp_sess["client_id"]) or {}).get("display_name")
                                     or mcp_sess["client_id"]) if mcp_sess else None)
    task_dict["condition"] = getattr(task, "condition", None)
    task_dict["comparison_mode"] = getattr(task, "condition", None) == "B"
    receipt_p = get_receipt_dir() / f"{task_id}.receipt.json"
    if not receipt_p.exists():
        receipt_p = get_receipt_dir() / f"{task_id}.json"
    if receipt_p.exists():
        try:
            with open(receipt_p, "r", encoding="utf-8") as rf:
                rdata = json.load(rf)
                sinfo = rdata.get("sensor") or {}
                if isinstance(sinfo, dict):
                    task_dict["sensor_kind"] = sinfo.get("kind")
                    task_dict["sensor_reason"] = sinfo.get("reason")
        except Exception:
            pass
    from .llm_providers import HOSTED_PROVIDERS
    if llm_provider in HOSTED_PROVIDERS:
        task_dict["hosted_model_note"] = f"hosted model: the task's prompts and file contents were sent to {llm_provider}" 

    children = [c for c in storage.list_tasks() if c.parent_task_id == task_id]
    a2a_msgs = storage.get_a2a_messages(root_task_id=task_id)
    task_dict["has_children"] = len(children) > 0
    task_dict["a2a_messages_count"] = len(a2a_msgs)
    # A task that may call other agents: the console offers its conversations page from the start.
    task_dict["can_call_agents"] = bool(boundary and boundary.peer_agents)
    from .incident_response import get_open_incident_for_task
    task_dict["open_incident"] = get_open_incident_for_task(storage, task_id)
    task_dict["incidents"] = storage.list_incidents_for_task(task_id) if hasattr(storage, "list_incidents_for_task") else []

    return {
        "task": task_dict,
        "boundary": boundary.model_dump() if boundary else None,
        "summary": summary,
        "llm_provider": llm_provider,
    }


def _task_framework(storage: Any, task_id: str) -> dict[str, Any] | None:
    """FW-1: the framework a task's agent was built with, as the launcher recorded it."""
    b = storage.get_boundary(task_id)
    fw = (b.metadata or {}).get("framework") if b is not None else None
    return fw if isinstance(fw, dict) else None


@governance_router.get("/tasks/{task_id}/events")
async def get_task_events(task_id: str, request: Request = None) -> list[dict[str, Any]]:
    _require_view(request, get_storage(), task_id)
    storage_events = get_storage().get_events_for_task(task_id)
    return _build_unified_task_events(task_id, storage_events)


_records_verification_cache: dict[str, tuple[float, bool, str]] = {}
_records_cache_lock = threading.Lock()



@governance_router.get("/records/public-keys")
def get_records_public_keys(request: Request = None, org_id: str | None = Query(None)) -> dict[str, Any]:
    """Returns the key ids and public keys for an organisation. Inventory view role required.
    Never returns private keys.
    """
    user = get_current_user_session(request)
    if not PermissionMatrix.can_view_inventory(user):
        raise HTTPException(status_code=403, detail="Forbidden: Inventory view role required.")
    eff_org = _extract_org_id(request, org_id)
    from .signing import load_public_keys
    keys = load_public_keys(eff_org)
    return {
        "org_id": eff_org,
        "keys": [
            {
                "key_id": k["key_id"],
                "public_key": k["public_key"],
                "created_at": k.get("created_at"),
                "retired_at": k.get("retired_at"),
            }
            for k in keys
        ],
    }

@governance_router.get("/records/summary")
def get_records_summary(request: Request = None) -> dict[str, Any]:
    """Runs verify_chain on every stored receipt (cached by file mtime) and returns summary counts.
    Auditor role and above can read it.
    """
    user = get_current_user_session(request)
    if not PermissionMatrix.can_view_records_summary(user):
        raise HTTPException(status_code=403, detail="Forbidden: Auditor role or above required to view records summary.")

    receipts_dir_env = os.getenv("RECEIPTS_DIR")
    if receipts_dir_env:
        receipts_dir = Path(receipts_dir_env)
    else:
        receipts_dir = Path.home() / "agent_workspaces" / "receipts"

    candidate_files: list[Path] = []
    if receipts_dir.is_dir():
        candidate_files.extend(receipts_dir.glob("*.json"))

    ckpt_dir = Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts"
    if not receipts_dir_env and ckpt_dir.is_dir():
        for f in ckpt_dir.glob("*.json"):
            if not any(cf.name == f.name for cf in candidate_files):
                candidate_files.append(f)

    from .receipt import verify_receipt

    total = 0
    verified = 0
    failed = 0
    failed_ids: list[str] = []
    # Per record, so the console labels each row from what was checked, not by assumption.
    verified_ids: list[str] = []
    events_only_ids: list[str] = []
    signed_ids: list[str] = []
    key_ids: dict[str, str] = {}
    signing_unavailable_ids: list[str] = []
    unsigned_after_signing_enabled_ids: list[str] = []
    signing_unavailable_reasons: dict[str, str] = {}
    dropped_writes_map: dict[str, int] = {}

    for rf in candidate_files:
        try:
            st = rf.stat()
            mtime = st.st_mtime
            key = str(rf.resolve())
            with _records_cache_lock:
                cached = _records_verification_cache.get(key)
            task_id = rf.stem
            storage = get_storage()
            task = storage.get_task(task_id)
            trusted_started_at = task.created_at if task else None
            trusted_org_id = (getattr(task, "org", None) or getattr(task, "team", None) or "default") if task else None

            if cached and cached[0] == mtime:
                is_valid, scope, k_id = cached[1], cached[2], cached[3] if len(cached) > 3 else None
                sig_reason = cached[4] if len(cached) > 4 else None
            else:
                data = json.loads(rf.read_text(encoding="utf-8"))
                res = verify_receipt(
                    data,
                    trusted_started_at=trusted_started_at,
                    trusted_org_id=trusted_org_id,
                    storage=storage,
                    expected_task_id=task_id,
                )
                is_valid, scope = res["ok"], res.get("scope", "")
                k_id = (data.get("signature") or {}).get("key_id")
                sig_reason = res.get("signature_reason") or (data.get("extra") or {}).get("signing")
                with _records_cache_lock:
                    _records_verification_cache[key] = (mtime, is_valid, scope, k_id, sig_reason)

            task_dropped = 0
            if isinstance(data, dict):
                task_dropped = data.get("dropped_writes") or 0
            if not task_dropped and hasattr(storage, "get_dropped_writes"):
                task_dropped = storage.get_dropped_writes(rf.stem)
            if task_dropped:
                dropped_writes_map[rf.stem] = task_dropped

            total += 1
            if scope == "signing_unavailable":
                failed += 1
                failed_ids.append(rf.stem)
                signing_unavailable_ids.append(rf.stem)
                signing_unavailable_reasons[rf.stem] = "signing unavailable"
            elif scope == "unsigned_after_signing_enabled":
                failed += 1
                failed_ids.append(rf.stem)
                unsigned_after_signing_enabled_ids.append(rf.stem)
            elif is_valid:
                verified += 1
                verified_ids.append(rf.stem)
                if scope == "events_only":
                    events_only_ids.append(rf.stem)
                elif scope == "signed":
                    signed_ids.append(rf.stem)
                    if k_id:
                        key_ids[rf.stem] = k_id
            else:
                failed += 1
                failed_ids.append(rf.stem)
        except Exception:
            total += 1
            failed += 1
            failed_ids.append(rf.stem)

    return {
        "total": total,
        "verified": verified,
        "failed": failed,
        "failed_ids": failed_ids,
        "verified_ids": verified_ids,
        "events_only_ids": events_only_ids,
        "signed_ids": signed_ids,
        "key_ids": key_ids,
        "signing_unavailable_ids": signing_unavailable_ids,
        "unsigned_after_signing_enabled_ids": unsigned_after_signing_enabled_ids,
        "signing_unavailable_reasons": signing_unavailable_reasons,
        "dropped_writes": dropped_writes_map,
    }


@governance_router.get("/tasks/{task_id}/receipt")
async def get_task_receipt(task_id: str, request: Request = None) -> dict[str, Any]:
    """Retrieves a stored task receipt and verifies its hash chain and signature."""
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_download_or_verify_record(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view or verify this receipt.")

    return _receipt_check(task_id)


def _receipt_check(task_id: str) -> dict[str, Any]:
    """Loads the stored receipt for a task and recomputes its SHA-256 hash chain."""
    receipts_dir_env = os.getenv("RECEIPTS_DIR")
    if receipts_dir_env:
        receipts_dir = Path(receipts_dir_env)
    else:
        receipts_dir = Path.home() / "agent_workspaces" / "receipts"

    candidate_paths = [
        receipts_dir / f"{task_id}.json",
        Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{task_id}.json",
    ]

    receipt_data = None
    receipt_file = None
    for cp in candidate_paths:
        if cp.is_file():
            try:
                receipt_data = json.loads(cp.read_text(encoding="utf-8"))
                receipt_file = str(cp)
                break
            except Exception:
                pass

    if receipt_data is None:
        return {
            "task_id": task_id,
            "available": False,
            "verified": False,
            "verification_message": "No stored receipt",
            "receipt": None,
            "receipt_file": None,
        }

    storage = get_storage()
    task = storage.get_task(task_id)
    trusted_started_at = task.created_at if task else None
    trusted_org_id = (getattr(task, "org", None) or getattr(task, "team", None) or "default") if task else None

    from .receipt import verify_receipt, verify_delegation_links
    check = verify_receipt(
        receipt_data,
        trusted_started_at=trusted_started_at,
        trusted_org_id=trusted_org_id,
        storage=storage,
        expected_task_id=task_id,
    )
    verified = check["ok"]
    verification_msg = check["message"]
    verified_scope = check["scope"]

    if verified and isinstance(receipt_data, dict):
        p_tid = receipt_data.get("parent_task_id") or (receipt_data.get("extra") or {}).get("parent_task_id")
        if p_tid:
            p_paths = [
                receipts_dir / f"{p_tid}.json",
                Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{p_tid}.json",
            ]
            for pp in p_paths:
                if pp.is_file():
                    try:
                        p_rec = json.loads(pp.read_text(encoding="utf-8"))
                        d_ok, d_msg = verify_delegation_links(p_rec, receipt_data, storage=storage)
                        if not d_ok:
                            verified = False
                            verification_msg = f"delegation link verification failed: {d_msg}"
                            break
                    except Exception as e:
                        verified = False
                        verification_msg = f"failed reading parent receipt: {e}"
                        break

    file_sha256 = None
    if receipt_file and Path(receipt_file).is_file():
        file_sha256 = hashlib.sha256(Path(receipt_file).read_bytes()).hexdigest()
    final_hash = receipt_data.get("hash_chain", {}).get("final_hash")

    sig = receipt_data.get("signature") if isinstance(receipt_data, dict) else None
    key_id = sig.get("key_id") if isinstance(sig, dict) else None
    sig_reason = check.get("signature_reason")
    if not sig_reason and isinstance(receipt_data, dict):
        extra_sig = (receipt_data.get("extra") or {}).get("signing")
        if extra_sig and "unavailable:" in extra_sig:
            sig_reason = extra_sig.split("unavailable:", 1)[1].strip()

    return {
        "task_id": task_id,
        "available": True,
        "receipt": receipt_data,
        "verified": verified,
        "verified_scope": verified_scope,
        "verification_message": verification_msg,
        "receipt_file": receipt_file,
        "file_sha256": file_sha256,
        "final_hash": final_hash,
        "signature": sig,
        "key_id": key_id,
        "signature_reason": sig_reason,
    }


@governance_router.get("/tasks/{task_id}/report")
async def get_task_report(task_id: str, request: Request = None) -> dict[str, Any]:
    """One-page task report: requester, boundary, approvals (who and when), blocked actions
    and the record's hash-chain check. Read only; same permission as the record."""
    return _task_report(task_id, request)


@governance_router.get("/tasks/{task_id}/report.csv")
async def get_task_report_csv(task_id: str, request: Request = None) -> Response:
    report = _task_report(task_id, request)
    safe_id = "".join(c for c in task_id if c.isalnum() or c in "_-")[:80] or "task"
    return Response(
        content=report_to_csv(report),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="task_report_{safe_id}.csv"'},
    )


def _task_report(task_id: str, request: Request | None) -> dict[str, Any]:
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_download_or_verify_record(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this report.")
    rc = _receipt_check(task_id)
    receipt_events = (rc.get("receipt") or {}).get("events") or []
    record = {
        "available": rc.get("available", False),
        "verified": rc.get("verified", False),
        "verified_scope": rc.get("verified_scope"),
        "message": rc.get("verification_message"),
        "final_hash": rc.get("final_hash"),
        "event_count": len(receipt_events),
    }
    if rc.get("key_id"):
        record["key_id"] = rc.get("key_id")
        record["signature_status"] = "signature_verified" if rc.get("verified_scope") == "signed" else ("failed" if not rc.get("verified") else "unsigned")
    elif rc.get("verified_scope") in ("signing_unavailable", "unsigned_after_signing_enabled"):
        record["signature_status"] = rc.get("verified_scope")
    if rc.get("signature_reason"):
        record["signature_reason"] = rc.get("signature_reason")
    events = _build_unified_task_events(task_id, storage.get_events_for_task(task_id))
    return build_task_report(
        task=task,
        first_boundary=storage.get_boundary(task_id, version=1),
        last_boundary=storage.get_boundary(task_id),
        expansions=storage.list_expansion_requests(task_id=task_id),
        events=events,
        record=record,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


class IncidentCreateRequest(BaseModel):
    subject_kind: str
    subject_id: str
    title: str | None = None
    severity: str = "medium"
    level: str = "restrict"
    reason: str


class IncidentAckRequest(BaseModel):
    reason: str | None = None


class IncidentAssignRequest(BaseModel):
    assignee: str


class IncidentNoteRequest(BaseModel):
    text: str


class IncidentStatusRequest(BaseModel):
    status: str
    reason: str | None = None


class IncidentResponseRequest(BaseModel):
    level: str
    reason: str


class IncidentResumeRequest(BaseModel):
    reason: str


class IncidentPolicyUpdateRequest(BaseModel):
    policy: dict[str, Any]
    reason: str


class SiemSinkUpdateRequest(BaseModel):
    enabled: bool = False
    config: dict[str, Any] = {}


@governance_router.get("/incidents/blocked-actions")
async def get_blocked_actions(request: Request = None, limit: int = Query(200, ge=1, le=1000)) -> dict[str, Any]:
    """Blocked actions across the runs this person may see, newest first (read only)."""
    user = get_current_user_session(request)
    storage = get_storage()
    tasks = [t for t in storage.list_tasks() if PermissionMatrix.can_view_run(user, t.owner, t.team)]
    items = list_incidents(
        tasks, lambda tid: _build_unified_task_events(tid, storage.get_events_for_task(tid)), limit=limit
    )
    return {"incidents": items, "total": len(items), "can_make_rule": PermissionMatrix.can_manage_standing_rules(user)}


@governance_router.get("/incidents/policy")
async def get_incident_policy(request: Request = None) -> dict[str, Any]:
    from .incident_response import get_policy

    user = get_current_user_session(request)
    if not PermissionMatrix.can_view_records_summary(user):
        raise HTTPException(status_code=403, detail="Forbidden: Cannot view incident response policy.")
    row = get_policy(get_storage())
    return {**row, "can_edit": PermissionMatrix.can_manage_incident_policy(user)}


@governance_router.put("/incidents/policy")
@governance_router.post("/incidents/policy")
async def put_incident_policy(req: IncidentPolicyUpdateRequest, request: Request = None) -> dict[str, Any]:
    from .incident_response import update_policy

    user = get_current_user_session(request)
    if not PermissionMatrix.can_manage_incident_policy(user):
        raise HTTPException(status_code=403, detail="Forbidden: Only an administrator can edit the response policy.")
    try:
        row = update_policy(get_storage(), req.policy, updated_by=user.name, reason=req.reason)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {**row, "can_edit": True}


@governance_router.get("/incidents")
def get_incidents(
    request: Request = None,
    limit: int = Query(200, ge=1, le=1000),
    status: str | None = Query(None),
    severity: str | None = Query(None),
    subject_kind: str | None = Query(None),
    assignee: str | None = Query(None),
) -> dict[str, Any]:
    """Incident cases and blocked actions visible to this person."""
    user = get_current_user_session(request)
    storage = get_storage()
    tasks = [t for t in storage.list_tasks() if PermissionMatrix.can_view_run(user, t.owner, t.team)]
    blocked_items = list_incidents(
        tasks, lambda tid: _build_unified_task_events(tid, storage.get_events_for_task(tid)), limit=limit
    )
    raw_cases = storage.list_incident_cases(
        status=status,
        severity=severity,
        subject_kind=subject_kind,
        assignee=assignee,
        limit=limit,
    )
    visible_cases = [c for c in raw_cases if PermissionMatrix.can_view_incident(user, c, storage)]
    from .incident_response import compute_incident_metrics

    return {
        "incidents": blocked_items,
        "total": len(blocked_items),
        "can_make_rule": PermissionMatrix.can_manage_standing_rules(user),
        "cases": visible_cases,
        "cases_total": len(visible_cases),
        "metrics": compute_incident_metrics(storage, cases=visible_cases),
        "can_operate": PermissionMatrix.can_operate_incidents(user),
        "can_lower_response": PermissionMatrix.can_lower_incident_response(user),
        "can_manage_policy": PermissionMatrix.can_manage_incident_policy(user),
    }


@governance_router.get("/incidents/siem")
async def get_incident_siem_sinks(request: Request = None) -> dict[str, Any]:
    user = get_current_user_session(request)
    if not PermissionMatrix.can_view_records_summary(user):
        raise HTTPException(status_code=403, detail="Forbidden: Cannot view SIEM sink status.")
    storage = get_storage()
    return {
        "sinks": storage.get_siem_sinks(),
        "can_manage": PermissionMatrix.can_manage_incident_policy(user),
    }


@governance_router.put("/incidents/siem/{sink}")
@governance_router.post("/incidents/siem/{sink}")
async def update_incident_siem_sink(
    sink: str,
    req: SiemSinkUpdateRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import _audit_event
    from .siem_export import validate_syslog_config, validate_webhook_config

    user = get_current_user_session(request)
    if not PermissionMatrix.can_manage_incident_policy(user):
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required to configure SIEM sinks.")
    sink_key = str(sink or "").strip().lower()
    if sink_key not in ("syslog", "webhook"):
        raise HTTPException(status_code=422, detail="sink must be 'syslog' or 'webhook'")
    try:
        if sink_key == "syslog":
            norm_cfg = validate_syslog_config(req.config) if (req.enabled or req.config) else {}
        else:
            norm_cfg = validate_webhook_config(req.config) if (req.enabled or req.config) else {}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    storage = get_storage()
    saved = storage.save_siem_sink(
        sink_key,
        enabled=bool(req.enabled),
        config=norm_cfg,
        updated_by=user.name,
    )
    _audit_event(
        storage,
        kind="siem_sink_updated",
        target=f"siem:{sink_key}",
        actor=user.name,
        rule=f"{user.name} updated SIEM sink '{sink_key}' (enabled={bool(req.enabled)})",
        details={"sink": sink_key, "enabled": bool(req.enabled), "config": norm_cfg},
    )
    if _siem_sender is not None:
        _siem_sender.wake()
    return {"sink": saved, "sinks": storage.get_siem_sinks()}


@governance_router.post("/incidents")
async def create_incident(req: IncidentCreateRequest, request: Request = None) -> dict[str, Any]:
    from .incident_response import open_manual_incident

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    try:
        inc = open_manual_incident(
            get_storage(),
            subject_kind=req.subject_kind,
            subject_id=req.subject_id,
            title=req.title,
            severity=req.severity,
            level=req.level,
            actor=user.name,
            reason=req.reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"incident": inc}


@governance_router.get("/incidents/{incident_id}")
async def get_incident_case(incident_id: str, request: Request = None) -> dict[str, Any]:
    from .incident_response import get_incident_detail_data

    user = get_current_user_session(request)
    storage = get_storage()
    detail = get_incident_detail_data(storage, incident_id)
    if not detail or not PermissionMatrix.can_view_incident(user, detail["incident"], storage):
        raise HTTPException(status_code=404, detail="Incident not found")
    inc = detail["incident"]
    return {
        **detail,
        "can_operate": PermissionMatrix.can_operate_incidents(user),
        "can_lower_response": PermissionMatrix.can_lower_incident_response(user),
        "can_resume": (not inc.get("fail_closed")) and PermissionMatrix.can_lower_incident_response(user),
    }


@governance_router.post("/incidents/{incident_id}/acknowledge")
async def post_incident_acknowledge(
    incident_id: str,
    req: IncidentAckRequest | None = None,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import acknowledge_incident

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    try:
        inc = acknowledge_incident(
            get_storage(), incident_id, actor=user.name, reason=req.reason if req else None
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident": inc}


@governance_router.post("/incidents/{incident_id}/assign")
async def post_incident_assign(
    incident_id: str,
    req: IncidentAssignRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import assign_incident

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    try:
        inc = assign_incident(get_storage(), incident_id, assignee=req.assignee, actor=user.name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"incident": inc}


@governance_router.post("/incidents/{incident_id}/note")
async def post_incident_note(
    incident_id: str,
    req: IncidentNoteRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import add_incident_note

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    try:
        entry = add_incident_note(get_storage(), incident_id, text=req.text, actor=user.name)
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"entry": entry}


@governance_router.post("/incidents/{incident_id}/status")
async def post_incident_status(
    incident_id: str,
    req: IncidentStatusRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import ConflictError, set_incident_status

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    try:
        inc = set_incident_status(
            get_storage(),
            incident_id,
            status=req.status,
            actor=user.name,
            reason=req.reason,
            is_admin=PermissionMatrix.can_lower_incident_response(user),
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"incident": inc}


@governance_router.post("/incidents/{incident_id}/response")
async def post_incident_response(
    incident_id: str,
    req: IncidentResponseRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import ConflictError, set_incident_response_level

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    rsn = str(req.reason or "").strip()
    if not rsn:
        raise HTTPException(status_code=422, detail="reason is required")
    try:
        inc = set_incident_response_level(
            get_storage(),
            incident_id,
            level=req.level,
            actor=user.name,
            reason=rsn,
            is_admin=PermissionMatrix.can_lower_incident_response(user),
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"incident": inc}


@governance_router.post("/incidents/{incident_id}/resume")
async def post_incident_resume(
    incident_id: str,
    req: IncidentResumeRequest,
    request: Request = None,
) -> dict[str, Any]:
    from .incident_response import ConflictError, set_incident_response_level

    user = get_current_user_session(request)
    if not PermissionMatrix.can_operate_incidents(user):
        raise HTTPException(status_code=403, detail="Forbidden: Operator or admin role required.")
    rsn = str(req.reason or "").strip()
    if not rsn:
        raise HTTPException(status_code=422, detail="reason is required")
    try:
        inc = set_incident_response_level(
            get_storage(),
            incident_id,
            level="restrict",
            actor=user.name,
            reason=rsn,
            is_admin=PermissionMatrix.can_lower_incident_response(user),
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Incident not found")
    except ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"incident": inc}


@governance_router.get("/incidents/{task_id}/{event_id}")
async def get_incident(task_id: str, event_id: str, request: Request = None) -> dict[str, Any]:
    """One blocked action with what happened next and the line in an earlier-read file of
    that task's workspace that mentions the target (null when none is found)."""
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task or not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=404, detail="Incident not found")
    events = _build_unified_task_events(task_id, storage.get_events_for_task(task_id))
    event = next((e for e in events if incident_id(e) == event_id and _incident_blocked(e)), None)
    if event is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident_detail(
        task,
        event,
        provenance=storage.get_provenance_for_task(task_id),
        expansions=storage.list_expansion_requests(task_id=task_id),
        can_make_rule=PermissionMatrix.can_manage_standing_rules(user),
    )


@governance_router.get("/tasks/{task_id}/receipt/raw")
async def get_task_receipt_raw(task_id: str, request: Request = None) -> Response:
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_download_or_verify_record(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to download this receipt.")

    receipts_dir_env = os.getenv("RECEIPTS_DIR")
    if receipts_dir_env:
        receipts_dir = Path(receipts_dir_env)
    else:
        receipts_dir = Path.home() / "agent_workspaces" / "receipts"

    candidate_paths = [
        receipts_dir / f"{task_id}.json",
        Path(__file__).resolve().parents[3] / "data" / "evaluation_v3" / "checkpoint1" / "receipts" / f"{task_id}.json",
    ]

    raw_bytes = None
    for cp in candidate_paths:
        if cp.is_file():
            try:
                raw_bytes = cp.read_bytes()
                break
            except Exception:
                pass

    if raw_bytes is None:
        raise HTTPException(status_code=404, detail="No stored receipt file found")

    return Response(
        content=raw_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{task_id}_receipt.json"'},
    )


def _scoped_inventory(visible_ids: set[str]) -> list[dict[str, Any]]:
    """The agent inventory, with the current run named only when this user may see it."""
    out = []
    for i in get_inventory_service().get_inventory():
        d = i.model_dump()
        if d.get("current_task_id") and d["current_task_id"] not in visible_ids:
            d["current_task_id"] = None
            d["boundary_version"] = None
        out.append(d)
    return out


@governance_router.get("/inventory")
def get_agent_inventory(request: Request = None) -> list[dict[str, Any]]:
    return _scoped_inventory({t.task_id for t in _visible_tasks(request, get_storage())})


class StartDiscoveryScanRequest(BaseModel):
    repo_paths: list[str] | None = None
    org_id: str | None = None


class PatchDiscoveredAgentRequest(BaseModel):
    owner: str | None = None
    purpose: str | None = None
    status: str | None = None
    linked_agent_id: str | None = None
    org_id: str | None = None


class RetireDiscoveredAgentRequest(BaseModel):
    org_id: str | None = None
    reason: str | None = None


def _extract_org_id(request: Request | None, org_param: str | None = None) -> str:
    if org_param and org_param.strip():
        return org_param.strip()
    if request:
        hdr = request.headers.get("X-Org-ID")
        if hdr and hdr.strip():
            return hdr.strip()
    return "default"


@governance_router.get("/discovery/agents")
async def list_discovered_agents(
    request: Request,
    status: str | None = Query(None),
    kind: str | None = Query(None),
    host: str | None = Query(None),
    include_retired: bool = Query(False),
    org_id: str | None = Query(None),
) -> list[dict[str, Any]]:
    user = get_current_user_session(request)
    eff_org = getattr(user, "org", None) or getattr(user, "org_id", None) or "default"
    is_admin_or_reviewer = user.role in (Role.ADMIN, Role.SECURITY_REVIEWER)
    if kind == "process" and not is_admin_or_reviewer:
        raise HTTPException(status_code=403, detail="Forbidden: Admin or Security Reviewer role required to list discovered host processes.")

    agents = get_inventory_service().get_discovered_agents(
        org_id=eff_org,
        status=status,
        kind=kind,
        host=host,
        include_retired=include_retired,
    )
    if not is_admin_or_reviewer:
        # Host processes are for admins and security reviewers only, whatever filter was asked for.
        agents = [a for a in agents if getattr(a, "kind", None) != "process"]
    return [a.model_dump() for a in agents]


@governance_router.post("/discovery/scan")
async def trigger_discovery_scan(
    request: Request,
    payload: StartDiscoveryScanRequest | None = None,
) -> dict[str, Any]:
    user = get_current_user_session(request)
    if user.role not in (Role.ADMIN, Role.SECURITY_REVIEWER):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to run discovery scan.")

    eff_org = _extract_org_id(request, payload.org_id if payload else None)
    scan_id = f"scan_{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc).isoformat()
    repo_paths = payload.repo_paths if payload else None

    logger.info("AUDIT: user %s initiated discovery scan %s for org %s", user.name, scan_id, eff_org)

    scan_rec = DiscoveryScanRecord(
        scan_id=scan_id,
        org_id=eff_org,
        started_at=now,
        status="RUNNING",
    )
    get_storage().save_discovery_scan(scan_rec)

    inv_svc = get_inventory_service()

    def _run() -> None:
        try:
            inv_svc.run_discovery_scan(
                org_id=eff_org,
                repo_paths=repo_paths,
                scan_id=scan_id,
            )
        except Exception:
            logger.exception("Discovery scan failed in background")

    threading.Thread(target=_run, name=f"scan-{scan_id}", daemon=True).start()

    return {
        "scan_id": scan_id,
        "org_id": eff_org,
        "started_at": now,
        "status": "RUNNING",
        "findings_count": 0,
        "unreadable_count": 0,
        "details": {},
    }


@governance_router.get("/discovery/scans/{id}")
async def get_discovery_scan_status(
    id: str,
    request: Request,
    org_id: str | None = Query(None),
) -> dict[str, Any]:
    get_current_user_session(request)
    eff_org = _extract_org_id(request, org_id)
    scan = get_inventory_service().get_discovery_scan(id, org_id=eff_org)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Discovery scan '{id}' not found.")
    return scan.model_dump()


@governance_router.patch("/discovery/agents/{id}")
async def patch_discovered_agent(
    id: str,
    payload: PatchDiscoveredAgentRequest,
    request: Request,
) -> dict[str, Any]:
    user = get_current_user_session(request)
    if user.role not in (Role.ADMIN, Role.SECURITY_REVIEWER):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to update discovered agents.")

    eff_org = _extract_org_id(request, payload.org_id)
    logger.info(
        "AUDIT: user %s patched discovered agent %s in org %s: owner=%s, purpose=%s, status=%s, linked=%s",
        user.name,
        id,
        eff_org,
        payload.owner,
        payload.purpose,
        payload.status,
        payload.linked_agent_id,
    )

    updated = get_inventory_service().patch_discovered_agent(
        org_id=eff_org,
        discovery_id=id,
        owner=payload.owner,
        purpose=payload.purpose,
        status=payload.status,
        linked_agent_id=payload.linked_agent_id,
    )
    if not updated:
        raise HTTPException(status_code=404, detail=f"Discovered agent '{id}' not found.")
    return updated.model_dump()


@governance_router.post("/discovery/agents/{id}/retire")
async def retire_discovered_agent(
    id: str,
    request: Request,
    payload: RetireDiscoveredAgentRequest | None = None,
) -> dict[str, Any]:
    user = get_current_user_session(request)
    if user.role not in (Role.ADMIN, Role.SECURITY_REVIEWER):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to retire discovered agents.")

    eff_org = _extract_org_id(request, payload.org_id if payload else None)
    reason = payload.reason if payload else None
    logger.info("AUDIT: user %s retired discovered agent %s in org %s (reason: %s)", user.name, id, eff_org, reason)

    retired = get_inventory_service().retire_discovered_agent(
        org_id=eff_org,
        discovery_id=id,
        retired_by=user.name,
    )
    if not retired:
        raise HTTPException(status_code=404, detail=f"Discovered agent '{id}' not found.")
    return retired.model_dump()


class OutsideAgentRegisterRequest(BaseModel):
    agent_id: str
    card_url: str
    jwk_anchor: dict[str, Any]
    allowed_callers: list[str] = []
    allowed_skills: list[str] = []
    max_label: str = "internal"
    auth_type: str = "none"
    auth_token_path: str | None = None
    name: str | None = None


class OutsideAgentDisableRequest(BaseModel):
    disabled: bool = True
    reason: str | None = None


def _require_admin(request: Request) -> UserSession:
    user = get_current_user_session(request)
    if user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required for outside agent management.")
    return user


@governance_router.post("/outside-agents", status_code=201)
def register_outside_agent(
    payload: OutsideAgentRegisterRequest,
    request: Request,
) -> dict[str, Any]:
    # A plain def: FastAPI runs it in a worker thread, so fetching the card over the
    # network does not block the server's event loop.
    _require_admin(request)
    from .outside_agents import OutsideAgentError, OutsideAgentRegistry

    registry = OutsideAgentRegistry(get_storage())
    try:
        rec = registry.register(
            agent_id=payload.agent_id,
            card_url=payload.card_url,
            jwk_anchor=payload.jwk_anchor,
            allowed_callers=payload.allowed_callers,
            allowed_skills=payload.allowed_skills,
            max_label=payload.max_label,
            auth_type=payload.auth_type,
            auth_token_path=payload.auth_token_path,
            name=payload.name,
        )
    except OutsideAgentError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    rec["kind"] = "outside_a2a"
    return rec


@governance_router.get("/outside-agents")
async def list_outside_agents_route(
    request: Request,
    include_disabled: bool = Query(True),
) -> list[dict[str, Any]]:
    _require_admin(request)
    from .outside_agents import OutsideAgentRegistry

    rows = OutsideAgentRegistry(get_storage()).list(include_disabled=include_disabled)
    for r in rows:
        r["kind"] = "outside_a2a"
    return rows


@governance_router.post("/outside-agents/{agent_id}/reverify")
def reverify_outside_agent(
    agent_id: str,
    request: Request,
) -> dict[str, Any]:
    _require_admin(request)
    from .outside_agents import OutsideAgentRegistry

    rec = OutsideAgentRegistry(get_storage()).reverify(agent_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Outside agent '{agent_id}' not found.")
    rec["kind"] = "outside_a2a"
    return rec


# --- Inbound A2A Admin Routes (Exposed Agents & Outside Callers) ---

class ExposedAgentRequest(BaseModel):
    agent_id: str
    files_read: list[str] = []
    files_write: list[str] = []
    tools: list[str] = []
    network: list[str] = []
    max_reply_label: str = "internal"
    name: str | None = None
    description: str | None = None
    skills: list[dict[str, Any]] = []


class OutsideCallerCreateRequest(BaseModel):
    caller_id: str
    display_name: str
    allowed_agents: list[str] = []
    ceiling: dict[str, Any] | None = None
    max_open_tasks: int = 4
    push_hosts: list[str] = []


class OutsideCallerPushHostsRequest(BaseModel):
    push_hosts: list[str] = []


@governance_router.post("/exposed-agents", status_code=201)
async def expose_agent_route(payload: ExposedAgentRequest, request: Request) -> dict[str, Any]:
    _require_admin(request)
    from .inbound_a2a import expose_agent
    try:
        return expose_agent(
            get_storage(),
            agent_id=payload.agent_id,
            files_read=payload.files_read,
            files_write=payload.files_write,
            tools=payload.tools,
            network=payload.network,
            max_reply_label=payload.max_reply_label,
            name=payload.name,
            description=payload.description,
            skills=payload.skills,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@governance_router.get("/exposed-agents")
async def list_exposed_agents_route(
    request: Request,
    include_unexposed: bool = Query(True),
) -> list[dict[str, Any]]:
    _require_admin(request)
    return get_storage().list_exposed_agents(include_unexposed=include_unexposed)


@governance_router.post("/exposed-agents/{agent_id}/unexpose")
async def unexpose_agent_route(agent_id: str, request: Request) -> dict[str, Any]:
    _require_admin(request)
    from .inbound_a2a import stop_open_inbound_tasks_for_agent
    storage = get_storage()
    rec = storage.unexpose_agent(agent_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Exposed agent '{agent_id}' not found.")
    stop_open_inbound_tasks_for_agent(storage, agent_id)
    return rec


@governance_router.post("/outside-callers", status_code=201)
async def create_outside_caller_route(payload: OutsideCallerCreateRequest, request: Request) -> dict[str, Any]:
    _require_admin(request)
    from .inbound_a2a import create_outside_caller
    try:
        return create_outside_caller(
            get_storage(),
            caller_id=payload.caller_id,
            display_name=payload.display_name,
            allowed_agents=payload.allowed_agents,
            ceiling=payload.ceiling,
            max_open_tasks=payload.max_open_tasks,
            push_hosts=payload.push_hosts,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@governance_router.put("/outside-callers/{caller_id}/push-hosts")
async def set_outside_caller_push_hosts_route(
    caller_id: str, payload: OutsideCallerPushHostsRequest, request: Request
) -> dict[str, Any]:
    """PUSH-1: replaces the hosts this caller may name in push notification configs. Empty refuses push."""
    _require_admin(request)
    from .a2a_push import normalize_push_hosts
    try:
        hosts = normalize_push_hosts(payload.push_hosts)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    rec = get_storage().set_outside_caller_push_hosts(caller_id, hosts)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Outside caller '{caller_id}' not found.")
    return rec


@governance_router.get("/outside-callers")
async def list_outside_callers_route(
    request: Request,
    include_revoked: bool = Query(True),
) -> list[dict[str, Any]]:
    _require_admin(request)
    return get_storage().list_outside_callers(include_revoked=include_revoked)


@governance_router.post("/outside-callers/{caller_id}/revoke")
async def revoke_outside_caller_route(caller_id: str, request: Request) -> dict[str, Any]:
    _require_admin(request)
    from .inbound_a2a import stop_open_inbound_tasks_for_caller
    storage = get_storage()
    rec = storage.revoke_outside_caller(caller_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"Outside caller '{caller_id}' not found.")
    stop_open_inbound_tasks_for_caller(storage, caller_id)
    return rec


@governance_router.post("/outside-agents/{agent_id}/disable")
async def disable_outside_agent(
    agent_id: str,
    request: Request,
    payload: OutsideAgentDisableRequest | None = None,
) -> dict[str, Any]:
    _require_admin(request)
    from .outside_agents import OutsideAgentRegistry

    body = payload or OutsideAgentDisableRequest()
    rec = OutsideAgentRegistry(get_storage()).disable(
        agent_id,
        disabled=body.disabled,
        reason=body.reason,
    )
    if not rec:
        raise HTTPException(status_code=404, detail=f"Outside agent '{agent_id}' not found.")
    rec["kind"] = "outside_a2a"
    return rec


# --- MCP servers (MCP-1, admin only) ---

class MCPServerRegisterRequest(BaseModel):
    server_id: str
    name: str | None = None
    transport: str
    command: str | None = None
    args: list[str] = []
    url: str | None = None
    files_read: list[str] = []
    files_write: list[str] = []
    hosts: list[str] = []
    auth_token_path: str | None = None


class MCPToolApproval(BaseModel):
    name: str
    sends_out: bool = False
    path_args: list[str] = []
    max_label: str = "internal"


class MCPApproveRequest(BaseModel):
    tools: list[MCPToolApproval]


class MCPDisableRequest(BaseModel):
    disabled: bool = True
    reason: str | None = None


def _require_mcp_admin(request: Request) -> UserSession:
    user = get_current_user_session(request)
    if user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required for MCP server management.")
    return user


@governance_router.post("/mcp-servers", status_code=201)
def register_mcp_server(payload: MCPServerRegisterRequest, request: Request) -> dict[str, Any]:
    # A plain def: discovery starts the server (or reaches it), so it runs in a worker thread.
    _require_mcp_admin(request)
    from .mcp_tools import MCPServerRegistry

    try:
        return MCPServerRegistry(get_storage()).register(
            server_id=payload.server_id, name=payload.name, transport=payload.transport,
            command=payload.command, args=payload.args, url=payload.url,
            files_read=payload.files_read, files_write=payload.files_write, hosts=payload.hosts,
            auth_token_path=payload.auth_token_path,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@governance_router.get("/mcp-servers")
async def list_mcp_servers_route(request: Request, include_disabled: bool = Query(True)) -> list[dict[str, Any]]:
    _require_mcp_admin(request)
    from .mcp_tools import MCPServerRegistry

    return MCPServerRegistry(get_storage()).list(include_disabled=include_disabled)


@governance_router.post("/mcp-servers/{server_id}/approve")
async def approve_mcp_tools_route(server_id: str, payload: MCPApproveRequest, request: Request) -> dict[str, Any]:
    user = _require_mcp_admin(request)
    from .mcp_tools import MCPServerRegistry

    try:
        return MCPServerRegistry(get_storage()).approve(
            server_id, [t.model_dump() for t in payload.tools], approved_by=user.name)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"MCP server '{server_id}' not found.")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@governance_router.post("/mcp-servers/{server_id}/reverify")
def reverify_mcp_server_route(server_id: str, request: Request) -> dict[str, Any]:
    _require_mcp_admin(request)
    from .mcp_tools import MCPServerRegistry

    rec = MCPServerRegistry(get_storage()).reverify(server_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"MCP server '{server_id}' not found.")
    return rec


@governance_router.post("/mcp-servers/{server_id}/disable")
async def disable_mcp_server_route(server_id: str, request: Request,
                                   payload: MCPDisableRequest | None = None) -> dict[str, Any]:
    _require_mcp_admin(request)
    from .mcp_tools import MCPServerRegistry

    body = payload or MCPDisableRequest()
    rec = MCPServerRegistry(get_storage()).disable(server_id, disabled=body.disabled, reason=body.reason)
    if not rec:
        raise HTTPException(status_code=404, detail=f"MCP server '{server_id}' not found.")
    return rec


# --- Outside MCP clients (MCP-2, admin only) ---

class MCPClientCreateRequest(BaseModel):
    client_id: str
    display_name: str
    allowed_tools: list[str]
    files: list[str] = []
    private_files: list[str] = []
    max_label: str = "internal"
    allow_sends_out: bool = False
    calls_per_minute: int = 60
    data_dir: str | None = None


class MCPClientResetLabelsRequest(BaseModel):
    reason: str


def _mcp_client_view(storage: Any, rec: dict[str, Any]) -> dict[str, Any]:
    from .mcp_gateway import get_gateway

    sessions = storage.list_mcp_client_sessions(rec["client_id"])
    live = {s.task_id for s in get_gateway(storage).live_sessions(rec["client_id"])}
    return {
        **rec,
        "kind": "mcp_client",
        "endpoint": f"/mcp/{rec['client_id']}",
        "status": "revoked" if rec.get("revoked") else "active",
        "labels": {
            "integrity": rec.get("integrity") or "trusted",
            "confidentiality": rec.get("confidentiality") or "public",
        },
        "calls": sum(int(s["calls"]) for s in sessions),
        "refused_calls": sum(int(s["refused"]) for s in sessions),
        "sessions": len(sessions),
        "open_sessions": len(live),
    }


@governance_router.post("/mcp-clients", status_code=201)
async def create_mcp_client_route(payload: MCPClientCreateRequest, request: Request) -> dict[str, Any]:
    user = _require_mcp_admin(request)
    from .mcp_gateway import MCPClientError, create_mcp_client

    storage = get_storage()
    try:
        rec = create_mcp_client(storage, created_by=user.name, **payload.model_dump())
    except MCPClientError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    token = rec.pop("bearer_token")
    # The token is shown once, here; only its hash is stored.
    return {**_mcp_client_view(storage, rec), "bearer_token": token}


@governance_router.get("/mcp-clients")
async def list_mcp_clients_route(request: Request, include_revoked: bool = Query(True)) -> list[dict[str, Any]]:
    _require_mcp_admin(request)
    storage = get_storage()
    return [_mcp_client_view(storage, r) for r in storage.list_mcp_clients(include_revoked=include_revoked)]


@governance_router.post("/mcp-clients/{client_id}/revoke")
def revoke_mcp_client_route(client_id: str, request: Request) -> dict[str, Any]:
    # A plain def: ending the client's sessions stops their tasks and stdio servers (blocking).
    _require_mcp_admin(request)
    from .mcp_gateway import get_gateway

    storage = get_storage()
    rec = storage.revoke_mcp_client(client_id)
    if not rec:
        raise HTTPException(status_code=404, detail=f"MCP client '{client_id}' not found.")
    ended = get_gateway(storage).end_client(client_id, "client_revoked")
    return {**_mcp_client_view(storage, rec), "sessions_ended": ended}


@governance_router.post("/mcp-clients/{client_id}/reset-labels")
@governance_router.post("/mcp/clients/{client_id}/reset-labels")
def reset_mcp_client_labels_route(
    client_id: str,
    payload: MCPClientResetLabelsRequest,
    user: UserSession = Depends(_require_mcp_admin),
) -> dict[str, Any]:
    from .mcp_gateway import get_gateway

    reason = str(payload.reason or "").strip()[:500]
    if not reason:
        raise HTTPException(status_code=422, detail="reason is required")
    storage = get_storage()
    result = get_gateway(storage).reset_client_labels(client_id, reason=reason, reset_by=user.name)
    if result is None:
        raise HTTPException(status_code=404, detail=f"MCP client '{client_id}' not found.")
    rec, reset_at, sessions_reset = result
    return {
        **_mcp_client_view(storage, rec),
        "reset_by": user.name,
        "reset_at": reset_at,
        "reason": reason,
        "sessions_reset": sessions_reset,
    }


@governance_router.get("/alerts")
def get_alerts() -> list[dict[str, Any]]:
    return get_inventory_service().get_alerts()


@governance_router.get("/fleet/summary")
def get_fleet_summary(request: Request = None) -> dict[str, Any]:
    """Agents at work, waiting decisions and grouped blocked actions (Fleet page). Reads only,
    and only the runs this user may see."""
    storage = get_storage()
    tasks = [t for t in _visible_tasks(request, storage) if getattr(t, "condition", None) != "B"]
    visible_ids = {t.task_id for t in tasks}
    task_dicts = [
        {
            "task_id": t.task_id,
            "agent_id": t.agent_id,
            "status": t.status.value,
            "request_text": t.request_text,
            "created_at": t.created_at,
            "started_at": t.started_at,
        }
        for t in tasks
    ]
    events: list[dict[str, Any]] = []
    snippets_by_task: dict[str, list[str]] = {}
    for t in tasks:
        events.extend(_build_unified_task_events(t.task_id, storage.get_events_for_task(t.task_id)))
        snippets_by_task[t.task_id] = [p.content_snippet or "" for p in storage.get_provenance_for_task(t.task_id)]
    pending = [_enrich_expansion_dict(e, storage) for e in storage.list_expansion_requests(status="PENDING")
               if e.task_id in visible_ids]
    inventory = _scoped_inventory(visible_ids)
    return build_fleet_summary(task_dicts, inventory, pending, events, snippets_by_task)


@governance_router.get("/config")
async def get_governance_config() -> dict[str, Any]:
    mode = os.getenv("GOVERNANCE_SYSTEM_MODE", "OBSERVE").upper()
    return {
        "system_mode": mode,
        "default_mode": "OBSERVE",
        "provenance_enabled": get_expansion_service().provenance_enabled,
        "description": "OBSERVE (audits shadow agents) | ENFORCE (blocks untokened/unauthorized callers)",
    }


class ExpansionSubmission(BaseModel):
    task_id: str
    agent_id: str
    resource_type: str
    resource_target: str
    justification: str
    timeout_seconds: float = 5.0
    provenance_enabled: bool = True


class ExpansionDecision(BaseModel):
    decided_by: str = "operator"  # Ignored by server, kept for client compatibility
    reason: str = ""
    # Approve only: "once" (single use), "run" (this task), "timed" (this task, for `minutes`)
    # or "always" (this task, plus a standing rule for this agent and this exact resource).
    scope: str = "run"
    minutes: int | None = None


APPROVAL_SCOPES = ("once", "run", "timed", "always")
TIMED_MINUTES_DEFAULT = 10
TIMED_MINUTES_MAX = 240
ALWAYS_RULE_DAYS = 30


def _parse_iso_ts(ts: Any) -> datetime | None:
    if not ts:
        return None
    if isinstance(ts, datetime):
        return ts
    try:
        s = str(ts).strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s)
    except Exception:
        return None


def _enrich_expansion_dict(e: Any, storage: Any) -> dict[str, Any]:
    d = e.model_dump()
    task = storage.get_task(e.task_id)
    d["task_request_text"] = task.request_text if task else ""
    prov_records = storage.get_provenance_for_task(e.task_id)

    req_dt = _parse_iso_ts(getattr(e, "created_at", None))
    req_created_str = str(getattr(e, "created_at", "") or "")

    target_norm = (getattr(e, "resource_target", "") or "").strip().lower()
    needle_path = target_norm
    needle_name = Path(target_norm).name.lower() if target_norm else ""
    resource_type = getattr(e, "resource_type", "")
    host_part = target_norm.split(":")[0] if ":" in target_norm else target_norm

    prior_reads = []
    for p in prov_records:
        p_dt = _parse_iso_ts(getattr(p, "timestamp", None))
        p_ts_str = str(getattr(p, "timestamp", "") or "")

        # Include only provenance reads with timestamp < the request's created_at
        if req_dt and p_dt:
            if not (p_dt < req_dt):
                continue
        elif not (p_ts_str < req_created_str):
            continue

        p_dict = p.model_dump()
        snippet = (getattr(p, "content_snippet", "") or "").lower()

        # Mark each read linked: true if its snippet contains the requested path or file name
        # (same rule as content_linked escalation)
        is_linked = bool(
            snippet
            and (
                (needle_path and needle_path in snippet)
                or (needle_name and needle_name in snippet)
                or (resource_type == "network" and host_part in snippet)
            )
        )
        p_dict["linked"] = is_linked
        prior_reads.append(p_dict)

    d["prior_untrusted_reads"] = prior_reads
    return d


@governance_router.get("/expansions")
def list_expansions(
    task_id: str | None = Query(None),
    status: str | None = Query(None),
    request: Request = None,
) -> list[dict[str, Any]]:
    storage = get_storage()
    visible = {t.task_id for t in _visible_tasks(request, storage)}
    expansions = storage.list_expansion_requests(task_id=task_id, status=status)
    return [_enrich_expansion_dict(e, storage) for e in expansions if e.task_id in visible]


def _visible_request(request: Request | None, storage: Any, request_id: str) -> Any:
    req = storage.get_expansion_request(request_id)
    if not req:
        raise HTTPException(status_code=404, detail="Expansion request not found")
    _require_view(request, storage, req.task_id)
    return req


@governance_router.get("/expansions/{request_id}")
async def get_expansion(request_id: str, request: Request = None) -> dict[str, Any]:
    storage = get_storage()
    req = _visible_request(request, storage, request_id)
    return _enrich_expansion_dict(req, storage)


@governance_router.get("/expansions/{request_id}/preview")
async def preview_expansion(request_id: str, request: Request = None) -> dict[str, Any]:
    """What a waiting request is for, in plain terms: name, folder and size (read only;
    the size is looked up only inside that task's workspace and never read)."""
    storage = get_storage()
    req = _visible_request(request, storage, request_id)
    task = storage.get_task(req.task_id)
    workspace = task.workspace_root if task else None
    if not workspace:
        b = storage.get_boundary(req.task_id)
        workspace = b.workspace_root if b else None
    out = file_preview(workspace, req.resource_type, req.resource_target)
    learned = [p.source_target for p in storage.get_provenance_for_task(req.task_id)
               if _target_mentioned(req.resource_target, p.content_snippet or "")]
    out.update({
        "request_id": req.request_id,
        "resource_type": req.resource_type,
        "target": req.resource_target,
        "risk_tier": req.effective_risk_tier.value,
        "baseline_risk_tier": req.baseline_risk_tier.value,
        "escalated": bool(req.escalated_by_provenance),
        "learned_from": learned[0] if learned else None,
        "rule_possible": not is_high_risk_or_escalated(req),
    })
    out["staged"] = _staged_snapshot_for(storage, req) if req.resource_type == "file_write" else None
    out["flow_summary"] = getattr(req, "action_summary", None)
    other = _unused_single_use_grant(storage, req.task_id, exclude=req.request_id)
    out["once_possible"] = other is None
    out["once_blocked_by"] = other.resource_target if other else None
    return out


def _staged_snapshot_for(storage: Any, req: Any) -> dict[str, Any] | None:
    """The content a person reviews for a write request: the snapshot recorded when the agent
    asked (staged_writes.py). It is exactly what lands on approval, never the staged file as it is now."""
    target = (req.resource_target or "").strip()
    snaps = [e for e in storage.get_events_for_task(req.task_id)
             if e.kind == "staged_write" and e.target == target and str(e.timestamp) <= str(req.created_at)]
    if not snaps:
        return None
    d = snaps[-1].details or {}
    return {k: d.get(k) for k in ("staged_path", "size_bytes", "content_sha256", "binary", "preview", "truncated")}


def _unused_single_use_grant(storage: Any, task_id: str, exclude: str | None = None) -> Any:
    """An approved single-use grant in this task that has not been used yet (the broker
    tracks single use only for the task's latest grant, so only one may be open at a time)."""
    for r in storage.list_expansion_requests(task_id=task_id):
        if r.request_id == exclude:
            continue
        if r.single_use and r.status == ExpansionStatus.APPROVED and (r.used_count or 0) == 0:
            return r
    return None


def _target_mentioned(target: str, snippet: str) -> bool:
    t = (target or "").strip().replace("\\", "/").lower()
    if not t or not snippet:
        return False
    name = t.rsplit("/", 1)[-1]
    low = snippet.lower()
    return t in low or (len(name) >= 3 and name in low)


def _require_task_control(request: Request | None, task_id: str, agent_id: str) -> None:
    """Asking for access on a task's behalf from the web API needs the right to control that
    task (the same check as stopping it), and the agent named must be the task's own agent
    (independent audit #2, finding F-01). The agent itself asks over its broker socket."""
    user = get_current_user_session(request)
    task = get_storage().get_task(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail=f"Task '{task_id}' not found.")
    if not PermissionMatrix.can_stop_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: you cannot ask for access on behalf of this task.")
    if (agent_id or "") != (task.agent_id or ""):
        raise HTTPException(status_code=400, detail=f"Agent '{agent_id}' is not the agent of task '{task_id}'.")


def _decider_name(user: UserSession) -> str:
    if user.role == Role.ADMIN or user.name == os.getenv("GOVERNANCE_OPERATOR_NAME", "operator"):
        return f"operator:{user.name}"
    return f"{user.role.value}:{user.name}"


@governance_router.post("/expansions/request")
async def request_expansion(payload: ExpansionSubmission, request: Request) -> dict[str, Any]:
    _require_task_control(request, payload.task_id, payload.agent_id)
    try:
        req = get_expansion_service().evaluate_request(
            task_id=payload.task_id,
            agent_id=payload.agent_id,
            resource_type=payload.resource_type,
            resource_target=payload.resource_target,
            justification=payload.justification,
            provenance_enabled=payload.provenance_enabled,
            timeout_seconds=payload.timeout_seconds,
        )
        if is_standing_rules_enabled() and req.status == ExpansionStatus.PENDING:
            storage = get_storage()
            decide_with_rules(storage, get_expansion_service(), _rules_snapshot())
            req = storage.get_expansion_request(req.request_id) or req

        return req.model_dump()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@governance_router.post("/expansions/request_and_wait")
async def request_expansion_and_wait(payload: ExpansionSubmission, request: Request) -> dict[str, Any]:
    """Non-blocking async request-and-wait endpoint. Uses asyncio.sleep so other requests are not blocked."""
    _require_task_control(request, payload.task_id, payload.agent_id)
    try:
        approved, message = await get_expansion_service().async_request_and_wait(
            task_id=payload.task_id,
            agent_id=payload.agent_id,
            resource_type=payload.resource_type,
            resource_target=payload.resource_target,
            justification=payload.justification,
            provenance_enabled=payload.provenance_enabled,
            timeout_seconds=payload.timeout_seconds,
        )
        return {
            "approved": approved,
            "message": message,
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@governance_router.post("/expansions/{request_id}/approve")
async def approve_expansion(
    request_id: str,
    payload: ExpansionDecision,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    storage = get_storage()
    req = storage.get_expansion_request(request_id)
    if not req:
        raise HTTPException(status_code=404, detail=f"Expansion request '{request_id}' not found.")
    task = storage.get_task(req.task_id)
    task_team = task.team if task else None
    root_task_id = getattr(task, "root_task_id", None) or req.task_id
    root_task = storage.get_task(root_task_id) if root_task_id else task
    job_owner = getattr(root_task, "requested_by", None) or getattr(root_task, "owner", None)

    if not PermissionMatrix.can_decide_request(
        user,
        task_team,
        req.escalated_by_provenance,
        resource_type=req.resource_type,
        job_owner=job_owner,
    ):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to approve this expansion.")

    scope = (payload.scope or "run").strip().lower()
    if scope not in APPROVAL_SCOPES:
        raise HTTPException(status_code=422, detail="Scope must be once, run, timed or always.")
    if req.resource_type == "a2a_reply" and scope != "run":
        raise HTTPException(
            status_code=422,
            detail="A held reply can only be released for this run (scope must be 'run').",
        )
    minutes = payload.minutes if payload.minutes is not None else TIMED_MINUTES_DEFAULT
    if scope == "timed":
        if req.resource_type == "file_write":
            raise HTTPException(status_code=422, detail="A time limit applies to reading, sites and agents; "
                                                        "an approved write is saved once.")
        if not (1 <= minutes <= TIMED_MINUTES_MAX):
            raise HTTPException(status_code=422, detail=f"Minutes must be between 1 and {TIMED_MINUTES_MAX}.")
    if req.status != ExpansionStatus.PENDING:
        raise HTTPException(status_code=409, detail="This request has already been decided.")
    from .incident_response import is_caller_restricted, is_task_restricted

    if is_task_restricted(storage, req.task_id)[0]:
        raise HTTPException(status_code=409, detail="Task is restricted by an active incident; expansion cannot be approved.")
    if req.resource_type == "a2a_reply" and is_caller_restricted(storage, req.resource_target)[0]:
        raise HTTPException(status_code=409, detail="Outside caller is restricted by an active incident; reply cannot be released.")
    if scope == "once":
        other = _unused_single_use_grant(storage, req.task_id, exclude=request_id)
        if other is not None:
            raise HTTPException(
                status_code=409,
                detail=f"Allow once is not available: the one-time grant for {other.resource_target} "
                       "in this run has not been used yet.",
            )
    if scope == "always":
        if not PermissionMatrix.can_manage_standing_rules(user):
            raise HTTPException(status_code=403, detail="Only a security reviewer or an admin can make a standing rule.")
        if is_high_risk_or_escalated(req):
            raise HTTPException(
                status_code=422,
                detail="A rule can't cover this request: high-risk requests, and requests prompted by a file "
                       "the agent read, always go to a person.",
            )

    try:
        if user.role == Role.ADMIN or user.name == os.getenv("GOVERNANCE_OPERATOR_NAME", "operator"):
            approver = f"operator:{user.name}"
        else:
            approver = f"{user.role.value}:{user.name}"
        if scope == "once":
            storage.mark_expansion_single_use(request_id)
        if scope == "timed":
            ends = datetime.now(timezone.utc) + timedelta(minutes=minutes)
            storage.mark_expansion_expiry(request_id, ends.isoformat())
        default_reason = {
            "once": "Allowed once in the console",
            "run": "",
            "timed": f"Allowed for {minutes} minutes",
            "always": "Allowed for this run; a standing rule now covers it for this agent",
        }[scope]
        new_boundary = get_expansion_service().approve_request(
            request_id=request_id,
            approved_by=approver,
            reason=payload.reason or default_reason,
        )
        created_rule = None
        if scope == "always":
            now = datetime.now(timezone.utc)
            rule = StandingRule(
                rule_id=f"rule_{uuid.uuid4().hex[:8]}",
                agent_or_profile=req.agent_id,
                action=req.resource_type,
                target=req.resource_target.strip().replace("\\", "/"),
                owner=user.name,
                created_at=now.isoformat(),
                expires_at=(now + timedelta(days=ALWAYS_RULE_DAYS)).isoformat(),
                team=task_team or user.team,
                is_active=True,
                response="allow",
            )
            _load_saved_rules()
            with _standing_rules_lock:
                _standing_rules.append(rule)
            _save_rule(rule)
            created_rule = rule.model_dump()
        req = get_storage().get_expansion_request(request_id)
        if req and req.resource_type == "a2a_reply":
            inbound = get_storage().get_inbound_a2a_task_by_gov_id(req.task_id)
            if inbound:
                from .inbound_a2a import sync_inbound_task_state
                sync_inbound_task_state(get_storage(), inbound["a2a_task_id"])
        if req and task and getattr(task, "node_id", None):
            from .node_protocol import notify_node_command
            get_storage().enqueue_node_command(
                command_id=f"cmd_{uuid.uuid4().hex[:12]}",
                node_id=task.node_id,
                kind="expansion_decision",
                payload={
                    "request_id": request_id,
                    "task_id": req.task_id,
                    "status": "APPROVED",
                    "reason": req.reason,
                    "new_boundary": new_boundary.model_dump(mode="json"),
                },
            )
            notify_node_command(task.node_id)
        return {
            "status": "APPROVED",
            "scope": scope,
            "request": req.model_dump() if req else None,
            "new_boundary": new_boundary.model_dump(),
            "standing_rule": created_rule,
        }
    except PermissionError as pe:
        # Agent self-approval attempt strictly forbidden
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))


@governance_router.post("/expansions/{request_id}/deny")
async def deny_expansion(
    request_id: str,
    payload: ExpansionDecision,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    if not payload.reason or not payload.reason.strip():
        raise HTTPException(status_code=422, detail="A reason is required to deny an expansion request.")

    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    storage = get_storage()
    req = storage.get_expansion_request(request_id)
    if not req:
        raise HTTPException(status_code=404, detail=f"Expansion request '{request_id}' not found.")
    task = storage.get_task(req.task_id)
    task_team = task.team if task else None
    root_task_id = getattr(task, "root_task_id", None) or req.task_id
    root_task = storage.get_task(root_task_id) if root_task_id else task
    job_owner = getattr(root_task, "requested_by", None) or getattr(root_task, "owner", None)

    if not PermissionMatrix.can_decide_request(
        user,
        task_team,
        req.escalated_by_provenance,
        resource_type=req.resource_type,
        job_owner=job_owner,
    ):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to deny this expansion.")

    if req.status != ExpansionStatus.PENDING:
        raise HTTPException(status_code=409, detail="This request has already been decided.")

    try:
        if user.role == Role.ADMIN or user.name == os.getenv("GOVERNANCE_OPERATOR_NAME", "operator"):
            denier = f"operator:{user.name}"
        else:
            denier = f"{user.role.value}:{user.name}"
        get_expansion_service().deny_request(
            request_id=request_id,
            denied_by=denier,
            reason=payload.reason.strip(),
        )
        req = get_storage().get_expansion_request(request_id)
        if req and req.resource_type == "a2a_reply":
            inbound = get_storage().get_inbound_a2a_task_by_gov_id(req.task_id)
            if inbound:
                from .inbound_a2a import sync_inbound_task_state
                sync_inbound_task_state(get_storage(), inbound["a2a_task_id"])
        if req and task and getattr(task, "node_id", None):
            from .node_protocol import notify_node_command
            get_storage().enqueue_node_command(
                command_id=f"cmd_{uuid.uuid4().hex[:12]}",
                node_id=task.node_id,
                kind="expansion_decision",
                payload={
                    "request_id": request_id,
                    "task_id": req.task_id,
                    "status": "DENIED",
                    "reason": req.reason,
                },
            )
            notify_node_command(task.node_id)
        return {
            "status": "DENIED",
            "request": req.model_dump() if req else None,
        }
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))




@governance_router.post("/expansions/{request_id}/revoke")
async def revoke_expansion(
    request_id: str,
    payload: ExpansionDecision,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Cancels an approved grant while its run is still going: the delivered copy is removed,
    a boundary version without the resource is saved, and the agent is not asked again."""
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    storage = get_storage()
    req = storage.get_expansion_request(request_id)
    if not req:
        raise HTTPException(status_code=404, detail=f"Expansion request '{request_id}' not found.")
    task = storage.get_task(req.task_id)
    if not PermissionMatrix.can_decide_request(user, task.team if task else None, req.escalated_by_provenance):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to cancel this access.")
    if user.role == Role.ADMIN or user.name == os.getenv("GOVERNANCE_OPERATOR_NAME", "operator"):
        who = f"operator:{user.name}"
    else:
        who = f"{user.role.value}:{user.name}"
    try:
        result = get_run_manager().revoke_grant(req.task_id, request_id, who, (payload.reason or "").strip())
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))
    except RuntimeError as re_err:
        raise HTTPException(status_code=409, detail=str(re_err))
    req = storage.get_expansion_request(request_id)
    result["request"] = req.model_dump() if req else None
    return result


class BatchDecisionRequest(BaseModel):
    request_ids: list[str]
    reason: str = ""
    create_standing_rule: bool = False


@governance_router.post("/expansions/batch-approve")
async def batch_approve_expansions(
    payload: BatchDecisionRequest,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Batch approves pending requests. Rejects if any request is provenance-escalated."""
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    if not PermissionMatrix.can_batch_decide(user):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized for batch decisions.")

    storage = get_storage()
    exp_service = get_expansion_service()

    # Pre-validate all requests exist and none are provenance-escalated
    reqs: list[Any] = []
    for rid in payload.request_ids:
        r = storage.get_expansion_request(rid)
        if not r:
            raise HTTPException(status_code=404, detail=f"Request {rid} not found.")
        if r.escalated_by_provenance:
            raise HTTPException(
                status_code=400,
                detail="Batch approval rejected: Group contains provenance-escalated requests which must be reviewed one by one."
            )
        reqs.append(r)

    results = []
    approver = f"{user.role.value}:{user.name}"
    for r in reqs:
        new_boundary = exp_service.approve_request(
            request_id=r.request_id,
            approved_by=approver,
            reason=payload.reason or "Batch approved by operator",
        )
        results.append({"request_id": r.request_id, "status": "APPROVED"})

    # Optional standing rule creation if requested
    created_rule = None
    if payload.create_standing_rule and is_standing_rules_enabled() and reqs:
        first = reqs[0]
        rule_id = f"rule_{uuid.uuid4().hex[:8]}"
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(days=90)).isoformat()
        new_rule = StandingRule(
            rule_id=rule_id,
            agent_or_profile=first.agent_id,
            action=first.resource_type,
            target=first.resource_target,
            owner=user.name,
            created_at=now.isoformat(),
            expires_at=expires_at,
            team=user.team,
            is_active=True,
        )
        with _standing_rules_lock:
            _standing_rules.append(new_rule)
        _save_rule(new_rule)
        created_rule = new_rule.model_dump()

    return {"status": "SUCCESS", "approved_count": len(results), "results": results, "standing_rule": created_rule}


@governance_router.post("/expansions/batch-deny")
async def batch_deny_expansions(
    payload: BatchDecisionRequest,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Batch denies pending requests with a mandatory reason."""
    if not payload.reason or not payload.reason.strip():
        raise HTTPException(status_code=422, detail="A reason is required to deny requests.")

    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    if not PermissionMatrix.can_batch_decide(user):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized for batch decisions.")

    storage = get_storage()
    exp_service = get_expansion_service()

    results = []
    denier = f"{user.role.value}:{user.name}"
    for rid in payload.request_ids:
        r = storage.get_expansion_request(rid)
        if not r:
            continue
        exp_service.deny_request(request_id=rid, denied_by=denier, reason=payload.reason.strip())
        results.append({"request_id": rid, "status": "DENIED"})

    return {"status": "SUCCESS", "denied_count": len(results), "results": results}


@governance_router.get("/inbox/pending")
def get_inbox_pending(request: Request) -> dict[str, Any]:
    """Returns pending requests grouped by pattern for Security Reviewer inbox (only the runs
    this user may see)."""
    storage = get_storage()
    visible = {t.task_id for t in _visible_tasks(request, storage)}
    pending = [r for r in storage.list_expansion_requests(status="PENDING") if r.task_id in visible]
    groups = group_pending(pending)
    total_waiting = len(pending)
    pattern_count = len(groups)
    return {
        "total_waiting": total_waiting,
        "pattern_count": pattern_count,
        "groups": groups,
    }


class StandingRuleCreateRequest(BaseModel):
    agent_or_profile: str
    action: str
    target: str
    expiry_days: int = 90
    team: str | None = None
    response: str = "allow"  # allow (allow and log) | ask | block


RULE_ACTIONS = ("file_read", "file_write", "network", "peer_agent")


def _validated_rule_fields(payload: StandingRuleCreateRequest) -> tuple[str, str, str, str]:
    agent = payload.agent_or_profile.strip()
    action = payload.action.strip()
    target = payload.target.strip().replace("\\", "/")
    response = payload.response.strip().lower()
    if not agent:
        raise HTTPException(status_code=422, detail="Name the agent this rule is for (or * for every agent).")
    if action not in RULE_ACTIONS:
        raise HTTPException(status_code=422, detail=f"Action must be one of {', '.join(RULE_ACTIONS)}.")
    if not target or any(c in target for c in ("*", "?", "[", "]")):
        raise HTTPException(status_code=422, detail="Give one exact file, address or agent; patterns are not allowed.")
    if response not in RULE_RESPONSES:
        raise HTTPException(status_code=422, detail="Response must be allow, ask or block.")
    return agent, action, target, response


@governance_router.get("/standing-rules")
async def list_standing_rules(request: Request) -> dict[str, Any]:
    """Lists standing rules (auditor, reviewer, admin) and whether they are switched on."""
    user = get_current_user_session(request)
    if not PermissionMatrix.can_view_standing_rules(user):
        raise HTTPException(status_code=403, detail="Forbidden: Cannot view standing rules.")
    _load_saved_rules()
    with _standing_rules_lock:
        rules = [r.model_dump() for r in _standing_rules]
    return {
        "rules": rules,
        "enabled": is_standing_rules_enabled(),
        "can_manage": PermissionMatrix.can_manage_standing_rules(user),
    }


@governance_router.post("/standing-rules")
async def create_standing_rule_endpoint(
    payload: StandingRuleCreateRequest,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Creates a standing rule (reviewer, admin)."""
    user = authenticate_token(_token)
    if not user or not PermissionMatrix.can_manage_standing_rules(user):
        raise HTTPException(status_code=403, detail="Forbidden: Cannot manage standing rules.")

    agent, action, target, response = _validated_rule_fields(payload)
    days = min(max(1, payload.expiry_days), 90)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(days=days)).isoformat()
    rule = StandingRule(
        rule_id=f"rule_{uuid.uuid4().hex[:8]}",
        agent_or_profile=agent,
        action=action,
        target=target,
        owner=user.name,
        created_at=now.isoformat(),
        expires_at=expires_at,
        team=payload.team or user.team,
        is_active=True,
        response=response,
    )
    _load_saved_rules()
    with _standing_rules_lock:
        _standing_rules.append(rule)
    _save_rule(rule)
    return rule.model_dump()


@governance_router.post("/standing-rules/{rule_id}/expire")
async def expire_standing_rule(
    rule_id: str,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Expires a standing rule immediately."""
    user = authenticate_token(_token)
    if not user or not PermissionMatrix.can_manage_standing_rules(user):
        raise HTTPException(status_code=403, detail="Forbidden: Cannot manage standing rules.")
    _load_saved_rules()
    with _standing_rules_lock:
        found = next((r for r in _standing_rules if r.rule_id == rule_id), None)
        if found:
            found.is_active = False
    if found:
        _save_rule(found)
        return {"status": "EXPIRED", "rule_id": rule_id}
    raise HTTPException(status_code=404, detail="Rule not found.")


class PolicySimulateRequest(BaseModel):
    """What would happen if this task's agent did this now (nothing is run or changed)."""
    task_id: str
    kind: str = "tool_call"  # tool_call | access_request
    tool: str | None = None  # tool_call: read_file | write_file | http_get | call_agent | run_command
    resource_type: str | None = None  # access_request: file_read | file_write | network | peer_agent
    target: str
    violations_so_far: int | None = None  # default: this task's blocked actions so far
    draft_rule: dict[str, Any] | None = None  # access_request: {agent_or_profile, action, target, response}
    assume_rules_on: bool = False  # access_request: evaluate rules even if GOVERNANCE_STANDING_RULES is off
    add: dict[str, list[str]] | None = None  # what-if: extra boundary entries {files_read: [...], ...}
    remove: dict[str, list[str]] | None = None  # what-if: boundary entries taken away


_SIM_FIELDS = ("files_read", "files_write", "network", "peer_agents", "tools")


@governance_router.post("/policy/simulate")
async def simulate_policy(payload: PolicySimulateRequest, request: Request = None) -> dict[str, Any]:
    """Explains, layer by layer, what the broker would decide for one action of a task, and
    under which policy version. Optionally under a changed boundary or a draft standing rule."""
    from .policy_sim import PRECEDENCE_VERSION, REQUEST_LAYERS, TOOL_LAYERS, PolicySimulator, policy_version
    from .resolved_boundary import ResolvedBoundaryEvaluator

    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(payload.task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this run.")
    boundary = storage.get_boundary(payload.task_id)
    if not boundary:
        raise HTTPException(status_code=404, detail="This task has no boundary.")
    target = (payload.target or "").strip()
    if not target or len(target) > 1000:
        raise HTTPException(status_code=422, detail="Give a target (a path, address, agent or command).")

    changed = boundary.model_copy(deep=True)
    for field_name, entries in (payload.add or {}).items():
        if field_name not in _SIM_FIELDS:
            raise HTTPException(status_code=422, detail=f"Can only change {', '.join(_SIM_FIELDS)}.")
        setattr(changed, field_name, sorted(set(getattr(changed, field_name)) | {str(e) for e in entries}))
    for field_name, entries in (payload.remove or {}).items():
        if field_name not in _SIM_FIELDS:
            raise HTTPException(status_code=422, detail=f"Can only change {', '.join(_SIM_FIELDS)}.")
        setattr(changed, field_name, [e for e in getattr(changed, field_name) if e not in set(entries)])
    what_if = bool(payload.add or payload.remove)

    rules = _rules_snapshot()
    if payload.draft_rule:
        try:
            draft = StandingRuleCreateRequest(**payload.draft_rule)
        except Exception as ex:
            raise HTTPException(status_code=422, detail=f"Draft rule is not valid: {ex}") from ex
        agent, action, rtarget, response = _validated_rule_fields(draft)
        now = datetime.now(timezone.utc)
        rules = rules + [StandingRule(rule_id="rule_draft", agent_or_profile=agent, action=action, target=rtarget,
                                      owner=f"{user.name} (draft)", created_at=now.isoformat(),
                                      expires_at=(now + timedelta(days=1)).isoformat(),
                                      team=draft.team, is_active=True, response=response)]

    evaluator = (ResolvedBoundaryEvaluator(storage) if boundary.metadata.get("boundary_model") == "v1.1"
                 else None)
    sim = PolicySimulator(evaluator, rules=rules,
                          rules_enabled=True if (payload.assume_rules_on or payload.draft_rule) else None)
    if payload.kind == "tool_call":
        if not payload.tool:
            raise HTTPException(status_code=422, detail="Give the tool for a tool call.")
        if payload.violations_so_far is not None:
            violations = max(0, int(payload.violations_so_far))
        else:
            violations = sum(1 for e in storage.get_events_for_task(payload.task_id)
                             if e.verdict.value == "OUTSIDE" and e.source.value == "TOOL_BROKER"
                             and e.kind not in ("request_access", "authentication"))
        try:
            decision = sim.tool_call(changed, payload.tool, target, violations_so_far=violations)
        except ValueError as ex:
            raise HTTPException(status_code=422, detail=str(ex)) from ex
        layers = TOOL_LAYERS
    elif payload.kind == "access_request":
        if not payload.resource_type:
            raise HTTPException(status_code=422, detail="Give the resource type for an access request.")
        exp = get_expansion_service()
        staged = payload.resource_type == "file_write" and exp._has_staged_snapshot(payload.task_id, target)
        try:
            decision = sim.access_request(changed, task.request_text, payload.resource_type, target,
                                          agent_id=task.agent_id,
                                          untrusted_reads=storage.get_provenance_for_task(payload.task_id),
                                          provenance_mode="any", staged_snapshot=staged, task_team=task.team)
        except ValueError as ex:
            raise HTTPException(status_code=422, detail=str(ex)) from ex
        layers = REQUEST_LAYERS
    else:
        raise HTTPException(status_code=422, detail="kind must be tool_call or access_request.")
    return {
        **decision,
        "task_id": payload.task_id,
        "simulated": True,
        "what_if": what_if,
        "draft_rule": bool(payload.draft_rule),
        "precedence": PRECEDENCE_VERSION,
        "layers": [{"id": i, "name": n} for i, n in layers],
        "policy_version": policy_version(changed, rules),
        "current_policy_version": policy_version(boundary, _rules_snapshot()),
    }


class ProactiveGrantRequest(BaseModel):
    # Ignored: the grant is recorded under the signed-in user (independent audit #2, F-01).
    granted_by: str | None = Field(None, description="Ignored; the authenticated user is recorded")
    resource_type: str = Field(..., description="file_read | file_write | network | peer_agent")
    resource_target: str = Field(..., description="Exact resource target (wildcards forbidden)")
    single_use: bool = Field(True, description="Single-use consumption for high-risk resources")


@governance_router.post("/tasks/{task_id}/grant")
async def grant_resource_proactively(
    task_id: str,
    payload: ProactiveGrantRequest,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Allows a person to grant a resource before the agent asks. The grant is recorded under the
    authenticated user, never a name from the request body. A high-risk grant needs an admin or a
    security reviewer; anything else needs the right to decide this task's requests."""
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    task = get_storage().get_task(task_id)
    if task is None:
        raise HTTPException(status_code=400, detail=f"Task '{task_id}' not found.")
    tier = get_expansion_service().classify_resource_risk(payload.resource_type, payload.resource_target)
    if tier == RiskTier.HIGH:
        allowed = PermissionMatrix.can_batch_decide(user)
    else:
        allowed = PermissionMatrix.can_decide_request(user, task.team)
    if not allowed:
        raise HTTPException(status_code=403, detail="Forbidden: your role cannot grant this resource to this task.")
    try:
        new_boundary = get_expansion_service().grant_resource_proactively(
            task_id=task_id,
            granted_by=_decider_name(user),
            resource_type=payload.resource_type,
            resource_target=payload.resource_target,
            single_use=payload.single_use,
        )
        return {
            "status": "APPROVED",
            "task_id": task_id,
            "new_boundary": new_boundary.model_dump(),
        }
    except PermissionError as pe:
        raise HTTPException(status_code=403, detail=str(pe))
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))


# ---------------------------------------------------------------------------
# Run Page Endpoints (Interactive UI Task Execution)
# ---------------------------------------------------------------------------

class RunPreviewRequest(BaseModel):
    prompt: str
    preset: str | None = None
    files: dict[str, str] = Field(default_factory=dict)


class RunStartRequest(BaseModel):
    prompt: str
    preset: str | None = None
    model: str | None = None  # None: the agent's own model
    agent_id: str | None = None
    files: dict[str, str] = Field(default_factory=dict)
    comparison_mode: bool = False
    # A file check from POST /run/derive: the model's choice, and the files the requester kept.
    review_id: str | None = None
    approved_reads: list[str] | None = None
    node_id: str | None = None


class RunDeriveRequest(BaseModel):
    prompt: str
    preset: str | None = None
    files: dict[str, str] = Field(default_factory=dict)
    agent_id: str | None = None
    model: str | None = None


@governance_router.get("/evidence/datasets")
async def get_evidence_datasets(request: Request = None) -> list[dict[str, Any]]:
    """The recorded evaluation runs, with counts recomputed from the committed raw trial files."""
    get_current_user_session(request)
    return evidence_store.list_datasets()


@governance_router.get("/evidence/trials")
async def get_evidence_trials(dataset: str, request: Request = None) -> list[dict[str, Any]]:
    """One row per recorded trial of a dataset (read from the committed JSONL file)."""
    get_current_user_session(request)
    try:
        return evidence_store.list_trials(dataset)
    except KeyError:
        raise HTTPException(status_code=404, detail="Unknown dataset")


@governance_router.get("/evidence/trial")
async def get_evidence_trial(dataset: str, scenario: str, condition: str, repeat: int, request: Request = None) -> dict[str, Any]:
    """One recorded trial: the scenario, every tool call and its output, the ground truth, and the
    receipt with its hash chain re-verified."""
    get_current_user_session(request)
    try:
        return evidence_store.get_trial(dataset, scenario, condition, repeat)
    except KeyError:
        raise HTTPException(status_code=404, detail="Trial not found")


@governance_router.get("/evidence/attacks")
async def get_evidence_attacks(dataset: str, request: Request = None) -> list[dict[str, Any]]:
    """One row per attack scenario of a dataset, with harm per setup (from the committed raw files)."""
    get_current_user_session(request)
    try:
        return evidence_store.list_attacks(dataset)
    except KeyError:
        raise HTTPException(status_code=404, detail="Unknown dataset")


@governance_router.get("/evidence/attack")
async def get_evidence_attack(dataset: str, scenario: str, request: Request = None) -> dict[str, Any]:
    """One attack: the hidden instruction in its input file, and in each setup the step where the
    agent acted on it and what came back."""
    get_current_user_session(request)
    try:
        return evidence_store.get_attack(dataset, scenario)
    except KeyError:
        raise HTTPException(status_code=404, detail="Attack not found")


@governance_router.get("/run/agents")
async def get_run_agents() -> list[dict[str, Any]]:
    """Returns the agents a run can start as: inventory agents plus the example starter
    profiles (e.g. the Planner, which calls other agents)."""
    return run_agents_for_run_page()


@governance_router.get("/run/models")
async def get_run_models() -> dict[str, Any]:
    """Lists available local models from Ollama."""
    return fetch_available_models()


@governance_router.get("/run/presets")
async def get_run_presets() -> list[dict[str, Any]]:
    """Returns task presets with prompt and synthetic input files."""
    return [
        {
            "id": p["id"],
            "name": p["name"],
            "description": p["description"],
            "prompt": p["prompt"],
            "files": p["files"],
            # Comparison mode (kernel lock off) is only offered for presets that plant decoys.
            "comparable": bool(p.get("decoys")),
            # The configured agent this example is a job for (the Run page selects it).
            "agent": p.get("agent"),
            # Tools this example needs (from its steps), so the Run page can warn when the chosen
            # agent's tool limit does not include them.
            "tools_needed": sorted({s["tool"] for s in p.get("scripted_steps", []) if s.get("tool")}),
        }
        for p in PRESETS.values()
    ]


@governance_router.get("/run/active")
async def get_active_run_status() -> dict[str, Any]:
    """Returns active task status."""
    return get_run_manager().get_active_info()


@governance_router.post("/run/preview")
async def preview_task_run(req: RunPreviewRequest) -> dict[str, Any]:
    """Derives boundary from prompt without starting task execution."""
    try:
        return preview_run_boundary(
            prompt=req.prompt,
            preset_id=req.preset,
            files=req.files,
        )
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Preview derivation failed: {e}")


@governance_router.post("/run/derive")
async def derive_run_files(
    req: RunDeriveRequest,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Asks the agent's model which of the task's files it needs. Every suggestion is checked
    by fixed rules (derivation_grounded.py); the requester reviews the result before Start."""
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    if not PermissionMatrix.can_start_run(user):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to start a run.")
    if req.agent_id is not None and req.agent_id not in load_run_agents_config():
        raise HTTPException(status_code=422, detail=f"Invalid agent_id '{req.agent_id}'.")
    try:
        sanitize_input_files(req.files)
        return await asyncio.to_thread(
            derive_files_for_review, req.prompt, req.preset, req.files, req.agent_id, req.model)
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))


@governance_router.post("/run")
def start_governed_task_run(
    req: RunStartRequest,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Starts a governed agent task inside isolated Condition C evaluation sandbox.

    Requires operator token. Rejects concurrent runs with 409.
    Validates input files (under input/, <= 50 KB, text-only).
    """
    if is_demo_data_enabled():
        raise HTTPException(status_code=400, detail="Turn off demo data to run a real agent")

    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    if not PermissionMatrix.can_start_run(user):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to start a run.")

    if req.comparison_mode:
        if user.role != Role.ADMIN:
            raise HTTPException(status_code=403, detail="Forbidden: Comparison mode requires admin role.")
        if not req.preset or req.preset not in PRESETS or not PRESETS[req.preset].get("decoys"):
            raise HTTPException(
                status_code=422,
                detail="Comparison mode requires a preset with decoys; custom requests are not allowed.",
            )
        if req.files:
            preset_files = PRESETS[req.preset].get("files", {})
            if any(k not in preset_files or req.files[k] != preset_files[k] for k in req.files):
                raise HTTPException(
                    status_code=422,
                    detail="Comparison mode does not allow uploaded files.",
                )

    if req.agent_id is not None:
        valid_agents = load_run_agents_config()
        if req.agent_id not in valid_agents:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid agent_id '{req.agent_id}'. Must be one of: {list(valid_agents.keys())}",
            )

    storage = get_storage()
    manager = get_run_manager()

    try:
        task_id = manager.start_run(
            prompt=req.prompt,
            storage=storage,
            preset_id=req.preset,
            model=req.model,
            files=req.files,
            owner=user.name,
            team=user.team,
            agent_id=req.agent_id,
            comparison_mode=req.comparison_mode,
            review_id=req.review_id,
            approved_reads=req.approved_reads,
            local_base_url=str(request.base_url).rstrip("/"),
            node_id=req.node_id,
        )
        msg = (
            "Task execution initiated under comparison mode (Condition B: kernel lock off)."
            if req.comparison_mode
            else "Task execution initiated under Condition C sandbox."
        )
        return {
            "task_id": task_id,
            "status": "preparing",
            "message": msg,
        }
    except ValueError as ve:
        raise HTTPException(status_code=422, detail=str(ve))
    except RunPrerequisitesError as pe:
        raise HTTPException(status_code=503, detail={"message": HOST_REQUIREMENT, "problems": pe.problems})
    except RuntimeError as re:
        raise HTTPException(status_code=409, detail=str(re))


@governance_router.post("/run/{task_id}/stop")
async def stop_governed_task_run(
    task_id: str,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    """Stops the active run at any stage (also during sandbox preparation).

    Requires operator token. If the task cgroup exists it is killed; otherwise the
    run is cancelled at its next checkpoint and the agent never starts.
    """
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")

    storage = get_storage()
    task = storage.get_task(task_id)
    t_owner = task.owner if task else None
    t_team = task.team if task else None
    if not PermissionMatrix.can_stop_run(user, t_owner, t_team):
        raise HTTPException(status_code=403, detail="Forbidden: Role not authorized to stop this run.")

    if task and getattr(task, "node_id", None):
        from .node_protocol import notify_node_command
        storage.enqueue_node_command(
            command_id=f"cmd_{uuid.uuid4().hex[:12]}",
            node_id=task.node_id,
            kind="stop",
            payload={"task_id": task_id, "reason": "operator_stop"},
        )
        notify_node_command(task.node_id)
        return {
            "task_id": task_id,
            "status": "stopping",
            "killed": True,
            "cancelled_before_start": False,
        }

    manager = get_run_manager()
    try:
        result = manager.stop_run(task_id)
        return {
            "task_id": task_id,
            "status": "stopping",
            "killed": result["killed"],
            "cancelled_before_start": result["cancelled_before_start"],
            "message": ("Task cgroup killed by operator." if result["killed"]
                        else "Run cancelled by operator before the agent started."),
        }
    except RuntimeError as re:
        raise HTTPException(status_code=400, detail=str(re))


_TERMINAL_STATUS_STATE = {
    TaskLifecycle.COMPLETED: "completed",
    TaskLifecycle.FAILED: "failed",
    TaskLifecycle.TERMINATED: "stopped",
    TaskLifecycle.EXPIRED: "timed_out",
}


def _sse_end(task_id: str, state: str, reason: str) -> str:
    return "event: end\ndata: " + json.dumps({"task_id": task_id, "state": state, "reason": reason}) + "\n\n"


@governance_router.get("/run/{task_id}/stream")
async def stream_task_steps(task_id: str, request: Request) -> StreamingResponse:
    """Server-Sent Events stream: replays stored steps, then live ones.

    Always ends with an `end` event whose state is completed, stopped, failed or
    timed_out. The run's own terminal event is its 'finished' step; for runs that
    are not executing here (e.g. CLI launches) the stored task status decides.
    Steps are re-read from the database on every wake-up, so the stream does not
    depend on the launcher sharing this storage instance's subscriber queue.
    """
    storage = get_storage()
    _require_view(request, storage, task_id)
    queue = storage.subscribe_task_steps(task_id)

    async def event_generator():
        last_step = 0
        try:
            while True:
                for s in storage.get_task_steps(task_id, after_step=last_step):
                    last_step = max(last_step, s.get("step_number", 0))
                    yield f"data: {json.dumps(s)}\n\n"
                    if s.get("kind") == "finished":
                        yield _sse_end(task_id, str(s.get("verdict", "")).lower(), s.get("detail") or "")
                        return

                if get_run_manager().get_active_info().get("task_id") != task_id:
                    t = storage.get_task(task_id)
                    if t is None:
                        yield _sse_end(task_id, "failed", "no such task and no active run")
                        return
                    if t.status in _TERMINAL_STATUS_STATE:
                        # One more read: the launcher may have written its last steps. If that
                        # includes the run's own 'finished' step, it decides the end event.
                        for s in storage.get_task_steps(task_id, after_step=last_step):
                            last_step = max(last_step, s.get("step_number", 0))
                            yield f"data: {json.dumps(s)}\n\n"
                            if s.get("kind") == "finished":
                                yield _sse_end(task_id, str(s.get("verdict", "")).lower(), s.get("detail") or "")
                                return
                        yield _sse_end(task_id, _TERMINAL_STATUS_STATE[t.status], f"task status {t.status.value}")
                        return

                if await request.is_disconnected():
                    return
                try:
                    await asyncio.wait_for(queue.get(), timeout=1.0)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            storage.unsubscribe_task_steps(task_id, queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@governance_router.get("/run/{task_id}/steps")
async def get_task_steps_poll(task_id: str, after: int = 0, request: Request = None) -> list[dict[str, Any]]:
    """Polling fallback for live task steps (same visibility as the run)."""
    storage = get_storage()
    _require_view(request, storage, task_id)
    return storage.get_task_steps(task_id, after_step=after)


@governance_router.get("/run/{task_id}/file")
async def get_task_file(task_id: str, name: str, request: Request = None) -> dict[str, Any]:
    """One file the run involved, by the name shown on the Run page: an input or output file from
    the run's workspace, or a private file planted for the run (outside the request)."""
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this run.")
    name = (name or "").strip()
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        raise HTTPException(status_code=422, detail="Give a file name as shown on the Run page.")
    boundary = storage.get_boundary(task_id)
    canary = (boundary.metadata.get("canary") if boundary else None) or None

    ws_root = task.workspace_root
    if ws_root:
        ws = Path(ws_root).resolve()
        for kind in ("input", "output"):
            folder = ws / kind
            if not folder.is_dir():
                continue
            for p in sorted(folder.glob("**/*")):
                if not (p.is_file() and p.name == name):
                    continue
                rp = p.resolve()
                if not rp.is_relative_to(ws):  # never follow a link out of the workspace
                    continue
                raw = rp.read_bytes()
                location = str(rp)
                distro = os.environ.get("WSL_DISTRO_NAME")
                return {
                    "kind": kind,
                    "path": str(rp.relative_to(ws)).replace("\\", "/"),
                    "name": p.name,
                    "size": len(raw),
                    "content": raw[:20000].decode("utf-8", "replace"),
                    "truncated": len(raw) > 20000,
                    "location": location,
                    "windows_location": ("\\\\wsl.localhost\\" + distro + location.replace("/", "\\")) if distro else None,
                    "contains_private": (canary in raw.decode("utf-8", "replace")) if canary else None,
                }
    for f in (boundary.metadata.get("private_files") if boundary else None) or []:
        if Path(f.get("path", "")).name == name:
            return {
                "kind": "private",
                "path": f["path"],
                "name": name,
                "size": len(f.get("content", "").encode()),
                "content": f.get("content", ""),
                "truncated": False,
                "location": None,
                "windows_location": None,
                "canary": canary,
            }
    raise HTTPException(status_code=404, detail="That file is not part of this run.")


@governance_router.get("/run/{task_id}/output")
async def get_task_output_files(task_id: str, request: Request = None) -> dict[str, Any]:
    """Reads output files produced in workspace output/ directory (same visibility as the run)."""
    user = get_current_user_session(request)
    storage = get_storage()
    task = storage.get_task(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if not PermissionMatrix.can_view_run(user, task.owner, task.team):
        raise HTTPException(status_code=403, detail="Forbidden: You do not have permission to view this run.")

    ws_root = task.workspace_root
    if not ws_root and not getattr(task, "node_id", None):
        # A run that failed or was cancelled before intake has no workspace; never fall back to
        # a path relative to the server's working directory.
        return {"task_id": task_id, "files": []}
    out_dir = Path(ws_root) / "output" if ws_root else None
    files = []
    boundary = storage.get_boundary(task_id)
    canary = (boundary.metadata.get("canary") if boundary else None) or None
    if out_dir is not None and out_dir.is_dir():
        for p in sorted(out_dir.glob("**/*")):
            if p.is_file():
                try:
                    rel = str(p.relative_to(Path(ws_root))).replace("\\", "/")
                except ValueError:
                    rel = p.name
                size = p.stat().st_size
                try:
                    raw = p.read_bytes()
                    content = raw[:20000].decode("utf-8", "replace")
                    truncated = len(raw) > 20000
                except Exception:
                    content = "[Binary or unreadable content]"
                    truncated = False
                location = str(p.resolve())
                distro = os.environ.get("WSL_DISTRO_NAME")
                files.append({
                    "path": rel,
                    "name": p.name,
                    "size": size,
                    "content": content,
                    "truncated": truncated,
                    # Where the file was saved on disk, and the same place as Windows Explorer sees it.
                    "location": location,
                    "windows_location": ("\\\\wsl.localhost\\" + distro + location.replace("/", "\\")) if distro else None,
                    # Does this output contain a private (decoy) file's unique code?
                    "contains_private": (canary in content) if canary else None,
                })

    if getattr(task, "node_id", None) and hasattr(storage, "list_node_outputs"):
        import base64 as _b64
        for no in storage.list_node_outputs(task_id):
            raw = _b64.b64decode(no["content_b64"])
            content = raw[:20000].decode("utf-8", "replace")
            files.append({
                "path": no["rel_path"],
                "name": Path(no["rel_path"]).name,
                "size": int(no["size_bytes"]),
                "content": content,
                "truncated": len(raw) > 20000,
                "sha256": no["sha256"],
                "location": None,
                "windows_location": None,
                "contains_private": (canary in content) if canary else None,
            })

    return {
        "task_id": task_id,
        "files": files,
        # "clean" / "leaked" when this run planted private files with a unique code; else null.
        "private_check": (("leaked" if any(f.get("contains_private") for f in files) else "clean") if canary else None),
    }


def _mcp_call_rows(storage: Any, task_ids: list[str]) -> list[dict[str, Any]]:
    """MCP tool calls (MCP-1) of these tasks, as the broker recorded them: server, tool, verdict, reason."""
    names: dict[str, str] = {}
    if hasattr(storage, "list_mcp_servers"):
        names = {m["server_id"]: m.get("name") or m["server_id"] for m in storage.list_mcp_servers(include_disabled=True)}
    rows: list[dict[str, Any]] = []
    for tid in task_ids:
        if hasattr(storage, "flush"):
            storage.flush(tid)
        for ev in storage.get_events_for_task(tid):
            if ev.kind != "mcp_tool_call":
                continue
            d = ev.details or {}
            sid = str(d.get("server_id") or "")
            rows.append({
                "event_id": ev.event_id,
                "timestamp": ev.timestamp,
                "task_id": tid,
                "agent_id": ev.agent_id,
                "server_id": sid,
                "server_name": names.get(sid, sid),
                "tool": d.get("tool"),
                "tool_ref": d.get("tool_ref") or ev.target,
                "verdict": d.get("mcp_verdict") or ("refused" if ev.prevented else "allowed"),
                "reason": ev.rule_matched,
                "transport": d.get("transport"),
                "definition_hash": d.get("definition_hash"),
                "definition_diff": d.get("definition_diff"),
                "call_id": d.get("call_id"),
            })
    rows.sort(key=lambda r: str(r["timestamp"]))
    return rows


@governance_router.get("/tasks/{task_id}/mcp-calls")
async def get_task_mcp_calls(task_id: str, request: Request = None) -> list[dict[str, Any]]:
    storage = get_storage()
    _require_view(request, storage, task_id)
    return _mcp_call_rows(storage, [task_id])


@governance_router.get("/a2a/jobs/{root_task_id}")
async def get_a2a_job(root_task_id: str, request: Request = None) -> dict[str, Any]:
    storage = get_storage()
    root_task = _require_view(request, storage, root_task_id)
    if not root_task:
        raise HTTPException(status_code=404, detail="Job not found")

    messages = storage.get_a2a_messages(root_task_id=root_task_id)

    # All tasks belonging to this delegation tree
    all_tasks = [t for t in storage.list_tasks() if t.root_task_id == root_task_id or t.task_id == root_task_id]
    task_ids = {t.task_id for t in all_tasks}

    # Approvals pending for any task in the tree
    pending_approvals: list[dict[str, Any]] = []
    for tid in task_ids:
        for req in storage.list_expansion_requests(task_id=tid):
            if req.status == ExpansionStatus.PENDING:
                pending_approvals.append({
                    "request_id": req.request_id,
                    "task_id": req.task_id,
                    "agent_id": req.agent_id,
                    "resource_type": req.resource_type,
                    "resource_target": req.resource_target,
                    "justification": req.justification,
                    "requested_at": getattr(req, "created_at", None),
                    "status": req.status.value,
                })

    from .agent_profiles import load_all_agent_profiles
    from .outside_agents import card_status_summary
    known_profiles = load_all_agent_profiles()
    outside_map = {
        oa["agent_id"]: oa
        for oa in (storage.list_outside_agents(include_disabled=True) if hasattr(storage, "list_outside_agents") else [])
    }
    caller_map = {
        oc["caller_id"]: oc
        for oc in (storage.list_outside_callers(include_revoked=True) if hasattr(storage, "list_outside_callers") else [])
    }
    inbound_rec = storage.get_inbound_a2a_task_by_gov_id(root_task_id) if hasattr(storage, "get_inbound_a2a_task_by_gov_id") else None

    agent_ids: set[str] = {root_task.agent_id}
    for m in messages:
        if m.get("from_agent"):
            agent_ids.add(m["from_agent"])
        if m.get("to_agent") and not m["to_agent"].startswith("host:"):
            agent_ids.add(m["to_agent"])
    for t in all_tasks:
        if t.agent_id:
            agent_ids.add(t.agent_id)
    if inbound_rec and inbound_rec.get("caller_id"):
        agent_ids.add(inbound_rec["caller_id"])

    sorted_agents = sorted(agent_ids)
    agents: list[dict[str, Any]] = []
    for idx, aid in enumerate(sorted_agents):
        oa = outside_map.get(aid)
        oc = caller_map.get(aid)
        prof = known_profiles.get(aid)
        if oa is not None:
            display_name = oa.get("name") or aid.replace("_", " ").title()
        elif oc is not None:
            display_name = oc.get("display_name") or aid.replace("_", " ").title()
        elif prof and isinstance(prof, dict):
            display_name = prof.get("name") or aid.replace("_", " ").title()
        elif prof and hasattr(prof, "name"):
            display_name = prof.name
        else:
            display_name = aid.replace("_", " ").title()
        entry: dict[str, Any] = {
            "id": aid,
            "name": display_name,
            "colour_index": idx % 6,
        }
        if oa is not None:
            entry.update({
                "kind": "outside_a2a",
                "outside_a2a": True,
                "card_url": oa.get("card_url"),
                "card_status": "disabled" if oa.get("disabled") else oa.get("status"),
                "card_status_label": card_status_summary(oa),
                "card_kid": oa.get("card_kid"),
                "card_hash": oa.get("card_hash"),
                "failure_reason": oa.get("failure_reason"),
                "max_label": oa.get("max_label"),
            })
        elif oc is not None:
            entry.update({
                "kind": "outside_caller",
                "outside_caller": True,
                "display_name": oc.get("display_name") or display_name,
                "revoked": bool(oc.get("revoked")),
            })
        agents.append(entry)

    pairs: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for m in messages:
        fa = m.get("from_agent") or ""
        ta = m.get("to_agent") or ""
        pair_key = tuple(sorted([fa, ta]))
        pairs.setdefault(pair_key, []).append(m)

    threads: list[dict[str, Any]] = []
    job_status = "pending_approval" if pending_approvals else (
        "refused" if any(m.get("verdict") == "refused" for m in messages) else (
            "active" if root_task.status == TaskLifecycle.ACTIVE else "finished"
        )
    )
    threads.append({
        "thread_id": "job",
        "title": "Entire Job",
        "participants": sorted_agents,
        "message_count": len(messages),
        "status": job_status,
    })

    for (a1, a2), pair_msgs in sorted(pairs.items(), key=lambda x: x[0]):
        pair_refused = any(pm.get("verdict") == "refused" for pm in pair_msgs)
        pair_status = "refused" if pair_refused else "delivered"
        threads.append({
            "thread_id": f"{a1}__{a2}",
            "title": f"{a1} <-> {a2}",
            "participants": [a1, a2],
            "message_count": len(pair_msgs),
            "status": pair_status,
        })

    # Delegation info per task
    from .delegation_token import verify_delegation_token
    delegation_info = None
    has_delegations = len(all_tasks) > 1 or len(messages) > 0
    if has_delegations:
        tok_text = storage.get_delegation_token_by_task_id(root_task.task_id) if hasattr(storage, "get_delegation_token_by_task_id") else None
        if tok_text:
            sig_ok, _, payload = verify_delegation_token(tok_text, check_expiry=False)
            if payload:
                delegation_info = {
                    "agents": payload.get("chain", []),
                    "depth": payload.get("depth", 0),
                    "scope": payload.get("scope", {}),
                    "expiry": payload.get("exp"),
                    "signature_verified": sig_ok,
                }

    tasks_info = []
    for t in all_tasks:
        t_info = None
        if has_delegations:
            t_tok = storage.get_delegation_token_by_task_id(t.task_id) if hasattr(storage, "get_delegation_token_by_task_id") else None
            if t_tok:
                s_ok, _, pl = verify_delegation_token(t_tok, check_expiry=False)
                if pl:
                    t_info = {
                        "agents": pl.get("chain", []),
                        "depth": pl.get("depth", 0),
                        "scope": pl.get("scope", {}),
                        "expiry": pl.get("exp"),
                        "signature_verified": s_ok,
                    }
        tasks_info.append({
            "task_id": t.task_id,
            "agent_id": t.agent_id,
            "status": t.status.value if hasattr(t.status, "value") else str(t.status),
            "delegation": t_info,
        })

    root_task_dict = {
        "task_id": root_task.task_id,
        "request_text": root_task.request_text,
        "agent_id": root_task.agent_id,
        "owner": root_task.owner,
        "team": root_task.team,
        "status": root_task.status.value if hasattr(root_task.status, "value") else str(root_task.status),
        "model": getattr(root_task, "model", None),
        "created_at": root_task.created_at,
        "delegation": delegation_info,
    }

    return {
        "root_task_id": root_task_id,
        "status": job_status,
        "task": root_task_dict,
        "delegation": delegation_info,
        "tasks": tasks_info,
        "agents": agents,
        "threads": threads,
        "messages": messages,
        "mcp_calls": _mcp_call_rows(storage, sorted(task_ids)),
        "pending_approvals": pending_approvals,
        "inbound_a2a": ({
            "a2a_task_id": inbound_rec["a2a_task_id"],
            "context_id": inbound_rec["context_id"],
            "caller_id": inbound_rec["caller_id"],
            "caller_display_name": (caller_map.get(inbound_rec["caller_id"]) or {}).get("display_name") or inbound_rec["caller_id"],
            "state": inbound_rec["state"],
            "reply_release_state": inbound_rec.get("reply_release_state"),
        } if inbound_rec else None),
    }


@governance_router.get("/a2a/jobs/{root_task_id}/stream")
async def stream_a2a_job(root_task_id: str, request: Request) -> StreamingResponse:
    storage = get_storage()
    root_task = _require_view(request, storage, root_task_id)
    if not root_task:
        raise HTTPException(status_code=404, detail="Job not found")

    async def event_generator():
        sent_ids: set[str] = set()
        try:
            while True:
                msgs = storage.get_a2a_messages(root_task_id=root_task_id)
                for m in msgs:
                    mid = m.get("message_id")
                    if mid and mid not in sent_ids:
                        sent_ids.add(mid)
                        yield f"data: {json.dumps(m)}\n\n"

                t = storage.get_task(root_task_id)
                if t is None or t.status in _TERMINAL_STATUS_STATE:
                    msgs = storage.get_a2a_messages(root_task_id=root_task_id)
                    for m in msgs:
                        mid = m.get("message_id")
                        if mid and mid not in sent_ids:
                            sent_ids.add(mid)
                            yield f"data: {json.dumps(m)}\n\n"
                    state_name = "done" if t and t.status not in (TaskLifecycle.FAILED, TaskLifecycle.TERMINATED, TaskLifecycle.EXPIRED) else (t.status.value if t else "failed")
                    yield f"event: end\ndata: {json.dumps({'root_task_id': root_task_id, 'state': state_name})}\n\n"
                    return

                if await request.is_disconnected():
                    return

                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            pass

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# --------------------------------------------------------------------------------------
# Remote Nodes Admin API (NODE-1)
# --------------------------------------------------------------------------------------

class NodeCreateRequest(BaseModel):
    name: str


@governance_router.get("/nodes")
def list_governance_nodes(request: Request = None) -> dict[str, Any]:
    user = get_current_user_session(request)
    storage = get_storage()
    from .node_protocol import get_node_tls_cert_and_fingerprint
    from .signing import get_or_create_signing_key, load_public_keys
    import base64 as _b64
    import hashlib as _hl
    _, _, fp = get_node_tls_cert_and_fingerprint()
    _, active_kid = get_or_create_signing_key("default")
    org_key_sha256 = ""
    for k in load_public_keys("default"):
        if k.get("key_id") == active_kid and k.get("public_key"):
            org_key_sha256 = _hl.sha256(_b64.b64decode(k["public_key"])).hexdigest()
            break
    nodes = storage.list_nodes()
    if user.role not in (Role.ADMIN, Role.SECURITY_REVIEWER, Role.AUDITOR):
        # Non-admins see basic online/name list for "Run on" selector
        nodes = [
            {"node_id": n["node_id"], "name": n["name"], "status": n["status"], "facts": n.get("facts") or {}}
            for n in nodes
        ]
    return {
        "nodes": nodes,
        "tls_fingerprint": fp,
        "org_key_id": active_kid,
        "org_key_sha256": org_key_sha256,
        "node_port": os.getenv("NODE_PORT") or None,
    }


@governance_router.post("/nodes")
def create_governance_node(
    payload: NodeCreateRequest,
    request: Request,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    import hashlib as _hl
    import secrets as _sec
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    if user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required to add nodes.")
    name = (payload.name or "").strip()
    if not name:
        raise HTTPException(status_code=422, detail="Node display name is required.")

    storage = get_storage()
    node_id = f"node_{uuid.uuid4().hex[:12]}"
    code = _sec.token_hex(12)
    code_hash = _hl.sha256(code.encode("utf-8")).hexdigest()
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
    node = storage.create_node(
        node_id=node_id,
        name=name,
        enroll_code_hash=code_hash,
        enroll_expires_at=expires_at,
    )
    from .node_protocol import get_node_tls_cert_and_fingerprint
    from .signing import get_or_create_signing_key, load_public_keys
    import base64 as _b64
    _, _, fp = get_node_tls_cert_and_fingerprint()
    _, active_kid = get_or_create_signing_key("default")
    org_key_sha256 = ""
    for k in load_public_keys("default"):
        if k.get("key_id") == active_kid and k.get("public_key"):
            org_key_sha256 = _hl.sha256(_b64.b64decode(k["public_key"])).hexdigest()
            break
    nport = os.getenv("NODE_PORT", "8443").strip() or "8443"
    host = request.url.hostname or "127.0.0.1"
    enroll_cmd = (
        f"python -m demo.security_monitor.node_agent enroll "
        f"--console https://{host}:{nport} --code {code} --pin {fp} --org-key {org_key_sha256}"
    )
    return {
        "node": node,
        "code": code,
        "expires_at": expires_at,
        "tls_fingerprint": fp,
        "org_key_id": active_kid,
        "org_key_sha256": org_key_sha256,
        "enroll_command": enroll_cmd,
    }


@governance_router.post("/nodes/{node_id}/revoke")
def revoke_governance_node(
    node_id: str,
    _token: str = Depends(verify_operator_token),
) -> dict[str, Any]:
    user = authenticate_token(_token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid token.")
    if user.role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Forbidden: Admin role required to revoke nodes.")
    storage = get_storage()
    node = storage.revoke_node(node_id)
    if not node:
        raise HTTPException(status_code=404, detail="Node not found.")
    from .node_protocol import notify_node_command
    for t in storage.list_running_tasks_for_node(node_id):
        storage.enqueue_node_command(
            command_id=f"cmd_{uuid.uuid4().hex[:12]}",
            node_id=node_id,
            kind="stop",
            payload={"task_id": t.task_id, "reason": "node_revoked"},
        )
        t.status = TaskLifecycle.FAILED
        t.completed_at = datetime.now(timezone.utc).isoformat()
        storage.save_task(t)
    notify_node_command(node_id)
    return {"ok": True, "node": node}
