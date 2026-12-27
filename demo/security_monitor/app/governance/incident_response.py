"""Incidents, versioned response policy, whole-tree freeze, evidence, and response ladder (INC-1a)."""
from __future__ import annotations

import collections
import datetime
import json
import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .conditions import get_condition_switches
from .models import (
    EventSource,
    EventVerdict,
    ExpansionStatus,
    GovernanceEvent,
    RiskTier,
    TaskAction,
    TaskLifecycle,
)

logger = logging.getLogger(__name__)

RESPONSE_LEVELS = ("observe", "restrict", "freeze", "terminate")
LEVEL_RANK = {"observe": 0, "restrict": 1, "freeze": 2, "terminate": 3}
SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
INCIDENT_STATUSES = ("open", "acknowledged", "contained", "resolved", "false_positive")
OPEN_STATUSES = ("open", "acknowledged", "contained")
SUBJECT_KINDS = ("task_tree", "mcp_client", "outside_caller", "outside_agent")

FAIL_CLOSED_FREEZE_REASONS = frozenset({
    "sensor_exited_early",
    "broker_socket_died",
    "isolation_below_enforce_requirement",
    "isolation_below_condition_requirement",
    "unprevented_outside_os_event",
    "processes_left_after_sensor_exit",
    "unix_socket_attempt",
    "sensor_events_dropped",
    "sensor_unhealthy",
})

DEFAULT_POLICY: dict[str, Any] = {
    "rules": [
        {
            "rule_id": "fail_closed_freeze",
            "description": (
                "Fail-closed freezes (sensor exited early, broker socket died, isolation below ENFORCE, "
                "OUTSIDE OS access under ENFORCE, processes left after sensor exit, Unix socket attempt)"
            ),
            "trigger": "fail_closed_freeze",
            "severity": "critical",
            "level": "freeze",
            "enabled": True,
        },
        {
            "rule_id": "repeated_refusals",
            "description": "3 refused actions from one subject within 5 minutes",
            "trigger": "refused_actions_window",
            "threshold": 3,
            "window_s": 300,
            "severity": "medium",
            "level": "restrict",
            "enabled": True,
        },
        {
            "rule_id": "mcp_rug_pull",
            "description": "MCP tool definition changed since approval (rug pull)",
            "trigger": "mcp_rug_pull",
            "severity": "high",
            "level": "restrict",
            "restrict_mcp_server": True,
            "enabled": True,
        },
        {
            "rule_id": "outside_agent_card_failure",
            "description": "Card verification failure of an outside agent",
            "trigger": "outside_agent_card_failure",
            "severity": "high",
            "level": "restrict",
            "enabled": True,
        },
        {
            "rule_id": "label_ceiling_sends_out",
            "description": "Label-ceiling refusal on a sends_out call",
            "trigger": "label_ceiling_sends_out",
            "severity": "low",
            "level": "observe",
            "enabled": True,
        },
        {
            "rule_id": "rate_limit_repeated",
            "description": "Outside client or caller over its rate limit 3 times in 10 minutes",
            "trigger": "rate_limit_window",
            "threshold": 3,
            "window_s": 600,
            "severity": "medium",
            "level": "restrict",
            "enabled": True,
        },
    ]
}

_INCIDENT_LOCK = threading.RLock()
_LIVE_LOCK = threading.Lock()
_LIVE_LAUNCHERS: dict[str, Any] = {}
_LIVE_PROXIES: dict[str, Any] = {}
_RECENT_REFUSALS: dict[tuple[str, str], collections.deque[tuple[float, str]]] = {}
_RECENT_RATE_LIMITS: dict[tuple[str, str], collections.deque[tuple[float, str]]] = {}
_SEEN_EVENT_IDS: dict[str, collections.deque[str]] = {}


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _parse_epoch(ts: str | None) -> float:
    if ts:
        try:
            dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except Exception:
            pass
    return time.time()


def is_incident_response_enabled(
    *,
    condition: str | None = None,
    requester: str | None = None,
    test_hooks: dict[str, Any] | None = None,
) -> bool:
    """Whether incidents and the response ladder are active (condition C only; never by name or env)."""
    del requester  # ignored: never decide enforcement by a user/caller name
    if test_hooks and "incident_response" in test_hooks:
        return bool(test_hooks["incident_response"])
    return bool(get_condition_switches(condition).get("incident_response", True))


def is_freeze_hold_enabled(
    *,
    condition: str | None = None,
    harness: bool = False,
    test_hooks: dict[str, Any] | None = None,
) -> bool:
    """Whether a frozen tree holds for INCIDENT_HOLD_S instead of killing after freeze_timeout_s."""
    if test_hooks and "freeze_hold" in test_hooks:
        return bool(test_hooks["freeze_hold"])
    if test_hooks and "incident_response" in test_hooks and not test_hooks["incident_response"]:
        return False
    if harness:
        return False
    return is_incident_response_enabled(condition=condition, test_hooks=test_hooks)


def is_fail_closed_reason(reason: str | None, detail: Any = None) -> bool:
    r = str(reason or "").strip()
    if r in FAIL_CLOSED_FREEZE_REASONS:
        return True
    if r.startswith("ancestor_frozen:"):
        return True
    if isinstance(detail, dict):
        rule = str(detail.get("rule_matched") or "").lower()
        sc = str(detail.get("syscall") or "").lower()
        kind = str(detail.get("kind") or "").lower()
        if "unix" in rule or "unix_socket" in kind or ("socket" in sc and "unix" in rule):
            return True
    elif "unix" in str(detail or "").lower():
        return True
    return False


# --------------------------------------------------------------------------------------
# Live launcher registry (for tree-wide freeze, thaw, terminate)
# --------------------------------------------------------------------------------------

def register_live_launcher(task_id: str, launcher: Any) -> None:
    if not task_id:
        return
    with _LIVE_LOCK:
        _LIVE_LAUNCHERS[task_id] = launcher


def unregister_live_launcher(task_id: str) -> None:
    if not task_id:
        return
    with _LIVE_LOCK:
        _LIVE_LAUNCHERS.pop(task_id, None)


def get_live_launcher(task_id: str) -> Any | None:
    with _LIVE_LOCK:
        return _LIVE_LAUNCHERS.get(task_id)


def register_live_proxy(key: str, proxy: Any) -> None:
    if key and proxy is not None:
        with _LIVE_LOCK:
            _LIVE_PROXIES[key] = proxy


def unregister_live_proxy(key: str, proxy: Any = None) -> None:
    with _LIVE_LOCK:
        if key in _LIVE_PROXIES and (proxy is None or _LIVE_PROXIES[key] is proxy):
            _LIVE_PROXIES.pop(key, None)


def _close_proxies_and_mcp_for_tasks(storage: Any, tids: list[str], reason: str) -> None:
    proxies: list[Any] = []
    with _LIVE_LOCK:
        for tid in tids:
            px_reg = _LIVE_PROXIES.get(tid)
            if px_reg is not None:
                proxies.append(px_reg)
            lc = _LIVE_LAUNCHERS.get(tid)
            if lc is not None:
                px = (getattr(lc, "live", None) or {}).get("proxy")
                if px is not None:
                    proxies.append(px)
                rt = (getattr(lc, "live", None) or {}).get("mcp_runtime")
                if rt is not None:
                    try:
                        rt.stop_all(reason)
                    except Exception:
                        pass
    seen: set[int] = set()
    for px in proxies:
        if id(px) in seen:
            continue
        seen.add(id(px))
        if hasattr(px, "close_for_tasks"):
            try:
                px.close_for_tasks(tids)
            except Exception:
                pass
        if hasattr(px, "close_all_pooled_connections"):
            try:
                px.close_all_pooled_connections()
            except Exception:
                pass


def get_live_launchers_for_tree(storage: Any, root_task_id: str) -> list[Any]:
    out: list[Any] = []
    seen: set[int] = set()
    tree_ids = {root_task_id}
    try:
        for t in storage.list_tree_tasks(root_task_id):
            tree_ids.add(t.task_id)
    except Exception:
        pass
    with _LIVE_LOCK:
        candidates = list(_LIVE_LAUNCHERS.items())
    for tid, lc in candidates:
        lc_root = lc.live.get("root_task_id") or getattr(getattr(lc, "spec", None), "root_task_id", None) or tid
        if tid in tree_ids or lc_root == root_task_id:
            if id(lc) not in seen:
                seen.add(id(lc))
                out.append(lc)
    # Include any direct child launchers attached to those launchers
    idx = 0
    while idx < len(out):
        cur = out[idx]
        idx += 1
        for ch in list(getattr(cur, "child_launchers", []) or []):
            if id(ch) not in seen:
                seen.add(id(ch))
                out.append(ch)
    return out


# --------------------------------------------------------------------------------------
# Policy management
# --------------------------------------------------------------------------------------

def get_policy(storage: Any) -> dict[str, Any]:
    row = storage.get_incident_policy_row()
    if row is None:
        row = storage.save_incident_policy_row(
            DEFAULT_POLICY, updated_by="system", reason="default incident response policy"
        )
    return row


def update_policy(storage: Any, policy: dict[str, Any], *, updated_by: str, reason: str) -> dict[str, Any]:
    if not str(reason or "").strip():
        raise ValueError("reason is required")
    if not isinstance(policy, dict) or not isinstance(policy.get("rules"), list):
        raise ValueError("policy must be an object with a 'rules' list")
    cleaned_rules: list[dict[str, Any]] = []
    for raw in policy["rules"]:
        if not isinstance(raw, dict):
            raise ValueError("each rule must be an object")
        rid = str(raw.get("rule_id") or "").strip()
        sev = str(raw.get("severity") or "medium").strip().lower()
        lvl = str(raw.get("level") or "observe").strip().lower()
        trig = str(raw.get("trigger") or "").strip()
        if not rid or not trig:
            raise ValueError("each rule requires 'rule_id' and 'trigger'")
        if sev not in SEVERITIES:
            raise ValueError(f"invalid severity {sev!r}")
        if lvl not in RESPONSE_LEVELS:
            raise ValueError(f"invalid level {lvl!r}")
        cleaned_rules.append({**raw, "rule_id": rid, "trigger": trig, "severity": sev, "level": lvl,
                              "enabled": bool(raw.get("enabled", True))})
    row = storage.save_incident_policy_row(
        {"rules": cleaned_rules}, updated_by=updated_by, reason=reason
    )
    _audit_event(
        storage,
        kind="incident_policy_updated",
        target=f"incident_policy:v{row['version']}",
        actor=updated_by,
        rule=f"admin {updated_by} updated incident response policy to v{row['version']}: {reason}",
        details={"version": row["version"], "updated_by": updated_by, "reason": reason},
    )
    return row


def _rule_by_trigger(policy: dict[str, Any], trigger: str) -> dict[str, Any] | None:
    for r in policy.get("rules") or []:
        if r.get("enabled", True) and r.get("trigger") == trigger:
            return r
    return None


# --------------------------------------------------------------------------------------
# Audit helper
# --------------------------------------------------------------------------------------

def _audit_event(
    storage: Any,
    *,
    kind: str,
    target: str,
    actor: str,
    rule: str,
    details: dict[str, Any] | None = None,
    task_id: str | None = None,
    risk: RiskTier = RiskTier.LOW,
    action: TaskAction = TaskAction.ALLOW,
) -> None:
    try:
        storage.record_event(GovernanceEvent(
            event_id=f"evt_inc_{uuid.uuid4().hex[:14]}",
            timestamp=_now_iso(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=actor,
            pid=None,
            kind=kind,
            target=target,
            details=details or {},
            verdict=EventVerdict.INSIDE,
            risk_tier=risk,
            action_taken=action,
            prevented=False,
            rule_matched=rule,
            boundary_version=None,
        ))
    except Exception:
        logger.debug("Failed to record incident audit event %s", kind, exc_info=True)


# --------------------------------------------------------------------------------------
# Subject resolution & enforcement queries
# --------------------------------------------------------------------------------------

def parse_subject(subject_kind: str, subject_id: str) -> tuple[str, str, str]:
    sk = str(subject_kind or "").strip()
    sid = str(subject_id or "").strip()
    if sk not in SUBJECT_KINDS:
        raise ValueError(f"subject_kind must be one of {SUBJECT_KINDS}")
    if not sid:
        raise ValueError("subject_id is required")
    return sk, sid, f"{sk}:{sid}"


def resolve_subject_for_task(storage: Any, task_id: str) -> tuple[str, str, str]:
    t = storage.get_task(task_id) if task_id else None
    if t and str(t.agent_id or "").startswith("mcp_client:"):
        cid = str(t.agent_id).split(":", 1)[1]
        return "mcp_client", cid, f"mcp_client:{cid}"
    root_id = task_id
    if t:
        if t.root_task_id:
            root_id = t.root_task_id
        else:
            seen: set[str] = set()
            cur = t
            while cur and cur.parent_task_id and cur.parent_task_id not in seen:
                seen.add(cur.task_id)
                nxt = storage.get_task(cur.parent_task_id)
                if nxt is None:
                    break
                cur = nxt
            root_id = cur.root_task_id or cur.task_id if cur else t.task_id
    return "task_tree", root_id, f"task_tree:{root_id}"


def _subject_for_event(storage: Any, ev: GovernanceEvent) -> tuple[str, str, str] | None:
    d = ev.details or {}
    if ev.kind == "outside_a2a_request" and ev.verdict == EventVerdict.OUTSIDE and (
        d.get("card_verification_failed") is True
    ):
        oa_id = str(d.get("outside_agent") or ev.target or "").strip()
        if oa_id:
            return "outside_agent", oa_id, f"outside_agent:{oa_id}"
    if ev.kind in ("rate_limit", "a2a_push_refused"):
        sk = d.get("subject_kind")
        sid = d.get("subject_id")
        if sk in SUBJECT_KINDS and sid:
            return str(sk), str(sid), f"{sk}:{sid}"
        aid = str(ev.agent_id or "")
        if aid.startswith("mcp_client:"):
            cid = aid.split(":", 1)[1]
            return "mcp_client", cid, f"mcp_client:{cid}"
        if aid.startswith("outside_caller:"):
            cid = aid.split(":", 1)[1]
            return "outside_caller", cid, f"outside_caller:{cid}"
    if ev.task_id:
        return resolve_subject_for_task(storage, ev.task_id)
    aid = str(ev.agent_id or "")
    for prefix in ("mcp_client:", "outside_caller:", "outside_agent:"):
        if aid.startswith(prefix):
            sk = prefix[:-1]
            sid = aid.split(":", 1)[1]
            return sk, sid, aid
    return None


def get_open_incident(storage: Any, subject_key: str) -> dict[str, Any] | None:
    if not hasattr(storage, "get_open_incident_for_subject"):
        return None
    return storage.get_open_incident_for_subject(subject_key)


def is_task_restricted(storage: Any, task_id: str) -> tuple[bool, str | None]:
    """True when the task's tree, MCP client, or outside caller has an incident at >= restrict."""
    if not hasattr(storage, "get_open_incident_for_subject"):
        return False, None
    t = storage.get_task(task_id) if task_id else None
    if t and not is_incident_response_enabled(condition=getattr(t, "condition", None), requester=getattr(t, "requested_by", None)):
        return False, None
    _, _, skey = resolve_subject_for_task(storage, task_id)
    inc = storage.get_open_incident_for_subject(skey)
    if inc and LEVEL_RANK.get(inc["response_level"], 0) >= LEVEL_RANK["restrict"]:
        return True, f"incident {inc['incident_id']} ({inc['response_level']})"
    if hasattr(storage, "get_inbound_a2a_task_by_gov_id"):
        inb = storage.get_inbound_a2a_task_by_gov_id(task_id)
        if inb and inb.get("caller_id"):
            c_inc = storage.get_open_incident_for_subject(f"outside_caller:{inb['caller_id']}")
            if c_inc and LEVEL_RANK.get(c_inc["response_level"], 0) >= LEVEL_RANK["restrict"]:
                return True, f"caller incident {c_inc['incident_id']} ({c_inc['response_level']})"
    return False, None


def is_caller_restricted(storage: Any, caller_id: str) -> tuple[bool, str | None]:
    """True when an outside A2A caller has an open incident at >= restrict."""
    if not caller_id or not hasattr(storage, "get_open_incident_for_subject"):
        return False, None
    c_inc = storage.get_open_incident_for_subject(f"outside_caller:{caller_id}")
    if c_inc and LEVEL_RANK.get(c_inc["response_level"], 0) >= LEVEL_RANK["restrict"]:
        return True, f"caller incident {c_inc['incident_id']} ({c_inc['response_level']})"
    return False, None


def is_outside_agent_restricted(storage: Any, agent_id: str) -> tuple[bool, str | None]:
    """True when an outside A2A target agent has an open incident at >= restrict."""
    if not agent_id or not hasattr(storage, "get_open_incident_for_subject"):
        return False, None
    a_inc = storage.get_open_incident_for_subject(f"outside_agent:{agent_id}")
    if a_inc and LEVEL_RANK.get(a_inc["response_level"], 0) >= LEVEL_RANK["restrict"]:
        return True, f"outside agent incident {a_inc['incident_id']} ({a_inc['response_level']})"
    return False, None


def get_subject_enforcement(storage: Any, subject_key: str) -> tuple[str | None, str | None]:
    inc = get_open_incident(storage, subject_key)
    if not inc:
        return None, None
    lvl = inc["response_level"]
    if LEVEL_RANK.get(lvl, 0) >= LEVEL_RANK["restrict"]:
        return lvl, inc["incident_id"]
    return None, None


# --------------------------------------------------------------------------------------
# Evidence collection (reads only /proc and cgroup of the tree's own tasks)
# --------------------------------------------------------------------------------------

def collect_tree_evidence(storage: Any, root_task_id: str) -> list[dict[str, Any]]:
    from .os_layer import cgroup_ctl

    tasks = storage.list_tree_tasks(root_task_id)
    if not tasks:
        t = storage.get_task(root_task_id)
        tasks = [t] if t else []
    live_by_tid = {}
    for lc in get_live_launchers_for_tree(storage, root_task_id):
        ltid = lc.live.get("task_id") or getattr(getattr(lc, "spec", None), "task_id", None)
        if ltid:
            live_by_tid[ltid] = lc

    evidence: list[dict[str, Any]] = []
    for t in tasks:
        tid = t.task_id
        cg_row = storage.get_task_cgroup(tid) if hasattr(storage, "get_task_cgroup") else None
        cg_path = (live_by_tid.get(tid).live.get("cgroup") if tid in live_by_tid else None) or (
            cg_row.get("cgroup_path") if cg_row else None
        )
        pids_info: list[dict[str, Any]] = []
        mem_current: int | None = None
        pids_current: int | None = None
        if cg_path:
            cg_dir = cgroup_ctl.cgroup_dir(cg_path)
            try:
                mem_f = cg_dir / "memory.current"
                if mem_f.is_file():
                    mem_current = int(mem_f.read_text(encoding="utf-8").strip())
            except Exception:
                pass
            try:
                pids_f = cg_dir / "pids.current"
                if pids_f.is_file():
                    pids_current = int(pids_f.read_text(encoding="utf-8").strip())
            except Exception:
                pass
            for pid in cgroup_ctl.cgroup_pids(cg_path):
                exe = None
                cmdline = None
                try:
                    exe = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    pass
                try:
                    raw = Path(f"/proc/{pid}/cmdline").read_bytes()
                    cmdline = " ".join(p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p)[:500]
                except OSError:
                    pass
                pids_info.append({"pid": pid, "exe": exe, "cmdline": cmdline})
        evts = storage.get_events_for_task(tid)[-20:]
        evidence.append({
            "task_id": tid,
            "agent_id": t.agent_id,
            "cgroup": cg_path,
            "memory_current": mem_current,
            "pids_current": pids_current,
            "processes": pids_info,
            "last_events": [
                {
                    "event_id": e.event_id,
                    "timestamp": e.timestamp,
                    "source": e.source.value if hasattr(e.source, "value") else str(e.source),
                    "kind": e.kind,
                    "target": e.target,
                    "verdict": e.verdict.value if hasattr(e.verdict, "value") else str(e.verdict),
                    "rule_matched": e.rule_matched,
                }
                for e in evts
            ],
        })
    return evidence


# --------------------------------------------------------------------------------------
# Response ladder execution
# --------------------------------------------------------------------------------------

def _expire_tree_pending_oks(
    storage: Any,
    task_ids: list[str],
    reason: str,
    *,
    resource_types: tuple[str, ...] | None = None,
) -> int:
    count = 0
    now_utc = _now_iso()
    for tid in task_ids:
        for req in storage.list_expansion_requests(task_id=tid):
            if resource_types is not None and req.resource_type not in resource_types:
                continue
            if req.status == ExpansionStatus.PENDING:
                req.status = ExpansionStatus.EXPIRED
                req.resolved_at = now_utc
                req.resolved_by = "incident_response"
                req.reason = reason
                storage.save_expansion_request(req)
                count += 1
    return count


def _tree_task_ids(storage: Any, root_task_id: str) -> list[str]:
    ids = [t.task_id for t in storage.list_tree_tasks(root_task_id)]
    if root_task_id not in ids:
        ids.insert(0, root_task_id)
    return ids


def _link_subject_tasks(storage: Any, incident_id: str, subject_kind: str, subject_id: str) -> None:
    if subject_kind == "task_tree":
        for tid in _tree_task_ids(storage, subject_id):
            storage.link_task_incident(tid, incident_id)
    elif subject_kind == "mcp_client":
        for s in storage.list_mcp_client_sessions(subject_id):
            storage.link_task_incident(s["task_id"], incident_id)
    elif subject_kind == "outside_caller":
        for r in storage.list_inbound_a2a_tasks(caller_id=subject_id):
            if r.get("gov_task_id"):
                storage.link_task_incident(r["gov_task_id"], incident_id)


def _apply_level_effect(
    storage: Any,
    inc: dict[str, Any],
    new_level: str,
    *,
    actor: str,
    reason: str,
    already_frozen: bool = False,
) -> dict[str, Any]:
    """Applies the live enforcement effect of `new_level` on `inc`'s subject."""
    sk = inc["subject_kind"]
    sid = inc["subject_id"]
    inc_id = inc["incident_id"]
    extra_updates: dict[str, Any] = {}

    if sk == "task_tree":
        tids = _tree_task_ids(storage, sid)
        for tid in tids:
            storage.link_task_incident(tid, inc_id)
        if LEVEL_RANK.get(new_level, 0) >= LEVEL_RANK["restrict"]:
            _close_proxies_and_mcp_for_tasks(storage, tids, f"incident:{inc_id}:{new_level}")
            _expire_tree_pending_oks(storage, tids, f"incident {inc_id}: tree at {new_level}", resource_types=("a2a_reply",))
            if hasattr(storage, "enqueue_node_command"):
                from .node_protocol import notify_node_command
                for tid in tids:
                    t_obj = storage.get_task(tid)
                    if t_obj and getattr(t_obj, "node_id", None):
                        storage.enqueue_node_command(
                            command_id=f"cmd_{uuid.uuid4().hex[:12]}",
                            node_id=t_obj.node_id,
                            kind=new_level,
                            payload={"task_id": tid, "incident_id": inc_id, "level": new_level, "reason": reason},
                        )
                        notify_node_command(t_obj.node_id)
        if new_level == "freeze" and not already_frozen:
            t0 = time.monotonic()
            for lc in get_live_launchers_for_tree(storage, sid):
                lc._freeze_tree_member(f"incident:{inc_id}:{reason}")
            extra_updates["trigger_to_frozen_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            _expire_tree_pending_oks(storage, tids, f"incident {inc_id}: tree frozen")
            ev = collect_tree_evidence(storage, sid)
            storage.add_incident_timeline(
                inc_id, kind="evidence", actor=actor, task_id=sid,
                summary=f"Collected freeze evidence for {len(ev)} task(s) in tree",
                details={"tasks": ev},
            )
        elif new_level == "terminate":
            _expire_tree_pending_oks(storage, tids, f"incident {inc_id}: tree terminated")
            storage.revoke_delegation_tokens_for_tasks(tids)
            for lc in get_live_launchers_for_tree(storage, sid):
                try:
                    lc._kill(f"incident_terminated:{inc_id}")
                except Exception:
                    pass
            # Also mark any non-terminal tasks terminated and kill any lingering cgroups
            from .os_layer import cgroup_ctl
            now_utc = _now_iso()
            for tid in tids:
                cg_row = storage.get_task_cgroup(tid)
                if cg_row and cg_row.get("cgroup_path"):
                    try:
                        cgroup_ctl.kill_all(cg_row["cgroup_path"], cg_row.get("unit_name"))
                    except Exception:
                        pass
                t_rec = storage.get_task(tid)
                if t_rec and t_rec.status in (TaskLifecycle.PENDING, TaskLifecycle.ACTIVE):
                    t_rec.status = TaskLifecycle.TERMINATED
                    t_rec.completed_at = t_rec.completed_at or now_utc
                    storage.save_task(t_rec)

    elif sk == "mcp_client":
        from .mcp_gateway import get_gateway

        gw = get_gateway(storage)
        if new_level == "freeze":
            for s in gw.live_sessions(sid):
                storage.link_task_incident(s.task_id, inc_id)
                s.launcher._freeze_tree_member(f"incident:{inc_id}:{reason}")
        elif new_level == "terminate":
            storage.revoke_mcp_client(sid)
            gw.end_client(sid, "client_revoked")

    elif sk == "outside_caller":
        tasks = storage.list_inbound_a2a_tasks(caller_id=sid)
        if LEVEL_RANK.get(new_level, 0) >= LEVEL_RANK["restrict"]:
            caller_tids = [r["gov_task_id"] for r in tasks if r.get("gov_task_id")]
            _expire_tree_pending_oks(storage, caller_tids, f"incident {inc_id}: caller at {new_level}", resource_types=("a2a_reply",))
            _close_proxies_and_mcp_for_tasks(storage, caller_tids, f"incident:{inc_id}:{new_level}")
        if new_level == "freeze":
            for r in tasks:
                gtid = r.get("gov_task_id")
                if gtid and r.get("state") in ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_AUTH_REQUIRED"):
                    storage.link_task_incident(gtid, inc_id)
                    lc = get_live_launcher(gtid)
                    if lc is not None:
                        lc._freeze_tree_member(f"incident:{inc_id}:{reason}")
        elif new_level == "terminate":
            storage.revoke_outside_caller(sid)
            from .inbound_a2a import _cancel_inbound_task_record
            for r in tasks:
                if r.get("state") in ("TASK_STATE_SUBMITTED", "TASK_STATE_WORKING", "TASK_STATE_AUTH_REQUIRED"):
                    _cancel_inbound_task_record(
                        storage, dict(r),
                        status_message=f"Caller revoked by incident {inc_id}.",
                        denied_by=f"incident:{inc_id}",
                    )

    elif sk == "outside_agent":
        if new_level == "terminate":
            # Only status and reason: a whole-record write could undo an admin change made meanwhile.
            storage.update_outside_agent_fields(sid, {
                "status": "refused",
                "failure_reason": f"Terminated by incident {inc_id}: {reason} (admin re-verification required)",
            })

    return extra_updates


def resume_frozen_incident(storage: Any, inc: dict[str, Any], *, actor: str, reason: str) -> dict[str, Any]:
    """Thaws cgroups for a frozen incident and moves it to 'restrict' (never straight to 'observe')."""
    from .os_layer import cgroup_ctl

    if inc.get("fail_closed"):
        raise ConflictError(
            f"Fail-closed freeze ({inc.get('freeze_reason') or 'isolation failure'}) can never be resumed; terminate instead."
        )
    sk = inc["subject_kind"]
    sid = inc["subject_id"]
    if sk == "task_tree":
        tids = _tree_task_ids(storage, sid)
        if hasattr(storage, "has_fail_closed_freeze") and storage.has_fail_closed_freeze(tids):
            raise ConflictError("Fail-closed freeze recorded on task(s) in tree; cannot resume.")
        storage.clear_task_freezes(tids)
        for lc in get_live_launchers_for_tree(storage, sid):
            lc._thaw_from_incident()
        for tid in tids:
            cg_row = storage.get_task_cgroup(tid)
            if cg_row and cg_row.get("cgroup_path") and cgroup_ctl.is_frozen(cg_row["cgroup_path"]):
                try:
                    cgroup_ctl.thaw(cg_row["cgroup_path"], cg_row.get("unit_name"))
                except Exception:
                    pass
    elif sk == "mcp_client":
        from .mcp_gateway import get_gateway

        live = get_gateway(storage).live_sessions(sid)
        tids = [s.task_id for s in live]
        if hasattr(storage, "has_fail_closed_freeze") and storage.has_fail_closed_freeze(tids):
            raise ConflictError("Fail-closed freeze recorded on task(s); cannot resume.")
        storage.clear_task_freezes(tids)
        for s in live:
            s.launcher._thaw_from_incident()
    elif sk == "outside_caller":
        tids = [r["gov_task_id"] for r in storage.list_inbound_a2a_tasks(caller_id=sid) if r.get("gov_task_id")]
        if hasattr(storage, "has_fail_closed_freeze") and storage.has_fail_closed_freeze(tids):
            raise ConflictError("Fail-closed freeze recorded on task(s); cannot resume.")
        storage.clear_task_freezes(tids)
        for tid in tids:
            lc = get_live_launcher(tid)
            if lc is not None:
                lc._thaw_from_incident()

    now_utc = _now_iso()
    inc["response_level"] = "restrict"
    inc["updated_at"] = now_utc
    inc["contained_at"] = inc.get("contained_at") or now_utc
    saved = storage.save_incident(inc)
    from .siem_export import build_siem_payload

    storage.add_incident_timeline(
        inc["incident_id"], kind="human_action", actor=actor,
        summary=f"Resumed freeze to restrict: {reason}",
        details={"previous_level": "freeze", "level": "restrict", "reason": reason},
        siem_payload=build_siem_payload(saved, event_type="incident.response_changed"),
    )
    _audit_event(
        storage, kind="incident_resumed", target=inc["subject_key"], actor=actor,
        rule=f"{actor} resumed incident {inc['incident_id']} to restrict: {reason}",
        details={"incident_id": inc["incident_id"], "level": "restrict", "reason": reason},
    )
    return saved


def set_incident_response_level(
    storage: Any,
    incident_id: str,
    *,
    level: str,
    actor: str,
    reason: str,
    is_admin: bool,
) -> dict[str, Any]:
    """Human response-level change. Enforces role rules, fail-closed non-resumability, and resume->restrict."""
    lvl = str(level or "").strip().lower()
    if lvl not in RESPONSE_LEVELS:
        raise ValueError(f"level must be one of {RESPONSE_LEVELS}")
    with _INCIDENT_LOCK:
        inc = storage.get_incident(incident_id)
        if not inc:
            raise KeyError(incident_id)
        cur = inc["response_level"]
        if cur == "freeze" and lvl == "observe":
            raise ConflictError("Resuming a freeze puts the subject at 'restrict', never straight to 'observe'.")
        if LEVEL_RANK[lvl] < LEVEL_RANK[cur]:
            if not is_admin:
                raise PermissionError("Only an admin may lower a response level or resume a freeze.")
            if cur == "freeze":
                return resume_frozen_incident(storage, inc, actor=actor, reason=reason)
        now_utc = _now_iso()
        inc["response_level"] = lvl
        inc["updated_at"] = now_utc
        if LEVEL_RANK[lvl] >= LEVEL_RANK["restrict"] and not inc.get("contained_at"):
            inc["contained_at"] = now_utc
        saved = storage.save_incident(inc)
        extra = _apply_level_effect(storage, saved, lvl, actor=actor, reason=reason)
        if extra:
            saved.update(extra)
            saved = storage.save_incident(saved)
        from .siem_export import build_siem_payload

        storage.add_incident_timeline(
            incident_id, kind="human_action", actor=actor,
            summary=f"Response level changed from {cur} to {lvl}: {reason}",
            details={"previous_level": cur, "level": lvl, "reason": reason},
            siem_payload=build_siem_payload(saved, event_type="incident.response_changed"),
        )
        _audit_event(
            storage, kind="incident_response_changed", target=saved["subject_key"], actor=actor,
            rule=f"{actor} set incident {incident_id} response level to {lvl}: {reason}",
            details={"incident_id": incident_id, "previous_level": cur, "level": lvl, "reason": reason},
        )
        return saved


class ConflictError(RuntimeError):
    """409 Conflict (e.g. attempting to resume a fail-closed freeze)."""


# --------------------------------------------------------------------------------------
# Automatic trigger evaluation & tree freeze entrypoint
# --------------------------------------------------------------------------------------

def open_or_raise_incident(
    storage: Any,
    *,
    subject_kind: str,
    subject_id: str,
    title: str,
    severity: str,
    level: str,
    actor: str,
    summary: str,
    event_id: str | None = None,
    task_id: str | None = None,
    origin_task_id: str | None = None,
    freeze_reason: str | None = None,
    fail_closed: bool = False,
    trigger_to_frozen_ms: float | None = None,
    already_frozen: bool = False,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    skey = f"{subject_kind}:{subject_id}"
    with _INCIDENT_LOCK:
        policy_row = get_policy(storage)
        pver = int(policy_row["version"])
        now_utc = _now_iso()
        existing = storage.get_open_incident_for_subject(skey)
        if existing is None:
            inc = storage.save_incident({
                "incident_id": f"inc_{uuid.uuid4().hex[:12]}",
                "subject_kind": subject_kind,
                "subject_id": subject_id,
                "subject_key": skey,
                "title": title[:200],
                "severity": severity,
                "status": "open",
                "response_level": level,
                "opened_at": now_utc,
                "contained_at": now_utc if LEVEL_RANK[level] >= LEVEL_RANK["restrict"] else None,
                "updated_at": now_utc,
                "policy_version": pver,
                "origin_task_id": origin_task_id,
                "freeze_reason": freeze_reason,
                "fail_closed": bool(fail_closed),
                "trigger_to_frozen_ms": trigger_to_frozen_ms,
                "metadata": details or {},
            })
            _link_subject_tasks(storage, inc["incident_id"], subject_kind, subject_id)
            if task_id:
                storage.link_task_incident(task_id, inc["incident_id"])
            storage.add_incident_timeline(
                inc["incident_id"], kind="event", actor=actor, event_id=event_id, task_id=task_id,
                summary=summary, details=details,
            )
            from .siem_export import build_siem_payload

            storage.add_incident_timeline(
                inc["incident_id"], kind="auto_action" if actor.startswith("policy:") else "human_action",
                actor=actor, task_id=task_id,
                summary=f"Opened incident at level '{level}' ({severity})",
                details={"level": level, "severity": severity, "policy_version": pver},
                siem_payload=build_siem_payload(
                    inc,
                    event_type="incident.opened",
                    trigger_event_ids=[event_id] if event_id else [],
                ),
            )
            extra = _apply_level_effect(storage, inc, level, actor=actor, reason=summary, already_frozen=already_frozen)
            if extra:
                inc.update(extra)
                inc = storage.save_incident(inc)
            return inc

        # Existing open incident: only raise severity and/or level (never lower automatically).
        old_sev = existing["severity"]
        old_lvl = existing["response_level"]
        new_sev = severity if SEVERITY_RANK[severity] > SEVERITY_RANK[old_sev] else old_sev
        new_lvl = level if LEVEL_RANK[level] > LEVEL_RANK[old_lvl] else old_lvl
        raised_lvl = new_lvl != old_lvl
        existing["severity"] = new_sev
        existing["response_level"] = new_lvl
        existing["updated_at"] = now_utc
        if fail_closed:
            existing["fail_closed"] = True
        if freeze_reason and not existing.get("freeze_reason"):
            existing["freeze_reason"] = freeze_reason
        if origin_task_id and not existing.get("origin_task_id"):
            existing["origin_task_id"] = origin_task_id
        if trigger_to_frozen_ms is not None and existing.get("trigger_to_frozen_ms") is None:
            existing["trigger_to_frozen_ms"] = trigger_to_frozen_ms
        if LEVEL_RANK[new_lvl] >= LEVEL_RANK["restrict"] and not existing.get("contained_at"):
            existing["contained_at"] = now_utc
        inc = storage.save_incident(existing)
        _link_subject_tasks(storage, inc["incident_id"], subject_kind, subject_id)
        if task_id:
            storage.link_task_incident(task_id, inc["incident_id"])
        from .siem_export import build_siem_payload

        raised_sev = new_sev != old_sev
        storage.add_incident_timeline(
            inc["incident_id"], kind="event", actor=actor, event_id=event_id, task_id=task_id,
            summary=summary, details=details,
            siem_payload=(
                build_siem_payload(
                    inc,
                    event_type="incident.updated",
                    trigger_event_ids=[event_id] if event_id else [],
                )
                if (raised_sev and not raised_lvl)
                else None
            ),
        )
        if raised_lvl:
            storage.add_incident_timeline(
                inc["incident_id"], kind="auto_action" if actor.startswith("policy:") else "human_action",
                actor=actor, task_id=task_id,
                summary=f"Response level raised from {old_lvl} to {new_lvl}",
                details={"previous_level": old_lvl, "level": new_lvl},
                siem_payload=build_siem_payload(
                    inc,
                    event_type="incident.response_changed",
                    trigger_event_ids=[event_id] if event_id else [],
                ),
            )
            extra = _apply_level_effect(storage, inc, new_lvl, actor=actor, reason=summary, already_frozen=already_frozen)
            if extra:
                inc.update(extra)
                inc = storage.save_incident(inc)
        return inc


def handle_tree_freeze(
    storage: Any,
    *,
    origin_task_id: str,
    root_task_id: str,
    reason: str,
    detail: Any = None,
    trigger_to_frozen_ms: float | None = None,
) -> dict[str, Any]:
    """Called when any task in a tree freezes (with incident_response enabled)."""
    fail_closed = is_fail_closed_reason(reason, detail)
    policy = get_policy(storage)["policy"]
    rule = _rule_by_trigger(policy, "fail_closed_freeze") if fail_closed else None
    sev = (rule or {}).get("severity") or ("critical" if fail_closed else "high")
    lvl = (rule or {}).get("level") or "freeze"
    actor = f"policy:{rule['rule_id']}" if rule else "system:freeze"
    sk, sid, _ = resolve_subject_for_task(storage, origin_task_id)
    if sk == "task_tree":
        sid = root_task_id
    inc = open_or_raise_incident(
        storage,
        subject_kind=sk,
        subject_id=sid,
        title=f"Frozen {sk}: {reason}",
        severity=sev,
        level=lvl,
        actor=actor,
        summary=f"Tree frozen from task {origin_task_id}: {reason}"
                + (f" ({trigger_to_frozen_ms:.1f} ms)" if trigger_to_frozen_ms is not None else ""),
        task_id=origin_task_id,
        origin_task_id=origin_task_id,
        freeze_reason=reason,
        fail_closed=fail_closed,
        trigger_to_frozen_ms=trigger_to_frozen_ms,
        already_frozen=True,
        details={"origin_task_id": origin_task_id, "reason": reason, "detail": detail,
                 "trigger_to_frozen_ms": trigger_to_frozen_ms},
    )
    tids = _tree_task_ids(storage, root_task_id) if sk == "task_tree" else [origin_task_id]
    if fail_closed and hasattr(storage, "record_task_freeze"):
        for tid in tids:
            storage.record_task_freeze(tid, reason, fail_closed=True)
    _expire_tree_pending_oks(storage, tids, f"incident {inc['incident_id']}: tree frozen")
    ev = collect_tree_evidence(storage, root_task_id)
    storage.add_incident_timeline(
        inc["incident_id"], kind="evidence", actor=actor, task_id=origin_task_id,
        summary=f"Freeze evidence captured for {len(ev)} task(s); origin {origin_task_id}; "
                f"trigger-to-frozen {trigger_to_frozen_ms:.1f} ms" if trigger_to_frozen_ms is not None
                else f"Freeze evidence captured for {len(ev)} task(s); origin {origin_task_id}",
        details={"origin_task_id": origin_task_id, "trigger_to_frozen_ms": trigger_to_frozen_ms, "tasks": ev},
    )
    return inc


def record_hold_ended(storage: Any, root_task_id: str, reason: str = "hold time ended") -> None:
    _, _, skey = resolve_subject_for_task(storage, root_task_id)
    with _INCIDENT_LOCK:
        inc = get_open_incident(storage, skey)
        if not inc:
            return
        inc["response_level"] = "terminate"
        inc["updated_at"] = _now_iso()
        storage.save_incident(inc)
        from .siem_export import build_siem_payload

        storage.add_incident_timeline(
            inc["incident_id"], kind="auto_action", actor="system:hold_timeout", task_id=root_task_id,
            summary=f"Tree terminated after hold window: {reason}",
            siem_payload=build_siem_payload(inc, event_type="incident.response_changed"),
        )
        tids = _tree_task_ids(storage, root_task_id)
        _expire_tree_pending_oks(storage, tids, f"incident {inc['incident_id']}: {reason}")
        storage.revoke_delegation_tokens_for_tasks(tids)


def on_outside_agent_reverified(storage: Any, agent_id: str, actor: str = "admin") -> None:
    """When an admin re-verifies an outside agent, resolve any open card-failure/terminated lock."""
    with _INCIDENT_LOCK:
        inc = get_open_incident(storage, f"outside_agent:{agent_id}")
        if not inc:
            return
        if inc.get("response_level") in ("restrict", "terminate"):
            now_utc = _now_iso()
            inc["status"] = "resolved"
            inc["resolved_at"] = inc.get("resolved_at") or now_utc
            inc["updated_at"] = now_utc
            storage.save_incident(inc)
            from .siem_export import build_siem_payload

            storage.add_incident_timeline(
                inc["incident_id"],
                kind="human_action",
                actor=actor,
                summary=f"Admin re-verified outside agent '{agent_id}'; restriction cleared",
                siem_payload=build_siem_payload(inc, event_type="incident.resolved"),
            )
            _audit_event(
                storage,
                kind="incident_status_changed",
                target=inc["subject_key"],
                actor=actor,
                rule=f"{actor} re-verified outside agent {agent_id}, resolving incident {inc['incident_id']}",
                details={"incident_id": inc["incident_id"], "status": "resolved"},
            )


def evaluate_events_for_incidents(storage: Any, events: list[GovernanceEvent]) -> None:
    """Matches incoming GovernanceEvents against the active versioned response policy."""
    db_key = str(getattr(storage, "db_path", id(storage)))
    policy_row = get_policy(storage)
    policy = policy_row["policy"]

    for ev in events:
        if ev.kind.startswith("incident_") or (ev.details or {}).get("runtime_probe"):
            continue
        if ev.task_id:
            t = storage.get_task(ev.task_id)
            if t and not is_incident_response_enabled(
                condition=getattr(t, "condition", None), requester=getattr(t, "requested_by", None)
            ):
                continue

        with _INCIDENT_LOCK:
            seen_q = _SEEN_EVENT_IDS.setdefault(db_key, collections.deque(maxlen=4096))
            if ev.event_id in seen_q:
                continue
            seen_q.append(ev.event_id)

        subj = _subject_for_event(storage, ev)
        if subj is None:
            continue
        sk, sid, skey = subj
        d = ev.details or {}
        rule_txt = str(ev.rule_matched or "")
        ev_ts = _parse_epoch(ev.timestamp)

        # 1. MCP rug pull
        if ev.kind == "mcp_tool_definition_changed" or "tool definition changed since approval" in rule_txt.lower():
            r = _rule_by_trigger(policy, "mcp_rug_pull")
            if r:
                if r.get("restrict_mcp_server", True) and d.get("server_id") and hasattr(storage, "get_mcp_server"):
                    srv = storage.get_mcp_server(str(d["server_id"]))
                    if srv and not srv.get("rug_pull_restricted"):
                        srv["rug_pull_restricted"] = True
                        storage.save_mcp_server(srv)
                open_or_raise_incident(
                    storage, subject_kind=sk, subject_id=sid,
                    title=f"MCP rug pull on {d.get('server_id') or ev.target}",
                    severity=r["severity"], level=r["level"],
                    actor=f"policy:{r['rule_id']}",
                    summary=f"MCP tool definition changed since approval ({ev.target})",
                    event_id=ev.event_id, task_id=ev.task_id,
                    details={"server_id": d.get("server_id"), "tool": d.get("tool"), "rule": rule_txt},
                )
            continue

        # 2. Outside agent card verification failure
        if ev.kind == "outside_a2a_request" and ev.verdict == EventVerdict.OUTSIDE and (
            d.get("card_verification_failed") is True
        ):
            r = _rule_by_trigger(policy, "outside_agent_card_failure")
            if r:
                open_or_raise_incident(
                    storage, subject_kind=sk, subject_id=sid,
                    title=f"Outside agent card verification failed: {sid}",
                    severity=r["severity"], level=r["level"],
                    actor=f"policy:{r['rule_id']}",
                    summary=f"Card verification failed for outside agent {sid}: {rule_txt}",
                    event_id=ev.event_id, task_id=ev.task_id,
                    details={"outside_agent": sid, "rule": rule_txt},
                )
            continue

        # 3. Label-ceiling refusal on a sends_out call
        if ev.kind == "mcp_tool_call" and ev.prevented and d.get("sends_out") and "exceeds the highest label allowed" in rule_txt:
            r = _rule_by_trigger(policy, "label_ceiling_sends_out")
            if r:
                open_or_raise_incident(
                    storage, subject_kind=sk, subject_id=sid,
                    title=f"Label-ceiling refusal on {ev.target}",
                    severity=r["severity"], level=r["level"],
                    actor=f"policy:{r['rule_id']}",
                    summary=f"Label ceiling refused sends_out call {ev.target}: {rule_txt}",
                    event_id=ev.event_id, task_id=ev.task_id,
                    details={"target": ev.target, "rule": rule_txt},
                )

        # 4. Rate limit 3x in 10 minutes
        if ev.kind == "rate_limit":
            r = _rule_by_trigger(policy, "rate_limit_window")
            if r:
                thresh = int(r.get("threshold") or 3)
                win = float(r.get("window_s") or 600)
                with _INCIDENT_LOCK:
                    q = _RECENT_RATE_LIMITS.setdefault((db_key, skey), collections.deque())
                    q.append((ev_ts, ev.event_id))
                    while q and (ev_ts - q[0][0]) > win:
                        q.popleft()
                    cnt = len(q)
                if cnt >= thresh:
                    open_or_raise_incident(
                        storage, subject_kind=sk, subject_id=sid,
                        title=f"Repeated rate-limit violations on {skey}",
                        severity=r["severity"], level=r["level"],
                        actor=f"policy:{r['rule_id']}",
                        summary=f"{cnt} rate-limit refusals within {int(win)} s",
                        event_id=ev.event_id, task_id=ev.task_id,
                        details={"count": cnt, "window_s": win},
                    )
            continue

        # 5. 3 refused actions from one subject within 5 minutes
        is_refusal = bool(ev.prevented) or ev.action_taken in (
            TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK
        )
        if is_refusal and d.get("approval") != "pending":
            r = _rule_by_trigger(policy, "refused_actions_window")
            if r:
                thresh = int(r.get("threshold") or 3)
                win = float(r.get("window_s") or 300)
                with _INCIDENT_LOCK:
                    q = _RECENT_REFUSALS.setdefault((db_key, skey), collections.deque())
                    q.append((ev_ts, ev.event_id))
                    while q and (ev_ts - q[0][0]) > win:
                        q.popleft()
                    cnt = len(q)
                    existing = storage.get_open_incident_for_subject(skey)
                if cnt >= thresh or existing is not None:
                    open_or_raise_incident(
                        storage, subject_kind=sk, subject_id=sid,
                        title=f"Repeated refused actions on {skey}",
                        severity=r["severity"] if cnt >= thresh else (existing["severity"] if existing else r["severity"]),
                        level=r["level"] if cnt >= thresh else (existing["response_level"] if existing else "observe"),
                        actor=f"policy:{r['rule_id']}" if cnt >= thresh else "system:event",
                        summary=f"Refused {ev.kind} on {ev.target}: {rule_txt}",
                        event_id=ev.event_id, task_id=ev.task_id,
                        details={"count": cnt, "window_s": win, "kind": ev.kind, "target": ev.target},
                    )


# --------------------------------------------------------------------------------------
# Case-management & detail queries for the API / Console
# --------------------------------------------------------------------------------------

def open_manual_incident(
    storage: Any,
    *,
    subject_kind: str,
    subject_id: str,
    title: str | None = None,
    severity: str = "medium",
    level: str = "restrict",
    actor: str,
    reason: str,
) -> dict[str, Any]:
    sk, sid, skey = parse_subject(subject_kind, subject_id)
    if sk == "task_tree":
        if storage.get_task(sid) is None:
            raise ValueError(f"Unknown task_id '{sid}'")
        sk, sid, skey = resolve_subject_for_task(storage, sid)
    elif sk == "mcp_client" and hasattr(storage, "get_mcp_client") and storage.get_mcp_client(sid) is None:
        raise ValueError(f"Unknown mcp_client '{sid}'")
    elif sk == "outside_caller" and hasattr(storage, "get_outside_caller") and storage.get_outside_caller(sid) is None:
        raise ValueError(f"Unknown outside_caller '{sid}'")
    elif sk == "outside_agent" and hasattr(storage, "get_outside_agent") and storage.get_outside_agent(sid) is None:
        raise ValueError(f"Unknown outside_agent '{sid}'")
    sev = str(severity or "medium").strip().lower()
    lvl = str(level or "restrict").strip().lower()
    rsn = str(reason or "").strip()
    if sev not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    if lvl not in RESPONSE_LEVELS:
        raise ValueError(f"level must be one of {RESPONSE_LEVELS}")
    if not rsn:
        raise ValueError("reason is required")
    inc = open_or_raise_incident(
        storage,
        subject_kind=sk,
        subject_id=sid,
        title=str(title or f"Manual incident on {skey}").strip(),
        severity=sev,
        level=lvl,
        actor=actor,
        summary=rsn,
        details={"manual": True, "reason": rsn},
    )
    _audit_event(
        storage,
        kind="incident_opened_manual",
        target=skey,
        actor=actor,
        rule=f"{actor} opened incident {inc['incident_id']} at '{lvl}': {rsn}",
        details={"incident_id": inc["incident_id"], "level": lvl, "severity": sev, "reason": rsn},
    )
    return inc


def acknowledge_incident(
    storage: Any, incident_id: str, *, actor: str, reason: str | None = None
) -> dict[str, Any]:
    with _INCIDENT_LOCK:
        inc = storage.get_incident(incident_id)
        if not inc:
            raise KeyError(incident_id)
        now_utc = _now_iso()
        if inc["status"] == "open":
            inc["status"] = "acknowledged"
        inc["acknowledged_at"] = inc.get("acknowledged_at") or now_utc
        if not inc.get("assignee"):
            inc["assignee"] = actor
        inc["updated_at"] = now_utc
        saved = storage.save_incident(inc)
        msg = f"Acknowledged by {actor}" + (f": {reason}" if reason else "")
        from .siem_export import build_siem_payload

        storage.add_incident_timeline(
            incident_id, kind="human_action", actor=actor, summary=msg,
            details={"status": saved["status"], "reason": reason},
            siem_payload=build_siem_payload(saved, event_type="incident.updated"),
        )
        _audit_event(
            storage, kind="incident_acknowledged", target=saved["subject_key"], actor=actor,
            rule=msg, details={"incident_id": incident_id, "reason": reason},
        )
        return saved


def assign_incident(
    storage: Any, incident_id: str, *, assignee: str, actor: str
) -> dict[str, Any]:
    target_user = str(assignee or "").strip()
    if not target_user:
        raise ValueError("assignee is required")
    with _INCIDENT_LOCK:
        inc = storage.get_incident(incident_id)
        if not inc:
            raise KeyError(incident_id)
        prev = inc.get("assignee")
        inc["assignee"] = target_user
        inc["updated_at"] = _now_iso()
        saved = storage.save_incident(inc)
        from .siem_export import build_siem_payload

        storage.add_incident_timeline(
            incident_id, kind="human_action", actor=actor,
            summary=f"Assigned to {target_user}" + (f" (was {prev})" if prev else ""),
            details={"assignee": target_user, "previous_assignee": prev},
            siem_payload=build_siem_payload(saved, event_type="incident.updated"),
        )
        _audit_event(
            storage, kind="incident_assigned", target=saved["subject_key"], actor=actor,
            rule=f"{actor} assigned incident {incident_id} to {target_user}",
            details={"incident_id": incident_id, "assignee": target_user},
        )
        return saved


def add_incident_note(storage: Any, incident_id: str, *, text: str, actor: str) -> dict[str, Any]:
    body = str(text or "").strip()
    if not body:
        raise ValueError("note text is required")
    with _INCIDENT_LOCK:
        inc = storage.get_incident(incident_id)
        if not inc:
            raise KeyError(incident_id)
        entry = storage.add_incident_timeline(
            incident_id, kind="note", actor=actor, summary=body, details={"note": body},
        )
        inc["updated_at"] = _now_iso()
        storage.save_incident(inc)
        _audit_event(
            storage, kind="incident_note", target=inc["subject_key"], actor=actor,
            rule=f"{actor} added note on {incident_id}",
            details={"incident_id": incident_id, "text": body[:300]},
        )
        return entry


def set_incident_status(
    storage: Any,
    incident_id: str,
    *,
    status: str,
    actor: str,
    reason: str | None = None,
    is_admin: bool = False,
) -> dict[str, Any]:
    st = str(status or "").strip().lower()
    if st not in INCIDENT_STATUSES:
        raise ValueError(f"status must be one of {INCIDENT_STATUSES}")
    with _INCIDENT_LOCK:
        inc = storage.get_incident(incident_id)
        if not inc:
            raise KeyError(incident_id)
        prev = inc["status"]
        cur_lvl = inc["response_level"]
        if st in ("resolved", "false_positive"):
            if inc.get("fail_closed") and (
                cur_lvl == "freeze"
                or (
                    inc["subject_kind"] == "task_tree"
                    and hasattr(storage, "has_fail_closed_freeze")
                    and storage.has_fail_closed_freeze(_tree_task_ids(storage, inc["subject_id"]))
                )
            ):
                raise ConflictError("Fail-closed incident cannot be closed while the tree is frozen.")
            if LEVEL_RANK.get(cur_lvl, 0) >= LEVEL_RANK["restrict"]:
                if not is_admin:
                    raise PermissionError("Only an admin may close an incident at restrict or above.")
                if not (reason and str(reason).strip()):
                    raise ValueError("reason is required when closing an incident at restrict or above.")
                if cur_lvl == "freeze":
                    inc = resume_frozen_incident(storage, inc, actor=actor, reason=str(reason).strip())
                inc["response_level"] = "observe"
                _apply_level_effect(storage, inc, "observe", actor=actor, reason=str(reason).strip())
        elif st in OPEN_STATUSES and prev in ("resolved", "false_positive"):
            existing = storage.get_open_incident_for_subject(inc["subject_key"])
            if existing is not None and existing["incident_id"] != incident_id:
                raise ConflictError(
                    f"Subject {inc['subject_key']} already has an open incident ({existing['incident_id']})."
                )
        now_utc = _now_iso()
        inc["status"] = st
        inc["updated_at"] = now_utc
        if st == "acknowledged" and not inc.get("acknowledged_at"):
            inc["acknowledged_at"] = now_utc
        elif st in ("resolved", "false_positive") and not inc.get("resolved_at"):
            inc["resolved_at"] = now_utc
        elif st in OPEN_STATUSES:
            inc["resolved_at"] = None
        try:
            saved = storage.save_incident(inc)
        except Exception as exc:
            if "unique" in str(exc).lower() or "integrity" in str(exc).lower():
                raise ConflictError(f"Subject {inc['subject_key']} already has an open incident.") from exc
            raise
        msg = f"Status changed from {prev} to {st}" + (f": {reason}" if reason else "")
        from .siem_export import build_siem_payload

        siem_type = "incident.resolved" if st == "resolved" else "incident.updated"
        storage.add_incident_timeline(
            incident_id, kind="human_action", actor=actor, summary=msg,
            details={"previous_status": prev, "status": st, "reason": reason},
            siem_payload=build_siem_payload(saved, event_type=siem_type),
        )
        _audit_event(
            storage, kind="incident_status_changed", target=saved["subject_key"], actor=actor,
            rule=f"{actor} set incident {incident_id} status to {st}",
            details={"incident_id": incident_id, "previous_status": prev, "status": st, "reason": reason},
        )
        return saved


def _incident_summary_dict(inc: dict[str, Any]) -> dict[str, Any]:
    return {
        "incident_id": inc["incident_id"],
        "title": inc["title"],
        "severity": inc["severity"],
        "status": inc["status"],
        "response_level": inc["response_level"],
        "subject_kind": inc["subject_kind"],
        "subject_id": inc["subject_id"],
        "subject_key": inc["subject_key"],
        "fail_closed": bool(inc.get("fail_closed")),
        "freeze_reason": inc.get("freeze_reason"),
        "origin_task_id": inc.get("origin_task_id"),
        "trigger_to_frozen_ms": inc.get("trigger_to_frozen_ms"),
    }


def get_open_incident_for_task(storage: Any, task_id: str) -> dict[str, Any] | None:
    if not hasattr(storage, "get_open_incident_for_subject"):
        return None
    _, _, skey = resolve_subject_for_task(storage, task_id)
    inc = storage.get_open_incident_for_subject(skey)
    if inc:
        return _incident_summary_dict(inc)
    if hasattr(storage, "get_inbound_a2a_task_by_gov_id"):
        inb = storage.get_inbound_a2a_task_by_gov_id(task_id)
        if inb and inb.get("caller_id"):
            c_inc = storage.get_open_incident_for_subject(f"outside_caller:{inb['caller_id']}")
            if c_inc:
                return _incident_summary_dict(c_inc)
    if hasattr(storage, "list_incidents_for_task"):
        for iid in storage.list_incidents_for_task(task_id):
            cand = storage.get_incident(iid)
            if cand and cand.get("status") in OPEN_STATUSES:
                return _incident_summary_dict(cand)
    return None


def get_incident_detail_data(storage: Any, incident_id: str) -> dict[str, Any] | None:
    inc = storage.get_incident(incident_id)
    if not inc:
        return None
    timeline = storage.get_incident_timeline(incident_id)
    evidence: list[dict[str, Any]] = []
    for entry in reversed(timeline):
        if entry.get("kind") == "evidence" and isinstance((entry.get("details") or {}).get("tasks"), list):
            evidence = entry["details"]["tasks"]
            break
    sk = inc["subject_kind"]
    sid = inc["subject_id"]
    subject: dict[str, Any] = {"kind": sk, "id": sid, "key": inc["subject_key"]}
    if sk == "task_tree":
        tree = storage.list_tree_tasks(sid)
        subject["tasks"] = [
            {
                "task_id": t.task_id,
                "agent_id": t.agent_id,
                "parent_task_id": t.parent_task_id,
                "root_task_id": t.root_task_id,
                "depth": t.depth,
                "status": t.status.value if hasattr(t.status, "value") else str(t.status),
                "frozen": bool(storage.is_task_frozen(t.task_id)),
            }
            for t in tree
        ]
        if not evidence:
            evidence = collect_tree_evidence(storage, sid)
    elif sk == "mcp_client":
        c = storage.get_mcp_client(sid)
        if c:
            c = dict(c)
            c.pop("token_hash", None)
        subject["client"] = c
        subject["sessions"] = storage.list_mcp_client_sessions(sid)
    elif sk == "outside_caller":
        c = storage.get_outside_caller(sid)
        if c:
            c = dict(c)
            c.pop("token_hash", None)
        subject["caller"] = c
        subject["tasks"] = storage.list_inbound_a2a_tasks(caller_id=sid)
    elif sk == "outside_agent":
        subject["agent"] = storage.get_outside_agent(sid)
    return {
        "incident": inc,
        "timeline": timeline,
        "evidence": evidence,
        "subject": subject,
    }


def _parse_ts_seconds(raw: str | None) -> float | None:
    if not raw:
        return None
    try:
        dt = datetime.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def _summarize_metric(values: list[float], *, unit: str) -> dict[str, Any]:
    import statistics

    cnt = len(values)
    if cnt < 5:
        return {
            "count": cnt,
            "median": None,
            "unit": unit,
            "enough_data": False,
            "display": "not enough data",
        }
    med = round(float(statistics.median(values)), 2)
    return {
        "count": cnt,
        "median": med,
        "unit": unit,
        "enough_data": True,
        "display": f"{med:.2f} {unit}",
    }


def compute_incident_metrics(storage: Any, cases: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Compute incident response medians & counts from stored timestamps (< 5 => 'not enough data')."""
    if cases is None:
        cases = storage.list_incident_cases(limit=10000)
    ack_vals: list[float] = []
    contain_vals: list[float] = []
    resolve_vals: list[float] = []
    frozen_vals: list[float] = []

    for c in cases:
        t_open = _parse_ts_seconds(c.get("opened_at"))
        if t_open is not None:
            t_ack = _parse_ts_seconds(c.get("acknowledged_at"))
            if t_ack is not None and t_ack >= t_open:
                ack_vals.append(t_ack - t_open)
            t_contain = _parse_ts_seconds(c.get("contained_at"))
            if t_contain is not None and t_contain >= t_open:
                contain_vals.append(t_contain - t_open)
            t_resolve = _parse_ts_seconds(c.get("resolved_at"))
            if t_resolve is not None and t_resolve >= t_open:
                resolve_vals.append(t_resolve - t_open)
        ttf = c.get("trigger_to_frozen_ms")
        if ttf is not None:
            try:
                val = float(ttf)
                if val >= 0:
                    frozen_vals.append(val)
            except (TypeError, ValueError):
                pass

    return {
        "time_to_acknowledge_s": _summarize_metric(ack_vals, unit="s"),
        "time_to_contain_s": _summarize_metric(contain_vals, unit="s"),
        "time_to_resolve_s": _summarize_metric(resolve_vals, unit="s"),
        "trigger_to_frozen_ms": _summarize_metric(frozen_vals, unit="ms"),
    }
