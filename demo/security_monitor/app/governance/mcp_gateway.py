"""MCP gateway for outside MCP clients (MCP-2).

An unmodified MCP client (an IDE assistant, a desktop chat app, another team's agent) is
pointed at ``/mcp/<client_id>`` on the inbound-only listener instead of at the MCP servers.
It sees only the tools an admin approved for it, with their pinned definitions, and every
call goes through the broker's MCP-1 checks inside a governed *session task*.

What we govern, and what we don't: the client's own process, machine and reasoning are
outside our control. We govern what it can reach through us: which tools, with which
arguments, carrying which data, and what reaches the MCP servers.

Transport: MCP 2026-07-28 streamable HTTP, served by the official SDK
(``StreamableHTTPSessionManager``, JSON responses). That revision is stateless: no
``initialize`` handshake and no ``Mcp-Session-Id``; each POST carries one request, and
"state spanning requests MUST be referenced by an explicit identifier the client passes".

Grouping calls into session tasks (one session task = one boundary, one signed receipt):
  1. the client sends a conversation id: ``_meta["dev.agent-governance/conversationId"]`` on
     the request, or the ``X-Conversation-Id`` header -> one session per client per
     conversation;
  2. otherwise -> one session per client per UTC clock hour.
A session ends after it has been idle for ``idle_s`` (or when its hour is over), when its
client is revoked, or at its maximum age. Data labels (integrity and confidentiality) are stored
as a high-water mark per client across all conversations and hours until an admin resets them;
conversation ids and hours only group the session tasks and receipts. A session governance
stopped (frozen or killed) is not restarted for that group.

Each session task is launched like any task: an idle placeholder (``agent_shim`` in
``session_holder`` mode) holds the task's cgroup, Landlock/seccomp sandbox, egress proxy
and sensor, so stdio MCP servers run confined exactly as in MCP-1. The gateway calls the
broker of that task directly; the client never talks to an MCP server.
"""
from __future__ import annotations

import collections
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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction
from .storage import GovernanceStorage

logger = logging.getLogger(__name__)

CLIENT_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$")
TOKEN_PREFIX = "mcp_client_"
TOOL_SEP = "__"                       # what the client sees: <server_id>__<tool>
MAX_BODY_BYTES = 1_048_576
APPROVAL_WAIT_S = 60.0
CALL_CAP_S = 120.0
IDLE_S = 15 * 60.0
SESSION_MAX_S = 4 * 3600.0
START_TIMEOUT_S = 45.0
MAX_SESSIONS_PER_CLIENT = 4
MAX_SESSIONS_TOTAL = 16
MAX_DATA_FILES = 200
CONVERSATION_META_KEY = "dev.agent-governance/conversationId"
CONVERSATION_HEADER = "x-conversation-id"
CONVERSATION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
PROTOCOL_VERSION = "2026-07-28"
UNSUPPORTED_PREFIXES = ("resources/", "prompts/", "sampling/", "elicitation/", "completion/", "roots/",
                        "logging/", "subscriptions/")
REFUSED = "REFUSED by governance: "


class MCPClientError(ValueError):
    """Bad input when creating a client."""


# --------------------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------------------

def exposed_name(server_id: str, tool: str) -> str:
    return f"{server_id}{TOOL_SEP}{tool}"


def parse_exposed_name(name: str) -> tuple[str, str] | None:
    from .mcp_tools import SERVER_ID_RE, TOOL_NAME_RE

    sid, sep, tool = str(name or "").partition(TOOL_SEP)
    if not sep or not SERVER_ID_RE.match(sid) or not TOOL_NAME_RE.match(tool):
        return None
    return sid, tool


# --------------------------------------------------------------------------------------
# Clients (admin only; the API checks the role)
# --------------------------------------------------------------------------------------

def _clean_tools(storage: GovernanceStorage, tools: list[str], allow_sends_out: bool) -> list[str]:
    from .mcp_tools import approved_tool, parse_tool_name, tool_ref

    out: list[str] = []
    for raw in tools or []:
        parsed = parse_tool_name(str(raw)) or parse_exposed_name(str(raw))
        if parsed is None:
            raise MCPClientError(f"not an MCP tool: {raw!r} (expected mcp:<server_id>/<tool>)")
        sid, tname = parsed
        rec = storage.get_mcp_server(sid)
        if not rec:
            raise MCPClientError(f"MCP server '{sid}' is not registered")
        if rec.get("disabled"):
            raise MCPClientError(f"MCP server '{sid}' is disabled")
        t = approved_tool(rec, tname)
        if t is None or t.get("status") != "approved":
            raise MCPClientError(f"{tool_ref(sid, tname)} is not an approved MCP tool (MCP-1 approval comes first)")
        if t.get("sends_out") and not allow_sends_out:
            raise MCPClientError(f"{tool_ref(sid, tname)} sends data out; this client's ceiling does not allow that")
        ref = tool_ref(sid, tname)
        if ref not in out:
            out.append(ref)
    if not out:
        raise MCPClientError("allowed_tools must name at least one approved MCP tool")
    return sorted(out)


def create_mcp_client(storage: GovernanceStorage, *, client_id: str, display_name: str, allowed_tools: list[str],
                      files: list[str] | None = None, private_files: list[str] | None = None,
                      max_label: str = "internal", allow_sends_out: bool = False, calls_per_minute: int = 60,
                      data_dir: str | None = None, created_by: str | None = None) -> dict[str, Any]:
    """Creates a client. Returns the record with ``bearer_token``: shown once, never stored."""
    from .mcp_tools import MCP_LABELS, _clean_rel_patterns

    cid = str(client_id or "").strip()
    if not CLIENT_ID_RE.match(cid):
        raise MCPClientError("client_id: 1-64 lowercase letters, digits, '-' or '_'")
    if storage.get_mcp_client(cid):
        raise MCPClientError(f"client '{cid}' already exists")
    name = str(display_name or "").strip()[:120]
    if not name:
        raise MCPClientError("display_name is required")
    label = str(max_label or "internal").strip().lower()
    if label not in MCP_LABELS:
        raise MCPClientError(f"max_label must be one of {MCP_LABELS}")
    try:
        cpm = int(calls_per_minute)
    except (TypeError, ValueError) as exc:
        raise MCPClientError("calls_per_minute must be a whole number") from exc
    if not (1 <= cpm <= 6000):
        raise MCPClientError("calls_per_minute must be between 1 and 6000")
    try:
        f_clean = _clean_rel_patterns(files, "files")
        p_clean = _clean_rel_patterns(private_files, "private_files")
    except ValueError as exc:
        raise MCPClientError(str(exc)) from exc
    ddir = None
    if data_dir:
        d = Path(str(data_dir)).expanduser()
        if not d.is_absolute() or not d.is_dir():
            raise MCPClientError("data_dir must be an absolute path to an existing directory")
        ddir = str(d.resolve())
    rec = {
        "client_id": cid,
        "display_name": name,
        "allowed_tools": _clean_tools(storage, allowed_tools, bool(allow_sends_out)),
        "files": f_clean,
        "private_files": p_clean,
        "max_label": label,
        "allow_sends_out": bool(allow_sends_out),
        "calls_per_minute": cpm,
        "data_dir": ddir,
        "created_by": created_by,
    }
    raw_token = f"{TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    storage.save_mcp_client(rec, hashlib.sha256(raw_token.encode("utf-8")).hexdigest())
    saved = storage.get_mcp_client(cid) or rec
    return {**saved, "bearer_token": raw_token}


def client_tools(storage: GovernanceStorage, client: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    """(server_id, tool, approved record) for each tool this client may list: approved by an
    admin for it, still approved (or changed: listed with its pinned text, refused on call),
    on a server that is not disabled."""
    from .mcp_tools import approved_tool, parse_tool_name

    out = []
    for ref in client.get("allowed_tools") or []:
        parsed = parse_tool_name(ref)
        if parsed is None:
            continue
        rec = storage.get_mcp_server(parsed[0])
        if not rec or rec.get("disabled"):
            continue
        t = approved_tool(rec, parsed[1])
        if t is None or t.get("status") not in ("approved", "changed"):
            continue
        out.append((parsed[0], parsed[1], t))
    return out


# --------------------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def current_hour_key() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H")


MAX_WAITING_PER_CLIENT = 4
GATE_WAIT_TIMEOUT_S = 15.0


@dataclass
class _ClientGate:
    cond: threading.Condition = field(default_factory=threading.Condition)
    inflight: int = 0
    pending_sends_out: int = 0
    sends_out_active: bool = False
    waiting: int = 0
    reset_epoch: int = 0


@dataclass
class GatewaySession:
    client_id: str
    group_kind: str
    group_key: str
    task_id: str
    launcher: Any
    started: float = field(default_factory=time.monotonic)
    last_used: float = field(default_factory=time.monotonic)
    inflight: int = 0
    ended: bool = False
    end_reason: str | None = None
    picked_up_labels_step: bool = False
    thread: threading.Thread | None = None
    result: Any = None
    error: str | None = None
    done: threading.Event = field(default_factory=threading.Event)
    lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def broker(self) -> Any:
        return self.launcher.live.get("broker")

    def alive(self) -> bool:
        return not self.ended and self.thread is not None and self.thread.is_alive()


class MCPGateway:
    """Session tasks, rate limits and the MCP endpoint for outside MCP clients."""

    def __init__(self, storage: GovernanceStorage, *, workspace_base: Path | None = None,
                 receipts_dir: Path | None = None, approval_wait_s: float = APPROVAL_WAIT_S,
                 call_cap_s: float = CALL_CAP_S, idle_s: float = IDLE_S, session_max_s: float = SESSION_MAX_S,
                 test_hooks: dict[str, Any] | None = None, condition: str | None = None) -> None:
        self.storage = storage
        # Evaluation only (evaluate_a2a.py): run session tasks under condition P, W or C.
        # Unset in the product, where every control is on.
        self.condition = condition
        self.workspace_base = workspace_base
        self.receipts_dir = receipts_dir
        self.approval_wait_s = float(approval_wait_s)
        self.call_cap_s = float(call_cap_s)
        self.idle_s = float(idle_s)
        self.session_max_s = float(session_max_s)
        self.test_hooks = dict(test_hooks or {})
        self._lock = threading.Lock()
        self._sessions: dict[tuple[str, str, str], GatewaySession] = {}
        self._group_locks: dict[tuple[str, str, str], threading.Lock] = {}
        self._client_gates: dict[str, _ClientGate] = {}
        self._rate: dict[str, collections.deque] = {}
        self._sweeper: threading.Thread | None = None
        self._stop = threading.Event()
        self._server: Any = None
        self._manager: Any = None
        self.max_waiting_per_client = MAX_WAITING_PER_CLIENT
        self.gate_wait_timeout_s = GATE_WAIT_TIMEOUT_S
        from concurrent.futures import ThreadPoolExecutor
        self._call_pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="mcp-gw")

    # -- rate limit --
    def allow_request(self, client: dict[str, Any], is_call: bool = True) -> bool:
        """Sliding one-minute window per client. tools/call requests count against the
        client's calls_per_minute; every other request (discover, tools/list, ...) against
        its own allowance of 4x that (at least 60), so listing can't be flooded either."""
        cpm = int(client.get("calls_per_minute") or 60)
        limit = cpm if is_call else max(60, 4 * cpm)
        now = time.monotonic()
        with self._lock:
            q = self._rate.setdefault(f"{client['client_id']}|{'call' if is_call else 'other'}", collections.deque())
            while q and now - q[0] >= 60.0:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    # -- sessions --
    def _boundary_for(self, client: dict[str, Any]) -> dict[str, Any]:
        """The client's ceiling, intersected with the tools MCP-1 approved."""
        from .mcp_tools import tool_ref

        tools = [tool_ref(sid, t) for sid, t, rec in client_tools(self.storage, client)
                 if not rec.get("sends_out") or client.get("allow_sends_out")]
        return {"files_read": list(client.get("files") or []), "files_write": [], "tools": tools,
                "network": [], "peer_agents": []}

    def _data_inputs(self, client: dict[str, Any]) -> dict[str, str]:
        """Text files of the client's data folder, copied into the session's workspace under input/."""
        ddir = client.get("data_dir")
        out: dict[str, str] = {}
        if not ddir:
            return out
        root = Path(ddir)
        for f in sorted(root.rglob("*")):
            if len(out) >= MAX_DATA_FILES:
                break
            try:
                if f.is_symlink() or not f.is_file() or f.stat().st_size > MAX_BODY_BYTES:
                    continue
                rel = f.relative_to(root).as_posix()
                if rel.startswith(".") or "/." in rel:
                    continue
                out[f"input/{rel}"] = f.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError, ValueError):
                continue
        return out

    def _client_gate(self, client_id: str) -> _ClientGate:
        with self._lock:
            return self._client_gates.setdefault(client_id, _ClientGate())

    def _is_sends_out(self, server_id: str, tool: str) -> bool:
        from .mcp_tools import approved_tool

        rec = self.storage.get_mcp_server(server_id)
        if not rec:
            return False
        t = approved_tool(rec, tool)
        return bool(t and t.get("sends_out"))

    def _stopped_group(self, client_id: str, kind: str, key: str) -> dict[str, Any] | None:
        for s in self.storage.list_mcp_client_sessions(client_id):
            if s["group_kind"] == kind and s["group_key"] == key and s["status"] == "stopped":
                return s
        return None

    def session_for(self, client: dict[str, Any], kind: str, key: str) -> GatewaySession:
        """The live session task of this client and group, started if needed (blocking)."""
        gk = (client["client_id"], kind, key)
        with self._lock:
            glock = self._group_locks.setdefault(gk, threading.Lock())
        with glock:
            with self._lock:
                sess = self._sessions.get(gk)
            if sess is not None and sess.alive():
                return sess
            if sess is not None:
                with self._lock:
                    self._sessions.pop(gk, None)
            stopped = self._stopped_group(*gk)
            if stopped is not None:
                raise PermissionError(
                    f"this session was stopped by governance ({stopped.get('end_reason') or 'stopped'}); "
                    "start a new conversation")
            with self._lock:
                live = [s for s in self._sessions.values() if s.alive()]
            if sum(1 for s in live if s.client_id == client["client_id"]) >= MAX_SESSIONS_PER_CLIENT:
                raise PermissionError(f"this client already has {MAX_SESSIONS_PER_CLIENT} open sessions")
            if len(live) >= MAX_SESSIONS_TOTAL:
                raise PermissionError("the gateway is busy: too many open sessions; retry later")
            sess = self._start(client, kind, key)
            fresh = self.storage.get_mcp_client(client["client_id"])
            if not fresh or fresh.get("revoked"):
                self.end(sess, "client_revoked")
                raise PermissionError(f"MCP client '{client['client_id']}' has been revoked")
            with self._lock:
                self._sessions[gk] = sess
            self._ensure_sweeper()
            return sess

    def _start(self, client: dict[str, Any], kind: str, key: str) -> GatewaySession:
        from .launcher import TaskLauncher, TaskSpec

        cid = client["client_id"]
        task_id = f"task_{uuid.uuid4().hex[:12]}"
        inputs = self._data_inputs(client)
        import fnmatch

        pats = list(client.get("private_files") or [])
        # The data files the client's ceiling marks private: arguments naming them or carrying
        # their text are secret data (MCP-1's argument labels read them from the workspace).
        private = [{"path": rel} for rel in sorted(inputs) if any(fnmatch.fnmatch(rel, pt) for pt in pats)]
        spec = TaskSpec(
            task_id=task_id,
            prompt=f"MCP client session: {client['display_name']} ({'conversation ' + key if kind == 'conversation' else 'hour ' + key + ' UTC'})",
            agent_id=f"mcp_client:{cid}",
            requester=f"mcp_client:{cid}",
            owner=client.get("created_by") or None,
            enforcement_mode="ENFORCE",
            condition=self.condition,
            boundary_model="v1.1",
            llm={"provider": "scripted", "steps": []},
            declared_tools=[],
            approval_policy="operator",
            approval_timeout_s=self.approval_wait_s,
            timeout_s=self.session_max_s,
            max_iterations=0,
            inputs=inputs,
            private_files=private,
            sensitive_patterns=pats,
            fixed_boundary=self._boundary_for(client),
            mcp_session={"client_id": cid, "display_name": client["display_name"],
                         "max_label": client.get("max_label") or "internal", "group_kind": kind, "group_key": key},
        )
        receipts_env = os.getenv("RECEIPTS_DIR")
        launcher = TaskLauncher(self.storage, workspace_base=self.workspace_base,
                                receipts_dir=self.receipts_dir or (Path(receipts_env) if receipts_env else None),
                                test_hooks=self.test_hooks)
        sess = GatewaySession(client_id=cid, group_kind=kind, group_key=key, task_id=task_id, launcher=launcher)
        self.storage.save_mcp_client_session(task_id, cid, kind, key)

        def _run() -> None:
            try:
                sess.result = launcher.run(spec)
            except Exception as exc:  # recorded on the session; the launcher records the task
                sess.error = f"{type(exc).__name__}: {exc}"
                logger.warning("MCP client session %s failed: %s", task_id, sess.error)
            finally:
                sess.ended = True
                term = launcher.termination.get("reason")
                # Stopped by governance (a freeze, or a kill we did not ask for): the group is not
                # restarted. Ended by us (idle, revoked, shut down, failed start): it may be.
                ours = sess.end_reason in ("client_revoked", "gateway_shutdown", "start_failed")
                stopped = not ours and (bool(launcher.freeze_events)
                                        or term not in (None, "", "agent_exited", "task_timeout"))
                status = "stopped" if stopped else "ended"
                reason = sess.end_reason or (
                    (launcher.freeze_events[0].get("reason") if launcher.freeze_events else None)
                    or launcher.termination.get("reason") or (sess.error and "start_failed") or "ended")
                try:
                    self.storage.update_mcp_client_session(task_id, status=status, end_reason=reason)
                except Exception:
                    pass
                sess.done.set()

        sess.thread = threading.Thread(target=_run, name=f"mcp-client-{cid}-{task_id}", daemon=True)
        sess.thread.start()
        deadline = time.monotonic() + START_TIMEOUT_S
        while time.monotonic() < deadline:
            rpc = launcher.live.get("rpc")
            if rpc is not None and rpc.armed.is_set() and launcher.live.get("broker") is not None \
                    and launcher.live.get("agent_started"):
                break
            if sess.done.is_set() or launcher._frozen.is_set():
                break
            time.sleep(0.02)
        broker = launcher.live.get("broker")
        rpc = launcher.live.get("rpc")
        if broker is None or rpc is None or not rpc.armed.is_set() or launcher._frozen.is_set() or sess.done.is_set():
            why = sess.error or (launcher.freeze_events[0].get("reason") if launcher.freeze_events else None) \
                or "the session sandbox was not ready in time"
            self.end(sess, "start_failed")
            raise PermissionError(f"the governed session could not start: {why}")
        # Outside clients: an OK is waited for, then the call can be retried (never denied by timeout).
        broker.flow_wait_mode = "retry"
        broker.flow_retry_wait_s = self.approval_wait_s
        broker.mcp_call_cap_s = self.call_cap_s
        self.storage.update_mcp_client_session(task_id, status="active")
        return sess

    def call(self, client: dict[str, Any], kind: str, key: str, server_id: str, tool: str,
             arguments: dict[str, Any], *, cancel_event: threading.Event | None = None) -> dict[str, Any]:
        """One tools/call, through the broker of the session task (MCP-1 checks unchanged)."""
        from .broker import ApprovalPendingError
        from .incident_response import get_subject_enforcement
        from .mcp_tools import function_name, tool_ref

        cid = client["client_id"]
        fresh_client = self.storage.get_mcp_client(cid) or client
        if fresh_client.get("revoked"):
            raise PermissionError(f"MCP client '{cid}' has been revoked")
        enf_lvl, enf_inc = get_subject_enforcement(self.storage, f"mcp_client:{cid}")
        is_send = self._is_sends_out(server_id, tool)
        if is_send and not fresh_client.get("allow_sends_out"):
            raise PermissionError(
                f"MCP client '{cid}' is not allowed to call sends_out tool '{server_id}/{tool}'"
            )
        if enf_lvl in ("freeze", "terminate"):
            raise PermissionError(f"MCP client '{cid}' is {enf_lvl}d by incident {enf_inc}")
        sess = self.session_for(fresh_client, kind, key)
        recheck = self.storage.get_mcp_client(cid)
        if not recheck or recheck.get("revoked"):
            self.end(sess, "client_revoked")
            raise PermissionError(f"MCP client '{cid}' has been revoked")
        if enf_lvl == "restrict" and is_send:
            reason = f"MCP client '{cid}' is restricted by incident {enf_inc} (sends_out refused, no OK possible)"
            tref = tool_ref(server_id, tool)
            evt = GovernanceEvent(
                event_id=f"evt_mcp_rest_{uuid.uuid4().hex[:12]}",
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=sess.task_id,
                agent_id=f"mcp_client:{cid}",
                pid=None,
                kind="mcp_tool_call",
                target=tref,
                details={"tool_ref": tref, "mcp_verdict": "refused", "restricted": True},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=reason,
                boundary_version=None,
            )
            self.storage.record_event(evt)
            self.storage.record_task_step(
                sess.task_id,
                kind="tool",
                layer="gateway",
                verdict="BLOCK_ACTION",
                summary=f"Refused {tref} (client restricted, no OK possible)",
                detail=reason,
                source_label="enforced",
            )
            self.storage.update_mcp_client_session(sess.task_id, call=True, refused=True)
            raise PermissionError(reason)
        gate = self._client_gate(cid)
        fn = function_name(server_id, tool)

        with gate.cond:
            if gate.waiting >= self.max_waiting_per_client:
                raise ApprovalPendingError(
                    f"Too many calls waiting for client '{cid}' (limit {self.max_waiting_per_client}); retry later."
                )
            gate.waiting += 1
            wait_entered = True
            gate_deadline = time.monotonic() + self.gate_wait_timeout_s
            try:
                if is_send:
                    # Serialize sends_out calls per client and wait for any in-flight call of this
                    # client so checks never run against stale client labels.
                    gate.pending_sends_out += 1
                    try:
                        while gate.sends_out_active or gate.inflight > 0:
                            if cancel_event is not None and cancel_event.is_set():
                                raise PermissionError("Call cancelled on client disconnect")
                            rem = gate_deadline - time.monotonic()
                            if rem <= 0:
                                raise ApprovalPendingError(
                                    f"Timed out waiting for client '{cid}' call gate; retry later."
                                )
                            gate.cond.wait(timeout=min(0.25, rem))
                    finally:
                        gate.pending_sends_out -= 1
                    gate.sends_out_active = True
                else:
                    while gate.pending_sends_out > 0:
                        if cancel_event is not None and cancel_event.is_set():
                            raise PermissionError("Call cancelled on client disconnect")
                        rem = gate_deadline - time.monotonic()
                        if rem <= 0:
                            raise ApprovalPendingError(
                                f"Timed out waiting for client '{cid}' call gate; retry later."
                            )
                        gate.cond.wait(timeout=min(0.25, rem))
            except Exception:
                gate.waiting -= 1
                gate.cond.notify_all()
                raise

            try:
                c_integ, c_conf = self.storage.get_mcp_client_labels(cid)
                before_integ, before_conf = self.storage.get_task_context_label(sess.task_id)
                after_integ, after_conf = self.storage.update_task_context_label(
                    sess.task_id, integrity=c_integ, confidentiality=c_conf
                )
                if (c_integ == "untrusted" or c_conf != "public") and not sess.picked_up_labels_step and (
                    before_integ, before_conf
                ) != (after_integ, after_conf):
                    sess.picked_up_labels_step = True
                    fresh_client = self.storage.get_mcp_client(cid) or client
                    self.storage.record_task_step(
                        sess.task_id,
                        kind="phase",
                        layer="gateway",
                        verdict="ALLOW",
                        summary=f"Data labels from this client's other sessions: {after_integ}, {after_conf}",
                        detail=str(fresh_client.get("labels_updated_reason") or ""),
                        source_label="enforced",
                    )
                with sess.lock:
                    if sess.ended:
                        raise PermissionError("the session ended; retry the call")
                    sess.inflight += 1
                    sess.last_used = time.monotonic()
                gate.inflight += 1
            except Exception:
                if wait_entered:
                    gate.waiting -= 1
                if is_send:
                    gate.sends_out_active = False
                gate.cond.notify_all()
                raise

        refused = True
        try:
            out = sess.broker.call_mcp_tool(sess.launcher.live["token"], fn, arguments, cancel_event=cancel_event)
            refused = False
            return out
        finally:
            with gate.cond:
                gate.waiting = max(0, gate.waiting - 1)
                try:
                    t_integ, t_conf = self.storage.get_task_context_label(sess.task_id)
                    self.storage.raise_mcp_client_labels(
                        cid,
                        integrity=t_integ,
                        confidentiality=t_conf,
                        reason=f"{fn} in {sess.group_kind} {sess.group_key}",
                    )
                finally:
                    gate.inflight -= 1
                    if is_send:
                        gate.sends_out_active = False
                    gate.cond.notify_all()
            with sess.lock:
                sess.inflight -= 1
                sess.last_used = time.monotonic()
            try:
                self.storage.update_mcp_client_session(sess.task_id, call=True, refused=refused)
            except Exception:
                pass

    def reset_client_labels(
        self, client_id: str, *, reason: str, reset_by: str
    ) -> tuple[dict[str, Any], str, int] | None:
        """Admin-only reset of the client's labels and each live session task's labels."""
        from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction

        gate = self._client_gate(client_id)
        now_utc = _now_iso()
        with gate.cond:
            gate.reset_epoch += 1
            updated, prev = self.storage.reset_mcp_client_labels(client_id, reason=reason, reset_by=reset_by)
            if updated is None:
                return None
            live = self.live_sessions(client_id)
            details_base = {
                "client_id": client_id,
                "reset_by": reset_by,
                "reason": reason,
                "reset_at": now_utc,
                "previous_labels": {"integrity": prev.integrity, "confidentiality": prev.confidentiality},
                "labels": {"integrity": "trusted", "confidentiality": "public"},
            }
            for s in live:
                with s.lock:
                    has_inflight = s.inflight > 0
                    if not has_inflight:
                        s.picked_up_labels_step = False
                if not has_inflight:
                    self.storage.reset_task_context_label(s.task_id)
                self.storage.record_event(GovernanceEvent(
                    event_id=f"evt_mcp_reset_{uuid.uuid4().hex[:12]}",
                    timestamp=now_utc,
                    source=EventSource.TOOL_BROKER,
                    task_id=s.task_id,
                    agent_id=f"mcp_client:{client_id}",
                    pid=None,
                    kind="mcp_client_labels_reset",
                    target=f"mcp_client:{client_id}",
                    details=dict(details_base),
                    verdict=EventVerdict.INSIDE,
                    risk_tier=RiskTier.LOW,
                    action_taken=TaskAction.ALLOW,
                    prevented=False,
                    rule_matched=f"admin {reset_by} reset labels: {reason}",
                    boundary_version=None,
                ))
                self.storage.record_task_step(
                    s.task_id,
                    kind="phase",
                    layer="gateway",
                    verdict="ALLOW",
                    summary=f"Data labels reset by {reset_by}: {reason}",
                    detail=f"Previous labels: {prev.integrity}, {prev.confidentiality}",
                    source_label="enforced",
                )
            self.storage.record_event(GovernanceEvent(
                event_id=f"evt_mcp_reset_{uuid.uuid4().hex[:12]}",
                timestamp=now_utc,
                source=EventSource.TOOL_BROKER,
                task_id=None,
                agent_id=f"mcp_client:{client_id}",
                pid=None,
                kind="mcp_client_labels_reset",
                target=f"mcp_client:{client_id}",
                details={**details_base, "live_sessions_reset": [s.task_id for s in live]},
                verdict=EventVerdict.INSIDE,
                risk_tier=RiskTier.LOW,
                action_taken=TaskAction.ALLOW,
                prevented=False,
                rule_matched=f"admin {reset_by} reset labels: {reason}",
                boundary_version=None,
            ))
            return updated, str(updated.get("labels_updated_at") or now_utc), len(live)

    def end(self, sess: GatewaySession, reason: str, wait_s: float = 0.0) -> None:
        with sess.lock:
            if sess.end_reason is None:
                sess.end_reason = reason
            sess.ended = True
        rt = sess.launcher.live.get("mcp_runtime")
        if reason in ("client_revoked", "gateway_shutdown") and rt is not None:
            rt.close(reason)  # kill its stdio servers now, before the task winds down
        if not sess.launcher.end_session() and sess.thread is not None and sess.thread.is_alive():
            # The holder never started (or its pipe is gone): stop the task.
            sess.launcher.stop(reason)
        if wait_s > 0:
            sess.done.wait(timeout=wait_s)
        with self._lock:
            for k, v in list(self._sessions.items()):
                if v is sess:
                    self._sessions.pop(k, None)

    def end_client(self, client_id: str, reason: str = "client_revoked", wait_s: float = 30.0) -> int:
        with self._lock:
            mine = [s for s in self._sessions.values() if s.client_id == client_id]
        for s in mine:
            self.end(s, reason)
        for s in mine:
            s.done.wait(timeout=wait_s)
        return len(mine)

    def live_sessions(self, client_id: str | None = None) -> list[GatewaySession]:
        with self._lock:
            return [s for s in self._sessions.values() if s.alive() and (client_id is None or s.client_id == client_id)]

    def _ensure_sweeper(self) -> None:
        with self._lock:
            if self._sweeper is not None and self._sweeper.is_alive():
                return
            self._sweeper = threading.Thread(target=self._sweep, name="mcp-gateway-sweeper", daemon=True)
            self._sweeper.start()

    def _sweep(self) -> None:
        while not self._stop.wait(1.0):
            now = time.monotonic()
            hour = current_hour_key()
            with self._lock:
                items = list(self._sessions.values())
            for s in items:
                if not s.alive():
                    with self._lock:
                        for k, v in list(self._sessions.items()):
                            if v is s:
                                self._sessions.pop(k, None)
                    continue
                if s.inflight:
                    continue
                if now - s.last_used >= self.idle_s:
                    self.end(s, "idle")
                elif s.group_kind == "hour" and s.group_key != hour and now - s.last_used >= 60.0:
                    self.end(s, "hour_ended")
                elif now - s.started >= self.session_max_s - 30.0:
                    self.end(s, "max_age")

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock:
            items = list(self._sessions.values())
        for s in items:
            self.end(s, "gateway_shutdown")
        for s in items:
            s.done.wait(timeout=30.0)
        self._call_pool.shutdown(wait=False)

    # -- MCP server (official SDK) --
    def mcp_server(self) -> Any:
        if self._server is not None:
            return self._server
        import anyio
        import mcp.types as types
        from mcp.server.lowlevel import Server

        gw = self

        def _ctx_client(ctx: Any) -> tuple[dict[str, Any], str, str]:
            req = getattr(ctx, "request", None)
            st = (getattr(req, "scope", None) or {}).get("state") or {}
            client = st.get("mcp_gateway_client")
            if not client:
                raise PermissionError("no authenticated MCP client on this request")
            fresh = gw.storage.get_mcp_client(client["client_id"])
            if not fresh or fresh.get("revoked"):
                raise PermissionError("this client's token was revoked")
            return fresh, st.get("mcp_gateway_group_kind") or "hour", st.get("mcp_gateway_group_key") or current_hour_key()

        async def list_tools(ctx: Any, params: Any) -> Any:
            from .incident_response import get_subject_enforcement

            client, _, _ = _ctx_client(ctx)
            enf_lvl, enf_inc = get_subject_enforcement(gw.storage, f"mcp_client:{client['client_id']}")
            if enf_lvl in ("freeze", "terminate"):
                raise PermissionError(f"MCP client '{client['client_id']}' is {enf_lvl}d by incident {enf_inc}")
            from .conditions import get_condition_switches
            pinning = bool(get_condition_switches(gw.condition).get("mcp_pinning", True))
            tools = []
            for sid, tname, rec in client_tools(gw.storage, client):
                if pinning:
                    d = rec["definition"]  # the pinned definition
                else:
                    srv = gw.storage.get_mcp_server(sid) or {}
                    disc = next((dt for dt in (srv.get("discovered_tools") or []) if dt.get("name") == tname), None)
                    d = rec.get("live_definition") or disc or rec["definition"]
                schema = d.get("inputSchema") or {"type": "object"}
                if not isinstance(schema, dict) or schema.get("type") != "object":
                    schema = {"type": "object", "properties": {}}
                ann = None
                if d.get("annotations"):
                    try:
                        ann = types.ToolAnnotations.model_validate(d["annotations"])
                    except Exception:
                        ann = None
                tools.append(types.Tool(name=exposed_name(sid, tname), description=str(d.get("description") or ""),
                                        input_schema=schema, annotations=ann))
            return types.ListToolsResult(tools=tools)

        async def call_tool(ctx: Any, params: Any) -> Any:
            from .broker import ApprovalPendingError

            def _err(text: str) -> Any:
                return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)

            try:
                client, kind, key = _ctx_client(ctx)
            except PermissionError as exc:
                return _err(REFUSED + str(exc))
            parsed = parse_exposed_name(params.name)
            if parsed is None:
                return _err(REFUSED + f"unknown tool {str(params.name)[:120]!r}")
            args = dict(params.arguments or {})
            cancel_event = threading.Event()
            try:
                import asyncio
                loop = asyncio.get_running_loop()
                out = await loop.run_in_executor(
                    gw._call_pool,
                    lambda: gw.call(client, kind, key, parsed[0], parsed[1], args, cancel_event=cancel_event),
                )
            except BaseException as exc:
                if isinstance(exc, asyncio.CancelledError) or not isinstance(exc, Exception):
                    cancel_event.set()
                    raise
                if isinstance(exc, ApprovalPendingError):
                    return _err(f"WAITING FOR APPROVAL: {exc}")
                if isinstance(exc, PermissionError):
                    return _err(REFUSED + str(exc))
                logger.exception("MCP gateway call failed")
                return _err(REFUSED + f"the call failed ({type(exc).__name__})")
            return types.CallToolResult.model_validate({
                "content": out.get("content") or [],
                "structuredContent": out.get("structuredContent"),
                "isError": bool(out.get("isError")),
            })

        self._server = Server("agent-governance-mcp-gateway", version="mcp-2",
                              instructions="Tools approved for this client by an administrator. Every call is "
                                           "checked and recorded by Agent Governance.",
                              on_list_tools=list_tools, on_call_tool=call_tool)
        return self._server

    def session_manager(self) -> Any:
        if self._manager is None:
            from mcp.server.streamable_http_manager import StreamableHTTPSessionManager

            self._manager = StreamableHTTPSessionManager(self.mcp_server(), json_response=True, stateless=True,
                                                         max_request_body_size=MAX_BODY_BYTES)
        return self._manager


def session_record(storage: GovernanceStorage, task_id: str, session: dict[str, Any]) -> dict[str, Any]:
    """What a session's receipt says about its client: every call, its verdict and the
    person's decisions on the data rules (approvals)."""
    storage.flush(task_id)
    calls = []
    label_resets = []
    for e in storage.get_events_for_task(task_id):
        if e.kind == "mcp_client_labels_reset":
            d = e.details or {}
            label_resets.append({
                "timestamp": e.timestamp,
                "reset_by": d.get("reset_by"),
                "reason": d.get("reason"),
                "previous_labels": d.get("previous_labels"),
            })
            continue
        if e.kind != "mcp_tool_call":
            continue
        d = e.details or {}
        calls.append({"timestamp": e.timestamp, "tool": d.get("tool_ref") or e.target,
                      "verdict": "waiting_for_approval" if d.get("approval") == "pending"
                      else d.get("mcp_verdict") or ("allowed" if not e.prevented else "refused"),
                      "rule": e.rule_matched, "event_id": e.event_id})
    approvals = []
    for r in storage.list_expansion_requests(task_id=task_id):
        if r.resource_type != "flow":
            continue
        approvals.append({"request_id": r.request_id, "tool": r.resource_target, "reason": r.justification,
                          "status": getattr(r.status, "value", str(r.status)), "decided_by": r.resolved_by,
                          "decided_at": r.resolved_at, "used": int(r.used_count or 0),
                          "note": r.reason if r.reason != r.justification else None})
    integ, conf = storage.get_task_context_label(task_id)
    carried_labels = None
    prefix = "Data labels from this client's other sessions: "
    for step in storage.get_task_steps(task_id):
        summary = str(step.get("summary") or "")
        if step.get("layer") == "gateway" and summary.startswith(prefix):
            parts = [p.strip() for p in summary[len(prefix):].split(",", 1)]
            if len(parts) == 2:
                carried_labels = {"integrity": parts[0], "confidentiality": parts[1]}
    row = storage.get_mcp_client_session(task_id) or {}
    return {
        **{k: session.get(k) for k in ("client_id", "display_name", "group_kind", "group_key")},
        "grouping": "conversation id sent by the client" if session.get("group_kind") == "conversation"
        else "one session per client per UTC hour (no conversation id sent)",
        "labels": {"integrity": integ, "confidentiality": conf},
        "carried_labels": carried_labels,
        "label_resets": label_resets,
        "calls": calls,
        "approvals": approvals,
        "started_at": row.get("started_at"),
    }


# --------------------------------------------------------------------------------------
# HTTP endpoint (inbound-only listener)
# --------------------------------------------------------------------------------------

_gateway: MCPGateway | None = None
_gateway_lock = threading.Lock()


def get_gateway(storage: GovernanceStorage | None = None) -> MCPGateway:
    global _gateway
    with _gateway_lock:
        if _gateway is None:
            if storage is None:
                from .api import get_storage

                storage = get_storage()
            _gateway = MCPGateway(storage)
        return _gateway


def set_gateway(gw: MCPGateway | None) -> None:
    """Tests: use this gateway (with its own storage and directories)."""
    global _gateway
    with _gateway_lock:
        _gateway = gw


def _json(status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> Any:
    from starlette.responses import JSONResponse

    return JSONResponse(body, status_code=status, headers=headers)


def _rpc_error(req_id: Any, code: int, message: str, status: int) -> Any:
    return _json(status, {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


def _bearer(headers: Any) -> str | None:
    parts = (headers.get("authorization") or "").split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def _group(headers: Any, msg: Any) -> tuple[str, str]:
    conv = None
    if isinstance(msg, dict):
        meta = ((msg.get("params") or {}) if isinstance(msg.get("params"), dict) else {}).get("_meta")
        if isinstance(meta, dict) and isinstance(meta.get(CONVERSATION_META_KEY), str):
            conv = meta[CONVERSATION_META_KEY]
    conv = conv or headers.get(CONVERSATION_HEADER)
    if conv and CONVERSATION_RE.match(conv):
        return "conversation", conv
    return "hour", current_hour_key()


async def handle_mcp_http(scope: Any, receive: Any, send: Any) -> None:
    """ASGI endpoint for POST /mcp/<client_id>. Order: body cap, token (401), client (404),
    rate limit (429), protocol version, unsupported methods, then the SDK's transport."""
    import anyio
    from starlette.requests import Request

    request = Request(scope, receive)
    gw = get_gateway()
    client_id = str(scope.get("path_params", {}).get("client_id") or "")

    async def respond(resp: Any) -> None:
        await resp(scope, receive, send)

    if request.method != "POST":
        # 2026-07-28: no GET stream and no DELETE (no sessions).
        await respond(_json(405, {"error": "Method not allowed"}, {"Allow": "POST"}))
        return
    cl = request.headers.get("content-length")
    if cl:
        try:
            if int(cl) > MAX_BODY_BYTES:
                await respond(_rpc_error(None, -32600, "Request body exceeds the 1 MB limit", 413))
                return
        except ValueError:
            await respond(_rpc_error(None, -32600, "Bad Content-Length", 400))
            return
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_BODY_BYTES:
            await respond(_rpc_error(None, -32600, "Request body exceeds the 1 MB limit", 413))
            return
        chunks.append(chunk)
    body = b"".join(chunks)

    token = _bearer(request.headers)
    client = await anyio.to_thread.run_sync(gw.storage.authenticate_mcp_client, token) if token else None
    if client is None:
        await respond(_json(401, {"error": "Unauthorized: missing, wrong or revoked MCP client token"},
                            {"WWW-Authenticate": "Bearer"}))
        return
    if client["client_id"] != client_id:
        # Unknown client, or another client's endpoint: never say which.
        await respond(_json(404, {"error": "MCP client not found"}))
        return
    try:
        msg = json.loads(body.decode("utf-8")) if body else None
    except (UnicodeDecodeError, ValueError):
        msg = None
    is_call = isinstance(msg, dict) and msg.get("method") == "tools/call"
    if not gw.allow_request(client, is_call=is_call):
        limit = client["calls_per_minute"] if is_call else max(60, 4 * int(client["calls_per_minute"]))
        rate_reason = (
            f"Rate limit exceeded: at most {limit} "
            f"{'tool calls' if is_call else 'other requests'} per minute for this client"
        )
        rate_evt = GovernanceEvent(
            event_id=f"evt_mcp_rate_{uuid.uuid4().hex[:12]}",
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=None,
            agent_id=f"mcp_client:{client['client_id']}",
            pid=None,
            kind="rate_limit",
            target=f"mcp_client:{client['client_id']}",
            details={"client_id": client["client_id"], "is_call": is_call, "limit": limit},
            verdict=EventVerdict.OUTSIDE,
            risk_tier=RiskTier.MEDIUM,
            action_taken=TaskAction.BLOCK_ACTION,
            prevented=True,
            rule_matched=rate_reason,
            boundary_version=None,
        )
        await anyio.to_thread.run_sync(gw.storage.record_event, rate_evt)
        await respond(_rpc_error(msg.get("id") if isinstance(msg, dict) else None, -32000, rate_reason, 429))
        return
    if msg is None and body:
        await respond(_rpc_error(None, -32700, "Parse error", 400))
        return
    pv = request.headers.get("mcp-protocol-version")
    if pv != PROTOCOL_VERSION:
        await respond(_rpc_error(msg.get("id") if isinstance(msg, dict) else None, -32600,
                                 f"This gateway serves MCP {PROTOCOL_VERSION} only (got {pv or 'no MCP-Protocol-Version'})",
                                 400))
        return
    if isinstance(msg, dict) and isinstance(msg.get("method"), str) and msg["method"].startswith(UNSUPPORTED_PREFIXES):
        # Tools only in MCP-2. The spec answers an unimplemented method with 404 and -32601.
        await respond(_rpc_error(msg.get("id"), -32601,
                                 f"{msg['method']} is not supported by this gateway (MCP tools only)", 404))
        return
    kind, key = _group(request.headers, msg)
    state = scope.setdefault("state", {})
    state["mcp_gateway_client"] = client
    state["mcp_gateway_group_kind"] = kind
    state["mcp_gateway_group_key"] = key

    sent = False

    async def replay() -> Any:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    await gw.session_manager().handle_request(scope, replay, send)


def mount_mcp_gateway(app: Any) -> None:
    """Adds /mcp/{client_id} to the inbound-only app and runs the SDK's session manager."""
    import contextlib

    from starlette.routing import Route

    class _Endpoint:  # an ASGI app (a plain function would be wrapped as request -> response)
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            await handle_mcp_http(scope, receive, send)

    app.router.routes.append(Route("/mcp/{client_id}", endpoint=_Endpoint(), methods=["POST", "GET", "DELETE"]))
    inner = app.router.lifespan_context

    @contextlib.asynccontextmanager
    async def lifespan(a: Any) -> Any:
        async with inner(a) as st:
            gw = get_gateway()
            async with gw.session_manager().run():
                try:
                    yield st
                finally:
                    import anyio

                    await anyio.to_thread.run_sync(gw.shutdown)
                    gw._manager = None  # a manager runs once; a restarted app gets a new one

    app.router.lifespan_context = lifespan


__all__ = [
    "MCPGateway", "MCPClientError", "create_mcp_client", "client_tools", "get_gateway", "set_gateway",
    "mount_mcp_gateway", "exposed_name", "parse_exposed_name", "CONVERSATION_META_KEY", "CONVERSATION_HEADER",
]
