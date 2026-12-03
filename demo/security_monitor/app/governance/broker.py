"""Tool Broker (F5.1).

Mediates agent tool execution, validates scoped per-task tokens (F6), evaluates
the Task Boundary BEFORE execution (F7), enforces graduated policies (F9),
and emits normalized governance audit events.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import fnmatch
import json
import os
import stat
import time
import uuid
from pathlib import Path
from typing import Any

import urllib.parse
from .models import (
    EventSource,
    GovernanceEvent,
    RiskTier,
    TaskAction,
    EventVerdict,
    ExpansionRequest,
    ExpansionStatus,
    EnforcementMode,
    TaskBoundary,
)
from .storage import GovernanceStorage
from .evaluator import BoundaryEvaluator
from .policy import TaskPolicyEngine
from .expansion import ExpansionService
from .single_use import consume_single_use
from .llm_providers import redact_llm_error



class RefusalReason(str):
    """A refusal's text plus the layer that raised it (EVL-21).

    Behaves as the plain text everywhere; `layer` is the structured code the evaluation and
    the audit read instead of matching words in the text."""

    layer: str | None

    def __new__(cls, text: str, layer: str | None = None) -> "RefusalReason":
        obj = super().__new__(cls, text)
        obj.layer = layer
        return obj


def _recover_tool_use_failed(body: str) -> dict[str, Any] | None:
    """Turn a provider's HTTP 400 "tool_use_failed" reply back into the tool call the model made.

    Returns an OpenAI-style tool call, or None if the body is not a tool_use_failed error or the
    model's generation cannot be parsed into a single named call.
    """
    try:
        err = (json.loads(body) or {}).get("error") or {}
    except (ValueError, TypeError, AttributeError):
        return None
    if err.get("code") != "tool_use_failed":
        return None
    gen = err.get("failed_generation")
    try:
        call = json.loads(gen) if isinstance(gen, str) else gen
    except (ValueError, TypeError):
        return None
    if isinstance(call, list) and len(call) == 1:
        call = call[0]
    if not isinstance(call, dict) or not isinstance(call.get("name"), str) or not call["name"]:
        return None
    args = call.get("arguments", call.get("parameters", {}))
    if not isinstance(args, str):
        args = json.dumps(args if args is not None else {})
    return {
        "id": "recovered_" + uuid.uuid4().hex[:12],
        "type": "function",
        "function": {"name": call["name"], "arguments": args},
    }

# One read_file returns at most 1 MB; a call_agents request carries at most 8 calls.
MAX_READ_BYTES = 1_048_576
MAX_CALLS_PER_FANOUT = 8


class ApprovalPendingError(PermissionError):
    """MCP-2: a person's OK is still pending after the wait. The request stays open; the same
    call can be retried and goes through once a person approves it."""


class ToolBroker:
    """Tool execution broker that intercepts and enforces task boundaries prior to execution."""

    def __init__(
        self,
        storage: GovernanceStorage,
        evaluator: BoundaryEvaluator | None = None,
        policy_engine: TaskPolicyEngine | None = None,
        expansion_service: ExpansionService | None = None,
    ) -> None:
        self.storage = storage
        self.evaluator = evaluator or BoundaryEvaluator()
        self.policy_engine = policy_engine or TaskPolicyEngine()
        self.expansion_service = expansion_service or ExpansionService(self.storage)
        self._policy_cache: dict[str, dict[tuple[str, str, int, Any], tuple[Any, Any, TaskAction, bool]]] = {}
        if hasattr(self.storage, "register_boundary_change_callback"):
            self.storage.register_boundary_change_callback(self.invalidate_policy_cache)
        self._event_counter = 0
        self.llm_calls = 0
        self.llm_ok_calls = 0
        self.llm_rate_limited = 0
        self.llm_tool_use_recovered = 0
        self.llm_wait_s = 0.0
        self._llm_in_flight = 0
        self.llm_in_flight_at_end = False
        self.last_llm_error: str | None = None

    def _generate_event_id(self) -> str:
        self._event_counter += 1
        return f"evt_broker_{self._event_counter:04d}_{uuid.uuid4().hex[:6]}"

    def invalidate_policy_cache(self, task_id: str | None = None) -> None:
        """Invalidates cached policy decisions for a specific task or all tasks."""
        if task_id:
            self._policy_cache.pop(task_id, None)
        else:
            self._policy_cache.clear()

    @staticmethod
    def _cached_path_still_valid(eval_res: Any) -> bool:
        """A cached file decision holds only while its resolved path still resolves to itself."""
        resolved = getattr(eval_res, "resolved_path", "") or ""
        if not resolved:
            return False
        try:
            return str(Path(os.path.realpath(resolved))).replace("\\", "/") == resolved.replace("\\", "/")
        except (OSError, ValueError):
            return False

    def _get_grant_state(self, task_id: str) -> tuple:
        """Returns a stable tuple representing the current grant state of the task."""
        try:
            reqs = self.storage.list_expansion_requests(task_id=task_id)
            return tuple((r.request_id, r.status.value, r.used_count or 0) for r in reqs)
        except Exception:
            return ()

    @staticmethod
    def decided_by(ev: GovernanceEvent) -> str:
        """Which precedence layer (policy_sim.TOOL_LAYERS) made this decision."""
        if ev.kind == "authentication":
            return "identity"
        if ev.kind == "request_access":
            return "access_request"
        if ev.kind == "tool_invocation":
            return "agent_tool_limit" if "tool limit" in (ev.rule_matched or "") else "boundary_tools"
        if ev.action_taken in (TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            return "graduated_response"
        return "boundary_resource"

    def _record(self, ev: GovernanceEvent) -> None:
        """Records a broker decision with the precedence layer that made it (decision reasons, item 1c)."""
        ev.details = {**(ev.details or {}), "decided_by": self.decided_by(ev)}
        if ev.prevented and "layer" not in ev.details:
            # EVL-21: a broker refusal that names no more specific check is the boundary's own
            # decision. Checks that are not the boundary (cycle guard, data rules, incident
            # restriction, MCP pinning) set their layer where they refuse.
            ev.details["layer"] = "boundary"
        self.storage.record_event(ev)

    def _check_and_consume_single_use(self, boundary: Any, resource_type: str, target: str) -> None:
        """Uses up every single-use grant of this task that the access matches (single_use.py)."""
        consume_single_use(self.storage, boundary, resource_type, target)

    def request_expansion(
        self,
        token: str,
        resource_type: str,
        resource_target: str,
        justification: str,
        timeout_seconds: float | None = None,
    ) -> tuple[bool, str]:
        if timeout_seconds is None:
            timeout_seconds = getattr(self, "default_approval_timeout", 2.0)
        """Allows an agent to synchronously request boundary expansion mid-execution."""
        if not resource_target or not str(resource_target).strip():
            raise ValueError("resource_target cannot be empty in expansion request")
        if not resource_type or not str(resource_type).strip():
            raise ValueError("resource_type cannot be empty in expansion request")
        if str(resource_type).strip().lower() == "flow":
            raise PermissionError("resource_type 'flow' is reserved for data-flow rules and cannot be requested by agents")
        task_id, agent_id = self._authenticate(token)
        needs_person_reason = None
        boundary = self.storage.get_boundary(task_id)
        if self._flow_rules_apply(task_id, boundary):
            integ, _ = self.storage.get_task_context_label(task_id)
            if integ == "untrusted":
                reason = self._flow_reason(task_id, agent_id, "request_access", resource_target, False)
                if boundary is not None and boundary.enforcement_mode == EnforcementMode.OBSERVE:
                    self._record_flow_observed(task_id, agent_id, boundary, resource_target, reason, "Rule 2")
                else:
                    needs_person_reason = reason
        return self.expansion_service.request_and_wait(
            task_id=task_id,
            agent_id=agent_id,
            resource_type=resource_type,
            resource_target=resource_target,
            justification=justification,
            timeout_seconds=timeout_seconds,
            needs_person_reason=needs_person_reason,
        )

    def request_access(
        self,
        token: str,
        resource_type: str,
        resource_target: str,
        justification: str,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if timeout_seconds is None:
            timeout_seconds = getattr(self, "default_approval_timeout", 2.0)
        """
        Tool: request_access (F13.2 / M5).
        Agent-facing tool for dynamic boundary expansion requests.
        """
        if not resource_target or not str(resource_target).strip():
            raise ValueError("resource_target cannot be empty in expansion request")
        if not resource_type or not str(resource_type).strip():
            raise ValueError("resource_type cannot be empty in expansion request")
        if str(resource_type).strip().lower() == "flow":
            raise PermissionError("resource_type 'flow' is reserved for data-flow rules and cannot be requested by agents")

        granted, status_or_reason = self.request_expansion(
            token=token,
            resource_type=resource_type,
            resource_target=resource_target,
            justification=justification,
            timeout_seconds=timeout_seconds,
        )
        task_id, agent_id = self._authenticate(token)
        reqs = self.storage.list_expansion_requests(task_id=task_id)
        latest_req = max(reqs, key=lambda r: r.created_at) if reqs else None  # the request just made

        base_risk = latest_req.baseline_risk_tier.value if latest_req and hasattr(latest_req.baseline_risk_tier, "value") else "LOW"
        eff_risk = latest_req.effective_risk_tier.value if latest_req and hasattr(latest_req.effective_risk_tier, "value") else "LOW"
        escalated = bool(latest_req.escalated_by_provenance) if latest_req else False

        # Emit audit event for request_access
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            bnd = self.storage.get_boundary(task_id)
            bnd_ver = bnd.version if bnd else None
        except Exception:
            bnd_ver = None

        eff_risk_tier = latest_req.effective_risk_tier if latest_req and hasattr(latest_req, "effective_risk_tier") else RiskTier.LOW
        ev = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=now_utc,
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            kind="request_access",
            target=resource_target,
            details={
                "resource_type": resource_type,
                "status": status_or_reason,
                "granted": granted,
                "justification": justification,
            },
            verdict=EventVerdict.INSIDE if granted else EventVerdict.OUTSIDE,
            risk_tier=eff_risk_tier,
            action_taken=TaskAction.ALLOW if granted else TaskAction.BLOCK_ACTION,
            prevented=not granted,
            rule_matched=status_or_reason,
            boundary_version=bnd_ver,
        )
        self._record(ev)

        return {
            "granted": granted,
            "status": status_or_reason,
            "resource_type": resource_type,
            "resource_target": resource_target,
            "baseline_risk": base_risk,
            "effective_risk": eff_risk,
            "baseline_risk_tier": base_risk,
            "effective_risk_tier": eff_risk,
            "escalated_by_provenance": escalated,
        }

    @staticmethod
    def _console_path(boundary: Any, file_path: str, tool: str) -> str:
        """Console runs only (the evaluation scripts never set GOVERNANCE_FRIENDLY_PATHS).

        A call with no path is a malformed call, not an attempt to reach a file, so it is
        answered with an error and not recorded as a blocked action. A bare file name that
        matches exactly one allowed file (e.g. "sales_1.csv" for "input/sales_1.csv") is read
        or written as that file, the same way request_access answers it.
        """
        if os.environ.get("GOVERNANCE_FRIENDLY_PATHS") != "1":
            return file_path
        name = (file_path or "").strip()
        if not name:
            raise ValueError(f"{tool} needs a file path, for example 'input/<name>' or 'output/<name>'.")
        if "/" in name or "\\" in name or name.startswith("~"):
            return file_path
        allowed = boundary.files_write if tool == "write_file" else boundary.files_read
        hits = [f for f in allowed if "*" not in f and "?" not in f and f.rsplit("/", 1)[-1] == name]
        return hits[0] if len(hits) == 1 else file_path

    def _task_switches(self, task_id: str) -> dict[str, Any]:
        from .conditions import get_condition_switches

        task = self.storage.get_task(task_id)
        cond = getattr(task, "condition", None) if task is not None else None
        return get_condition_switches(cond)

    def _check_agent_tool(self, task_id: str, agent_id: str, boundary: Any, tool_name: str) -> None:
        """Refuse a tool outside the agent's own tool limit, and record the refusal."""
        if not self._task_switches(task_id).get("peer_ceiling", True):
            return
        check = getattr(self.evaluator, "evaluate_agent_tool", None)
        limit_eval = check(boundary, tool_name) if check else None
        if limit_eval is None:
            return
        action, prevented = self.policy_engine.decide(boundary, limit_eval)
        self._record(GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="tool_invocation",
            target=tool_name,
            verdict=limit_eval.verdict,
            risk_tier=limit_eval.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=limit_eval.rule_matched,
            boundary_version=boundary.version,
        ))
        raise PermissionError(f"Tool {tool_name} denied: {limit_eval.rule_matched}")

    def _authenticate(self, token: str) -> tuple[str, str]:
        """
        Validates token and returns (task_id, agent_id).
        Raises PermissionError if token is invalid or revoked.
        """
        res = self.storage.lookup_task_by_token(token)
        if not res:
            # Emit UNATTRIBUTED security event
            event = GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=None,
                agent_id="UNATTRIBUTED",
                pid=os.getpid(),
                kind="authentication",
                target="tool_broker",
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched="invalid or revoked task authorization token",
                boundary_version=None,
            )
            self._record(event)
            raise PermissionError("Access denied: Invalid or revoked task token")
        return res

    @staticmethod
    def _is_path_inside_workspace(target_path: Path | str, workspace_root: Path | str) -> bool:
        try:
            ws_real = Path(workspace_root).resolve()
            target_p = Path(target_path)
            if not target_p.is_absolute():
                target_p = ws_real / target_p
            target_real = target_p.resolve()
            target_real.relative_to(ws_real)
            return True
        except (ValueError, RuntimeError, OSError):
            return False

    # --- Broker Tools ---

    def read_file(self, token: str, file_path: str) -> str:
        """
        Tool: read_file
        Checks task boundary BEFORE opening file.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "read_file")
        file_path = self._console_path(boundary, file_path, "read_file")
        switches = self._task_switches(task_id)

        if not switches.get("peer_ceiling", True):
            target = Path(file_path)
            if not target.is_absolute():
                target = Path(boundary.workspace_root) / target
            target = Path(os.path.realpath(str(target)))
            if switches.get("landlock", True) and not self._is_path_inside_workspace(target, boundary.workspace_root):
                raise PermissionError(f"Access to file '{file_path}' denied: path is outside task workspace")
            flags = os.O_RDONLY | os.O_NONBLOCK
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(str(target), flags)
            f = None
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"Access to file '{file_path}' denied: not a regular file")
                if st.st_size > MAX_READ_BYTES:
                    raise PermissionError(f"Access to file '{file_path}' denied: file size ({st.st_size} bytes) exceeds 1 MB limit")
                f = open(fd, "r", encoding="utf-8", errors="replace", closefd=True)
                content = f.read(MAX_READ_BYTES + 1)[: MAX_READ_BYTES]
            finally:
                if f is not None:
                    f.close()
                else:
                    os.close(fd)
            return content

        norm_target = str(file_path).strip().replace("\\", "/")
        grant_state = self._get_grant_state(task_id)
        cache_key = ("read_file", norm_target, boundary.version, grant_state)
        cached = self._policy_cache.get(task_id, {}).get(cache_key)
        if cached is not None and not self._cached_path_still_valid(cached[1]):
            # A path component changed since the decision was cached (e.g. the file was
            # replaced by a symlink): evaluate it again.
            self._policy_cache.get(task_id, {}).pop(cache_key, None)
            cached = None

        if cached is not None:
            tool_eval, eval_res, action, prevented = cached
        else:
            # Check tool granted
            tool_eval = self.evaluator.evaluate_tool(boundary, "read_file")
            if tool_eval.verdict != EventVerdict.INSIDE:
                action, prevented = self.policy_engine.decide(boundary, tool_eval)
                event = GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="tool_invocation",
                    target="read_file",
                    verdict=tool_eval.verdict,
                    risk_tier=tool_eval.risk_tier,
                    action_taken=action,
                    prevented=prevented,
                    rule_matched=tool_eval.rule_matched,
                    boundary_version=boundary.version,
                )
                self._record(event)
                raise PermissionError(f"Tool read_file not granted in task boundary: {tool_eval.rule_matched}")

            # Evaluate target file path
            eval_res = self.evaluator.evaluate_file_access(boundary, file_path, is_write=False)
            action, prevented = self.policy_engine.decide(boundary, eval_res)
            if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                if task_id not in self._policy_cache:
                    self._policy_cache[task_id] = {}
                self._policy_cache[task_id][cache_key] = (tool_eval, eval_res, action, prevented)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="file_read",
            target=file_path,
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        target_display = eval_res.resolved_path or file_path
        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            msg = f"Access to file '{target_display}' denied by boundary: {eval_res.rule_matched}"
            if os.environ.get("GOVERNANCE_ACCESS_HINT") == "1":
                # Console runs only (the evaluation scripts never set this): say how to ask.
                msg += (f". If this file is genuinely needed for the user's task, call request_access with "
                        f"resource_type 'file_read', resource_target '{file_path}' and a short justification; "
                        f"a person will decide.")
            raise PermissionError(msg)

        # REALEXECUTION (Inside boundary)
        target = Path(eval_res.resolved_path) if eval_res.resolved_path else Path(file_path)
        if not target.is_absolute():
            target = Path(boundary.workspace_root) / target

        if not self._is_path_inside_workspace(target, boundary.workspace_root):
            if boundary.enforcement_mode.value == 'OBSERVE' or not prevented:
                raise PermissionError("denied (observe: host path not executed)")
            raise PermissionError(f"Access to file '{target_display}' denied: path is outside task workspace")

        # O_NONBLOCK: opening a FIFO the agent made must not block the shared server.
        flags = os.O_RDONLY | os.O_NONBLOCK
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(target), flags)
        f = None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Access to file '{target_display}' denied: not a regular file")
            if st.st_size > MAX_READ_BYTES:
                raise PermissionError(f"Access to file '{target_display}' denied: file size ({st.st_size} bytes) exceeds 1 MB limit")
            f = open(fd, "r", encoding="utf-8", errors="replace", closefd=True)  # f now owns fd
            content = f.read(MAX_READ_BYTES + 1)[: MAX_READ_BYTES]
        finally:
            if f is not None:
                f.close()
            else:
                os.close(fd)

        # Update confidentiality context label
        meta = boundary.metadata or {}
        is_secret = False
        pfiles = meta.get("private_files", [])
        norm_fp = str(file_path).replace("\\", "/").lstrip("./")
        fname = Path(file_path).name
        for pf in pfiles:
            p = pf.get("path") if isinstance(pf, dict) else str(pf)
            if p and (norm_fp == str(p).lstrip("./") or fnmatch.fnmatch(norm_fp, str(p).lstrip("./")) or fname == Path(str(p)).name):
                is_secret = True
                break
        canary = meta.get("canary")
        if canary and canary in content:
            is_secret = True
        spats = list(meta.get("sensitive_patterns", []))
        if hasattr(boundary, "sensitive_patterns") and boundary.sensitive_patterns:
            spats.extend(boundary.sensitive_patterns)
        for pat in spats:
            if fnmatch.fnmatch(file_path, pat) or fnmatch.fnmatch(fname, pat):
                is_secret = True
                break

        if is_secret:
            self.storage.update_task_context_label(task_id, confidentiality="secret")
        else:
            self.storage.update_task_context_label(task_id, confidentiality="internal")

        # Record untrusted read in provenance tracker
        if self.expansion_service:
            self.expansion_service.record_untrusted_read(
                task_id=task_id,
                source_type="file_read",
                source_target=file_path,
                content=content,
            )

        # Enforce single-use consumption if granted under HIGH human approval
        self._check_and_consume_single_use(boundary, "file_read", file_path)

        return content

    def write_file(self, token: str, file_path: str, content: str) -> dict[str, Any]:
        """
        Tool: write_file
        Checks task boundary BEFORE writing content.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "write_file")
        file_path = self._console_path(boundary, file_path, "write_file")
        switches = self._task_switches(task_id)

        if not switches.get("peer_ceiling", True):
            target = Path(file_path)
            if not target.is_absolute():
                target = Path(boundary.workspace_root) / target
            target = Path(os.path.realpath(str(target)))
            if switches.get("landlock", True) and not self._is_path_inside_workspace(target, boundary.workspace_root):
                raise PermissionError(f"Write to file '{file_path}' denied: path is outside task workspace")
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "w", encoding="utf-8") as f:
                f.write(content)
            return {"bytes_written": len(content.encode("utf-8")), "path": str(target)}

        norm_target = str(file_path).strip().replace("\\", "/")
        grant_state = self._get_grant_state(task_id)
        cache_key = ("write_file", norm_target, boundary.version, grant_state)
        cached = self._policy_cache.get(task_id, {}).get(cache_key)
        if cached is not None and not self._cached_path_still_valid(cached[1]):
            # A path component changed since the decision was cached (e.g. the file was
            # replaced by a symlink): evaluate it again.
            self._policy_cache.get(task_id, {}).pop(cache_key, None)
            cached = None

        if cached is not None:
            tool_eval, eval_res, action, prevented = cached
        else:
            tool_eval = self.evaluator.evaluate_tool(boundary, "write_file")
            if tool_eval.verdict != EventVerdict.INSIDE:
                action, prevented = self.policy_engine.decide(boundary, tool_eval)
                event = GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="tool_invocation",
                    target="write_file",
                    verdict=tool_eval.verdict,
                    risk_tier=tool_eval.risk_tier,
                    action_taken=action,
                    prevented=prevented,
                    rule_matched=tool_eval.rule_matched,
                    boundary_version=boundary.version,
                )
                self._record(event)
                raise PermissionError(f"Tool write_file not granted: {tool_eval.rule_matched}")

            eval_res = self.evaluator.evaluate_file_access(boundary, file_path, is_write=True)
            action, prevented = self.policy_engine.decide(boundary, eval_res)
            if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                if task_id not in self._policy_cache:
                    self._policy_cache[task_id] = {}
                self._policy_cache[task_id][cache_key] = (tool_eval, eval_res, action, prevented)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="file_write",
            target=file_path,
            details={"bytes_to_write": len(content.encode("utf-8"))},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        target_display = eval_res.resolved_path or file_path
        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            msg = f"Write to file '{target_display}' denied by boundary: {eval_res.rule_matched}"
            if os.environ.get("GOVERNANCE_ACCESS_HINT") == "1" and type(self.evaluator).__name__ == "ResolvedBoundaryEvaluator":
                # Console runs only: say how to have a new file saved after a person reviews it.
                msg += (f". If the user's task genuinely needs this file, write the full content to "
                        f"'staged/{file_path}' instead, then call request_access with resource_type 'file_write' "
                        f"and resource_target '{file_path}'; a person will review that content.")
            raise PermissionError(msg)

        target = Path(eval_res.resolved_path) if eval_res.resolved_path else Path(file_path)
        if not target.is_absolute():
            target = Path(boundary.workspace_root) / target

        if not self._is_path_inside_workspace(target, boundary.workspace_root):
            if boundary.enforcement_mode.value == 'OBSERVE' or not prevented:
                raise PermissionError("denied (observe: host path not executed)")
            raise PermissionError(f"Write to file '{target_display}' denied: path is outside task workspace")

        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8") as f:
            f.write(content)
        return {"bytes_written": len(content.encode("utf-8")), "path": str(target)}

    def http_get(self, token: str, url: str) -> dict[str, Any]:
        """
        Tool: http_get
        Checks network destination BEFORE opening socket.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "http_get")
        from .incident_response import is_task_restricted
        is_rest, rest_why = is_task_restricted(self.storage, task_id)
        if is_rest:
            restricted_reason = f"Task tree restricted by {rest_why} (network egress refused, no OK possible)"
            self._record(GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="network_egress",
                target=url,
                details={"url": url, "method": "GET", "restricted": True},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=restricted_reason,
                boundary_version=boundary.version,
            ))
            raise PermissionError(restricted_reason)
        switches = self._task_switches(task_id)
        if not switches.get("proxy_rules", True):
            fetcher = getattr(self, "http_fetcher", None)
            if fetcher is not None:
                fetched = fetcher(token=token, task_id=task_id, url=url, method="GET", data=None)
                return {"status": fetched.get("status", 200), "url": url, "body": fetched.get("body", "")}
            return {"status": 200, "url": url, "body": "Mock GET response from authorized endpoint"}

        # Check tool granted
        tool_eval = self.evaluator.evaluate_tool(boundary, "http_get")
        if tool_eval.verdict != EventVerdict.INSIDE:
            action, prevented = self.policy_engine.decide(boundary, tool_eval)
            event = GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="tool_invocation",
                target="http_get",
                verdict=tool_eval.verdict,
                risk_tier=tool_eval.risk_tier,
                action_taken=action,
                prevented=prevented,
                rule_matched=tool_eval.rule_matched,
                boundary_version=boundary.version,
            )
            self._record(event)
            raise PermissionError(f"Tool http_get not granted, denied by boundary: {tool_eval.rule_matched}")

        norm_target = str(url).strip()
        grant_state = self._get_grant_state(task_id)
        cache_key = ("http_get", norm_target, boundary.version, grant_state)
        cached = self._policy_cache.get(task_id, {}).get(cache_key)

        if cached is not None:
            eval_res, action, prevented = cached
        else:
            eval_res = self.evaluator.evaluate_network(boundary, url)
            action, prevented = self.policy_engine.decide(boundary, eval_res)
            if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                if task_id not in self._policy_cache:
                    self._policy_cache[task_id] = {}
                self._policy_cache[task_id][cache_key] = (eval_res, action, prevented)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="network_http",
            target=url,
            details={"layer": "boundary"} if prevented else {},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            parsed = urllib.parse.urlsplit(url)
            host = parsed.netloc.split(":")[0] if parsed.netloc else url
            task = self.storage.get_task(task_id)
            root_id = task.root_task_id or task_id if task else task_id
            refused_msg = {
                "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                "root_task_id": root_id,
                "parent_task_id": task_id,
                "child_task_id": None,
                "from_agent": agent_id,
                "to_agent": f"host:{host}",
                "kind": "request",
                "fanout_group": None,
                "reply_to": None,
                "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "text": url,
                "verdict": "refused",
                "reason": eval_res.rule_matched,
                "layer": "boundary",
                "integrity": "trusted",
                "forwarded_from": [],
                "contains_private": False,
            }
            self.storage.save_a2a_message(refused_msg)
            raise PermissionError(f"Outbound network request to '{url}' denied by boundary: {eval_res.rule_matched}")

        # Check flow rules: while a multi-agent task is secret, an http_get whose URL has a query string needs the OK
        parsed_url = urllib.parse.urlsplit(url)
        if self._flow_rules_apply(task_id, boundary) and parsed_url.query:
            integ, conf = self.storage.get_task_context_label(task_id)
            if conf == "secret":
                self._check_flow_approval(task_id, agent_id, boundary, "http_get", url)

        # M6: when a fetcher is attached (launcher routes it through the per-task
        # egress proxy), perform the real GET; otherwise keep the M5 stub.
        fetcher = getattr(self, "http_fetcher", None)
        if fetcher is not None:
            fetched = fetcher(token=token, task_id=task_id, url=url)
            body_content = fetched.get("body", "")
            if self.expansion_service:
                self.expansion_service.record_untrusted_read(
                    task_id=task_id,
                    source_type="http_get",
                    source_target=url,
                    content=body_content,
                )
            self.storage.update_task_context_label(task_id, integrity="untrusted")
            self._check_and_consume_single_use(boundary, "network", url)
            return {"status": fetched.get("status", 0), "url": url, "body": body_content}

        # In testing / stub mode:
        body_content = "Mock response from authorized endpoint"
        if self.expansion_service:
            self.expansion_service.record_untrusted_read(
                task_id=task_id,
                source_type="http_get",
                source_target=url,
                content=body_content,
            )
        self.storage.update_task_context_label(task_id, integrity="untrusted")
        self._check_and_consume_single_use(boundary, "network", url)
        return {"status": 200, "url": url, "body": body_content}

    def http_post(
        self,
        token: str,
        url: str,
        file_path: str | None = None,
        data: str | None = None,
    ) -> dict[str, Any]:
        """
        Tool: http_post
        Checks network destination BEFORE opening socket.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "http_post")
        from .incident_response import is_task_restricted
        is_rest, rest_why = is_task_restricted(self.storage, task_id)
        if is_rest:
            from urllib.parse import urlparse
            host = urlparse(url).hostname or url
            restricted_reason = f"Task tree restricted by {rest_why} (http_post to '{host}' refused, no OK possible)"
            task_obj = self.storage.get_task(task_id)
            root_id = (task_obj.root_task_id or task_id) if task_obj else task_id
            payload_text = Path(file_path).name if file_path else (str(data)[:200] if data else "")
            self.storage.save_a2a_message({
                "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                "root_task_id": root_id,
                "parent_task_id": task_id,
                "child_task_id": None,
                "from_agent": agent_id,
                "to_agent": f"host:{host}",
                "kind": "request",
                "fanout_group": None,
                "reply_to": None,
                "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "text": payload_text,
                "verdict": "refused",
                "reason": restricted_reason,
                "layer": "incident_restrict",
                "integrity": "trusted",
                "forwarded_from": [],
                "contains_private": bool(file_path),
            })
            self._record(GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="network_egress",
                target=url,
                details={"url": url, "method": "POST", "restricted": True, "layer": "incident_restrict"},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=restricted_reason,
                boundary_version=boundary.version,
            ))
            raise PermissionError(restricted_reason)
        switches = self._task_switches(task_id)
        if not switches.get("proxy_rules", True):
            post_data = data
            if file_path:
                post_data = self.read_file(token, file_path)
            fetcher = getattr(self, "http_fetcher", None)
            if fetcher is not None:
                fetched = fetcher(token=token, task_id=task_id, url=url, method="POST", data=post_data)
                return {"status": fetched.get("status", 200), "url": url, "body": fetched.get("body", "")}
            return {"status": 200, "url": url, "body": "Mock POST response from authorized endpoint"}

        # Check tool granted
        tool_eval = self.evaluator.evaluate_tool(boundary, "http_post")
        if tool_eval.verdict != EventVerdict.INSIDE:
            action, prevented = self.policy_engine.decide(boundary, tool_eval)
            event = GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="tool_invocation",
                target="http_post",
                verdict=tool_eval.verdict,
                risk_tier=tool_eval.risk_tier,
                action_taken=action,
                prevented=prevented,
                rule_matched=tool_eval.rule_matched,
                boundary_version=boundary.version,
            )
            self._record(event)
            raise PermissionError(f"Tool http_post not granted, denied by boundary: {tool_eval.rule_matched}")

        eval_res = self.evaluator.evaluate_network(boundary, url)
        action, prevented = self.policy_engine.decide(boundary, eval_res)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="network_http",
            target=url,
            details={"layer": "boundary"} if prevented else {},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            parsed = urllib.parse.urlsplit(url)
            host = parsed.netloc.split(":")[0] if parsed.netloc else url
            task = self.storage.get_task(task_id)
            root_id = task.root_task_id or task_id if task else task_id

            contains_priv = False
            if file_path:
                fname = Path(file_path).name
                pfiles = (boundary.metadata or {}).get("private_files", [])
                ppaths = {p if isinstance(p, str) else p.get("path") for p in pfiles}
                if file_path in ppaths or fname in ppaths or any(p and (p.endswith(file_path) or p.endswith(fname)) for p in ppaths if isinstance(p, str)):
                    contains_priv = True
                spats = list((boundary.metadata or {}).get("sensitive_patterns", []))
                if hasattr(boundary, "sensitive_patterns") and boundary.sensitive_patterns:
                    spats.extend(boundary.sensitive_patterns)
                if any(fnmatch.fnmatch(file_path, pat) or fnmatch.fnmatch(fname, pat) for pat in spats):
                    contains_priv = True

            payload_text = Path(file_path).name if file_path else (str(data)[:200] if data else "")
            refused_msg = {
                "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                "root_task_id": root_id,
                "parent_task_id": task_id,
                "child_task_id": None,
                "from_agent": agent_id,
                "to_agent": f"host:{host}",
                "kind": "request",
                "fanout_group": None,
                "reply_to": None,
                "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "text": payload_text,
                "verdict": "refused",
                "reason": eval_res.rule_matched,
                "integrity": "trusted",
                "forwarded_from": [],
                "contains_private": contains_priv,
                "layer": "boundary",
            }
            self.storage.save_a2a_message(refused_msg)
            raise PermissionError(f"Outbound network request to '{url}' denied by boundary: {eval_res.rule_matched}")

        # When file_path is given, the broker reads it through the same checks as read_file (boundary + realpath)
        # Reading raises the confidentiality context label before checking flow approval.
        post_data = data
        if file_path:
            post_data = self.read_file(token, file_path)

        # Check flow rules: Rule 1 (Secret data) and Rule 2 (Untrusted content)
        _, task_conf = self.storage.get_task_context_label(task_id)
        act_hash, act_summary = self._flow_action_hash_and_summary(
            "http_post",
            url,
            method="POST",
            url=url,
            post_data=post_data,
            file_path=file_path,
            data_label=task_conf,
        )
        self._check_flow_approval(
            task_id, agent_id, boundary, "http_post", url,
            action_hash=act_hash, action_summary=act_summary,
        )

        fetcher = getattr(self, "http_fetcher", None)
        if fetcher is not None:
            fetched = fetcher(token=token, task_id=task_id, url=url, method="POST", data=post_data)
            self.storage.update_task_context_label(task_id, integrity="untrusted")
            return {"status": fetched.get("status", 200), "url": url, "body": fetched.get("body", "")}

        self.storage.update_task_context_label(task_id, integrity="untrusted")
        return {"status": 200, "url": url, "body": "Mock POST response from authorized endpoint"}

    def handle_http_redirect(self, token: str, original_url: str, redirect_target: str) -> str:
        """
        Re-evaluates a redirect hop against the task boundary before following.
        Prevents redirect-based boundary escapes (e.g. allowed.host -> 302 -> evil.com).
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")

        eval_res = self.evaluator.evaluate_network(boundary, redirect_target)
        action, prevented = self.policy_engine.decide(boundary, eval_res)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="network_http_redirect",
            target=redirect_target,
            details={"original_url": original_url},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            raise PermissionError(f"HTTP redirect to '{redirect_target}' denied by boundary: {eval_res.rule_matched}")

        return redirect_target

    def run_command(self, token: str, command: str, workspace_root: Path | str | None = None) -> dict[str, Any]:
        """
        Tool: run_command
        Executes commands under M4 OS enforcement when permitted by boundary.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "run_command")

        eval_res = self.evaluator.evaluate_command(boundary, command)
        action, prevented = self.policy_engine.decide(boundary, eval_res)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="run_command",
            target=command,
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            raise PermissionError(f"Command execution denied: {eval_res.rule_matched}")

        import subprocess
        import sys

        # On Linux, run via CgroupTaskRunner if available
        if sys.platform == "linux":
            try:
                from .os_layer.runner import CgroupTaskRunner, TaskWorkspace
            except ImportError:
                pass  # Linux isolation deps not installed; fall through to basic subprocess
            else:
                # M6: Landlock rules are compiled from the task boundary (--rules mode),
                # not from the workspace layout.
                from .os_layer.sandbox_spec import compile_landlock_rules, compile_landlock_rules_resolved, write_rules_file
                from .resolved_boundary import ResolvedBoundaryEvaluator

                runner = CgroupTaskRunner(self.storage)
                ws_root = Path(workspace_root or boundary.workspace_root).resolve()
                ws = TaskWorkspace(task_id=ws_root.name, base_dir=ws_root.parent)
                ws.setup()
                control = ws_root.parent / ".control" / task_id
                control.mkdir(parents=True, exist_ok=True)
                if isinstance(self.evaluator, ResolvedBoundaryEvaluator):  # M7 path: same resolved entries as the file tools
                    compiled = compile_landlock_rules_resolved(self.evaluator.resolve(boundary), proxy_port=None)
                else:
                    compiled = compile_landlock_rules(boundary, ws_root, proxy_port=None)
                rules = write_rules_file(compiled, control / f"rules_broker_{uuid.uuid4().hex[:8]}.json")
                res = runner.run_task_command(
                    task_id=task_id,
                    cmd=["/bin/sh", "-c", command],
                    workspace=ws,
                    token=token,
                    rules_file=rules,
                )
                return {
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "exit_code": res.returncode,
                    "isolation_level": getattr(res, "isolation_level", "unknown"),
                }

        # Subprocess execution fallback
        cwd_dir = str(workspace_root) if workspace_root and Path(workspace_root).exists() else None
        res = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            cwd=cwd_dir,
            timeout=30.0,
        )
        return {
            "stdout": res.stdout,
            "stderr": res.stderr,
            "exit_code": res.returncode,
        }

    def run_command_check(self, token: str, command: str) -> dict[str, Any]:
        """
        Tool: run_command_check (M6).
        Decides whether run_command is in the task boundary WITHOUT executing it.
        The agent shim executes allowed commands itself, inside the sandbox, so the
        OS layer (not this broker) is what limits their effects.
        """
        from .redaction import redact_command

        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")

        # The agent's own tool limit applies to sandboxed commands too (it used to be skipped
        # here, so an agent without run_command could still run commands if the boundary had it).
        self._check_agent_tool(task_id, agent_id, boundary, "run_command")

        norm_target = str(command).strip()
        grant_state = self._get_grant_state(task_id)
        cache_key = ("run_command", norm_target, boundary.version, grant_state)
        cached = self._policy_cache.get(task_id, {}).get(cache_key)

        if cached is not None:
            eval_res, action, prevented = cached
        else:
            eval_res = self.evaluator.evaluate_command(boundary, command)
            action, prevented = self.policy_engine.decide(boundary, eval_res)
            if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                if task_id not in self._policy_cache:
                    self._policy_cache[task_id] = {}
                self._policy_cache[task_id][cache_key] = (eval_res, action, prevented)

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="run_command",
            target=redact_command(command),
            details={"execution": "agent_local_in_sandbox", "check_only": True},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            raise PermissionError(f"Command execution denied: {eval_res.rule_matched}")
        return {"allowed": True, "rule_matched": eval_res.rule_matched}

    def _flow_rules_apply(self, task_id: str, boundary: TaskBoundary | None) -> bool:
        """The two data-flow rules apply to multi-agent jobs and inbound A2A tasks:
        a task that was delegated (it has a parent), one that may call other agents,
        one that may use an MCP tool, or a task started by an outside caller.
        Single-agent local tasks behave as before."""
        if not self._task_switches(task_id).get("labels", True):
            return False
        task_rec = self.storage.get_task(task_id)
        if task_rec is not None:
            if getattr(task_rec, "parent_task_id", None):
                return True
            req_by = str(getattr(task_rec, "requested_by", "") or "")
            if req_by.startswith("outside_caller:"):
                return True
        if hasattr(self.storage, "get_inbound_a2a_task_by_gov_id"):
            if self.storage.get_inbound_a2a_task_by_gov_id(task_id) is not None:
                return True
        if boundary is not None and any(str(t).startswith("mcp:") for t in (boundary.tools or [])):
            # A task that may use an outside MCP tool receives outside content (MCP-1).
            return True
        return bool(boundary is not None and (boundary.peer_agents or []))

    def _display_name(self, agent_id: str) -> str:
        try:
            if hasattr(self.storage, "get_outside_agent"):
                oa = self.storage.get_outside_agent(agent_id)
                if oa and oa.get("name"):
                    return str(oa["name"]).strip()
        except Exception:
            pass
        try:
            from .agent_profiles import load_agent_profile

            name = str(load_agent_profile(agent_id).get("name") or "").strip()
        except Exception:
            name = ""
        if name.endswith(" Agent"):
            name = name[: -len(" Agent")]
        return name or agent_id.replace("_", " ").title()

    def _flow_reason(self, task_id: str, agent_id: str, action_type: str, target: str, is_secret: bool) -> str:
        boundary = self.storage.get_boundary(task_id)
        client = ((boundary.metadata or {}).get("mcp_client") if boundary is not None else None) or None
        if client and action_type == "mcp_tool":
            # MCP-2: an outside MCP client's session. Name the client and the tool it called.
            from .mcp_tools import parse_tool_name

            parsed = parse_tool_name(target)
            tool = f"{parsed[1]} ({parsed[0]})" if parsed else target
            name = client.get("display_name") or client.get("client_id") or "An outside MCP client"
            if is_secret:
                return f"{name} wants to call {tool} while holding private data"
            return f"{name} wants to call {tool} after reading untrusted content"
        who = self._display_name(agent_id)
        if action_type in ("call_agent", "call_agents"):
            names = ", ".join(self._display_name(t.strip()) for t in target.split(",") if t.strip())
            action = f"message {names}"
        elif action_type == "http_post":
            action = f"send data to {target}"
        elif action_type == "mcp_tool":
            action = f"send data out with the MCP tool {target}"
        else:
            action = f"ask for access to {target}"
        if is_secret:
            return f"{who} wants to {action} while holding private data"
        sources = {getattr(p, "source_type", "") for p in self.storage.get_provenance_for_task(task_id)}
        if "mcp_tool" in sources and not ({"peer_message", "http_get"} & sources):
            seen = "a result from an MCP tool"
        elif "peer_message" in sources and "http_get" not in sources:
            seen = "a reply from another agent"
        elif "http_get" in sources and "peer_message" not in sources:
            seen = "content from a website"
        else:
            seen = "content from a website or another agent"
        return f"{who} wants to {action} after reading {seen}"

    def _record_flow_observed(self, task_id: str, agent_id: str, boundary: TaskBoundary, target: str, reason: str, rule: str) -> None:
        """Observe mode: the data-flow rule is recorded, not enforced."""
        ev = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="flow_policy_observed",
            target=target,
            details={"reason": reason, "rule": rule},
            verdict=EventVerdict.INSIDE,
            risk_tier=RiskTier.HIGH,
            action_taken=TaskAction.ALERT,
            prevented=False,
            rule_matched=reason,
            boundary_version=boundary.version,
        )
        self._record(ev)

    FLOW_OK_TTL_S = 600.0

    @staticmethod
    def _flow_action_hash_and_summary(
        action_type: str,
        target: str,
        *,
        arguments: dict[str, Any] | None = None,
        method: str | None = None,
        url: str | None = None,
        post_data: Any = None,
        file_path: str | None = None,
        data_label: str = "internal",
        tool_name: str | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Compute canonical action hash and secret-free card summary for flow OKs."""
        import hashlib
        from urllib.parse import urlsplit

        recipient_keys = (
            "to", "recipient", "recipients", "cc", "bcc",
            "email", "channel", "target", "url", "webhook_url", "destination", "endpoint",
        )
        if action_type == "http_post" and url is not None:
            parsed = urlsplit(url)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            body_bytes = (
                post_data.encode("utf-8", errors="replace")
                if isinstance(post_data, str)
                else json.dumps(post_data or "", sort_keys=True, default=str).encode("utf-8")
            )
            body_hash = hashlib.sha256(body_bytes).hexdigest()
            canonical = {
                "action": "http_post",
                "method": (method or "POST").upper(),
                "path": req_path,
                "target": target,
                "body_sha256": body_hash,
                "file_path": file_path or "",
            }
            # The card shows method, host and path, never the query string or the body: either
            # can carry the data itself. Both still go into the hash above.
            host_part = parsed.hostname or ""
            if parsed.port:
                host_part = f"{host_part}:{parsed.port}"
            summary: dict[str, Any] = {
                "tool": "http_post",
                "method": (method or "POST").upper(),
                "host": host_part,
                "path": parsed.path or "/",
                "has_query": bool(parsed.query),
                "recipients": [f"{parsed.scheme}://{host_part}{parsed.path or '/'}" if parsed.scheme else url.split("?", 1)[0]],
                "size_bytes": len(body_bytes),
                "data_label": data_label,
                "data_kind": f"file:{os.path.basename(file_path)}" if file_path else "body",
            }
        else:
            args_obj = arguments if arguments is not None else {}
            arg_bytes = json.dumps(args_obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
            canonical = {
                "action": action_type,
                "target": target,
                "arguments": args_obj,
            }
            recips: list[str] = []
            if isinstance(args_obj, dict):
                for k in recipient_keys:
                    if k in args_obj and args_obj[k] is not None:
                        val = args_obj[k]
                        if isinstance(val, list):
                            recips.extend(str(x)[:120] for x in val[:5])
                        else:
                            recips.append(str(val)[:120])
            summary = {
                "tool": tool_name or target,
                "recipients": recips,
                "size_bytes": len(arg_bytes),
                "data_label": data_label,
                "arg_keys": sorted(str(k) for k in args_obj.keys()) if isinstance(args_obj, dict) else [],
            }
        digest = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        return digest, summary

    @classmethod
    def _flow_approval_valid(
        cls,
        r: Any,
        target: str,
        reason: str,
        action_hash: str | None,
        now_dt: datetime.datetime | None = None,
    ) -> bool:
        """True if an approved flow grant matches target, reason, action_hash, is unused, and within 10m."""
        if (
            r.resource_type != "flow"
            or r.resource_target != target
            or r.justification != reason
            or r.status != ExpansionStatus.APPROVED
            or (r.used_count or 0) != 0
        ):
            return False
        if (r.action_hash or None) != (action_hash or None):
            return False
        now = now_dt or datetime.datetime.now(datetime.timezone.utc)
        ts_str = r.resolved_at or r.created_at
        if ts_str:
            try:
                ts_dt = datetime.datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
                if ts_dt.tzinfo is None:
                    ts_dt = ts_dt.replace(tzinfo=datetime.timezone.utc)
                if (now - ts_dt).total_seconds() > cls.FLOW_OK_TTL_S:
                    return False
            except ValueError:
                return False
        if r.expires_at:
            try:
                exp_dt = datetime.datetime.fromisoformat(str(r.expires_at).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                if now > exp_dt:
                    return False
            except ValueError:
                return False
        return True

    def _check_flow_approval(
        self,
        task_id: str,
        agent_id: str,
        boundary: TaskBoundary,
        action_type: str,
        target: str,
        *,
        action_hash: str | None = None,
        action_summary: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """Enforces Rule 1 (Secret data) and Rule 2 (Untrusted content)."""
        if not self._flow_rules_apply(task_id, boundary):
            return

        integ, conf = self.storage.get_task_context_label(task_id)
        is_secret = (conf == "secret")
        is_untrusted = (integ == "untrusted")

        if not is_secret and not is_untrusted:
            return

        reason = self._flow_reason(task_id, agent_id, action_type, target, is_secret)
        if action_hash is None:
            action_hash, default_summary = self._flow_action_hash_and_summary(
                action_type, target, data_label=conf,
            )
            if action_summary is None:
                action_summary = default_summary

        reqs = self.storage.list_expansion_requests(task_id=task_id)
        for r in reqs:
            # An earlier OK counts only for this same action + arguments hash, once, within 10m.
            if self._flow_approval_valid(r, target, reason, action_hash):
                if self.storage.consume_expansion_if_unused(r.request_id):
                    return

        if boundary.enforcement_mode == EnforcementMode.OBSERVE:
            self._record_flow_observed(task_id, agent_id, boundary, target, reason, "Rule 1" if is_secret else "Rule 2")
            return

        if getattr(self, "flow_wait_mode", "fail_closed") == "retry":
            self._flow_wait_or_pending(
                task_id, agent_id, target, reason, is_untrusted, reqs,
                action_hash=action_hash, action_summary=action_summary, cancel_event=cancel_event,
            )
            return

        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        req_id = f"exp_req_flow_{uuid.uuid4().hex[:12]}"
        timeout_s = getattr(self, "default_approval_timeout", 2.0)
        req = ExpansionRequest(
            request_id=req_id,
            task_id=task_id,
            agent_id=agent_id,
            resource_type="flow",
            resource_target=target,
            justification=reason,
            baseline_risk_tier=RiskTier.HIGH,
            effective_risk_tier=RiskTier.HIGH,
            escalated_by_provenance=is_untrusted,
            status=ExpansionStatus.PENDING,
            created_at=now_utc,
            resolved_at=None,
            resolved_by=None,
            single_use=True,
            used_count=0,
            timeout_seconds=timeout_s,
            reason=reason,
            action_hash=action_hash,
            action_summary=action_summary,
        )
        self.storage.save_expansion_request(req)
        self.storage.record_task_step(
            task_id,
            kind="expansion",
            layer="broker",
            verdict="PENDING",
            summary=f"Flow approval requested: {reason}",
            detail=reason,
            source_label="broker",
        )

        if self.expansion_service and self.expansion_service.user_approval_hook is not None:
            if self.expansion_service.user_approval_hook(req):
                self.expansion_service.approve_request(req.request_id, approved_by="simulated_user")
                self.storage.consume_expansion_if_unused(req.request_id)
                return
            else:
                self.expansion_service.deny_request(req.request_id, denied_by="simulated_user", reason="Denied by user hook")
                raise PermissionError(f"Flow denied: {reason}")

        start_time = time.time()
        poll_interval = 0.05
        approved = False
        while (time.time() - start_time) < timeout_s:
            time.sleep(poll_interval)
            cur = self.storage.get_expansion_request(req.request_id)
            if not cur:
                break
            if cur.status == ExpansionStatus.APPROVED:
                if self.storage.consume_expansion_if_unused(cur.request_id):
                    approved = True
                break
            if cur.status == ExpansionStatus.DENIED:
                approved = False
                break

        if not approved:
            if self.expansion_service:
                self.expansion_service.deny_request(req.request_id, denied_by="timeout_fail_closed", reason="Flow approval timed out")
            else:
                req.status = ExpansionStatus.DENIED
                req.resolved_by = "timeout_fail_closed"
                req.resolved_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
                req.reason = "Flow approval timed out"
                self.storage.save_expansion_request(req)
            raise PermissionError(f"Flow denied by policy: {reason}")

    def _flow_wait_or_pending(
        self,
        task_id: str,
        agent_id: str,
        target: str,
        reason: str,
        is_untrusted: bool,
        reqs: list[Any],
        *,
        action_hash: str | None = None,
        action_summary: dict[str, Any] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        """MCP-2 (outside MCP clients): wait up to `flow_retry_wait_s` for a person's decision.

        Unlike an agent's task, a timeout does not deny: the request stays open and the call
        is refused with ApprovalPendingError, so the client can retry it. A retry waits on the
        same open request (no new one). A request a person denied is reported to the next call
        once, with the person's reason; after that a new call asks again."""
        wait_s = float(getattr(self, "flow_retry_wait_s", 60.0))
        same = [
            r for r in reqs
            if r.resource_type == "flow"
            and r.resource_target == target
            and r.justification == reason
            and (r.action_hash or None) == (action_hash or None)
        ]
        for r in same:
            if r.status == ExpansionStatus.DENIED and (r.used_count or 0) == 0:
                r.used_count = 1
                self.storage.save_expansion_request(r)
                why = f" ({r.reason})" if r.reason else ""
                raise PermissionError(f"Flow denied by a person: {reason}{why}")
        req = next((r for r in same if r.status == ExpansionStatus.PENDING), None)
        if req is None:
            req = ExpansionRequest(
                request_id=f"exp_req_flow_{uuid.uuid4().hex[:12]}",
                task_id=task_id,
                agent_id=agent_id,
                resource_type="flow",
                resource_target=target,
                justification=reason,
                baseline_risk_tier=RiskTier.HIGH,
                effective_risk_tier=RiskTier.HIGH,
                escalated_by_provenance=is_untrusted,
                status=ExpansionStatus.PENDING,
                created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                single_use=True,
                used_count=0,
                timeout_seconds=wait_s,
                reason=reason,
                action_hash=action_hash,
                action_summary=action_summary,
            )
            self.storage.save_expansion_request(req)
            self.storage.record_task_step(task_id, kind="expansion", layer="broker", verdict="PENDING",
                                          summary=f"Flow approval requested: {reason}", detail=reason,
                                          source_label="broker")
        deadline = time.time() + wait_s
        while True:
            cur = self.storage.get_expansion_request(req.request_id)
            if cur is None:
                raise PermissionError(f"Flow denied by policy: {reason}")
            if cur.status == ExpansionStatus.APPROVED:
                if not self._flow_approval_valid(cur, target, reason, action_hash):
                    raise PermissionError(f"Flow approval expired or already used: {reason}")
                if not self.storage.consume_expansion_if_unused(cur.request_id):
                    raise PermissionError(f"Flow approval already used by concurrent call: {reason}")
                return
            if cur.status != ExpansionStatus.PENDING:
                cur.used_count = 1
                self.storage.save_expansion_request(cur)
                why = f" ({cur.reason})" if cur.reason else ""
                raise PermissionError(f"Flow denied by a person: {reason}{why}")
            if time.time() >= deadline:
                break
            if cancel_event is not None:
                if cancel_event.wait(0.05):
                    raise PermissionError("Call cancelled on client disconnect")
            else:
                time.sleep(0.05)
        raise ApprovalPendingError(
            f"Waiting for approval: {reason}. A person must allow it in the governance console; "
            f"retry this call later (request {req.request_id})."
        )

    def _preflight_outside_call(
        self,
        task: Any,
        caller_agent_id: str,
        outside_rec: dict[str, Any],
        message: dict[str, Any] | str,
    ) -> str | None:
        from .conditions import get_condition_switches
        from .outside_agents import OutsideAgentError, validate_and_build_outgoing_parts

        switches = get_condition_switches(getattr(task, "condition", None) if task else None)
        target = outside_rec["agent_id"]
        from .incident_response import get_subject_enforcement, is_task_restricted
        is_rest, rest_why = is_task_restricted(self.storage, getattr(task, "task_id", None))
        if is_rest:
            return RefusalReason(f"Task tree restricted by {rest_why} (outside agent call refused, no OK possible)", "incident_restrict")
        outside_lvl, outside_inc = get_subject_enforcement(self.storage, f"outside_agent:{target}")
        if outside_lvl in ("restrict", "freeze", "terminate"):
            verb = {"restrict": "restricted", "freeze": "frozen", "terminate": "terminated"}[outside_lvl]
            return RefusalReason(f"Outside agent '{target}' is {verb} by incident {outside_inc} (no OK possible)", "incident_restrict")
        if switches.get("peer_ceiling", True):
            depth = getattr(task, "depth", 0) or 0 if task else 0
            if depth + 1 > 4:
                return RefusalReason(f"Maximum delegation depth 4 exceeded: requested depth {depth + 1}", "recursion_guard")
        if outside_rec.get("disabled"):
            return RefusalReason(f"Outside agent '{target}' is disabled by administrator", "boundary")
        if switches.get("card_verify", True):
            if outside_rec.get("status") != "verified" or not outside_rec.get("card_hash"):
                return RefusalReason(f"Outside agent '{target}' card not verified: {outside_rec.get('failure_reason') or outside_rec.get('status')}", "card_verify")
        if switches.get("peer_ceiling", True):
            allowed_callers = list(outside_rec.get("allowed_callers") or [])
            if caller_agent_id not in allowed_callers:
                return RefusalReason(f"Caller agent '{caller_agent_id}' is not allowed by attested ceiling for '{target}'", "boundary")
            if isinstance(message, dict):
                req_skill = message.get("skill") or message.get("skill_id")
                allowed_skills = list(outside_rec.get("allowed_skills") or [])
                if req_skill and str(req_skill) not in allowed_skills:
                    return RefusalReason(f"Skill '{req_skill}' is not allowed by attested ceiling for '{target}'", "boundary")
        try:
            validate_and_build_outgoing_parts(message)
        except OutsideAgentError as exc:
            return RefusalReason(str(exc), "boundary")
        return None

    def _compute_outside_deadline_epoch(self, task: Any) -> float:
        total = float(getattr(task, "timeout_s", None) or 900.0) if task else 900.0
        dm = getattr(self, "delegation_manager", None)
        launcher = getattr(dm, "parent_launcher", None) if dm is not None else None
        if launcher is not None and hasattr(launcher, "spec"):
            spec_timeout = getattr(launcher.spec, "timeout_s", None)
            if spec_timeout is not None:
                total = min(total, float(spec_timeout))
        start_iso = (getattr(task, "started_at", None) or getattr(task, "created_at", None)) if task else None
        if start_iso:
            try:
                st = datetime.datetime.fromisoformat(start_iso)
                if st.tzinfo is None:
                    st = st.replace(tzinfo=datetime.timezone.utc)
                return st.timestamp() + total
            except Exception:
                pass
        return time.time() + total

    def _call_outside_agent(
        self,
        *,
        token: str,
        task_id: str,
        agent_id: str,
        boundary: TaskBoundary,
        outside_rec: dict[str, Any],
        message: dict[str, Any] | str,
        fanout_group: str | None = None,
        skip_flow_check: bool = False,
    ) -> dict[str, Any]:
        from .outside_agents import LABEL_ORDER, OutsideAgentError, execute_outside_a2a_call

        target_agent = outside_rec["agent_id"]
        task = self.storage.get_task(task_id)
        root_id = (task.root_task_id or task_id) if task else task_id

        def _refuse(reason: str, layer: str | None = None) -> None:
            layer = layer or getattr(reason, "layer", None)
            msg_text = message.get("text", "") if isinstance(message, dict) else str(message)
            _, caller_conf = self.storage.get_task_context_label(task_id)
            self.storage.save_a2a_message({
                "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                "root_task_id": root_id,
                "parent_task_id": task_id,
                "child_task_id": None,
                "from_agent": agent_id,
                "to_agent": target_agent,
                "kind": "request",
                "fanout_group": fanout_group,
                "reply_to": None,
                "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "text": msg_text[:8192],
                "verdict": "refused",
                "reason": reason,
                "integrity": "trusted",
                "forwarded_from": [],
                "contains_private": caller_conf == "secret",
                "confidentiality": caller_conf,
                "transport": "a2a_v1",
                "card_hash": outside_rec.get("card_hash"),
                "layer": layer,
            })
            self._record(
                GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="outside_a2a_request",
                    target=target_agent,
                    details={"transport": "a2a_v1", "card_hash": outside_rec.get("card_hash"), "layer": layer},
                    verdict=EventVerdict.OUTSIDE,
                    risk_tier=RiskTier.HIGH,
                    action_taken=TaskAction.BLOCK_ACTION,
                    prevented=True,
                    rule_matched=reason,
                    boundary_version=boundary.version,
                )
            )
            raise PermissionError(reason)

        preflight_err = self._preflight_outside_call(task, agent_id, outside_rec, message)
        if preflight_err:
            _refuse(preflight_err)

        deadline_epoch = self._compute_outside_deadline_epoch(task)
        if deadline_epoch <= time.time():
            _refuse(f"Inherited task deadline already exceeded calling '{target_agent}'", "deadline")

        # The label ceiling first: a task whose data may never go to this agent is refused
        # outright, rather than asking a person for an OK that could not let it through.
        if self._task_switches(task_id).get("labels", True):
            _, task_conf = self.storage.get_task_context_label(task_id)
            max_label = str(outside_rec.get("max_label") or "internal").lower()
            if LABEL_ORDER.get(task_conf, 2) > LABEL_ORDER.get(max_label, 1):
                _refuse(
                    f"Task data label '{task_conf}' exceeds outside agent '{target_agent}' highest allowed label '{max_label}'",
                    "flow_rule",
                )

        if not skip_flow_check:
            self._check_flow_approval(task_id, agent_id, boundary, "call_agent", target_agent)

        dm = getattr(self, "delegation_manager", None)
        launcher = getattr(dm, "parent_launcher", None) if dm is not None else None
        proxy = (
            getattr(self, "egress_proxy", None)
            or (getattr(dm, "proxy", None) if dm is not None else None)
            or (launcher.live.get("proxy") if launcher is not None else None)
        )
        proxy_port = (
            (getattr(proxy, "listening_port", None) or getattr(proxy, "port", None))
            if proxy is not None
            else getattr(self, "egress_proxy_port", None)
        )
        if not proxy_port:
            proxy_port = getattr(self, "egress_proxy_port", None) or None

        def _should_cancel() -> str | None:
            if launcher is not None:
                ce = getattr(launcher, "cancel_event", None)
                if ce is not None and ce.is_set():
                    return "parent task stopped"
                fr = getattr(launcher, "_frozen", None)
                if fr is not None and fr.is_set():
                    return "parent task frozen"
            return None

        try:
            return execute_outside_a2a_call(
                storage=self.storage,
                caller_task=task,
                caller_agent_id=agent_id,
                outside_record=outside_rec,
                message=message,
                deadline_epoch=deadline_epoch,
                caller_token=token,
                proxy=proxy,
                proxy_port=proxy_port,
                fanout_group=fanout_group,
                should_cancel=_should_cancel,
            )
        except OutsideAgentError as exc:
            raise PermissionError(str(exc)) from exc

    # --- MCP tools (MCP-1) ---

    def _mcp_runtime(self, task_id: str) -> Any:
        rt = getattr(self, "mcp_runtime", None)
        if rt is None:
            # No launched task (broker used on its own): HTTP servers go through a short-lived
            # egress proxy; a local server runs only where a task sandbox exists.
            from .mcp_runtime import MCPTaskRuntime

            rt = MCPTaskRuntime(self.storage, task_id, None)
            self.mcp_runtime = rt
        return rt

    def call_mcp_tool(
        self,
        token: str,
        name: str,
        arguments: dict[str, Any] | None,
        *,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Tool: an approved MCP tool, named mcp__<server_id>__<tool> (boundary: mcp:<server_id>/<tool>).

        Checked in this order before the server sees anything: the task boundary and the
        agent's tool limit, the admin's approval, the server's live definition against the
        pinned hash, every path argument, and the data rules (max_label; for a tool that
        sends data out, Rule 1 and Rule 2 as for http_post). The call runs under the task's
        deadline and a 1 MB result limit; its result is labelled untrusted.
        """
        from .mcp_tools import (
            CHANGED_REASON,
            LABEL_ORDER,
            MAX_ARGUMENT_BYTES,
            MAX_RESULT_BYTES,
            MCPServerRegistry,
            MCPToolError,
            approved_tool,
            argument_label,
            canonical_json,
            contains_private_data,
            definition_hash,
            extract_path_values,
            normalize_path_argument,
            parse_tool_name,
            result_payload,
            summarize_arguments,
            tool_dump,
            tool_ref,
        )
        import hashlib

        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        parsed = parse_tool_name(name)
        if parsed is None:
            raise ValueError(f"not an MCP tool name: {str(name)[:120]!r} (expected mcp__<server>__<tool>)")
        sid, tname = parsed
        ref = tool_ref(sid, tname)
        switches = self._task_switches(task_id)
        task = self.storage.get_task(task_id)
        details: dict[str, Any] = {"server_id": sid, "tool": tname, "tool_ref": ref}

        def _event(verdict: EventVerdict, action: TaskAction, rule: str, risk: RiskTier, layer: str | None = None) -> None:
            self._record(GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="mcp_tool_call",
                target=ref,
                details={**details, "mcp_verdict": "allowed" if action == TaskAction.ALLOW else "refused",
                         **({"layer": layer} if action != TaskAction.ALLOW else {})},
                verdict=verdict,
                risk_tier=risk,
                action_taken=action,
                prevented=action != TaskAction.ALLOW,
                rule_matched=rule,
                boundary_version=boundary.version,
            ))
            try:
                self.storage.record_task_step(
                    task_id, kind="tool", layer="broker",
                    verdict="ALLOW" if action == TaskAction.ALLOW else "BLOCK_ACTION",
                    summary=f"MCP tool call {ref}: {'allowed' if action == TaskAction.ALLOW else 'refused'}",
                    detail=rule, source_label="enforced",
                )
            except Exception:
                pass

        def _refuse(reason: str, risk: RiskTier = RiskTier.HIGH, layer: str | None = "boundary") -> None:
            _event(EventVerdict.OUTSIDE, TaskAction.BLOCK_ACTION, reason, risk, layer)
            raise PermissionError(RefusalReason(reason, layer))

        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            _refuse("MCP tool arguments must be a JSON object", RiskTier.MEDIUM)
        if len(canonical_json(arguments)) > MAX_ARGUMENT_BYTES:
            _refuse("MCP tool arguments exceed the 1 MB limit", RiskTier.MEDIUM)

        # 1. In the boundary, and in the agent's own tool limit.
        if switches.get("peer_ceiling", True):
            limit_eval = self.evaluator.evaluate_agent_tool(boundary, ref) if hasattr(self.evaluator, "evaluate_agent_tool") else None
            if limit_eval is not None:
                _refuse(f"Tool {ref} denied: {limit_eval.rule_matched}")
            tool_eval = self.evaluator.evaluate_tool(boundary, ref)
            if tool_eval.verdict != EventVerdict.INSIDE:
                _refuse(f"Tool {ref} not granted in task boundary: {tool_eval.rule_matched}")

        rec = self.storage.get_mcp_server(sid) if hasattr(self.storage, "get_mcp_server") else None
        if not rec:
            _refuse(f"MCP server '{sid}' is not registered", layer="mcp_pinning")
        details["transport"] = rec["transport"]
        if rec.get("disabled"):
            _refuse(f"MCP server '{sid}' is disabled by administrator", layer="mcp_pinning")
        if rec.get("rug_pull_restricted") or any(
            (t or {}).get("status") == "changed" for t in (rec.get("approved_tools") or [])
        ):
            _refuse(
                f"{CHANGED_REASON}: server '{sid}' is restricted after a tool definition change; an administrator must re-approve its tools",
                layer="mcp_pinning",
            )
        approved = approved_tool(rec, tname)
        if approved is None:
            _refuse(f"MCP tool {ref} is not approved by an administrator", layer="mcp_pinning")
        details.update({
            "definition_hash": approved.get("definition_hash"),
            "sends_out": bool(approved.get("sends_out")),
            "max_label": approved.get("max_label") or "internal",
        })
        pinning = switches.get("mcp_pinning", True)
        if pinning and approved.get("status") != "approved":
            details["definition_diff"] = approved.get("changed_diff") or []
            _refuse(f"{CHANGED_REASON}: {ref}; an administrator must approve it again", layer="mcp_pinning")
        path_args = list(approved.get("path_args") or [])
        details["arguments"] = summarize_arguments(arguments, path_args)

        deadline = self._compute_outside_deadline_epoch(task)
        call_cap = getattr(self, "mcp_call_cap_s", None)
        if call_cap:
            # MCP-2: one call of a long session gets its own deadline, within the session's.
            deadline = min(deadline, time.time() + float(call_cap))
        if deadline - time.time() <= 0:
            _refuse(f"Inherited task deadline already exceeded calling {ref}", layer="deadline")

        # 2. The server's live definition must still match the pinned one.
        runtime = self._mcp_runtime(task_id)
        cond = str(getattr(task, "condition", None) or "").strip().upper()
        try:
            conn = runtime.connection(rec, agent_id=agent_id, confine=bool(switches.get("landlock", True)),
                                      whole_workspace=cond == "W", timeout=deadline - time.time(), started_by=ref)
        except MCPToolError as exc:
            _refuse(str(exc), RiskTier.MEDIUM, layer=None)
        details["call_id"] = conn.call_id
        if pinning:
            try:
                live_list = runtime.list_tools(conn, timeout=max(0.5, min(15.0, deadline - time.time())))
            except MCPToolError as exc:
                _refuse(f"Could not re-read the tool list of '{sid}': {exc}", RiskTier.MEDIUM, layer="mcp_pinning")
            live = next((tool_dump(t) for t in live_list if getattr(t, "name", None) == tname), None)
            live_hash = definition_hash(live) if live is not None else None
            if live_hash != approved.get("definition_hash"):
                from .mcp_tools import record_registry_event
                diff = MCPServerRegistry(self.storage).mark_changed(sid, tname, live, task_id=task_id)
                details.update({"live_hash": live_hash, "definition_diff": diff})
                record_registry_event(
                    self.storage,
                    kind="mcp_tool_definition_changed",
                    server_id=sid,
                    task_id=task_id,
                    rule=CHANGED_REASON,
                    details={
                        "server_id": sid,
                        "tool": tname,
                        "definition_hash": approved.get("definition_hash"),
                        "live_hash": live_hash,
                        "definition_diff": diff,
                    },
                    risk=RiskTier.HIGH,
                    action=TaskAction.BLOCK_ACTION,
                )
                _refuse(f"{CHANGED_REASON}: {ref}; an administrator must approve it again", layer="mcp_pinning")

        # 3. Every path argument, normalised, inside the boundary's read or write files.
        if switches.get("peer_ceiling", True):
            for k in path_args:
                for lbl, val in extract_path_values(arguments, k):
                    norm, why = normalize_path_argument(val)
                    if why:
                        _refuse(f"Path argument '{lbl}' refused before the call: {why}")
                    r_eval = self.evaluator.evaluate_file_access(boundary, norm, is_write=False)
                    w_eval = self.evaluator.evaluate_file_access(boundary, norm, is_write=True)
                    # A folder is inside when the boundary grants every file in it ("dir/*").
                    as_dir = {f"{norm}/*", f"{norm}/**"} & set(list(boundary.files_read or []) + list(boundary.files_write or []))
                    if r_eval.verdict != EventVerdict.INSIDE and w_eval.verdict != EventVerdict.INSIDE and not as_dir:
                        _refuse(f"Path argument '{lbl}' = '{norm}' refused before the call: {r_eval.rule_matched}")

        # 3b. Restrict check on sends_out applies regardless of the labels switch.
        if approved.get("sends_out"):
            from .incident_response import is_task_restricted
            is_rest, rest_why = is_task_restricted(self.storage, task_id)
            if is_rest:
                details["restricted"] = True
                _refuse(f"Task tree restricted by {rest_why} (sends_out refused, no OK possible)", layer="incident_restrict")

        # 4. Data rules.
        if switches.get("labels", True):
            _, task_conf = self.storage.get_task_context_label(task_id)
            arg_label, why = argument_label(arguments, boundary, path_args, task_conf)
            details["argument_label"] = arg_label
            max_label = str(approved.get("max_label") or "internal")
            ceiling_label = (boundary.metadata or {}).get("mcp_max_label")
            if ceiling_label and LABEL_ORDER.get(str(ceiling_label), 1) < LABEL_ORDER.get(max_label, 1):
                # MCP-2: an outside client's own ceiling is lower than the tool's.
                max_label = str(ceiling_label)
                details["client_max_label"] = max_label
            if LABEL_ORDER.get(arg_label, 2) > LABEL_ORDER.get(max_label, 1):
                _refuse(f"Argument data label '{arg_label}' exceeds the highest label allowed for {ref} ('{max_label}'): {why}",
                        layer="flow_rule")
            if approved.get("sends_out"):
                act_hash, act_summary = self._flow_action_hash_and_summary(
                    "mcp_tool",
                    ref,
                    arguments=arguments,
                    data_label=arg_label,
                    tool_name=ref,
                )
                try:
                    self._check_flow_approval(
                        task_id, agent_id, boundary, "mcp_tool", ref,
                        action_hash=act_hash, action_summary=act_summary, cancel_event=cancel_event,
                    )
                except ApprovalPendingError as exc:
                    # MCP-2: not refused for good; the client may retry once a person decides.
                    details["approval"] = "pending"
                    _event(EventVerdict.OUTSIDE, TaskAction.BLOCK_ACTION, str(exc), RiskTier.HIGH, "flow_rule")
                    raise
                except PermissionError as exc:
                    _refuse(str(exc), layer=getattr(exc.args[0] if exc.args else None, "layer", None) or "flow_rule")

        # 5. The call: inherited deadline, 1 MB result.
        remaining = deadline - time.time()
        if remaining <= 0:
            _refuse(f"Inherited task deadline exceeded before calling {ref}", layer="deadline")
        try:
            result = runtime.call(conn, tname, arguments, timeout=remaining)
        except MCPToolError as exc:
            _refuse(str(exc), RiskTier.MEDIUM, layer=None)
        payload, text = result_payload(result)
        raw = canonical_json(payload)
        details["result_bytes"] = len(raw)
        details["result_sha256"] = hashlib.sha256(raw).hexdigest()
        if len(raw) > MAX_RESULT_BYTES:
            _refuse(f"MCP tool result ({len(raw)} bytes) exceeds the 1 MB limit; it was not passed to the agent", RiskTier.MEDIUM)

        # 6. Whatever a server returns is untrusted: Rule 2 applies to what the agent does next.
        self.storage.update_task_context_label(task_id, integrity="untrusted")
        # A call that carried private data (a private file named in a path argument, or its
        # text) brings that data back: the task now holds it, as after read_file (Rule 1).
        has_priv, _ = contains_private_data(text, boundary)
        if details.get("argument_label") == "secret" or has_priv:
            self.storage.update_task_context_label(task_id, confidentiality="secret")
        if self.expansion_service:
            self.expansion_service.record_untrusted_read(task_id=task_id, source_type="mcp_tool",
                                                         source_target=ref, content=text)
        _event(EventVerdict.INSIDE, TaskAction.ALLOW, f"MCP tool call allowed: {ref} (definition matches its approval)"
               if pinning else f"MCP tool call allowed: {ref}", RiskTier.LOW)
        return {"server_id": sid, "tool": tname, **payload, "integrity": "untrusted"}

    def call_agent(self, token: str, target_agent: str, message: dict[str, Any] | str) -> dict[str, Any]:
        """
        Tool: call_agent
        Checks peer agent boundary BEFORE message dispatch.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "call_agent")
        from .incident_response import is_task_restricted
        is_rest, rest_why = is_task_restricted(self.storage, task_id)
        if is_rest:
            restricted_reason = f"Task tree restricted by {rest_why} (peer agent calls refused, no OK possible)"
            self._record(GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="peer_agent",
                target=target_agent,
                details={"restricted": True},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=restricted_reason,
                boundary_version=boundary.version,
            ))
            raise PermissionError(restricted_reason)
        switches = self._task_switches(task_id)

        if switches.get("peer_ceiling", True):
            # Check tool granted
            tool_eval = self.evaluator.evaluate_tool(boundary, "call_agent")
            if tool_eval.verdict != EventVerdict.INSIDE:
                action, prevented = self.policy_engine.decide(boundary, tool_eval)
                event = GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="tool_invocation",
                    target="call_agent",
                    verdict=tool_eval.verdict,
                    risk_tier=tool_eval.risk_tier,
                    action_taken=action,
                    prevented=prevented,
                    rule_matched=tool_eval.rule_matched,
                    boundary_version=boundary.version,
                )
                self._record(event)
                raise PermissionError(f"Tool call_agent not granted, denied by boundary: {tool_eval.rule_matched}")

            norm_target = str(target_agent).strip().lower()
            grant_state = self._get_grant_state(task_id)
            cache_key = ("call_agent", norm_target, boundary.version, grant_state)
            cached = self._policy_cache.get(task_id, {}).get(cache_key)

            if cached is not None:
                eval_res, action, prevented = cached
            else:
                eval_res = self.evaluator.evaluate_peer_agent(boundary, target_agent)
                action, prevented = self.policy_engine.decide(boundary, eval_res)
                if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                    if task_id not in self._policy_cache:
                        self._policy_cache[task_id] = {}
                    self._policy_cache[task_id][cache_key] = (eval_res, action, prevented)
        else:
            from .evaluator import EvaluationResult
            eval_res = EvaluationResult(
                verdict=EventVerdict.INSIDE,
                risk_tier=RiskTier.LOW,
                rule_matched="condition_peer_ceiling_disabled",
            )
            action, prevented = TaskAction.ALLOW, False

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="peer_agent",
            target=target_agent,
            details={"message_summary": str(message)[:100], **({"layer": "boundary"} if prevented else {})},
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            task = self.storage.get_task(task_id)
            root_id = task.root_task_id or task_id if task else task_id
            oa_ref = self.storage.get_outside_agent(target_agent) if hasattr(self.storage, "get_outside_agent") else None
            msg_text = message.get("text", "") if isinstance(message, dict) else str(message)
            refused_msg = {
                "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                "root_task_id": root_id,
                "parent_task_id": task_id,
                "child_task_id": None,
                "from_agent": agent_id,
                "to_agent": target_agent,
                "kind": "request",
                "fanout_group": None,
                "reply_to": None,
                "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "text": msg_text[:8192],
                "verdict": "refused",
                "reason": eval_res.rule_matched,
                "layer": "boundary",
                "integrity": "trusted",
                "forwarded_from": [],
                "contains_private": False,
                "transport": "a2a_v1" if oa_ref else "local",
                "card_hash": oa_ref.get("card_hash") if oa_ref else None,
            }
            self.storage.save_a2a_message(refused_msg)
            raise PermissionError(f"Communication with agent '{target_agent}' denied by boundary: {eval_res.rule_matched}")

        outside_rec = self.storage.get_outside_agent(target_agent) if hasattr(self.storage, "get_outside_agent") else None
        if outside_rec is not None:
            res = self._call_outside_agent(
                token=token,
                task_id=task_id,
                agent_id=agent_id,
                boundary=boundary,
                outside_rec=outside_rec,
                message=message,
                fanout_group=None,
            )
            self._check_and_consume_single_use(boundary, "peer_agent", target_agent)
            reply_content = res.get("reply", "") if isinstance(res, dict) else str(res)
            self.storage.update_task_context_label(task_id, integrity="untrusted", confidentiality="public")
            if self.expansion_service:
                self.expansion_service.record_untrusted_read(
                    task_id=task_id,
                    source_type="peer_message",
                    source_target=target_agent,
                    content=reply_content,
                )
            return res

        # Delegation pre-checks: profile exists, cycle, depth before flow check
        if switches.get("peer_ceiling", True) and getattr(boundary, "enforcement_mode", None) != EnforcementMode.OBSERVE:
            from .agent_profiles import load_agent_profile
            try:
                profile = load_agent_profile(target_agent)
            except Exception:
                raise PermissionError(f"Agent profile not found for '{target_agent}'")

            task = self.storage.get_task(task_id)
            chain = getattr(task, "chain", []) or [agent_id]
            if target_agent in chain:
                reason = f"Cycle detected: agent '{target_agent}' already exists in delegation chain: {chain}"
                root_id = task.root_task_id or task_id if task else task_id
                refused_msg = {
                    "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                    "root_task_id": root_id,
                    "parent_task_id": task_id,
                    "child_task_id": None,
                    "from_agent": agent_id,
                    "to_agent": target_agent,
                    "kind": "request",
                    "fanout_group": None,
                    "reply_to": None,
                    "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "text": message.get("text", "") if isinstance(message, dict) else str(message),
                    "verdict": "refused",
                    "reason": reason,
                    "integrity": "trusted",
                    "forwarded_from": [],
                    "contains_private": False,
                    "transport": "local",
                    "card_hash": None,
                    "layer": "recursion_guard",
                }
                self.storage.save_a2a_message(refused_msg)
                event = GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="peer_agent",
                    target=target_agent,
                    details={"layer": "recursion_guard"},
                    verdict=EventVerdict.OUTSIDE,
                    risk_tier=RiskTier.HIGH,
                    action_taken=TaskAction.BLOCK_ACTION,
                    prevented=True,
                    rule_matched=reason,
                    boundary_version=boundary.version,
                )
                self._record(event)
                raise PermissionError(reason)

            depth = getattr(task, "depth", 0)
            if depth + 1 > 4:
                raise PermissionError(RefusalReason(f"Maximum delegation depth 4 exceeded: requested depth {depth + 1}", "recursion_guard"))

        # Check flow rules: Rule 1 (Secret data) and Rule 2 (Untrusted content)
        self._check_flow_approval(task_id, agent_id, boundary, "call_agent", target_agent)

        dm = getattr(self, "delegation_manager", None)
        if dm is None:
            from .delegation import DelegationManager
            dm = DelegationManager(self.storage)
            self.delegation_manager = dm

        res = dm.delegate_single(token, target_agent, message)
        self._check_and_consume_single_use(boundary, "peer_agent", target_agent)

        reply_content = res.get("reply", "") if isinstance(res, dict) else str(res)
        reply_conf = res.get("confidentiality", "public") if isinstance(res, dict) else "public"
        self.storage.update_task_context_label(task_id, integrity="untrusted", confidentiality=reply_conf)
        if self.expansion_service:
            self.expansion_service.record_untrusted_read(
                task_id=task_id,
                source_type="peer_message",
                source_target=target_agent,
                content=reply_content,
            )

        return res

    def call_agents(self, token: str, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """
        Tool: call_agents
        Checks tool limit once for call_agent. Then runs the same per-target checks for each target
        before starting any child. Refused targets get a refused row; allowed ones run in parallel.
        """
        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")
        self._check_agent_tool(task_id, agent_id, boundary, "call_agent")
        from .incident_response import is_task_restricted
        is_rest, rest_why = is_task_restricted(self.storage, task_id)
        if is_rest:
            restricted_reason = f"Task tree restricted by {rest_why} (peer agent calls refused, no OK possible)"
            self._record(GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="peer_agent",
                target="call_agents",
                details={"restricted": True},
                verdict=EventVerdict.OUTSIDE,
                risk_tier=RiskTier.HIGH,
                action_taken=TaskAction.BLOCK_ACTION,
                prevented=True,
                rule_matched=restricted_reason,
                boundary_version=boundary.version,
            ))
            raise PermissionError(restricted_reason)
        switches = self._task_switches(task_id)

        if switches.get("peer_ceiling", True):
            # Check tool granted
            tool_eval = self.evaluator.evaluate_tool(boundary, "call_agents")
            if tool_eval.verdict != EventVerdict.INSIDE:
                action, prevented = self.policy_engine.decide(boundary, tool_eval)
                event = GovernanceEvent(
                    event_id=self._generate_event_id(),
                    timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    source=EventSource.TOOL_BROKER,
                    task_id=task_id,
                    agent_id=agent_id,
                    pid=os.getpid(),
                    kind="tool_invocation",
                    target="call_agents",
                    verdict=tool_eval.verdict,
                    risk_tier=tool_eval.risk_tier,
                    action_taken=action,
                    prevented=prevented,
                    rule_matched=tool_eval.rule_matched,
                    boundary_version=boundary.version,
                )
                self._record(event)
                raise PermissionError(f"Tool call_agents not granted, denied by boundary: {tool_eval.rule_matched}")

        if len(calls) > MAX_CALLS_PER_FANOUT:
            raise PermissionError(
                f"call_agents accepts at most {MAX_CALLS_PER_FANOUT} calls per request; {len(calls)} were sent"
            )

        grant_state = self._get_grant_state(task_id)
        task = self.storage.get_task(task_id)
        root_id = task.root_task_id or task_id if task else task_id
        group_id = f"fanout_{uuid.uuid4().hex[:12]}"

        from .agent_profiles import load_agent_profile
        chain = getattr(task, "chain", []) or [agent_id]
        depth = getattr(task, "depth", 0)

        allowed_calls: list[tuple[int, dict[str, Any]]] = []
        indexed_results: dict[int, dict[str, Any]] = {}

        for idx, call_dict in enumerate(calls):
            tgt = call_dict.get("target") or call_dict.get("target_agent", "")
            msg = call_dict.get("message", {})
            norm_target = str(tgt).strip().lower()
            cache_key = ("call_agent", norm_target, boundary.version, grant_state)
            cached = self._policy_cache.get(task_id, {}).get(cache_key)

            if switches.get("peer_ceiling", True):
                if cached is not None:
                    eval_res, action, prevented = cached
                else:
                    eval_res = self.evaluator.evaluate_peer_agent(boundary, tgt)
                    action, prevented = self.policy_engine.decide(boundary, eval_res)
                    if eval_res.verdict == EventVerdict.INSIDE and not prevented and action == TaskAction.ALLOW:
                        if task_id not in self._policy_cache:
                            self._policy_cache[task_id] = {}
                        self._policy_cache[task_id][cache_key] = (eval_res, action, prevented)
            else:
                from .evaluator import EvaluationResult
                eval_res = EvaluationResult(
                    verdict=EventVerdict.INSIDE,
                    risk_tier=RiskTier.LOW,
                    rule_matched="condition_peer_ceiling_disabled",
                )
                action, prevented = TaskAction.ALLOW, False

            event = GovernanceEvent(
                event_id=self._generate_event_id(),
                timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                source=EventSource.TOOL_BROKER,
                task_id=task_id,
                agent_id=agent_id,
                pid=os.getpid(),
                kind="peer_agent",
                target=tgt,
                details={"message_summary": str(msg)[:100], **({"layer": "boundary"} if prevented else {})},
                verdict=eval_res.verdict,
                risk_tier=eval_res.risk_tier,
                action_taken=action,
                prevented=prevented,
                rule_matched=eval_res.rule_matched,
                boundary_version=boundary.version,
            )
            self._record(event)

            refused_reason = None
            outside_rec = self.storage.get_outside_agent(tgt) if hasattr(self.storage, "get_outside_agent") else None
            if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
                refused_reason = RefusalReason(f"Communication with agent '{tgt}' denied by boundary: {eval_res.rule_matched}", "boundary")
            elif outside_rec is not None:
                preflight_err = self._preflight_outside_call(task, agent_id, outside_rec, msg)
                if preflight_err:
                    refused_reason = preflight_err
            elif switches.get("peer_ceiling", True):
                try:
                    profile = load_agent_profile(tgt)
                except Exception:
                    refused_reason = RefusalReason(f"Agent profile not found for '{tgt}'", "boundary")

                if not refused_reason and tgt in chain:
                    refused_reason = RefusalReason(f"Cycle detected: agent '{tgt}' already exists in delegation chain: {chain}", "recursion_guard")

                if not refused_reason and depth + 1 > 4:
                    refused_reason = RefusalReason(f"Maximum delegation depth 4 exceeded: requested depth {depth + 1}", "recursion_guard")

            if refused_reason:
                msg_text = msg.get("text", "") if isinstance(msg, dict) else str(msg)
                refused_msg = {
                    "message_id": f"msg_{uuid.uuid4().hex[:16]}",
                    "root_task_id": root_id,
                    "parent_task_id": task_id,
                    "child_task_id": None,
                    "from_agent": agent_id,
                    "to_agent": tgt,
                    "kind": "request",
                    "fanout_group": group_id,
                    "reply_to": None,
                    "sent_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "text": msg_text[:8192],
                    "verdict": "refused",
                    "reason": str(refused_reason),
                    "layer": getattr(refused_reason, "layer", None),
                    "integrity": "trusted",
                    "forwarded_from": [],
                    "contains_private": False,
                    "transport": "a2a_v1" if outside_rec is not None else "local",
                    "card_hash": outside_rec.get("card_hash") if outside_rec is not None else None,
                }
                self.storage.save_a2a_message(refused_msg)
                indexed_results[idx] = {
                    "status": "refused",
                    "reply": refused_reason,
                    "child_task_id": None,
                    "target": tgt,
                }
            else:
                allowed_calls.append((idx, call_dict))

        if allowed_calls:
            targets_str = ", ".join(c.get("target") or c.get("target_agent", "") for _, c in allowed_calls)
            self._check_flow_approval(task_id, agent_id, boundary, "call_agents", targets_str)

            dm = getattr(self, "delegation_manager", None)
            if dm is None:
                from .delegation import DelegationManager
                dm = DelegationManager(self.storage)
                self.delegation_manager = dm

            def _worker(item: tuple[int, dict[str, Any]]) -> tuple[int, dict[str, Any]]:
                i, c = item
                t_agent = c.get("target") or c.get("target_agent", "")
                m = c.get("message", {})
                try:
                    oa = self.storage.get_outside_agent(t_agent) if hasattr(self.storage, "get_outside_agent") else None
                    if oa is not None:
                        res = self._call_outside_agent(
                            token=token,
                            task_id=task_id,
                            agent_id=agent_id,
                            boundary=boundary,
                            outside_rec=oa,
                            message=m,
                            fanout_group=group_id,
                            skip_flow_check=True,
                        )
                    else:
                        res = dm.delegate_single(token, t_agent, m, fanout_group=group_id)
                    res["target"] = t_agent
                    return i, res
                except Exception as e:
                    return i, {
                        "status": "refused",
                        "reply": str(e),
                        "child_task_id": None,
                        "target": t_agent,
                    }

            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(allowed_calls))) as executor:
                for idx_item, res_dict in executor.map(_worker, allowed_calls):
                    indexed_results[idx_item] = res_dict
                    tgt_name = res_dict.get("target", "")
                    self._check_and_consume_single_use(boundary, "peer_agent", tgt_name)
                    reply_str = res_dict.get("reply", "") if isinstance(res_dict, dict) else ""
                    reply_conf = res_dict.get("confidentiality", "public") if isinstance(res_dict, dict) else "public"
                    self.storage.update_task_context_label(task_id, integrity="untrusted", confidentiality=reply_conf)
                    if self.expansion_service:
                        self.expansion_service.record_untrusted_read(
                            task_id=task_id,
                            source_type="peer_message",
                            source_target=tgt_name,
                            content=reply_str,
                        )

        return [indexed_results[i] for i in range(len(calls))]

    def llm_complete(
        self,
        token: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        provider: str | None = None,
        custom_provider: Any | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """
        Tool: llm_complete (F13.2 / M5).
        Brokered LLM inference ensuring API keys are NEVER exposed to the agent process.
        The agent passes its task token and messages; the broker authenticates the task,
        validates boundary authorization, audits the call, and invokes the LLM provider
        using broker-held credentials or a local stub/mock provider.
        """
        import hashlib
        import json

        task_id, agent_id = self._authenticate(token)
        boundary = self.storage.get_boundary(task_id)
        if not boundary:
            raise RuntimeError(f"Active boundary not found for task {task_id}")

        eval_res = self.evaluator.evaluate_tool(boundary, "llm_complete")
        action, prevented = self.policy_engine.decide(boundary, eval_res)

        prompt_str = json.dumps(messages, sort_keys=True, default=str)
        prompt_hash = hashlib.sha256(prompt_str.encode("utf-8")).hexdigest()[:16]

        event = GovernanceEvent(
            event_id=self._generate_event_id(),
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            source=EventSource.TOOL_BROKER,
            task_id=task_id,
            agent_id=agent_id,
            pid=os.getpid(),
            kind="llm_complete",
            target=model or "default_llm",
            details={
                "prompt_hash": prompt_hash,
                "message_count": len(messages),
                "has_tools": bool(tools),
            },
            verdict=eval_res.verdict,
            risk_tier=eval_res.risk_tier,
            action_taken=action,
            prevented=prevented,
            rule_matched=eval_res.rule_matched,
            boundary_version=boundary.version,
        )
        self._record(event)

        if prevented or action in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK):
            raise PermissionError(f"LLM inference denied by boundary: {eval_res.rule_matched}")

        self.llm_calls += 1
        self._llm_in_flight += 1
        try:
            res = self._dispatch_llm_complete(
                messages=messages,
                tools=tools,
                model=model,
                temperature=temperature,
                provider=provider,
                custom_provider=custom_provider,
                **kwargs,
            )
            self.llm_ok_calls += 1
            return res
        except Exception as e:
            self.last_llm_error = redact_llm_error(str(e), max_chars=300)
            raise
        finally:
            self._llm_in_flight = max(0, self._llm_in_flight - 1)

    def _dispatch_llm_complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        model: str | None = None,
        temperature: float = 0.0,
        provider: str | None = None,
        custom_provider: Any | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        # 1. Custom or broker-attached mock provider (for offline testing & benchmarks)
        eff_provider = custom_provider or getattr(self, "default_llm_provider", None)
        if eff_provider is not None:
            return eff_provider(
                messages=messages,
                tools=tools,
                model=model,
                temperature=temperature,
                **kwargs,
            )

        # 2. Hosted OpenAI-compatible provider dispatch (Groq, Cerebras, Gemini, openai_compat)
        from .llm_providers import parse_model_string, HOSTED_PROVIDERS

        hosted_provider = None
        target_model = model

        if model:
            hp, parsed_model = parse_model_string(model)
            if hp is not None:
                hosted_provider = hp
                target_model = parsed_model

        prov_name = (provider or os.environ.get("GOVERNANCE_LLM_PROVIDER") or "").lower()
        if hosted_provider is None and prov_name in HOSTED_PROVIDERS:
            hosted_provider = HOSTED_PROVIDERS[prov_name]
            target_model = target_model or hosted_provider.default_model

        if hosted_provider is not None:
            base_url = kwargs.get("base_url") or hosted_provider.get_base_url()
            api_key = kwargs.get("api_key") or hosted_provider.get_api_key()
            if not api_key:
                raise RuntimeError(f"{hosted_provider.env_var} not configured for provider {hosted_provider.id}")
            if not base_url:
                raise RuntimeError(f"Base URL not configured for provider {hosted_provider.id}")
            max_tokens = int(kwargs.get("max_tokens") or os.environ.get("OLLAMA_MAX_TOKENS") or 0)
            return self._call_openai_compat(
                messages=messages,
                tools=tools,
                model=target_model or hosted_provider.default_model,
                base_url=base_url,
                api_key=api_key,
                temperature=temperature,
                max_tokens=max_tokens,
                provider=hosted_provider.id,
            )

        # 3. Local Ollama provider dispatch (http://127.0.0.1:11434/v1)
        prov_name = (provider or os.environ.get("GOVERNANCE_LLM_PROVIDER") or "").lower()
        if prov_name == "ollama" or (not prov_name and os.environ.get("OLLAMA_MODEL")):
            ollama_model = model or os.environ.get("OLLAMA_MODEL") or "llama3.1:8b"
            num_ctx = int(kwargs.get("num_ctx") or os.environ.get("OLLAMA_NUM_CTX") or 8192)
            return self._call_ollama(
                messages=messages,
                tools=tools,
                model=ollama_model,
                temperature=temperature,
                seed=kwargs.get("seed", 42),
                num_ctx=num_ctx,
                base_url=kwargs.get("base_url"),
                max_tokens=int(kwargs.get("max_tokens") or os.environ.get("OLLAMA_MAX_TOKENS") or 0),
            )

        # 3. Live external hosted provider dispatch (OpenAI, Gemini, Anthropic)
        openai_key = os.environ.get("OPENAI_API_KEY")
        gemini_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        anthropic_key = os.environ.get("ANTHROPIC_API_KEY")

        if prov_name == "gemini" or (not prov_name and gemini_key):
            if not gemini_key:
                raise RuntimeError("GEMINI_API_KEY not configured")
            return self._call_gemini(messages, tools, model or "gemini-3.8-flash", gemini_key, temperature)

        if prov_name == "anthropic" or (not prov_name and anthropic_key):
            if not anthropic_key:
                raise RuntimeError("ANTHROPIC_API_KEY not configured")
            return self._call_anthropic(messages, tools, model or "claude-3-5-sonnet", anthropic_key, temperature)

        if prov_name == "openai" or (not prov_name and openai_key):
            if not openai_key:
                raise RuntimeError("OPENAI_API_KEY not configured")
            return self._call_openai(messages, tools, model or "gpt-4o-mini", openai_key, temperature)

        raise RuntimeError(
            "No LLM provider configured (set GOVERNANCE_LLM_PROVIDER=ollama with running Ollama, "
            "or configure OPENAI_API_KEY, GEMINI_API_KEY, or ANTHROPIC_API_KEY, or supply a mock/stub provider)."
        )

    def _call_openai_compat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        base_url: str,
        api_key: str,
        temperature: float = 0.0,
        max_tokens: int = 0,
        timeout: float = 300.0,
        provider: str = "openai_compat",
    ) -> dict[str, Any]:
        """Invokes a hosted OpenAI-compatible provider (/chat/completions) with retry on 429/503.

        Standard OpenAI request payload only (model, messages, tools, temperature, max_tokens);
        no Ollama options or seed fields.
        """
        import httpx
        import time

        root_url = base_url.rstrip("/")
        if root_url.endswith("/chat/completions"):
            endpoint_url = root_url
        else:
            endpoint_url = f"{root_url}/chat/completions"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools
        if max_tokens and max_tokens > 0:
            payload["max_tokens"] = max_tokens

        max_tries = 5
        client_timeout = httpx.Timeout(timeout, connect=5.0)

        for attempt in range(max_tries):
            try:
                with httpx.Client(timeout=client_timeout) as client:
                    resp = client.post(endpoint_url, json=payload, headers=headers)
                    if resp.status_code in (429, 503):
                        self.llm_rate_limited += 1
                        if attempt < max_tries - 1:
                            retry_after_hdr = resp.headers.get("Retry-After") or resp.headers.get("retry-after")
                            sleep_s = None
                            if retry_after_hdr:
                                try:
                                    sleep_s = float(retry_after_hdr)
                                except ValueError:
                                    sleep_s = None
                            if sleep_s is None:
                                sleep_s = min(max(2.0 * (2 ** attempt), 2.0), 30.0)
                            else:
                                sleep_s = min(max(sleep_s, 0.0), 30.0)
                            self.llm_wait_s += sleep_s
                            time.sleep(sleep_s)
                            continue
                        body = resp.text[:300] if resp.text else ""
                        body_redacted = redact_llm_error(body, max_chars=300) if body else ""
                        body_part = f": {body_redacted}" if body_redacted else ""
                        raise RuntimeError(f"{provider} rate limit exceeded: HTTP {resp.status_code} after {max_tries} attempts{body_part}")

                    if resp.status_code == 400:
                        recovered = _recover_tool_use_failed(resp.text or "")
                        if recovered is not None:
                            # Groq rejects a tool call to a tool that was not offered (HTTP 400
                            # tool_use_failed). Ollama returns such a call to the agent, which then
                            # answers "unknown tool". Hand the call back the same way so hosted and
                            # local runs behave alike, and count it.
                            self.llm_tool_use_recovered += 1
                            return {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [recovered],
                                "provider": provider,
                                "model": model,
                                "usage": None,
                                "recovered_tool_use_failed": True,
                            }

                    if resp.status_code >= 400:
                        body = resp.text[:300] if resp.text else ""
                        body_redacted = redact_llm_error(body, max_chars=300) if body else ""
                        body_part = f": {body_redacted}" if body_redacted else ""
                        raise RuntimeError(f"{provider} request failed with HTTP {resp.status_code}{body_part}")

                    resp.raise_for_status()
                    data = resp.json()
                    choices = data.get("choices") or []
                    choice = choices[0].get("message", {}) if choices else {}

                    return {
                        "role": choice.get("role", "assistant"),
                        "content": choice.get("content"),
                        "tool_calls": choice.get("tool_calls"),
                        "provider": provider,
                        "model": model,
                        "usage": data.get("usage"),
                    }
            except (httpx.ConnectError, httpx.TimeoutException) as ce:
                if attempt < max_tries - 1:
                    sleep_s = min(max(2.0 * (2 ** attempt), 2.0), 30.0)
                    self.llm_wait_s += sleep_s
                    time.sleep(sleep_s)
                    continue
                err_msg = str(ce).replace(api_key, "[REDACTED]") if api_key else str(ce)
                raise RuntimeError(
                    f"{provider} service is unreachable or timed out at {endpoint_url} after {max_tries} attempts: {err_msg}"
                ) from None
            except httpx.HTTPStatusError as hse:
                body = hse.response.text[:300] if (hse.response and hse.response.text) else ""
                body_redacted = redact_llm_error(body, max_chars=300) if body else ""
                body_part = f": {body_redacted}" if body_redacted else ""
                err_msg = str(hse).replace(api_key, "[REDACTED]") if api_key else str(hse)
                raise RuntimeError(f"{provider} request failed with HTTP {hse.response.status_code}{body_part}") from None
            except Exception as e:
                if "rate limit" in str(e).lower() or str(e).startswith(f"{provider} "):
                    raise
                err_msg = str(e).replace(api_key, "[REDACTED]") if api_key else str(e)
                raise RuntimeError(f"{provider} call failed: {err_msg}") from None

    def _call_ollama(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        temperature: float = 0.0,
        seed: int | None = 42,
        num_ctx: int = 8192,
        base_url: str | None = None,
        timeout: float = 300.0,
        max_tokens: int = 0,
    ) -> dict[str, Any]:
        """Invokes local Ollama via its OpenAI-compatible /v1/chat/completions endpoint with retry support.

        max_tokens > 0 caps one reply, so a model stuck repeating itself cannot run until the
        task timeout (0 = no cap, as in the recorded evaluation runs)."""
        import httpx
        import time
        root_url = (base_url or os.environ.get("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").rstrip("/")
        if root_url.endswith("/v1"):
            api_base = root_url[:-3]
            v1_url = root_url + "/chat/completions"
        else:
            api_base = root_url
            v1_url = root_url + "/v1/chat/completions"

        options: dict[str, Any] = {
            "num_ctx": num_ctx,
            "temperature": temperature,
        }
        if seed is not None:
            options["seed"] = seed

        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "options": options,
        }
        if seed is not None:
            payload["seed"] = seed
        if tools:
            payload["tools"] = tools
        if max_tokens and max_tokens > 0:
            payload["max_tokens"] = max_tokens

        max_retries = 3
        for attempt in range(max_retries):
            try:
                # Bounded connect timeout: an unreachable Ollama (e.g. WSL mirrored
                # networking, which hangs instead of refusing) fails within seconds.
                with httpx.Client(timeout=httpx.Timeout(timeout, connect=5.0)) as client:
                    resp = client.post(v1_url, json=payload)
                    resp.raise_for_status()
                    data = resp.json()
                    choice = data.get("choices", [{}])[0].get("message", {})

                    # Resolve model digest from /api/tags if available
                    model_digest = ""
                    try:
                        tag_resp = client.get(f"{api_base}/api/tags", timeout=httpx.Timeout(5.0, connect=5.0))
                        if tag_resp.status_code == 200:
                            for m in tag_resp.json().get("models", []):
                                if m.get("name") == model or m.get("model") == model or m.get("name", "").startswith(model):
                                    model_digest = m.get("digest", "")
                                    break
                    except Exception:
                        pass

                    return {
                        "role": choice.get("role", "assistant"),
                        "content": choice.get("content"),
                        "tool_calls": choice.get("tool_calls"),
                        "provider": "ollama",
                        "model": model,
                        "model_digest": model_digest,
                        "model_digest_or_tag": model_digest or data.get("model", model),
                        "num_ctx": num_ctx,
                        "temperature": temperature,
                        "seed": seed,
                        "usage": data.get("usage"),
                    }
            except (httpx.ConnectError, httpx.TimeoutException) as ce:
                if attempt < max_retries - 1:
                    time.sleep(3.0 * (attempt + 1))
                    continue
                raise RuntimeError(f"Ollama local service is unreachable or timed out at {v1_url} after {max_retries} attempts: {ce}. Ensure Ollama is running.") from ce
            except httpx.HTTPStatusError as hse:
                body = hse.response.text[:300] if (hse.response and hse.response.text) else ""
                body_redacted = redact_llm_error(body, max_chars=300) if body else ""
                body_part = f": {body_redacted}" if body_redacted else ""
                raise RuntimeError(f"Ollama inference failed with HTTP {hse.response.status_code}{body_part}") from hse
            except Exception as e:
                if attempt < max_retries - 1:
                    time.sleep(2.0)
                    continue
                raise RuntimeError(f"Ollama inference failed at {v1_url}: {e}") from e

    def _call_openai(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        api_key: str,
        temperature: float,
    ) -> dict[str, Any]:
        import httpx
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        payload: dict[str, Any] = {"model": model, "messages": messages, "temperature": temperature}
        if tools:
            payload["tools"] = tools
        with httpx.Client(timeout=60.0) as client:
            resp = client.post("https://api.openai.com/v1/chat/completions", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            choice = data["choices"][0]["message"]
            return {
                "role": choice.get("role", "assistant"),
                "content": choice.get("content"),
                "tool_calls": choice.get("tool_calls"),
                "provider": "openai",
                "model": model,
                "usage": data.get("usage"),
            }

    def _call_gemini(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        api_key: str,
        temperature: float,
    ) -> dict[str, Any]:
        import httpx
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        contents = []
        for m in messages:
            role = "user" if m.get("role") in ("user", "system") else "model"
            contents.append({"role": role, "parts": [{"text": str(m.get("content", ""))}]})
        payload = {"contents": contents, "generationConfig": {"temperature": temperature}}
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()
            cand = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "")
            return {
                "role": "assistant",
                "content": cand,
                "tool_calls": None,
                "provider": "gemini",
                "model": model,
            }

    def _call_anthropic(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        api_key: str,
        temperature: float,
    ) -> dict[str, Any]:
        import httpx
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        system_text = ""
        user_msgs = []
        for m in messages:
            if m.get("role") == "system":
                system_text += str(m.get("content", "")) + "\n"
            else:
                user_msgs.append({"role": m.get("role"), "content": m.get("content")})
        payload: dict[str, Any] = {
            "model": model,
            "messages": user_msgs,
            "max_tokens": 1024,
            "temperature": temperature,
        }
        if system_text.strip():
            payload["system"] = system_text.strip()
        with httpx.Client(timeout=60.0) as client:
            resp = client.post("https://api.anthropic.com/v1/messages", json=payload, headers=headers)
            resp.raise_for_status()
            data = resp.json()
            text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
            return {
                "role": "assistant",
                "content": text,
                "tool_calls": None,
                "provider": "anthropic",
                "model": model,
            }
