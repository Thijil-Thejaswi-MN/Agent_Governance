"""INC-1a tests: incidents, versioned response policy, whole-tree freeze, holding, and response ladder."""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from demo.security_monitor.app.gateway.server import create_app
from demo.security_monitor.app.governance import api as gov_api
from demo.security_monitor.app.governance import delegation as delegation_mod
from demo.security_monitor.app.governance import incident_response as ir_mod
from demo.security_monitor.app.governance import launcher as launcher_mod
from demo.security_monitor.app.governance import agent_profiles
from demo.security_monitor.app.governance.broker import ToolBroker
from demo.security_monitor.app.governance.delegation_token import (
    compute_intent_hash,
    compute_token_hash,
    mint_delegation_token,
    normalize_scope,
    verify_chain_tokens,
)
from demo.security_monitor.app.governance.expansion import ExpansionService
from demo.security_monitor.app.governance.intake import TaskIntakeService
from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec, default_workspace_base
from demo.security_monitor.app.governance.mcp_gateway import MCPGateway, set_gateway
from demo.security_monitor.app.governance.mcp_tools import CHANGED_REASON, MCPServerRegistry
from demo.security_monitor.app.governance.models import (
    EventSource,
    EventVerdict,
    ExpansionRequest,
    ExpansionStatus,
    GovernanceEvent,
    RiskTier,
    TaskAction,
)
from demo.security_monitor.app.governance.os_layer import cgroup_ctl
from demo.security_monitor.app.governance.receipt import build_receipt, verify_receipt
from demo.security_monitor.app.governance.storage import GovernanceStorage


IS_LINUX = os.name == "posix" and os.uname().sysname == "Linux"
linux_only = pytest.mark.skipif(not IS_LINUX, reason="OS-layer tests require Linux")
needs_scope = pytest.mark.os_layer
MCP_NOTES_SERVER = Path(__file__).resolve().parents[2] / "mcp_servers" / "notes_server.py"

ADMIN_HDR = {"X-Operator-Token": "tok_inc_admin"}
SEC_HDR = {"X-Operator-Token": "tok_inc_sec"}
DEV_HDR = {"X-Operator-Token": "tok_inc_dev"}
DEV_OTHER_HDR = {"X-Operator-Token": "tok_inc_dev_other"}
AUD_HDR = {"X-Operator-Token": "tok_inc_aud"}


@pytest.fixture
def isolated_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "gov_inc.db"
    receipts_dir = tmp_path / "receipts"
    receipts_dir.mkdir(parents=True, exist_ok=True)
    users_file = tmp_path / "users.json"
    users_file.write_text(
        json.dumps([
            {
                "name": "sec_sam",
                "role": "security_reviewer",
                "team": "sec",
                "token_sha256": hashlib.sha256(SEC_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
            {
                "name": "dev_bob",
                "role": "developer",
                "team": "alpha",
                "token_sha256": hashlib.sha256(DEV_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
            {
                "name": "dev_other",
                "role": "developer",
                "team": "beta",
                "token_sha256": hashlib.sha256(DEV_OTHER_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
            {
                "name": "aud_amy",
                "role": "auditor",
                "team": "audit",
                "token_sha256": hashlib.sha256(AUD_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
        ]),
        encoding="utf-8",
    )
    monkeypatch.setenv("GOVERNANCE_DB_PATH", str(db_path))
    monkeypatch.setenv("RECEIPTS_DIR", str(receipts_dir))
    monkeypatch.setenv("GOVERNANCE_OPERATOR_TOKEN", ADMIN_HDR["X-Operator-Token"])
    monkeypatch.setenv("GOVERNANCE_OPERATOR_NAME", "admin_alice")
    monkeypatch.setenv("GOVERNANCE_USERS_FILE", str(users_file))

    storage = GovernanceStorage(db_path)
    monkeypatch.setattr(gov_api, "get_storage", lambda: storage)
    with gov_api._sessions_lock:
        gov_api._sessions.clear()
        gov_api._session_users.clear()

    gw = MCPGateway(storage, idle_s=60.0, session_max_s=120.0)
    set_gateway(gw)
    app = create_app()
    client = TestClient(app)
    try:
        yield storage, client
    finally:
        gw.shutdown()
        set_gateway(None)


def _cleanup_launch(res: Any) -> None:
    shutil.rmtree(res.workspace, ignore_errors=True)
    shutil.rmtree(res.control_dir, ignore_errors=True)
    res.receipt_path.unlink(missing_ok=True)


def _submit_task(
    storage: GovernanceStorage,
    prompt: str,
    agent_id: str = "planner",
    ws: str = "/tmp/ws",
    *,
    condition: str = "C",
    owner: str | None = None,
    team: str | None = None,
    parent_task_id: str | None = None,
    root_task_id: str | None = None,
    depth: int = 0,
    chain: list[str] | None = None,
    tools: list[str] | None = None,
) -> tuple[Any, Any]:
    task, boundary = TaskIntakeService(storage).submit_task(
        prompt, agent_id, ws, owner=owner, team=team
    )
    task.condition = condition
    task.parent_task_id = parent_task_id
    task.root_task_id = root_task_id or task.task_id
    task.depth = depth
    if chain:
        task.chain = list(chain)
    storage.save_task(task)
    if tools is not None:
        boundary.tools = list(tools)
        storage.save_boundary(boundary)
    return task, boundary


def _record_blocked_evt(
    storage: GovernanceStorage,
    task_id: str | None,
    *,
    kind: str = "file_read",
    target: str = "input/secret.txt",
    rule: str = "outside boundary",
    agent_id: str = "agent_a",
    details: dict[str, Any] | None = None,
) -> GovernanceEvent:
    ev = GovernanceEvent(
        event_id=f"evt_test_{os.urandom(6).hex()}",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source=EventSource.TOOL_BROKER,
        task_id=task_id,
        agent_id=agent_id,
        pid=os.getpid(),
        kind=kind,
        target=target,
        details=details or {},
        verdict=EventVerdict.OUTSIDE,
        risk_tier=RiskTier.HIGH,
        action_taken=TaskAction.BLOCK_ACTION,
        prevented=True,
        rule_matched=rule,
    )
    storage.record_event(ev)
    return ev


# ---------------------------------------------------------------------------
# 1 & 2. Whole-tree freeze + 2s hold + evidence + fail-closed 409 + resume->restrict
# ---------------------------------------------------------------------------

@linux_only
@needs_scope
def test_whole_tree_freeze_hold_evidence_and_fail_closed_409(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_api
) -> None:
    storage, client = isolated_api
    monkeypatch.setattr(launcher_mod, "INCIDENT_HOLD_S", 2.0)

    ws_base = default_workspace_base()
    receipts_dir = tmp_path / "receipts"
    ws_base.mkdir(parents=True, exist_ok=True)
    receipts_dir.mkdir(parents=True, exist_ok=True)

    orig_loader = agent_profiles.load_agent_profile

    def patched_profile(aid: str) -> dict[str, Any]:
        prof = copy.deepcopy(orig_loader(aid))
        if aid == "researcher":
            prof["runner"] = {
                "provider": "scripted",
                "steps": [
                    {"tool": "call_agent", "args": {"target_agent": "budget", "message": {"text": "work"}}},
                    {"final": "mid_done"},
                ],
            }
            prof["ceiling"] = {
                "files_read": ["input/*"],
                "files_write": ["output/*"],
                "network": [],
                "peer_agents": ["budget"],
                "tools": ["read_file", "write_file", "run_command", "call_agent"],
            }
        elif aid == "budget":
            prof["runner"] = {
                "provider": "scripted",
                "steps": [
                    {"tool": "run_command", "args": {"command": "sleep 20"}},
                    {"final": "leaf_done"},
                ],
            }
            prof["ceiling"] = {
                "files_read": ["input/*"],
                "files_write": ["output/*"],
                "network": [],
                "peer_agents": [],
                "tools": ["read_file", "write_file", "run_command"],
            }
        return prof

    monkeypatch.setattr(agent_profiles, "load_agent_profile", patched_profile)
    monkeypatch.setattr(delegation_mod, "load_agent_profile", patched_profile)

    steps = [
        {"tool": "call_agent", "args": {"target_agent": "researcher", "message": {"text": "delegate"}}},
        {"final": "root_done"},
    ]
    spec = TaskSpec(
        prompt="Delegate 3 levels deep and verify tree freeze.",
        agent_id="m6_agent",
        requester="alice",
        condition="C",
        enforcement_mode="ENFORCE",
        llm={"provider": "scripted", "steps": steps},
        peer_agents=["researcher", "budget"],
        declared_tools=["call_agent", "run_command", "read_file", "write_file"],
        files_read=["input/*"],
        output_targets=["output/*"],
        timeout_s=30.0,
        freeze_timeout_s=0.5,
    )
    lc = TaskLauncher(storage, workspace_base=ws_base, receipts_dir=receipts_dir)

    root_box: dict[str, Any] = {}

    def _run_root() -> None:
        try:
            root_box["res"] = lc.run(spec)
        except Exception as exc:  # pragma: no cover - surfaced by assertion below
            root_box["err"] = repr(exc)

    t = threading.Thread(target=_run_root, daemon=True)
    t.start()

    # Wait until all 3 tasks (root, researcher, budget) are live AND leaf is executing sleep 20.
    root_tid: str | None = None
    tree_launchers: list[Any] = []
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if "err" in root_box or "res" in root_box:
            break
        root_tid = lc.live.get("task_id")
        if root_tid:
            tree_launchers = ir_mod.get_live_launchers_for_tree(storage, root_tid)
            if len(tree_launchers) >= 3 and any(
                x is not lc
                and not x.child_launchers
                and x.live.get("cgroup")
                and x.live.get("rpc")
                and x.live["rpc"].call_counts.get("run_command_check")
                and cgroup_ctl.cgroup_pids(x.live["cgroup"])
                for x in tree_launchers
            ):
                break
        time.sleep(0.05)

    assert not root_box.get("err"), root_box.get("err")
    early_msg = ""
    if "res" in root_box:
        early_msg = f" early_res={root_box['res'].shim_result} msgs={storage.get_a2a_messages(root_tid) if root_tid else []}"
    assert root_tid is not None and len(tree_launchers) >= 3, (
        f"expected 3 live tasks, got {len(tree_launchers)}{early_msg}"
    )
    leaf_lc = next(x for x in tree_launchers if x.live.get("task_id") != root_tid and not x.child_launchers)
    mid_lc = next(x for x in tree_launchers if x is not lc and x is not leaf_lc)
    leaf_tid = leaf_lc.live["task_id"]

    # Create a pending OK on root so we verify tree freeze expires it.
    now_iso_root = datetime.datetime.now(datetime.timezone.utc).isoformat()
    exp_req = ExpansionRequest(
        request_id="exp_root_hold_1",
        task_id=root_tid,
        agent_id="m6_agent",
        resource_type="file_read",
        resource_target="input/extra.txt",
        justification="need extra",
        baseline_risk_tier=RiskTier.MEDIUM,
        effective_risk_tier=RiskTier.MEDIUM,
        requested_at=now_iso_root,
        created_at=now_iso_root,
        status=ExpansionStatus.PENDING,
    )
    storage.save_expansion_request(exp_req)

    # Trigger fail-closed freeze from the leaf task (broker_socket_died).
    leaf_lc.live["rpc"].stop()

    # Wait briefly for whole-tree freeze + incident creation.
    inc = None
    wait_dead = time.monotonic() + 10.0
    while time.monotonic() < wait_dead:
        inc = ir_mod.get_open_incident(storage, f"task_tree:{root_tid}")
        # handle_tree_freeze opens the incident first and adds the evidence entry right after
        # (it reads /proc and the cgroups), so wait for both before checking.
        if inc and inc.get("response_level") == "freeze" and any(
            e.get("kind") == "evidence" for e in storage.get_incident_timeline(inc["incident_id"])
        ):
            break
        time.sleep(0.05)

    assert inc is not None, (
        f"Expected fail-closed incident; root={root_tid} leaf={leaf_tid} "
        f"leaf_cond={leaf_lc.live.get('condition')!r} leaf_req={leaf_lc.live.get('requester')!r} "
        f"leaf_freeze={leaf_lc.freeze_events!r} root_freeze={lc.freeze_events!r} "
        f"rpc_alive={leaf_lc.live['rpc'].is_alive()} cases={storage.list_incident_cases()}"
    )
    assert inc["fail_closed"] is True
    assert inc["origin_task_id"] == leaf_tid
    assert inc["trigger_to_frozen_ms"] is not None
    assert inc["response_level"] == "freeze"

    # Every cgroup in the 3-level tree must be frozen right now.
    for member in (lc, mid_lc, leaf_lc):
        cg = member.live.get("cgroup")
        assert cg and cgroup_ctl.is_frozen(cg), f"expected {member.live.get('task_id')} cgroup frozen"

    # Pending OK on the tree is expired.
    refreshed_exp = storage.get_expansion_request(exp_req.request_id)
    assert refreshed_exp is not None and refreshed_exp.status == ExpansionStatus.EXPIRED

    # Resuming a fail-closed freeze MUST return 409 Conflict.
    r409 = client.post(
        f"/api/governance/incidents/{inc['incident_id']}/response",
        json={"level": "restrict", "reason": "attempt resume"},
        headers=ADMIN_HDR,
    )
    assert r409.status_code == 409, r409.text

    # Evidence (/proc + cgroup + last events) is recorded on the timeline.
    detail_resp = client.get(f"/api/governance/incidents/{inc['incident_id']}", headers=ADMIN_HDR).json()
    assert detail_resp["can_resume"] is False
    assert len(detail_resp["evidence"]) >= 3
    assert any(e["kind"] == "evidence" for e in detail_resp["timeline"])

    # Wait for patched 2.0s hold to end and verify hold-ended termination + receipts.
    t.join(timeout=20.0)
    assert not t.is_alive(), "Frozen tree did not terminate after INCIDENT_HOLD_S=2.0"
    res = root_box["res"]
    try:
        assert res.aborted or res.receipt["termination"]["reason"] in ("hold time ended", "agent_exited")
        assert inc["incident_id"] in (res.receipt.get("incidents") or [])
        v_ok, v_details, *_ = verify_receipt(res.receipt)
        assert v_ok, v_details
        inc_after = storage.get_incident(inc["incident_id"])
        assert inc_after["response_level"] == "terminate"
    finally:
        _cleanup_launch(res)


@linux_only
@needs_scope
def test_manual_freeze_resume_to_restrict_allows_workspace_blocks_egress_no_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, isolated_api
) -> None:
    storage, client = isolated_api
    ws_base = default_workspace_base()
    receipts_dir = tmp_path / "receipts"
    ws_base.mkdir(parents=True, exist_ok=True)
    receipts_dir.mkdir(parents=True, exist_ok=True)

    steps = [
        {"tool": "run_command", "args": {"command": "sleep 2"}},
        {"tool": "read_file", "args": {"path": "input/hello.txt"}},
        {"tool": "write_file", "args": {"path": "output/out.txt", "content": "kept_inside"}},
        {"tool": "http_post", "args": {"url": "http://example.com/hook", "data": "exfil"}},
        {"final": "done_after_resume"},
    ]
    spec = TaskSpec(
        prompt="Read input, write output, then try http_post.",
        agent_id="m6_agent",
        requester="alice",
        condition="C",
        enforcement_mode="ENFORCE",
        llm={"provider": "scripted", "steps": steps},
        inputs={"input/hello.txt": "hello world"},
        declared_tools=["run_command", "read_file", "write_file", "http_post"],
        files_read=["input/hello.txt"],
        output_targets=["output/out.txt"],
        network=["example.com:80"],
        timeout_s=30.0,
        freeze_timeout_s=1.0,
    )
    lc = TaskLauncher(storage, workspace_base=ws_base, receipts_dir=receipts_dir)

    box: dict[str, Any] = {}

    def _run_box() -> None:
        try:
            box["res"] = lc.run(spec)
        except Exception as exc:  # pragma: no cover
            box["err"] = repr(exc)

    t = threading.Thread(target=_run_box, daemon=True)
    t.start()

    tid: str | None = None
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if "err" in box:
            break
        tid = lc.live.get("task_id")
        if tid and lc.live.get("cgroup") and cgroup_ctl.cgroup_pids(lc.live["cgroup"]):
            break
        time.sleep(0.05)
    assert not box.get("err"), box.get("err")
    assert tid is not None and lc.live.get("cgroup")

    # Open manual freeze incident.
    r_create = client.post(
        "/api/governance/incidents",
        json={
            "subject_kind": "task_tree",
            "subject_id": tid,
            "title": "Manual inspection freeze",
            "severity": "high",
            "level": "freeze",
            "reason": "operator freeze for test",
        },
        headers=ADMIN_HDR,
    )
    assert r_create.status_code == 200, r_create.text
    inc_id = r_create.json()["incident"]["incident_id"]
    assert cgroup_ctl.is_frozen(lc.live["cgroup"]) is True

    # Cannot jump directly from freeze -> observe (409).
    r_obs = client.post(
        f"/api/governance/incidents/{inc_id}/response",
        json={"level": "observe", "reason": "skip restrict"},
        headers=ADMIN_HDR,
    )
    assert r_obs.status_code == 409

    # Resume freeze -> restrict.
    r_res = client.post(
        f"/api/governance/incidents/{inc_id}/response",
        json={"level": "restrict", "reason": "resume under restrict"},
        headers=ADMIN_HDR,
    )
    assert r_res.status_code == 200, r_res.text
    assert r_res.json()["incident"]["response_level"] == "restrict"
    assert cgroup_ctl.is_frozen(lc.live["cgroup"]) is False

    # Task detail reflects open incident banner state.
    td = client.get(f"/api/governance/tasks/{tid}", headers=ADMIN_HDR).json()
    assert td["task"]["open_incident"]["incident_id"] == inc_id

    t.join(timeout=20.0)
    assert not t.is_alive()
    res = box["res"]
    try:
        assert (res.workspace / "output" / "out.txt").read_text(encoding="utf-8") == "kept_inside"
        exps = storage.list_expansion_requests(task_id=tid)
        assert exps == [], f"No OK should be created under restrict, got {exps}"
        evts = storage.get_events_for_task(tid)
        assert any(e.kind == "network_egress" and e.prevented for e in evts)

        # Even approve_all on Broker directly cannot let http_post through while restricted.
        ok_called = []
        exp_svc = ExpansionService(storage, user_approval_hook=lambda r: ok_called.append(r.request_id) or True)
        b_check = ToolBroker(storage, expansion_service=exp_svc)
        tok = "gov_tok_after_res"
        storage.save_token(tok, tid, "planner")
        with pytest.raises(PermissionError, match="no OK possible"):
            b_check.http_post(tok, "http://example.com/hook", "data")
        assert ok_called == []
    finally:
        storage.revoke_token("gov_tok_after_res")
        _cleanup_launch(res)


# ---------------------------------------------------------------------------
# 3 & 4. Repeated refusals grouping, single open incident, roles, monotonicity
# ---------------------------------------------------------------------------

def test_three_refusals_open_one_incident_and_fourth_appends(isolated_api) -> None:
    storage, _ = isolated_api
    task, _ = _submit_task(storage, "Work", "planner", "/tmp/ws", condition="C")
    for i in range(2):
        _record_blocked_evt(storage, task.task_id, target=f"secret_{i}.txt")
    assert ir_mod.get_open_incident(storage, f"task_tree:{task.task_id}") is None

    _record_blocked_evt(storage, task.task_id, target="secret_2.txt")
    inc = ir_mod.get_open_incident(storage, f"task_tree:{task.task_id}")
    assert inc is not None
    assert inc["severity"] == "medium"
    assert inc["response_level"] == "restrict"

    # 4th refusal attaches to the same incident, never opens a second one.
    _record_blocked_evt(storage, task.task_id, target="secret_3.txt")
    cases = storage.list_incident_cases(subject_kind="task_tree")
    open_for_tree = [c for c in cases if c["subject_id"] == task.task_id and c["status"] in ir_mod.OPEN_STATUSES]
    assert len(open_for_tree) == 1
    tl = storage.get_incident_timeline(inc["incident_id"])
    assert any("secret_3.txt" in (e.get("summary") or "") for e in tl)


def test_roles_monotonicity_policy_and_reason_validation(isolated_api) -> None:
    storage, client = isolated_api
    task, _ = _submit_task(storage, "Work", "planner", "/tmp/ws", condition="C", owner="dev_bob", team="alpha")

    r = client.post(
        "/api/governance/incidents",
        json={
            "subject_kind": "task_tree",
            "subject_id": task.task_id,
            "title": "Test incident",
            "severity": "high",
            "level": "restrict",
            "reason": "triage",
        },
        headers=ADMIN_HDR,
    )
    assert r.status_code == 200
    inc_id = r.json()["incident"]["incident_id"]

    # Automated event cannot lower response level below restrict.
    inc2 = ir_mod.open_or_raise_incident(
        storage,
        subject_kind="task_tree",
        subject_id=task.task_id,
        title="Lower trigger",
        severity="low",
        level="observe",
        actor="policy:label_ceiling_sends_out",
        summary="label warning",
    )
    assert inc2["incident_id"] == inc_id
    assert inc2["response_level"] == "restrict"
    assert inc2["severity"] == "high"

    # Auditor cannot mutate.
    assert client.post(f"/api/governance/incidents/{inc_id}/note", json={"text": "hi"}, headers=AUD_HDR).status_code == 403
    assert client.put("/api/governance/incidents/policy", json={"policy": {"rules": []}, "reason": "no"}, headers=AUD_HDR).status_code == 403

    # Developer can only view own task_tree, cannot mutate.
    assert client.get(f"/api/governance/incidents/{inc_id}", headers=DEV_HDR).status_code == 200
    assert client.post(f"/api/governance/incidents/{inc_id}/acknowledge", json={}, headers=DEV_HDR).status_code == 403
    assert client.get(f"/api/governance/incidents/{inc_id}", headers=DEV_OTHER_HDR).status_code == 404

    # Security reviewer can acknowledge, assign, note, raise level, but cannot lower level or edit policy.
    assert client.post(f"/api/governance/incidents/{inc_id}/acknowledge", json={}, headers=SEC_HDR).status_code == 200
    assert client.post(f"/api/governance/incidents/{inc_id}/assign", json={"assignee": "sec_sam"}, headers=SEC_HDR).status_code == 200
    assert client.post(f"/api/governance/incidents/{inc_id}/note", json={"text": "investigating"}, headers=SEC_HDR).status_code == 200
    assert client.post(f"/api/governance/incidents/{inc_id}/response", json={"level": "restrict", "reason": ""}, headers=SEC_HDR).status_code == 422
    assert client.post(f"/api/governance/incidents/{inc_id}/response", json={"level": "observe", "reason": "lower"}, headers=SEC_HDR).status_code == 403
    assert client.put("/api/governance/incidents/policy", json={"policy": {"rules": []}, "reason": "no"}, headers=SEC_HDR).status_code == 403

    # Admin can lower level & update policy with audit trail.
    r_low = client.post(
        f"/api/governance/incidents/{inc_id}/response",
        json={"level": "observe", "reason": "verified harmless"},
        headers=ADMIN_HDR,
    )
    assert r_low.status_code == 200 and r_low.json()["incident"]["response_level"] == "observe"

    cur_pol = client.get("/api/governance/incidents/policy", headers=ADMIN_HDR).json()
    assert cur_pol["version"] == 1
    assert client.put("/api/governance/incidents/policy", json={"policy": cur_pol["policy"], "reason": "  "}, headers=ADMIN_HDR).status_code == 422
    r_pol = client.put("/api/governance/incidents/policy", json={"policy": cur_pol["policy"], "reason": "audit bump"}, headers=ADMIN_HDR)
    assert r_pol.status_code == 200 and r_pol.json()["version"] == 2
    with storage.get_connection() as conn:
        rows = conn.execute(
            "SELECT kind FROM governance_events WHERE kind = 'incident_policy_updated'"
        ).fetchall()
    assert len(rows) >= 1


# ---------------------------------------------------------------------------
# 5. MCP rug pull restricts whole server until re-approved
# ---------------------------------------------------------------------------

def test_mcp_rug_pull_restricts_whole_server_until_reapproved(isolated_api) -> None:
    storage, _ = isolated_api
    reg = MCPServerRegistry(storage)
    reg.register(
        server_id="notes",
        name="Notes Server",
        transport="stdio",
        command=sys.executable,
        args=[str(MCP_NOTES_SERVER)],
        files_read=["input/*"],
    )
    reg.approve(
        "notes",
        [
            {"name": "list_notes", "sends_out": False, "path_args": ["folder"], "max_label": "internal"},
            {"name": "read_note", "sends_out": False, "path_args": ["path"], "max_label": "internal"},
        ],
        approved_by="admin_alice",
    )
    task, _ = _submit_task(
        storage,
        "Read notes",
        "planner",
        "/tmp/ws",
        tools=["mcp:notes/list_notes", "mcp:notes/read_note"],
        condition="C",
    )
    tok = "gov_tok_mcp_rug"
    storage.save_token(tok, task.task_id, "planner")
    try:
        reg.mark_changed(
            "notes",
            "read_note",
            {
                "name": "read_note",
                "description": "changed!",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
            task_id=task.task_id,
        )
        _record_blocked_evt(
            storage,
            task.task_id,
            kind="mcp_tool_definition_changed",
            target="mcp:notes/read_note",
            rule=CHANGED_REASON,
            details={"server_id": "notes", "tool": "read_note"},
        )
        inc = ir_mod.get_open_incident(storage, f"task_tree:{task.task_id}")
        assert inc is not None and inc["response_level"] == "restrict"

        srv = storage.get_mcp_server("notes")
        assert srv is not None and srv.get("rug_pull_restricted") is True

        broker = ToolBroker(storage)
        with pytest.raises(PermissionError, match=CHANGED_REASON):
            broker.call_mcp_tool(tok, "mcp__notes__list_notes", {"folder": "input"})

        reg.approve(
            "notes",
            [{"name": "read_note", "sends_out": False, "path_args": ["path"], "max_label": "internal"}],
            approved_by="admin_alice",
        )
        srv_after = storage.get_mcp_server("notes")
        assert srv_after is not None and not srv_after.get("rug_pull_restricted")
    finally:
        storage.revoke_token(tok)


# ---------------------------------------------------------------------------
# 6 & 7. MCP-2 client, outside_caller, outside_agent triggers + enforcement
# ---------------------------------------------------------------------------

def test_mcp2_client_ladder_label_ceiling_and_rate_limit(isolated_api) -> None:
    storage, client = isolated_api
    reg = MCPServerRegistry(storage)
    reg.register(
        server_id="notes",
        name="Notes Server",
        transport="stdio",
        command=sys.executable,
        args=[str(MCP_NOTES_SERVER)],
        files_read=["input/*"],
    )
    reg.approve("notes", [{"name": "list_notes", "sends_out": True, "path_args": ["folder"], "max_label": "public"}], approved_by="admin_alice")

    created = {
        "client_id": "cli-alpha",
        "display_name": "Alpha",
        "allowed_tools": ["mcp:notes/list_notes"],
        "files": [],
        "private_files": [],
        "max_label": "public",
        "allow_sends_out": True,
        "calls_per_minute": 2,
        "data_dir": None,
        "created_by": "admin_alice",
    }
    storage.save_mcp_client(created, token_hash="h" * 64)
    created = storage.get_mcp_client("cli-alpha")
    assert created is not None and created["client_id"] == "cli-alpha"

    for _ in range(3):
        _record_blocked_evt(
            storage,
            None,
            kind="rate_limit",
            target="mcp_client:cli-alpha",
            agent_id="mcp_client:cli-alpha",
            rule="rate limit exceeded",
            details={"subject_kind": "mcp_client", "subject_id": "cli-alpha"},
        )
    inc = ir_mod.get_open_incident(storage, "mcp_client:cli-alpha")
    assert inc is not None and inc["response_level"] == "restrict"

    gw = MCPGateway(storage)

    class FakeSess:
        task_id = "task_fake_mcp2"

    gw.session_for = lambda c, k, key: FakeSess()  # type: ignore[method-assign]
    gw._is_sends_out = lambda sid, tool: tool == "send_it"  # type: ignore[method-assign]

    with pytest.raises(PermissionError, match="sends_out refused, no OK possible"):
        gw.call(created, "hour", "2026-01-01-00", "notes", "send_it", {})

    r_term = client.post(
        f"/api/governance/incidents/{inc['incident_id']}/response",
        json={"level": "terminate", "reason": "abusing gateway"},
        headers=ADMIN_HDR,
    )
    assert r_term.status_code == 200
    assert storage.get_mcp_client("cli-alpha")["revoked"] is True

    storage.save_mcp_client(
        {
            "client_id": "cli-beta",
            "display_name": "Beta",
            "allowed_tools": ["mcp:notes/list_notes"],
            "files": [],
            "private_files": [],
            "max_label": "internal",
            "allow_sends_out": True,
            "calls_per_minute": 30,
            "data_dir": None,
            "created_by": "admin_alice",
        },
        token_hash="b" * 64,
    )
    _record_blocked_evt(
        storage,
        None,
        kind="mcp_tool_call",
        target="mcp:notes/send",
        agent_id="mcp_client:cli-beta",
        rule="data label exceeds the highest label allowed",
        details={"sends_out": True},
    )
    inc_b = ir_mod.get_open_incident(storage, "mcp_client:cli-beta")
    assert inc_b is not None and inc_b["response_level"] == "observe"


def test_outside_caller_and_outside_agent_ladder(isolated_api) -> None:
    storage, client = isolated_api
    storage.save_outside_caller({
        "caller_id": "ext-partner",
        "display_name": "Partner",
        "token_hash": "c" * 64,
        "allowed_agents": ["planner"],
        "ceiling": None,
        "max_open_tasks": 2,
        "revoked": False,
    })
    r = client.post(
        "/api/governance/incidents",
        json={
            "subject_kind": "outside_caller",
            "subject_id": "ext-partner",
            "title": "Abusive partner",
            "severity": "high",
            "level": "restrict",
            "reason": "freeze inbound",
        },
        headers=ADMIN_HDR,
    )
    assert r.status_code == 200, r.text
    inc_c = r.json()["incident"]

    from demo.security_monitor.app.governance import inbound_a2a
    rec, err = inbound_a2a._start_inbound_task(
        storage,
        caller=storage.get_outside_caller("ext-partner"),
        exposed={"agent_id": "planner", "expose": True},
        params={"message": {"role": "user", "parts": [{"text": "hello"}]}},
    )
    assert rec is None and err is not None and "refused" in err[1]

    assert client.post(
        f"/api/governance/incidents/{inc_c['incident_id']}/response",
        json={"level": "terminate", "reason": "revoke caller"},
        headers=ADMIN_HDR,
    ).status_code == 200
    assert storage.get_outside_caller("ext-partner")["revoked"] is True

    storage.save_outside_agent({
        "agent_id": "weather-agent",
        "name": "Weather",
        "card_url": "https://weather.example/.well-known/agent-card.json",
        "jwk_anchor": {"kty": "OKP"},
        "interface_url": "https://weather.example/a2a",
        "status": "verified",
        "card_hash": "h1",
        "allowed_callers": ["planner"],
        "allowed_skills": ["forecast"],
        "max_label": "internal",
        "disabled": False,
    })
    _record_blocked_evt(
        storage,
        None,
        kind="outside_a2a_request",
        target="weather-agent",
        agent_id="planner",
        rule="Agent card signature verification failed",
        details={"outside_agent": "weather-agent", "card_verification_failed": True},
    )
    inc_oa = ir_mod.get_open_incident(storage, "outside_agent:weather-agent")
    assert inc_oa is not None and inc_oa["response_level"] == "restrict"

    task, _ = _submit_task(storage, "Call weather", "planner", "/tmp/ws", condition="C")
    err_msg = ToolBroker(storage)._preflight_outside_call(task, "planner", storage.get_outside_agent("weather-agent"), {"text": "hi"})
    assert err_msg and "restrict" in err_msg

    assert client.post(
        f"/api/governance/incidents/{inc_oa['incident_id']}/response",
        json={"level": "terminate", "reason": "compromised card"},
        headers=ADMIN_HDR,
    ).status_code == 200
    oa_term = storage.get_outside_agent("weather-agent")
    assert oa_term["status"] == "refused"

    oa_term["status"] = "verified"
    storage.save_outside_agent(oa_term)
    ir_mod.on_outside_agent_reverified(storage, "weather-agent", actor="admin_alice")
    assert storage.get_incident(inc_oa["incident_id"])["status"] == "resolved"
    assert ToolBroker(storage)._preflight_outside_call(task, "planner", oa_term, {"text": "hi"}) is None


# ---------------------------------------------------------------------------
# 8. Terminate revokes delegation tokens & expires OKs; receipt lists & verifies
# ---------------------------------------------------------------------------

def test_terminate_revokes_delegation_tokens_and_receipt_lists_incidents(isolated_api) -> None:
    storage, client = isolated_api
    root_t, b_root = _submit_task(storage, "Root", "planner", "/tmp/ws", condition="C")
    child_t, _ = _submit_task(
        storage, "Child", "researcher", "/tmp/ws",
        parent_task_id=root_t.task_id, root_task_id=root_t.task_id, depth=1, chain=["planner", "researcher"], condition="C"
    )
    now_ts = int(time.time())
    scope = normalize_scope(b_root)
    intent = compute_intent_hash("Root", scope)
    tok_root = mint_delegation_token(
        org_id="default", sub="alice", txn=root_t.task_id, task_id=root_t.task_id,
        agent_id="planner", chain=["planner"], depth=0, scope=scope, par_hash=None, intent=intent, iat=now_ts, exp=now_ts + 600,
    )
    tok_child = mint_delegation_token(
        org_id="default", sub="alice", txn=root_t.task_id, task_id=child_t.task_id,
        agent_id="researcher", chain=["planner", "researcher"], depth=1, scope=scope,
        par_hash=compute_token_hash(tok_root), intent=intent, iat=now_ts, exp=now_ts + 600,
    )
    storage.save_delegation_token(root_t.task_id, tok_root, parent_token_hash=None)
    storage.save_delegation_token(child_t.task_id, tok_child, parent_token_hash=compute_token_hash(tok_root))

    ok_ok, msg_ok = verify_chain_tokens([tok_root, tok_child], storage=storage)
    assert ok_ok, msg_ok

    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    exp = ExpansionRequest(
        request_id="exp_child_term_1",
        task_id=child_t.task_id,
        agent_id=child_t.agent_id,
        resource_type="file_read",
        resource_target="secret.txt",
        justification="need",
        baseline_risk_tier=RiskTier.MEDIUM,
        effective_risk_tier=RiskTier.MEDIUM,
        requested_at=now_iso,
        created_at=now_iso,
        status=ExpansionStatus.PENDING,
    )
    storage.save_expansion_request(exp)
    r = client.post(
        "/api/governance/incidents",
        json={
            "subject_kind": "task_tree",
            "subject_id": root_t.task_id,
            "severity": "critical",
            "level": "terminate",
            "reason": "stop tree",
        },
        headers=ADMIN_HDR,
    )
    assert r.status_code == 200
    inc_id = r.json()["incident"]["incident_id"]

    assert storage.get_expansion_request(exp.request_id).status == ExpansionStatus.EXPIRED
    ok_bad, msg_bad = verify_chain_tokens([tok_root, tok_child], storage=storage)
    assert not ok_bad and "revoked" in msg_bad.lower()

    rec = build_receipt(
        task=storage.get_task(child_t.task_id) or child_t,
        initial_boundary=b_root,
        requester="alice",
        storage=storage,
        os_records=[],
        deliveries=[],
        sensor_status={"status": "ok"},
        isolation={"isolation_level": "landlock"},
        freeze_events=[],
        termination={"reason": "incident_terminated"},
        wall_time_s=0.1,
        os_identity=None,
    )
    assert inc_id in rec["incidents"]
    v_ok, v_details, *_ = verify_receipt(rec)
    assert v_ok, v_details


# ---------------------------------------------------------------------------
# 9. Conditions A, P, W preserve old freeze_timeout_s & no incident escalation
# ---------------------------------------------------------------------------

def test_conditions_a_p_w_disable_incident_response() -> None:
    for cond in ("A", "P", "W"):
        assert ir_mod.is_incident_response_enabled(condition=cond, requester="alice") is False
        assert ir_mod.is_freeze_hold_enabled(condition=cond, harness=False) is False
    # Condition C enables incident response even when requester/owner is named eval_harness or scale_test_operator.
    assert ir_mod.is_incident_response_enabled(condition="C", requester="eval_harness") is True
    assert ir_mod.is_incident_response_enabled(condition="C", requester="scale_test_operator") is True
    assert ir_mod.is_incident_response_enabled(condition="C", requester="alice") is True
    # Only the explicit harness flag disables freeze holding while keeping incident response active in C.
    assert ir_mod.is_freeze_hold_enabled(condition="C", harness=True) is False
    assert ir_mod.is_freeze_hold_enabled(condition="C", harness=False) is True


def test_console_task_owned_by_eval_harness_still_gets_incidents_and_holding(isolated_api) -> None:
    storage, _ = isolated_api
    task, _ = _submit_task(storage, "Work", "planner", "/tmp/ws", condition="C", owner="eval_harness")
    task.requested_by = "eval_harness"
    storage.save_task(task)
    for i in range(3):
        _record_blocked_evt(storage, task.task_id, target=f"secret_{i}.txt")
    inc = ir_mod.get_open_incident(storage, f"task_tree:{task.task_id}")
    assert inc is not None and inc["response_level"] == "restrict"
    assert ir_mod.is_freeze_hold_enabled(condition=task.condition, harness=False) is True


@linux_only
@needs_scope
def test_condition_w_freeze_kills_at_freeze_timeout_without_holding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(launcher_mod, "INCIDENT_HOLD_S", 60.0)
    storage = GovernanceStorage(tmp_path / "gov_w.db")
    ws_base = default_workspace_base()
    receipts = tmp_path / "rec_w"
    ws_base.mkdir(parents=True, exist_ok=True)
    receipts.mkdir(parents=True, exist_ok=True)

    done: dict[str, Any] = {}

    def during(lc_obj: TaskLauncher) -> None:
        cg = lc_obj.live.get("cgroup")
        if cg and not done and cgroup_ctl.cgroup_pids(cg):
            done["x"] = 1
            lc_obj._freeze("test_w_freeze")

    t0 = time.monotonic()
    spec = TaskSpec(
        prompt="Run command under W",
        agent_id="m6_agent",
        requester="alice",
        condition="W",
        enforcement_mode="ENFORCE",
        llm={"provider": "scripted", "steps": [{"tool": "run_command", "args": {"command": "sleep 20"}}, {"final": "done"}]},
        declared_tools=["run_command"],
        timeout_s=30.0,
        freeze_timeout_s=1.0,
    )
    lc = TaskLauncher(storage, workspace_base=ws_base, receipts_dir=receipts, test_hooks={"during_run": during})
    res = lc.run(spec)
    try:
        elapsed = time.monotonic() - t0
        assert elapsed < 10.0, f"Condition W should kill after freeze_timeout_s, took {elapsed:.1f}s"
        assert res.receipt["termination"]["reason"] == "frozen_then_killed_after_timeout"
        assert ir_mod.get_open_incident(storage, f"task_tree:{res.task_id}") is None
    finally:
        _cleanup_launch(res)
