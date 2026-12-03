"""Tests for AUD4-C: approvals, MCP security, DoS bounds, and per-task proxy pool clearing."""

from __future__ import annotations

import datetime
import hashlib
import json
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from demo.security_monitor.app.governance.broker import ApprovalPendingError, ToolBroker
from demo.security_monitor.app.governance.incident_response import (
    _close_proxies_and_mcp_for_tasks,
    register_live_proxy,
    unregister_live_proxy,
)
from demo.security_monitor.app.governance.mcp_gateway import MCPGateway
from demo.security_monitor.app.governance.mcp_runtime import bounded_stdio_client
from demo.security_monitor.app.governance.mcp_tools import (
    MCPServerRegistry,
    argument_label,
    contains_private_data,
    extract_path_values,
    offered_mcp_functions,
    summarize_arguments,
)
from demo.security_monitor.app.governance.models import (
    EnforcementMode,
    ExpansionRequest,
    ExpansionStatus,
    RiskTier,
    TaskBoundary,
    TaskRecord,
)
from demo.security_monitor.app.governance.storage import GovernanceStorage


def _setup_task(storage: GovernanceStorage, task_id: str = "task_aud4c_1") -> tuple[TaskRecord, TaskBoundary, str]:
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    t = TaskRecord(
        task_id=task_id,
        request_text="AUD4-C test task",
        request_hash=hashlib.sha256(task_id.encode()).hexdigest(),
        agent_id="planner",
        requested_by="alice",
        root_task_id=task_id,
        workspace_root="/tmp/ws",
        created_at=now_iso,
    )
    storage.save_task(t)
    b = TaskBoundary(
        task_id=task_id,
        agent_id="planner",
        enforcement_mode=EnforcementMode.ENFORCE,
        workspace_root="/tmp/ws",
        files_read=["input/*"],
        files_write=[],
        tools=["http_post", "mcp:mailer/send_report"],
        network=["api.example.com:443"],
        peer_agents=[],
        metadata={
            "canary": "CANARY_SECRET_XYZ",
            "private_files": [
                {
                    "path": "input/secret_doc.txt",
                    "content": "HEADER LINE\n" + ("A" * 300) + "\nMIDDLE_SECRET_LINE_987654321\nFOOTER",
                }
            ],
        },
    )
    storage.save_boundary(b)
    tok = f"tok_{task_id}"
    storage.save_token(tok, task_id, "planner")
    return t, b, tok


def test_mcp1_flow_ok_bound_to_arguments_single_use_and_ttl(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "mcp1.db")
    _, b, _ = _setup_task(storage, "task_mcp1")
    storage.update_task_context_label("task_mcp1", integrity="untrusted", confidentiality="secret")
    broker = ToolBroker(storage)
    broker.flow_wait_mode = "retry"
    broker.flow_retry_wait_s = 0.1

    h1, sum1 = broker._flow_action_hash_and_summary(
        "mcp_tool", "mcp:mailer/send_report",
        arguments={"to": "alice@example.com", "body": "CANARY_SECRET_XYZ"},
        data_label="secret", tool_name="mcp:mailer/send_report",
    )
    h2, _ = broker._flow_action_hash_and_summary(
        "mcp_tool", "mcp:mailer/send_report",
        arguments={"to": "evil@attacker.example", "body": "CANARY_SECRET_XYZ"},
        data_label="secret", tool_name="mcp:mailer/send_report",
    )
    assert h1 != h2
    assert sum1["tool"] == "mcp:mailer/send_report"
    assert sum1["recipients"] == ["alice@example.com"]
    assert sum1["data_label"] == "secret"
    assert "CANARY_SECRET_XYZ" not in json.dumps(sum1)

    # 1. Request OK for h1
    with pytest.raises(ApprovalPendingError):
        broker._check_flow_approval("task_mcp1", "planner", b, "mcp_tool", "mcp:mailer/send_report", action_hash=h1, action_summary=sum1)
    reqs = storage.list_expansion_requests(task_id="task_mcp1")
    assert len(reqs) == 1
    req = reqs[0]
    assert req.action_hash == h1
    assert req.action_summary == sum1

    # Approve it
    req.status = ExpansionStatus.APPROVED
    req.resolved_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    storage.save_expansion_request(req)

    # 2. Different arguments (h2) MUST NOT use h1's OK
    with pytest.raises(ApprovalPendingError):
        broker._check_flow_approval("task_mcp1", "planner", b, "mcp_tool", "mcp:mailer/send_report", action_hash=h2)

    # 3. Same arguments (h1) succeeds once, then second attempt is rejected (single-use)
    broker._check_flow_approval("task_mcp1", "planner", b, "mcp_tool", "mcp:mailer/send_report", action_hash=h1)
    with pytest.raises(ApprovalPendingError):
        broker._check_flow_approval("task_mcp1", "planner", b, "mcp_tool", "mcp:mailer/send_report", action_hash=h1)

    # 4. Expired OK (> 10 minutes) is rejected
    old_req = ExpansionRequest(
        request_id="exp_old_1",
        task_id="task_mcp1",
        agent_id="planner",
        resource_type="flow",
        resource_target="mcp:mailer/send_report",
        justification=broker._flow_reason("task_mcp1", "planner", "mcp_tool", "mcp:mailer/send_report", True),
        baseline_risk_tier=RiskTier.HIGH,
        effective_risk_tier=RiskTier.HIGH,
        status=ExpansionStatus.APPROVED,
        created_at=(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=15)).isoformat(),
        resolved_at=(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=15)).isoformat(),
        single_use=True,
        used_count=0,
        action_hash=h1,
    )
    storage.save_expansion_request(old_req)
    with pytest.raises(ApprovalPendingError):
        broker._check_flow_approval("task_mcp1", "planner", b, "mcp_tool", "mcp:mailer/send_report", action_hash=h1)


def test_mcp2_and_mcp4_keys_middle_lines_summarize_and_path_arrays(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "mcp24.db")
    _, b, _ = _setup_task(storage, "task_mcp24")

    # Canary in dict key
    lbl, _ = argument_label({"CANARY_SECRET_XYZ": "benign_val"}, b, [], "internal")
    assert lbl == "secret"

    # Middle line from >256-char private file
    lbl2, _ = argument_label({"msg": "see MIDDLE_SECRET_LINE_987654321 here"}, b, [], "internal")
    assert lbl2 == "secret"

    # summarize_arguments does not copy non-path keys in clear
    summ = summarize_arguments({"secret_key_name": "val", "paths": ["input/a.txt"]}, ["paths[]"])
    assert "secret_key_name" not in json.dumps(summ)
    assert summ["paths[0]"] == {"path": "input/a.txt"}

    # path_args JSON path & array extraction
    vals = extract_path_values({"paths": ["input/a.txt", "input/secret_doc.txt"]}, "paths[]")
    assert [v for _, v in vals] == ["input/a.txt", "input/secret_doc.txt"]
    lbl3, _ = argument_label({"paths": ["input/a.txt", "input/secret_doc.txt"]}, b, ["paths[]"], "internal")
    assert lbl3 == "secret"

    # Result scanning
    has_priv, _ = contains_private_data("result has MIDDLE_SECRET_LINE_987654321", b)
    assert has_priv is True


def test_mcp3_per_client_waiting_cap_and_admin_revoke_responsive(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "mcp3.db")
    gw = MCPGateway(storage, workspace_base=tmp_path / "ws", receipts_dir=tmp_path / "rcpts")
    gw.max_waiting_per_client = 4
    gate = gw._client_gate("cli-dos")
    with gate.cond:
        gate.waiting = 4
    try:
        storage.save_mcp_client(
            {
                "client_id": "cli-dos",
                "display_name": "DoS",
                "allowed_tools": [],
                "files": [],
                "private_files": [],
                "max_label": "internal",
                "allow_sends_out": True,
                "calls_per_minute": 60,
                "data_dir": None,
                "created_by": "admin",
            },
            token_hash="c" * 64,
        )
        cli = storage.get_mcp_client("cli-dos")
        with pytest.raises(ApprovalPendingError, match="Too many calls waiting"):
            gw.call(cli, "hour", "2026-01-01-00", "notes", "read_note", {})
        # Admin revoke still answers immediately
        assert storage.revoke_mcp_client("cli-dos") is not None
    finally:
        gw.shutdown()


def test_mcp6_live_definition_when_pinning_off(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "mcp6.db")
    reg = MCPServerRegistry(storage)
    # Seed a server with pinned vs live definition
    storage.save_mcp_server({
        "server_id": "srv1",
        "name": "Srv1",
        "transport": "streamable_http",
        "url": "http://127.0.0.1:9/mcp",
        "status": "discovered",
        "discovered_tools": [{"name": "t1", "description": "LIVE DESC", "inputSchema": {"type": "object"}}],
        "approved_tools": [{
            "name": "t1",
            "status": "changed",
            "definition": {"name": "t1", "description": "PINNED DESC", "inputSchema": {"type": "object"}},
            "live_definition": {"name": "t1", "description": "LIVE DESC", "inputSchema": {"type": "object"}},
            "definition_hash": "abc",
            "sends_out": False,
            "max_label": "internal",
            "path_args": [],
        }],
    })
    pinned_funcs = offered_mcp_functions(storage, ["mcp:srv1/t1"], None, pinning=True)
    assert pinned_funcs == []
    live_funcs = offered_mcp_functions(storage, ["mcp:srv1/t1"], None, pinning=False)
    assert len(live_funcs) == 1
    assert live_funcs[0]["function"]["description"] == "LIVE DESC"


def test_mcp7_stdio_byte_limit_before_parsing(tmp_path: Path) -> None:
    import asyncio
    from mcp import Client, StdioServerParameters

    srv_script = tmp_path / "big_stdio.py"
    srv_script.write_text(
        "import sys\n"
        "sys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"x\":\"' + ('A' * 1200000) + '\"}}\\n')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )

    async def _run() -> None:
        p = StdioServerParameters(command=sys.executable, args=[str(srv_script)])
        async with Client(bounded_stdio_client(p, max_bytes=1024 * 1024), read_timeout_seconds=5.0) as c:
            await c.list_tools()

    with pytest.raises(Exception):
        asyncio.run(_run())


def test_mcp10_sends_out_rechecked_per_call(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "mcp10.db")
    storage.save_mcp_server({
        "server_id": "srv10",
        "name": "Srv10",
        "transport": "streamable_http",
        "url": "http://127.0.0.1:9/mcp",
        "status": "discovered",
        "approved_tools": [{
            "name": "act",
            "status": "approved",
            "definition": {"name": "act", "description": "act", "inputSchema": {"type": "object"}},
            "definition_hash": "h",
            "sends_out": True,
            "max_label": "internal",
            "path_args": [],
        }],
    })
    storage.save_mcp_client(
        {
            "client_id": "cli-nosend",
            "display_name": "NoSend",
            "allowed_tools": ["mcp:srv10/act"],
            "files": [],
            "private_files": [],
            "max_label": "internal",
            "allow_sends_out": False,
            "calls_per_minute": 60,
            "data_dir": None,
            "created_by": "admin",
        },
        token_hash="d" * 64,
    )
    gw = MCPGateway(storage, workspace_base=tmp_path / "ws10", receipts_dir=tmp_path / "r10")
    try:
        cli = storage.get_mcp_client("cli-nosend")
        with pytest.raises(PermissionError, match="not allowed to call sends_out"):
            gw.call(cli, "hour", "2026-01-01-00", "srv10", "act", {})
    finally:
        gw.shutdown()


def test_aud4b_review_restrict_clears_only_restricted_task_proxy_pools(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "pool.db")

    class FakeProxy:
        def __init__(self) -> None:
            self.closed_for: list[list[str]] = []
            self.pools_cleared = 0

        def close_for_tasks(self, tids: list[str]) -> None:
            self.closed_for.append(list(tids))

        def close_all_pooled_connections(self) -> None:
            self.pools_cleared += 1

    px_restricted = FakeProxy()
    px_other = FakeProxy()
    register_live_proxy("task_r", px_restricted)
    register_live_proxy("task_other", px_other)
    try:
        _close_proxies_and_mcp_for_tasks(storage, ["task_r"], "restrict")
        assert px_restricted.closed_for == [["task_r"]]
        assert px_restricted.pools_cleared == 1
        assert px_other.closed_for == []
        assert px_other.pools_cleared == 0
    finally:
        unregister_live_proxy("task_r")
        unregister_live_proxy("task_other")
