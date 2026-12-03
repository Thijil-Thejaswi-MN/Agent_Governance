"""AUD4-B incident response & SIEM tests (INC-1 through INC-12)."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import socket
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from demo.security_monitor.app.governance import api as gov_api
from demo.security_monitor.app.governance import incident_response as ir_mod
from demo.security_monitor.app.governance.inbound_a2a import (
    sync_inbound_task_state,
)
from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
from demo.security_monitor.app.governance.models import (
    EventSource,
    EventVerdict,
    ExpansionRequest,
    ExpansionStatus,
    GovernanceEvent,
    RiskTier,
    TaskAction,
    TaskBoundary,
    TaskLifecycle,
    TaskRecord,
)
from demo.security_monitor.app.governance.proxy import EgressProxyServer
from demo.security_monitor.app.governance.siem_export import (
    SiemSender,
    build_siem_payload,
    sign_webhook_body,
)
from demo.security_monitor.app.governance.storage import GovernanceStorage

ADMIN_HDR = {"X-Operator-Token": "test_admin_tok"}
OP_HDR = {"X-Operator-Token": "test_op_tok"}
VIEWER_HDR = {"X-Operator-Token": "test_viewer_tok"}


def _setup_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from demo.security_monitor.app.gateway.server import create_app

    db = tmp_path / "aud4b.db"
    users_file = tmp_path / "users.json"
    users_file.write_text(
        json.dumps([
            {
                "name": "op_1",
                "role": "security_reviewer",
                "team": "team_a",
                "token_sha256": hashlib.sha256(OP_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
            {
                "name": "view_a",
                "role": "developer",
                "team": "team_a",
                "token_sha256": hashlib.sha256(VIEWER_HDR["X-Operator-Token"].encode()).hexdigest(),
            },
        ]),
        encoding="utf-8",
    )
    monkeypatch.setenv("GOVERNANCE_DB_PATH", str(db))
    monkeypatch.setenv("GOVERNANCE_OPERATOR_TOKEN", ADMIN_HDR["X-Operator-Token"])
    monkeypatch.setenv("GOVERNANCE_OPERATOR_NAME", "admin_1")
    monkeypatch.setenv("GOVERNANCE_USERS_FILE", str(users_file))
    storage = GovernanceStorage(db)
    monkeypatch.setattr(gov_api, "get_storage", lambda: storage)
    return storage, TestClient(create_app())


def _save_task(storage: GovernanceStorage, task_id: str, *, parent_task_id: str | None = None, owner: str = "op_1", team: str | None = None, status: TaskLifecycle = TaskLifecycle.ACTIVE) -> None:
    storage.save_task(
        TaskRecord(
            task_id=task_id,
            request_text="test task",
            request_hash="h_" + task_id,
            agent_id="agent_a",
            workspace_root="/tmp/ws_" + task_id,
            condition="C",
            created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            status=status,
            owner=owner,
            team=team,
            parent_task_id=parent_task_id,
        )
    )


def test_inc1_operator_cannot_close_restricted_incident_and_admin_needs_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    storage, client = _setup_app(tmp_path, monkeypatch)
    _save_task(storage, "task_root_1")
    inc = ir_mod.open_manual_incident(
        storage, subject_kind="task_tree", subject_id="task_root_1",
        title="Manual restrict", severity="high", level="restrict", actor="admin_1", reason="investigate",
    )
    iid = inc["incident_id"]

    # Operator must not lift restriction by resolving or marking false_positive
    for st in ("resolved", "false_positive"):
        r = client.post(
            f"/api/governance/incidents/{iid}/status",
            json={"status": st, "reason": "trying to bypass"},
            headers=OP_HDR,
        )
        assert r.status_code == 403, (st, r.status_code, r.text)

    # Admin must provide a reason when closing a restricted incident
    r_no_reason = client.post(
        f"/api/governance/incidents/{iid}/status",
        json={"status": "resolved"},
        headers=ADMIN_HDR,
    )
    assert r_no_reason.status_code == 422, (r_no_reason.status_code, r_no_reason.text)

    # Admin closing with reason lowers level to observe
    r_ok = client.post(
        f"/api/governance/incidents/{iid}/status",
        json={"status": "resolved", "reason": "verified clean"},
        headers=ADMIN_HDR,
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["incident"]["response_level"] == "observe"
    assert not ir_mod.is_task_restricted(storage, "task_root_1")[0]

    # Reopening while another open incident exists for the same subject must return 409, not 500
    ir_mod.open_manual_incident(
        storage, subject_kind="task_tree", subject_id="task_root_1",
        title="Second incident", severity="medium", level="observe", actor="admin_1", reason="new",
    )
    r_reopen = client.post(
        f"/api/governance/incidents/{iid}/status",
        json={"status": "open", "reason": "reopen"},
        headers=ADMIN_HDR,
    )
    assert r_reopen.status_code == 409, (r_reopen.status_code, r_reopen.text)


def test_inc2_fail_closed_cannot_be_bypassed_by_closing_and_manual_freeze(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    storage, client = _setup_app(tmp_path, monkeypatch)
    _save_task(storage, "task_fc_root")
    _save_task(storage, "task_fc_child", parent_task_id="task_fc_root")

    inc = ir_mod.handle_tree_freeze(
        storage,
        root_task_id="task_fc_root",
        origin_task_id="task_fc_child",
        reason="sensor_exited_early",
        detail={"x": 1},
    )
    assert inc is not None and inc["fail_closed"] is True
    iid = inc["incident_id"]

    # Fail-closed incident cannot be closed while the tree is frozen
    r_close = client.post(
        f"/api/governance/incidents/{iid}/status",
        json={"status": "resolved", "reason": "bypass"},
        headers=ADMIN_HDR,
    )
    assert r_close.status_code == 409, (r_close.status_code, r_close.text)

    # Direct resume on the incident is refused
    r_res = client.post(
        f"/api/governance/incidents/{iid}/response",
        json={"level": "restrict", "reason": "try resume"},
        headers=ADMIN_HDR,
    )
    assert r_res.status_code == 409, (r_res.status_code, r_res.text)

    # Even if a manual freeze incident exists for the same tree, resume must still be refused
    with pytest.raises(ir_mod.ConflictError):
        ir_mod.resume_frozen_incident(
            storage,
            {"incident_id": "inc_manual_fake", "subject_kind": "task_tree", "subject_id": "task_fc_root", "subject_key": "task_tree:task_fc_root", "fail_closed": False},
            actor="admin_1",
            reason="bypass",
        )


def test_inc3_fail_closed_signal_while_frozen_marks_non_resumable(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc3.db")
    _save_task(storage, "task_inc3")
    launcher = TaskLauncher(storage, workspace_base=tmp_path / "ws", receipts_dir=tmp_path / "receipts")
    launcher.live = {"task_id": "task_inc3", "root_task_id": "task_inc3", "condition": "C", "requester": "op_1"}
    ir_mod.register_live_launcher("task_inc3", launcher)
    try:
        launcher._freeze_now("manual_freeze", {"note": "operator freeze"})
        inc1 = ir_mod.get_open_incident(storage, "task_tree:task_inc3")
        assert inc1 is not None and not inc1["fail_closed"]

        # Now a fail-closed signal arrives while already frozen
        launcher._freeze_now("sensor_exited_early", {"code": 1})
        inc2 = ir_mod.get_open_incident(storage, "task_tree:task_inc3")
        assert inc2 is not None and inc2["fail_closed"] is True
        assert getattr(launcher, "_sensor_dead", False) is True

        with pytest.raises(ir_mod.ConflictError):
            ir_mod.set_incident_response_level(
                storage, inc2["incident_id"], level="restrict", actor="admin_1", is_admin=True, reason="try resume"
            )
    finally:
        ir_mod.unregister_live_launcher("task_inc3")


def test_inc4_restrict_closes_open_proxy_tunnel(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc4.db")
    _save_task(storage, "task_inc4")
    tok = "tok_inc4_secret"
    storage.save_token(tok, "task_inc4", "agent_a")
    storage.save_boundary(
        TaskBoundary(
            task_id="task_inc4",
            workspace_root=str(tmp_path),
            network=["sink.example:443"],
        )
    )

    received: list[bytes] = []
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(4)
    sink_port = srv_sock.getsockname()[1]

    stop = threading.Event()

    def _sink_accept() -> None:
        srv_sock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.5)
                while not stop.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    received.append(chunk)

    t_sink = threading.Thread(target=_sink_accept, daemon=True)
    t_sink.start()

    proxy = EgressProxyServer(storage, host="127.0.0.1", port=0)
    proxy.set_host_map({"sink.example": ("127.0.0.1", sink_port)})
    proxy_loop = asyncio.new_event_loop()
    ready = threading.Event()

    proxy_port_box: list[int] = []

    def _run_proxy() -> None:
        asyncio.set_event_loop(proxy_loop)
        proxy_port_box.append(proxy_loop.run_until_complete(proxy.start()))
        ready.set()
        proxy_loop.run_forever()

    t_proxy = threading.Thread(target=_run_proxy, daemon=True)
    t_proxy.start()
    assert ready.wait(timeout=5.0)
    ir_mod.register_live_proxy("task_inc4", proxy)
    cli = socket.create_connection(("127.0.0.1", proxy_port_box[0]), timeout=5.0)
    try:
        req = (
            "CONNECT sink.example:443 HTTP/1.1\r\n"
            "Host: sink.example:443\r\n"
            f"Proxy-Authorization: Bearer {tok}\r\n\r\n"
        ).encode("ascii")
        cli.sendall(req)
        resp = cli.recv(4096)
        assert b"200" in resp, resp

        cli.sendall(b"BEFORE_RESTRICT\n")
        deadline = time.monotonic() + 2.0
        while b"BEFORE_RESTRICT" not in b"".join(received) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert b"BEFORE_RESTRICT" in b"".join(received)

        # Now restrict the task tree
        ir_mod.open_manual_incident(
            storage, subject_kind="task_tree", subject_id="task_inc4",
            title="Restrict tunnel", severity="high", level="restrict", actor="admin_1", reason="exfil",
        )

        # Tunnel must be closed and canary must NEVER reach the sink
        time.sleep(0.2)
        try:
            cli.sendall(b"CANARY_AFTER_RESTRICT\n")
        except OSError:
            pass
        time.sleep(0.3)
        assert b"CANARY_AFTER_RESTRICT" not in b"".join(received)
    finally:
        stop.set()
        cli.close()
        ir_mod.unregister_live_proxy("task_inc4", proxy)
        proxy_loop.call_soon_threadsafe(proxy_loop.stop)
        srv_sock.close()


def test_inc5_inbound_reply_blocked_when_caller_or_task_restricted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    storage, client = _setup_app(tmp_path, monkeypatch)
    storage.save_exposed_agent({"agent_id": "assistant", "max_reply_label": "internal", "owner": "op_1"})
    storage.save_outside_caller({"caller_id": "caller_x", "display_name": "Caller X", "token_hash": "h_x", "trust_tier": "external"})
    _save_task(storage, "task_inb_1", owner="op_1", status=TaskLifecycle.COMPLETED)
    storage.update_task_context_label("task_inb_1", integrity="untrusted", confidentiality="secret")

    a2a_tid = "a2a_inb_1"
    storage.save_inbound_a2a_task(
        {
            "a2a_task_id": a2a_tid,
            "context_id": "ctx_1",
            "caller_id": "caller_x",
            "agent_id": "assistant",
            "gov_task_id": "task_inb_1",
            "state": "TASK_STATE_WORKING",
        }
    )

    # Put task into hold (pending approval)
    synced = sync_inbound_task_state(storage, a2a_tid, final_response="secret_val")
    assert synced["state"] == "TASK_STATE_AUTH_REQUIRED"
    req_id = synced["held_request_id"]

    # Now restrict the caller
    ir_mod.open_manual_incident(
        storage, subject_kind="outside_caller", subject_id="caller_x",
        title="Restrict caller", severity="high", level="restrict", actor="admin_1", reason="abuse",
    )

    # Approval of pending a2a_reply must be refused when caller/task is restricted
    r_app = client.post(
        f"/api/governance/expansions/{req_id}/approve",
        json={"operator_id": "op_1", "reason": "ok"},
        headers=OP_HDR,
    )
    assert r_app.status_code == 409, (r_app.status_code, r_app.text)

    # Even if an ExpansionRequest were marked APPROVED, sync must NOT release the reply
    req = storage.get_expansion_request(req_id)
    assert req is not None
    req.status = ExpansionStatus.APPROVED
    storage.save_expansion_request(req)
    synced2 = sync_inbound_task_state(storage, a2a_tid)
    assert synced2.get("reply_release_state") != "released", synced2
    assert synced2.get("reply_text") is None

    # Unheld reply must also not be released when caller is restricted
    _save_task(storage, "task_inb_2", owner="op_1", status=TaskLifecycle.COMPLETED)
    storage.update_task_context_label("task_inb_2", integrity="trusted", confidentiality="public")
    a2a_tid2 = "a2a_inb_2"
    storage.save_inbound_a2a_task(
        {
            "a2a_task_id": a2a_tid2,
            "context_id": "ctx_2",
            "caller_id": "caller_x",
            "agent_id": "assistant",
            "gov_task_id": "task_inb_2",
            "state": "TASK_STATE_WORKING",
        }
    )
    synced3 = sync_inbound_task_state(storage, a2a_tid2, final_response="public_reply")
    assert synced3["state"] != "TASK_STATE_COMPLETED", synced3
    assert synced3.get("reply_text") is None


def test_inc6_child_id_manual_incident_restricts_tree_and_unknown_rejected(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc6.db")
    _save_task(storage, "task_parent_6")
    _save_task(storage, "task_child_6", parent_task_id="task_parent_6")

    with pytest.raises(ValueError, match="(?i)not found|does not exist|unknown"):
        ir_mod.open_manual_incident(
            storage, subject_kind="task_tree", subject_id="task_does_not_exist",
            title="Bad", severity="medium", level="restrict", actor="admin_1", reason="test",
        )

    inc = ir_mod.open_manual_incident(
        storage, subject_kind="task_tree", subject_id="task_child_6",
        title="Child restrict", severity="high", level="restrict", actor="admin_1", reason="child misbehaved",
    )
    assert inc["subject_id"] == "task_parent_6"
    assert ir_mod.is_task_restricted(storage, "task_parent_6")[0]
    assert ir_mod.is_task_restricted(storage, "task_child_6")[0]


def test_inc7_scorecard_refusal_does_not_open_card_verification_incident(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc7.db")
    ev = GovernanceEvent(
        event_id="ev_inc7",
        task_id="task_inc7",
        agent_id="agent_a",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source=EventSource.TOOL_BROKER,
        kind="outside_a2a_request",
        target="outside_agent:scorecard_bot",
        verdict=EventVerdict.OUTSIDE,
        risk_tier=RiskTier.HIGH,
        action_taken=TaskAction.LOG,
        prevented=True,
        rule_matched="outside agent scorecard refused by policy",
        details={"outside_agent": "scorecard_bot"},
    )
    subj = ir_mod._subject_for_event(storage, ev)
    assert subj is None or subj[0] != "outside_agent", "Should not match 'card' substring in scorecard!"


def test_inc8_disabled_siem_sink_does_not_stall_enabled_sink(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc8.db")
    # Disabled syslog sink has 60 pending rows
    storage.save_siem_sink("syslog", enabled=False, config={"protocol": "udp", "host": "127.0.0.1", "port": 5140}, updated_by="admin_1")
    for i in range(60):
        p = build_siem_payload({"incident_id": f"inc_dis_{i}", "subject_key": "task_tree:t1", "severity": "low", "status": "open", "response_level": "observe"}, event_type="incident.opened")
        with storage.get_connection() as conn:
            conn.execute(
                "INSERT INTO siem_outbox (event_id, sink, event_type, payload_json, status, attempts, next_attempt_at, created_at, created_epoch) VALUES (?, 'syslog', ?, ?, 'pending', 0, 0.0, ?, 0.0)",
                (p["event_id"], p["event_type"], json.dumps(p), p["timestamp"]),
            )
            conn.commit()

    # Enabled webhook sink gets 1 row after them
    storage.save_siem_sink("webhook", enabled=True, config={"url": "http://127.0.0.1:9/hook"}, updated_by="admin_1")
    p_wh = build_siem_payload({"incident_id": "inc_wh_1", "subject_key": "task_tree:t1", "severity": "low", "status": "open", "response_level": "observe"}, event_type="incident.opened")
    with storage.get_connection() as conn:
        conn.execute(
            "INSERT INTO siem_outbox (event_id, sink, event_type, payload_json, status, attempts, next_attempt_at, created_at, created_epoch) VALUES (?, 'webhook', ?, ?, 'pending', 0, 0.0, ?, 0.0)",
            (p_wh["event_id"], p_wh["event_type"], json.dumps(p_wh), p_wh["timestamp"]),
        )
        conn.commit()

    due = storage.get_due_siem_outbox(limit=50)
    assert any(r["sink"] == "webhook" for r in due), "Enabled webhook row stalled behind disabled syslog rows!"


def test_inc9_webhook_signature_covers_timestamp_and_receiver_rejects_replay(tmp_path: Path) -> None:
    from demo.security_monitor.app.governance.siem_export import verify_webhook_request

    secret = "test_hmac_secret_123"
    body = b'{"event_id":"ev_1","incident_id":"inc_1"}'
    ts1 = "2026-12-03T00:00:00+00:00"
    ts2 = "2026-12-03T00:01:00+00:00"
    sig1 = sign_webhook_body(secret, body, ts1)
    sig2 = sign_webhook_body(secret, body, ts2)
    assert sig1 != sig2, "Signature must cover timestamp"

    now_ep = datetime.datetime.fromisoformat(ts1).timestamp() + 10.0
    seen: set[str] = set()
    # Fresh valid request succeeds
    verify_webhook_request(secret, body, ts1, sig1, event_id="ev_1", seen_event_ids=seen, now_epoch=now_ep)
    # Replay of same event_id is rejected
    with pytest.raises(ValueError, match="replay|duplicate"):
        verify_webhook_request(secret, body, ts1, sig1, event_id="ev_1", seen_event_ids=seen, now_epoch=now_ep)
    # Skew > 5 minutes is rejected
    with pytest.raises(ValueError, match="skew|expired|timestamp"):
        verify_webhook_request(secret, body, ts1, sig1, event_id="ev_2", seen_event_ids=seen, now_epoch=now_ep + 400.0)


def test_inc10_contained_at_tracks_first_restrict_or_higher(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "inc10.db")
    _save_task(storage, "task_inc10")
    inc = ir_mod.open_manual_incident(
        storage, subject_kind="task_tree", subject_id="task_inc10",
        title="Observe first", severity="low", level="observe", actor="admin_1", reason="watch",
    )
    assert inc.get("contained_at") is None, f"observe should not set contained_at: {inc.get('contained_at')}"
    inc2 = ir_mod.set_incident_response_level(
        storage, inc["incident_id"], level="restrict", actor="admin_1", is_admin=True, reason="escalate"
    )
    assert inc2.get("contained_at") is not None


def test_inc11_incident_metrics_scoped_to_viewer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    storage, client = _setup_app(tmp_path, monkeypatch)
    # 5 resolved incidents in team_b (NOT visible to view_a)
    for i in range(5):
        tid = f"task_tb_{i}"
        _save_task(storage, tid, owner="other_op", team="team_b")
        inc = ir_mod.open_manual_incident(
            storage, subject_kind="task_tree", subject_id=tid,
            title=f"TB {i}", severity="low", level="observe", actor="admin_1", reason="r",
        )
        ir_mod.set_incident_status(storage, inc["incident_id"], status="resolved", actor="admin_1", reason="done")

    r_view = client.get("/api/governance/incidents", headers=VIEWER_HDR)
    assert r_view.status_code == 200
    metrics = r_view.json()["metrics"]
    assert metrics["time_to_resolve_s"]["count"] == 0, f"Viewer saw team_b metrics: {metrics}"
