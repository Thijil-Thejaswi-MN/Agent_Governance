"""Tests for INC-1b: SIEM export (webhook + syslog RFC 5424/5425), outbox retries/cap, secret hygiene, and metrics."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.governance.incident_response import (  # noqa: E402
    acknowledge_incident,
    compute_incident_metrics,
    open_or_raise_incident,
    set_incident_response_level,
    set_incident_status,
)
from app.governance.siem_export import (  # noqa: E402
    SiemSender,
    syslog_priority,
    validate_webhook_config,
)
from app.governance.storage import GovernanceStorage  # noqa: E402
from tools.siem_receiver import LocalSiemReceiver  # noqa: E402


def _make_storage(tmp_path: Path) -> GovernanceStorage:
    return GovernanceStorage(db_path=str(tmp_path / "gov_siem.db"))


def test_webhook_hmac_delivery_and_wrong_secret_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_file = tmp_path / "webhook.secret"
    secret_file.write_text("top-secret-hmac-key\n", encoding="utf-8")
    os.chmod(secret_file, 0o600)
    monkeypatch.delenv("INCIDENT_WEBHOOK_SECRET", raising=False)

    recv = LocalSiemReceiver(secret="top-secret-hmac-key", quiet=True)
    recv.start()
    try:
        storage = _make_storage(tmp_path)
        storage.save_siem_sink(
            "webhook",
            enabled=True,
            config={"url": f"http://127.0.0.1:{recv.http_port}/hook", "secret_path": str(secret_file)},
            updated_by="admin",
        )
        inc = open_or_raise_incident(
            storage,
            subject_kind="mcp_client",
            subject_id="c1",
            title="Test webhook incident",
            severity="high",
            level="restrict",
            actor="policy:test",
            summary="Blocked exfil",
            event_id="evt_wh_1",
        )
        set_incident_status(storage, inc["incident_id"], status="resolved", actor="admin", reason="handled")

        sender = SiemSender(storage)
        attempted = sender.deliver_once()
        assert attempted >= 2
        assert len(recv.state.events) == 2
        assert recv.state.events[0]["signature_verified"] is True
        assert recv.state.events[0]["payload"]["event_type"] == "incident.opened"
        assert recv.state.events[1]["payload"]["event_type"] == "incident.resolved"
        assert len(recv.state.rejected) == 0

        # Now send with wrong secret -> receiver rejects with 401
        secret_file.write_text("wrong-secret\n", encoding="utf-8")
        open_or_raise_incident(
            storage,
            subject_kind="mcp_client",
            subject_id="c2",
            title="Wrong secret incident",
            severity="medium",
            level="observe",
            actor="policy:test",
            summary="Observed",
            event_id="evt_wh_2",
        )
        sender.deliver_once()
        assert any(r["reason"] == "invalid_signature" for r in recv.state.rejected)
    finally:
        recv.stop()


def test_webhook_validation_https_and_secret_mode(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        validate_webhook_config({"url": "http://siem.example.com/hook"})

    bad_file = tmp_path / "bad.secret"
    bad_file.write_text("abc", encoding="utf-8")
    os.chmod(bad_file, 0o644)
    with pytest.raises(ValueError):
        validate_webhook_config({"url": "https://siem.example.com/hook", "secret_path": str(bad_file)})

    os.chmod(bad_file, 0o600)
    ok = validate_webhook_config({"url": "https://siem.example.com/hook", "secret_path": str(bad_file)})
    assert ok["url"] == "https://siem.example.com/hook"

    with pytest.raises(ValueError):
        validate_webhook_config({"url": "https://siem.example.com/hook", "secret": "inline-forbidden"})


def test_receiver_down_does_not_block_and_delivers_on_recovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("INCIDENT_WEBHOOK_SECRET", "recovery-secret")
    # Pick a closed port by starting and stopping a receiver first
    probe = LocalSiemReceiver(secret="recovery-secret", quiet=True)
    closed_port = probe.http_port
    probe.stop()

    storage = _make_storage(tmp_path)
    storage.save_siem_sink(
        "webhook",
        enabled=True,
        config={"url": f"http://127.0.0.1:{closed_port}/hook"},
        updated_by="admin",
    )

    t0 = time.monotonic()
    inc = open_or_raise_incident(
        storage,
        subject_kind="task_tree",
        subject_id="task_down_1",
        title="Receiver down test",
        severity="critical",
        level="freeze",
        actor="policy:fail_closed_freeze",
        summary="Freeze while SIEM is down",
        event_id="evt_down_1",
        already_frozen=True,
    )
    acknowledge_incident(storage, inc["incident_id"], actor="admin", reason="looking")
    enqueue_ms = (time.monotonic() - t0) * 1000.0
    assert enqueue_ms < 500.0

    sender = SiemSender(storage)
    base_epoch = time.time()
    sender.deliver_once(now_epoch=base_epoch)
    sinks = storage.get_siem_sinks()
    assert sinks["webhook"]["backlog"] == 2
    assert sinks["webhook"]["last_error"]

    # Bring receiver up on the same port and advance past 1s backoff
    recv = LocalSiemReceiver(http_port=closed_port, secret="recovery-secret", quiet=True)
    recv.start()
    try:
        sender.deliver_once(now_epoch=base_epoch + 5.0)
        assert len(recv.state.events) == 2
        assert [e["payload"]["event_type"] for e in recv.state.events] == [
            "incident.opened",
            "incident.updated",
        ]
        assert storage.get_siem_sinks()["webhook"]["backlog"] == 0
    finally:
        recv.stop()


def test_syslog_udp_and_tcp_rfc5424_and_severity_mapping(tmp_path: Path) -> None:
    assert syslog_priority("critical") == 20 * 8 + 2
    assert syslog_priority("high") == 20 * 8 + 3
    assert syslog_priority("medium") == 20 * 8 + 4
    assert syslog_priority("low") == 20 * 8 + 6

    recv = LocalSiemReceiver(quiet=True)
    recv.start()
    try:
        storage = _make_storage(tmp_path)
        storage.save_siem_sink(
            "syslog",
            enabled=True,
            config={"protocol": "udp", "host": "127.0.0.1", "port": recv.udp_port},
            updated_by="admin",
        )
        inc = open_or_raise_incident(
            storage,
            subject_kind="outside_caller",
            subject_id="caller_1",
            title="UDP syslog event",
            severity="high",
            level="restrict",
            actor="policy:test",
            summary="UDP test",
            event_id="evt_udp_1",
        )
        sender = SiemSender(storage)
        sender.deliver_once()
        time.sleep(0.05)
        udp_events = [e for e in recv.state.events if e.get("protocol") == "udp"]
        assert len(udp_events) == 1
        assert udp_events[0]["facility"] == 20
        assert udp_events[0]["severity_code"] == 3
        assert udp_events[0]["payload"]["incident_id"] == inc["incident_id"]

        # Switch syslog sink to TCP (RFC 5425 octet-counting)
        storage.save_siem_sink(
            "syslog",
            enabled=True,
            config={"protocol": "tcp", "host": "127.0.0.1", "port": recv.tcp_port},
            updated_by="admin",
        )
        set_incident_response_level(
            storage, inc["incident_id"], level="terminate", actor="admin", reason="escalate", is_admin=True
        )
        sender.deliver_once()
        time.sleep(0.05)
        tcp_events = [e for e in recv.state.events if e.get("protocol") == "tcp"]
        assert len(tcp_events) == 1
        assert tcp_events[0]["payload"]["event_type"] == "incident.response_changed"
        assert tcp_events[0]["payload"]["level"] == "terminate"
    finally:
        recv.stop()


def test_canary_and_secret_absent_from_siem_db_and_payload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret_val = "SECRET_CANARY_KEY_999"
    data_canary = "PRIVATE_FILE_CANARY_888"
    monkeypatch.setenv("INCIDENT_WEBHOOK_SECRET", secret_val)

    recv = LocalSiemReceiver(secret=secret_val, quiet=True)
    recv.start()
    try:
        storage = _make_storage(tmp_path)
        storage.save_siem_sink(
            "webhook",
            enabled=True,
            config={"url": f"http://127.0.0.1:{recv.http_port}/hook"},
            updated_by="admin",
        )
        open_or_raise_incident(
            storage,
            subject_kind="task_tree",
            subject_id="task_canary",
            title="Blocked tool call",
            severity="medium",
            level="restrict",
            actor="policy:repeated_refusals",
            summary="Refused tool call",
            event_id="evt_canary_1",
            details={"args": {"body": data_canary}, "result": data_canary, "token": secret_val},
        )
        SiemSender(storage).deliver_once()
        assert len(recv.state.events) == 1
        dumped_payload = json.dumps(recv.state.events[0]["payload"])
        assert data_canary not in dumped_payload
        assert secret_val not in dumped_payload

        with sqlite3.connect(storage.db_path) as conn:
            cfg_rows = conn.execute("SELECT config_json FROM siem_config").fetchall()
            out_rows = conn.execute("SELECT payload_json FROM siem_outbox").fetchall()
        assert secret_val not in json.dumps(cfg_rows)
        assert secret_val not in json.dumps(out_rows)
        assert data_canary not in json.dumps(out_rows)
        assert secret_val not in json.dumps(storage.get_siem_sinks())
    finally:
        recv.stop()


def test_outbox_cap_drops_delivered_first_then_counts_dropped(tmp_path: Path) -> None:
    storage = _make_storage(tmp_path)
    storage.save_siem_sink(
        "syslog",
        enabled=True,
        config={"protocol": "udp", "host": "127.0.0.1", "port": 9514},
        updated_by="admin",
    )
    id1 = storage.enqueue_siem_event(
        {"event_id": "e1", "event_type": "incident.opened", "incident_id": "i1"},
        max_rows=3,
    )
    storage.mark_siem_delivered(id1, "syslog")
    storage.enqueue_siem_event({"event_id": "e2", "event_type": "incident.opened", "incident_id": "i2"}, max_rows=3)
    storage.enqueue_siem_event({"event_id": "e3", "event_type": "incident.opened", "incident_id": "i3"}, max_rows=3)
    # Cap=3: e1 is delivered, so adding e4 drops e1 without incrementing dropped_count
    storage.enqueue_siem_event({"event_id": "e4", "event_type": "incident.opened", "incident_id": "i4"}, max_rows=3)
    assert storage.get_siem_sinks()["syslog"]["dropped_count"] == 0

    # Now all 3 rows are pending; adding e5 must drop e2 and increment dropped_count
    storage.enqueue_siem_event({"event_id": "e5", "event_type": "incident.opened", "incident_id": "i5"}, max_rows=3)
    assert storage.get_siem_sinks()["syslog"]["dropped_count"] == 1


def test_incident_metrics_threshold_and_medians(tmp_path: Path) -> None:
    storage = _make_storage(tmp_path)
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    for i in range(4):
        storage.save_incident({
            "incident_id": f"inc_m_{i}",
            "subject_kind": "task_tree",
            "subject_id": f"t_{i}",
            "subject_key": f"task_tree:t_{i}",
            "title": f"Incident {i}",
            "severity": "medium",
            "status": "resolved",
            "response_level": "restrict",
            "opened_at": base.isoformat(),
            "acknowledged_at": (base + timedelta(seconds=10 + i)).isoformat(),
            "contained_at": (base + timedelta(seconds=20 + i)).isoformat(),
            "resolved_at": (base + timedelta(seconds=30 + i)).isoformat(),
            "updated_at": base.isoformat(),
            "trigger_to_frozen_ms": 15.0 + i,
        })
    m4 = compute_incident_metrics(storage)
    assert m4["time_to_acknowledge_s"]["count"] == 4
    assert m4["time_to_acknowledge_s"]["enough_data"] is False
    assert m4["time_to_acknowledge_s"]["display"] == "not enough data"

    storage.save_incident({
        "incident_id": "inc_m_4",
        "subject_kind": "task_tree",
        "subject_id": "t_4",
        "subject_key": "task_tree:t_4",
        "title": "Incident 4",
        "severity": "medium",
        "status": "resolved",
        "response_level": "restrict",
        "opened_at": base.isoformat(),
        "acknowledged_at": (base + timedelta(seconds=14)).isoformat(),
        "contained_at": (base + timedelta(seconds=24)).isoformat(),
        "resolved_at": (base + timedelta(seconds=34)).isoformat(),
        "updated_at": base.isoformat(),
        "trigger_to_frozen_ms": 19.0,
    })
    m5 = compute_incident_metrics(storage)
    assert m5["time_to_acknowledge_s"]["count"] == 5
    assert m5["time_to_acknowledge_s"]["enough_data"] is True
    assert m5["time_to_acknowledge_s"]["median"] == 12.0
    assert m5["time_to_contain_s"]["median"] == 22.0
    assert m5["time_to_resolve_s"]["median"] == 32.0
    assert m5["trigger_to_frozen_ms"]["median"] == 17.0
