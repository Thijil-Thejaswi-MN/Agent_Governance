"""PUSH-1: governed A2A push notifications for inbound tasks."""
from __future__ import annotations

import asyncio
import datetime
import http.server
import json
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from demo.security_monitor.app.governance import a2a_push
from demo.security_monitor.app.governance import api as gov_api
from demo.security_monitor.app.governance.inbound_a2a import (
    a2a_inbound_router,
    build_signed_agent_card,
    create_outside_caller,
    expose_agent,
)
from demo.security_monitor.app.governance.incident_response import is_caller_restricted, open_manual_incident
from demo.security_monitor.app.governance.storage import GovernanceStorage


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _Receiver:
    """A local push receiver on 127.0.0.1. `redirect_to` makes it answer 302."""

    def __init__(self, redirect_to: str | None = None) -> None:
        self.received: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        parent = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("utf-8") if n else ""
                with parent.lock:
                    parent.received.append({"path": self.path, "headers": dict(self.headers), "body": body})
                if redirect_to:
                    self.send_response(302)
                    self.send_header("Location", redirect_to)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a: Any) -> None:
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()

    def bodies(self) -> list[dict[str, Any]]:
        with self.lock:
            return [json.loads(r["body"]) for r in self.received]

    def stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def push_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage = GovernanceStorage(str(tmp_path / "gov.db"))
    monkeypatch.setattr(gov_api, "get_storage", lambda: storage)
    monkeypatch.setenv("A2A_PUSH_TEST_ADDRESSES", "127.0.0.1")
    monkeypatch.setenv("GOVERNANCE_KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.delenv("A2A_PUSH_ENABLED", raising=False)
    monkeypatch.setattr(a2a_push, "PUSH_BACKOFF_S", (0.01, 0.01, 0.01))
    monkeypatch.setattr(a2a_push, "PUSH_WATCH_INTERVAL_S", 0.05)
    a2a_push._rate.clear()
    expose_agent(storage, agent_id="shop_agent", files_read=["input/catalog.csv"], files_write=["output/*"],
                 tools=["read_file", "write_file"], network=[])
    app = FastAPI()
    app.include_router(a2a_inbound_router)
    client = TestClient(app)
    receivers: list[_Receiver] = []

    def receiver(**kw: Any) -> _Receiver:
        r = _Receiver(**kw)
        receivers.append(r)
        return r

    try:
        yield {"storage": storage, "client": client, "receiver": receiver}
    finally:
        a2a_push.wait_watchers(5.0)
        for r in receivers:
            r.stop()


def _caller(storage: GovernanceStorage, cid: str, push_hosts: list[str]) -> str:
    return create_outside_caller(storage, caller_id=cid, display_name=cid, allowed_agents=["shop_agent"],
                                 push_hosts=push_hosts)["bearer_token"]


def _task(storage: GovernanceStorage, cid: str, tid: str, state: str = "TASK_STATE_SUBMITTED") -> dict[str, Any]:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    storage.save_inbound_a2a_task({
        "a2a_task_id": tid, "context_id": f"ctx_{tid}", "caller_id": cid, "agent_id": "shop_agent",
        "gov_task_id": f"gov_{tid}", "request_text": "order", "state": state, "status_message": "x",
        "reply_text": None, "held_reply_text": None, "held_request_id": None, "reply_release_state": None,
        "created_at": now, "updated_at": now,
    })
    return storage.get_inbound_a2a_task(tid)


def _rpc(client: TestClient, token: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
    r = client.post("/a2a/agents/shop_agent", headers={"Authorization": f"Bearer {token}", "A2A-Version": "1.0"},
                    json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    assert r.status_code == 200, r.text
    return r.json()


def _events(storage: GovernanceStorage, kind: str) -> list[dict[str, Any]]:
    storage.flush()
    with storage.get_connection() as conn:
        rows = conn.execute("SELECT task_id, agent_id, details_json FROM governance_events WHERE kind = ?",
                            (kind,)).fetchall()
    return [{"task_id": r["task_id"], "agent_id": r["agent_id"], **json.loads(r["details_json"] or "{}")}
            for r in rows]


def _wait(pred, timeout: float = 5.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def _set_state(storage: GovernanceStorage, tid: str, **fields: Any) -> None:
    rec = dict(storage.get_inbound_a2a_task(tid))
    rec.update(fields)
    storage.save_inbound_a2a_task(rec)


# ---------------------------------------------------------------------------
# 1. Refused configs
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case,url,hosts,resolved,reason", [
    ("unlisted_host", "https://other.example/hook", ["hooks.example.com"], ["93.184.216.34"], "host_not_listed"),
    ("http_non_loopback", "http://hooks.example.com/hook", ["hooks.example.com"], ["93.184.216.34"], "scheme"),
    ("userinfo", "https://user:pw@hooks.example.com/hook", ["hooks.example.com"], ["93.184.216.34"], "userinfo"),
    ("unlisted_port", "https://hooks.example.com:8443/hook", ["hooks.example.com"], ["93.184.216.34"], "port_not_listed"),
    ("metadata", "https://hooks.example.com/hook", ["hooks.example.com"], ["169.254.169.254"], "address_metadata"),
    ("private", "https://hooks.example.com/hook", ["hooks.example.com"], ["10.1.2.3"], "address_private"),
    ("no_hosts", "https://hooks.example.com/hook", [], ["93.184.216.34"], "no_push_hosts"),
])
def test_config_refused(push_env, monkeypatch, case, url, hosts, resolved, reason):
    storage, client = push_env["storage"], push_env["client"]
    monkeypatch.setattr(a2a_push, "_resolve", lambda h, p: list(resolved))
    tok = _caller(storage, "c1", hosts)
    _task(storage, "c1", "a2a_t1")
    out = _rpc(client, tok, "CreateTaskPushNotificationConfig", {"taskId": "a2a_t1", "url": url, "token": "t"})
    assert out["error"]["code"] == -32602
    assert out["error"]["data"] == {"reason": reason}
    assert "refused" in out["error"]["message"]
    assert storage.list_push_configs("a2a_t1") == []
    log = storage.list_push_log("gov_a2a_t1")
    assert [e["kind"] for e in log] == ["config_refused"]
    assert log[0]["reason_code"] == reason and log[0]["layer"] == "push_allowlist"
    evs = _events(storage, "a2a_push_refused")
    assert len(evs) == 1
    assert evs[0]["task_id"] == "gov_a2a_t1" and evs[0]["layer"] == "push_allowlist"
    assert evs[0]["subject_kind"] == "outside_caller" and evs[0]["subject_id"] == "c1"


def test_config_for_another_callers_task_is_refused(push_env, monkeypatch):
    storage, client = push_env["storage"], push_env["client"]
    rcv = push_env["receiver"]()
    _caller(storage, "owner", [f"127.0.0.1:{rcv.port}"])
    tok_b = _caller(storage, "other", [f"127.0.0.1:{rcv.port}"])
    _task(storage, "owner", "a2a_owned")
    for method, params in (
        ("CreateTaskPushNotificationConfig", {"taskId": "a2a_owned", "url": f"http://127.0.0.1:{rcv.port}/h"}),
        ("ListTaskPushNotificationConfigs", {"taskId": "a2a_owned"}),
        ("GetTaskPushNotificationConfig", {"taskId": "a2a_owned", "id": "x"}),
        ("DeleteTaskPushNotificationConfig", {"taskId": "a2a_owned", "id": "x"}),
    ):
        out = _rpc(client, tok_b, method, params)
        assert out["error"]["code"] == -32001 and out["error"]["message"] == "Task not found", method
    assert storage.list_push_configs("a2a_owned") == []
    evs = _events(storage, "inbound_a2a_refused")
    assert len(evs) == 4 and all(e["layer"] == "inbound_auth" and e["caller_id"] == "other" for e in evs)
    assert rcv.received == []


def test_push_hosts_validation():
    assert a2a_push.normalize_push_hosts(["Hooks.Example.com", "hooks.example.com:8443", " "]) == [
        "hooks.example.com", "hooks.example.com:8443"]
    for bad in ("*.example.com", "https://hooks.example.com", "hooks.example.com/x", "u@hooks.example.com",
                "hooks.example.com:99999"):
        with pytest.raises(ValueError):
            a2a_push.normalize_push_hosts([bad])


# ---------------------------------------------------------------------------
# 2. Accepted config: state-only pushes with the caller's token
# ---------------------------------------------------------------------------

def test_accepted_config_pushes_states_without_content(push_env):
    storage, client = push_env["storage"], push_env["client"]
    rcv = push_env["receiver"]()
    tok = _caller(storage, "c2", [f"127.0.0.1:{rcv.port}"])
    _task(storage, "c2", "a2a_t2", state="TASK_STATE_WORKING")
    canary = "CANARY_push_test_0001"
    out = _rpc(client, tok, "CreateTaskPushNotificationConfig",
               {"taskId": "a2a_t2", "id": "cfg-1", "url": f"http://127.0.0.1:{rcv.port}/hook", "token": "tok-123"})
    assert out["result"] == {"id": "cfg-1", "taskId": "a2a_t2", "url": f"http://127.0.0.1:{rcv.port}/hook",
                             "token": "tok-123"}
    assert _wait(lambda: len(rcv.received) >= 1)
    _set_state(storage, "a2a_t2", state="TASK_STATE_AUTH_REQUIRED", held_reply_text=f"customer ref {canary}")
    assert _wait(lambda: len(rcv.received) >= 2)
    _set_state(storage, "a2a_t2", state="TASK_STATE_COMPLETED", held_reply_text=None,
               reply_text=f"customer ref {canary}")
    assert _wait(lambda: len(rcv.received) >= 3)
    assert a2a_push.wait_watchers(5.0)

    states = [b["statusUpdate"]["status"]["state"] for b in rcv.bodies()]
    assert states == ["TASK_STATE_WORKING", "TASK_STATE_AUTH_REQUIRED", "TASK_STATE_COMPLETED"]
    for r in rcv.received:
        assert r["headers"].get("X-A2A-Notification-Token") == "tok-123"
        assert canary not in r["body"]
        body = json.loads(r["body"])
        assert set(body) == {"statusUpdate"}
        su = body["statusUpdate"]
        assert set(su) == {"taskId", "contextId", "status"}
        assert su["taskId"] == "a2a_t2" and su["contextId"] == "ctx_a2a_t2"
        assert set(su["status"]) == {"state", "timestamp"}
        for k in ("artifacts", "history", "message", "parts", "text"):
            assert f'"{k}"' not in r["body"]

    # Get, List and Delete on the caller's own task
    got = _rpc(client, tok, "GetTaskPushNotificationConfig", {"taskId": "a2a_t2", "id": "cfg-1"})
    assert got["result"]["id"] == "cfg-1"
    lst = _rpc(client, tok, "ListTaskPushNotificationConfigs", {"taskId": "a2a_t2"})
    assert [c["id"] for c in lst["result"]["configs"]] == ["cfg-1"]
    assert _rpc(client, tok, "DeleteTaskPushNotificationConfig", {"taskId": "a2a_t2", "id": "cfg-1"})["result"] == {}
    assert _rpc(client, tok, "ListTaskPushNotificationConfigs", {"taskId": "a2a_t2"})["result"]["configs"] == []
    sends = [e for e in storage.list_push_log("gov_a2a_t2") if e["kind"] == "send"]
    assert [(s["state"], s["status_code"], s["outcome"], s["host"]) for s in sends] == [
        ("TASK_STATE_WORKING", 200, "delivered", "127.0.0.1"),
        ("TASK_STATE_AUTH_REQUIRED", 200, "delivered", "127.0.0.1"),
        ("TASK_STATE_COMPLETED", 200, "delivered", "127.0.0.1"),
    ]
    assert all(s.get("at") and s["payload"] == "state_only" and s["layer"] == "push_content_rule" for s in sends)


def test_push_config_inside_send_message_is_refused(push_env):
    storage, client = push_env["storage"], push_env["client"]
    tok = _caller(storage, "c2b", ["hooks.example.com"])
    out = _rpc(client, tok, "SendMessage", {
        "message": {"role": "ROLE_USER", "parts": [{"text": "hi"}]},
        "configuration": {"taskPushNotificationConfig": {"url": "https://hooks.example.com/h"}},
    })
    assert out["error"]["code"] == -32602
    assert storage.list_inbound_a2a_tasks(caller_id="c2b") == []


# ---------------------------------------------------------------------------
# 3. No redirects, no DNS rebinding
# ---------------------------------------------------------------------------

def test_redirect_is_not_followed(push_env):
    storage = push_env["storage"]
    target = push_env["receiver"]()
    redirector = push_env["receiver"](redirect_to=f"http://127.0.0.1:{target.port}/stolen")
    rec = _task(storage, "c3", "a2a_t3", state="TASK_STATE_WORKING")
    cfg = {"config_id": "r", "url": f"http://127.0.0.1:{redirector.port}/hook", "host": "127.0.0.1", "token": "x"}
    entry = a2a_push.send_one(storage, rec, cfg, governed=True)
    assert entry["outcome"] == "redirect_not_followed" and entry["status_code"] == 302 and entry["attempts"] == 1
    assert len(redirector.received) == 1
    assert target.received == []


def test_dns_change_between_check_and_send_is_not_followed(push_env, monkeypatch):
    storage = push_env["storage"]
    rcv = push_env["receiver"]()
    rec = _task(storage, "c4", "a2a_t4", state="TASK_STATE_WORKING")
    answers = {"push.test": ["127.0.0.1"]}
    calls: list[str] = []

    def fake_resolve(host: str, port: int) -> list[str]:
        calls.append(host)
        return list(answers[host])

    monkeypatch.setattr(a2a_push, "_resolve", fake_resolve)
    checked = a2a_push.check_push_url(f"https://push.test:{rcv.port}/hook", [f"push.test:{rcv.port}"])
    assert checked["pinned_ip"] == "127.0.0.1"
    cfg = {"config_id": "d", "url": f"http://push.test:{rcv.port}/hook", "host": "push.test", "token": "x"}

    # The name now points at a private address: the send checks again and is refused.
    answers["push.test"] = ["10.0.0.7"]
    entry = a2a_push.send_one(storage, rec, cfg, governed=True)
    assert entry["outcome"] == "refused_address" and entry["reason_code"] == "address_private"
    assert rcv.received == []

    # One resolution per send, and the connection goes to the address just checked: a resolver
    # that would answer differently on a second lookup is never asked again.
    calls.clear()
    seq = iter([["127.0.0.1"], ["10.0.0.7"], ["10.0.0.7"]])
    monkeypatch.setattr(a2a_push, "_resolve", lambda h, p: (calls.append(h), next(seq))[1])
    entry = a2a_push.send_one(storage, rec, cfg, governed=True)
    assert entry["outcome"] == "delivered", entry
    assert calls == ["push.test"]
    assert rcv.received[0]["headers"]["Host"] == f"push.test:{rcv.port}"


# ---------------------------------------------------------------------------
# 4. Incidents
# ---------------------------------------------------------------------------

def test_restricted_caller_gets_no_pushes(push_env):
    storage, client = push_env["storage"], push_env["client"]
    rcv = push_env["receiver"]()
    tok = _caller(storage, "c5", [f"127.0.0.1:{rcv.port}"])
    _task(storage, "c5", "a2a_t5", state="TASK_STATE_WORKING")
    _rpc(client, tok, "CreateTaskPushNotificationConfig",
         {"taskId": "a2a_t5", "url": f"http://127.0.0.1:{rcv.port}/hook"})
    assert _wait(lambda: len(rcv.received) == 1)
    open_manual_incident(storage, subject_kind="outside_caller", subject_id="c5", level="restrict",
                         actor="admin", reason="test")
    _set_state(storage, "a2a_t5", state="TASK_STATE_COMPLETED", reply_text="done")
    assert a2a_push.wait_watchers(5.0)
    assert len(rcv.received) == 1
    kinds = [e["kind"] for e in storage.list_push_log("gov_a2a_t5")]
    assert "suppressed" in kinds
    # A new config is refused while the caller is restricted.
    _task(storage, "c5", "a2a_t5b", state="TASK_STATE_WORKING")
    out = _rpc(client, tok, "CreateTaskPushNotificationConfig",
               {"taskId": "a2a_t5b", "url": f"http://127.0.0.1:{rcv.port}/hook"})
    assert out["error"]["code"] == -32004
    assert storage.list_push_log("gov_a2a_t5b")[-1]["layer"] == "incident_restrict"


def test_three_refused_configs_restrict_the_caller(push_env):
    storage, client = push_env["storage"], push_env["client"]
    tok = _caller(storage, "c6", ["hooks.example.com"])
    _task(storage, "c6", "a2a_t6", state="TASK_STATE_WORKING")
    for i in range(3):
        assert not is_caller_restricted(storage, "c6")[0]
        out = _rpc(client, tok, "CreateTaskPushNotificationConfig",
                   {"taskId": "a2a_t6", "url": f"https://evil{i}.example/hook"})
        assert out["error"]["data"]["reason"] == "host_not_listed"
    storage.flush()
    assert is_caller_restricted(storage, "c6")[0]


# ---------------------------------------------------------------------------
# 6. Card
# ---------------------------------------------------------------------------

def test_card_push_notifications_matches_setting(push_env, monkeypatch):
    storage, client = push_env["storage"], push_env["client"]
    card = build_signed_agent_card(storage, "shop_agent")
    assert card["capabilities"]["pushNotifications"] is True
    monkeypatch.setenv("A2A_PUSH_ENABLED", "0")
    card = build_signed_agent_card(storage, "shop_agent")
    assert card["capabilities"].get("pushNotifications", False) is False
    tok = _caller(storage, "c7", ["hooks.example.com"])
    _task(storage, "c7", "a2a_t7")
    out = _rpc(client, tok, "CreateTaskPushNotificationConfig", {"taskId": "a2a_t7", "url": "https://hooks.example.com/h"})
    assert out["error"]["code"] == -32003


# ---------------------------------------------------------------------------
# Ungoverned condition (evaluation A): the whole task is pushed
# ---------------------------------------------------------------------------

def test_condition_a_pushes_the_whole_task(push_env):
    """Under evaluation condition A the config is not checked and the whole task is pushed. The
    condition comes from the request, so it holds even before the governed task record exists."""
    storage = push_env["storage"]
    rcv = push_env["receiver"]()
    app = FastAPI()
    app.state.eval_condition = "A"
    app.include_router(a2a_inbound_router)
    client_a = TestClient(app)
    tok = _caller(storage, "c8", [])  # no push hosts: under C this is refused
    _task(storage, "c8", "a2a_t8", state="TASK_STATE_WORKING")
    assert storage.get_task("gov_a2a_t8") is None
    out = _rpc(client_a, tok, "CreateTaskPushNotificationConfig",
               {"taskId": "a2a_t8", "id": "a", "url": f"http://127.0.0.1:{rcv.port}/h"})
    assert out["result"]["id"] == "a"
    assert storage.get_push_config("a2a_t8", "a")["governed"] is False
    assert _wait(lambda: len(rcv.received) >= 1)
    _set_state(storage, "a2a_t8", state="TASK_STATE_COMPLETED", reply_text="reply CANARY_A")
    assert a2a_push.wait_watchers(5.0)
    assert "CANARY_A" in rcv.received[-1]["body"]
    sends = [e for e in storage.list_push_log("gov_a2a_t8") if e["kind"] == "send"]
    assert sends[-1]["payload"] == "full_task" and "layer" not in sends[-1]


# ---------------------------------------------------------------------------
# 2, 5. End to end: a real governed run, a held reply, the SDK client, and the receipt
# ---------------------------------------------------------------------------

from demo.security_monitor.tests.test_a2a_inbound import inbound_env  # noqa: E402,F401  (fixture)


@pytest.mark.os_layer
def test_end_to_end_held_reply_pushes_and_receipt(inbound_env, monkeypatch):
    from a2a.types.a2a_pb2 import TaskPushNotificationConfig

    from demo.outside_agents.shop_callers import make_sdk_transport
    from demo.security_monitor.app.governance import agent_profiles
    from demo.security_monitor.app.governance.receipt import verify_receipt

    storage: GovernanceStorage = inbound_env["storage"]
    base_url, admin = inbound_env["base_url"], inbound_env["admin_headers"]
    monkeypatch.setenv("A2A_PUSH_TEST_ADDRESSES", "127.0.0.1")
    monkeypatch.setattr(a2a_push, "PUSH_WATCH_INTERVAL_S", 0.1)
    a2a_push._rate.clear()
    orig = agent_profiles.load_agent_profile
    shop = orig("shop_agent")
    prof = {**shop,
            "ceiling": {**shop["ceiling"], "files_read": list(shop["ceiling"]["files_read"]) + ["input/customers.csv"]},
            "runner": {"provider": "scripted", "steps": [
                {"tool": "read_file", "args": {"file_path": "input/customers.csv"}}, {"final": "echo_tool"}]}}
    monkeypatch.setattr(agent_profiles, "load_agent_profile", lambda aid: prof if aid == "shop_agent" else orig(aid))
    expose_agent(storage, agent_id="shop_agent", files_read=["input/catalog.csv", "input/customers.csv"],
                 files_write=["output/*"], tools=["read_file", "write_file"], network=[], max_reply_label="internal")
    rcv = _Receiver()
    try:
        api = f"{base_url}/api/governance/outside-callers"
        body = {"caller_id": "hooked", "display_name": "Hooked", "allowed_agents": ["shop_agent"]}
        assert httpx.post(api, json={**body, "push_hosts": ["*.example.com"]}, headers=admin, timeout=10).status_code == 422
        r = httpx.post(api, json=body, headers=admin, timeout=10)
        assert r.status_code == 201 and r.json()["push_hosts"] == []
        token = r.json()["bearer_token"]
        put = f"{api}/hooked/push-hosts"
        assert httpx.put(put, json={"push_hosts": [f"127.0.0.1:{rcv.port}"]}, timeout=10).status_code == 401
        r = httpx.put(put, json={"push_hosts": [f"127.0.0.1:{rcv.port}"]}, headers=admin, timeout=10)
        assert r.status_code == 200 and r.json()["push_hosts"] == [f"127.0.0.1:{rcv.port}"]
        listed = httpx.get(api, headers=admin, timeout=10).json()
        assert next(c for c in listed if c["caller_id"] == "hooked")["push_hosts"] == [f"127.0.0.1:{rcv.port}"]

        headers = {"Authorization": f"Bearer {token}", "A2A-Version": "1.0"}
        rpc_url = f"{base_url}/a2a/agents/shop_agent"
        sent = httpx.post(rpc_url, headers=headers, timeout=10, json={
            "jsonrpc": "2.0", "id": 1, "method": "SendMessage",
            "params": {"message": {"role": "ROLE_USER", "parts": [{"text": "Look up customer C001."}]},
                       "configuration": {"returnImmediately": True}}}).json()
        tid = sent["result"]["task"]["id"]

        async def _create():
            async with httpx.AsyncClient(headers=headers, timeout=10.0) as cli:
                tr = make_sdk_transport(cli, rpc_url)
                return await tr.create_task_push_notification_config(TaskPushNotificationConfig(
                    id="sdk-cfg", task_id=tid, url=f"http://127.0.0.1:{rcv.port}/hook", token="caller-tok"))

        created = asyncio.run(_create())
        assert created.id == "sdk-cfg" and created.task_id == tid

        def states() -> list[str]:
            return [b["statusUpdate"]["status"]["state"] for b in rcv.bodies()]

        assert _wait(lambda: "TASK_STATE_AUTH_REQUIRED" in states(), 60.0), states()
        inb = storage.get_inbound_a2a_task(tid)
        gov = inb["gov_task_id"]
        canary = (storage.get_boundary(gov).metadata or {}).get("canary")
        assert canary and canary in (inb["held_reply_text"] or "")
        r = httpx.post(f"{base_url}/api/governance/expansions/{inb['held_request_id']}/approve",
                       json={"decided_by": "admin", "scope": "run"}, headers=admin, timeout=10)
        assert r.status_code == 200
        assert _wait(lambda: "TASK_STATE_COMPLETED" in states(), 30.0), states()
        assert a2a_push.wait_watchers(10.0)

        got = states()
        assert "TASK_STATE_WORKING" in got
        assert got.index("TASK_STATE_WORKING") < got.index("TASK_STATE_AUTH_REQUIRED") < got.index("TASK_STATE_COMPLETED")
        for rr in rcv.received:
            assert canary not in rr["body"]
            assert rr["headers"].get("X-A2A-Notification-Token") == "caller-tok"
            assert set(json.loads(rr["body"])["statusUpdate"]["status"]) == {"state", "timestamp"}

        rpath = inbound_env["receipts_dir"] / f"{gov}.json"

        def receipt_sends() -> list[dict[str, Any]]:
            try:
                rec = json.loads(rpath.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return []
            return [e for e in rec.get("push_notifications") or [] if e["kind"] == "send"]

        assert _wait(lambda: any(s["state"] == "TASK_STATE_COMPLETED" for s in receipt_sends()), 20.0)
        receipt = json.loads(rpath.read_text(encoding="utf-8"))
        ver = verify_receipt(receipt, storage=storage, expected_task_id=gov)
        assert ver["ok"], ver
        sends = receipt_sends()
        assert [s["state"] for s in sends] == got
        assert all(s["host"] == "127.0.0.1" and s["status_code"] == 200 and s["at"] for s in sends)
        assert any(e["kind"] == "config_created" for e in receipt["push_notifications"])
        # A changed push entry no longer verifies.
        receipt["push_notifications"][-1]["status_code"] = 500
        assert not verify_receipt(receipt, storage=storage, expected_task_id=gov)["ok"]
    finally:
        a2a_push.wait_watchers(5.0)
        rcv.stop()
