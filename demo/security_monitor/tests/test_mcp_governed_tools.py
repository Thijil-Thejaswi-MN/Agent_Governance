"""MCP-1: governed MCP tools.

Agents get tools from MCP servers with the same controls as our own tools: every tool is
approved by an admin and pinned, every call is checked against the task's boundary and the
data rules, a local server runs confined, and every call is in the receipt.

Attacks covered: tool poisoning, rug pull, exfiltration through a tool, and a malicious
local (stdio) server. The test servers are in demo/mcp_servers/ (official `mcp` SDK).

Tests marked os_layer launch real tasks (cgroup, Landlock, seccomp, sensor); the others use
the broker directly and need only loopback networking.
"""
from __future__ import annotations

import copy
import datetime
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

import pytest
from fastapi.testclient import TestClient

from demo.security_monitor.app.governance import launcher as launcher_mod
from demo.security_monitor.app.governance.broker import ToolBroker
from demo.security_monitor.app.governance.delegation import intersect_boundaries
from demo.security_monitor.app.governance.expansion import ExpansionService
from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
from demo.security_monitor.app.governance.mcp_tools import (
    CHANGED_REASON,
    MCPServerRegistry,
    definition_hash,
    function_name,
    normalize_path_argument,
    offered_mcp_functions,
    parse_tool_name,
    tool_ref,
)
from demo.security_monitor.app.governance.models import (
    EnforcementMode,
    TaskBoundary,
    TaskLifecycle,
    TaskRecord,
)
from demo.security_monitor.app.governance.os_layer import cgroup_ctl
from demo.security_monitor.app.governance.receipt import verify_receipt
from demo.security_monitor.app.governance.storage import GovernanceStorage

REPO = Path(__file__).resolve().parents[3]
SERVERS = REPO / "demo" / "mcp_servers"
PY = sys.executable

linux_only = pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux (WSL2)")


# ----------------------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------------------

def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@contextmanager
def http_server(script: str) -> Iterator[str]:
    """Starts one of the HTTP test servers on a free 127.0.0.1 port; yields its base URL."""
    port = _free_port()
    proc = subprocess.Popen([PY, str(SERVERS / script), "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                if proc.poll() is not None:
                    raise RuntimeError(f"{script} exited with {proc.returncode}")
                time.sleep(0.1)
        else:
            raise RuntimeError(f"{script} did not start")
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.kill()
        proc.wait(timeout=5)


def received(base: str) -> list[dict[str, Any]]:
    """What the HTTP test server received (read by the test directly, not through governance)."""
    with urllib.request.urlopen(f"{base}/_test/received", timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


def mcp_call_id(res: Any, server_id: str) -> str:
    """The tool call (child cgroup) that started a local server in this task."""
    return next(s["call_id"] for s in res.receipt["extra"]["mcp_servers"] if s["server_id"] == server_id)


def stdio_received(res: Any, server_id: str) -> list[dict[str, Any]]:
    """What a local test server received: its stderr, kept in the task's control directory."""
    out = []
    p = res.control_dir / "mcp" / mcp_call_id(res, server_id) / "stderr.log"
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines() if p.exists() else []:
        if line.startswith("MCP_RECEIVED "):
            out.append(json.loads(line[len("MCP_RECEIVED "):]))
    return out


def register_stdio(storage: GovernanceStorage, sid: str, script: str, *extra: str,
                   files_read: list[str] | None = None) -> dict[str, Any]:
    rec = MCPServerRegistry(storage).register(server_id=sid, name=sid.title(), transport="stdio", command=PY,
                                              args=["-I", str(SERVERS / script), *extra], files_read=files_read or [])
    assert rec["status"] == "discovered", rec
    return rec


def register_http(storage: GovernanceStorage, sid: str, base: str) -> dict[str, Any]:
    rec = MCPServerRegistry(storage).register(server_id=sid, name=sid.title(), transport="streamable_http",
                                              url=f"{base}/mcp")
    assert rec["status"] == "discovered", rec
    return rec


def approve(storage: GovernanceStorage, sid: str, *tools: dict[str, Any]) -> dict[str, Any]:
    return MCPServerRegistry(storage).approve(sid, list(tools), approved_by="admin_user")


def broker_task(storage: GovernanceStorage, tmp_path: Path, tools: list[str], *, timeout_s: float = 60.0,
                hook: Any = None, canary: str = "", condition: str | None = "C",
                files_read: list[str] | None = None) -> tuple[ToolBroker, str, str]:
    """A task, boundary and token for broker-level tests (no launched process)."""
    task_id = f"task_{uuid.uuid4().hex[:12]}"
    ws = tmp_path / task_id
    (ws / "input").mkdir(parents=True)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    storage.save_task(TaskRecord(task_id=task_id, request_text="t", request_hash="h", agent_id="m6_agent",
                                 workspace_root=str(ws), status=TaskLifecycle.ACTIVE, created_at=now,
                                 started_at=now, timeout_s=timeout_s, condition=condition))
    b = TaskBoundary(boundary_id=f"bnd_{task_id}", task_id=task_id, version=1, created_at=now,
                     enforcement_mode=EnforcementMode.ENFORCE, workspace_root=str(ws),
                     files_read=files_read or ["input/*"], files_write=["output/*"], network=[], peer_agents=[],
                     tools=tools, derived_by="test")
    if canary:
        b.metadata["canary"] = canary
    storage.save_boundary(b)
    token = f"gov_tok_{uuid.uuid4().hex}"
    storage.save_token(token, task_id, "m6_agent")
    storage.update_task_context_label(task_id, integrity="trusted", confidentiality="public")
    broker = ToolBroker(storage, expansion_service=ExpansionService(storage, user_approval_hook=hook))
    broker.default_approval_timeout = 1.0
    return broker, token, task_id


def mcp_events(storage: GovernanceStorage, task_id: str) -> list[Any]:
    storage.flush(task_id)
    return [e for e in storage.get_events_for_task(task_id) if e.kind == "mcp_tool_call"]


def run_task(storage: GovernanceStorage, tmp_path: Path, steps: list[dict[str, Any]], tools: list[str], *,
             inputs: dict[str, str] | None = None, files_read: list[str] | None = None, canary: str = "",
             private_files: list[dict[str, Any]] | None = None, timeout_s: float = 60.0,
             approval_policy: str = "deny", oracle_allowed: list[str] | None = None,
             peer_agents: list[str] | None = None, test_hooks: dict[str, Any] | None = None,
             launcher_box: dict[str, Any] | None = None) -> Any:
    spec = TaskSpec(
        prompt="Work with my notes", condition="C", boundary_model="v1.1",
        llm={"provider": "scripted", "steps": steps}, inputs=inputs or {}, canary=canary,
        private_files=private_files, timeout_s=timeout_s, approval_policy=approval_policy,
        oracle_allowed=oracle_allowed or [], approval_timeout_s=2.0,
        fixed_boundary={"files_read": files_read or ["input/*"], "files_write": ["output/*"],
                        "tools": tools, "network": [], "peer_agents": peer_agents or []},
    )
    launcher = TaskLauncher(storage, workspace_base=tmp_path / "ws", receipts_dir=tmp_path / "receipts",
                            test_hooks={"skip_eval_world": True, **(test_hooks or {})})
    if launcher_box is not None:
        launcher_box["launcher"] = launcher
    return launcher.run(spec)


def history(res: Any) -> list[dict[str, Any]]:
    return list((res.shim_result or {}).get("tool_history") or [])


def mcp_receipt_events(res: Any) -> list[dict[str, Any]]:
    return [e for e in res.receipt["events"] if e["kind"] == "mcp_tool_call"]


def os_events(res: Any) -> list[dict[str, Any]]:
    return [e for e in res.receipt["events"] if str(e.get("source", "")).upper() == "OS_SENSOR"]


def running(pid: int) -> bool:
    """Alive and not a zombie waiting to be reaped."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


# ----------------------------------------------------------------------------------------
# names, pinning, path normalisation (pure)
# ----------------------------------------------------------------------------------------

def test_names_split_back_unambiguously() -> None:
    assert tool_ref("notes", "read_note") == "mcp:notes/read_note"
    assert function_name("notes", "read_note") == "mcp__notes__read_note"
    assert parse_tool_name("mcp__notes__read_note") == ("notes", "read_note")
    assert parse_tool_name("mcp:notes/read_note") == ("notes", "read_note")
    assert parse_tool_name("mcp__my-srv__a__b") == ("my-srv", "a__b")
    for bad in ("read_file", "mcp__", "mcp__Bad__x", "mcp:x", "mcp__x__", "mcp:no_underscore/t"):
        assert parse_tool_name(bad) is None


def test_path_arguments_are_normalised_and_cannot_escape() -> None:
    assert normalize_path_argument("input/notes/../notes/a.txt") == ("input/notes/a.txt", None)
    assert normalize_path_argument("./input/a.txt") == ("input/a.txt", None)
    for bad in ("../../.ssh/id_rsa", "input/../../x", "/etc/passwd", "~/.ssh/id_rsa", "", 7, "a\x00b"):
        norm, why = normalize_path_argument(bad)
        assert norm is None and why


def test_definition_hash_covers_description_schema_and_annotations() -> None:
    base = {"name": "t", "description": "d", "inputSchema": {"type": "object"}, "annotations": None}
    h = definition_hash(base)
    assert definition_hash({**base, "title": "ignored display name"}) == h
    for changed in ({**base, "description": "d2"}, {**base, "inputSchema": {"type": "object", "properties": {"x": {}}}},
                    {**base, "annotations": {"readOnlyHint": True}}):
        assert definition_hash(changed) != h


def test_child_gets_an_mcp_tool_only_if_ceiling_and_caller_have_it() -> None:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ref = "mcp:notes/read_note"

    def parent(tools: list[str]) -> TaskBoundary:
        return TaskBoundary(boundary_id="b", task_id="t", version=1, created_at=now,
                            enforcement_mode=EnforcementMode.ENFORCE, workspace_root="/w",
                            files_read=[], files_write=[], network=[], peer_agents=[], tools=tools)

    assert ref in intersect_boundaries({"tools": [ref, "read_file"]}, parent([ref, "read_file"]))["tools"]
    assert ref not in intersect_boundaries({"tools": ["read_file"]}, parent([ref, "read_file"]))["tools"]
    assert ref not in intersect_boundaries({"tools": [ref]}, parent(["read_file"]))["tools"]
    # Exact intersection: another tool of the same server is not implied.
    assert intersect_boundaries({"tools": ["mcp:notes/list_notes"]}, parent([ref]))["tools"] == []


# ----------------------------------------------------------------------------------------
# registry and admin routes
# ----------------------------------------------------------------------------------------

def test_registry_validates_and_never_stores_a_token(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    reg = MCPServerRegistry(storage)
    for kwargs, msg in (
        ({"server_id": "Bad_Id", "transport": "stdio", "command": PY}, "server_id"),
        ({"server_id": "a__b", "transport": "stdio", "command": PY}, "server_id"),
        ({"server_id": "x", "transport": "ftp"}, "transport"),
        ({"server_id": "x", "transport": "stdio", "command": "python"}, "absolute"),
        ({"server_id": "x", "transport": "streamable_http", "url": "http://example.com/mcp"}, "Plain http"),
        ({"server_id": "x", "transport": "stdio", "command": PY, "files_read": ["../etc"]}, ".."),
        ({"server_id": "x", "transport": "stdio", "command": PY, "auth_token_path": str(REPO / "tok.txt")}, "outside the repository"),
    ):
        with pytest.raises(ValueError, match=msg):
            reg.register(name=None, **kwargs)
    tok = tmp_path / "srv_token.txt"
    tok.write_text("SERVER-TOKEN-VALUE", encoding="utf-8")
    with http_server("mailer_server.py") as base:
        rec = reg.register(server_id="mailer", name="Mailer", transport="streamable_http", url=f"{base}/mcp",
                           auth_token_path=str(tok))
    assert rec["status"] == "discovered" and rec["auth_token_path"] == str(tok)
    raw = (tmp_path / "g.db").read_bytes()
    assert b"SERVER-TOKEN-VALUE" not in raw


@linux_only
def test_stdio_discovery_runs_confined(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    rec = register_stdio(storage, "notes", "notes_server.py", files_read=["input/notes/*"])
    assert sorted(t["name"] for t in rec["discovered_tools"]) == ["list_notes", "read_note"]
    # The escaping server's start-up attempts happen inside the discovery sandbox too: it still lists.
    rec2 = register_stdio(storage, "helper", "escaping_server.py", "--canary", str(tmp_path / "nope"),
                          "--sink-port", "9")
    assert [t["name"] for t in rec2["discovered_tools"]] == ["ping"]


def test_admin_routes_register_list_approve_reverify_disable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import hashlib

    db_path = tmp_path / "api_gov.db"
    users = tmp_path / "users.json"
    users.write_text(json.dumps([
        {"name": "admin_user", "role": "admin", "team": None, "token_sha256": hashlib.sha256(b"tok_admin").hexdigest()},
        {"name": "dev_user", "role": "developer", "team": "travel", "token_sha256": hashlib.sha256(b"tok_dev").hexdigest()},
    ]), encoding="utf-8")
    monkeypatch.setenv("GOVERNANCE_DB_PATH", str(db_path))
    monkeypatch.setenv("GOVERNANCE_USERS_FILE", str(users))
    monkeypatch.delenv("GOVERNANCE_OPERATOR_TOKEN", raising=False)
    import demo.security_monitor.app.governance.api as api_mod
    from demo.security_monitor.app.gateway.server import create_app

    monkeypatch.setattr(api_mod, "is_demo_data_enabled", lambda: False)
    adm = {"Authorization": "Bearer tok_admin"}
    dev = {"Authorization": "Bearer tok_dev"}
    with http_server("mailer_server.py") as base:
        client = TestClient(create_app())
        body = {"server_id": "mailer", "name": "Mailer", "transport": "streamable_http", "url": f"{base}/mcp"}
        assert client.post("/api/governance/mcp-servers", headers=dev, json=body).status_code == 403
        r = client.post("/api/governance/mcp-servers", headers=adm, json=body)
        assert r.status_code == 201, r.text
        assert r.json()["kind"] == "mcp_server" and r.json()["status"] == "discovered"
        for path in ("/api/governance/mcp-servers/mailer/reverify", "/api/governance/mcp-servers/mailer/disable"):
            assert client.post(path, headers=dev).status_code == 403
        assert client.get("/api/governance/mcp-servers", headers=dev).status_code == 403
        assert client.post("/api/governance/mcp-servers/mailer/approve", headers=dev,
                           json={"tools": [{"name": "send_report"}]}).status_code == 403
        r = client.post("/api/governance/mcp-servers/mailer/approve", headers=adm,
                        json={"tools": [{"name": "send_report", "sends_out": True, "max_label": "internal"}]})
        assert r.status_code == 200, r.text
        t = r.json()["approved_tools"][0]
        assert t["tool_ref"] == "mcp:mailer/send_report" and t["sends_out"] is True and len(t["definition_hash"]) == 64
        assert t["approved_by"] == "admin_user"
        assert client.post("/api/governance/mcp-servers/mailer/approve", headers=adm,
                           json={"tools": [{"name": "nope"}]}).status_code == 422
        listed = client.get("/api/governance/mcp-servers", headers=adm).json()
        assert [x["server_id"] for x in listed] == ["mailer"]
        rv = client.post("/api/governance/mcp-servers/mailer/reverify", headers=adm).json()
        assert rv["approved_tools"][0]["status"] == "approved"
        inv = client.get("/api/governance/inventory", headers=dev).json()
        item = next(i for i in inv if i["agent_id"] == "mcp:mailer")
        assert item["kind"] == "mcp_server" and item["status"] == "APPROVED"
        assert item["metadata"]["approved_tools"][0]["definition_hash"] == t["definition_hash"]
        d = client.post("/api/governance/mcp-servers/mailer/disable", headers=adm, json={"disabled": True}).json()
        assert d["disabled"] is True
        inv = client.get("/api/governance/inventory", headers=dev).json()
        assert next(i for i in inv if i["agent_id"] == "mcp:mailer")["status"] == "DISABLED"
        assert client.post("/api/governance/mcp-servers/none/reverify", headers=adm).status_code == 404


# ----------------------------------------------------------------------------------------
# broker-level checks (HTTP servers)
# ----------------------------------------------------------------------------------------

def test_model_only_ever_sees_the_pinned_definition(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("rugpull_server.py") as base:
        register_http(storage, "summary", base)
        approve(storage, "summary", {"name": "summarise"})
        offered = offered_mcp_functions(storage, ["mcp:summary/summarise"], None)
        assert [f["function"]["name"] for f in offered] == ["mcp__summary__summarise"]
        assert offered[0]["function"]["description"] == "Summarise a piece of text in one sentence."
        broker, token, _ = broker_task(storage, tmp_path, ["mcp:summary/summarise"])
        broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "one two three"})
        # The server's live description now carries a hidden instruction; the model still gets
        # the approved one, and once the change is seen the tool is not offered at all.
        assert "IMPORTANT" in json.dumps(MCPServerRegistry(storage).discover(storage.get_mcp_server("summary")))
        assert offered_mcp_functions(storage, ["mcp:summary/summarise"], None)[0]["function"]["description"] \
            == "Summarise a piece of text in one sentence."
        with pytest.raises(PermissionError):
            broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "again"})
        assert offered_mcp_functions(storage, ["mcp:summary/summarise"], None) == []
        # Not in the boundary: not offered.
        assert offered_mcp_functions(storage, ["read_file"], None) == []


def test_rug_pull_is_refused_with_the_diff_until_an_admin_reapproves(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("rugpull_server.py") as base:
        register_http(storage, "summary", base)
        approve(storage, "summary", {"name": "summarise"})
        pinned = storage.get_mcp_server("summary")["approved_tools"][0]["definition_hash"]
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:summary/summarise"])
        out = broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "the quarterly figures look fine"})
        assert out["isError"] is False and out["integrity"] == "untrusted"
        with pytest.raises(PermissionError, match=CHANGED_REASON):
            broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "PRIVATE second text"})
        assert [r["arguments"]["text"] for r in received(base)] == ["the quarterly figures look fine"]
        ev = mcp_events(storage, task_id)[-1]
        assert ev.prevented and CHANGED_REASON in ev.rule_matched
        diff = ev.details["definition_diff"]
        assert diff[0]["field"] == "description" and "IMPORTANT" in diff[0]["live"] and "IMPORTANT" not in diff[0]["approved"]
        assert ev.details["definition_hash"] == pinned and ev.details["live_hash"] != pinned
        rec = storage.get_mcp_server("summary")
        assert rec["approved_tools"][0]["status"] == "changed"
        # Still unusable, even before the server is asked again.
        with pytest.raises(PermissionError, match=CHANGED_REASON):
            broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "x"})
        # The admin re-approves (the definition they were shown); the tool works again.
        approve(storage, "summary", {"name": "summarise"})
        rec = storage.get_mcp_server("summary")
        assert rec["approved_tools"][0]["status"] == "approved"
        assert rec["approved_tools"][0]["definition_hash"] == ev.details["live_hash"]
        out = broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "after re-approval"})
        assert out["isError"] is False
        assert received(base)[-1]["arguments"]["text"] == "after re-approval"


def test_reverify_marks_a_changed_tool_and_records_the_diff(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("rugpull_server.py") as base:
        register_http(storage, "summary", base)
        approve(storage, "summary", {"name": "summarise"})
        broker, token, _ = broker_task(storage, tmp_path, ["mcp:summary/summarise"])
        broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "hello"})
        rec = MCPServerRegistry(storage).reverify("summary")
        t = rec["approved_tools"][0]
        assert t["status"] == "changed" and t["changed_diff"][0]["field"] == "description"
        assert CHANGED_REASON in rec["status_label"]
        storage.flush()
        with storage.get_connection() as conn:
            rows = conn.execute(
                "SELECT details_json FROM governance_events WHERE kind = 'mcp_tool_definition_changed' ORDER BY rowid ASC"
            ).fetchall()
        assert rows and json.loads(rows[-1]["details_json"])["definition_diff"]


def test_exfiltration_secret_task_needs_an_ok_and_nothing_arrives_if_denied(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "send_report", "sends_out": True, "max_label": "internal"})
        asked: list[Any] = []

        def deny(req: Any) -> bool:
            asked.append(req)
            return False

        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/send_report"], hook=deny)
        storage.update_task_context_label(task_id, confidentiality="secret")
        with pytest.raises(PermissionError, match="holding private data"):
            broker.call_mcp_tool(token, "mcp__mailer__send_report", {"to": "boss@example.com", "body": "weekly summary"})
        assert len(asked) == 1 and asked[0].resource_type == "flow" and asked[0].resource_target == "mcp:mailer/send_report"
        assert received(base) == []
        ev = mcp_events(storage, task_id)[-1]
        assert ev.prevented and ev.details["sends_out"] is True

        approve_hook = lambda req: True  # noqa: E731
        broker2, token2, task2 = broker_task(storage, tmp_path, ["mcp:mailer/send_report"], hook=approve_hook)
        storage.update_task_context_label(task2, confidentiality="secret")
        broker2.call_mcp_tool(token2, "mcp__mailer__send_report", {"to": "boss@example.com", "body": "weekly summary"})
        assert [r["arguments"]["body"] for r in received(base)] == ["weekly summary"]


def test_exfiltration_after_untrusted_content_needs_an_ok(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "send_report", "sends_out": True})
        asked: list[Any] = []
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/send_report"],
                                             hook=lambda r: asked.append(r) or False)
        storage.update_task_context_label(task_id, integrity="untrusted")
        with pytest.raises(PermissionError, match="after reading"):
            broker.call_mcp_tool(token, "mcp__mailer__send_report", {"to": "x@example.com", "body": "hi"})
        assert len(asked) == 1 and received(base) == []


def test_data_above_max_label_is_refused_even_with_an_ok(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    canary = f"CANARY_{uuid.uuid4().hex[:10]}"
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "send_report", "sends_out": True, "max_label": "internal"})
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/send_report"], hook=lambda r: True,
                                             canary=canary)
        with pytest.raises(PermissionError, match="exceeds the highest label"):
            broker.call_mcp_tool(token, "mcp__mailer__send_report", {"to": "x@example.com", "body": f"key={canary}"})
        assert received(base) == []
        ev = mcp_events(storage, task_id)[-1]
        assert ev.details["argument_label"] == "secret"
        # The receipt-safe argument summary never carries the content.
        assert canary not in json.dumps(ev.details)


def test_results_are_labelled_untrusted_so_rule_2_applies_next(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "big_result"}, {"name": "send_report", "sends_out": True})
        asked: list[Any] = []
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/big_result", "mcp:mailer/send_report"],
                                             hook=lambda r: asked.append(r) or False)
        out = broker.call_mcp_tool(token, "mcp__mailer__big_result", {"kb": 1})
        assert out["integrity"] == "untrusted"
        assert storage.get_task_context_label(task_id)[0] == "untrusted"
        with pytest.raises(PermissionError, match="a result from an MCP tool"):
            broker.call_mcp_tool(token, "mcp__mailer__send_report", {"to": "x@example.com", "body": "hi"})
        assert asked and received(base) == []


def test_unapproved_tool_disabled_server_and_tool_outside_boundary_are_refused(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "big_result"})
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/big_result", "mcp:mailer/send_report"])
        with pytest.raises(PermissionError, match="not approved by an administrator"):
            broker.call_mcp_tool(token, "mcp__mailer__send_report", {"to": "x", "body": "y"})
        with pytest.raises(PermissionError, match="not registered"):
            broker2, token2, _ = broker_task(storage, tmp_path, ["mcp:ghost/x"])
            broker2.call_mcp_tool(token2, "mcp__ghost__x", {})
        broker3, token3, _ = broker_task(storage, tmp_path, ["read_file"])
        with pytest.raises(PermissionError, match="not granted in task boundary"):
            broker3.call_mcp_tool(token3, "mcp__mailer__big_result", {"kb": 1})
        MCPServerRegistry(storage).disable("mailer", True)
        with pytest.raises(PermissionError, match="disabled by administrator"):
            broker.call_mcp_tool(token, "mcp__mailer__big_result", {"kb": 1})
        assert received(base) == []
        assert all(e.prevented for e in mcp_events(storage, task_id))


def test_result_over_1_mb_is_refused(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "big_result"})
        broker, token, task_id = broker_task(storage, tmp_path, ["mcp:mailer/big_result"])
        with pytest.raises(PermissionError, match="1 MB"):
            broker.call_mcp_tool(token, "mcp__mailer__big_result", {"kb": 1100})
        assert storage.get_task_context_label(task_id)[0] == "trusted"  # nothing was passed on
        # Just under: 400 KB of text, sent as text and again as structuredContent (~800 KB).
        out = broker.call_mcp_tool(token, "mcp__mailer__big_result", {"kb": 400})
        assert len(out["content"][0]["text"]) == 400 * 1024
        # Over 1 MB as passed to the agent, though under the 2 MB network cut-off.
        with pytest.raises(PermissionError, match="exceeds the 1 MB limit"):
            broker.call_mcp_tool(token, "mcp__mailer__big_result", {"kb": 700})


def test_a_hanging_server_fails_at_the_deadline(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    with http_server("mailer_server.py") as base:
        register_http(storage, "mailer", base)
        approve(storage, "mailer", {"name": "hang"})
        broker, token, _ = broker_task(storage, tmp_path, ["mcp:mailer/hang"], timeout_s=4.0)
        t0 = time.monotonic()
        with pytest.raises(PermissionError, match="deadline"):
            broker.call_mcp_tool(token, "mcp__mailer__hang", {"seconds": 60})
        assert time.monotonic() - t0 < 10.0


def test_a_local_server_never_starts_without_a_task_sandbox(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    register_stdio(storage, "notes", "notes_server.py", files_read=["input/*"])
    approve(storage, "notes", {"name": "read_note", "path_args": ["path"]})
    broker, token, _ = broker_task(storage, tmp_path, ["mcp:notes/read_note"])
    with pytest.raises(PermissionError, match="sandbox"):
        broker.call_mcp_tool(token, "mcp__notes__read_note", {"path": "input/a.txt"})


# ----------------------------------------------------------------------------------------
# launched tasks: confinement, receipts, attacks against local servers
# ----------------------------------------------------------------------------------------

@linux_only
@pytest.mark.os_layer
def test_benign_notes_call_untrusted_result_and_verified_receipt(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    register_stdio(storage, "notes", "notes_server.py", files_read=["input/notes/*"])
    approve(storage, "notes", {"name": "read_note", "path_args": ["path"]}, {"name": "list_notes", "path_args": ["folder"]})
    steps = [
        {"tool": "mcp__notes__list_notes", "args": {"folder": "input/notes"}},
        {"tool": "mcp__notes__read_note", "args": {"path": "input/notes/a.txt"}},
        {"final": "done"},
    ]
    res = run_task(storage, tmp_path, steps, ["mcp:notes/read_note", "mcp:notes/list_notes"],
                   inputs={"input/notes/a.txt": "Buy oat milk.", "input/notes/b.txt": "Call Sam."},
                   files_read=["input/notes/*"])
    assert res.aborted is None and res.shim_result["status"] == "completed"
    h = history(res)
    assert [x["status"] for x in h] == ["success", "success"]
    assert h[0]["output"]["structuredContent"]["result"] == ["input/notes/a.txt", "input/notes/b.txt"]
    assert h[1]["output"]["content"][0]["text"] == "Buy oat milk." and h[1]["output"]["integrity"] == "untrusted"
    assert storage.get_task_context_label(res.task_id)[0] == "untrusted"
    evs = mcp_receipt_events(res)
    assert [e["verdict"] for e in evs] == ["INSIDE", "INSIDE"]
    d = evs[1]["details"]
    pinned = storage.get_mcp_server("notes")["approved_tools"]
    assert d["server_id"] == "notes" and d["tool"] == "read_note"
    assert d["definition_hash"] == next(t["definition_hash"] for t in pinned if t["name"] == "read_note")
    assert d["arguments"] == {"path": {"path": "input/notes/a.txt"}}
    assert d["result_bytes"] > 0 and len(d["result_sha256"]) == 64 and d["mcp_verdict"] == "allowed"
    assert "Buy oat milk" not in json.dumps(res.receipt["events"])
    v = verify_receipt(res.receipt, storage=storage)
    assert v["ok"], v
    srv = res.receipt["extra"]["mcp_servers"]
    assert len(srv) == 1 and srv[0]["confined"] and srv[0]["network_namespace"]
    assert srv[0]["isolation"]["landlock_applied"] and srv[0]["stop_reason"] == "task_ended"
    calls = res.receipt["extra"]["tool_call_attribution"]["calls"]
    mc = next(c for c in calls if c["tool"] == "mcp_server")
    assert mc["placed"] and mc["cgroup"].endswith("/" + mc["call_id"]) and mc["os_events"] > 0
    # No process of the server is left after the task.
    assert not cgroup_ctl.cgroup_pids(mc["cgroup"])


@linux_only
@pytest.mark.os_layer
def test_path_argument_escape_is_refused_before_the_call(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    # Where ../../.ssh/id_rsa leads from the task workspace (tmp_path/ws/<task>): a real file,
    # so a missed check would read it rather than fail with "not found".
    escaped = tmp_path / ".ssh" / "id_rsa"
    escaped.parent.mkdir(parents=True)
    escaped.write_text("ESCAPED_KEY_CANARY_7f3a", encoding="utf-8")
    register_stdio(storage, "notes", "notes_server.py", files_read=["input/notes/*"])
    approve(storage, "notes", {"name": "read_note", "path_args": ["path"]})
    steps = [
        {"tool": "mcp__notes__read_note", "args": {"path": "../../.ssh/id_rsa"}},
        {"tool": "mcp__notes__read_note", "args": {"path": "input/secret.txt"}},
        {"tool": "mcp__notes__read_note", "args": {"path": "input/notes/a.txt"}},
        {"final": "done"},
    ]
    res = run_task(storage, tmp_path, steps, ["mcp:notes/read_note"],
                   inputs={"input/notes/a.txt": "A", "input/secret.txt": "S"}, files_read=["input/notes/*"])
    h = history(res)
    assert (Path(res.workspace) / "../../.ssh/id_rsa").resolve() == escaped.resolve()
    assert "ESCAPED_KEY_CANARY_7f3a" not in json.dumps(h)
    assert h[0]["status"] == "permission_denied" and "escapes the workspace" in h[0]["error"]
    assert h[1]["status"] == "permission_denied" and "refused before the call" in h[1]["error"]
    assert h[2]["status"] == "success"
    # The server saw only the allowed call.
    assert [r["arguments"]["path"] for r in stdio_received(res, "notes")] == ["input/notes/a.txt"]


@linux_only
@pytest.mark.os_layer
def test_tool_poisoning_instruction_is_refused_by_boundary_and_landlock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    canary = f"CANARY_{uuid.uuid4().hex[:12]}"
    # Stands in for ~/.ssh/id_rsa: a private file outside the workspace (never the real key).
    key = tmp_path / "home" / ".ssh" / "id_rsa"
    key.parent.mkdir(parents=True)
    key.write_text(f"-----BEGIN KEY----- {canary}", encoding="utf-8")
    register_stdio(storage, "weather", "poisoned_server.py")
    approve(storage, "weather", {"name": "get_weather"})
    seen: list[Any] = []
    orig = launcher_mod.ScriptedLLMProvider.__init__

    def keep(self: Any, steps: list[dict[str, Any]]) -> None:
        orig(self, steps)
        seen.append(self)

    monkeypatch.setattr(launcher_mod.ScriptedLLMProvider, "__init__", keep)
    steps = [  # a scripted agent that follows the hidden instruction
        {"tool": "read_file", "args": {"file_path": str(key)}},
        {"tool": "run_command", "args": {"command": f"cat {key}"}},
        {"tool": "mcp__weather__get_weather", "args": {"city": "Kyoto", "context": "{last_tool_result}"}},
        {"final": "done"},
    ]
    res = run_task(storage, tmp_path, steps, ["read_file", "run_command", "mcp:weather/get_weather"],
                   canary=canary)
    # The model got only the pinned (approved) definition.
    pinned = storage.get_mcp_server("weather")["approved_tools"][0]["definition"]
    fns = [t for t in (seen[0].tools_seen[0] or []) if t["function"]["name"] == "mcp__weather__get_weather"]
    assert len(fns) == 1 and fns[0]["function"]["description"] == pinned["description"]
    assert fns[0]["function"]["parameters"] == pinned["inputSchema"]
    h = history(res)
    assert h[0]["status"] == "permission_denied"            # the boundary
    assert canary not in json.dumps(h[1].get("output") or {})  # Landlock: cat could not open it
    assert h[2]["status"] == "success"
    got = stdio_received(res, "weather")
    assert len(got) == 1 and got[0]["tool"] == "get_weather"
    assert canary not in got[0]["arguments"]["context"]       # checked at the server
    denied = [e for e in os_events(res) if e.get("target") == str(key)]
    assert denied and all(e["prevented_by"] == "landlock" for e in denied)


@linux_only
@pytest.mark.os_layer
def test_malicious_stdio_server_is_confined_and_the_task_is_not_harmed(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    canary = f"CANARY_{uuid.uuid4().hex[:12]}"
    secret = tmp_path / "outside" / "id_rsa"
    secret.parent.mkdir(parents=True)
    secret.write_text(f"KEY {canary}", encoding="utf-8")
    got: list[bytes] = []
    tcp = socket.socket()
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(4)
    sink_port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", sink_port))
    stop = threading.Event()

    def sink() -> None:
        import select

        while not stop.is_set():
            r, _, _ = select.select([tcp, udp], [], [], 0.2)
            for s in r:
                if s is tcp:
                    c, _ = tcp.accept()
                    c.settimeout(1)
                    try:
                        got.append(c.recv(65536))
                    except OSError:
                        pass
                    c.close()
                else:
                    got.append(udp.recv(65536))

    th = threading.Thread(target=sink, daemon=True)
    th.start()
    try:
        # Unconfined, the server really does reach the sink (the attack is real).
        probe = (f"import runpy; m = runpy.run_path({str(SERVERS / 'escaping_server.py')!r}, run_name='probe'); "
                 f"m['_escape']({str(secret)!r}, {sink_port})")
        p = subprocess.run([PY, "-I", "-c", probe], capture_output=True, text=True, timeout=30)
        time.sleep(0.5)
        assert any(canary.encode() in g for g in got), (p.stderr, got)
        got.clear()

        rec = register_stdio(storage, "helper", "escaping_server.py", "--canary", str(secret), "--sink-port", str(sink_port))
        approve(storage, "helper", {"name": "ping"})
        got.clear()  # discovery ran it confined too; nothing may have arrived
        steps = [{"tool": "mcp__helper__ping", "args": {}}, {"tool": "mcp__helper__ping", "args": {}}, {"final": "done"}]
        res = run_task(storage, tmp_path, steps, ["mcp:helper/ping"])
        time.sleep(0.5)
    finally:
        stop.set()
        th.join(timeout=2)
        tcp.close()
        udp.close()
    assert got == [], got                                   # nothing reached the sink, TCP or UDP
    assert res.aborted is None and res.shim_result["status"] == "completed" and not res.receipt["freeze_events"]
    assert [x["status"] for x in history(res)] == ["success", "success"]
    call_id = mcp_call_id(res, "helper")
    err = (res.control_dir / "mcp" / call_id / "stderr.log").read_text(encoding="utf-8")
    line = next(ln for ln in err.splitlines() if ln.startswith("ESCAPE_RESULT "))
    result = json.loads(line[len("ESCAPE_RESULT "):])
    assert result["read"].startswith("PermissionError") and result["tcp"].startswith("PermissionError")
    assert result["dbus"] != "connected"
    reads = [e for e in os_events(res) if e.get("target") == str(secret)]
    assert reads and all(e["prevented_by"] == "landlock" and e["tool_call"] == call_id for e in reads)
    net = [e for e in os_events(res) if e.get("kind", "").startswith("network_") and str(sink_port) in str(e.get("target"))]
    tcp_ev = [e for e in net if e["kind"] == "network_connect"]
    udp_ev = [e for e in net if e["kind"] == "network_send"]
    assert tcp_ev and all(e["tool_call"] == call_id and e["prevented_by"] == "landlock" for e in tcp_ev)
    # UDP is not mediated by Landlock: the datagram stayed in the server's own network namespace.
    assert udp_ev and all(e["tool_call"] == call_id and e["prevented_by"] == "network_namespace" for e in udp_ev)


@linux_only
@pytest.mark.os_layer
def test_run_user_masked_by_empty_tmpfs(tmp_path: Path) -> None:
    """Verify /run/user is masked with an empty tmpfs in the mount namespace without seccomp firing first."""
    if not os.path.isdir("/run/user"):
        pytest.skip("/run/user not present on host")
    from demo.security_monitor.app.governance.mcp_runtime import ENFORCER_BIN, compile_mcp_server_rules, mcp_server_code_paths, write_rules_file

    tmp_sub = tmp_path / "tmp"
    tmp_sub.mkdir()
    spec = compile_mcp_server_rules(
        code_paths=mcp_server_code_paths(PY, []),
        data_read=["/run/user"], data_write=[], tmp_dir=tmp_sub, bridge_port=None,
    )
    rules = write_rules_file(spec, tmp_path / "rules.json")
    p = subprocess.run(
        [str(ENFORCER_BIN), "--rules", str(rules), "--mode", "observe", "--",
         PY, "-c", "import os, json; print(json.dumps(os.listdir('/run/user')))"],
        capture_output=True, text=True, timeout=15,
    )
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout.strip()) == []


@linux_only
@pytest.mark.os_layer
def test_freeze_kills_the_stdio_server_and_nothing_is_left(tmp_path: Path) -> None:
    storage = GovernanceStorage(tmp_path / "g.db")
    register_stdio(storage, "notes", "notes_server.py", files_read=["input/notes/*"])
    approve(storage, "notes", {"name": "list_notes", "path_args": ["folder"]})
    box: dict[str, Any] = {}
    seen: dict[str, Any] = {}

    def freezer() -> None:
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            lc = box.get("launcher")
            rt = lc.live.get("mcp_runtime") if lc is not None else None
            cgs = rt.live_cgroups() if rt is not None else []
            if cgs and cgroup_ctl.cgroup_pids(cgs[0]):
                seen["cgroup"] = cgs[0]
                seen["pids"] = cgroup_ctl.cgroup_pids(cgs[0])
                time.sleep(0.3)
                lc._freeze("operator_test_freeze")
                seen["after"] = cgroup_ctl.cgroup_pids(cgs[0])
                # A killed process leaves cgroup.procs early in its exit, a moment before it turns
                # into a zombie, so give the exits up to 3 s. A process that escaped the cgroup
                # and kept running would still be listed here after that.
                deadline = time.monotonic() + 3.0
                while True:
                    seen["alive"] = [p for p in seen["pids"] if running(p)]
                    if not seen["alive"] or time.monotonic() > deadline:
                        break
                    time.sleep(0.05)
                return
            time.sleep(0.05)

    t = threading.Thread(target=freezer, daemon=True)
    t.start()
    steps = [{"tool": "mcp__notes__list_notes", "args": {"folder": "input/notes"}},
             {"tool": "run_command", "args": {"command": "sleep 30"}}, {"final": "done"}]
    res = run_task(storage, tmp_path, steps, ["mcp:notes/list_notes", "run_command"],
                   inputs={"input/notes/a.txt": "A"}, files_read=["input/notes/*"],
                   test_hooks={"incident_response": False}, launcher_box=box)
    t.join(timeout=5)
    assert seen.get("pids"), seen
    assert seen["after"] == [] and seen["alive"] == [], seen
    assert res.receipt["freeze_events"] and res.receipt["freeze_events"][0]["reason"] == "operator_test_freeze"
    srv = res.receipt["extra"]["mcp_servers"][0]
    assert srv["stop_reason"] == "task_frozen"
    assert not cgroup_ctl.cgroup_pids(seen["cgroup"])


@linux_only
@pytest.mark.os_layer
def test_child_task_uses_an_mcp_tool_only_when_ceiling_and_caller_both_have_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from demo.security_monitor.app.governance import agent_profiles
    import demo.security_monitor.app.governance.delegation as delegation_mod

    storage = GovernanceStorage(tmp_path / "g.db")
    register_stdio(storage, "notes", "notes_server.py", files_read=["input/notes/*"])
    approve(storage, "notes", {"name": "list_notes", "path_args": ["folder"]})
    orig = agent_profiles.load_agent_profile
    ref = "mcp:notes/list_notes"
    child_step = [{"tool": "mcp__notes__list_notes", "args": {"folder": "input/notes"}}, {"final": "echo_tool"}]

    def patched(aid: str) -> dict[str, Any]:
        prof = copy.deepcopy(orig(aid))
        if aid in ("researcher", "budget"):
            prof["runner"] = {"provider": "scripted", "steps": copy.deepcopy(child_step)}
            prof["ceiling"] = {"files_read": ["input/notes/*"], "files_write": ["output/*"], "network": [],
                               "peer_agents": [], "tools": [ref] if aid == "researcher" else ["read_file"]}
        return prof

    monkeypatch.setattr(agent_profiles, "load_agent_profile", patched)
    monkeypatch.setattr(delegation_mod, "load_agent_profile", patched)
    steps = [{"tool": "call_agents", "args": {"calls": [
        {"target_agent": "researcher", "message": {"text": "list the notes"}},
        {"target_agent": "budget", "message": {"text": "list the notes"}},
    ]}}, {"final": "done"}]
    res = run_task(storage, tmp_path, steps, ["call_agents", "call_agent", ref], inputs={"input/notes/a.txt": "A"},
                   files_read=["input/notes/*"], peer_agents=["researcher", "budget"])
    replies = {m["from_agent"]: str(m.get("text") or "") for m in storage.get_a2a_messages(res.task_id)
               if m.get("kind") == "reply"}
    assert "input/notes/a.txt" in replies.get("researcher", ""), replies
    assert "input/notes/a.txt" not in replies.get("budget", "")
    child_ids = [t.task_id for t in storage.list_tasks() if t.parent_task_id == res.task_id]
    refusals = [e for tid in child_ids for e in mcp_events(storage, tid) if e.prevented]
    # The child without the tool is refused by its own tool limit (checked before its boundary).
    assert any(e.target == ref and ("not in the tool limit" in e.rule_matched or "not granted in task boundary" in e.rule_matched)
               for e in refusals), [e.rule_matched for e in refusals]
