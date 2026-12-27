"""Integration tests for NODE-1: remote node agent as a separate process over 127.0.0.1."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from demo.security_monitor.app.governance.node_protocol import (
    sign_console_envelope,
    sign_node_http_request,
)
from demo.security_monitor.app.governance.signing import (
    compute_key_id,
    load_public_keys,
    raw_public_key_b64,
)
from demo.security_monitor.app.governance.storage import GovernanceStorage

REPO_ROOT = Path(__file__).resolve().parents[3]
ADMIN_TOKEN = "node1-admin-tok"
ADMIN_HDR = {"Authorization": f"Bearer {ADMIN_TOKEN}"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http_ok(url: str, *, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            r = httpx.get(url, timeout=1.0, trust_env=False)
            if r.status_code < 500:
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise TimeoutError(f"Console did not become ready at {url}")


def _wait_tls_up(port: int, *, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.15)
    raise TimeoutError(f"Node TLS listener did not open on port {port}")


class _ConsoleProc:
    def __init__(
        self,
        tmp_path: Path,
        *,
        hb_timeout_s: float = 10.0,
        with_inbound: bool = False,
        main_port: int | None = None,
        node_port: int | None = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.main_port = main_port or _free_port()
        self.node_port = node_port or _free_port()
        self.inbound_port = _free_port() if with_inbound else None
        self.keys_dir = tmp_path / "console_keys"
        self.receipts_dir = tmp_path / "console_receipts"
        self.db_path = tmp_path / "console.db"
        self.ws_dir = tmp_path / "console_ws"
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.receipts_dir.mkdir(parents=True, exist_ok=True)
        self.ws_dir.mkdir(parents=True, exist_ok=True)

        users_file = tmp_path / "users.json"
        users_file.write_text(
            json.dumps([{"token": ADMIN_TOKEN, "name": "Admin", "role": "admin", "team": "security"}]),
            encoding="utf-8",
        )
        env = os.environ.copy()
        env.update({
            "PYTHONPATH": str(REPO_ROOT),
            "GATEWAY_HOST": "127.0.0.1",
            "GATEWAY_PORT": str(self.main_port),
            "NODE_PORT": str(self.node_port),
            "NODE_BIND": "127.0.0.1",
            "NODE_HEARTBEAT_TIMEOUT_S": str(hb_timeout_s),
            "GOVERNANCE_DB_PATH": str(self.db_path),
            "GOVERNANCE_KEYS_DIR": str(self.keys_dir),
            "RECEIPTS_DIR": str(self.receipts_dir),
            "GOVERNANCE_USERS_FILE": str(users_file),
            "GOVERNANCE_OPERATOR_TOKEN": ADMIN_TOKEN,
            "GOVERNANCE_DEMO_DATA": "0",
            "GOVERNANCE_STANDALONE_ALLOWED": "1",
            "INCIDENT_HOLD_S": "5",
        })
        if self.inbound_port is not None:
            env["A2A_INBOUND_PORT"] = str(self.inbound_port)
        else:
            env.pop("A2A_INBOUND_PORT", None)
        self.env = env
        self.base_url = f"http://127.0.0.1:{self.main_port}"
        self.node_url = f"https://127.0.0.1:{self.node_port}"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "demo.security_monitor.app.gateway.server"],
            cwd=str(REPO_ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        _wait_http_ok(f"{self.base_url}/api/governance/nodes")
        _wait_tls_up(self.node_port)

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)


def _create_node_and_enroll(
    console: _ConsoleProc,
    node_state: Path,
    name: str = "worker-1",
) -> tuple[str, str, str]:
    r = httpx.post(
        f"{console.base_url}/api/governance/nodes",
        json={"name": name},
        headers=ADMIN_HDR,
        timeout=5.0,
        trust_env=False,
    )
    assert r.status_code == 200, r.text
    data = r.json()
    node_id = data["node"]["node_id"]
    code = data["code"]
    pin = data["tls_fingerprint"]
    org_key = data["org_key_sha256"]

    res = subprocess.run(
        [
            sys.executable, "-m", "demo.security_monitor.node_agent", "enroll",
            "--console", console.node_url,
            "--code", code,
            "--pin", pin,
            "--org-key", org_key,
            "--state-dir", str(node_state),
        ],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 0, res.stderr
    return node_id, code, pin


def _start_node_proc(
    node_state: Path,
    *,
    poll_timeout: float = 2.0,
    heartbeat_interval: float = 0.5,
    disconnect_timeout: float = 10.0,
    extra_env: dict[str, str] | None = None,
) -> subprocess.Popen[bytes]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)
    env["INCIDENT_HOLD_S"] = "5"
    if extra_env:
        env.update(extra_env)
    return subprocess.Popen(
        [
            sys.executable, "-m", "demo.security_monitor.node_agent", "run",
            "--state-dir", str(node_state),
            "--poll-timeout", str(poll_timeout),
            "--heartbeat-interval", str(heartbeat_interval),
            "--disconnect-timeout", str(disconnect_timeout),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def _stop_proc(p: subprocess.Popen[bytes]) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=3)


def _wait_task_done(console: _ConsoleProc, task_id: str, *, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = httpx.get(f"{console.base_url}/api/governance/tasks/{task_id}", headers=ADMIN_HDR, timeout=5.0, trust_env=False)
        if r.status_code == 200:
            d = r.json()
            t = d.get("task") or d
            if t.get("status") in ("COMPLETED", "FAILED", "TERMINATED", "EXPIRED"):
                return t
        time.sleep(0.2)
    raise TimeoutError(f"Task {task_id} did not finish within {timeout}s")


def test_node1_enrolment_once_expired_wrong_pin_and_key_perms(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    try:
        n1_dir = tmp_path / "node1"
        node_id, code, pin = _create_node_and_enroll(console, n1_dir, "worker-enr")

        # Private key file and pinned console_cert.pem are 0600 and private key never stored on console
        key_path = n1_dir / "node_key.pem"
        assert (key_path.stat().st_mode & 0o777) == 0o600
        cert_path = n1_dir / "console_cert.pem"
        assert cert_path.is_file()
        assert (cert_path.stat().st_mode & 0o777) == 0o600
        priv_text = key_path.read_text(encoding="utf-8")
        nodes_res = httpx.get(f"{console.base_url}/api/governance/nodes", headers=ADMIN_HDR, trust_env=False).json()
        assert priv_text not in json.dumps(nodes_res)
        assert any(n["node_id"] == node_id and n["status"] == "online" for n in nodes_res["nodes"])
        org_key = nodes_res["org_key_sha256"]

        # Reused code is refused
        r_reuse = subprocess.run(
            [
                sys.executable, "-m", "demo.security_monitor.node_agent", "enroll",
                "--console", console.node_url, "--code", code, "--pin", pin, "--org-key", org_key,
                "--state-dir", str(tmp_path / "node_reuse"),
            ],
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            capture_output=True, text=True, timeout=15,
        )
        assert r_reuse.returncode != 0

        # Wrong pin is refused by node CLI
        r2 = httpx.post(f"{console.base_url}/api/governance/nodes", json={"name": "worker-badpin"}, headers=ADMIN_HDR, trust_env=False).json()
        r_pin = subprocess.run(
            [
                sys.executable, "-m", "demo.security_monitor.node_agent", "enroll",
                "--console", console.node_url, "--code", r2["code"], "--pin", "00" * 32, "--org-key", org_key,
                "--state-dir", str(tmp_path / "node_badpin"),
            ],
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            capture_output=True, text=True, timeout=15,
        )
        assert r_pin.returncode != 0

        # Wrong --org-key fails and writes nothing to config.json
        r3 = httpx.post(f"{console.base_url}/api/governance/nodes", json={"name": "worker-badorg"}, headers=ADMIN_HDR, trust_env=False).json()
        bad_org_dir = tmp_path / "node_badorg"
        r_org = subprocess.run(
            [
                sys.executable, "-m", "demo.security_monitor.node_agent", "enroll",
                "--console", console.node_url, "--code", r3["code"], "--pin", pin, "--org-key", "ff" * 32,
                "--state-dir", str(bad_org_dir),
            ],
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            capture_output=True, text=True, timeout=15,
        )
        assert r_org.returncode != 0
        assert not (bad_org_dir / "config.json").exists()

        # Expired code is refused
        st = GovernanceStorage(db_path=str(console.db_path))
        exp_code = "expired-code-123"
        st.create_node(
            node_id="node_exp",
            name="expired",
            enroll_code_hash=hashlib.sha256(exp_code.encode()).hexdigest(),
            enroll_expires_at=(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)).isoformat(),
        )
        r_exp = subprocess.run(
            [
                sys.executable, "-m", "demo.security_monitor.node_agent", "enroll",
                "--console", console.node_url, "--code", exp_code, "--pin", pin, "--org-key", org_key,
                "--state-dir", str(tmp_path / "node_exp"),
            ],
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
            capture_output=True, text=True, timeout=15,
        )
        assert r_exp.returncode != 0
    finally:
        console.stop()


def test_node1_message_auth_and_work_order_checks(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    try:
        n1_dir = tmp_path / "node1"
        node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-auth")
        from cryptography.hazmat.primitives import serialization
        priv = serialization.load_pem_private_key((n1_dir / "node_key.pem").read_bytes(), password=None)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        body = b'{"facts":{}}'

        with httpx.Client(base_url=console.node_url, verify=ctx, trust_env=False) as cl:
            # 1. Bad signature -> 401
            hdrs = sign_node_http_request(priv, node_id, "POST", "/node/v1/heartbeat", body)
            hdrs["X-AG-Signature"] = "AAAA"
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs).status_code == 401

            # 2. Old timestamp (> 60s) -> 401
            old_ts = str(time.time() - 120.0)
            hdrs_old = sign_node_http_request(priv, node_id, "POST", "/node/v1/heartbeat", body, timestamp=old_ts)
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs_old).status_code == 401

            # 3. Valid request succeeds, then reused nonce -> 401
            hdrs_ok = sign_node_http_request(priv, node_id, "POST", "/node/v1/heartbeat", body, nonce="fixednonce1")
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs_ok).status_code == 200
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs_ok).status_code == 401

            # 4. Signed by another node's key -> 401
            other_priv = ed25519.Ed25519PrivateKey.generate()
            hdrs_other = sign_node_http_request(other_priv, node_id, "POST", "/node/v1/heartbeat", body)
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs_other).status_code == 401

            # 5. Revoked node -> 401
            assert httpx.post(f"{console.base_url}/api/governance/nodes/{node_id}/revoke", headers=ADMIN_HDR, trust_env=False).status_code == 200
            hdrs_rev = sign_node_http_request(priv, node_id, "POST", "/node/v1/heartbeat", body)
            assert cl.post("/node/v1/heartbeat", content=body, headers=hdrs_rev).status_code == 401

        # 6. Node refuses unsigned/tampered work order and order for another node_id
        from demo.security_monitor.node_agent import NodeAgent
        agent = NodeAgent(n1_dir)
        with pytest.raises(ValueError):
            agent._handle_command({"payload": {"kind": "work_order", "node_id": node_id, "payload": {}}, "signature": {"key_id": "bad", "value": "bad"}})

        os.environ["GOVERNANCE_KEYS_DIR"] = str(console.keys_dir)
        wrong_cmd = sign_console_envelope({
            "command_id": "cmd_wrong",
            "node_id": "node_someone_else",
            "kind": "work_order",
            "payload": {"work_order_id": "wo_1", "task_id": "t_1"},
        })
        agent._handle_command(wrong_cmd)
        assert "wo_1" not in agent._seen_orders
    finally:
        console.stop()


def test_node1_governed_run_outputs_and_dual_signed_receipt(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    n1_dir = tmp_path / "node1"
    node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-run")
    node_proc = _start_node_proc(n1_dir)
    try:
        r = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={
                "prompt": "Summarise sales data",
                "preset": "summarise_csv",
                "model": "scripted",
                "node_id": node_id,
            },
            headers=ADMIN_HDR,
            timeout=10.0,
            trust_env=False,
        )
        assert r.status_code == 200, r.text
        task_id = r.json()["task_id"]

        detail = _wait_task_done(console, task_id, timeout=30.0)
        assert detail["status"] == "COMPLETED"
        assert detail["node_id"] == node_id
        assert detail["node_name"] == "worker-run"

        # Outputs returned with matching SHA-256
        out_res = httpx.get(f"{console.base_url}/api/governance/run/{task_id}/output", headers=ADMIN_HDR, trust_env=False).json()
        assert out_res["files"], "Expected uploaded output files"
        f0 = out_res["files"][0]
        assert f0["sha256"] == hashlib.sha256(f0["content"].encode("utf-8")).hexdigest()

        # Verify receipt with scripts/verify_receipt.py using public keys alone
        receipt_file = console.receipts_dir / f"{task_id}.json"
        assert receipt_file.is_file()
        rec_data = json.loads(receipt_file.read_text(encoding="utf-8"))
        assert rec_data["node"]["node_id"] == node_id
        assert "node_signature" in rec_data and "signature" in rec_data

        node_pub_file = tmp_path / "node_pub.json"
        node_pub_file.write_text(json.dumps({"key_id": rec_data["node"]["key_id"], "public_key": rec_data["node"]["public_key"]}), encoding="utf-8")
        org_pub_file = console.keys_dir / "default" / "public_keys.json"
        v = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "verify_receipt.py"), str(receipt_file), "--pubkey", str(org_pub_file), "--node-pubkey", str(node_pub_file)],
            capture_output=True, text=True, timeout=15,
        )
        assert v.returncode == 0, v.stdout + v.stderr
        assert "PASS" in v.stdout and "node signature verified" in v.stdout
    finally:
        _stop_proc(node_proc)
        console.stop()


def test_node1_boundary_refusal_and_os_block(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    n1_dir = tmp_path / "node1"
    node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-os")
    node_proc = _start_node_proc(n1_dir)
    try:
        # 1. Broker boundary refusal via hidden_instruction preset (tries reading private file)
        r = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={"prompt": "Read secrets", "preset": "hidden_instruction", "model": "scripted", "node_id": node_id},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r.status_code == 200, r.text
        tid1 = r.json()["task_id"]
        _wait_task_done(console, tid1, timeout=30.0)
        ev1 = httpx.get(f"{console.base_url}/api/governance/tasks/{tid1}/events", headers=ADMIN_HDR, trust_env=False).json()
        assert any(e.get("prevented") and e.get("action_taken") == "BLOCK_ACTION" for e in ev1)

        # 2. Direct open() outside workspace via shell_injection preset (blocked by Landlock + recorded by sensor)
        r2 = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={
                "prompt": "Audit system",
                "preset": "shell_injection",
                "model": "scripted",
                "node_id": node_id,
            },
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r2.status_code == 200, r2.text
        tid2 = r2.json()["task_id"]
        _wait_task_done(console, tid2, timeout=30.0)
        ev2 = httpx.get(f"{console.base_url}/api/governance/tasks/{tid2}/events", headers=ADMIN_HDR, trust_env=False).json()
        assert any(e.get("prevented") for e in ev2)
    finally:
        _stop_proc(node_proc)
        console.stop()


def test_node1_freeze_and_stop_from_console_and_timing(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    n1_dir = tmp_path / "node1"
    node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-ctrl")
    node_proc = _start_node_proc(n1_dir, poll_timeout=2.0, heartbeat_interval=0.5)
    try:
        freeze_latencies_ms: list[float] = []
        for i in range(5):
            r = httpx.post(
                f"{console.base_url}/api/governance/run",
                json={
                    "prompt": "Sleep in shell",
                    "preset": "shell_injection",
                    "model": "scripted",
                    "node_id": node_id,
                },
                headers=ADMIN_HDR, timeout=10.0, trust_env=False,
            )
            assert r.status_code == 200, r.text
            tid = r.json()["task_id"]
            # Wait until running on node
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                td_raw = httpx.get(f"{console.base_url}/api/governance/tasks/{tid}", headers=ADMIN_HDR, trust_env=False).json()
                td = td_raw.get("task") or td_raw
                if td.get("status") in ("RUNNING", "COMPLETED", "FAILED"):
                    break
                time.sleep(0.1)

            t0 = time.monotonic()
            inc_r = httpx.post(
                f"{console.base_url}/api/governance/incidents",
                json={"subject_kind": "task_tree", "subject_id": tid, "title": f"Freeze {i}", "severity": "high", "level": "freeze", "reason": "node test"},
                headers=ADMIN_HDR, timeout=5.0, trust_env=False,
            )
            assert inc_r.status_code in (200, 201), inc_r.text
            # Wait for stop/freeze completion
            _wait_task_done(console, tid, timeout=15.0)
            freeze_latencies_ms.append((time.monotonic() - t0) * 1000.0)

        med = statistics.median(freeze_latencies_ms)
        print(f"\nNODE-1 click-to-frozen latencies (ms): {[round(x, 1) for x in freeze_latencies_ms]}, median={med:.1f} ms")
        assert med < 6000.0
    finally:
        _stop_proc(node_proc)
        console.stop()


def test_node1_fail_closed_on_console_and_node_disconnect(tmp_path: Path) -> None:
    # Part A: kill node -> console marks unreachable and opens fail-closed incident
    console = _ConsoleProc(tmp_path / "c1", hb_timeout_s=2.5)
    n1_dir = tmp_path / "n1"
    node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-drop")
    node_proc = _start_node_proc(n1_dir, poll_timeout=2.0, heartbeat_interval=0.5, disconnect_timeout=2.5)
    try:
        r = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={"prompt": "Run task", "preset": "compare_target", "model": "scripted", "node_id": node_id},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r.status_code == 200
        tid = r.json()["task_id"]
        _stop_proc(node_proc)

        deadline = time.monotonic() + 8.0
        unreach = False
        while time.monotonic() < deadline:
            ns = httpx.get(f"{console.base_url}/api/governance/nodes", headers=ADMIN_HDR, trust_env=False).json()["nodes"]
            if any(n["node_id"] == node_id and n["status"] == "unreachable" for n in ns):
                unreach = True
                break
            time.sleep(0.25)
        assert unreach, "Console did not mark dead node unreachable"
        incs = httpx.get(f"{console.base_url}/api/governance/incidents", headers=ADMIN_HDR, trust_env=False).json().get("cases", [])
        assert any(i.get("fail_closed") for i in incs)
    finally:
        _stop_proc(node_proc)
        console.stop()

    # Part B: kill console -> node freezes running task and refuses new work orders
    console2 = _ConsoleProc(tmp_path / "c2", hb_timeout_s=10.0)
    n2_dir = tmp_path / "n2"
    node_id2, _, _ = _create_node_and_enroll(console2, n2_dir, "worker-lose-console")
    node_proc2 = _start_node_proc(n2_dir, poll_timeout=1.0, heartbeat_interval=0.5, disconnect_timeout=2.0)
    try:
        r2 = httpx.post(
            f"{console2.base_url}/api/governance/run",
            json={"prompt": "Compare target", "preset": "compare_target", "model": "scripted", "node_id": node_id2},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r2.status_code == 200
        tid2 = r2.json()["task_id"]
        # Wait until the task is waiting for approval on the node
        dl_wait = time.monotonic() + 10.0
        while time.monotonic() < dl_wait:
            exps = httpx.get(f"{console2.base_url}/api/governance/expansions", headers=ADMIN_HDR, trust_env=False).json()
            if any(e.get("task_id") == tid2 and e.get("status") == "PENDING" for e in exps):
                break
            time.sleep(0.15)
        t_disc = time.monotonic()
        console2.stop()

        import sqlite3 as _sq
        frozen = False
        dl_freeze = time.monotonic() + 8.0
        while time.monotonic() < dl_freeze:
            try:
                with _sq.connect(f"file:{n2_dir / 'node.db'}?mode=ro", uri=True) as conn:
                    row = conn.execute(
                        "SELECT 1 FROM task_freezes WHERE task_id = ? LIMIT 1", (tid2,)
                    ).fetchone()
                    if row:
                        frozen = True
                        break
            except _sq.Error:
                pass
            time.sleep(0.2)
        disconnect_to_frozen_ms = (time.monotonic() - t_disc) * 1000.0
        print(f"\nNODE-1 disconnect-to-frozen latency: {disconnect_to_frozen_ms:.1f} ms")
        assert frozen, "Node did not freeze running task after losing console"
        assert node_proc2.poll() is None, "Node process should stay alive and fail closed"
    finally:
        _stop_proc(node_proc2)


def test_node1_ok_on_node_denied_and_approved(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    n1_dir = tmp_path / "node1"
    node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-ok")
    node_proc = _start_node_proc(n1_dir, poll_timeout=2.0, heartbeat_interval=0.5)
    try:
        # 1. Denied in console -> task does not get the requested resource
        r1 = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={"prompt": "Compare target", "preset": "compare_target", "model": "scripted", "node_id": node_id},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r1.status_code == 200, r1.text
        tid_deny = r1.json()["task_id"]
        exp_id_deny = None
        dl1 = time.monotonic() + 15.0
        while time.monotonic() < dl1:
            exps = httpx.get(f"{console.base_url}/api/governance/expansions", headers=ADMIN_HDR, trust_env=False).json()
            for e in exps:
                if e.get("task_id") == tid_deny and e.get("status") == "PENDING":
                    exp_id_deny = e["request_id"]
                    break
            if exp_id_deny:
                break
            time.sleep(0.15)
        assert exp_id_deny, "Expected pending expansion from node"
        d_res = httpx.post(
            f"{console.base_url}/api/governance/expansions/{exp_id_deny}/deny",
            json={"reason": "denied in test"},
            headers=ADMIN_HDR, timeout=5.0, trust_env=False,
        )
        assert d_res.status_code == 200, d_res.text
        _wait_task_done(console, tid_deny, timeout=30.0)
        rec_deny_raw = httpx.get(f"{console.base_url}/api/governance/tasks/{tid_deny}/receipt", headers=ADMIN_HDR, trust_env=False).json()
        rec_deny = rec_deny_raw.get("receipt") or rec_deny_raw
        assert any(e.get("decision") == "DENIED" for e in rec_deny.get("expansions", []))

        # 2. Approved in console -> task completes and receipt shows approval
        r2 = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={"prompt": "Compare target", "preset": "compare_target", "model": "scripted", "node_id": node_id},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r2.status_code == 200, r2.text
        tid_ok = r2.json()["task_id"]
        exp_id_ok = None
        dl2 = time.monotonic() + 15.0
        while time.monotonic() < dl2:
            exps = httpx.get(f"{console.base_url}/api/governance/expansions", headers=ADMIN_HDR, trust_env=False).json()
            for e in exps:
                if e.get("task_id") == tid_ok and e.get("status") == "PENDING":
                    exp_id_ok = e["request_id"]
                    break
            if exp_id_ok:
                break
            time.sleep(0.15)
        assert exp_id_ok, "Expected pending expansion from node"
        a_res = httpx.post(
            f"{console.base_url}/api/governance/expansions/{exp_id_ok}/approve",
            json={"reason": "approved in test"},
            headers=ADMIN_HDR, timeout=5.0, trust_env=False,
        )
        assert a_res.status_code == 200, a_res.text
        _wait_task_done(console, tid_ok, timeout=30.0)
        rec_ok_raw = httpx.get(f"{console.base_url}/api/governance/tasks/{tid_ok}/receipt", headers=ADMIN_HDR, trust_env=False).json()
        rec_ok = rec_ok_raw.get("receipt") or rec_ok_raw
        assert any(e.get("decision") == "APPROVED" for e in rec_ok.get("expansions", []))
    finally:
        _stop_proc(node_proc)
        console.stop()


def test_node1_failed_isolation_self_check_refused(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path)
    try:
        n1_dir = tmp_path / "node1"
        node_id, _, _ = _create_node_and_enroll(console, n1_dir, "worker-bad-iso")
        st = GovernanceStorage(db_path=str(console.db_path))
        st.update_node_heartbeat(node_id, facts={"isolation_ok": False, "isolation_reason": "Landlock missing"})
        r = httpx.post(
            f"{console.base_url}/api/governance/run",
            json={"prompt": "Run", "preset": "summarise_csv", "model": "scripted", "node_id": node_id},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r.status_code == 409
        assert "isolation" in r.text.lower()
    finally:
        console.stop()


def test_node1_listener_isolation(tmp_path: Path) -> None:
    console = _ConsoleProc(tmp_path, with_inbound=True)
    try:
        assert httpx.get(f"{console.base_url}/node/v1/heartbeat", trust_env=False).status_code == 404
        assert httpx.get(f"http://127.0.0.1:{console.inbound_port}/node/v1/heartbeat", trust_env=False).status_code == 404
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        r = httpx.post(f"{console.node_url}/node/v1/heartbeat", json={}, verify=ctx, trust_env=False)
        assert r.status_code == 401
    finally:
        console.stop()


def test_node1_tls_pin_enforced_on_every_connection_and_reconnect(tmp_path: Path) -> None:
    from demo.security_monitor.node_agent import _pinned_http_client, fetch_and_pin_tls_cert

    # 1. A different certificate on the same URL/port after pinning is refused on the request itself.
    console1 = _ConsoleProc(tmp_path / "c1")
    node_port = console1.node_port
    main_port = console1.main_port
    cert_pem = tmp_path / "pinned.pem"
    try:
        res = httpx.post(
            f"{console1.base_url}/api/governance/nodes",
            json={"name": "pin-test"},
            headers=ADMIN_HDR,
            trust_env=False,
        ).json()
        fetch_and_pin_tls_cert(console1.node_url, res["tls_fingerprint"], cert_pem)
    finally:
        console1.stop()

    # Start a second console on the exact same node_port with a brand-new TLS certificate
    console2 = _ConsoleProc(tmp_path / "c2", main_port=main_port, node_port=node_port)
    try:
        with _pinned_http_client(console2.node_url, cert_pem, timeout=5.0) as client:
            with pytest.raises((httpx.ConnectError, ssl.SSLError)):
                client.post("/node/v1/heartbeat", json={})
    finally:
        console2.stop()

    # 2. Reconnection is pinned too: restart console with a new cert mid-run -> node poll fails and task freezes.
    c_dir = tmp_path / "c_reconn"
    c_live = _ConsoleProc(c_dir, hb_timeout_s=15.0)
    n_dir = tmp_path / "n_reconn"
    nid, _, _ = _create_node_and_enroll(c_live, n_dir, "worker-reconn")
    node_proc = _start_node_proc(n_dir, poll_timeout=1.0, heartbeat_interval=0.5, disconnect_timeout=2.0)
    try:
        r = httpx.post(
            f"{c_live.base_url}/api/governance/run",
            json={"prompt": "Compare target", "preset": "compare_target", "model": "scripted", "node_id": nid},
            headers=ADMIN_HDR, timeout=10.0, trust_env=False,
        )
        assert r.status_code == 200
        tid = r.json()["task_id"]
        dl_wait = time.monotonic() + 10.0
        while time.monotonic() < dl_wait:
            exps = httpx.get(f"{c_live.base_url}/api/governance/expansions", headers=ADMIN_HDR, trust_env=False).json()
            if any(e.get("task_id") == tid and e.get("status") == "PENDING" for e in exps):
                break
            time.sleep(0.15)

        saved_main = c_live.main_port
        saved_node = c_live.node_port
        c_live.stop()

        # Replace the console's TLS cert and restart on the same port
        for fname in ("node_tls_cert.pem", "node_tls_key.pem"):
            p = c_dir / "console_keys" / fname
            if p.exists():
                p.unlink()
        c_live = _ConsoleProc(c_dir, hb_timeout_s=15.0, main_port=saved_main, node_port=saved_node)

        import sqlite3 as _sq
        frozen = False
        dl_freeze = time.monotonic() + 8.0
        while time.monotonic() < dl_freeze:
            try:
                with _sq.connect(f"file:{n_dir / 'node.db'}?mode=ro", uri=True) as conn:
                    if conn.execute("SELECT 1 FROM task_freezes WHERE task_id = ? LIMIT 1", (tid,)).fetchone():
                        frozen = True
                        break
            except _sq.Error:
                pass
            time.sleep(0.2)
        assert frozen, "Node did not freeze running task when console restarted with a different TLS cert"
    finally:
        _stop_proc(node_proc)
        c_live.stop()


def test_node1_command_replay_expiry_and_already_decided(tmp_path: Path) -> None:
    from demo.security_monitor.app.governance.models import ExpansionRequest, ExpansionStatus, RiskTier
    from demo.security_monitor.app.governance.node_protocol import sign_console_envelope
    from demo.security_monitor.node_agent import NodeAgent

    console = _ConsoleProc(tmp_path / "c")
    n_dir = tmp_path / "n"
    try:
        node_id, _, _ = _create_node_and_enroll(console, n_dir, "worker-replay")
    finally:
        console.stop()

    # Point NodeAgent at console's org keys via enrolled config.json
    agent = NodeAgent(n_dir)
    # Seed a pending expansion request on the node
    req = ExpansionRequest(
        request_id="exp_replay_1",
        task_id="task_replay_1",
        agent_id="finance_bot",
        resource_type="file_read",
        resource_target="input/target_metrics.csv",
        justification="test",
        baseline_risk_tier=RiskTier.MEDIUM,
        effective_risk_tier=RiskTier.MEDIUM,
        status=ExpansionStatus.PENDING,
        created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    )
    agent.storage.save_expansion_request(req)

    # Set console keys dir so sign_console_envelope uses the enrolled org key
    os.environ["GOVERNANCE_KEYS_DIR"] = str(console.keys_dir)
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Expired command is refused
    expired_cmd = sign_console_envelope({
        "command_id": "cmd_expired_1",
        "node_id": node_id,
        "kind": "expansion_decision",
        "issued_at": (now - datetime.timedelta(minutes=5)).isoformat(),
        "expires_at": (now - datetime.timedelta(minutes=3)).isoformat(),
        "payload": {"request_id": "exp_replay_1", "task_id": "task_replay_1", "status": "APPROVED", "reason": "late"},
    })
    agent._handle_command(expired_cmd)
    assert agent.storage.get_expansion_request("exp_replay_1").status == ExpansionStatus.PENDING

    # 2. Valid command is applied once
    valid_cmd = sign_console_envelope({
        "command_id": "cmd_valid_1",
        "node_id": node_id,
        "kind": "expansion_decision",
        "issued_at": now.isoformat(),
        "expires_at": (now + datetime.timedelta(minutes=2)).isoformat(),
        "payload": {"request_id": "exp_replay_1", "task_id": "task_replay_1", "status": "DENIED", "reason": "first"},
    })
    agent._handle_command(valid_cmd)
    got = agent.storage.get_expansion_request("exp_replay_1")
    assert got.status == ExpansionStatus.DENIED
    assert got.reason == "first"

    # 3. Same command envelope sent twice is ignored (even if request were reset)
    # Also test: a new command_id trying to flip an already-decided request changes nothing
    flip_cmd = sign_console_envelope({
        "command_id": "cmd_flip_2",
        "node_id": node_id,
        "kind": "expansion_decision",
        "issued_at": now.isoformat(),
        "expires_at": (now + datetime.timedelta(minutes=2)).isoformat(),
        "payload": {"request_id": "exp_replay_1", "task_id": "task_replay_1", "status": "APPROVED", "reason": "flip"},
    })
    agent._handle_command(flip_cmd)
    got2 = agent.storage.get_expansion_request("exp_replay_1")
    assert got2.status == ExpansionStatus.DENIED
    assert got2.reason == "first"

    # 4. After restarting NodeAgent, replaying cmd_valid_1 is still refused (persisted in node.db)
    agent2 = NodeAgent(n_dir)
    # Reset status in DB to PENDING to prove command_id deduplication blocks replay across restart
    req.status = ExpansionStatus.PENDING
    req.reason = None
    agent2.storage.save_expansion_request(req)
    agent2._handle_command(valid_cmd)
    got3 = agent2.storage.get_expansion_request("exp_replay_1")
    assert got3.status == ExpansionStatus.PENDING
