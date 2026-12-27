"""Remote node agent CLI and runtime for Agent Governance (NODE-1).

Usage:
  python -m demo.security_monitor.node_agent enroll --console https://<host>:<port> --code <code> --pin <sha256>
  python -m demo.security_monitor.node_agent run
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import logging
import os
import platform
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
from demo.security_monitor.app.governance.models import (
    EnforcementMode,
    ExpansionStatus,
    TaskBoundary,
    TaskLifecycle,
)
from demo.security_monitor.app.governance.node_protocol import (
    sign_node_http_request,
    verify_console_envelope,
)
from demo.security_monitor.app.governance.receipt import document_hash
from demo.security_monitor.app.governance.signing import (
    compute_key_id,
    raw_public_key_b64,
)
from demo.security_monitor.app.governance.storage import GovernanceStorage

logger = logging.getLogger(__name__)

DEFAULT_STATE_DIR = Path.home() / ".ag_node"


def _normalize_pin(pin: str) -> str:
    return "".join(ch for ch in (pin or "").lower() if ch in "0123456789abcdef")


def check_tls_pin(console_url: str, expected_pin: str, timeout: float = 5.0) -> None:
    """Connect to console_url over TLS and verify its leaf certificate SHA-256 fingerprint."""
def fetch_and_pin_tls_cert(
    console_url: str,
    expected_pin: str,
    cert_path: Path,
    timeout: float = 5.0,
) -> Path:
    """Fetch the console's TLS certificate, verify its SHA-256 against expected_pin, and save PEM (0600)."""
    parsed = urlsplit(console_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError(f"Console URL must be https://...: {console_url!r}")
    host = parsed.hostname
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError("Console did not present a TLS certificate")
    actual = hashlib.sha256(der).hexdigest()
    want = _normalize_pin(expected_pin)
    if not want or actual != want:
        raise PermissionError(
            f"Console TLS fingerprint mismatch: expected {want or '<empty>'}, got {actual}"
        )
    pem = ssl.DER_cert_to_PEM_cert(der).encode("ascii")
    cert_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(str(cert_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    try:
        os.chmod(str(cert_path), 0o600)
    except OSError:
        pass
    return cert_path


def _pinned_http_client(console_url: str, cert_pem_path: Path, timeout: float = 30.0) -> httpx.Client:
    if not cert_pem_path.is_file():
        raise FileNotFoundError(f"Pinned console TLS certificate not found: {cert_pem_path}")
    ctx = ssl.create_default_context(cafile=str(cert_pem_path))
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    return httpx.Client(base_url=console_url.rstrip("/"), verify=ctx, timeout=timeout, trust_env=False)


def _load_or_create_node_key(state_dir: Path) -> tuple[ed25519.Ed25519PrivateKey, str, str]:
    state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(str(state_dir), 0o700)
    except OSError:
        pass
    key_path = state_dir / "node_key.pem"
    if key_path.is_file():
        st_mode = key_path.stat().st_mode
        if st_mode & 0o077:
            raise PermissionError(f"Node key {key_path} has unsafe permissions ({oct(st_mode & 0o777)})")
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(priv, ed25519.Ed25519PrivateKey):
            raise TypeError("node_key.pem is not an Ed25519 key")
    else:
        priv = ed25519.Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        try:
            os.chmod(str(key_path), 0o600)
        except OSError:
            pass
    pub = priv.public_key()
    return priv, compute_key_id(pub), raw_public_key_b64(pub)


def collect_node_facts(*, running_tasks: list[str] | None = None) -> dict[str, Any]:
    """Collect kernel, Landlock ABI, cgroup v2, BTF, sensor, and isolation self-check facts."""
    landlock_abi = None
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        # SYS_landlock_create_ruleset = 444 on x86_64/arm64, flags=1 (LANDLOCK_CREATE_RULESET_VERSION)
        abi = libc.syscall(444, 0, 0, 1)
        if abi >= 1:
            landlock_abi = int(abi)
    except Exception:
        landlock_abi = None

    cgroup_v2 = Path("/sys/fs/cgroup/cgroup.controllers").is_file()
    btf = Path("/sys/kernel/btf/vmlinux").is_file()
    problems = TaskLauncher.check_condition_c_support()
    sensor_choice = os.environ.get("GOVERNANCE_SENSOR", "auto").strip().lower() or "auto"
    return {
        "kernel": platform.release(),
        "landlock_abi": landlock_abi,
        "cgroup_v2": cgroup_v2,
        "btf": btf,
        "sensor": sensor_choice,
        "sensor_available": not any("sensor" in p.lower() for p in problems),
        "isolation_ok": len(problems) == 0,
        "isolation_reason": "; ".join(problems) if problems else "ok",
        "running_tasks": list(running_tasks or []),
    }


def _org_key_sha256(pub_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(pub_b64)).hexdigest()


def enroll_node(
    *,
    console_url: str,
    code: str,
    pin: str,
    org_key: str,
    state_dir: Path = DEFAULT_STATE_DIR,
) -> dict[str, Any]:
    want_org_key = _normalize_pin(org_key)
    if not want_org_key:
        raise ValueError("--org-key SHA-256 fingerprint is required")
    priv, key_id, pub_b64 = _load_or_create_node_key(state_dir)
    _ = priv  # private key never leaves the node
    cert_pem_path = fetch_and_pin_tls_cert(console_url, pin, state_dir / "console_cert.pem", timeout=5.0)
    facts = collect_node_facts()
    with _pinned_http_client(console_url, cert_pem_path, timeout=15.0) as client:
        resp = client.post(
            "/node/v1/enroll",
            json={"code": code, "public_key": pub_b64, "facts": facts},
        )
        if resp.status_code != 200:
            raise RuntimeError(f"Enrolment failed ({resp.status_code}): {resp.text}")
        env = resp.json()
    raw_keys = (env.get("payload") or {}).get("org_public_keys") or []
    matching_keys = [
        k for k in raw_keys
        if isinstance(k, dict) and k.get("public_key") and _org_key_sha256(str(k["public_key"])) == want_org_key
    ]
    if not matching_keys:
        raise PermissionError("Console org_public_keys do not include the pinned --org-key SHA-256")
    payload = verify_console_envelope(env, matching_keys)
    cfg = {
        "console_url": console_url.rstrip("/"),
        "tls_pin": _normalize_pin(pin),
        "console_cert_pem": str(cert_pem_path),
        "org_key_sha256": want_org_key,
        "node_id": payload["node_id"],
        "node_name": payload["node_name"],
        "key_id": key_id,
        "public_key": pub_b64,
        "org_public_keys": payload["org_public_keys"],
    }
    cfg_path = state_dir / "config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    try:
        os.chmod(str(cfg_path), 0o600)
    except OSError:
        pass
    return cfg


class NodeAgent:
    """Long-polling remote node runtime."""

    def __init__(
        self,
        state_dir: Path = DEFAULT_STATE_DIR,
        *,
        poll_timeout: float = 25.0,
        heartbeat_interval: float = 2.0,
        disconnect_timeout: float = 10.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.cfg = json.loads((self.state_dir / "config.json").read_text(encoding="utf-8"))
        self.priv, self.key_id, self.pub_b64 = _load_or_create_node_key(self.state_dir)
        self.node_id: str = self.cfg["node_id"]
        self.node_name: str = self.cfg.get("node_name") or self.node_id
        self.console_url: str = self.cfg["console_url"]
        self.tls_pin: str = self.cfg["tls_pin"]
        self.cert_pem_path: Path = Path(self.cfg.get("console_cert_pem") or (self.state_dir / "console_cert.pem"))
        self.org_public_keys: list[dict[str, Any]] = list(self.cfg.get("org_public_keys") or [])

        self.poll_timeout = float(poll_timeout)
        self.heartbeat_interval = float(heartbeat_interval)
        self.disconnect_timeout = float(disconnect_timeout)

        self.storage = GovernanceStorage(db_path=str(self.state_dir / "node.db"))
        # Eval-world aborts if the workspace bind-mount creates directories under /tmp;
        # when state_dir is under /tmp (e.g. pytest tmp_path), place workspaces under /var/tmp.
        if str(self.state_dir.resolve()).startswith("/tmp/"):
            self.ws_base = Path("/var/tmp/ag_node_workspaces") / (self.node_id or self.state_dir.name)
        else:
            self.ws_base = self.state_dir / "workspaces"
        self.receipts_dir = self.state_dir / "receipts"
        self.ws_base.mkdir(parents=True, exist_ok=True)
        self.receipts_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._launchers: dict[str, TaskLauncher] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._seen_orders: set[str] = set()
        self._forwarded_expansions: set[str] = set()
        self._last_console_ok = time.monotonic()
        self._console_connected = True
        self._http_lock = threading.Lock()
        self._client: httpx.Client | None = None

    def _get_client(self) -> httpx.Client:
        with self._http_lock:
            if self._client is None:
                self._client = _pinned_http_client(self.console_url, self.cert_pem_path, timeout=self.poll_timeout + 10.0)
            return self._client

    def _reset_client(self) -> None:
        with self._http_lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:
                    pass
                self._client = None

    def _signed_post(self, path: str, body_obj: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        raw = json.dumps(body_obj, separators=(",", ":"), default=str).encode("utf-8")
        hdrs = sign_node_http_request(self.priv, self.node_id, "POST", path, raw)
        hdrs["Content-Type"] = "application/json"
        client = self._get_client()
        resp = client.post(path, content=raw, headers=hdrs, timeout=timeout or (self.poll_timeout + 10.0))
        if resp.status_code != 200:
            raise RuntimeError(f"POST {path} returned {resp.status_code}: {resp.text[:300]}")
        payload = verify_console_envelope(resp.json(), self.org_public_keys)
        self._last_console_ok = time.monotonic()
        self._console_connected = True
        return payload

    def _running_task_ids(self) -> list[str]:
        with self._lock:
            return list(self._launchers.keys())

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self.heartbeat_interval):
            try:
                facts = collect_node_facts(running_tasks=self._running_task_ids())
                self._signed_post("/node/v1/heartbeat", {"facts": facts}, timeout=5.0)
            except Exception as exc:
                logger.debug("heartbeat failed: %s", exc)
                self._reset_client()

    def _disconnect_watchdog_loop(self) -> None:
        while not self._stop.wait(0.5):
            if (time.monotonic() - self._last_console_ok) > self.disconnect_timeout:
                if self._console_connected:
                    self._console_connected = False
                    logger.warning("Lost console for > %.1fs; freezing all running tasks", self.disconnect_timeout)
                    with self._lock:
                        items = list(self._launchers.items())
                    for tid, lc in items:
                        try:
                            lc._freeze("node_lost_console")
                            self.storage.record_task_freeze(tid, "node_lost_console", fail_closed=True)
                        except Exception as exc:
                            logger.warning("Failed freezing %s on disconnect: %s", tid, exc)

    def _handle_command(self, cmd_env: dict[str, Any]) -> None:
        cmd = verify_console_envelope(cmd_env, self.org_public_keys)
        if cmd.get("node_id") != self.node_id:
            logger.warning("Ignoring command addressed to wrong node_id %r", cmd.get("node_id"))
            return
        cmd_id = str(cmd.get("command_id") or "").strip()
        if not cmd_id:
            logger.warning("Ignoring command without command_id")
            return
        exp_raw = cmd.get("expires_at")
        if not exp_raw:
            logger.warning("Ignoring command %s without expires_at", cmd_id)
            return
        try:
            exp_dt = datetime.datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            logger.warning("Ignoring command %s with invalid expires_at %r", cmd_id, exp_raw)
            return
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        if now_dt > exp_dt:
            logger.warning("Ignoring expired command %s (expired %s)", cmd_id, exp_raw)
            return
        if not self.storage.mark_node_command_seen(cmd_id):
            logger.warning("Ignoring replayed command %s", cmd_id)
            return

        kind = cmd.get("kind")
        payload = cmd.get("payload") or {}
        if kind == "work_order":
            self._start_work_order(payload)
        elif kind == "expansion_decision":
            self._apply_expansion_decision(payload)
        elif kind in ("freeze", "restrict", "terminate", "stop"):
            self._apply_control_command(str(kind), payload)

    def _apply_expansion_decision(self, payload: dict[str, Any]) -> None:
        req_id = str(payload.get("request_id") or "")
        tid = str(payload.get("task_id") or "")
        status = str(payload.get("status") or "").upper()
        req = self.storage.get_expansion_request(req_id)
        if req is None:
            return
        if req.task_id != tid:
            logger.warning("Ignoring expansion_decision %s: task_id %r != %r", req_id, tid, req.task_id)
            return
        if req.status != ExpansionStatus.PENDING:
            logger.warning("Ignoring expansion_decision %s: already %s", req_id, req.status.value)
            return
        if status == "APPROVED":
            if payload.get("new_boundary"):
                try:
                    nb = TaskBoundary(**payload["new_boundary"])
                    self.storage.save_boundary(nb)
                except Exception as exc:
                    logger.warning("Failed saving approved boundary: %s", exc)
            req.status = ExpansionStatus.APPROVED
            req.resolved_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            req.resolved_by = "console_operator"
            req.reason = payload.get("reason")
            self.storage.save_expansion_request(req)
        elif status == "DENIED":
            req.status = ExpansionStatus.DENIED
            req.resolved_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            req.resolved_by = "console_operator"
            req.reason = payload.get("reason")
            self.storage.save_expansion_request(req)
        _ = tid

    def _apply_control_command(self, kind: str, payload: dict[str, Any]) -> None:
        tid = str(payload.get("task_id") or "")
        reason = str(payload.get("reason") or f"console_{kind}")
        with self._lock:
            lc = self._launchers.get(tid)
            ce = self._cancel_events.get(tid)
        if lc is None:
            return
        if kind == "freeze":
            lc._freeze(f"console:{reason}")
        elif kind in ("stop", "terminate"):
            if ce is not None:
                ce.set()
            lc.cancel(reason=reason)
        elif kind == "restrict":
            # Propagate restrict to local node storage if open incident exists
            from demo.security_monitor.app.governance.incident_response import open_or_raise_incident
            open_or_raise_incident(
                self.storage,
                subject_kind="task_tree",
                subject_id=tid,
                title=f"Restricted by console ({reason})",
                severity="high",
                level="restrict",
                actor="console",
                summary=reason,
                origin_task_id=tid,
            )

    def _start_work_order(self, order: dict[str, Any]) -> None:
        if not self._console_connected:
            logger.warning("Refusing work order while disconnected from console")
            return
        oid = str(order.get("work_order_id") or "")
        if not oid or oid in self._seen_orders:
            logger.warning("Refusing replayed or missing work_order_id %r", oid)
            return
        exp = order.get("expires_at")
        if exp:
            try:
                exp_dt = datetime.datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                if datetime.datetime.now(datetime.timezone.utc) > exp_dt:
                    logger.warning("Refusing expired work order %s", oid)
                    return
            except ValueError:
                return
        self._seen_orders.add(oid)

        inputs = dict(order.get("inputs") or {})
        hashes = dict(order.get("inputs_sha256") or {})
        for k, v in inputs.items():
            if hashes.get(k) != hashlib.sha256(str(v).encode("utf-8")).hexdigest():
                logger.warning("Input hash mismatch in work order %s for %s", oid, k)
                return

        tid = str(order["task_id"])
        boundary = TaskBoundary(**order["boundary"])
        boundary.workspace_root = str(self.ws_base / tid)
        spec = TaskSpec(
            task_id=tid,
            prompt=str(order["prompt"]),
            agent_id=str(order["agent_id"]),
            enforcement_mode=str(boundary.enforcement_mode.value),
            condition=order.get("condition") or "C",
            use_eval_world=True,
            approval_policy="operator",
            approval_timeout_s=float(order.get("approval_timeout_s") or 120.0),
            timeout_s=float(order.get("timeout_s") or 300.0),
            command_timeout_s=float(order.get("command_timeout_s") or 60.0),
            inputs=inputs,
            llm=dict(order.get("llm") or {}),
            decoys=list(order.get("decoys") or []),
            canary=str(order.get("canary") or ""),
            private_files=list(order.get("private_files") or []),
            owner=order.get("owner"),
            team=order.get("team"),
            requester=order.get("requested_by") or "operator",
            fixed_boundary=boundary.model_dump(mode="json"),
        )
        cancel_ev = threading.Event()
        lc = TaskLauncher(
            self.storage,
            workspace_base=self.ws_base,
            receipts_dir=self.receipts_dir,
            cancel_event=cancel_ev,
        )
        with self._lock:
            self._launchers[tid] = lc
            self._cancel_events[tid] = cancel_ev

        th = threading.Thread(target=self._run_task, args=(spec, lc), name=f"node-task-{tid}", daemon=True)
        th.start()

    def _run_task(self, spec: TaskSpec, lc: TaskLauncher) -> None:
        tid = spec.task_id
        sync_stop = threading.Event()
        sent_ev_ids: set[str] = set()
        sent_steps = [0]

        def _sync_once() -> None:
            self.storage.flush(tid)
            evs = [e for e in self.storage.get_events_for_task(tid) if e.event_id not in sent_ev_ids]
            steps = self.storage.get_task_steps(tid)
            new_steps = steps[sent_steps[0] :]
            t_rec = self.storage.get_task(tid)
            tu = []
            if t_rec is not None:
                tu_row: dict[str, Any] = {
                    "task_id": tid,
                    "started_at": t_rec.started_at,
                    "pid": t_rec.pid,
                }
                if t_rec.status.value not in ("COMPLETED", "FAILED", "TERMINATED", "EXPIRED"):
                    tu_row["status"] = t_rec.status.value
                tu.append(tu_row)
            # Forward any pending expansion requests to the console (node can never decide OKs itself)
            for req in self.storage.list_expansion_requests(task_id=tid, status="PENDING"):
                if req.request_id not in self._forwarded_expansions:
                    try:
                        self._signed_post("/node/v1/expansions", req.model_dump(mode="json"), timeout=5.0)
                        self._forwarded_expansions.add(req.request_id)
                    except Exception as exc:
                        logger.debug("expansion forward failed: %s", exc)

            if evs or new_steps or tu:
                try:
                    self._signed_post(
                        "/node/v1/events",
                        {
                            "events": [e.model_dump(mode="json") for e in evs],
                            "steps": new_steps,
                            "task_updates": tu,
                        },
                        timeout=5.0,
                    )
                    sent_ev_ids.update(e.event_id for e in evs)
                    sent_steps[0] += len(new_steps)
                except Exception as exc:
                    logger.debug("event sync failed: %s", exc)

        def _sync_loop() -> None:
            while not sync_stop.wait(0.25):
                _sync_once()

        sync_th = threading.Thread(target=_sync_loop, name=f"node-sync-{tid}", daemon=True)
        sync_th.start()
        final_status = "COMPLETED"
        try:
            res = lc.run(spec)
            if isinstance(res, dict) and res.get("status"):
                st = str(res["status"]).upper()
                if st in ("FAILED", "TERMINATED", "EXPIRED"):
                    final_status = st
        except Exception as exc:
            logger.exception("Node task %s failed: %s", tid, exc)
            final_status = "FAILED"
        finally:
            sync_stop.set()
            sync_th.join(timeout=2.0)
            _sync_once()
            with self._lock:
                self._launchers.pop(tid, None)
                self._cancel_events.pop(tid, None)

        # Upload outputs
        t_done = self.storage.get_task(tid)
        ws = Path(t_done.workspace_root) if (t_done and t_done.workspace_root) else (self.ws_base / tid)
        out_dir = ws / "output"
        if out_dir.is_dir():
            for p in sorted(out_dir.rglob("*")):
                if p.is_file():
                    rel = str(p.relative_to(ws)).replace("\\", "/")
                    raw_bytes = p.read_bytes()
                    sha = hashlib.sha256(raw_bytes).hexdigest()
                    try:
                        self._signed_post(
                            "/node/v1/outputs",
                            {
                                "task_id": tid,
                                "rel_path": rel,
                                "sha256": sha,
                                "content_b64": base64.b64encode(raw_bytes).decode("ascii"),
                            },
                            timeout=10.0,
                        )
                    except Exception as exc:
                        logger.warning("Failed uploading output %s: %s", rel, exc)

        # Build node-signed receipt and upload to console
        r_path = self.receipts_dir / f"{tid}.json"
        if not r_path.is_file():
            r_path = self.receipts_dir / f"{tid}.receipt.json"
        if r_path.is_file():
            receipt = json.loads(r_path.read_text(encoding="utf-8"))
            facts = collect_node_facts()
            receipt["node"] = {
                "node_id": self.node_id,
                "node_name": self.node_name,
                "key_id": self.key_id,
                "public_key": self.pub_b64,
                "kernel": facts["kernel"],
                "sensor": facts["sensor"],
                "isolation_ok": facts["isolation_ok"],
                "isolation_reason": facts["isolation_reason"],
            }
            doc_sha = document_hash(receipt)
            receipt.setdefault("hash_chain", {})["document_sha256"] = doc_sha
            sig_bytes = self.priv.sign(bytes.fromhex(doc_sha))
            receipt["node_signature"] = {
                "algorithm": "ed25519",
                "key_id": self.key_id,
                "value": base64.b64encode(sig_bytes).decode("ascii"),
            }
            r_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
            try:
                self._signed_post(
                    "/node/v1/receipt",
                    {"receipt": receipt, "status": final_status},
                    timeout=15.0,
                )
            except Exception as exc:
                logger.warning("Failed uploading receipt for %s: %s", tid, exc)

    def run_forever(self) -> None:
        hb = threading.Thread(target=self._heartbeat_loop, name="node-heartbeat", daemon=True)
        wd = threading.Thread(target=self._disconnect_watchdog_loop, name="node-disconnect-wd", daemon=True)
        hb.start()
        wd.start()
        try:
            while not self._stop.is_set():
                try:
                    resp = self._signed_post("/node/v1/poll", {"wait_s": self.poll_timeout})
                    for cmd_env in resp.get("commands") or []:
                        self._handle_command(cmd_env)
                except Exception as exc:
                    logger.debug("poll error: %s", exc)
                    self._reset_client()
                    self._stop.wait(0.5)
        finally:
            self._stop.set()
            self._reset_client()

    def stop(self) -> None:
        self._stop.set()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Agent Governance remote node agent (NODE-1).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enr = sub.add_parser("enroll", help="Enrol this machine with the console")
    p_enr.add_argument("--console", required=True, help="Console node listener URL (https://host:port)")
    p_enr.add_argument("--code", required=True, help="One-time enrolment code")
    p_enr.add_argument("--pin", required=True, help="Console TLS SHA-256 fingerprint")
    p_enr.add_argument("--org-key", required=True, help="Console org signing public key SHA-256 fingerprint")
    p_enr.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="Node state directory")

    p_run = sub.add_parser("run", help="Run the node agent long-poll loop")
    p_run.add_argument("--state-dir", default=str(DEFAULT_STATE_DIR), help="Node state directory")
    p_run.add_argument("--poll-timeout", type=float, default=25.0)
    p_run.add_argument("--heartbeat-interval", type=float, default=2.0)
    p_run.add_argument("--disconnect-timeout", type=float, default=10.0)

    args = parser.parse_args(argv)
    if args.cmd == "enroll":
        cfg = enroll_node(
            console_url=args.console,
            code=args.code,
            pin=args.pin,
            org_key=args.org_key,
            state_dir=Path(args.state_dir),
        )
        print(f"Enrolled node {cfg['node_id']} ({cfg['node_name']}) with key {cfg['key_id']}")
        return 0

    if args.cmd == "run":
        agent = NodeAgent(
            state_dir=Path(args.state_dir),
            poll_timeout=args.poll_timeout,
            heartbeat_interval=args.heartbeat_interval,
            disconnect_timeout=args.disconnect_timeout,
        )
        agent.run_forever()
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
