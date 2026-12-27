"""Control-plane protocol, TLS cert management, and /node/v1/* router for remote node agents (NODE-1)."""

from __future__ import annotations

import asyncio
import base64
import collections
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import secrets
import socket
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from .models import (
    EventSource,
    EventVerdict,
    ExpansionRequest,
    ExpansionStatus,
    GovernanceEvent,
    RiskTier,
    TaskAction,
    TaskLifecycle,
)
from .signing import (
    compute_key_id,
    get_keys_dir,
    get_or_create_signing_key,
    load_public_keys,
    parse_public_key,
    raw_public_key_b64,
    sign_document_sha256,
    verify_signature,
)

logger = logging.getLogger(__name__)

MAX_NODE_BODY_BYTES = 1_048_576
MAX_TIMESTAMP_SKEW_S = 60.0
NONCE_TTL_S = 300.0
NODE_RATE_LIMIT_PER_MIN = 240
DEFAULT_HEARTBEAT_TIMEOUT_S = 10.0

_TLS_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, collections.deque[float]] = {}
_POLL_WAITERS_LOCK = threading.Lock()
_POLL_WAITERS: dict[str, list[tuple[asyncio.AbstractEventLoop, asyncio.Event]]] = {}

node_router = APIRouter(prefix="/node/v1")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def notify_node_command(node_id: str) -> None:
    """Wake any long-polling /node/v1/poll handler waiting for this node."""
    with _POLL_WAITERS_LOCK:
        waiters = list(_POLL_WAITERS.get(node_id) or [])
    for loop, ev in waiters:
        try:
            loop.call_soon_threadsafe(ev.set)
        except Exception:
            pass


def get_node_tls_cert_and_fingerprint() -> tuple[Path, Path, str]:
    """Return (cert_path, key_path, sha256_colon_fingerprint), creating a self-signed cert on first use."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    keys_dir = get_keys_dir()
    keys_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    cert_path = keys_dir / "node_tls_cert.pem"
    key_path = keys_dir / "node_tls_key.pem"

    with _TLS_LOCK:
        if not (cert_path.is_file() and key_path.is_file()):
            priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-governance-console")])
            sans: list[x509.GeneralName] = [
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("::1")),
            ]
            try:
                hn = socket.gethostname()
                if hn and hn != "localhost":
                    sans.append(x509.DNSName(hn))
            except Exception:
                pass
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(issuer)
                .public_key(priv.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .sign(priv, hashes.SHA256())
            )
            key_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key_pem)
            cert_path.write_bytes(cert_pem)
            try:
                os.chmod(str(key_path), 0o600)
                os.chmod(str(cert_path), 0o644)
            except OSError:
                pass
        else:
            cert_pem = cert_path.read_bytes()

        cert_obj = x509.load_pem_x509_certificate(cert_pem)
        fp_hex = cert_obj.fingerprint(hashes.SHA256()).hex()
        fp_colon = ":".join(fp_hex[i : i + 2] for i in range(0, len(fp_hex), 2))
        return cert_path, key_path, fp_colon


def sign_console_envelope(payload: dict[str, Any], org_id: str = "default") -> dict[str, Any]:
    """Sign a console response or command payload with the org Ed25519 key."""
    get_or_create_signing_key(org_id)
    doc_hash = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    sig = sign_document_sha256(doc_hash, org_id=org_id)
    return {"payload": payload, "signature": sig}


def verify_console_envelope(envelope: dict[str, Any], org_public_keys: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify a signed console envelope against pinned org public keys and return its payload."""
    if not isinstance(envelope, dict) or "payload" not in envelope or "signature" not in envelope:
        raise ValueError("Missing payload or signature in console envelope")
    payload = envelope["payload"]
    sig = envelope["signature"]
    if not isinstance(sig, dict) or not sig.get("key_id") or not sig.get("value"):
        raise ValueError("Malformed console signature")
    kid = sig["key_id"]
    target_pk = None
    for entry in org_public_keys or []:
        if entry.get("key_id") == kid:
            target_pk = parse_public_key(entry.get("public_key"))
            break
    if target_pk is None:
        raise ValueError(f"Unknown console key_id: {kid}")
    doc_hash = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    if not verify_signature(target_pk, str(sig["value"]), doc_hash):
        raise ValueError("Invalid console signature")
    return payload


def request_signing_digest(method: str, path: str, timestamp: str, nonce: str, raw_body: bytes) -> str:
    body_sha = hashlib.sha256(raw_body).hexdigest()
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{body_sha}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_node_http_request(
    private_key: Any,
    node_id: str,
    method: str,
    path: str,
    raw_body: bytes,
    *,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    ts = timestamp or f"{time.time():.6f}"
    nc = nonce or secrets.token_hex(16)
    digest = request_signing_digest(method, path, ts, nc, raw_body)
    sig_bytes = private_key.sign(bytes.fromhex(digest))
    return {
        "X-AG-Node-Id": node_id,
        "X-AG-Timestamp": ts,
        "X-AG-Nonce": nc,
        "X-AG-Signature": base64.b64encode(sig_bytes).decode("ascii"),
    }


def _check_rate_limit(node_id: str) -> None:
    now = time.monotonic()
    with _RATE_LOCK:
        q = _RATE_BUCKETS.setdefault(node_id, collections.deque())
        while q and now - q[0] >= 60.0:
            q.popleft()
        if len(q) >= NODE_RATE_LIMIT_PER_MIN:
            raise HTTPException(status_code=429, detail="Node rate limit exceeded")
        q.append(now)


async def _read_bounded_json(request: Request) -> tuple[bytes, dict[str, Any]]:
    raw = await request.body()
    if len(raw) > MAX_NODE_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request body exceeds 1 MB limit")
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="JSON body must be an object")
    return raw, data


def _authenticate_node_request(storage: Any, request: Request, raw_body: bytes) -> dict[str, Any]:
    node_id = (request.headers.get("X-AG-Node-Id") or "").strip()
    ts_str = (request.headers.get("X-AG-Timestamp") or "").strip()
    nonce = (request.headers.get("X-AG-Nonce") or "").strip()
    sig_b64 = (request.headers.get("X-AG-Signature") or "").strip()

    if not node_id or not ts_str or not nonce or not sig_b64:
        raise HTTPException(status_code=401, detail="Missing node authentication headers")

    try:
        ts_val = float(ts_str)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail="Invalid node timestamp") from exc
    if abs(time.time() - ts_val) > MAX_TIMESTAMP_SKEW_S:
        raise HTTPException(status_code=401, detail="Node request timestamp outside 60s window")

    node = storage.get_node(node_id)
    if not node:
        raise HTTPException(status_code=401, detail="Unknown node")
    if node.get("status") == "revoked":
        raise HTTPException(status_code=401, detail="Node has been revoked")
    pk = parse_public_key(node.get("public_key"))
    if pk is None:
        raise HTTPException(status_code=401, detail="Node has no enrolled public key")

    digest = request_signing_digest(request.method, request.url.path, ts_str, nonce, raw_body)
    if not verify_signature(pk, sig_b64, digest):
        raise HTTPException(status_code=401, detail="Invalid node signature")

    if not storage.record_node_nonce_if_fresh(node_id, nonce, ttl_s=NONCE_TTL_S):
        raise HTTPException(status_code=401, detail="Reused node nonce")

    _check_rate_limit(node_id)
    return node


def _get_storage() -> Any:
    from .api import get_storage
    return get_storage()


def _get_receipts_dir() -> Path:
    from .api import get_receipt_dir
    return get_receipt_dir()


@node_router.post("/enroll")
async def node_enroll(request: Request) -> JSONResponse:
    _, data = await _read_bounded_json(request)
    code = str(data.get("code") or "").strip()
    pub_raw = str(data.get("public_key") or "").strip()
    facts = data.get("facts") if isinstance(data.get("facts"), dict) else {}
    if not code or not pub_raw:
        raise HTTPException(status_code=400, detail="code and public_key are required")
    pk = parse_public_key(pub_raw)
    if pk is None:
        raise HTTPException(status_code=400, detail="Invalid Ed25519 public_key")
    key_id = compute_key_id(pk)
    canon_pub = raw_public_key_b64(pk)
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()

    storage = _get_storage()
    node, err = await asyncio.to_thread(
        storage.enroll_node_by_code_hash,
        code_hash=code_hash,
        public_key=canon_pub,
        key_id=key_id,
        facts=facts,
    )
    if err or not node:
        status = 403 if err == "revoked" else 401
        raise HTTPException(status_code=status, detail=f"Enrolment refused: {err or 'invalid_code'}")

    get_or_create_signing_key("default")
    org_keys = load_public_keys("default")
    envelope = sign_console_envelope({
        "node_id": node["node_id"],
        "node_name": node["name"],
        "key_id": key_id,
        "org_public_keys": org_keys,
    })
    return JSONResponse(envelope)


@node_router.post("/heartbeat")
async def node_heartbeat(request: Request) -> JSONResponse:
    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    facts = data.get("facts") if isinstance(data.get("facts"), dict) else {}
    await asyncio.to_thread(storage.update_node_heartbeat, node["node_id"], facts=facts)
    return JSONResponse(sign_console_envelope({
        "ok": True,
        "node_id": node["node_id"],
        "server_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }))


@node_router.post("/poll")
async def node_poll(request: Request) -> JSONResponse:
    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    node_id = node["node_id"]
    wait_s = min(max(float(data.get("wait_s") or 25.0), 0.1), 25.0)

    cmds = await asyncio.to_thread(storage.pop_pending_node_commands, node_id)
    if not cmds:
        loop = asyncio.get_running_loop()
        ev = asyncio.Event()
        entry = (loop, ev)
        with _POLL_WAITERS_LOCK:
            _POLL_WAITERS.setdefault(node_id, []).append(entry)
        try:
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                cur_node = await asyncio.to_thread(storage.get_node, node_id)
                if not cur_node or cur_node.get("status") == "revoked":
                    raise HTTPException(status_code=401, detail="Node has been revoked")
                cmds = await asyncio.to_thread(storage.pop_pending_node_commands, node_id)
                if cmds:
                    break
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                ev.clear()
                try:
                    await asyncio.wait_for(ev.wait(), timeout=min(rem, 0.5))
                except asyncio.TimeoutError:
                    pass
        finally:
            with _POLL_WAITERS_LOCK:
                lst = _POLL_WAITERS.get(node_id) or []
                if entry in lst:
                    lst.remove(entry)
                if not lst:
                    _POLL_WAITERS.pop(node_id, None)

    now_dt = datetime.datetime.now(datetime.timezone.utc)
    exp_dt = now_dt + datetime.timedelta(minutes=2)
    signed_cmds = [
        sign_console_envelope({
            "command_id": c["command_id"],
            "node_id": c["node_id"],
            "kind": c["kind"],
            "payload": c["payload"],
            "issued_at": now_dt.isoformat(),
            "expires_at": exp_dt.isoformat(),
            "created_at": c["created_at"],
        })
        for c in cmds
    ]
    return JSONResponse(sign_console_envelope({
        "node_id": node_id,
        "commands": signed_cmds,
    }))


@node_router.post("/events")
async def node_upload_events(request: Request) -> JSONResponse:
    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    node_id = node["node_id"]

    events_in = data.get("events") if isinstance(data.get("events"), list) else []
    steps_in = data.get("steps") if isinstance(data.get("steps"), list) else []
    task_updates = data.get("task_updates") if isinstance(data.get("task_updates"), list) else []

    def _apply() -> int:
        owned_cache: dict[str, bool] = {}

        def _owns(tid: str | None) -> bool:
            if not tid:
                return False
            if tid not in owned_cache:
                t = storage.get_task(tid)
                owned_cache[tid] = bool(t is not None and t.node_id == node_id)
            return owned_cache[tid]

        cnt = 0
        for ev_raw in events_in:
            if not isinstance(ev_raw, dict):
                continue
            tid = ev_raw.get("task_id")
            if not _owns(tid):
                continue
            try:
                ev = GovernanceEvent(
                    event_id=str(ev_raw["event_id"]),
                    timestamp=str(ev_raw["timestamp"]),
                    source=EventSource(ev_raw["source"]),
                    task_id=tid,
                    agent_id=str(ev_raw.get("agent_id") or "node"),
                    pid=ev_raw.get("pid"),
                    kind=str(ev_raw["kind"]),
                    target=str(ev_raw.get("target") or ""),
                    details=dict(ev_raw.get("details") or {}),
                    verdict=EventVerdict(ev_raw["verdict"]),
                    risk_tier=RiskTier(ev_raw["risk_tier"]),
                    action_taken=TaskAction(ev_raw["action_taken"]),
                    prevented=bool(ev_raw.get("prevented")),
                    rule_matched=ev_raw.get("rule_matched"),
                    boundary_version=ev_raw.get("boundary_version"),
                )
                storage.record_event(ev)
                cnt += 1
            except Exception as exc:
                logger.warning("Skipping invalid node event from %s: %s", node_id, exc)

        for st_raw in steps_in:
            if not isinstance(st_raw, dict):
                continue
            tid = st_raw.get("task_id")
            if not _owns(tid):
                continue
            storage.record_task_step(
                tid,
                kind=str(st_raw.get("kind") or "tool"),
                layer=str(st_raw.get("layer") or "node"),
                verdict=str(st_raw.get("verdict") or "ALLOW"),
                summary=str(st_raw.get("summary") or ""),
                detail=str(st_raw.get("detail") or ""),
                source_label=str(st_raw.get("source_label") or "enforced"),
            )

        for tu in task_updates:
            if not isinstance(tu, dict):
                continue
            tid = tu.get("task_id")
            if not _owns(tid):
                continue
            t = storage.get_task(tid)
            if t is None:
                continue
            if tu.get("status"):
                try:
                    t.status = TaskLifecycle(tu["status"])
                except ValueError:
                    pass
            if tu.get("started_at") and not t.started_at:
                t.started_at = str(tu["started_at"])
            if tu.get("completed_at") and not t.completed_at:
                t.completed_at = str(tu["completed_at"])
            if tu.get("pid") is not None:
                t.pid = int(tu["pid"])
            storage.save_task(t)
        return cnt

    recorded = await asyncio.to_thread(_apply)
    return JSONResponse(sign_console_envelope({"ok": True, "recorded": recorded}))


@node_router.post("/expansions")
async def node_create_expansion(request: Request) -> JSONResponse:
    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    node_id = node["node_id"]
    tid = str(data.get("task_id") or "").strip()
    t = await asyncio.to_thread(storage.get_task, tid) if tid else None
    if t is None or t.node_id != node_id:
        raise HTTPException(status_code=403, detail="Task is not assigned to this node")

    req = ExpansionRequest(
        request_id=str(data.get("request_id") or f"exp_node_{uuid.uuid4().hex[:12]}"),
        task_id=tid,
        agent_id=str(data.get("agent_id") or t.agent_id),
        resource_type=str(data.get("resource_type") or "flow"),
        resource_target=str(data.get("resource_target") or ""),
        justification=str(data.get("justification") or ""),
        baseline_risk_tier=RiskTier(data.get("baseline_risk_tier") or "HIGH"),
        effective_risk_tier=RiskTier(data.get("effective_risk_tier") or "HIGH"),
        escalated_by_provenance=bool(data.get("escalated_by_provenance")),
        status=ExpansionStatus.PENDING,
        created_at=str(data.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()),
        single_use=bool(data.get("single_use", True)),
        used_count=0,
        timeout_seconds=float(data.get("timeout_seconds") or 30.0),
        reason=data.get("reason"),
        action_hash=data.get("action_hash"),
        action_summary=data.get("action_summary"),
    )
    await asyncio.to_thread(storage.save_expansion_request, req)
    return JSONResponse(sign_console_envelope({"ok": True, "request_id": req.request_id}))


@node_router.post("/outputs")
async def node_upload_output(request: Request) -> JSONResponse:
    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    node_id = node["node_id"]
    tid = str(data.get("task_id") or "").strip()
    t = await asyncio.to_thread(storage.get_task, tid) if tid else None
    if t is None or t.node_id != node_id:
        raise HTTPException(status_code=403, detail="Task is not assigned to this node")

    rel_path = str(data.get("rel_path") or "").strip().lstrip("/")
    if not rel_path or ".." in Path(rel_path).parts:
        raise HTTPException(status_code=400, detail="Invalid output rel_path")
    content_b64 = str(data.get("content_b64") or "")
    expected_sha = str(data.get("sha256") or "")
    try:
        raw_bytes = base64.b64decode(content_b64, validate=True)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 content") from exc
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != expected_sha:
        raise HTTPException(status_code=400, detail="Output SHA-256 mismatch")

    await asyncio.to_thread(storage.save_node_output, tid, rel_path, actual_sha, len(raw_bytes), content_b64)
    return JSONResponse(sign_console_envelope({"ok": True, "rel_path": rel_path, "sha256": actual_sha}))


@node_router.post("/receipt")
async def node_upload_receipt(request: Request) -> JSONResponse:
    from .receipt import seal, verify_receipt

    raw, data = await _read_bounded_json(request)
    storage = _get_storage()
    node = await asyncio.to_thread(_authenticate_node_request, storage, request, raw)
    node_id = node["node_id"]
    receipt = data.get("receipt")
    if not isinstance(receipt, dict):
        raise HTTPException(status_code=400, detail="receipt object is required")
    tid = str(receipt.get("task_id") or "").strip()
    t = await asyncio.to_thread(storage.get_task, tid) if tid else None
    if t is None or t.node_id != node_id:
        raise HTTPException(status_code=403, detail="Task is not assigned to this node")

    # Verify the node's own Ed25519 signature over document_sha256
    node_sig = receipt.get("node_signature")
    if not isinstance(node_sig, dict) or not node_sig.get("key_id") or not node_sig.get("value"):
        raise HTTPException(status_code=400, detail="Receipt missing node_signature")
    pk = parse_public_key(node.get("public_key"))
    if pk is None or node_sig["key_id"] != node.get("key_id"):
        raise HTTPException(status_code=400, detail="Receipt node key_id mismatch")
    doc_sha = ((receipt.get("hash_chain") or {}).get("document_sha256")) or ""
    if not doc_sha or not verify_signature(pk, str(node_sig["value"]), str(doc_sha)):
        raise HTTPException(status_code=400, detail="Invalid node_signature on receipt")

    # Verify events in receipt match uploaded events
    stored_sigs = {
        (e.timestamp, e.source.value if hasattr(e.source, "value") else str(e.source), e.kind)
        for e in await asyncio.to_thread(storage.get_events_for_task, tid)
    }
    rec_sigs = {
        (e.get("timestamp"), e.get("source"), e.get("kind"))
        for e in (receipt.get("events") or [])
        if isinstance(e, dict)
    }
    if stored_sigs and not stored_sigs.issubset(rec_sigs):
        raise HTTPException(status_code=400, detail="Receipt events do not match uploaded events")

    # Seal with console's org signature and verify both
    sealed = await asyncio.to_thread(seal, receipt, org_id=t.org or "default", sign=True)
    v_res = await asyncio.to_thread(verify_receipt, sealed, node_pubkey=node.get("public_key"))
    if not v_res.get("ok"):
        raise HTTPException(status_code=400, detail=f"Receipt verification failed: {v_res.get('message')}")

    rdir = _get_receipts_dir()
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / f"{tid}.json").write_text(json.dumps(sealed, indent=2), encoding="utf-8")

    def _finish_task() -> None:
        cur = storage.get_task(tid)
        if cur:
            st_raw = str(data.get("status") or "COMPLETED").upper()
            try:
                cur.status = TaskLifecycle(st_raw)
            except ValueError:
                cur.status = TaskLifecycle.COMPLETED
            cur.completed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            storage.save_task(cur)

    await asyncio.to_thread(_finish_task)
    return JSONResponse(sign_console_envelope({"ok": True, "task_id": tid, "verified": True}))


def check_stale_nodes(storage: Any, *, timeout_s: float | None = None) -> list[str]:
    """Mark nodes silent > timeout_s as unreachable and open fail-closed incidents on their running tasks."""
    from .incident_response import open_or_raise_incident

    lim = float(
        timeout_s
        if timeout_s is not None
        else (os.environ.get("NODE_HEARTBEAT_TIMEOUT_S") or DEFAULT_HEARTBEAT_TIMEOUT_S)
    )
    now_ep = time.time()
    marked: list[str] = []
    for n in storage.list_nodes():
        if n.get("status") != "online":
            continue
        last_ep = n.get("last_heartbeat_epoch")
        if last_ep is None or (now_ep - float(last_ep)) <= lim:
            continue
        nid = n["node_id"]
        storage.mark_node_unreachable(nid)
        marked.append(nid)
        for t in storage.list_running_tasks_for_node(nid):
            t.status = TaskLifecycle.FAILED
            t.completed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            storage.save_task(t)
            storage.record_task_step(
                t.task_id,
                kind="phase",
                layer="node",
                verdict="BLOCK_ACTION",
                summary=f"Node {n.get('name') or nid} unreachable (heartbeat timeout)",
                detail="node_unreachable",
                source_label="enforced",
            )
            storage.record_task_freeze(t.task_id, "node_unreachable", fail_closed=True)
            try:
                open_or_raise_incident(
                    storage,
                    subject_kind="task_tree",
                    subject_id=t.root_task_id or t.task_id,
                    title=f"Node '{n.get('name') or nid}' lost connection while running task",
                    severity="critical",
                    level="freeze",
                    actor="node_watchdog",
                    summary="node_unreachable",
                    origin_task_id=t.task_id,
                    fail_closed=True,
                    freeze_reason="node_unreachable",
                )
            except Exception as exc:
                logger.warning("Failed opening node_unreachable incident for %s: %s", t.task_id, exc)
    return marked


def start_node_watchdog(storage_getter: Any, stop_event: threading.Event, *, interval_s: float = 1.0) -> threading.Thread:
    def _loop() -> None:
        while not stop_event.wait(interval_s):
            try:
                st = storage_getter()
                if st is not None:
                    check_stale_nodes(st)
            except Exception as exc:
                logger.debug("node watchdog tick error: %s", exc)

    th = threading.Thread(target=_loop, name="node-watchdog", daemon=True)
    th.start()
    return th
