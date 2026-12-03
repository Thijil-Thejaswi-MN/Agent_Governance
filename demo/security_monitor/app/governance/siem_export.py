"""SIEM export: payload formatting, sink validation, syslog/webhook delivery, and background outbox sender."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import socket
import stat
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger("governance.siem_export")

SCHEMA_VERSION = "1.0"
VALID_EVENT_TYPES = frozenset({
    "incident.opened",
    "incident.updated",
    "incident.response_changed",
    "incident.resolved",
})

# Syslog facility local4 (20) -> 20 * 8 = 160
SYSLOG_FACILITY_LOCAL4 = 20
_SEVERITY_TO_SYSLOG = {
    "critical": 2,  # Critical
    "high": 3,      # Error
    "medium": 4,    # Warning
    "low": 6,       # Informational
}

BACKOFF_SCHEDULE_S = (1, 5, 30, 120, 600)
MAX_RETRY_WINDOW_S = 86400  # 24 hours
DEFAULT_OUTBOX_MAX_ROWS = 10000


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return None


def build_siem_payload(
    inc: dict[str, Any],
    *,
    event_type: str,
    trigger_event_ids: list[str] | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Build an allowlisted SIEM event payload from an incident record.

    Never includes file contents, tool arguments, tool results, or tokens.
    """
    if event_type not in VALID_EVENT_TYPES:
        raise ValueError(f"Unsupported SIEM event_type: {event_type}")

    inc_id = str(inc.get("incident_id") or "")
    subject = inc.get("subject")
    if isinstance(subject, dict):
        safe_subject = {
            "kind": str(subject.get("kind") or ""),
            "id": str(subject.get("id") or ""),
            "label": str(subject.get("label") or ""),
        }
    else:
        safe_subject = {
            "kind": str(inc.get("subject_kind") or ""),
            "id": str(inc.get("subject_id") or ""),
            "label": str(inc.get("subject_label") or ""),
        }

    raw_triggers = (
        trigger_event_ids
        if trigger_event_ids is not None
        else (inc.get("trigger_event_ids") or [])
    )
    safe_triggers = [str(eid) for eid in raw_triggers if eid]

    return {
        "schema_version": SCHEMA_VERSION,
        "event_id": f"siem_{uuid.uuid4().hex}",
        "event_type": event_type,
        "timestamp": str(timestamp or _iso_now()),
        "incident_id": inc_id,
        "subject": safe_subject,
        "severity": str(inc.get("severity") or "medium"),
        "status": str(inc.get("status") or "open"),
        "level": str(inc.get("level") or inc.get("response_level") or "observe"),
        "trigger_event_ids": safe_triggers,
        "console_path": f"/dashboard/incidents/{inc_id}",
    }


def validate_syslog_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize syslog sink config."""
    raw = dict(cfg or {})
    protocol = str(raw.get("protocol") or "udp").strip().lower()
    if protocol not in ("udp", "tcp"):
        raise ValueError("syslog protocol must be 'udp' or 'tcp'")
    host = str(raw.get("host") or "").strip()
    if not host:
        raise ValueError("syslog host is required")
    try:
        port = int(raw.get("port") or 0)
    except (TypeError, ValueError) as exc:
        raise ValueError("syslog port must be an integer") from exc
    if port < 1 or port > 65535:
        raise ValueError("syslog port must be between 1 and 65535")
    app_name = str(raw.get("app_name") or "agent-governance").strip() or "agent-governance"
    hostname = str(raw.get("hostname") or socket.gethostname() or "localhost").strip() or "localhost"
    return {
        "protocol": protocol,
        "host": host,
        "port": port,
        "app_name": app_name[:48],
        "hostname": hostname[:255],
    }


def validate_webhook_config(cfg: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalize webhook sink config.

    Requires https:// URL, allowing http:// only for 127.0.0.1 (tests/local).
    Never stores or accepts an inline secret.
    """
    raw = dict(cfg or {})
    if "secret" in raw and raw["secret"]:
        raise ValueError("Inline webhook secret is not allowed; use INCIDENT_WEBHOOK_SECRET or secret_path")
    url = str(raw.get("url") or "").strip()
    if not url:
        raise ValueError("webhook url is required")
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise ValueError("webhook url must include a host")
    elif scheme == "http" and host == "127.0.0.1":
        pass
    else:
        raise ValueError("webhook url must use https:// (http:// is allowed only for 127.0.0.1)")

    out: dict[str, Any] = {"url": url}
    secret_path = str(raw.get("secret_path") or "").strip()
    if secret_path:
        _check_secret_file_mode(secret_path)
        out["secret_path"] = secret_path
    return out


def _check_secret_file_mode(path: str) -> None:
    if not os.path.isfile(path):
        raise ValueError(f"Webhook secret_path does not exist: {path}")
    st = os.stat(path)
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o600:
        raise ValueError(f"Webhook secret_path must have mode 0600, got {oct(mode)}")


def resolve_webhook_secret(cfg: dict[str, Any] | None) -> str:
    """Resolve the HMAC secret from INCIDENT_WEBHOOK_SECRET or a mode-0600 file."""
    env_secret = os.environ.get("INCIDENT_WEBHOOK_SECRET", "")
    if env_secret:
        return env_secret
    secret_path = str((cfg or {}).get("secret_path") or "").strip()
    if secret_path:
        _check_secret_file_mode(secret_path)
        with open(secret_path, "r", encoding="utf-8") as fh:
            secret = fh.read().strip()
        if secret:
            return secret
    raise ValueError("Webhook secret not configured in INCIDENT_WEBHOOK_SECRET or 0600 secret_path")


def syslog_priority(severity: str) -> int:
    sev_num = _SEVERITY_TO_SYSLOG.get(str(severity or "medium").lower(), 4)
    return SYSLOG_FACILITY_LOCAL4 * 8 + sev_num


def format_rfc5424_syslog(
    payload: dict[str, Any],
    *,
    hostname: str = "localhost",
    app_name: str = "agent-governance",
) -> bytes:
    """Format an RFC 5424 syslog message with the JSON payload as the message."""
    pri = syslog_priority(str(payload.get("severity") or "medium"))
    ts = str(payload.get("timestamp") or _iso_now())
    if ts.endswith("+00:00"):
        ts = ts[:-6] + "Z"
    msg_id = str(payload.get("event_type") or "-")
    proc_id = str(os.getpid())
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    line = f"<{pri}>1 {ts} {hostname} {app_name} {proc_id} {msg_id} - {body}"
    return line.encode("utf-8")


def format_rfc5425_tcp(frame: bytes) -> bytes:
    """Prefix an RFC 5424 message with RFC 5425 octet-counting length."""
    return f"{len(frame)} ".encode("ascii") + frame


def sign_webhook_body(secret: str, raw_body: bytes, timestamp: str) -> str:
    """Compute X-AG-Signature header value: sha256=<hex HMAC of timestamp.raw_body>."""
    signed = timestamp.encode("utf-8") + b"." + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_request(
    secret: str,
    raw_body: bytes,
    timestamp: str,
    signature: str,
    *,
    event_id: str | None = None,
    seen_event_ids: set[str] | None = None,
    max_skew_s: float = 300.0,
    now_epoch: float | None = None,
) -> None:
    """Verify X-AG-Timestamp freshness, X-AG-Signature over timestamp.raw_body, and optional replay event_id."""
    if not secret or not signature.startswith("sha256=") or not timestamp:
        raise ValueError("Missing webhook authentication headers")
    try:
        ts_val = float(timestamp)
    except ValueError:
        try:
            dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            ts_val = dt.timestamp()
        except ValueError as exc:
            raise ValueError("Invalid webhook timestamp") from exc
    now_val = float(now_epoch if now_epoch is not None else time.time())
    if abs(now_val - ts_val) > max_skew_s:
        raise ValueError(f"Webhook timestamp outside allowed skew ({max_skew_s}s)")
    expected = sign_webhook_body(secret, raw_body, timestamp)
    if not hmac.compare_digest(expected, signature.strip()):
        raise ValueError("Invalid webhook signature")
    if event_id is not None and seen_event_ids is not None:
        if event_id in seen_event_ids:
            raise ValueError(f"Duplicate replay webhook event_id: {event_id}")
        seen_event_ids.add(event_id)


def deliver_syslog(cfg: dict[str, Any], payload: dict[str, Any], *, timeout_s: float = 3.0) -> None:
    """Deliver a single SIEM payload over RFC 5424 UDP or TCP."""
    norm = validate_syslog_config(cfg)
    frame = format_rfc5424_syslog(
        payload,
        hostname=norm["hostname"],
        app_name=norm["app_name"],
    )
    host = norm["host"]
    port = norm["port"]
    if norm["protocol"] == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout_s)
            sock.sendto(frame, (host, port))
    else:
        framed = format_rfc5425_tcp(frame)
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            sock.settimeout(timeout_s)
            sock.sendall(framed)


def deliver_webhook(
    cfg: dict[str, Any],
    payload: dict[str, Any],
    *,
    timeout_s: float = 5.0,
) -> None:
    """Deliver a single SIEM payload via signed HTTP POST directly from the control plane."""
    norm = validate_webhook_config(cfg)
    secret = resolve_webhook_secret(norm)
    raw_body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ts = str(payload.get("timestamp") or _iso_now())
    sig = sign_webhook_body(secret, raw_body, ts)
    headers = {
        "Content-Type": "application/json",
        "X-AG-Signature": sig,
        "X-AG-Timestamp": ts,
        "X-AG-Event-Id": str(payload.get("event_id") or ""),
    }
    with httpx.Client(timeout=timeout_s, trust_env=False) as client:
        resp = client.post(norm["url"], content=raw_body, headers=headers)
        if resp.status_code < 200 or resp.status_code >= 300:
            raise RuntimeError(f"Webhook returned HTTP {resp.status_code}")


def next_backoff_s(attempts: int) -> int:
    idx = min(max(attempts - 1, 0), len(BACKOFF_SCHEDULE_S) - 1)
    return BACKOFF_SCHEDULE_S[idx]


class SiemSender:
    """Background worker that drains siem_outbox without blocking enforcement."""

    def __init__(
        self,
        storage: Any,
        *,
        poll_interval_s: float = 0.5,
        max_retry_window_s: float = MAX_RETRY_WINDOW_S,
    ) -> None:
        self._storage = storage
        self._poll_interval_s = max(0.05, float(poll_interval_s))
        self._max_retry_window_s = float(max_retry_window_s)
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="siem-outbox-sender",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=timeout_s)

    def wake(self) -> None:
        self._wake_event.set()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.deliver_once()
            except Exception as exc:
                logger.warning("SIEM sender loop error: %s", exc)
            self._wake_event.wait(timeout=self._poll_interval_s)
            self._wake_event.clear()

    def deliver_once(self, *, now_epoch: float | None = None, limit: int = 50) -> int:
        """Process one batch of due outbox rows. Returns number of deliveries attempted."""
        now = float(time.time() if now_epoch is None else now_epoch)
        sinks = self._storage.get_siem_sinks()
        rows = self._storage.get_due_siem_outbox(now_epoch=now, limit=limit)
        attempted = 0
        for row in rows:
            sink_name = str(row.get("sink") or "")
            sink_cfg = sinks.get(sink_name)
            if not sink_cfg or not sink_cfg.get("enabled"):
                continue
            attempted += 1
            payload = row.get("payload") or {}
            outbox_id = int(row["id"])
            cfg = sink_cfg.get("config") or {}
            try:
                if sink_name == "syslog":
                    deliver_syslog(cfg, payload)
                elif sink_name == "webhook":
                    deliver_webhook(cfg, payload)
                else:
                    raise ValueError(f"Unknown SIEM sink: {sink_name}")
                self._storage.mark_siem_delivered(outbox_id, sink_name)
            except Exception as exc:
                attempts = int(row.get("attempts") or 0) + 1
                created_epoch = _parse_iso_epoch(row.get("created_at")) or now
                elapsed = now - created_epoch
                dead = elapsed >= self._max_retry_window_s
                next_at = now + next_backoff_s(attempts)
                self._storage.mark_siem_retry(
                    outbox_id,
                    sink_name,
                    attempts=attempts,
                    next_attempt_at=next_at,
                    error=str(exc)[:300],
                    dead=dead,
                )
        return attempted
