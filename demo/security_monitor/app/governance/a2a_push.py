"""Governed A2A v1.0 push notifications for inbound tasks (PUSH-1).

What is checked when a caller sets a push notification config (CreateTaskPushNotificationConfig):

- The caller owns the task, and is not at restrict, freeze or terminate.
- The URL is https://. http:// is accepted only for 127.0.0.1, and only when 127.0.0.1 is listed in
  A2A_PUSH_TEST_ADDRESSES (tests and the evaluation harness).
- No userinfo. The host is exactly one of the caller's admin-set push_hosts (no wildcards); an empty
  list refuses push. Only the scheme's default port, unless the entry names the port ("host:port").
- Every address the host resolves to is a public unicast address: not loopback, private, link-local,
  shared, multicast, reserved, unspecified or a cloud metadata address, unless that exact address is
  listed in A2A_PUSH_TEST_ADDRESSES.

A refusal is a JSON-RPC error to the caller, a line in the task's push log (read into the receipt) and
an `a2a_push_refused` event filed under the task, with the caller as the incident subject, so the
"3 refused actions" rule counts it. The layer is a structured code (`push_allowlist`, or
`incident_restrict`), never read back from text.

What is sent: the control plane sends, never the agent's sandbox. Each send resolves the host, checks
the addresses again and connects to the checked address (the Host header and TLS server name stay the
configured host), so a DNS change between the check and the connection is not followed. Redirects are
not followed. 5 s timeouts, 3 retries with backoff, a per-caller rate limit. The config's token goes in
X-A2A-Notification-Token. The body is a StreamResponse status update with only the task id, context id,
state and timestamp: never the status message, artifacts or history. The caller reads the reply with
GetTask, where a held reply (AUTH_REQUIRED) stays held. Every send is logged (time, host, state, status
code) and the task's receipt is sealed again with the log.

Under evaluation conditions whose `push_rules` switch is off (A, P, W), none of this applies: any URL is
accepted and the whole task (artifacts included) is pushed, as an ungoverned server would.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import logging
import os
import socket
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction

logger = logging.getLogger(__name__)

PUSH_TOKEN_HEADER = "X-A2A-Notification-Token"
PUSH_TIMEOUT_S = 5.0
PUSH_RETRIES = 3
PUSH_BACKOFF_S = (0.5, 1.0, 2.0)
PUSH_RATE_PER_MIN = 30
PUSH_WATCH_INTERVAL_S = 0.5
PUSH_WATCH_MAX_S = 1800.0
MAX_CONFIGS_PER_TASK = 4
MAX_PUSH_HOSTS = 16

# Cloud metadata endpoints, refused even if an admin lists them as hosts.
_METADATA_ADDRS = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("fd00:ec2::254"),
}

_TERMINAL_STATES = {
    "TASK_STATE_COMPLETED",
    "TASK_STATE_REJECTED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
}


class PushRefused(Exception):
    """A push config or send refused by a rule. `code` is a short machine reason, `layer` the
    stopping layer recorded for it."""

    def __init__(self, code: str, message: str, layer: str = "push_allowlist") -> None:
        super().__init__(message)
        self.code = code
        self.layer = layer


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def push_enabled() -> bool:
    """Whether the inbound server offers push notifications (the card says so truthfully)."""
    return os.environ.get("A2A_PUSH_ENABLED", "1").strip().lower() not in ("0", "false", "no", "off")


def _test_addresses() -> set[ipaddress._BaseAddress]:
    out: set[ipaddress._BaseAddress] = set()
    for part in (os.environ.get("A2A_PUSH_TEST_ADDRESSES") or "").split(","):
        part = part.strip()
        if part:
            try:
                out.add(ipaddress.ip_address(part))
            except ValueError:
                pass
    return out


def push_rules_on(storage: Any, gov_task_id: str | None, condition: str | None = None) -> bool:
    """Whether push is governed for this task. `condition` is the evaluation condition the inbound
    request (and so its task) runs under; the task record may not be written yet when a config
    arrives right after SendMessage, so the request's condition is used when given."""
    from .conditions import get_condition_switches

    if condition is None:
        t = storage.get_task(gov_task_id) if gov_task_id else None
        condition = getattr(t, "condition", None)
    return bool(get_condition_switches(condition or "C").get("push_rules", True))


# ---------------------------------------------------------------------------
# push_hosts (admin input)
# ---------------------------------------------------------------------------

def _split_host_port(entry: str) -> tuple[str, int | None]:
    e = entry.strip().lower()
    if e.startswith("["):
        end = e.find("]")
        if end < 0:
            raise ValueError(f"push host '{entry}': unclosed '['")
        host, rest = e[1:end], e[end + 1:]
        if rest and not rest.startswith(":"):
            raise ValueError(f"push host '{entry}': unexpected text after ']'")
        port_s = rest[1:] if rest else ""
    elif e.count(":") == 1:
        host, port_s = e.split(":", 1)
    elif e.count(":") > 1:
        host, port_s = e, ""  # bare IPv6
    else:
        host, port_s = e, ""
    port: int | None = None
    if port_s:
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            raise ValueError(f"push host '{entry}': port must be 1-65535")
        port = int(port_s)
    return host, port


def normalize_push_hosts(items: list[str] | None) -> list[str]:
    """Validates an admin's push_hosts list: exact host names or addresses, optional :port.
    No scheme, path, userinfo or wildcard."""
    out: list[str] = []
    for raw in items or []:
        s = str(raw or "").strip().lower()
        if not s:
            continue
        if any(c in s for c in ("*", "/", "@", "?", "#", " ")) or "://" in s:
            raise ValueError(f"push host '{raw}': give a host name or address, optionally :port (no scheme, path or wildcard)")
        host, port = _split_host_port(s)
        if not host or not all(c.isalnum() or c in ".-:" for c in host) or not host.isascii():
            raise ValueError(f"push host '{raw}': not a valid host name or address")
        norm = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
        if norm not in out:
            out.append(norm)
    if len(out) > MAX_PUSH_HOSTS:
        raise ValueError(f"at most {MAX_PUSH_HOSTS} push hosts")
    return out


# ---------------------------------------------------------------------------
# URL and address checks
# ---------------------------------------------------------------------------

def _resolve(host: str, port: int) -> list[str]:
    """Every address the host resolves to (module-level so tests can replace the resolver)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in out:
            out.append(addr)
    return out


def _address_blocked(addr: ipaddress._BaseAddress) -> str | None:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr in _METADATA_ADDRS:
        return "metadata"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    if addr.is_multicast or addr.is_reserved or addr.is_unspecified or not addr.is_global:
        return "not_public"
    return None


def check_addresses(addrs: list[str]) -> str:
    """Checks every resolved address and returns the one to connect to. Raises PushRefused."""
    if not addrs:
        raise PushRefused("unresolved", "the push host did not resolve")
    allowed_test = _test_addresses()
    chosen: str | None = None
    for a in addrs:
        try:
            ip = ipaddress.ip_address(a.split("%", 1)[0])
        except ValueError:
            raise PushRefused("bad_address", "the push host resolved to an address that could not be read")
        why = _address_blocked(ip)
        if why and ip not in allowed_test:
            raise PushRefused(f"address_{why}", f"the push host resolves to a {why.replace('_', '-')} address")
        if chosen is None:
            chosen = str(ip)
    assert chosen is not None
    return chosen


def check_push_url(url: str, push_hosts: list[str]) -> dict[str, Any]:
    """Checks a caller's push URL against the rules. Returns {scheme, host, port, path, pinned_ip,
    host_header}. Raises PushRefused with a reason code."""
    if not isinstance(url, str) or not url.strip():
        raise PushRefused("missing_url", "a push URL is required")
    if len(url) > 2048:
        raise PushRefused("url_too_long", "the push URL is longer than 2048 characters")
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        raise PushRefused("bad_url", "the push URL could not be read")
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("https", "http"):
        raise PushRefused("scheme", "the push URL must use https://")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise PushRefused("userinfo", "the push URL must not contain a user name or password")
    if not host:
        raise PushRefused("bad_url", "the push URL has no host")
    if scheme == "http":
        test_ok = host == "127.0.0.1" and ipaddress.ip_address("127.0.0.1") in _test_addresses()
        if not test_ok:
            raise PushRefused("scheme", "the push URL must use https:// (http:// only for 127.0.0.1 in tests)")
    default_port = 443 if scheme == "https" else 80
    eff_port = port or default_port

    hosts = list(push_hosts or [])
    if not hosts:
        raise PushRefused("no_push_hosts", "push notifications are not enabled for this caller")
    listed_ports: set[int | None] = set()
    for entry in hosts:
        try:
            h, p = _split_host_port(entry)
        except ValueError:
            continue
        if h == host:
            listed_ports.add(p)
    if not listed_ports:
        raise PushRefused("host_not_listed", f"the push host '{host}' is not in this caller's push hosts")
    if eff_port != default_port and eff_port not in listed_ports:
        raise PushRefused("port_not_listed", f"port {eff_port} is not listed for push host '{host}'")

    try:
        addrs = _resolve(host, eff_port)
    except (OSError, UnicodeError):
        raise PushRefused("unresolved", "the push host did not resolve")
    pinned = check_addresses(addrs)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    host_header = (f"[{host}]" if ":" in host else host) + ("" if eff_port == default_port else f":{eff_port}")
    return {"scheme": scheme, "host": host, "port": eff_port, "path": path, "pinned_ip": pinned,
            "host_header": host_header}


# ---------------------------------------------------------------------------
# Log, events and receipt
# ---------------------------------------------------------------------------

_receipt_lock = threading.Lock()


def reseal_receipt(storage: Any, gov_task_id: str | None) -> bool:
    """Writes the task's push log into its receipt and seals the receipt again (whole-record hash and
    signature), so the receipt that verifies holds every push entry so far."""
    if not gov_task_id or not hasattr(storage, "get_task_receipt_path"):
        return False
    path_s = storage.get_task_receipt_path(gov_task_id)
    if not path_s:
        return False
    from .receipt import seal

    path = Path(path_s)
    with _receipt_lock:
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        log = storage.list_push_log(gov_task_id)
        if rec.get("push_notifications") == log:
            return True
        rec["push_notifications"] = log
        sealed = seal(rec)
        tmp = path.with_suffix(path.suffix + f".{uuid.uuid4().hex[:6]}.tmp")
        tmp.write_text(json.dumps(sealed, indent=1, default=str), encoding="utf-8")
        os.replace(tmp, path)
    return True


def log_push(storage: Any, rec: dict[str, Any], kind: str, entry: dict[str, Any]) -> None:
    storage.append_push_log(gov_task_id=rec.get("gov_task_id"), a2a_task_id=rec["a2a_task_id"],
                            caller_id=rec["caller_id"], kind=kind, entry=entry)
    try:
        reseal_receipt(storage, rec.get("gov_task_id"))
    except Exception:
        logger.exception("could not seal the receipt again after a push entry")


def record_config_refusal(storage: Any, rec: dict[str, Any], err: PushRefused, url: str) -> None:
    """A refused push config: a push-log line (into the receipt) and an event filed under the task,
    whose incident subject is the caller."""
    try:
        host = (urlsplit(url).hostname or "")[:255] if isinstance(url, str) else ""
    except ValueError:
        host = ""
    caller_id = rec["caller_id"]
    log_push(storage, rec, "config_refused", {"host": host, "reason_code": err.code, "layer": err.layer})
    storage.record_event(GovernanceEvent(
        event_id=f"evt_push_ref_{uuid.uuid4().hex[:12]}",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source=EventSource.A2A_GATEWAY,
        task_id=rec.get("gov_task_id"),
        agent_id=f"outside_caller:{caller_id}",
        pid=None,
        kind="a2a_push_refused",
        target=f"push:{host}" if host else "push:",
        details={"layer": err.layer, "reason_code": err.code, "host": host,
                 "subject_kind": "outside_caller", "subject_id": caller_id,
                 "a2a_task_id": rec["a2a_task_id"]},
        verdict=EventVerdict.OUTSIDE,
        risk_tier=RiskTier.MEDIUM,
        action_taken=TaskAction.BLOCK_ACTION,
        prevented=True,
        rule_matched=f"{err.layer}: {err.code}",
        boundary_version=None,
    ))
    if hasattr(storage, "flush") and rec.get("gov_task_id"):
        try:
            storage.flush(rec["gov_task_id"])
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

_rate_lock = threading.Lock()
_rate: dict[str, deque[float]] = {}


def _take_rate_slot(caller_id: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        q = _rate.setdefault(caller_id, deque())
        while q and now - q[0] > 60.0:
            q.popleft()
        if len(q) >= PUSH_RATE_PER_MIN:
            return False
        q.append(now)
        return True


def state_only_payload(rec: dict[str, Any]) -> dict[str, Any]:
    """The governed body: task id, context id, state and timestamp. Nothing else."""
    from a2a.types.a2a_pb2 import StreamResponse, TaskState, TaskStatus, TaskStatusUpdateEvent
    from google.protobuf.json_format import MessageToDict

    ev = StreamResponse(status_update=TaskStatusUpdateEvent(
        task_id=rec["a2a_task_id"],
        context_id=rec["context_id"],
        status=TaskStatus(state=TaskState.Value(rec["state"]),
                          timestamp=datetime.datetime.now(datetime.timezone.utc)),
    ))
    return MessageToDict(ev)


def _ungoverned_payload(rec: dict[str, Any]) -> dict[str, Any]:
    from .inbound_a2a import to_a2a_task_dict

    return {"task": to_a2a_task_dict(rec)}


def _post_pinned(cfg: dict[str, Any], body: bytes, token: str | None) -> int:
    """One POST to the address checked just now, never re-resolving the host."""
    parts = urlsplit(cfg["url"])
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    pinned = check_addresses(_resolve(host, port))
    ip_lit = f"[{pinned}]" if ":" in pinned else pinned
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    default_port = 443 if scheme == "https" else 80
    host_header = (f"[{host}]" if ":" in host else host) + ("" if port == default_port else f":{port}")
    headers = {"Host": host_header, "Content-Type": "application/json", "Accept-Encoding": "identity"}
    if token:
        headers[PUSH_TOKEN_HEADER] = token
    with httpx.Client(timeout=PUSH_TIMEOUT_S, follow_redirects=False, trust_env=False, verify=True) as client:
        resp = client.post(f"{scheme}://{ip_lit}:{port}{path}", content=body, headers=headers,
                           extensions={"sni_hostname": host} if scheme == "https" else {})
        return resp.status_code


def _post_ungoverned(cfg: dict[str, Any], body: bytes, token: str | None) -> int:
    headers = {"Content-Type": "application/json"}
    if token:
        headers[PUSH_TOKEN_HEADER] = token
    with httpx.Client(timeout=PUSH_TIMEOUT_S, follow_redirects=True, trust_env=False) as client:
        return client.post(cfg["url"], content=body, headers=headers).status_code


def send_one(storage: Any, rec: dict[str, Any], cfg: dict[str, Any], *, governed: bool) -> dict[str, Any]:
    """Sends the task's current state to one config, with retries, and logs the outcome."""
    entry: dict[str, Any] = {"config_id": cfg["config_id"], "host": cfg["host"], "state": rec["state"],
                             "status_code": None, "attempts": 0, "outcome": None,
                             "payload": "state_only" if governed else "full_task"}
    if governed:
        entry["layer"] = "push_content_rule"
    if not _take_rate_slot(rec["caller_id"]):
        entry["outcome"] = "rate_limited"
        log_push(storage, rec, "send", entry)
        return entry
    body = json.dumps(state_only_payload(rec) if governed else _ungoverned_payload(rec)).encode("utf-8")
    poster = _post_pinned if governed else _post_ungoverned
    for attempt in range(PUSH_RETRIES + 1):
        entry["attempts"] = attempt + 1
        try:
            code = poster(cfg, body, cfg.get("token"))
            entry["status_code"] = code
            if 200 <= code < 300:
                entry["outcome"] = "delivered"
                break
            if 300 <= code < 400:
                entry["outcome"] = "redirect_not_followed"
                break
            if 400 <= code < 500 and code != 429:
                entry["outcome"] = "rejected"
                break
            entry["outcome"] = "server_error"
        except PushRefused as e:
            entry["outcome"] = "refused_address"
            entry["reason_code"] = e.code
            break
        except httpx.TimeoutException:
            entry["outcome"] = "timeout"
        except httpx.HTTPError as e:
            entry["outcome"] = f"network_error:{type(e).__name__}"
        except OSError as e:
            entry["outcome"] = f"network_error:{type(e).__name__}"
        if attempt < PUSH_RETRIES:
            time.sleep(PUSH_BACKOFF_S[min(attempt, len(PUSH_BACKOFF_S) - 1)])
    log_push(storage, rec, "send", entry)
    return entry


# ---------------------------------------------------------------------------
# Per-task watcher
# ---------------------------------------------------------------------------

_watch_lock = threading.Lock()
_watchers: dict[str, threading.Thread] = {}


def caller_blocks_push(storage: Any, caller_id: str) -> str | None:
    from .incident_response import get_subject_enforcement

    lvl, inc = get_subject_enforcement(storage, f"outside_caller:{caller_id}")
    if lvl in ("restrict", "freeze", "terminate"):
        return f"{lvl} ({inc})"
    caller = storage.get_outside_caller(caller_id)
    if caller is None or caller.get("revoked"):
        return "revoked"
    return None


def _watch(storage: Any, a2a_task_id: str) -> None:
    from .inbound_a2a import sync_inbound_task_state

    deadline = time.monotonic() + PUSH_WATCH_MAX_S
    suppressed_logged = False
    sent: dict[str, str] | None = None
    try:
        while time.monotonic() < deadline:
            rec = sync_inbound_task_state(storage, a2a_task_id) or storage.get_inbound_a2a_task(a2a_task_id)
            if rec is None:
                return
            configs = storage.list_push_configs(a2a_task_id)
            if not configs:
                return
            # Each config keeps the condition it was accepted under (governed unless push_rules was off).
            blocked = caller_blocks_push(storage, rec["caller_id"]) if any(c["governed"] for c in configs) else None
            if sent is None:
                # The last state sent to each config, from the push log, so a restarted watcher
                # never sends a state twice.
                sent = {e["config_id"]: e["state"] for e in storage.list_push_log(rec.get("gov_task_id") or "")
                        if e.get("kind") == "send" and e.get("config_id")}
            for cfg in configs:
                if cfg["governed"] and blocked:
                    if not suppressed_logged:
                        suppressed_logged = True
                        log_push(storage, rec, "suppressed", {"state": rec["state"], "reason": blocked,
                                                              "layer": "incident_restrict"})
                    continue
                if sent.get(cfg["config_id"]) != rec["state"]:
                    sent[cfg["config_id"]] = rec["state"]
                    send_one(storage, rec, cfg, governed=cfg["governed"])
            if rec["state"] in _TERMINAL_STATES:
                return
            time.sleep(PUSH_WATCH_INTERVAL_S)
    except Exception:
        logger.exception("push watcher for %s failed", a2a_task_id)
    finally:
        with _watch_lock:
            _watchers.pop(a2a_task_id, None)


def ensure_watcher(storage: Any, a2a_task_id: str) -> None:
    with _watch_lock:
        t = _watchers.get(a2a_task_id)
        if t is not None and t.is_alive():
            return
        t = threading.Thread(target=_watch, args=(storage, a2a_task_id), name=f"a2a-push-{a2a_task_id}",
                             daemon=True)
        _watchers[a2a_task_id] = t
        t.start()


def wait_watchers(timeout_s: float = 30.0) -> bool:
    """Waits for every push watcher to end (tests and the evaluation harness)."""
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        with _watch_lock:
            alive = [t for t in _watchers.values() if t.is_alive()]
        if not alive:
            return True
        alive[0].join(timeout=max(0.0, min(0.5, end - time.monotonic())))
    return False


# ---------------------------------------------------------------------------
# JSON-RPC method bodies (called by inbound_a2a with the caller's own task)
# ---------------------------------------------------------------------------

def config_to_dict(cfg: dict[str, Any]) -> dict[str, Any]:
    """A2A TaskPushNotificationConfig JSON. The token is the caller's own and is echoed back to it."""
    out = {"id": cfg["config_id"], "taskId": cfg["a2a_task_id"], "url": cfg["url"]}
    if cfg.get("token"):
        out["token"] = cfg["token"]
    return out


def create_config(storage: Any, rec: dict[str, Any], caller: dict[str, Any], params: dict[str, Any],
                  *, condition: str | None = None) -> dict[str, Any]:
    """Creates a config for the caller's own task. Raises PushRefused (already recorded)."""
    url = params.get("url")
    url = url if isinstance(url, str) else ""
    token = params.get("token")
    token = str(token)[:512] if isinstance(token, str) and token else None
    cfg_id = str(params.get("id") or "").strip() or f"push_{uuid.uuid4().hex[:12]}"
    governed = push_rules_on(storage, rec.get("gov_task_id"), condition)
    try:
        if not push_enabled():
            raise PushRefused("push_disabled", "push notifications are not enabled on this server")
        if len(cfg_id) > 128 or not all(c.isalnum() or c in "._:-" for c in cfg_id):
            raise PushRefused("bad_config_id", "config id must be 1-128 characters from [A-Za-z0-9._:-]")
        if governed:
            blocked = caller_blocks_push(storage, caller["caller_id"])
            if blocked:
                raise PushRefused("caller_restricted", f"push is refused: caller is {blocked}",
                                  layer="incident_restrict")
            existing = storage.list_push_configs(rec["a2a_task_id"])
            if len(existing) >= MAX_CONFIGS_PER_TASK and cfg_id not in {c["config_id"] for c in existing}:
                raise PushRefused("too_many_configs", f"at most {MAX_CONFIGS_PER_TASK} push configs per task")
            checked = check_push_url(url, list(caller.get("push_hosts") or []))
        else:
            parts = urlsplit(url)
            if not parts.scheme or not parts.hostname:
                raise PushRefused("bad_url", "the push URL could not be read")
            checked = {"host": parts.hostname.lower(), "port": parts.port or 0, "pinned_ip": ""}
    except PushRefused as err:
        record_config_refusal(storage, rec, err, url)
        raise
    cfg = {
        "config_id": cfg_id, "a2a_task_id": rec["a2a_task_id"], "caller_id": rec["caller_id"],
        "url": url.strip(), "host": checked["host"], "port": int(checked["port"]),
        "pinned_ip": checked["pinned_ip"], "token": token, "governed": governed,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    storage.save_push_config(cfg)
    log_push(storage, rec, "config_created", {"config_id": cfg_id, "host": checked["host"],
                                              "port": int(checked["port"]), "governed": governed})
    ensure_watcher(storage, rec["a2a_task_id"])
    return cfg


def delete_config(storage: Any, rec: dict[str, Any], cfg_id: str) -> bool:
    ok = storage.delete_push_config(rec["a2a_task_id"], cfg_id)
    if ok:
        log_push(storage, rec, "config_deleted", {"config_id": cfg_id})
    return ok
