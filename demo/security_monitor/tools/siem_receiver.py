#!/usr/bin/env python3
"""Local SIEM receiver for testing and demos (RFC 5424 UDP/TCP + HMAC JSON webhook)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import socketserver
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

_SYSLOG_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<version>\d+)\s+(?P<timestamp>\S+)\s+(?P<hostname>\S+)\s+"
    r"(?P<app_name>\S+)\s+(?P<proc_id>\S+)\s+(?P<msg_id>\S+)\s+(?P<sd>\S+)\s+(?P<msg>.*)$",
    re.DOTALL,
)


def parse_rfc5424_message(raw: bytes | str) -> dict[str, Any]:
    """Parse an RFC 5424 syslog message into header fields + JSON payload."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    m = _SYSLOG_RE.match(text.strip())
    if not m:
        raise ValueError(f"Invalid RFC 5424 message: {text[:120]}")
    pri = int(m.group("pri"))
    msg_text = m.group("msg")
    payload = json.loads(msg_text)
    return {
        "transport": "syslog",
        "facility": pri // 8,
        "severity_code": pri % 8,
        "timestamp": m.group("timestamp"),
        "hostname": m.group("hostname"),
        "app_name": m.group("app_name"),
        "msg_id": m.group("msg_id"),
        "payload": payload,
    }


def verify_webhook_signature(secret: str, raw_body: bytes, header_sig: str, timestamp: str = "") -> bool:
    """Verify X-AG-Signature header ('sha256=<hex>') over timestamp.raw_body."""
    if not secret or not header_sig.startswith("sha256=") or not timestamp:
        return False
    signed = timestamp.encode("utf-8") + b"." + raw_body
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_sig.strip())


class SiemReceiverState:
    def __init__(self, secret: str = "", on_event: Any = None) -> None:
        self.secret = secret
        self.events: list[dict[str, Any]] = []
        self.rejected: list[dict[str, Any]] = []
        self._seen_event_ids: set[str] = set()
        self._lock = threading.Lock()
        self._on_event = on_event

    def record(self, item: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(item)
        if self._on_event is not None:
            self._on_event(item)
        else:
            print(json.dumps(item, separators=(",", ":")), flush=True)

    def record_rejected(self, reason: str) -> None:
        with self._lock:
            self.rejected.append({"reason": reason})


def _make_http_handler(state: SiemReceiverState) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length)
            sig = self.headers.get("X-AG-Signature", "")
            ts = self.headers.get("X-AG-Timestamp", "")
            if state.secret:
                try:
                    ts_val = float(ts)
                except ValueError:
                    try:
                        ts_val = datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
                    except ValueError:
                        ts_val = -1.0
                if ts_val <= 0 or abs(time.time() - ts_val) > 300.0:
                    state.record_rejected("stale_timestamp")
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"stale timestamp"}')
                    return
                if not verify_webhook_signature(state.secret, raw_body, sig, ts):
                    state.record_rejected("invalid_signature")
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"invalid signature"}')
                    return
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception:
                state.record_rejected("invalid_json")
                self.send_response(400)
                self.end_headers()
                return
            ev_id = payload.get("event_id") if isinstance(payload, dict) else None
            if state.secret and ev_id:
                with state._lock:
                    if ev_id in state._seen_event_ids:
                        state.record_rejected("replay")
                        self.send_response(409)
                        self.end_headers()
                        self.wfile.write(b'{"error":"replay"}')
                        return
                    state._seen_event_ids.add(str(ev_id))
            state.record({
                "transport": "webhook",
                "timestamp": ts,
                "signature_verified": bool(state.secret),
                "payload": payload,
            })
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    return _Handler


def _make_udp_handler(state: SiemReceiverState) -> type[socketserver.BaseRequestHandler]:
    class _UdpHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            data = self.request[0]
            try:
                parsed = parse_rfc5424_message(data)
                parsed["protocol"] = "udp"
                state.record(parsed)
            except Exception as exc:
                state.record_rejected(f"udp_parse_error:{exc}")

    return _UdpHandler


def _make_tcp_handler(state: SiemReceiverState) -> type[socketserver.BaseRequestHandler]:
    class _TcpHandler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(0.2)
            buf = bytearray()
            while not getattr(self.server, "_stop_requested", False):
                try:
                    chunk = self.request.recv(4096)
                except TimeoutError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                while True:
                    sp = buf.find(b" ")
                    if sp <= 0:
                        break
                    try:
                        msg_len = int(buf[:sp].decode("ascii"))
                    except ValueError:
                        state.record_rejected("tcp_bad_framing")
                        return
                    total = sp + 1 + msg_len
                    if len(buf) < total:
                        break
                    frame = bytes(buf[sp + 1 : total])
                    del buf[:total]
                    try:
                        parsed = parse_rfc5424_message(frame)
                        parsed["protocol"] = "tcp"
                        state.record(parsed)
                    except Exception as exc:
                        state.record_rejected(f"tcp_parse_error:{exc}")

    return _TcpHandler


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ReusableUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class LocalSiemReceiver:
    """In-process or CLI multi-transport SIEM receiver."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        http_port: int = 0,
        udp_port: int = 0,
        tcp_port: int = 0,
        secret: str = "",
        quiet: bool = False,
    ) -> None:
        self.state = SiemReceiverState(
            secret=secret,
            on_event=(lambda _item: None) if quiet else None,
        )
        self.http_server = _ReusableHTTPServer((host, http_port), _make_http_handler(self.state))
        self.udp_server = _ReusableUDPServer((host, udp_port), _make_udp_handler(self.state))
        self.tcp_server = _ReusableTCPServer((host, tcp_port), _make_tcp_handler(self.state))
        self._threads: list[threading.Thread] = []
        self._started = False

    @property
    def http_port(self) -> int:
        return int(self.http_server.server_address[1])

    @property
    def udp_port(self) -> int:
        return int(self.udp_server.server_address[1])

    @property
    def tcp_port(self) -> int:
        return int(self.tcp_server.server_address[1])

    def start(self) -> None:
        self._started = True
        for srv, name in (
            (self.http_server, "siem-recv-http"),
            (self.udp_server, "siem-recv-udp"),
            (self.tcp_server, "siem-recv-tcp"),
        ):
            t = threading.Thread(
                target=lambda s=srv: s.serve_forever(poll_interval=0.05),
                name=name,
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self.tcp_server._stop_requested = True  # type: ignore[attr-defined]
        for srv in (self.http_server, self.udp_server, self.tcp_server):
            try:
                if self._started:
                    srv.shutdown()
                srv.server_close()
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local SIEM receiver for testing Agent Governance.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--http-port", type=int, default=9900)
    parser.add_argument("--syslog-udp-port", type=int, default=9514)
    parser.add_argument("--syslog-tcp-port", type=int, default=9515)
    parser.add_argument("--secret", default=os.environ.get("INCIDENT_WEBHOOK_SECRET", ""))
    args = parser.parse_args(argv)

    recv = LocalSiemReceiver(
        host=args.host,
        http_port=args.http_port,
        udp_port=args.syslog_udp_port,
        tcp_port=args.syslog_tcp_port,
        secret=args.secret,
    )
    recv.start()
    print(
        json.dumps({
            "listening": True,
            "http_url": f"http://{args.host}:{recv.http_port}/webhook",
            "syslog_udp": f"{args.host}:{recv.udp_port}",
            "syslog_tcp": f"{args.host}:{recv.tcp_port}",
        }),
        flush=True,
    )
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        recv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
