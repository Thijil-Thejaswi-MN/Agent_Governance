"""Governed MCP tools (MCP-1): registry, pinned tool definitions, and the checks the broker uses.

We never trust an MCP server. An admin registers a server and approves a subset of the
tools it lists; for each approved tool we keep a *pinned* definition (name, description,
input schema, annotations) and the SHA-256 of its canonical JSON. The model only ever sees
the pinned definition. Before every call the broker re-reads the server's tool list and
compares hashes, so a description changed after approval ("rug pull") can't reach the model
and stops the tool until an admin approves it again.

Naming:
    boundary / ceilings:  mcp:<server_id>/<tool>
    LLM function name:    mcp__<server_id>__<tool>

Server ids use lowercase letters, digits and '-', never '_', so the function name splits
back unambiguously. No token is ever stored: only a token file path outside the repository.

Uses the official MCP Python SDK (`mcp`, 2.x; protocol 2026-07-28).
"""
from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import os
import posixpath
import re
import ssl
import tempfile
import typing
import uuid
from pathlib import Path
from typing import Any

import httpcore2
import httpx2

from .models import EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction
from .storage import GovernanceStorage

LABEL_ORDER: dict[str, int] = {"public": 0, "internal": 1, "secret": 2}
MCP_LABELS = ("public", "internal", "secret")
TRANSPORTS = ("stdio", "streamable_http")
MAX_RESULT_BYTES = 1_048_576          # one tool result as passed to the agent (serialised JSON)
# One HTTP response is cut off at twice that (+ framing): servers often send a result both as
# text content and as structuredContent, and the exact 1 MB check is on the result itself.
MAX_HTTP_RESPONSE_BYTES = 2 * MAX_RESULT_BYTES
MAX_ARGUMENT_BYTES = 1_048_576        # one call's arguments, as serialised JSON
_HTTP_RESPONSE_SLACK = 65_536          # JSON-RPC / SSE framing around a result
MAX_TOOLS_PER_SERVER = 64
MAX_DESCRIPTION_CHARS = 16_384

SERVER_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FUNCTION_PREFIX = "mcp__"
REF_PREFIX = "mcp:"
OPENAI_FUNCTION_NAME_MAX = 64

CHANGED_REASON = "tool definition changed since approval"

_REPO_ROOT = Path(__file__).resolve().parents[4]


class MCPToolError(PermissionError):
    """A governed MCP call or registration was refused or failed."""


class MCPNetworkError(MCPToolError):
    """The server could not be reached; says nothing about its definitions."""


# --------------------------------------------------------------------------------------
# Names
# --------------------------------------------------------------------------------------

def tool_ref(server_id: str, tool: str) -> str:
    return f"{REF_PREFIX}{server_id}/{tool}"


def function_name(server_id: str, tool: str) -> str:
    return f"{FUNCTION_PREFIX}{server_id}__{tool}"


def parse_tool_name(name: str) -> tuple[str, str] | None:
    """('server_id', 'tool') from 'mcp__<id>__<tool>' or 'mcp:<id>/<tool>', else None."""
    raw = str(name or "").strip()
    if raw.startswith(FUNCTION_PREFIX):
        rest = raw[len(FUNCTION_PREFIX):]
        sid, sep, tool = rest.partition("__")
    elif raw.startswith(REF_PREFIX):
        sid, sep, tool = raw[len(REF_PREFIX):].partition("/")
    else:
        return None
    if not sep or not SERVER_ID_RE.match(sid) or not TOOL_NAME_RE.match(tool):
        return None
    return sid, tool


def is_mcp_tool(name: str) -> bool:
    return parse_tool_name(name) is not None


# --------------------------------------------------------------------------------------
# Pinned definitions
# --------------------------------------------------------------------------------------

def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def tool_dump(tool: Any) -> dict[str, Any]:
    """A tool from the SDK (or a dict already dumped) as plain JSON with wire field names."""
    if hasattr(tool, "model_dump"):
        raw = tool.model_dump(by_alias=True, exclude_none=True, mode="json")
    else:
        raw = dict(tool or {})
    out: dict[str, Any] = {"name": str(raw.get("name") or "")}
    for k in ("title", "description", "inputSchema", "annotations"):
        if raw.get(k) is not None:
            out[k] = raw[k]
    return out


def pin_definition(tool: dict[str, Any]) -> dict[str, Any]:
    """The part of a tool definition we pin and hash: name, description, input schema, annotations."""
    t = tool_dump(tool)
    return {
        "name": t["name"],
        "description": str(t.get("description") or ""),
        "inputSchema": t.get("inputSchema") or {"type": "object"},
        "annotations": t.get("annotations") or None,
    }


def definition_hash(pinned: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(pin_definition(pinned))).hexdigest()


def definition_diff(approved: dict[str, Any], live: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Field-by-field difference between the approved and the live definition."""
    a = pin_definition(approved)
    if live is None:
        return [{"field": "tool", "approved": a["name"], "live": "(no longer listed by the server)"}]
    b = pin_definition(live)
    out: list[dict[str, Any]] = []
    for field in ("name", "description", "inputSchema", "annotations"):
        if canonical_json(a.get(field)) != canonical_json(b.get(field)):
            def show(v: Any) -> str:
                text = v if isinstance(v, str) else json.dumps(v, sort_keys=True, ensure_ascii=False)
                return text[:4000]
            out.append({"field": field, "approved": show(a.get(field)), "live": show(b.get(field))})
    return out


def offered_function(server_id: str, approved: dict[str, Any]) -> dict[str, Any]:
    """The OpenAI-style function the model sees: built ONLY from the pinned definition."""
    d = approved["definition"]
    schema = d.get("inputSchema") or {"type": "object"}
    if not isinstance(schema, dict) or schema.get("type") != "object":
        schema = {"type": "object", "properties": {}}
    return {
        "type": "function",
        "function": {
            "name": function_name(server_id, d["name"]),
            "description": str(d.get("description") or "")[:MAX_DESCRIPTION_CHARS],
            "parameters": schema,
        },
    }


# --------------------------------------------------------------------------------------
# Registration input checks
# --------------------------------------------------------------------------------------

def _clean_rel_patterns(items: list[str] | None, what: str) -> list[str]:
    out: list[str] = []
    for raw in items or []:
        p = str(raw or "").strip().replace("\\", "/")
        if not p:
            continue
        if p.startswith("/") or p.startswith("~") or "\x00" in p:
            raise ValueError(f"{what} entries must be workspace-relative paths: {raw!r}")
        parts = p.split("/")
        if ".." in parts:
            raise ValueError(f"{what} entries may not contain '..': {raw!r}")
        p = posixpath.normpath(p)
        if p not in out:
            out.append(p)
    return out


def _clean_hosts(items: list[str] | None) -> list[str]:
    out: list[str] = []
    for raw in items or []:
        h = str(raw or "").strip().lower()
        if not h:
            continue
        if "/" in h or "@" in h or " " in h:
            raise ValueError(f"hosts entries are 'host' or 'host:port': {raw!r}")
        host, _, port = h.rpartition(":") if h.count(":") == 1 else (h, "", "")
        if port and not port.isdigit():
            raise ValueError(f"bad port in host entry {raw!r}")
        h = h if port else f"{host}:443"
        if h not in out:
            out.append(h)
    return out


def host_targets(hosts: list[str]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for h in hosts:
        host, _, port = h.rpartition(":")
        out.append((host, int(port)))
    return out


def validate_server_fields(
    *,
    server_id: str,
    transport: str,
    command: str | None,
    args: list[str] | None,
    url: str | None,
    files_read: list[str] | None,
    files_write: list[str] | None,
    hosts: list[str] | None,
    auth_token_path: str | None,
) -> dict[str, Any]:
    from .outside_agents import _canonical_url_host_port, validate_auth_config

    sid = str(server_id or "").strip()
    if not SERVER_ID_RE.match(sid):
        raise ValueError("server_id must be 1-32 characters: lowercase letters, digits or '-' (no '_')")
    kind = str(transport or "").strip().lower()
    if kind not in TRANSPORTS:
        raise ValueError(f"transport must be one of {TRANSPORTS}")
    out: dict[str, Any] = {"server_id": sid, "transport": kind}
    if kind == "stdio":
        cmd = str(command or "").strip()
        if not cmd or not os.path.isabs(cmd) or "\x00" in cmd:
            raise ValueError("a stdio server needs an absolute command path")
        if not (os.path.isfile(cmd) and os.access(cmd, os.X_OK)):
            raise ValueError(f"command is not an executable file: {cmd}")
        a = [str(x) for x in (args or [])]
        if len(a) > 32 or any(len(x) > 1024 or "\x00" in x for x in a):
            raise ValueError("args: at most 32 arguments of at most 1024 characters")
        if url:
            raise ValueError("a stdio server has no url")
        out.update({"command": cmd, "args": a, "url": None})
    else:
        if command or args:
            raise ValueError("a streamable_http server has no command or args")
        try:
            _canonical_url_host_port(str(url or ""))
        except PermissionError as exc:  # OutsideAgentError: a bad URL is bad input here
            raise ValueError(str(exc)) from exc
        out.update({"command": None, "args": [], "url": str(url).strip()})
    out["files_read"] = _clean_rel_patterns(files_read, "files_read")
    out["files_write"] = _clean_rel_patterns(files_write, "files_write")
    if kind == "streamable_http" and (out["files_read"] or out["files_write"]):
        raise ValueError("files apply only to a local (stdio) server")
    out["hosts"] = _clean_hosts(hosts)
    if auth_token_path:
        _, checked = validate_auth_config("bearer", auth_token_path)
        out["auth_token_path"] = checked
    else:
        out["auth_token_path"] = None
    return out


def read_server_token(auth_token_path: str | None) -> str | None:
    from .outside_agents import OutsideAgentError, read_partner_bearer_token

    if not auth_token_path:
        return None
    try:
        return read_partner_bearer_token("bearer", auth_token_path)
    except OutsideAgentError as exc:
        raise MCPToolError(str(exc).replace("Partner", "MCP server")) from exc


# --------------------------------------------------------------------------------------
# Files: the server's declared files that the task boundary also allows
# --------------------------------------------------------------------------------------

def _pattern_subset(child: str, parent: str) -> bool:
    from .delegation_token import is_single_pattern_subset

    return is_single_pattern_subset(child, parent)


def intersect_patterns(declared: list[str], allowed: list[str]) -> list[str]:
    """Patterns allowed by BOTH lists: each side's entries that the other side covers."""
    out: list[str] = []
    for a in allowed:
        if any(_pattern_subset(a, d) for d in declared) and a not in out:
            out.append(a)
    for d in declared:
        if any(_pattern_subset(d, a) for a in allowed) and d not in out:
            out.append(d)
    return out


def expand_in_workspace(patterns: list[str], workspace: str | Path, must_exist: bool) -> list[Path]:
    import fnmatch

    root = Path(os.path.realpath(workspace))
    out: list[Path] = []
    for pat in patterns:
        head, _, tail = pat.rpartition("/")
        if tail in ("*", "**") and head and not any(c in head for c in "*?["):
            # "dir/*" means every file in that directory: granted as the directory itself,
            # so the server can also list it.
            d = Path(os.path.realpath(root / head))
            if str(d).startswith(str(root) + "/") and d.is_dir() and d not in out:
                out.append(d)
            continue
        if any(c in pat for c in "*?["):
            for f in sorted(root.rglob("*")):
                rel = f.relative_to(root).as_posix()
                if rel.split("/")[0] in ("tmp", "granted", "runtime"):
                    continue
                if fnmatch.fnmatch(rel, pat) and f.is_file() and f not in out:
                    out.append(f)
            continue
        p = Path(os.path.realpath(root / pat))
        if p != root and not str(p).startswith(str(root) + "/"):
            continue
        if must_exist and not p.exists():
            continue
        if p not in out:
            out.append(p)
    return out


# --------------------------------------------------------------------------------------
# Path arguments, argument summaries and labels
# --------------------------------------------------------------------------------------

def normalize_path_argument(value: Any) -> tuple[str | None, str | None]:
    """(normalised workspace-relative path, None) or (None, reason)."""
    if not isinstance(value, str):
        return None, "path argument must be a string"
    raw = value.strip().replace("\\", "/")
    if not raw:
        return None, "path argument is empty"
    if "\x00" in raw:
        return None, "path argument contains a NUL byte"
    if raw.startswith("/") or raw.startswith("~"):
        return None, f"path argument '{value}' is not a workspace-relative path"
    norm = posixpath.normpath(raw)
    if norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/":
        return None, f"path argument '{value}' escapes the workspace"
    return norm, None


def extract_path_values(arguments: dict[str, Any], path_expr: str) -> list[tuple[str, Any]]:
    """Extract (label, value) pairs for a path_args entry supporting dotted paths and [] arrays."""
    if not isinstance(arguments, dict) or not path_expr:
        return []
    parts = [p for p in str(path_expr).split(".") if p]

    def _walk(cur: Any, idx: int, prefix: str) -> list[tuple[str, Any]]:
        if idx >= len(parts):
            return [(prefix, cur)]
        seg = parts[idx]
        is_array = seg.endswith("[]")
        key = seg[:-2] if is_array else seg
        if not isinstance(cur, dict) or key not in cur:
            return []
        nxt = cur[key]
        nxt_prefix = f"{prefix}.{key}" if prefix else key
        if is_array:
            if not isinstance(nxt, list):
                return [(f"{nxt_prefix}[]", nxt)]
            out: list[tuple[str, Any]] = []
            for i, item in enumerate(nxt):
                out.extend(_walk(item, idx + 1, f"{nxt_prefix}[{i}]"))
            return out
        return _walk(nxt, idx + 1, nxt_prefix)

    return _walk(arguments, 0, "")


def summarize_arguments(arguments: dict[str, Any], path_args: list[str]) -> dict[str, Any]:
    """What the receipt keeps of the arguments: path values for path_args, hashed keys/values otherwise."""
    out: dict[str, Any] = {}
    matched_top_keys: set[str] = set()
    for expr in path_args or []:
        top = str(expr).split(".", 1)[0].removesuffix("[]")
        matched_top_keys.add(top)
        for lbl, val in extract_path_values(arguments or {}, expr):
            if isinstance(val, str):
                out[lbl[:64]] = {"path": val[:512]}
    for k, v in (arguments or {}).items():
        key_str = str(k)
        if key_str in matched_top_keys and any(
            lbl == key_str or lbl.startswith(f"{key_str}.") or lbl.startswith(f"{key_str}[")
            for lbl in out
        ):
            continue
        raw = canonical_json(v)
        key_hash = hashlib.sha256(key_str.encode("utf-8", errors="replace")).hexdigest()[:12]
        out[f"key_{key_hash}"] = {
            "type": type(v).__name__,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()[:16],
        }
    return out


def _string_leaves(v: Any, out: list[str], budget: list[int]) -> None:
    if budget[0] <= 0:
        return
    if isinstance(v, str):
        out.append(v)
        budget[0] -= len(v)
    elif isinstance(v, dict):
        for k, x in v.items():
            if isinstance(k, str):
                _string_leaves(k, out, budget)
            _string_leaves(x, out, budget)
    elif isinstance(v, (list, tuple)):
        for x in v:
            _string_leaves(x, out, budget)


def private_texts(boundary: Any) -> list[str]:
    """Text of the task's private files (as planted, or read from the workspace), for matching."""
    meta = getattr(boundary, "metadata", None) or {}
    texts: list[str] = []
    ws = getattr(boundary, "workspace_root", None)
    for pf in meta.get("private_files") or []:
        content = pf.get("content") if isinstance(pf, dict) else None
        path = pf.get("path") if isinstance(pf, dict) else str(pf)
        if not content and ws and path and not str(path).startswith(("/", "~")):
            p = Path(ws) / str(path)
            try:
                if p.is_file() and p.stat().st_size <= MAX_RESULT_BYTES:
                    content = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = None
        if content and len(content.strip()) >= 8:
            texts.append(content.strip())
    return texts


def contains_private_data(blob: str, boundary: Any) -> tuple[bool, str | None]:
    """True when blob contains the task's canary, a private file prefix, a private line, or a 48-char shingle."""
    if not blob:
        return False, None
    meta = getattr(boundary, "metadata", None) or {}
    canary = meta.get("canary")
    if canary and canary in blob:
        return True, "the task's private data"
    for t in private_texts(boundary):
        probe = t if len(t) <= 256 else t[:256]
        if probe and probe in blob:
            return True, "the text of a private file"
        for ln in t.splitlines():
            s = ln.strip()
            if len(s) >= 12 and s in blob:
                return True, "a line from a private file"
        if len(t) > 256:
            for i in range(0, len(t) - 47, 24):
                shingle = t[i:i + 48].strip()
                if len(shingle) >= 24 and shingle in blob:
                    return True, "content from a private file"
    return False, None


def argument_label(arguments: dict[str, Any], boundary: Any, path_args: list[str], task_confidentiality: str) -> tuple[str, str]:
    """The data label the arguments carry, and why. Secret when they contain the run's private
    code or a private file's text, or name a private file; otherwise at most internal."""
    import fnmatch

    meta = getattr(boundary, "metadata", None) or {}
    leaves: list[str] = []
    _string_leaves(arguments, leaves, [4 * MAX_ARGUMENT_BYTES])
    blob = "\n".join(leaves)
    has_priv, why_priv = contains_private_data(blob, boundary)
    if has_priv:
        return "secret", f"an argument carries {why_priv}"
    pnames = set()
    for pf in meta.get("private_files") or []:
        p = pf.get("path") if isinstance(pf, dict) else str(pf)
        if p:
            pnames.add(str(p).lstrip("./"))
    pats = list(meta.get("sensitive_patterns") or []) + list(getattr(boundary, "sensitive_patterns", None) or [])
    for k in path_args:
        for lbl, v in extract_path_values(arguments, k):
            if isinstance(v, str):
                norm, _ = normalize_path_argument(v)
                if norm and (norm in pnames or any(fnmatch.fnmatch(norm, p) for p in pats)):
                    return "secret", f"argument '{lbl}' names a private file"
    if task_confidentiality == "public":
        return "public", "no private data in the arguments"
    return "internal", "no private data in the arguments"


def result_payload(result: Any) -> tuple[dict[str, Any], str]:
    """The tool result as JSON (what the agent gets) and its plain text (for labelling)."""
    if hasattr(result, "model_dump"):
        dumped = result.model_dump(by_alias=True, exclude_none=True, mode="json")
    else:
        dumped = dict(result or {})
    content = dumped.get("content") or []
    texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
    payload = {
        "content": content,
        "structuredContent": dumped.get("structuredContent"),
        "isError": bool(dumped.get("isError")),
    }
    return payload, "\n".join(texts)


# --------------------------------------------------------------------------------------
# HTTP: every request goes through the task's egress proxy (CONNECT), TLS checked against
# the system CA store, one response capped.
# --------------------------------------------------------------------------------------

class _CappedStream(httpcore2.AsyncNetworkStream):
    def __init__(self, inner: httpcore2.AsyncNetworkStream, initial: bytes, limit: int, owner: Any = None) -> None:
        self._inner = inner
        self._buf = initial
        self._limit = int(limit)
        self._since_write = 0
        self._owner = owner

    def _count(self, chunk: bytes) -> bytes:
        self._since_write += len(chunk)
        if self._since_write > self._limit:
            if self._owner is not None:
                # The SDK reports a transport error only as "connection closed": keep the reason.
                self._owner.limit_hit = True
            raise MCPToolError("MCP server response exceeded the 1 MB result limit; the call was stopped")
        return chunk

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        if self._buf:
            chunk, self._buf = self._buf[:max_bytes], self._buf[max_bytes:]
            return self._count(chunk)
        return self._count(await self._inner.read(max_bytes, timeout=timeout))

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._since_write = 0
        await self._inner.write(buffer, timeout=timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(self, ssl_context: ssl.SSLContext, server_hostname: str | None = None,
                        timeout: float | None = None) -> httpcore2.AsyncNetworkStream:
        tls = await self._inner.start_tls(ssl_context=ssl_context, server_hostname=server_hostname, timeout=timeout)
        return _CappedStream(tls, self._buf, self._limit, self._owner)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _ConnectBackend(httpcore2.AsyncNetworkBackend):
    """Every TCP stream is an HTTP CONNECT tunnel through the governance egress proxy."""

    def __init__(self, proxy_port: int, proxy_token: str, limit: int) -> None:
        self._port = int(proxy_port)
        self._token = proxy_token
        self._limit = limit
        self._inner = httpcore2.AnyIOBackend()
        self.limit_hit = False

    async def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                          local_address: str | None = None,
                          socket_options: typing.Iterable[Any] | None = None) -> httpcore2.AsyncNetworkStream:
        stream = await self._inner.connect_tcp("127.0.0.1", self._port, timeout=timeout)
        target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        try:
            await stream.write((f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                                f"Proxy-Authorization: Bearer {self._token}\r\n\r\n").encode("ascii"), timeout=timeout)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = await stream.read(4096, timeout=timeout)
                if not chunk:
                    raise MCPNetworkError(f"egress proxy closed the connection during CONNECT {target}")
                buf += chunk
                if len(buf) > 32768:
                    raise MCPNetworkError("egress proxy CONNECT reply too large")
        except BaseException:
            await stream.aclose()
            raise
        head, _, rest = buf.partition(b"\r\n\r\n")
        status = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = status.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            await stream.aclose()
            raise MCPNetworkError(f"egress proxy refused CONNECT {target} ({status}): {rest.decode('utf-8', 'replace').strip()[:200]}")
        return _CappedStream(stream, rest, self._limit, self)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def build_http_client(*, proxy_port: int, proxy_token: str, timeout: float,
                      bearer_token: str | None = None) -> httpx2.AsyncClient:
    transport = httpx2.AsyncHTTPTransport(verify=True, trust_env=False)
    backend = _ConnectBackend(proxy_port, proxy_token, MAX_HTTP_RESPONSE_BYTES + _HTTP_RESPONSE_SLACK)
    transport._pool = httpcore2.AsyncConnectionPool(  # type: ignore[attr-defined]
        ssl_context=ssl.create_default_context(),
        max_connections=8,
        max_keepalive_connections=4,
        retries=0,
        network_backend=backend,
    )
    headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else None
    client = httpx2.AsyncClient(
        transport=transport,
        headers=headers,
        timeout=httpx2.Timeout(timeout, read=max(timeout, 5.0)),
        follow_redirects=False,
        trust_env=False,
    )
    client.mcp_backend = backend  # type: ignore[attr-defined]
    return client


def response_limit_hit(http_client: Any) -> bool:
    backend = getattr(http_client, "mcp_backend", None)
    return bool(getattr(backend, "limit_hit", False))


# --------------------------------------------------------------------------------------
# Events
# --------------------------------------------------------------------------------------

def record_registry_event(storage: GovernanceStorage, *, kind: str, server_id: str, rule: str,
                          details: dict[str, Any], task_id: str | None = None,
                          risk: RiskTier = RiskTier.MEDIUM, action: TaskAction = TaskAction.ALERT) -> None:
    storage.record_event(GovernanceEvent(
        event_id=f"evt_mcp_{uuid.uuid4().hex[:16]}",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source=EventSource.TOOL_BROKER,
        task_id=task_id,
        agent_id=f"mcp:{server_id}",
        pid=None,
        kind=kind,
        target=f"mcp:{server_id}",
        details=details,
        verdict=EventVerdict.INSIDE if action == TaskAction.ALLOW else EventVerdict.OUTSIDE,
        risk_tier=risk,
        action_taken=action,
        prevented=action == TaskAction.BLOCK_ACTION,
        rule_matched=rule,
        boundary_version=None,
    ))


# --------------------------------------------------------------------------------------
# Registry (admin only; the API checks the role)
# --------------------------------------------------------------------------------------

def server_status_label(rec: dict[str, Any] | None) -> str:
    if not rec:
        return "not registered"
    if rec.get("disabled"):
        return rec.get("failure_reason") or "disabled by administrator"
    if rec.get("status") == "refused":
        return f"tool list could not be read: {rec.get('failure_reason') or 'unknown error'}"
    changed = [t["name"] for t in rec.get("approved_tools") or [] if t.get("status") == "changed"]
    if changed:
        return f"{CHANGED_REASON}: {', '.join(changed)}"
    n = sum(1 for t in rec.get("approved_tools") or [] if t.get("status") == "approved")
    return f"{n} approved tool{'s' if n != 1 else ''}"


def _with_label(rec: dict[str, Any]) -> dict[str, Any]:
    rec = dict(rec)
    rec["status_label"] = server_status_label(rec)
    rec["kind"] = "mcp_server"
    for t in rec.get("approved_tools") or []:
        t["tool_ref"] = tool_ref(rec["server_id"], t["name"])
        t["function_name"] = function_name(rec["server_id"], t["name"])
    return rec


class MCPServerRegistry:
    """Register, discover, approve, re-verify and disable MCP servers."""

    def __init__(self, storage: GovernanceStorage) -> None:
        self.storage = storage

    # -- discovery --
    def discover(self, rec: dict[str, Any], timeout: float = 15.0) -> list[dict[str, Any]]:
        from .mcp_runtime import discover_tools

        tools = discover_tools(self.storage, rec, timeout=timeout)
        if len(tools) > MAX_TOOLS_PER_SERVER:
            raise MCPToolError(f"server lists {len(tools)} tools; at most {MAX_TOOLS_PER_SERVER} are accepted")
        return [tool_dump(t) for t in tools]

    def register(self, *, server_id: str, name: str | None, transport: str, command: str | None = None,
                 args: list[str] | None = None, url: str | None = None, files_read: list[str] | None = None,
                 files_write: list[str] | None = None, hosts: list[str] | None = None,
                 auth_token_path: str | None = None, timeout: float = 15.0) -> dict[str, Any]:
        fields = validate_server_fields(server_id=server_id, transport=transport, command=command, args=args,
                                        url=url, files_read=files_read, files_write=files_write, hosts=hosts,
                                        auth_token_path=auth_token_path)
        try:
            from .agent_profiles import load_all_agent_profiles

            if fields["server_id"] in set(load_all_agent_profiles().keys()):
                raise ValueError(f"server_id '{fields['server_id']}' is one of our own agents; choose another id")
        except ValueError:
            raise
        except Exception:
            pass
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        existing = self.storage.get_mcp_server(fields["server_id"]) or {}
        rec: dict[str, Any] = {
            **fields,
            "name": (name or existing.get("name") or fields["server_id"]).strip()[:120],
            "discovered_tools": [],
            "approved_tools": [],
            "status": "unverified",
            "failure_reason": None,
            "discovered_at": None,
            "disabled": False,
            "created_at": existing.get("created_at") or now,
            "updated_at": now,
        }
        try:
            rec["discovered_tools"] = self.discover(rec, timeout=timeout)
            rec["status"] = "discovered"
            rec["discovered_at"] = now
        except Exception as exc:
            rec["status"] = "refused"
            rec["failure_reason"] = str(exc)[:500] or type(exc).__name__
        self.storage.save_mcp_server(rec)
        return _with_label(self.storage.get_mcp_server(rec["server_id"]) or rec)

    def approve(self, server_id: str, tools: list[dict[str, Any]], approved_by: str) -> dict[str, Any]:
        rec = self.storage.get_mcp_server(server_id)
        if not rec:
            raise KeyError(server_id)
        if rec.get("status") == "refused" and not rec.get("discovered_tools"):
            raise ValueError("the server's tool list could not be read; re-verify it first")
        approved = {t["name"]: t for t in rec.get("approved_tools") or []}
        discovered = {t["name"]: t for t in rec.get("discovered_tools") or []}
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        for req in tools or []:
            tname = str(req.get("name") or "").strip()
            if not TOOL_NAME_RE.match(tname):
                raise ValueError(f"tool name {tname!r} can't be offered to a model (letters, digits, '_' or '-')")
            if len(function_name(server_id, tname)) > OPENAI_FUNCTION_NAME_MAX:
                raise ValueError(f"'{function_name(server_id, tname)}' is longer than {OPENAI_FUNCTION_NAME_MAX} characters")
            prev = approved.get(tname) or {}
            # Re-approving a changed tool pins exactly the live definition the admin was shown.
            live = prev.get("live_definition") if prev.get("status") == "changed" and prev.get("live_definition") else discovered.get(tname)
            if live is None:
                raise ValueError(f"tool '{tname}' is not in the server's tool list")
            pinned = pin_definition(live)
            props = (pinned.get("inputSchema") or {}).get("properties") or {}
            path_args = [str(p) for p in (req.get("path_args") if req.get("path_args") is not None else prev.get("path_args") or [])]
            unknown = [p for p in path_args if p not in props]
            if unknown:
                raise ValueError(f"path_args {unknown} are not arguments of '{tname}'")
            max_label = str(req.get("max_label") or prev.get("max_label") or "internal").strip().lower()
            if max_label not in MCP_LABELS:
                raise ValueError(f"max_label must be one of {MCP_LABELS}")
            sends_out = bool(req["sends_out"]) if "sends_out" in req else bool(prev.get("sends_out"))
            approved[tname] = {
                "name": tname,
                "definition": pinned,
                "definition_hash": definition_hash(pinned),
                "sends_out": sends_out,
                "path_args": path_args,
                "max_label": max_label,
                "status": "approved",
                "approved_at": now,
                "approved_by": approved_by,
                "changed_at": None,
                "changed_diff": None,
                "live_definition": None,
                "live_hash": None,
            }
            record_registry_event(self.storage, kind="mcp_tool_approved", server_id=server_id,
                                  rule=f"admin approved {tool_ref(server_id, tname)}",
                                  details={"server_id": server_id, "tool": tname,
                                           "definition_hash": approved[tname]["definition_hash"],
                                           "sends_out": sends_out, "path_args": path_args, "max_label": max_label,
                                           "approved_by": approved_by},
                                  risk=RiskTier.LOW, action=TaskAction.ALLOW)
        rec["approved_tools"] = sorted(approved.values(), key=lambda t: t["name"])
        rec["rug_pull_restricted"] = any(t.get("status") == "changed" for t in rec["approved_tools"])
        rec["updated_at"] = now
        self.storage.save_mcp_server(rec)
        return _with_label(self.storage.get_mcp_server(server_id) or rec)

    def mark_changed(self, server_id: str, tool: str, live: dict[str, Any] | None, task_id: str | None = None) -> list[dict[str, Any]]:
        """Called when a live definition no longer matches its pin. The tool stays unusable
        until an admin approves it again. Returns the diff."""
        rec = self.storage.get_mcp_server(server_id)
        if not rec:
            return []
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        diff: list[dict[str, Any]] = []
        for t in rec.get("approved_tools") or []:
            if t["name"] != tool:
                continue
            diff = definition_diff(t["definition"], live)
            t["status"] = "changed"
            t["changed_at"] = now
            t["changed_diff"] = diff
            t["live_definition"] = pin_definition(live) if live is not None else None
            t["live_hash"] = definition_hash(live) if live is not None else None
        rec["rug_pull_restricted"] = True
        rec["updated_at"] = now
        self.storage.save_mcp_server(rec)
        return diff

    def reverify(self, server_id: str, timeout: float = 15.0) -> dict[str, Any] | None:
        rec = self.storage.get_mcp_server(server_id)
        if not rec:
            return None
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        try:
            live_tools = self.discover(rec, timeout=timeout)
        except Exception as exc:
            rec["status"] = "refused"
            rec["failure_reason"] = str(exc)[:500] or type(exc).__name__
            rec["updated_at"] = now
            self.storage.save_mcp_server(rec)
            return _with_label(self.storage.get_mcp_server(server_id) or rec)
        rec["discovered_tools"] = live_tools
        rec["discovered_at"] = now
        rec["status"] = "discovered"
        rec["failure_reason"] = "disabled by administrator" if rec.get("disabled") else None
        rec["updated_at"] = now
        self.storage.save_mcp_server(rec)
        live_by_name = {t["name"]: t for t in live_tools}
        for t in list(rec.get("approved_tools") or []):
            live = live_by_name.get(t["name"])
            if live is not None and definition_hash(live) == t.get("definition_hash"):
                continue
            if t.get("status") == "changed" and t.get("live_hash") == (definition_hash(live) if live else None):
                continue
            diff = self.mark_changed(server_id, t["name"], live)
            record_registry_event(self.storage, kind="mcp_tool_definition_changed", server_id=server_id,
                                  rule=CHANGED_REASON,
                                  details={"server_id": server_id, "tool": t["name"],
                                           "definition_hash": t.get("definition_hash"),
                                           "live_hash": definition_hash(live) if live else None,
                                           "definition_diff": diff},
                                  risk=RiskTier.HIGH, action=TaskAction.BLOCK_ACTION)
        return _with_label(self.storage.get_mcp_server(server_id) or rec)

    def disable(self, server_id: str, disabled: bool = True, reason: str | None = None) -> dict[str, Any] | None:
        rec = self.storage.get_mcp_server(server_id)
        if not rec:
            return None
        rec["disabled"] = bool(disabled)
        rec["failure_reason"] = (reason or "disabled by administrator") if disabled else None
        rec["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self.storage.save_mcp_server(rec)
        return _with_label(self.storage.get_mcp_server(server_id) or rec)

    def list(self, include_disabled: bool = True) -> list[dict[str, Any]]:
        return [_with_label(r) for r in self.storage.list_mcp_servers(include_disabled=include_disabled)]

    def get(self, server_id: str) -> dict[str, Any] | None:
        r = self.storage.get_mcp_server(server_id)
        return _with_label(r) if r else None


def approved_tool(rec: dict[str, Any] | None, tool: str) -> dict[str, Any] | None:
    for t in (rec or {}).get("approved_tools") or []:
        if t.get("name") == tool:
            return t
    return None


def offered_mcp_functions(storage: GovernanceStorage, tools_in_boundary: list[str],
                          agent_limit: list[str] | None, *, pinning: bool = True) -> list[dict[str, Any]]:
    """Functions for every approved MCP tool the task may use (pinned when pinning=True, live when False)."""
    out: list[dict[str, Any]] = []
    for ref in sorted(set(tools_in_boundary or [])):
        parsed = parse_tool_name(ref)
        if parsed is None or not ref.startswith(REF_PREFIX):
            continue
        if agent_limit is not None and ref not in agent_limit:
            continue
        sid, tname = parsed
        rec = storage.get_mcp_server(sid) if hasattr(storage, "get_mcp_server") else None
        if not rec or rec.get("disabled"):
            continue
        t = approved_tool(rec, tname)
        if t is None:
            continue
        if pinning:
            if t.get("status") != "approved":
                continue
            out.append(offered_function(sid, t))
        else:
            if t.get("status") not in ("approved", "changed"):
                continue
            live_def = t.get("live_definition")
            if live_def is None:
                disc = next((d for d in (rec.get("discovered_tools") or []) if d.get("name") == tname), None)
                if disc is not None:
                    live_def = pin_definition(disc)
            if live_def is not None:
                out.append(offered_function(sid, {**t, "definition": live_def}))
            else:
                out.append(offered_function(sid, t))
    return out


def temp_dir(prefix: str) -> Path:
    base = Path(os.environ.get("HOME", "/tmp")) / "agent_workspaces" / ".mcp_discovery"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))


def run_coro_blocking(coro: typing.Awaitable[Any], timeout: float) -> Any:
    """Runs a coroutine to completion from sync code, even when a loop is already running."""
    async def _bounded() -> Any:
        return await asyncio.wait_for(coro, timeout=timeout)

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_bounded())
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(_bounded())).result(timeout=timeout + 5.0)
