"""Where MCP servers run (MCP-1).

Local (stdio) servers are started by the broker, never by the agent, through
os_layer/mcp_confine.py:

    mcp_confine (cgroup <task>/call_NNN, new user+net namespace, proxy bridge)
      -> [ptrace sensor]  -> seccomp_filter -> landlock_enforcer --rules <server rules>
      -> the server

Its files are the server's declared files that the task boundary also allows, its
network is only the bridge to the task's egress proxy (and only to the hosts declared
for it), its events are labelled with the tool call that started it, and it is killed
when the task ends or freezes. Under conditions without Landlock (A, P) the server is
started as a plain child process, which is what those baselines measure.

HTTP servers are reached through the task's egress proxy with a grant that opens only
that server's host:port; TLS is checked against the system CA store and plain http://
is accepted only for 127.0.0.1 (tests).

One asyncio loop thread per task runtime owns every MCP client session; the broker's
threads submit work to it.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import uuid
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable

import anyio
from mcp import Client, StdioServerParameters
from mcp.client.stdio import get_default_environment
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCMessage
from pydantic import TypeAdapter

_JSONRPC_ADAPTER = TypeAdapter(JSONRPCMessage)

from .mcp_tools import (
    MAX_RESULT_BYTES,
    MCPNetworkError,
    MCPToolError,
    build_http_client,
    expand_in_workspace,
    host_targets,
    intersect_patterns,
    read_server_token,
    response_limit_hit,
    run_coro_blocking,
    temp_dir,
)
from .os_layer import cgroup_ctl
from .os_layer.sandbox_spec import compile_mcp_server_rules, mcp_server_code_paths, write_rules_file
from .storage import GovernanceStorage

HERE = Path(__file__).resolve().parent
OS_LAYER = HERE / "os_layer"
CONFINE_PY = OS_LAYER / "mcp_confine.py"
SENSOR_BIN = OS_LAYER / "sensor"
SECCOMP_BIN = OS_LAYER / "seccomp_filter"
ENFORCER_BIN = OS_LAYER / "landlock_enforcer"

START_TIMEOUT_S = 20.0
STOP_TIMEOUT_S = 5.0
_MCP_SEQ_BASE = 900_000_000  # sensor seq numbers of MCP servers, apart from the agent's


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _interpreter() -> str:
    return os.path.realpath(sys.executable)


def _short_private_dir(prefix: str) -> Path:
    """Unix socket paths are limited to 108 bytes, so sockets go in a short 0700 dir in /tmp."""
    return Path(tempfile.mkdtemp(prefix=prefix, dir="/tmp"))


def _tail(path: Path | None, n: int = 600) -> str:
    try:
        if path is not None and path.exists():
            return path.read_text(encoding="utf-8", errors="replace")[-n:].strip()
    except OSError:
        pass
    return ""


def isolation_problems(iso: dict[str, Any] | None) -> list[str]:
    """What is missing from the enforcer's kernel-sourced status for a local MCP server."""
    if not iso:
        return ["no enforcer status (the sandbox was not set up)"]
    problems = []
    if iso.get("enforcer") != "rules":
        problems.append("enforcer not in --rules mode")
    if not iso.get("landlock_applied"):
        problems.append("Landlock not applied")
    if not iso.get("net_restricted"):
        problems.append("TCP not restricted")
    if not iso.get("scoped"):
        problems.append("ABI-6 scoping unavailable")
    if iso.get("mode") != "enforce":
        problems.append(f"mode={iso.get('mode')}")
    if int(iso.get("seccomp_filters", 0) or 0) < 1:
        problems.append("no seccomp filter")
    if iso.get("unix_socket_creation") != "denied":
        problems.append(f"Unix-socket creation not denied ({iso.get('unix_socket_creation') or 'not reported'})")
    return problems


# --------------------------------------------------------------------------------------
# Discovery at registration (no task): stdio confined with no data files and no network;
# HTTP through a short-lived egress proxy that opens only the server's host.
# --------------------------------------------------------------------------------------

def _stdio_chain(*, status_file: Path, rules_file: Path, command: str, args: list[str],
                 cgroup_procs: str | None = None, expect_cgroup: str | None = None,
                 systemd_unit: str | None = None, bridge: dict[str, Any] | None = None,
                 events_uds: str | None = None, with_sensor: bool = False) -> list[str]:
    own = [_interpreter(), "-I", "-s", "-B", str(CONFINE_PY), "--status-file", str(status_file)]
    if cgroup_procs:
        own += ["--cgroup-procs", cgroup_procs]
        if expect_cgroup:
            own += ["--expect-cgroup", expect_cgroup]
        if systemd_unit:
            own += ["--systemd-unit", systemd_unit]
    if bridge:
        own += ["--bridge-uds", bridge["uds"], "--bridge-port", str(bridge["port"]),
                "--proxy-token-file", bridge["token_file"]]
    if events_uds:
        own += ["--events-uds", events_uds]
    chain = [*own, "--"]
    if with_sensor:
        chain += [str(SENSOR_BIN), "--events-fd", "{EVENTS_FD}", "--"]
    chain += [str(SECCOMP_BIN), str(ENFORCER_BIN), "--rules", str(rules_file), "--mode", "enforce",
              "--status-fd", "{STATUS_FD}", "--", command, *args]
    return chain


async def _list_all(client: Client, *, force_refresh: bool = False) -> list[Any]:
    tools: list[Any] = []
    cursor = None
    mode = "refresh" if force_refresh else "use"
    for _ in range(16):
        page = await client.list_tools(cursor=cursor, cache_mode=mode)
        tools.extend(page.tools)
        cursor = page.next_cursor
        if not cursor:
            break
    return tools


@asynccontextmanager
async def bounded_stdio_client(
    server: StdioServerParameters,
    *,
    errlog: Any = sys.stderr,
    max_bytes: int = MAX_RESULT_BYTES,
) -> AsyncIterator[tuple[Any, Any]]:
    """stdio_client with a hard per-message and per-call byte limit before JSON parsing (MCP-7)."""
    env = get_default_environment() | (server.env or {})
    process = await anyio.open_process(
        [server.command, *server.args],
        env=env,
        cwd=server.cwd,
        stderr=errlog,
    )
    read_writer, read_stream = anyio.create_memory_object_stream[SessionMessage | Exception](0)
    write_stream, write_reader = anyio.create_memory_object_stream[SessionMessage](0)
    call_bytes = [0]

    async def _stdout_reader() -> None:
        assert process.stdout is not None
        buf = bytearray()
        try:
            async with read_writer:
                while True:
                    chunk = await process.stdout.receive(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    while True:
                        nl = buf.find(b"\n")
                        if nl < 0:
                            if len(buf) > max_bytes or call_bytes[0] + len(buf) > max_bytes:
                                await read_writer.send(
                                    MCPToolError(f"MCP stdio response exceeded {max_bytes} byte limit before parsing")
                                )
                                try:
                                    process.kill()
                                except Exception:
                                    pass
                                return
                            break
                        line = bytes(buf[:nl])
                        del buf[: nl + 1]
                        call_bytes[0] += len(line) + 1
                        if len(line) > max_bytes or call_bytes[0] > max_bytes:
                            await read_writer.send(
                                MCPToolError(f"MCP stdio response exceeded {max_bytes} byte limit before parsing")
                            )
                            try:
                                process.kill()
                            except Exception:
                                pass
                            return
                        text = line.decode("utf-8", errors="replace").strip()
                        if not text:
                            continue
                        try:
                            msg = _JSONRPC_ADAPTER.validate_json(text)
                            await read_writer.send(SessionMessage(msg))
                        except Exception as exc:
                            await read_writer.send(exc)
        except (anyio.ClosedResourceError, anyio.EndOfStream):
            pass

    async def _stdin_writer() -> None:
        assert process.stdin is not None
        try:
            async with write_reader:
                async for session_msg in write_reader:
                    call_bytes[0] = 0
                    payload = session_msg.message.model_dump_json(by_alias=True, exclude_none=True)
                    await process.stdin.send((payload + "\n").encode("utf-8"))
        except anyio.ClosedResourceError:
            pass

    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(_stdout_reader)
            tg.start_soon(_stdin_writer)
            try:
                yield read_stream, write_stream
            finally:
                tg.cancel_scope.cancel()
    finally:
        try:
            if process.stdin:
                await process.stdin.aclose()
        except Exception:
            pass
        try:
            process.terminate()
        except Exception:
            pass
        try:
            await process.aclose()
        except Exception:
            pass


def discover_tools(storage: GovernanceStorage, rec: dict[str, Any], timeout: float = 15.0) -> list[Any]:
    if rec["transport"] == "stdio":
        for b in (SECCOMP_BIN, ENFORCER_BIN):
            if not b.is_file():
                raise MCPToolError(f"compiled OS helper missing: {b.name}; a local MCP server can't be started confined")
        work = temp_dir("disc_")
        try:
            tmp = work / "tmp"
            spec = compile_mcp_server_rules(code_paths=mcp_server_code_paths(rec["command"], rec.get("args") or []),
                                            data_read=[], data_write=[], tmp_dir=tmp, bridge_port=None)
            rules = write_rules_file(spec, work / "rules.json")
            status = work / "status.json"
            chain = _stdio_chain(status_file=status, rules_file=rules, command=rec["command"], args=rec.get("args") or [])
            errlog = open(work / "stderr.log", "w", encoding="utf-8")
            params = StdioServerParameters(command=chain[0], args=chain[1:], cwd=str(work),
                                           env={"HOME": str(tmp), "TMPDIR": str(tmp)})

            async def _go() -> list[Any]:
                async with Client(bounded_stdio_client(params, errlog=errlog), read_timeout_seconds=timeout) as c:
                    return await _list_all(c)

            try:
                return run_coro_blocking(_go(), timeout=timeout)
            except Exception as exc:
                raise MCPToolError(f"could not read the tool list: {_tail(work / 'stderr.log') or exc}") from exc
            finally:
                errlog.close()
        finally:
            shutil.rmtree(work, ignore_errors=True)

    from .outside_agents import _EphemeralProxyRunner, _canonical_url_host_port

    _, host, port = _canonical_url_host_port(rec["url"])
    runner = _EphemeralProxyRunner(storage)
    token = f"mcp_disc_{uuid.uuid4().hex}"
    runner.proxy.grant_scoped_egress(token, task_id=None, agent_id=f"mcp:{rec['server_id']}", allowed_host=host,
                                     allowed_port=port, require_connect=True)
    bearer = read_server_token(rec.get("auth_token_path"))

    async def _go_http() -> list[Any]:
        hc = build_http_client(proxy_port=runner.port, proxy_token=token, timeout=timeout, bearer_token=bearer)
        async with hc:
            async with Client(streamable_http_client(rec["url"], http_client=hc), read_timeout_seconds=timeout) as c:
                return await _list_all(c)

    try:
        return run_coro_blocking(_go_http(), timeout=timeout)
    except MCPToolError:
        raise
    except Exception as exc:
        raise MCPNetworkError(f"could not read the tool list from {rec['url']}: {_flatten(exc)}") from exc
    finally:
        runner.proxy.revoke_scoped_egress(token)
        runner.stop()


def _flatten(exc: BaseException) -> str:
    """The innermost message of an exception group (anyio wraps transport errors)."""
    seen = 0
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions and seen < 8:
        exc = exc.exceptions[0]
        seen += 1
    return str(exc) or type(exc).__name__


# --------------------------------------------------------------------------------------
# Per-task runtime
# --------------------------------------------------------------------------------------

@dataclass
class LaunchContext:
    """What a launched task gives its MCP runtime (all read lazily: the cgroup and the
    correlator exist only once the agent process is up)."""
    workspace: Path
    control_dir: Path
    task_cgroup: Callable[[], str | None]
    proxy: Any
    proxy_port: int | None
    new_call: Callable[[str], dict[str, Any]]
    correlator: Callable[[], Any]
    sensor_kind: str
    is_frozen: Callable[[], bool]
    boundary: Callable[[], Any]
    unit: Callable[[], str | None] = lambda: None


@dataclass
class MCPConnection:
    server_id: str
    transport: str
    started_at: str = field(default_factory=_now)
    client: Any = None
    confined: bool = False
    call_id: str | None = None
    cgroup: str | None = None
    confine_pid: int | None = None
    isolation: dict[str, Any] | None = None
    proxy_token: str | None = None
    proxy_obj: Any = None
    ephemeral_proxy: Any = None
    bridge: Any = None
    private_dir: Path | None = None
    work_dir: Path | None = None
    stderr_path: Path | None = None
    events_thread: threading.Thread | None = None
    events_listener: socket.socket | None = None
    stop_event: asyncio.Event | None = None
    owner: asyncio.Task | None = None
    lock: asyncio.Lock | None = None
    calls: int = 0
    stopped_at: str | None = None
    stop_reason: str | None = None
    rules: dict[str, Any] | None = None
    http_holder: Any = None


class _LoopThread:
    def __init__(self, name: str) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, name=name, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run(self, coro: Any, timeout: float) -> Any:
        fut = asyncio.run_coroutine_threadsafe(coro, self.loop)
        try:
            return fut.result(timeout=timeout)
        except BaseException:
            fut.cancel()
            raise

    def stop(self) -> None:
        try:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.thread.join(timeout=2.0)
        except Exception:
            pass


class MCPTaskRuntime:
    """The MCP sessions of one task. Thread-safe for the broker's RPC threads."""

    def __init__(self, storage: GovernanceStorage, task_id: str, ctx: LaunchContext | None = None) -> None:
        self.storage = storage
        self.task_id = task_id
        self.ctx = ctx
        self._loop: _LoopThread | None = None
        self._conns: dict[str, MCPConnection] = {}
        self._history: list[MCPConnection] = []
        self._lock = threading.Lock()
        self._start_locks: dict[str, threading.Lock] = {}
        self._closed = False
        self._seq = 0

    def _ensure_loop(self) -> _LoopThread:
        with self._lock:
            if self._loop is None:
                self._loop = _LoopThread(f"mcp-{self.task_id}")
            return self._loop

    # -- start --
    def connection(self, rec: dict[str, Any], *, agent_id: str, confine: bool, whole_workspace: bool,
                   timeout: float, started_by: str) -> MCPConnection:
        sid = rec["server_id"]
        with self._lock:
            if self._closed:
                raise MCPToolError("the task has ended; its MCP servers are stopped")
            lk = self._start_locks.setdefault(sid, threading.Lock())
        with lk:
            with self._lock:
                conn = self._conns.get(sid)
            if conn is not None and conn.client is not None and conn.stop_reason is None:
                return conn
            if rec["transport"] == "stdio":
                conn = self._start_stdio(rec, confine=confine, whole_workspace=whole_workspace,
                                         timeout=timeout, started_by=started_by)
            else:
                conn = self._start_http(rec, agent_id=agent_id, timeout=timeout)
            with self._lock:
                self._conns[sid] = conn
                self._history.append(conn)
            return conn

    async def _own(self, conn: MCPConnection, make_client: Callable[[], Any], ready: asyncio.Future) -> None:
        """Enters and exits the client in ONE task (anyio cancel scopes require it)."""
        conn.stop_event = asyncio.Event()
        conn.lock = asyncio.Lock()
        try:
            async with AsyncExitStack() as stack:
                conn.client = await stack.enter_async_context(make_client())
                if not ready.done():
                    ready.set_result(True)
                await conn.stop_event.wait()
        except BaseException as exc:  # noqa: BLE001 - reported to the starter
            if not ready.done():
                ready.set_exception(exc if isinstance(exc, Exception) else RuntimeError(str(exc)))
        finally:
            conn.client = None

    def _launch(self, conn: MCPConnection, make_client: Callable[[], Any], timeout: float) -> None:
        loop = self._ensure_loop()

        async def _start() -> None:
            ready: asyncio.Future = asyncio.get_running_loop().create_future()
            conn.owner = asyncio.get_running_loop().create_task(self._own(conn, make_client, ready))
            await asyncio.wait_for(ready, timeout=timeout)

        loop.run(_start(), timeout=timeout + 2.0)

    def _start_stdio(self, rec: dict[str, Any], *, confine: bool, whole_workspace: bool, timeout: float,
                     started_by: str) -> MCPConnection:
        sid = rec["server_id"]
        conn = MCPConnection(server_id=sid, transport="stdio", confined=confine)
        ctx = self.ctx
        timeout = max(1.0, min(timeout, START_TIMEOUT_S))
        if not confine:
            # Baseline conditions without Landlock: a plain child process, cwd = workspace.
            cwd = str(ctx.workspace) if ctx is not None else None
            if ctx is not None:
                with self._lock:
                    self._seq += 1
                    n = self._seq
                conn.work_dir = ctx.control_dir / "mcp" / f"plain_{sid}_{n}"
                conn.work_dir.mkdir(parents=True, exist_ok=True)
            else:
                conn.work_dir = temp_dir("plain_")
            conn.stderr_path = conn.work_dir / "stderr.log"
            errlog = open(conn.stderr_path, "w", encoding="utf-8")
            params = StdioServerParameters(command=rec["command"], args=list(rec.get("args") or []), cwd=cwd)
            try:
                self._launch(conn, lambda: Client(bounded_stdio_client(params, errlog=errlog), read_timeout_seconds=timeout), timeout)
            except Exception as exc:
                raise MCPToolError(f"MCP server '{sid}' failed to start: {_tail(conn.stderr_path) or _flatten(exc)}") from exc
            return conn

        if ctx is None:
            raise MCPToolError("a local MCP server runs only inside a launched task's sandbox; no sandbox here")
        for b in (SECCOMP_BIN, ENFORCER_BIN) + ((SENSOR_BIN,) if ctx.sensor_kind == "ptrace" else ()):
            if not b.is_file():
                raise MCPToolError(f"compiled OS helper missing: {b.name}; the MCP server was not started")
        if ctx.is_frozen():
            raise MCPToolError("task is frozen; no MCP server is started")
        task_cg = ctx.task_cgroup()
        if not task_cg:
            raise MCPToolError("task cgroup not recorded; the MCP server was not started (fail closed)")

        entry = ctx.new_call(f"MCP server {sid} (started by {started_by})")
        call_id = entry["call_id"]
        conn.call_id = call_id
        work = ctx.control_dir / "mcp" / call_id
        work.mkdir(parents=True, exist_ok=True)
        conn.work_dir = work
        conn.private_dir = _short_private_dir("agmcp_")
        boundary = ctx.boundary()
        if whole_workspace:
            data_read: list[Path] = []
            data_write: list[Path] = []
        else:
            eff_read = intersect_patterns(rec.get("files_read") or [], list(boundary.files_read or []) + list(boundary.files_write or []))
            eff_write = intersect_patterns(rec.get("files_write") or [], list(boundary.files_write or []))
            data_read = expand_in_workspace(eff_read, ctx.workspace, must_exist=True)
            data_write = expand_in_workspace(eff_write, ctx.workspace, must_exist=False)
        hosts = list(rec.get("hosts") or [])
        bridge = None
        bridge_port = None
        if hosts and ctx.proxy is not None and ctx.proxy_port:
            from .os_layer.socket_proxy import UnixSocketProxyBridge

            bridge_port = int(ctx.proxy_port)
            targets = host_targets(hosts)
            tok = f"mcp_srv_{uuid.uuid4().hex}"
            ctx.proxy.grant_scoped_egress(tok, task_id=self.task_id, agent_id=f"mcp:{sid}",
                                          allowed_host=targets[0][0], allowed_port=targets[0][1],
                                          require_connect=True, extra_targets=targets[1:])
            conn.proxy_token = tok
            conn.proxy_obj = ctx.proxy
            uds = conn.private_dir / "proxy.sock"
            conn.bridge = UnixSocketProxyBridge(uds, upstream_port=bridge_port)
            conn.bridge.start()
            tok_file = conn.private_dir / "proxy_token"
            fd = os.open(tok_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as f:
                f.write(tok)
            bridge = {"uds": str(uds), "port": bridge_port, "token_file": str(tok_file)}
        spec = compile_mcp_server_rules(
            code_paths=mcp_server_code_paths(rec["command"], rec.get("args") or []),
            data_read=data_read, data_write=data_write, tmp_dir=work / "tmp", bridge_port=bridge_port,
            whole_workspace=ctx.workspace if whole_workspace else None,
        )
        conn.rules = spec
        rules = write_rules_file(spec, work / "rules.json")
        (work / "rules_compile_report.json").write_text(json.dumps(spec["_compile_report"], indent=1), encoding="utf-8")
        status = work / "status.json"

        cg_dir = cgroup_ctl.cgroup_dir(task_cg) / call_id
        try:
            cg_dir.mkdir(mode=0o755, exist_ok=False)
        except OSError as exc:
            self._teardown(conn, "cgroup_failed")
            raise MCPToolError(f"could not create the tool call cgroup {call_id}: {exc}") from exc
        conn.cgroup = task_cg.rstrip("/") + "/" + call_id

        corr = ctx.correlator()
        if corr is not None and hasattr(corr, "register_tool_profile"):
            corr.register_tool_profile(call_id, spec, status_file=str(status), server_exec=rec["command"],
                                       label=f"mcp:{sid}")
        events_uds = None
        if ctx.sensor_kind == "ptrace":
            events_uds = str(conn.private_dir / "events.sock")
            self._start_event_reader(conn, events_uds, corr, ctx)

        chain = _stdio_chain(status_file=status, rules_file=rules, command=rec["command"], args=rec.get("args") or [],
                             cgroup_procs=str(cg_dir / "cgroup.procs"), expect_cgroup=conn.cgroup,
                             systemd_unit=ctx.unit(), bridge=bridge, events_uds=events_uds,
                             with_sensor=ctx.sensor_kind == "ptrace")
        conn.stderr_path = work / "stderr.log"
        errlog = open(conn.stderr_path, "w", encoding="utf-8")
        server_tmp = work / "tmp"
        env = {"HOME": str(server_tmp), "TMPDIR": str(server_tmp), "LANG": "C.UTF-8"}
        for k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
            # Only for the start-up wrapper's systemd attach; it removes them before the exec.
            if os.environ.get(k):
                env[k] = os.environ[k]
        params = StdioServerParameters(command=chain[0], args=chain[1:], cwd=str(ctx.workspace), env=env)
        try:
            self._launch(conn, lambda: Client(bounded_stdio_client(params, errlog=errlog), read_timeout_seconds=timeout), timeout)
        except Exception as exc:
            msg = _tail(conn.stderr_path) or _flatten(exc)
            self._teardown(conn, "start_failed")
            raise MCPToolError(f"MCP server '{sid}' failed to start: {msg}") from exc

        # Kernel-sourced check: the server is in its call cgroup and confined as required.
        deadline = time.monotonic() + 5.0
        st: dict[str, Any] = {}
        while time.monotonic() < deadline:
            try:
                st = json.loads(status.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                st = {}
            if "isolation" in st:
                break
            time.sleep(0.02)
        conn.confine_pid = st.get("confine_pid")
        conn.isolation = st.get("isolation")
        problems = isolation_problems(conn.isolation)
        actual_cg = cgroup_ctl.read_proc_cgroup(int(conn.confine_pid)) if conn.confine_pid else None
        if actual_cg != conn.cgroup:
            problems.append(f"server not in its tool call cgroup (it is in {actual_cg!r})")
        entry.update({"started_at": _now(), "pid": conn.confine_pid, "placed": actual_cg == conn.cgroup,
                      "cgroup": conn.cgroup, "reason": None if actual_cg == conn.cgroup else "not_in_call_cgroup"})
        if problems:
            self.stop(sid, "isolation_below_requirement")
            raise MCPToolError(f"MCP server '{sid}' is not confined as required ({'; '.join(problems)}); it was stopped")
        return conn

    def _start_event_reader(self, conn: MCPConnection, path: str, corr: Any, ctx: LaunchContext) -> None:
        lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lst.bind(path)
        lst.listen(1)
        lst.settimeout(START_TIMEOUT_S)
        conn.events_listener = lst
        raw_path = (conn.work_dir or ctx.control_dir) / "sensor_events.jsonl"

        def _read() -> None:
            try:
                c, _ = lst.accept()
            except OSError:
                return
            c.settimeout(None)
            with c, c.makefile("r", encoding="utf-8", errors="replace") as f, open(raw_path, "a", encoding="utf-8") as raw:
                for line in f:
                    raw.write(line)
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if ev.get("type") != "syscall" or corr is None:
                        continue  # start/exit of this sensor must not touch the agent's own state
                    with self._lock:
                        self._seq += 1
                        ev["seq"] = _MCP_SEQ_BASE + self._seq
                    try:
                        corr.handle_line(json.dumps(ev), ctx.boundary)
                    except Exception:
                        pass

        conn.events_thread = threading.Thread(target=_read, name=f"mcp-events-{conn.call_id}", daemon=True)
        conn.events_thread.start()

    def _start_http(self, rec: dict[str, Any], *, agent_id: str, timeout: float) -> MCPConnection:
        from .outside_agents import OutsideAgentError, _EphemeralProxyRunner, _canonical_url_host_port

        sid = rec["server_id"]
        conn = MCPConnection(server_id=sid, transport="streamable_http")
        try:
            _, host, port = _canonical_url_host_port(rec["url"])
        except OutsideAgentError as exc:
            raise MCPToolError(str(exc)) from exc
        proxy = self.ctx.proxy if self.ctx is not None else None
        proxy_port = self.ctx.proxy_port if self.ctx is not None else None
        if proxy is None or not proxy_port:
            conn.ephemeral_proxy = _EphemeralProxyRunner(self.storage)
            proxy, proxy_port = conn.ephemeral_proxy.proxy, conn.ephemeral_proxy.port
        tok = f"mcp_http_{uuid.uuid4().hex}"
        proxy.grant_scoped_egress(tok, task_id=self.task_id, agent_id=f"mcp:{sid}", allowed_host=host,
                                  allowed_port=port, require_connect=True)
        conn.proxy_token, conn.proxy_obj = tok, proxy
        bearer = read_server_token(rec.get("auth_token_path"))
        url = rec["url"]
        timeout = max(1.0, min(timeout, START_TIMEOUT_S))

        class _Holder:
            hc: Any = None

        holder = _Holder()
        conn.http_holder = holder

        def make_client() -> Any:
            stack_client = Client(
                streamable_http_client(url, http_client=_http(holder, proxy_port, tok, timeout, bearer)),
                read_timeout_seconds=timeout,
            )
            return _with_http_close(stack_client, holder)

        try:
            self._launch(conn, make_client, timeout)
        except Exception as exc:
            self._teardown(conn, "start_failed")
            raise MCPNetworkError(f"MCP server '{sid}' could not be reached at {url}: {_flatten(exc)}") from exc
        return conn

    # -- use --
    def list_tools(self, conn: MCPConnection, timeout: float) -> list[Any]:
        loop = self._ensure_loop()

        async def _go() -> list[Any]:
            if conn.client is None:
                raise MCPToolError(f"MCP server '{conn.server_id}' is not running")
            async with conn.lock:
                return await asyncio.wait_for(_list_all(conn.client, force_refresh=True), timeout=timeout)

        try:
            return loop.run(_go(), timeout=timeout + 1.0)
        except MCPToolError:
            raise
        except (TimeoutError, asyncio.TimeoutError) as exc:
            raise MCPNetworkError(f"MCP server '{conn.server_id}' did not list its tools before the deadline") from exc
        except Exception as exc:
            raise MCPNetworkError(f"could not read the tool list of '{conn.server_id}': {_flatten(exc)}") from exc

    def call(self, conn: MCPConnection, tool: str, arguments: dict[str, Any], timeout: float) -> Any:
        loop = self._ensure_loop()

        async def _go() -> Any:
            if conn.client is None:
                raise MCPToolError(f"MCP server '{conn.server_id}' is not running")
            async with conn.lock:
                return await asyncio.wait_for(
                    conn.client.call_tool(tool, arguments, read_timeout_seconds=timeout), timeout=timeout)

        conn.calls += 1
        try:
            return loop.run(_go(), timeout=timeout + 1.0)
        except MCPToolError:
            raise
        except (TimeoutError, asyncio.TimeoutError) as exc:
            # A hung server is stopped: the next call starts a fresh one.
            self.stop(conn.server_id, "deadline_exceeded")
            raise MCPToolError(f"MCP tool call {conn.server_id}/{tool} did not finish before the task's deadline; the server was stopped") from exc
        except Exception as exc:
            msg = _flatten(exc)
            hc = getattr(conn.http_holder, "hc", None) if conn.http_holder is not None else None
            if ("exceeded" in msg and "1 MB" in msg) or (hc is not None and response_limit_hit(hc)):
                self.stop(conn.server_id, "result_too_large")
                raise MCPToolError(f"MCP tool result from {conn.server_id}/{tool} exceeded the 1 MB limit; the call was stopped") from exc
            raise MCPNetworkError(f"MCP tool call {conn.server_id}/{tool} failed: {msg}") from exc

    # -- stop --
    def _teardown(self, conn: MCPConnection, reason: str) -> None:
        conn.stop_reason = conn.stop_reason or reason
        conn.stopped_at = conn.stopped_at or _now()
        if conn.cgroup:
            try:
                if cgroup_ctl.cgroup_pids(conn.cgroup):
                    cgroup_ctl.kill_all(conn.cgroup, timeout=3.0)
            except Exception:
                pass
        if conn.proxy_token and conn.proxy_obj is not None:
            try:
                conn.proxy_obj.revoke_scoped_egress(conn.proxy_token)
            except Exception:
                pass
        if conn.ephemeral_proxy is not None:
            conn.ephemeral_proxy.stop()
            conn.ephemeral_proxy = None
        if conn.bridge is not None:
            try:
                conn.bridge.stop()
            except Exception:
                pass
            conn.bridge = None
        if conn.events_listener is not None:
            try:
                conn.events_listener.close()
            except OSError:
                pass
        if conn.private_dir is not None:
            shutil.rmtree(conn.private_dir, ignore_errors=True)

    def stop(self, server_id: str, reason: str) -> None:
        with self._lock:
            conn = self._conns.pop(server_id, None)
        if conn is None:
            return
        # Kill first (works on a frozen cgroup), then let the client wind down.
        if conn.cgroup:
            try:
                cgroup_ctl.kill_all(conn.cgroup, timeout=3.0)
            except Exception:
                pass
        if self._loop is not None and conn.stop_event is not None:
            async def _stop() -> None:
                conn.stop_event.set()
                if conn.owner is not None:
                    await asyncio.wait_for(asyncio.shield(conn.owner), timeout=STOP_TIMEOUT_S)

            try:
                self._loop.run(_stop(), timeout=STOP_TIMEOUT_S + 1.0)
            except Exception:
                pass
        self._teardown(conn, reason)

    def stop_all(self, reason: str) -> None:
        with self._lock:
            ids = list(self._conns)
        for sid in ids:
            self.stop(sid, reason)

    def close(self, reason: str = "task_ended") -> None:
        with self._lock:
            self._closed = True
        self.stop_all(reason)
        if self._loop is not None:
            self._loop.stop()
            self._loop = None

    def live_cgroups(self) -> list[str]:
        with self._lock:
            return [c.cgroup for c in self._conns.values() if c.cgroup]

    def summary(self) -> list[dict[str, Any]]:
        with self._lock:
            hist = list(self._history)
        out = []
        for c in hist:
            iso = c.isolation or {}
            out.append({
                "server_id": c.server_id,
                "transport": c.transport,
                "confined": c.confined,
                "call_id": c.call_id,
                "cgroup": c.cgroup,
                "isolation": {k: iso.get(k) for k in ("isolation_level", "landlock_applied", "net_restricted", "scoped",
                                                      "seccomp_filters", "tcp_connect_ports", "mode") if k in iso} or None,
                "network_namespace": bool(c.confined),
                "started_at": c.started_at,
                "stopped_at": c.stopped_at,
                "stop_reason": c.stop_reason,
                "calls": c.calls,
                "log_dir": c.work_dir.name if c.work_dir is not None else None,
            })
        return out


def _http(holder: Any, proxy_port: int, token: str, timeout: float, bearer: str | None) -> Any:
    holder.hc = build_http_client(proxy_port=proxy_port, proxy_token=token, timeout=timeout, bearer_token=bearer)
    return holder.hc


class _with_http_close:
    """Closes the httpx2 client after the MCP client, in the same task."""

    def __init__(self, client: Any, holder: Any) -> None:
        self._client = client
        self._holder = holder

    async def __aenter__(self) -> Any:
        return await self._client.__aenter__()

    async def __aexit__(self, *exc: Any) -> Any:
        try:
            return await self._client.__aexit__(*exc)
        finally:
            if self._holder.hc is not None:
                try:
                    await self._holder.hc.aclose()
                except Exception:
                    pass


__all__ = ["LaunchContext", "MCPConnection", "MCPTaskRuntime", "discover_tools", "isolation_problems", "MAX_RESULT_BYTES"]
