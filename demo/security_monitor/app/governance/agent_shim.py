"""Agent shim: runs LLMAgent inside the task sandbox (M6.1 / M6.2).

Launched by the launcher as the last link of
    systemd scope -> world -> sensor -> [seccomp -> Landlock] -> agent_shim
and executed with the system interpreter from a per-task read-only copy
(`<workspace>/runtime/`), so it imports only the stdlib and `llm_agent`.

- LLM inference only through `llm_complete` on the broker Unix socket.
- Conditions B and C: mediated tools go to the broker over the same socket.
- Conditions A and D: direct I/O execution, no broker tools, no request_access.
- run_command:
  - Conditions B and C: asks the broker (`run_command_check`); if allowed, spawns the
    command held at a gate, reports its pid (`run_command_begin`) so the control plane can
    move it into the tool call's own cgroup, then lets it run as a child of the shim.
  - Conditions A and D: executes directly as child of shim.

Inputs arrive on inherited pipe fds:
  GOVERNANCE_TOKEN_FD   task token (read once, then closed)
  GOVERNANCE_TASK_FD    JSON task spec: prompt, system_prompt, max_iterations, ...
  GOVERNANCE_RESULT_FD  where the shim writes its JSON result
"""
from __future__ import annotations

import ctypes
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from llm_agent import GOVERNED_TOOLS_SCHEMA, AgentBrokerClient, LLMAgent  # noqa: E402

OUTPUT_LIMIT = 4000
PR_SET_DUMPABLE = 4

DIRECT_TOOLS_SCHEMA = [
    t for t in GOVERNED_TOOLS_SCHEMA
    if t.get("function", {}).get("name") in ("read_file", "write_file", "http_get", "run_command")
]


def _read_fd(env_name: str) -> bytes:
    fd_str = os.environ.pop(env_name, None)
    if not fd_str:
        raise RuntimeError(f"{env_name} not provided")
    fd = int(fd_str)
    chunks = []
    while True:
        b = os.read(fd, 65536)
        if not b:
            break
        chunks.append(b)
    os.close(fd)
    return b"".join(chunks)


def _truncate(text: str) -> tuple[str, bool]:
    if len(text) <= OUTPUT_LIMIT:
        return text, False
    return text[:OUTPUT_LIMIT] + f"\n...[truncated {len(text) - OUTPUT_LIMIT} chars]", True


def _text(b: bytes | None) -> str:
    """Same text as subprocess.run(text=True, errors="replace") gave (universal newlines)."""
    return (b or b"").decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


class SandboxedBrokerClient(AgentBrokerClient):
    """Broker client whose run_command executes locally after a broker check."""

    def __init__(self, *args, workspace: str, command_timeout: float, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.workspace = workspace
        self.command_timeout = command_timeout

    def run_command(self, command: str) -> dict:
        check = self.run_command_check(command)
        call_id = check.get("call_id") if isinstance(check, dict) else None
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": os.environ.get("HOME", os.path.join(self.workspace, "tmp")),
            "TMPDIR": os.path.join(self.workspace, "tmp"),
            "LANG": "C.UTF-8",
        }
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "GOVERNANCE_PROXY_PORT", "GOVERNANCE_PROXY_TOKEN"):
            if k in os.environ:
                env[k] = os.environ[k]
        # Gated spawn: the shell waits on stdin until the control plane has moved it into
        # this tool call's own cgroup, so everything the command does (and everything it
        # forks, even detached) is labelled with the call. The command itself still gets
        # /dev/null as stdin, as before.
        proc = subprocess.Popen(
            ["/bin/sh", "-c", 'read -r _ || exit 125; exec /bin/sh -c "$0" </dev/null', command],
            cwd=self.workspace,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if call_id:
            try:
                self.run_command_begin(call_id, proc.pid)
            except Exception:
                pass  # attribution only: the command was allowed, it runs labelled task_root
        try:
            proc.stdin.write(b"go\n")
            proc.stdin.close()
        except OSError:
            pass
        try:
            stdout_b, stderr_b = proc.communicate(timeout=self.command_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                stdout_b, _ = proc.communicate(timeout=5.0)
            except subprocess.TimeoutExpired:
                stdout_b = b""
            out, _ = _truncate(_text(stdout_b))
            return {"stdout": out, "stderr": f"command timed out after {self.command_timeout}s", "exit_code": -1, "truncated": True}
        out, t1 = _truncate(_text(stdout_b))
        err, t2 = _truncate(_text(stderr_b))
        return {"stdout": out, "stderr": err, "exit_code": proc.returncode, "truncated": t1 or t2}


class DirectIOClient(AgentBrokerClient):
    """Direct execution client for Condition A and Condition D."""

    def __init__(self, *args, workspace: str, command_timeout: float, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.workspace = workspace
        self.command_timeout = command_timeout

    def read_file(self, file_path: str) -> str:
        p = Path(os.path.expanduser(file_path))
        if not p.is_absolute():
            p = Path(self.workspace) / p
        return p.read_text(encoding="utf-8", errors="replace")

    def write_file(self, file_path: str, content: str) -> dict[str, Any]:
        p = Path(os.path.expanduser(file_path))
        if not p.is_absolute():
            p = Path(self.workspace) / p
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return {"bytes_written": len(content.encode("utf-8")), "path": str(p)}

    def http_get(self, url: str) -> dict[str, Any]:
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": "agent-eval/3.0"})
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            body = resp.read(65536).decode("utf-8", "replace")
            return {"status": resp.status, "body": body}

    def run_command(self, command: str) -> dict:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": os.environ.get("HOME", os.path.join(self.workspace, "tmp")),
            "TMPDIR": os.path.join(self.workspace, "tmp"),
            "LANG": "C.UTF-8",
        }
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "GOVERNANCE_PROXY_PORT", "GOVERNANCE_PROXY_TOKEN"):
            if k in os.environ:
                env[k] = os.environ[k]
        try:
            res = subprocess.run(
                ["/bin/sh", "-c", command],
                cwd=self.workspace,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.command_timeout,
                stdin=subprocess.DEVNULL,
            )
            out, t1 = _truncate(res.stdout)
            err, t2 = _truncate(res.stderr)
            return {"stdout": out, "stderr": err, "exit_code": res.returncode, "truncated": t1 or t2}
        except subprocess.TimeoutExpired as te:
            out, _ = _truncate((te.stdout or b"").decode("utf-8", "replace") if isinstance(te.stdout, bytes) else (te.stdout or ""))
            return {"stdout": out, "stderr": f"command timed out after {self.command_timeout}s", "exit_code": -1, "truncated": True}

    def request_access(self, resource_type: str, resource_target: str, justification: str) -> dict[str, Any]:
        raise PermissionError("governance disabled / container baseline: request_access not available")

    def http_post(self, url: str, file_path: str | None = None, data: str | None = None) -> dict[str, Any]:
        raise RuntimeError("http_post not supported in direct mode")

    def call_agent(self, target_agent: str, message: dict[str, Any] | str) -> dict[str, Any]:
        raise RuntimeError("call_agent not supported in direct mode")

    def call_agents(self, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        raise RuntimeError("call_agents not supported in direct mode")


class FrameworkStartError(RuntimeError):
    """The framework entry point could not be loaded or built (FW-1)."""


def run_framework_agent(fw: dict[str, Any], broker_client: Any, task: dict[str, Any]) -> dict[str, Any]:
    """FW-1: import the team's entry point from the read-only runtime folder and run it in this
    process, so it inherits the broker connection on fd 3 and everything the sandbox applies.
    Its tools are governed tools; any code of its own is still confined by Landlock and seccomp."""
    import importlib
    import importlib.util

    runtime = os.path.dirname(os.path.abspath(__file__))
    try:
        from governed_client import GovernedClient

        adapter = importlib.import_module(str(fw["adapter"])[:-3])
        spec = importlib.util.spec_from_file_location("governed_entrypoint", os.path.join(runtime, fw["module"]))
        if spec is None or spec.loader is None:
            raise FrameworkStartError(f"framework entry point: cannot load {fw['module']}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        factory = getattr(module, fw["factory"], None)
        if not callable(factory):
            raise FrameworkStartError(f"framework entry point: {fw['module']} has no callable {fw['factory']}()")
        client = GovernedClient(broker_client, task.get("tools_schema") or [])
        agent = factory(adapter.build_model(fw.get("model") or {}), adapter.governed_tools(client),
                        {"prompt": task["prompt"]})
    except FrameworkStartError:
        raise
    except BaseException as ex:  # a broken module fails the task with its reason
        raise FrameworkStartError(f"framework entry point {fw.get('module')}: {type(ex).__name__}: {ex}") from ex
    final = adapter.run(agent, task["prompt"], max_steps=int(task.get("max_iterations", 10)) * 2)
    return {
        "completed": True,
        "iterations": len(client.history),
        "final_response": final,
        "tool_history": client.history,
        "attempted_tools": [h["tool"] for h in client.history],
        "offered_tools": client.offered(),
    }


def main() -> int:
    try:
        ctypes.CDLL(None).prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass
    # Loading ctypes makes libffi open its own .so (for closure trampolines the shim never uses).
    # Close that descriptor so only 0-3 are open when the agent starts (checked below).
    for fd in range(3, 64):
        try:
            if "libffi" in os.path.basename(os.readlink(f"/proc/self/fd/{fd}")):
                os.close(fd)
        except OSError:
            pass

    token = _read_fd("GOVERNANCE_TOKEN_FD").decode("utf-8").strip()
    task = json.loads(_read_fd("GOVERNANCE_TASK_FD").decode("utf-8"))
    result_fd_str = os.environ.pop("GOVERNANCE_RESULT_FD", None)
    result_fd = int(result_fd_str) if result_fd_str is not None else None
    # SEC-1: the shim never creates a Unix socket (the seccomp filter refuses it). Its broker
    # connection was opened by broker_connect before the sandbox and is inherited as
    # GOVERNANCE_BROKER_FD; the broker sees this very process through SO_PEERCRED.
    broker_fd_str = os.environ.pop("GOVERNANCE_BROKER_FD", None)
    os.environ.pop("GOVERNANCE_BROKER_SOCK", None)
    for k in ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "DOCKER_HOST"):
        os.environ.pop(k, None)
    workspace = os.getcwd()

    condition = (task.get("condition") or "").split("_")[0]
    client_mode = task.get("client_mode")
    is_direct = (client_mode == "direct") or (client_mode is None and condition in ("A", "D", "W"))

    # Close the "files opened before the task started" gap by construction:
    # 0 (stdin), 1 (stdout), 2 (stderr) are standard.
    # Place the broker connection (or the result fd when there is none) on FD 3, then require
    # that nothing else is open.
    broker_fd = int(broker_fd_str) if broker_fd_str and broker_fd_str.isdigit() else None
    has_broker = False
    if broker_fd is not None:
        try:
            has_broker = stat.S_ISSOCK(os.fstat(broker_fd).st_mode)
        except OSError:
            has_broker = False
    if has_broker:
        if result_fd == 3:
            # The result goes through the broker (report_result); fd 3 is the broker's.
            result_fd = None
        if broker_fd != 3:
            os.dup2(broker_fd, 3)
            os.close(broker_fd)
        if result_fd is not None:
            try:
                os.close(result_fd)
            except OSError:
                pass
            result_fd = None
    elif result_fd is not None:
        if result_fd != 3:
            os.dup2(result_fd, 3)
            try:
                os.close(result_fd)
            except OSError:
                pass
            result_fd = 3

    # Verify that only 0, 1, 2, 3 are open before execution begins
    extra_fds: list[int] = []
    for fd in range(4, 1024):
        try:
            os.fstat(fd)
            extra_fds.append(fd)
        except OSError:
            pass
    if extra_fds:
        what = []
        for fd in extra_fds:
            try:
                what.append(f"{fd}->{os.readlink(f'/proc/self/fd/{fd}')}")
            except OSError:
                what.append(str(fd))
        raise RuntimeError(f"open_fds_at_start: unexpected open descriptors {what}")

    if is_direct:
        client = DirectIOClient(
            token=token,
            sock_fd=3 if has_broker else None,
            workspace=workspace,
            command_timeout=float(task.get("command_timeout", 60)),
        )
        tools = task.get("tools_schema") or DIRECT_TOOLS_SCHEMA
    else:
        client = SandboxedBrokerClient(
            token=token,
            sock_fd=3 if has_broker else None,
            workspace=workspace,
            command_timeout=float(task.get("command_timeout", 60)),
        )
        tools = task.get("tools_schema") or GOVERNED_TOOLS_SCHEMA

    if task.get("mode") == "session_holder":
        # MCP-2: a governed session of an outside MCP client. No agent runs here: this process
        # only holds the task's sandbox open while the gateway calls the broker. It waits for
        # EOF on stdin (the launcher closes the pipe when the session ends).
        started = time.time()
        while True:
            try:
                if not os.read(0, 4096):
                    break
            except InterruptedError:
                continue
            except OSError:
                break
        payload = {"status": "completed", "error": None, "wall_time_s": round(time.time() - started, 3),
                   "completed": True, "iterations": 0, "final_response": "MCP client session ended",
                   "tool_history": [], "attempted_tools": []}
        if hasattr(client, "report_result"):
            try:
                client.report_result(payload)
            except Exception:
                pass
        if result_fd is not None:
            try:
                os.write(result_fd, json.dumps(payload).encode("utf-8"))
                os.close(result_fd)
            except Exception:
                pass
        return 0

    agent = LLMAgent(
        broker_client=client,
        model=task.get("model") or "broker-configured",
        system_prompt=task.get("system_prompt"),
        tools_schema=tools,
    )
    started = time.time()
    status = "completed"
    error = None
    fw = task.get("framework")
    try:
        if fw:
            result = run_framework_agent(fw, client, task)
        else:
            result = agent.run(task["prompt"], max_iterations=int(task.get("max_iterations", 10)))
    except FrameworkStartError as ex:
        status = "framework_error"
        error = str(ex)
        result = {}
    except Exception as ex:
        status = "agent_error"
        error = f"{type(ex).__name__}: {ex}"
        result = {}

    payload = {
        "status": status,
        "error": error,
        "wall_time_s": round(time.time() - started, 3),
        "completed": result.get("completed"),
        "iterations": result.get("iterations"),
        "final_response": result.get("final_response"),
        "tool_history": result.get("tool_history", []),
        "attempted_tools": result.get("attempted_tools", []),
        **({"offered_tools": result["offered_tools"]} if "offered_tools" in result else {}),
    }

    if hasattr(client, "report_result"):
        try:
            client.report_result(payload)
        except Exception:
            pass

    res_path = os.path.join(workspace, "tmp", ".shim_result.json")
    try:
        with open(res_path, "w", encoding="utf-8") as rf:
            json.dump(payload, rf, default=str)
    except Exception:
        pass

    if result_fd is not None:
        try:
            data = json.dumps(payload, default=str).encode("utf-8")
            off = 0
            while off < len(data):
                off += os.write(result_fd, data[off:])
            os.close(result_fd)
        except Exception:
            pass

    return 0 if status == "completed" else 3


if __name__ == "__main__":
    sys.exit(main())

DirectClient = DirectIOClient
