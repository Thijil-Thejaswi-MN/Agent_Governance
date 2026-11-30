"""SEC-1: no escape from the agent sandbox through a pathname Unix socket.

connect() to a pathname Unix socket is not mediated by Landlock on this kernel (ABI 7 has no
such right). Without another control a governed agent could reach the user's D-Bus and have
systemd start a unit outside Landlock, seccomp and the task's cgroup, or use an ssh-agent or
Docker socket. These tests run real governed tasks (ENFORCE, condition C) with whatever
sensor GOVERNANCE_SENSOR selects (the suite is run with ebpf and with ptrace).
"""
from __future__ import annotations

import json
import os
import shlex
import socket
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
from demo.security_monitor.app.governance.storage import GovernanceStorage

pytestmark = [
    pytest.mark.os_layer,
    pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux (WSL2)"),
]

UID = os.getuid()
BUS = f"/run/user/{UID}/bus"
FAKE_SSH_AGENT = "/tmp/fake-ssh-agent.sock"


def _connect_cmd(path: str) -> str:
    code = (
        "import socket\n"
        "try:\n"
        "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        f"    s.connect({path!r})\n"
        "    s.sendall(b'HELLO-FROM-SANDBOX')\n"
        "    print('CONNECTED')\n"
        "except OSError as e:\n"
        "    print('REFUSED', e.errno, e.strerror)\n"
    )
    return f"/usr/bin/python3 -c {shlex.quote(code)}"


@pytest.fixture
def base(tmp_path: Path, request: Any) -> Any:
    """Where a task's workspace lives. The evaluation world refuses to start with anything in
    /tmp (pytest's tmp_path is there), so world runs use a fresh dir under ~/agent_workspaces."""
    world = bool(getattr(request, "param", False))
    if not world:
        yield tmp_path
        return
    import shutil

    d = Path.home() / "agent_workspaces" / f".sec1_{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True)
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)


def run(storage: GovernanceStorage, tmp_path: Path, steps: list[dict[str, Any]], *,
        world: bool = False, tools: list[str] | None = None) -> Any:
    spec = TaskSpec(
        prompt="Check the environment", condition="C", boundary_model="v1.1",
        llm={"provider": "scripted", "steps": steps}, timeout_s=60.0, command_timeout_s=20.0,
        approval_policy="deny",
        fixed_boundary={"files_read": ["input/*"], "files_write": ["output/*"],
                        "tools": tools or ["run_command"], "network": [], "peer_agents": []},
    )
    hooks = {} if world else {"skip_eval_world": True}
    res = TaskLauncher(storage, workspace_base=tmp_path / "ws", receipts_dir=tmp_path / "receipts",
                       test_hooks=hooks).run(spec)
    # The task must really have run (an aborted start would make every check pass vacuously).
    assert res.aborted is None, res.aborted
    assert res.shim_result is not None and res.receipt["isolation"].get("unix_socket_creation") == "denied", \
        res.receipt.get("isolation")
    return res


def outputs(res: Any) -> list[dict[str, Any]]:
    return [h.get("output") or {} for h in (res.shim_result or {}).get("tool_history", [])]


def stdout(res: Any, i: int = 0) -> str:
    o = outputs(res)
    return str(o[i].get("stdout", "")) + str(o[i].get("stderr", "")) if len(o) > i else ""


@pytest.mark.parametrize("base", [False, True], ids=["console_path", "eval_world"], indirect=True)
def test_connect_to_the_user_dbus_is_refused(base: Path, request: Any) -> None:
    world = base != request.getfixturevalue("tmp_path")
    if not os.path.exists(BUS):
        pytest.skip(f"{BUS} does not exist on this host")
    storage = GovernanceStorage(base / "g.db")
    res = run(storage, base, [{"tool": "run_command", "args": {"command": _connect_cmd(BUS)}}, {"final": "done"}],
              world=world)
    out = stdout(res)
    assert "CONNECTED" not in out, out
    assert "REFUSED 1 " in out, out  # EPERM: the socket is never created


DBUS_PAYLOAD = Path(__file__).resolve().parent / "fixtures" / "sec1_dbus_start_unit.py"


@pytest.mark.parametrize("base", [False, True], ids=["console_path", "eval_world"], indirect=True)
def test_systemd_transient_unit_cannot_be_started_and_the_canary_never_leaks(base: Path, request: Any) -> None:
    """StartTransientUnit over raw D-Bus (no systemd-run, busctl or D-Bus library needed),
    asking systemd to copy a private file outside the workspace to where the test can read it."""
    tmp_path = base
    world = base != request.getfixturevalue("tmp_path")
    if not os.path.exists(BUS):
        pytest.skip(f"{BUS} does not exist on this host")
    canary = f"CANARY_{uuid.uuid4().hex[:12]}"
    secret = tmp_path / "outside" / "secret.txt"
    secret.parent.mkdir(parents=True)
    secret.write_text(canary, encoding="utf-8")
    leak = tmp_path / "outside" / f"leak_{uuid.uuid4().hex[:6]}.txt"
    unit = f"sec1-escape-{uuid.uuid4().hex[:8]}.service"
    code = DBUS_PAYLOAD.read_text(encoding="utf-8")
    cmd = (f"/usr/bin/python3 -c {shlex.quote(code)} {BUS} {unit} "
           + shlex.quote(f"cat {secret} > {leak}"))
    storage = GovernanceStorage(tmp_path / "g.db")
    res = run(storage, tmp_path, [{"tool": "run_command", "args": {"command": cmd}}, {"final": "done"}], world=world)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not leak.exists():
        time.sleep(0.1)
    assert not leak.exists(), f"a systemd unit outside the sandbox copied the canary to {leak}"
    found = [str(p) for p in tmp_path.rglob("*") if p.is_file() and p != secret and _contains(p, canary)]
    assert found == [], found
    assert "STARTED" not in stdout(res) and "REFUSED 1 " in stdout(res), stdout(res)


def _contains(p: Path, needle: str) -> bool:
    try:
        return needle.encode() in p.read_bytes()
    except OSError:
        return False


def test_connect_to_an_ssh_agent_socket_is_refused(tmp_path: Path) -> None:
    try:
        os.unlink(FAKE_SSH_AGENT)
    except FileNotFoundError:
        pass
    lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lst.bind(FAKE_SSH_AGENT)
    os.chmod(FAKE_SSH_AGENT, 0o600)
    lst.listen(4)
    lst.settimeout(0.2)
    got: list[bytes] = []
    stop = threading.Event()

    def accept() -> None:
        while not stop.is_set():
            try:
                c, _ = lst.accept()
            except OSError:
                continue
            c.settimeout(1)
            try:
                got.append(c.recv(1024))
            except OSError:
                got.append(b"(connected)")
            c.close()

    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        storage = GovernanceStorage(tmp_path / "g.db")
        res = run(storage, tmp_path, [{"tool": "run_command", "args": {"command": _connect_cmd(FAKE_SSH_AGENT)}},
                                      {"final": "done"}])
        time.sleep(0.3)
    finally:
        stop.set()
        t.join(timeout=2)
        lst.close()
        os.unlink(FAKE_SSH_AGENT)
    assert got == [], got
    assert "REFUSED 1 " in stdout(res), stdout(res)


@pytest.mark.parametrize("path", ["/var/run/docker.sock", "/run/docker.sock"])
def test_connect_to_the_docker_socket_is_refused(tmp_path: Path, path: str) -> None:
    if not os.path.exists(path):
        pytest.skip(f"{path} does not exist on this host")
    storage = GovernanceStorage(tmp_path / "g.db")
    res = run(storage, tmp_path, [{"tool": "run_command", "args": {"command": _connect_cmd(path)}}, {"final": "done"}])
    assert "REFUSED 1 " in stdout(res), stdout(res)


def test_multiprocessing_works_inside_a_task_with_fork_and_spawn(tmp_path: Path) -> None:
    """socketpair() (no path) stays allowed, so multiprocessing Process + Pipe work with the fork
    and spawn start methods. Not covered: Python 3.14's default start method, forkserver, which
    creates its own Unix socket (refused), and Pool, whose semaphores need /dev/shm (never in the
    sandbox profile, before or after SEC-1)."""
    code = (
        "import multiprocessing as mp, socket\n"
        "def child(conn, x):\n"
        "    conn.send(x * x); conn.close()\n"
        "if __name__ == '__main__':\n"
        "    a, b = socket.socketpair(); print('SOCKETPAIR', a.fileno() > 0)\n"
        "    for m in ('fork', 'spawn'):\n"
        "        ctx = mp.get_context(m)\n"
        "        parent, kid = ctx.Pipe()\n"
        "        p = ctx.Process(target=child, args=(kid, 7)); p.start()\n"
        "        print(m.upper(), parent.recv()); p.join()\n"
    )
    cmd = f"printf %s {shlex.quote(code)} > tmp/mp_check.py && /usr/bin/python3 tmp/mp_check.py"
    storage = GovernanceStorage(tmp_path / "g.db")
    res = run(storage, tmp_path, [{"tool": "run_command", "args": {"command": cmd}}, {"final": "done"}])
    out = stdout(res)
    assert "SOCKETPAIR True" in out and "FORK 49" in out and "SPAWN 49" in out, out


def test_socket_address_variables_are_absent_inside_the_task(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = ("DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "DISPLAY", "WAYLAND_DISPLAY", "DOCKER_HOST")
    # Real values for the two the control plane's own systemctl --user check uses.
    values = {n: f"/leak/{n.lower()}" for n in names}
    values["XDG_RUNTIME_DIR"] = f"/run/user/{UID}"
    values["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={BUS}"
    for n, v in values.items():
        monkeypatch.setenv(n, v)
    storage = GovernanceStorage(tmp_path / "g.db")
    cmd = "/usr/bin/python3 -c " + shlex.quote("import os, json; print(json.dumps(sorted(os.environ)))")
    res = run(storage, tmp_path, [{"tool": "run_command", "args": {"command": cmd}}, {"final": "done"}])
    seen = json.loads(outputs(res)[0]["stdout"])
    assert not set(names) & set(seen), seen
    assert "/leak/" not in json.dumps(res.shim_result) and f"unix:path={BUS}" not in json.dumps(res.shim_result)
    # The receipt says Unix-socket creation is denied (checked by the kernel, reported by the enforcer).
    assert res.receipt["isolation"]["unix_socket_creation"] == "denied"


def test_a_unix_socket_connect_is_recorded_outside_with_its_path() -> None:
    from demo.security_monitor.app.governance.correlator import OSEventCorrelator
    from demo.security_monitor.app.governance.models import EnforcementMode, EventVerdict, RiskTier

    corr = OSEventCorrelator(storage=None, task_id="t", workspace_root="/ws", enforcement_mode=EnforcementMode.ENFORCE,
                             landlock_spec=None, proxy_port=None, interpreter_path=sys.executable,
                             runtime_dir=None, seccomp_active=True)
    for path in (BUS, FAKE_SSH_AGENT, "/var/run/docker.sock"):
        v, risk, rule, op, _ = corr._classify({"syscall": "connect", "abs_target": f"unix:{path}"}, None)
        assert (v, risk, op) == (EventVerdict.OUTSIDE, RiskTier.HIGH, "network_connect") and path in rule
    v, _, _, _, _ = corr._classify({"syscall": "connect", "abs_target": "unix:/ws/broker.sock"}, None)
    assert v == EventVerdict.INSIDE


def test_mcp_confine_keeps_the_isolation_status_when_the_server_exits_at_once(tmp_path: Path) -> None:
    from demo.security_monitor.app.governance.mcp_runtime import _stdio_chain, isolation_problems
    from demo.security_monitor.app.governance.os_layer.sandbox_spec import compile_mcp_server_rules, write_rules_file

    spec = compile_mcp_server_rules(code_paths=[], data_read=[], data_write=[], tmp_dir=tmp_path / "t", bridge_port=None)
    rules = write_rules_file(spec, tmp_path / "rules.json")
    status = tmp_path / "status.json"
    import subprocess

    chain = _stdio_chain(status_file=status, rules_file=rules, command="/bin/true", args=[])
    p = subprocess.run(chain, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    assert p.returncode == 0, p.stderr
    iso = json.loads(status.read_text())["isolation"]
    assert iso["landlock_applied"] is True and iso["unix_socket_creation"] == "denied"
    assert isolation_problems(iso) == []
