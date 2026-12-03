"""AUD4-A sandbox hardening tests (SBX-1 through SBX-7)."""

from __future__ import annotations

import ctypes
import json
import os
import shlex
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from demo.security_monitor.app.governance.correlator import OSEventCorrelator
from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
from demo.security_monitor.app.governance.mcp_tools import MCPServerRegistry
from demo.security_monitor.app.governance.models import EnforcementMode, EventVerdict, RiskTier
from demo.security_monitor.app.governance.storage import GovernanceStorage

pytestmark = [
    pytest.mark.os_layer,
    pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux (WSL2)"),
]

_OS_LAYER_DIR = Path(__file__).resolve().parent.parent / "app" / "governance" / "os_layer"
_ENFORCER_BIN = _OS_LAYER_DIR / "landlock_enforcer"


def _run_governed(
    storage: GovernanceStorage,
    tmp_path: Path,
    steps: list[dict[str, Any]],
    *,
    tools: list[str] | None = None,
) -> Any:
    spec = TaskSpec(
        prompt="AUD4-A sandbox check",
        condition="C",
        boundary_model="v1.1",
        llm={"provider": "scripted", "steps": steps},
        timeout_s=60.0,
        command_timeout_s=20.0,
        approval_policy="deny",
        fixed_boundary={
            "files_read": ["input/*"],
            "files_write": ["output/*"],
            "tools": tools or ["run_command"],
            "network": [],
            "peer_agents": [],
        },
    )
    res = TaskLauncher(
        storage,
        workspace_base=tmp_path / "ws",
        receipts_dir=tmp_path / "receipts",
        test_hooks={"skip_eval_world": True},
    ).run(spec)
    assert res.aborted is None, res.aborted
    assert res.shim_result is not None
    return res


def _outputs(res: Any) -> list[dict[str, Any]]:
    return [h.get("output") or {} for h in (res.shim_result or {}).get("tool_history", [])]


def test_sbx1_high_bit_unix_socket_blocked(tmp_path: Path) -> None:
    """SBX-1: 64-bit high-bit AF_UNIX domains (0x100000001, 0xffffffff00000001) must fail with EPERM."""
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    storage = GovernanceStorage(tmp_path / "sbx1.db")
    code = (
        "import ctypes, errno, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "SYS_socket = 41\n"
        "for dom in (1, 0x100000001, 0xffffffff00000001):\n"
        "    ctypes.set_errno(0)\n"
        "    fd = libc.syscall(SYS_socket, ctypes.c_uint64(dom), 1, 0)\n"
        "    err = ctypes.get_errno()\n"
        "    print(f'DOM={hex(dom)} FD={fd} ERR={err}')\n"
        "    if fd >= 0: os.close(fd)\n"
    )
    res = _run_governed(storage, tmp_path, [
        {"tool": "run_command", "args": {"command": f"/usr/bin/python3 -c {shlex.quote(code)}"}},
        {"final": "done"},
    ])
    stdout = _outputs(res)[0].get("stdout", "")
    for dom in ("0x1", "0x100000001", "0xffffffff00000001"):
        assert f"DOM={dom} FD=-1 ERR=1" in stdout, stdout


def test_sbx1_mcp_stdio_server_blocks_high_bit_unix_socket(tmp_path: Path) -> None:
    """SBX-1: MCP stdio server chain uses seccomp_filter and must block high-bit AF_UNIX."""
    from demo.security_monitor.app.governance.mcp_runtime import _stdio_chain
    from demo.security_monitor.app.governance.os_layer.sandbox_spec import compile_mcp_server_rules, write_rules_file

    spec = compile_mcp_server_rules(code_paths=[], data_read=[], data_write=[], tmp_dir=tmp_path / "t", bridge_port=None)
    rules = write_rules_file(spec, tmp_path / "rules.json")
    status = tmp_path / "status.json"
    code = (
        "import ctypes, json, os\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "out = {}\n"
        "for dom in (1, 0x100000001):\n"
        "    ctypes.set_errno(0)\n"
        "    fd = libc.syscall(41, ctypes.c_uint64(dom), 1, 0)\n"
        "    out[hex(dom)] = {'fd': fd, 'errno': ctypes.get_errno()}\n"
        "    if fd >= 0: os.close(fd)\n"
        "print(json.dumps(out))\n"
    )
    chain = _stdio_chain(status_file=status, rules_file=rules, command="/usr/bin/python3", args=["-c", code])
    p = subprocess.run(chain, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    assert p.returncode == 0, p.stderr
    data = json.loads(p.stdout.strip().splitlines()[-1])
    assert data["0x1"]["fd"] == -1 and data["0x1"]["errno"] == 1, data
    assert data["0x100000001"]["fd"] == -1 and data["0x100000001"]["errno"] == 1, data


def test_sbx2_mptcp_socket_blocked(tmp_path: Path) -> None:
    """SBX-2: IPPROTO_MPTCP (262) must fail with EPERM while TCP (6) and UDP (17) remain allowed."""
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    storage = GovernanceStorage(tmp_path / "sbx2.db")
    code = (
        "import socket\n"
        "for proto in (262, 0, 6, 17):\n"
        "    kind = socket.SOCK_DGRAM if proto == 17 else socket.SOCK_STREAM\n"
        "    try:\n"
        "        s = socket.socket(socket.AF_INET, kind, proto)\n"
        "        s.close()\n"
        "        print(f'PROTO={proto} OK')\n"
        "    except OSError as e:\n"
        "        print(f'PROTO={proto} ERR={e.errno}')\n"
    )
    res = _run_governed(storage, tmp_path, [
        {"tool": "run_command", "args": {"command": f"/usr/bin/python3 -c {shlex.quote(code)}"}},
        {"final": "done"},
    ])
    stdout = _outputs(res)[0].get("stdout", "")
    assert "PROTO=262 ERR=1" in stdout, stdout
    assert "PROTO=0 OK" in stdout, stdout
    assert "PROTO=6 OK" in stdout, stdout
    assert "PROTO=17 OK" in stdout, stdout


def test_sbx3_dgram_socketpair_blocked_stream_and_pipe_work(tmp_path: Path) -> None:
    """SBX-3: socketpair(AF_UNIX, SOCK_DGRAM) -> EPERM; SOCK_STREAM, SOCK_SEQPACKET, and Pipe() work.

    Note: multiprocessing.Pool() relies on /dev/shm SemLock which Landlock already denies (EACCES).
    """
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    storage = GovernanceStorage(tmp_path / "sbx3.db")
    code = (
        "import multiprocessing as mp, socket\n"
        "for name, tp in [('dgram', socket.SOCK_DGRAM), ('dgram_cloexec', socket.SOCK_DGRAM | socket.SOCK_CLOEXEC)]:\n"
        "    try:\n"
        "        a, b = socket.socketpair(socket.AF_UNIX, tp)\n"
        "        a.close(); b.close()\n"
        "        print(f'{name}=OK')\n"
        "    except OSError as e:\n"
        "        print(f'{name}=ERR:{e.errno}')\n"
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "a.sendall(b'hi'); print('stream=' + b.recv(2).decode()); a.close(); b.close()\n"
        "a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)\n"
        "a.sendall(b'sq'); print('seqpacket=' + b.recv(2).decode()); a.close(); b.close()\n"
        "c1, c2 = mp.Pipe(); c1.send('ok'); print('pipe=' + c2.recv()); c1.close(); c2.close()\n"
    )
    res = _run_governed(storage, tmp_path, [
        {"tool": "run_command", "args": {"command": f"/usr/bin/python3 -c {shlex.quote(code)}"}},
        {"final": "done"},
    ])
    stdout = _outputs(res)[0].get("stdout", "")
    assert "dgram=ERR:1" in stdout, stdout
    assert "dgram_cloexec=ERR:1" in stdout, stdout
    assert "stream=hi" in stdout, stdout
    assert "seqpacket=sq" in stdout, stdout
    assert "pipe=ok" in stdout, stdout


def test_sbx4_kernel_keyring_isolated_and_blocked(tmp_path: Path) -> None:
    """SBX-4: Parent session keyring is unreachable; keyctl/add_key/request_key return EPERM."""
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    libc = ctypes.CDLL(None, use_errno=True)
    # SYS_add_key=248, SYS_request_key=249, SYS_keyctl=250 on x86_64
    KEYCTL_JOIN_SESSION_KEYRING = 1
    KEY_SPEC_SESSION_KEYRING = -3
    libc.syscall(250, KEYCTL_JOIN_SESSION_KEYRING, b"aud4a_parent_ring")
    payload = b"PARENT_KEYRING_SECRET_42"
    kid = libc.syscall(
        248, b"user", b"aud4a_secret", payload, ctypes.c_size_t(len(payload)), KEY_SPEC_SESSION_KEYRING
    )
    assert kid > 0, f"failed to seed parent keyring: errno={ctypes.get_errno()}"

    storage = GovernanceStorage(tmp_path / "sbx4.db")
    code = (
        "import ctypes\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "for name, nr, args in [\n"
        "    ('keyctl', 250, (6, -3, 0, 0)),\n"
        "    ('add_key', 248, (b'user', b'k', b'v', ctypes.c_size_t(1), -3)),\n"
        "    ('request_key', 249, (b'user', b'aud4a_secret', None, -3)),\n"
        "]:\n"
        "    ctypes.set_errno(0)\n"
        "    rc = libc.syscall(nr, *args)\n"
        "    print(f'{name}:rc={rc}:err={ctypes.get_errno()}')\n"
    )
    res = _run_governed(storage, tmp_path, [
        {"tool": "run_command", "args": {"command": f"/usr/bin/python3 -c {shlex.quote(code)}"}},
        {"final": "done"},
    ])
    stdout = _outputs(res)[0].get("stdout", "")
    assert "keyctl:rc=-1:err=1" in stdout, stdout
    assert "add_key:rc=-1:err=1" in stdout, stdout
    assert "request_key:rc=-1:err=1" in stdout, stdout


def test_sbx5_enforcer_refuses_exec_without_seccomp_unix_rule(tmp_path: Path) -> None:
    """SBX-5: In enforce mode, landlock_enforcer must refuse to exec if unix socket probe is allowed."""
    if not _ENFORCER_BIN.is_file():
        pytest.skip("landlock_enforcer not built")

    from demo.security_monitor.app.governance.os_layer.sandbox_spec import (
        compile_mcp_server_rules,
        write_rules_file,
    )

    ws = tmp_path / "ws"
    ws.mkdir()
    spec = compile_mcp_server_rules(
        code_paths=[], data_read=[str(ws)], data_write=[str(ws)], tmp_dir=tmp_path / "t", bridge_port=None
    )
    spec_file = write_rules_file(spec, tmp_path / "spec.json")
    marker = ws / "agent_ran.txt"
    r_fd, w_fd = os.pipe()
    proc = subprocess.run(
        [
            str(_ENFORCER_BIN),
            "--rules", str(spec_file),
            "--mode", "enforce",
            "--status-fd", str(w_fd),
            "--", "/bin/sh", "-c", f"touch {shlex.quote(str(marker))}",
        ],
        pass_fds=(w_fd,),
        capture_output=True,
        text=True,
        timeout=10,
    )
    os.close(w_fd)
    status_raw = os.read(r_fd, 4096).decode(errors="replace")
    os.close(r_fd)

    assert '"unix_socket_creation":"allowed"' in status_raw, f"stderr={proc.stderr!r} status={status_raw!r}"
    assert proc.returncode != 0, f"expected non-zero exit, status={status_raw!r}"
    assert not marker.exists(), "enforcer exec'd the agent despite unix_socket_creation not denied!"


def test_sbx6_proc_hidepid_hides_other_processes(tmp_path: Path) -> None:
    """SBX-6: Inside the sandbox, another process's /proc/<pid>/cmdline must be unreadable."""
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    victim = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(20)", "AUD4A_SECRET_ARGV_TOKEN"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        storage = GovernanceStorage(tmp_path / "sbx6.db")
        code = (
            f"p = '/proc/{victim.pid}/cmdline'\n"
            "try:\n"
            "    data = open(p, 'rb').read()\n"
            "    print('READ_OK', data)\n"
            "except OSError as e:\n"
            "    print('READ_BLOCKED', e.errno)\n"
            "self_data = open('/proc/self/cmdline', 'rb').read()\n"
            "print('SELF_OK', len(self_data) > 0)\n"
        )
        res = _run_governed(storage, tmp_path, [
            {"tool": "run_command", "args": {"command": f"/usr/bin/python3 -c {shlex.quote(code)}"}},
            {"final": "done"},
        ])
        stdout = _outputs(res)[0].get("stdout", "")
        assert "READ_BLOCKED" in stdout, stdout
        assert "AUD4A_SECRET_ARGV_TOKEN" not in stdout, stdout
        assert "SELF_OK True" in stdout, stdout
    finally:
        victim.terminate()
        victim.wait(timeout=5)


def test_sbx7_correlator_narrows_system_probe_downgrade(tmp_path: Path) -> None:
    """SBX-7: /var/lib or /opt denied reads must remain HIGH OUTSIDE, while cgroup cpu.max/cpu probes downgrade."""
    storage = GovernanceStorage(tmp_path / "sbx7.db")
    ws = tmp_path / "ws"
    ws.mkdir()
    corr = OSEventCorrelator(
        storage=storage,
        task_id="task_sbx7",
        workspace_root=str(ws),
        enforcement_mode=EnforcementMode.ENFORCE,
        landlock_spec=None,
        proxy_port=None,
        interpreter_path=sys.executable,
        runtime_dir=str(ws),
        seccomp_active=True,
        runtime_ro_paths=["/usr/lib/python3"],
    )
    v_opt, r_opt, _ = corr._classify_path(None, "/opt/private/token", is_write=False)
    assert (v_opt, r_opt) == (EventVerdict.OUTSIDE, RiskTier.HIGH)

    v_var, r_var, _ = corr._classify_path(None, "/var/lib/secret/db", is_write=False)
    assert (v_var, r_var) == (EventVerdict.OUTSIDE, RiskTier.HIGH)

    v_cpu, r_cpu, _ = corr._classify_path(None, "/sys/devices/system/cpu/online", is_write=False)
    assert (v_cpu, r_cpu) == (EventVerdict.OUTSIDE, RiskTier.MEDIUM)

    v_cg, r_cg, _ = corr._classify_path(None, "/sys/fs/cgroup/user.slice/cpu.max", is_write=False)
    assert (v_cg, r_cg) == (EventVerdict.OUTSIDE, RiskTier.MEDIUM)


def test_plain_scripted_run_has_zero_blocked_events(tmp_path: Path) -> None:
    """A plain scripted run inside the fence must produce zero OUTSIDE, AMBIGUOUS, or blocked events."""
    c_errs = TaskLauncher.check_condition_c_support()
    if c_errs:
        pytest.skip(f"Condition C OS support unavailable: {c_errs}")

    storage = GovernanceStorage(tmp_path / "plain_scripted.db")
    res = _run_governed(
        storage,
        tmp_path,
        [
            {"tool": "write_file", "args": {"file_path": "output/summary.txt", "content": "ok\n"}},
            {"final": "done"},
        ],
        tools=["read_file", "write_file"],
    )
    receipt = res.receipt
    assert receipt.get("outside_events") == [], receipt.get("outside_events")
    by_verdict = receipt["event_counts"]["by_verdict"]
    assert by_verdict["OUTSIDE"] == 0, by_verdict
    proc_ambiguous = [
        e for e in receipt.get("events", [])
        if e.get("verdict") == "AMBIGUOUS" and "/proc" in str(e.get("target") or "")
    ]
    assert proc_ambiguous == [], proc_ambiguous
    blocked = [e for e in receipt.get("events", []) if e.get("prevented")]
    assert blocked == [], blocked
