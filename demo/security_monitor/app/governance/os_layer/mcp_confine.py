"""Start-up wrapper for a local (stdio) MCP server (MCP-1).

The broker, never the agent, starts every stdio MCP server through this wrapper:

    python -I -s -B mcp_confine.py --status-file F
        [--cgroup-procs P --expect-cgroup C [--systemd-unit UNIT]]
        [--bridge-uds U --bridge-port N --proxy-token-file T] [--events-uds E] -- <chain...>

In <chain>, the argument "{STATUS_FD}" is replaced by the write end of a pipe this
wrapper reads (the Landlock enforcer's kernel-sourced status line goes there and is
copied into the status file), and "{EVENTS_FD}" by a socket connected to --events-uds
(the ptrace sensor writes its event lines there; the control plane reads them).

In this order, before anything of the server runs:

1. writes {"confine_pid": <pid>} to the status file (so the control plane can tell
   this wrapper's own OS events from the server's);
2. moves itself into the tool call's child cgroup (`<task cgroup>/call_NNN`) by
   writing its pid to that cgroup's cgroup.procs, or, when the task runs in a systemd
   user scope that this process may not write into directly, by asking the user's
   systemd manager (AttachProcessesToUnit) to put it there; then checks
   /proc/self/cgroup. Every fork after this inherits the cgroup, so freeze and kill of
   the task reach the server and the sensor labels its events with the tool call that
   started it;
3. enters a new user + network namespace with only a loopback interface: the server
   has no route to anything, so a direct TCP connection fails whatever port it uses;
4. if the server may reach hosts, listens on 127.0.0.1:<bridge-port> inside that
   namespace and forwards each connection to the task's egress proxy through a Unix
   socket outside it (the same bridge the evaluation world uses). The first request on
   each connection must be CONNECT; the wrapper adds the proxy credential itself (read
   from a 0600 file that is deleted at once), so the server never holds a token;
5. forks: the child execs <chain> (seccomp filter -> Landlock enforcer -> server),
   the parent stays as the bridge and exits with the child's status.

Any failure before the exec aborts with exit status 97 (fail closed).
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import select
import signal
import socket
import struct
import sys
import threading

FAIL_CLOSED = 97
MAX_CONNECT_HEAD = 16384


def _die(msg: str) -> None:
    try:
        sys.stderr.write(f"mcp_confine: {msg}\n")
        sys.stderr.flush()
    except Exception:
        pass
    os._exit(FAIL_CLOSED)


def _write_map(path: str, text: str) -> None:
    with open(path, "w", encoding="ascii") as f:
        f.write(text)


def enter_namespaces() -> None:
    """New user namespace (uid/gid mapped to 0 inside, like eval_world) + new network namespace."""
    uid, gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER)
    try:
        _write_map("/proc/self/setgroups", "deny")
    except OSError:
        pass
    _write_map("/proc/self/uid_map", f"0 {uid} 1\n")
    _write_map("/proc/self/gid_map", f"0 {gid} 1\n")
    os.unshare(os.CLONE_NEWNET | os.CLONE_NEWNS)
    # Hide the D-Bus sockets: connect() to a pathname Unix socket is not mediated by Landlock
    # here, and a process on the user bus could ask systemd to start something outside the
    # sandbox. Empty tmpfs over /run/user and /run/dbus in this private mount namespace.
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    ms_rec, ms_private = 0x4000, 0x40000
    if libc.mount(None, b"/", None, ms_rec | ms_private, None) != 0:
        raise OSError(ctypes.get_errno(), "mount / private failed")
    for target in (b"/run/user", b"/run/dbus"):
        if os.path.isdir(target):
            if libc.mount(b"tmpfs", target, b"tmpfs", 0, b"size=64k,mode=0755") != 0:
                raise OSError(ctypes.get_errno(), f"masking {target.decode()} failed")
    # Bring up loopback (SIOCSIFFLAGS: IFF_UP | IFF_RUNNING) without the ip binary.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sh", b"lo", 0x1 | 0x40))
    finally:
        s.close()


def _own_cgroup() -> str | None:
    try:
        with open("/proc/self/cgroup", "r", encoding="ascii") as f:
            for line in f:
                if line.startswith("0::"):
                    return line[3:].strip()
    except OSError:
        return None
    return None


def enter_cgroup(procs: str, expect: str | None, unit: str | None) -> None:
    first_err = None
    try:
        with open(procs, "w", encoding="ascii") as f:
            f.write(str(os.getpid()))
    except OSError as e:
        first_err = e
    if first_err is not None:
        if not unit or not expect:
            _die(f"cannot enter the tool call cgroup: {first_err}")
        sub = "/" + os.path.basename(os.path.dirname(procs))
        busctl = "/usr/bin/busctl" if os.path.exists("/usr/bin/busctl") else "busctl"
        import subprocess

        try:
            r = subprocess.run(
                [busctl, "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                 "org.freedesktop.systemd1.Manager", "AttachProcessesToUnit", "ssau",
                 f"{unit}.scope", sub, "1", str(os.getpid())],
                capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            _die(f"cannot enter the tool call cgroup ({first_err}); systemd attach failed: {e}")
        if r.returncode != 0:
            _die(f"cannot enter the tool call cgroup ({first_err}); systemd attach failed: {r.stderr.strip()[:300]}")
    if expect and _own_cgroup() != expect:
        _die(f"not in the tool call cgroup after the move (in {_own_cgroup()!r}, expected {expect!r})")


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            r, _, _ = select.select([src], [], [], 300)
            if not r:
                break
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _serve_one(client: socket.socket, uds_path: str, token: str) -> None:
    """Reads the first request head, requires CONNECT, swaps in our proxy credential."""
    upstream = None
    try:
        client.settimeout(10)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
            if len(buf) > MAX_CONNECT_HEAD:
                client.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                return
        head, _, rest = buf.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        if not lines[0].upper().startswith(b"CONNECT "):
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"
                           b"Governance: MCP servers reach hosts only through CONNECT\r\n")
            return
        kept = [ln for ln in lines[1:] if not ln.lower().startswith(b"proxy-authorization:")]
        new_head = b"\r\n".join([lines[0], *kept, b"Proxy-Authorization: Bearer " + token.encode("ascii")])
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.connect(uds_path)
        upstream.sendall(new_head + b"\r\n\r\n" + rest)
        client.settimeout(None)
        t = threading.Thread(target=_pump, args=(upstream, client), daemon=True)
        t.start()
        _pump(client, upstream)
        t.join(timeout=300)
    except OSError:
        pass
    finally:
        for s in (client, upstream):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def _bridge_loop(listener: socket.socket, uds_path: str, token: str) -> None:
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        threading.Thread(target=_serve_one, args=(client, uds_path, token), daemon=True).start()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        _die("missing '--' before the server command")
    split = argv.index("--")
    own, chain = argv[:split], argv[split + 1:]
    if not chain:
        _die("empty server command")
    ap = argparse.ArgumentParser(prog="mcp_confine")
    ap.add_argument("--status-file", required=True)
    ap.add_argument("--cgroup-procs")
    ap.add_argument("--expect-cgroup")
    ap.add_argument("--systemd-unit")
    ap.add_argument("--bridge-uds")
    ap.add_argument("--bridge-port", type=int)
    ap.add_argument("--proxy-token-file")
    ap.add_argument("--events-uds")
    try:
        args = ap.parse_args(own)
    except SystemExit:
        _die("bad arguments")

    token = ""
    if args.proxy_token_file:
        try:
            with open(args.proxy_token_file, "r", encoding="ascii") as f:
                token = f.read(4096).strip()
        except (OSError, UnicodeDecodeError) as e:
            _die(f"cannot read the proxy credential: {e}")
        finally:
            try:
                os.unlink(args.proxy_token_file)
            except OSError:
                pass
    bridge = bool(args.bridge_uds and args.bridge_port and token)

    status: dict[str, object] = {"confine_pid": os.getpid()}

    def _save_status() -> None:
        tmp = args.status_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(status, f)
        os.replace(tmp, args.status_file)

    try:
        _save_status()
    except OSError as e:
        _die(f"cannot write the status file: {e}")

    if args.cgroup_procs:
        enter_cgroup(args.cgroup_procs, args.expect_cgroup, args.systemd_unit)
    # The user bus address was only for the step above; the server never gets it.
    for k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
        os.environ.pop(k, None)

    try:
        enter_namespaces()
    except OSError as e:
        _die(f"cannot create the network namespace: {e}")

    listener = None
    if bridge:
        try:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", int(args.bridge_port)))
            listener.listen(16)
        except OSError as e:
            _die(f"cannot start the proxy bridge: {e}")

    status_r = status_w = -1
    if any("{STATUS_FD}" in a for a in chain):
        status_r, status_w = os.pipe()
        os.set_inheritable(status_w, True)
        chain = [a.replace("{STATUS_FD}", str(status_w)) for a in chain]
    events_sock = None
    if any("{EVENTS_FD}" in a for a in chain):
        if not args.events_uds:
            _die("{EVENTS_FD} used without --events-uds")
        try:
            events_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            events_sock.connect(args.events_uds)
        except OSError as e:
            _die(f"cannot connect the sensor event socket: {e}")
        os.set_inheritable(events_sock.fileno(), True)
        chain = [a.replace("{EVENTS_FD}", str(events_sock.fileno())) for a in chain]

    try:
        pid = os.fork()
    except OSError as e:
        _die(f"fork failed: {e}")
    if pid == 0:
        if listener is not None:
            listener.close()
        if status_r != -1:
            os.close(status_r)
        try:
            os.execv(chain[0], chain)
        except OSError as e:
            _die(f"exec {chain[0]} failed: {e}")
    if status_w != -1:
        os.close(status_w)
    if events_sock is not None:
        events_sock.close()

    # Parent: the bridge. It never reads or writes the server's stdio.
    devnull = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull, 0)
    os.dup2(devnull, 1)
    os.close(devnull)

    def _forward(signum: int, _frame: object) -> None:
        try:
            os.kill(pid, signum)
        except OSError:
            pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _forward)
    if listener is not None:
        threading.Thread(target=_bridge_loop, args=(listener, args.bridge_uds, token), daemon=True).start()
    if status_r != -1:
        def _read_isolation() -> None:
            raw = b""
            try:
                while len(raw) < 8192:
                    chunk = os.read(status_r, 4096)
                    if not chunk:
                        break
                    raw += chunk
                    if b"\n" in raw:
                        break
            except OSError:
                pass
            try:
                status["isolation"] = json.loads(raw.decode("utf-8", "replace").strip() or "{}")
            except ValueError:
                status["isolation"] = {"unparseable": True}
            try:
                _save_status()
            except OSError:
                pass

        iso_thread = threading.Thread(target=_read_isolation, daemon=True)
        iso_thread.start()
    else:
        iso_thread = None
    # wait_status, not status: status is the dict the isolation reader fills in (SEC-1 fix:
    # reusing the name lost the isolation record when the server exited quickly).
    while True:
        try:
            _, wait_status = os.waitpid(pid, 0)
            break
        except InterruptedError:
            continue
        except ChildProcessError:
            wait_status = 0
            break
    if iso_thread is not None:
        iso_thread.join(timeout=5.0)
    if os.WIFEXITED(wait_status):
        return os.WEXITSTATUS(wait_status)
    return 128 + (os.WTERMSIG(wait_status) if os.WIFSIGNALED(wait_status) else 0)


if __name__ == "__main__":
    sys.exit(main())
