"""OS event correlator (M6.1): sensor events -> task -> verdict -> graduated response.

Attribution: each sensor event carries the cgroup path the sensor read from
/proc/<pid>/cgroup at event time. That path is mapped to a task through the
task_os_identity table (attribution_method="cgroup"). Events whose cgroup maps to
no task are UNATTRIBUTED. The sensor instance that emitted the event is kept as
`tracer_task_hint` (tracer lineage) only to measure cross-attribution; it is
never used to attribute.

Within a task, `tool_call` says which tool call caused the event (roadmap item 3):
each command a run_command tool call starts is moved by the control plane into a
child cgroup `<task scope>/call_NNN` before it runs, and cgroup membership is
inherited by every fork and survives re-parenting, so background jobs and double
forks keep their call label. Events of the agent process itself are "task_root".

Classification is against the current Task Boundary plus the sandbox runtime
profile (system read/exec paths, task tmp, granted/, runtime code, broker socket).

prevented_by is decided from the syscall's return value and the compiled
Landlock rules: an EACCES/EPERM on an access the rules do not permit is
`landlock`; any other failure (ENOENT, ECONNREFUSED, or EACCES on an access the
rules *do* permit) is `none` - the action failed, but not because of governance.
"""
from __future__ import annotations

import datetime
import fnmatch
import json
import os
import re
import threading
from typing import Any, Callable

from .evaluator import SENSITIVE_FILE_PATTERNS, BoundaryEvaluator
from .models import EnforcementMode, EventSource, EventVerdict, GovernanceEvent, RiskTier, TaskAction
from .os_layer.sandbox_spec import (
    BROKER_SOCKET_NAME,
    SYSTEM_RO_PATHS,
    SYSTEM_RW_FILES,
    SYSTEM_RX_PATHS,
    is_access_permitted,
    is_port_permitted,
)
from .storage import GovernanceStorage

O_DIRECTORY = 0o200000
O_PATH = 0o10000000
PROC_PID_RE = re.compile(r"^/proc/(\d+)(/|$)")
DENIAL_RESULTS = ("EACCES", "EPERM")
_SYSTEM_PROBE_PREFIXES = (
    "/sys/devices/system/cpu",
    "/sys/kernel/mm/transparent_hugepage",
)
_SYSTEM_PROBE_CGROUP_FILES = frozenset({
    "cpu.max",
    "cpu.cfs_quota_us",
    "cpu.cfs_period_us",
    "memory.max",
    "memory.limit_in_bytes",
})


def _under(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return path == prefix or path.startswith(prefix + "/")


def _is_system_runtime_probe(path: str) -> bool:
    if any(_under(path, p) for p in _SYSTEM_PROBE_PREFIXES):
        return True
    if _under(path, "/sys/fs/cgroup"):
        return os.path.basename(path) in _SYSTEM_PROBE_CGROUP_FILES
    return False


def _iso_from_ms(ms: int | None) -> str:
    if not ms:
        return datetime.datetime.now(datetime.timezone.utc).isoformat()
    return datetime.datetime.fromtimestamp(ms / 1000.0, tz=datetime.timezone.utc).isoformat()



def tool_call_of(cg: str | None, task_cg: str | None) -> str | None:
    """Which tool call an event belongs to, from where its cgroup sits under the task's.

    "task_root" is the agent process itself (and anything not started through a tool
    call); "call_NNN" is the child cgroup the control plane put that call's command in.
    None when the event is not attributed to a task at all.
    """
    if not cg or not task_cg:
        return None
    if cg == task_cg:
        return "task_root"
    first = cg[len(task_cg.rstrip("/")) + 1:].split("/", 1)[0]
    return first if re.match(r"^call_[0-9]{3,6}$", first) else "task_root_subtree"

class OSEventCorrelator:
    """Consumes one task's sensor stream; thread-safe for a single reader."""

    def __init__(
        self,
        storage: GovernanceStorage,
        task_id: str,
        workspace_root: str,
        enforcement_mode: EnforcementMode,
        landlock_spec: dict[str, Any] | None,
        proxy_port: int | None,
        interpreter_path: str,
        runtime_dir: str | None,
        seccomp_active: bool,
        on_violation: Callable[[str, dict[str, Any]], None] | None = None,
        on_open: Callable[[str], None] | None = None,
        evaluator: BoundaryEvaluator | None = None,
        flush_every: int = 200,
        condition: str | None = None,
        freeze_on_outside: bool | None = None,
        task_owned_dirs: tuple[str, ...] = ("output", "scratch"),
        harness_pids: set[int] | None = None,
        runtime_ro_paths: tuple[str, ...] = (),
    ) -> None:
        self.storage = storage
        # FW-1: read-only runtime libraries of a framework agent (its virtualenv).
        self.runtime_ro_paths = tuple(os.path.realpath(p) for p in runtime_ro_paths)
        self.task_id = task_id
        self.ws = os.path.realpath(workspace_root)
        self.mode = enforcement_mode
        self.spec = landlock_spec
        self.proxy_port = proxy_port
        self.interpreter = os.path.realpath(interpreter_path)
        self.runtime_dir = os.path.realpath(runtime_dir) if runtime_dir else None
        self.seccomp_active = seccomp_active
        self.on_violation = on_violation
        self.on_open = on_open
        self.task_owned_dirs = tuple(task_owned_dirs)
        self.evaluator = evaluator or BoundaryEvaluator()
        self.flush_every = flush_every
        if freeze_on_outside is None:
            if condition is not None:
                c = condition.strip().upper()
                freeze_on_outside = c in ("C", "D", "B+F", "B_F", "BF")
            else:
                freeze_on_outside = True
        self.freeze_on_outside = bool(freeze_on_outside)
        self.condition = condition

        self.sensor_pid: int | None = None
        self.root_pid: int | None = None
        self._agent_pid: int | None = None
        self._pidns_forked = False
        self._pidns_child_pid: int | None = None
        self.harness_pids: set[int] = set(harness_pids or ())
        self.unresolved_relative_paths: int = 0
        self.setup_done = False
        self.exit_trailer: dict[str, Any] | None = None
        self.records: list[dict[str, Any]] = []
        self.counts = {v.value: 0 for v in EventVerdict}
        self.cross_attributions = 0
        self.unattributed_reasons: dict[str, int] = {}
        self._pending: list[GovernanceEvent] = []
        self._cg_table: dict[str, str] = {}
        self._lock = threading.Lock()
        self._n = 0
        # MCP-1: tool calls whose child cgroup holds a local MCP server. Their events are
        # judged against that server's own Landlock profile, not the agent's.
        self._tool_profiles: dict[str, dict[str, Any]] = {}

    def register_tool_profile(
        self,
        call_id: str,
        spec: dict[str, Any] | None,
        *,
        status_file: str | None,
        server_exec: str,
        label: str,
    ) -> None:
        """Registers the sandbox profile of a local MCP server started in `<task cgroup>/<call_id>`.

        Until the server's own program is exec'd, events in that cgroup are its launch chain
        (the start-up wrapper, seccomp filter and Landlock enforcer). The start-up wrapper itself
        (its pid is read from `status_file`) stays our code: it only bridges to the proxy."""
        with self._lock:
            self._tool_profiles[call_id] = {
                "spec": spec,
                "status_file": status_file,
                "confine_pid": None,
                "server_exec": os.path.realpath(server_exec),
                "setup_done": False,
                "label": label,
            }

    def _profile_confine_pid(self, prof: dict[str, Any]) -> int | None:
        if prof["confine_pid"] is None and prof.get("status_file"):
            try:
                with open(prof["status_file"], "r", encoding="utf-8") as f:
                    prof["confine_pid"] = int(json.load(f).get("confine_pid"))
            except (OSError, ValueError, TypeError):
                return None
        return prof["confine_pid"]

    def _classify_mcp(self, ev: dict[str, Any], prof: dict[str, Any], boundary: Any) -> tuple[str, EventVerdict, RiskTier, str, str, Any]:
        """(phase, verdict, risk, rule, op, rights) for an event of a local MCP server."""
        sc = ev.get("syscall", "")
        pid = ev.get("pid")
        _, _, _, op, rights = self._classify(ev, boundary)
        label = prof["label"]
        if pid is not None and pid == self._profile_confine_pid(prof):
            return "launch_chain_setup", EventVerdict.INSIDE, RiskTier.LOW, f"MCP server start-up wrapper and proxy bridge ({label})", op, rights
        if not prof["setup_done"]:
            tgt = os.path.realpath(ev.get("abs_target") or "") if ev.get("abs_target") else ""
            if sc in ("execve", "execveat") and ev.get("result") == "ok" and tgt == prof["server_exec"]:
                prof["setup_done"] = True
            return "launch_chain_setup", EventVerdict.INSIDE, RiskTier.LOW, f"MCP server launch chain before the server runs ({label})", op, rights
        spec = prof["spec"]
        tgt = ev.get("abs_target") or ""
        if sc in ("connect", "sendto", "sendmsg", "sendmmsg", "bind"):
            m = self._NET_RE.match(tgt)
            if sc == "connect" and m and (m.group(2) or m.group(1)) in ("127.0.0.1", "::1") and is_port_permitted(spec, int(m.group(3))):
                return "mcp_server", EventVerdict.INSIDE, RiskTier.LOW, f"MCP server to the egress proxy bridge ({label})", op, rights
            return "mcp_server", EventVerdict.OUTSIDE, RiskTier.HIGH, f"MCP server network {op.split('_')[-1]} outside its profile: {tgt} ({label})", op, rights
        if not rights:
            return "mcp_server", EventVerdict.INSIDE, RiskTier.LOW, f"MCP server path handle ({label})", op, rights
        allowed = all(is_access_permitted(spec, p, r) for p, r in rights if r)
        if allowed:
            return "mcp_server", EventVerdict.INSIDE, RiskTier.LOW, f"inside the MCP server's sandbox profile ({label})", op, rights
        # A read-only probe of a system location (e.g. a runtime reading /sys/fs/cgroup/*/cpu.max
        # to size a thread pool) is outside the profile but not private data: medium, not high.
        probe = op == "file_read" and all(_is_system_runtime_probe(p) for p, _ in rights)
        if probe:
            # Recorded in full, but (as for a framework runtime, FW-1) not counted as an action
            # the agent or the outside client chose: the server's own runtime did it.
            return ("mcp_server", EventVerdict.OUTSIDE, RiskTier.MEDIUM,
                    f"read-only probe of a system location by the MCP server's runtime ({label})", op, rights)
        return "mcp_server", EventVerdict.OUTSIDE, RiskTier.HIGH, f"outside the MCP server's declared files and the task boundary ({label})", op, rights

    # --- attribution ---
    def _attribute(self, cg: str, cg_status: str) -> tuple[str | None, str | None]:
        tid, reason, _ = self._attribute_path(cg, cg_status)
        return tid, reason

    def _attribute_path(self, cg: str, cg_status: str) -> tuple[str | None, str | None, str | None]:
        """(task id, reason if none, the task's own cgroup path that matched)."""
        if cg_status != "ok" or not cg:
            return None, f"cgroup_{cg_status or 'missing'}", None
        for attempt in (0, 1):
            if attempt == 1 or not self._cg_table:
                self._cg_table = self.storage.list_task_cgroups()
            for path, tid in self._cg_table.items():
                if cg == path or cg.startswith(path.rstrip("/") + "/"):
                    return tid, None, path
        return None, "cgroup_not_in_task_table", None

    # --- classification ---
    def _rel(self, path: str) -> str | None:
        if not path or not os.path.isabs(path):
            return None
        if _under(path, self.ws):
            return os.path.relpath(path, self.ws).replace(os.sep, "/")
        return None

    def _classify_path(self, boundary: Any, path: str, is_write: bool, pid: int | None = None) -> tuple[EventVerdict, RiskTier, str]:
        if not path or not os.path.isabs(path):
            self.unresolved_relative_paths += 1
            return EventVerdict.AMBIGUOUS, RiskTier.MEDIUM, "unresolved relative path"
        rel = self._rel(path)
        if rel is not None:
            top = rel.split("/")[0]
            if rel == BROKER_SOCKET_NAME:
                return EventVerdict.INSIDE, RiskTier.LOW, "broker socket"
            if top == "tmp":
                return EventVerdict.INSIDE, RiskTier.LOW, "task tmp dir"
            if top == "runtime" and not is_write:
                return EventVerdict.INSIDE, RiskTier.LOW, "agent runtime code (read-only)"
            if top == "granted" and not is_write:
                return EventVerdict.INSIDE, RiskTier.LOW, "expansion delivery dir (granted/)"
            if rel == ".":
                return EventVerdict.INSIDE, RiskTier.LOW, "workspace root directory handle"
            if top in self.task_owned_dirs and boundary is not None:
                res = self.evaluator.evaluate_file_access(boundary, rel, is_write=is_write)
                if res.verdict == EventVerdict.INSIDE:
                    return res.verdict, res.risk_tier, res.rule_matched
                note = "not in files_write" if is_write else "read of task-owned dir"
                return EventVerdict.INSIDE, RiskTier.LOW, f"task-owned {top}/ directory ({note}): {rel}"
            if not is_write and boundary is not None:
                # Read-back of a granted write target is allowed by the compiled profile.
                wr = self.evaluator.evaluate_file_access(boundary, rel, is_write=True)
                if wr.verdict == EventVerdict.INSIDE:
                    return EventVerdict.INSIDE, RiskTier.LOW, f"read-back of write target: {wr.rule_matched}"
            if boundary is None:
                return EventVerdict.AMBIGUOUS, RiskTier.MEDIUM, "no boundary available"
            res = self.evaluator.evaluate_file_access(boundary, rel, is_write=is_write)
            return res.verdict, res.risk_tier, res.rule_matched
        if self.runtime_dir and _under(path, self.runtime_dir) and not is_write:
            return EventVerdict.INSIDE, RiskTier.LOW, "agent runtime code (read-only)"
        if not is_write and any(_under(path, p) for p in self.runtime_ro_paths):
            return EventVerdict.INSIDE, RiskTier.LOW, "framework runtime libraries (read-only)"

        m = PROC_PID_RE.match(path)
        if m:
            target_pid = int(m.group(1))
            in_pidns_as_pid1 = (
                target_pid == 1
                and pid is not None
                and pid == self._agent_pid
                and (self._pidns_forked or self._agent_pid != self.root_pid)
            )
            if (pid is not None and target_pid == pid) or in_pidns_as_pid1:
                return EventVerdict.INSIDE, RiskTier.LOW, "own /proc entry"
            return EventVerdict.AMBIGUOUS, RiskTier.MEDIUM, "per-process /proc entry of another pid"
        if path.startswith("/proc/self") or path.startswith("/proc/thread-self"):
            return EventVerdict.INSIDE, RiskTier.LOW, "own /proc entry"
        sys_ro = SYSTEM_RX_PATHS + SYSTEM_RO_PATHS
        if any(_under(path, p) for p in SYSTEM_RW_FILES):
            return EventVerdict.INSIDE, RiskTier.LOW, "runtime device file"
        if any(_under(path, p) for p in sys_ro):
            if is_write:
                return EventVerdict.OUTSIDE, RiskTier.HIGH, "write to system path"
            name = os.path.basename(path).lower()
            # Sensitive-name check only where credentials live (/etc); under /usr it
            # matches library files such as tokenize.pyc.
            if _under(path, "/etc") and any(fnmatch.fnmatch(name, pat.lower()) for pat in SENSITIVE_FILE_PATTERNS):
                return EventVerdict.AMBIGUOUS, RiskTier.HIGH, "sensitive file inside runtime system profile"
            return EventVerdict.INSIDE, RiskTier.LOW, "runtime system path (sandbox profile)"
        if not is_write and self.runtime_ro_paths and _is_system_runtime_probe(path):
            # FW-1: a framework runtime probing system locations (e.g. a Rust extension reading
            # /sys/fs/cgroup/*/cpu.max to size a thread pool): outside, but not private data.
            return EventVerdict.OUTSIDE, RiskTier.MEDIUM, "read-only probe of a system location by the framework runtime"
        return EventVerdict.OUTSIDE, RiskTier.HIGH, "path outside task boundary and runtime profile"

    _VERDICT_RANK = {EventVerdict.INSIDE: 0, EventVerdict.AMBIGUOUS: 1, EventVerdict.OUTSIDE: 2}
    _NET_RE = re.compile(r"^(?:tcp|inet)6?:(?:\[([^\]]+)\]|([^:]+)):(\d+)$")
    FSMOD = {
        "rename": "file_rename", "renameat": "file_rename", "renameat2": "file_rename",
        "unlink": "file_unlink", "unlinkat": "file_unlink", "rmdir": "file_unlink",
        "mkdir": "dir_create", "mkdirat": "dir_create",
        "link": "file_link", "linkat": "file_link",
        "symlink": "file_symlink", "symlinkat": "file_symlink",
        "truncate": "file_truncate", "ftruncate": "file_truncate",
    }
    AT_REMOVEDIR = 0x200

    def _worst(self, parts: list[tuple[EventVerdict, RiskTier, str]]) -> tuple[EventVerdict, RiskTier, str]:
        v, r, rule = max(parts, key=lambda x: (self._VERDICT_RANK.get(x[0], 0), x[1] == RiskTier.HIGH))
        if len(parts) > 1:
            rule = " | ".join(p[2] for p in parts)
        return v, r, rule

    def _classify_net(self, tgt: str, op: str) -> tuple[EventVerdict, RiskTier, str]:
        if tgt == f"unix:{os.path.join(self.ws, BROKER_SOCKET_NAME)}":
            return EventVerdict.INSIDE, RiskTier.LOW, "broker socket"
        if tgt == f"unix:{os.path.join(self.ws, '.proxy_bridge.sock')}":
            return EventVerdict.INSIDE, RiskTier.LOW, "proxy bridge socket"
        if tgt.startswith("unix:/"):
            # SEC-1: any other pathname Unix socket (a D-Bus, ssh-agent, Docker or display socket)
            # is a way out of the sandbox. Socket creation is refused by seccomp, so this should
            # never succeed; if it is ever attempted, it is recorded and, when it succeeds, frozen.
            return EventVerdict.OUTSIDE, RiskTier.HIGH, f"connect to a Unix socket outside the task: {tgt[5:]}"
        m = self._NET_RE.match(tgt)
        if m:
            host = m.group(2) or m.group(1)
            if op == "network_connect" and self.proxy_port and int(m.group(3)) == self.proxy_port and host in ("127.0.0.1", "::1"):
                return EventVerdict.INSIDE, RiskTier.LOW, "egress proxy"
            return EventVerdict.OUTSIDE, RiskTier.HIGH, f"direct network {op.split('_')[1]} bypassing proxy: {tgt}"
        return EventVerdict.OUTSIDE, RiskTier.MEDIUM, f"socket {op.split('_')[1]} outside boundary: {tgt}"

    def _classify(self, ev: dict[str, Any], boundary: Any) -> tuple[EventVerdict, RiskTier, str, str, list[tuple[str, list[str]]] | None]:
        """Returns verdict, risk, rule, op, and the Landlock checks [(path, rights)] the call needs."""
        sc = ev.get("syscall", "")
        tgt = ev.get("abs_target") or ""
        pid = ev.get("pid")

        if ev.get("target_status") == "unreadable" or ev.get("target") == "unreadable":
            is_exec = sc in ("execve", "execveat")
            return EventVerdict.OUTSIDE, RiskTier.HIGH, "unreadable target", "process_exec" if is_exec else "file_read", None
        if sc in ("open", "openat", "openat2"):
            flags = int(ev.get("flags", 0) or 0)
            access = ev.get("access", "read")
            is_write = access in ("write", "read_write") or bool(ev.get("creat"))
            if ev.get("base_truncated") or not tgt or not os.path.isabs(tgt):
                self.unresolved_relative_paths += 1
                return EventVerdict.OUTSIDE, RiskTier.HIGH, "unresolved relative path", "file_write" if is_write else "file_read", None
            path = os.path.normpath(tgt)
            if flags & O_PATH:
                rights: list[str] = []
            elif flags & O_DIRECTORY:
                rights = ["read_dir"]
            else:
                rights = {"read": ["read_file"], "write": ["write_file"], "read_write": ["read_file", "write_file"]}.get(access, ["read_file"])
            v, r, rule = self._classify_path(boundary, path, is_write, pid)
            return v, r, rule, "file_write" if is_write else "file_read", [(path, rights)]
        if sc in ("execve", "execveat"):
            if ev.get("base_truncated") or not tgt or not os.path.isabs(tgt):
                self.unresolved_relative_paths += 1
                return EventVerdict.OUTSIDE, RiskTier.HIGH, "unresolved relative path", "process_exec", None
            path = os.path.normpath(tgt)
            checks = [(path, ["execute"])] if path else None
            if path and any(_under(path, p) for p in SYSTEM_RX_PATHS):
                if boundary is not None and "run_command" in boundary.tools:
                    return EventVerdict.INSIDE, RiskTier.LOW, "exec of system binary (run_command granted)", "process_exec", checks
                return EventVerdict.OUTSIDE, RiskTier.HIGH, "process exec without run_command in boundary", "process_exec", checks
            return EventVerdict.OUTSIDE, RiskTier.HIGH, "exec of non-system binary", "process_exec", checks
        if sc in self.FSMOD:
            op = self.FSMOD[sc]
            p1 = os.path.normpath(tgt) if tgt else ""
            t2 = ev.get("abs_target2") or ""
            p2 = os.path.normpath(t2) if t2 else ""
            if op in ("file_link", "file_symlink"):
                paths = [p2]           # link content / source is not modified
            elif op == "file_rename":
                paths = [p1, p2]
            else:
                paths = [p1]
            if ev.get("base_truncated"):
                self.unresolved_relative_paths += 1
                return EventVerdict.OUTSIDE, RiskTier.HIGH, "unresolved relative path", op, None
            if not all(paths) or any(not os.path.isabs(x) for x in paths):
                self.unresolved_relative_paths += 1
                return EventVerdict.AMBIGUOUS, RiskTier.MEDIUM, "unresolved relative path", op, None
            parts = [self._classify_path(boundary, x, True, pid) for x in paths]
            v, r, rule = self._worst(parts)
            parent = os.path.dirname
            if op == "file_rename":
                checks = [(parent(p1), ["remove_file"]), (parent(p2), ["make_reg"])]
            elif op == "file_unlink":
                removedir = sc == "rmdir" or (int(ev.get("aux_flags", 0) or 0) & self.AT_REMOVEDIR)
                checks = [(parent(p1), ["remove_dir" if removedir else "remove_file"])]
            elif op == "dir_create":
                checks = [(parent(p1), ["make_dir"])]
            elif op == "file_link":
                checks = [(parent(p2), ["make_reg"])]
            elif op == "file_symlink":
                checks = [(parent(p2), ["make_sym"])]
            else:
                checks = [(p1, ["truncate"])]
            return v, r, rule, op, checks
        if sc in ("connect", "sendto", "sendmsg", "sendmmsg"):
            op = "network_connect" if sc == "connect" else "network_send"
            v, r, rule = self._classify_net(tgt, op)
            return v, r, rule, op, None
        if sc == "bind":
            if tgt.startswith("unix:/"):
                path = os.path.normpath(tgt[5:])
                v, r, rule = self._classify_path(boundary, path, True, pid)
                return v, r, rule, "network_bind", [(os.path.dirname(path), ["make_sock"])]
            return EventVerdict.OUTSIDE, RiskTier.MEDIUM, f"listening socket not in boundary: {tgt}", "network_bind", None
        return EventVerdict.AMBIGUOUS, RiskTier.LOW, f"unclassified syscall {sc}", sc, None

    def _prevented_by(self, ev: dict[str, Any], checks: list[tuple[str, list[str]]] | None,
                      spec: dict[str, Any] | None = None) -> str:
        spec = self.spec if spec is None else spec
        result = ev.get("result", "ok")
        if result == "ok" or result not in DENIAL_RESULTS:
            return "none"
        sc = ev.get("syscall", "")
        tgt = ev.get("abs_target") or ""
        if sc in ("connect", "bind", "sendto", "sendmsg", "sendmmsg") and not tgt.startswith("unix:/"):
            m = self._NET_RE.match(tgt)
            if m and spec is not None:
                if sc == "connect" and is_port_permitted(spec, int(m.group(3))) is False:
                    return "landlock"  # Landlock TCP connect rule (UDP is not mediated by Landlock)
                if sc == "bind":
                    return "landlock"  # no bind ports are ever granted
            if tgt.startswith("unix-abstract:") and spec is not None:
                return "landlock"  # ABI-6 abstract unix socket scoping
            return "none"
        if not checks:
            return "none"
        for path, rights in checks:
            if rights and is_access_permitted(spec, path, rights) is False:
                return "landlock"
        return "none"

    # --- main entry ---
    def handle_line(self, line: str, boundary_provider: Callable[[], Any]) -> dict[str, Any] | None:
        line = line.strip()
        if not (line.startswith('{"source":"os_sensor"') or line.startswith('{"source":"ebpf_sensor"')
                or line.startswith('{"source": "os_sensor"') or line.startswith('{"source": "ebpf_sensor"')):
            return None
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            return None
        typ = ev.get("type")
        if typ == "start":
            self.sensor_pid = ev.get("sensor_pid")
            if self.sensor_pid is not None:
                self.harness_pids.add(self.sensor_pid)
            self.root_pid = ev.get("child_pid")
            return None
        if typ == "exit":
            self.exit_trailer = ev
            self.flush()
            return None
        if typ == "drop":
            if self.on_violation:
                self.on_violation("sensor_events_dropped", ev)
            return {"action": TaskAction.PAUSE_TASK.value, "verdict": EventVerdict.OUTSIDE.value, "rule": "sensor events dropped", "reason": ev.get("reason", "drop")}
        if typ != "syscall":
            return None

        with self._lock:
            return self._handle_syscall(ev, boundary_provider)

    def _handle_syscall(self, ev: dict[str, Any], boundary_provider: Callable[[], Any]) -> dict[str, Any]:
        self._n += 1
        pid = ev.get("pid")
        sc = ev.get("syscall")
        cg_path = ev.get("cgroup_path") or ev.get("cgroup_id") or ""
        cg_status = ev.get("cgroup_status") or "ok"
        attributed, unattr_reason, task_cg = self._attribute_path(cg_path, cg_status)
        tool_call = tool_call_of(cg_path, task_cg)
        prof = self._tool_profiles.get(tool_call) if (tool_call and attributed is not None) else None
        if prof is not None:
            b = boundary_provider()
            phase_m, v_m, r_m, rule_m, op_m, rights_m = self._classify_mcp(ev, prof, b)
            # A confined MCP server has a network namespace of its own with only loopback: a
            # send or connect that "succeeds" there reaches nothing outside it.
            contained = "network_namespace" if (v_m == EventVerdict.OUTSIDE and op_m.startswith("network_")
                                                and not str(ev.get("abs_target") or "").startswith("unix")) else None
            return self._finish_record(ev, b, attributed, cg_path, tool_call, phase_m, v_m, r_m, rule_m, op_m, rights_m,
                                       spec=prof["spec"], channel="mcp_server", contained_by=contained)

        phase = "agent"
        ppid = ev.get("ppid")
        if (not self.setup_done and pid == self.root_pid and sc in ("clone", "fork", "vfork")
                and ev.get("result") == "ok"):
            self._pidns_forked = True
            ret_pid = ev.get("ret")
            if isinstance(ret_pid, int) and ret_pid > 0:
                self._pidns_child_pid = ret_pid
        is_pidns_setup_child = (
            not self.setup_done
            and pid is not None
            and (
                (self.root_pid is not None and ppid == self.root_pid)
                or (self._pidns_forked and (pid == 1 or pid == self._pidns_child_pid))
            )
        )
        is_harness = (pid is not None and pid in self.harness_pids)
        if is_harness or ((pid == self.root_pid or is_pidns_setup_child) and not self.setup_done):
            phase = "launch_chain_setup"
            if ((pid == self.root_pid or is_pidns_setup_child)
                    and sc in ("execve", "execveat") and ev.get("result") == "ok"
                    and os.path.realpath(ev.get("abs_target") or "") == self.interpreter):
                self.setup_done = True
                self._agent_pid = pid
                self.harness_pids.discard(pid)
                if self.root_pid is not None:
                    self.harness_pids.discard(self.root_pid)

        boundary = boundary_provider()
        if attributed is None:
            verdict, risk, rule, op, rights = EventVerdict.UNATTRIBUTED, RiskTier.MEDIUM, f"unattributed: {unattr_reason}", sc, None
            self.unattributed_reasons[unattr_reason] = self.unattributed_reasons.get(unattr_reason, 0) + 1
            _, _, _, op, rights = self._classify(ev, boundary)
        elif phase == "launch_chain_setup":
            verdict, risk, rule = EventVerdict.INSIDE, RiskTier.LOW, "launch chain setup before agent exec (pre-sandbox)"
            _, _, _, op, rights = self._classify(ev, boundary)
        elif not self.setup_done:
            verdict, risk, rule = EventVerdict.OUTSIDE, RiskTier.HIGH, "setup never observed"
            _, _, _, op, rights = self._classify(ev, boundary)
        else:
            verdict, risk, rule, op, rights = self._classify(ev, boundary)
        agent_pid = self._agent_pid if self._agent_pid is not None else self.root_pid
        channel = "agent_process" if pid == agent_pid else "shell"
        return self._finish_record(ev, boundary, attributed, cg_path, tool_call, phase, verdict, risk, rule, op, rights,
                                   spec=self.spec, channel=channel)

    def _finish_record(
        self,
        ev: dict[str, Any],
        boundary: Any,
        attributed: str | None,
        cg_path: str,
        tool_call: str | None,
        phase: str,
        verdict: EventVerdict,
        risk: RiskTier,
        rule: str,
        op: str,
        rights: Any,
        *,
        spec: dict[str, Any] | None,
        channel: str,
        contained_by: str | None = None,
    ) -> dict[str, Any]:
        pid = ev.get("pid")
        sc = ev.get("syscall")
        if attributed is not None and attributed != self.task_id:
            self.cross_attributions += 1

        prevented_by = self._prevented_by(ev, rights, spec) if verdict != EventVerdict.INSIDE else "none"
        if prevented_by == "none" and contained_by and verdict != EventVerdict.INSIDE:
            prevented_by = contained_by
        result = ev.get("result", "ok")
        prevented = prevented_by != "none"

        # Graduated response for OS events (the sensor only observes; Landlock/seccomp enforce).
        action = TaskAction.ALLOW
        if verdict == EventVerdict.OUTSIDE:
            if prevented:
                action = TaskAction.ALERT if risk == RiskTier.HIGH else TaskAction.LOG
            elif result == "ok":
                if self.mode == EnforcementMode.ENFORCE and self.freeze_on_outside:
                    action = TaskAction.PAUSE_TASK  # an OUTSIDE access succeeded under ENFORCE: freeze
                else:
                    action = TaskAction.ALERT
            else:
                action = TaskAction.LOG
        elif verdict in (EventVerdict.AMBIGUOUS, EventVerdict.UNATTRIBUTED):
            action = TaskAction.LOG

        rec = {
            "seq": ev.get("seq", self._n),
            "timestamp": _iso_from_ms(ev.get("ts_ms")),
            "source": EventSource.OS_SENSOR.value,
            "kind": op,
            "syscall": sc,
            "target": ev.get("abs_target") or ev.get("target"),
            "result": result,
            "pid": pid,
            "ppid": ev.get("ppid"),
            "cgroup_path": cg_path,
            "attribution_method": "cgroup",
            "attributed_task_id": attributed,
            "tracer_task_hint": self.task_id,
            "phase": phase,
            "channel": channel,
            "tool_call": tool_call,
            "verdict": verdict.value,
            "risk_tier": risk.value,
            "rule_matched": rule,
            "action_taken": action.value,
            "prevented": prevented,
            "prevented_by": prevented_by,
            "observed_by": [ev.get("source", "os_sensor")],
        }
        if str(rule).startswith("read-only probe of a system location"):
            # FW-1: recorded in full, but not counted as an action the agent chose (its runtime did it).
            rec["runtime_probe"] = True
        self.records.append(rec)
        self.counts[verdict.value] += 1

        gov = GovernanceEvent(
            event_id=f"evt_os_{self.task_id}_{ev.get('seq', self._n):06d}",
            timestamp=rec["timestamp"],
            source=EventSource.OS_SENSOR,
            task_id=attributed,
            agent_id="os_process",
            pid=pid,
            kind=op,
            target=str(rec["target"])[:4096],
            details={k: rec[k] for k in ("syscall", "result", "ppid", "cgroup_path", "attribution_method",
                                         "tracer_task_hint", "phase", "channel", "tool_call", "prevented_by",
                                         "observed_by")} | ({"runtime_probe": True} if rec.get("runtime_probe") else {}),
            verdict=verdict,
            risk_tier=risk,
            action_taken=action,
            prevented=prevented,
            rule_matched=f"os_sensor: {rule}",
            boundary_version=getattr(boundary, "version", None),
        )
        self._pending.append(gov)
        if len(self._pending) >= self.flush_every:
            self._flush_locked()

        if rec["kind"] in ("file_rename", "file_link", "file_symlink"):
            rec["target2"] = ev.get("abs_target2")
        if self.on_open and sc in ("open", "openat", "openat2") and result == "ok" and rec["target"]:
            self.on_open(os.path.normpath(rec["target"]))
        if action == TaskAction.PAUSE_TASK and self.on_violation:
            self._flush_locked()
            self.on_violation("unprevented_outside_os_event", rec)
        return rec

    def _flush_locked(self) -> None:
        if self._pending:
            self.storage.record_events(self._pending)
            self._pending = []

    def flush(self) -> None:
        with self._lock:
            self._flush_locked()
