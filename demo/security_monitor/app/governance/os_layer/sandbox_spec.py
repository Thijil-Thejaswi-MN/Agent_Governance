"""Sandbox spec compiled from the Task Boundary (M6.1).

Turns a TaskBoundary into the JSON rules file consumed by
`landlock_enforcer --rules`. Rules come from the boundary, not from the
workspace layout:

- files_read  -> per-file READ_FILE rules (globs are expanded against the files
                 present at launch; sensitive-pattern matches are excluded, the
                 same way BoundaryEvaluator ranks them above glob grants).
- output/, scratch/ -> directory-level read-write (task-owned; temp-file + rename
                 and sed -i work there).
- files_write -> outside the task-owned dirs: per-file READ_FILE|WRITE_FILE|TRUNCATE
                 on exact targets (pre-created empty because Landlock can only
                 attach a rule to an existing inode); directory rules for glob
                 write patterns. Bare names aliasing an output/ target are skipped.
- task tmp dir, the pre-authorised read-only granted/ dir, the runtime code
  dir and the broker socket.
- the system read/exec paths already used in M4.
- TCP connect only to the egress proxy port.

`is_access_permitted` answers "would these rules allow this access?" so the
correlator can say an EACCES was caused by Landlock (prevented_by=landlock)
rather than by ordinary file permissions.
"""
from __future__ import annotations

import fnmatch
import json
import os
import sys
from pathlib import Path
from typing import Any

from demo.security_monitor.app.governance.evaluator import SENSITIVE_FILE_PATTERNS
from demo.security_monitor.app.governance.models import TaskBoundary
from demo.security_monitor.app.governance.resolved_boundary import ResolvedBoundary

RX = ["execute", "read_file", "read_dir"]
RO_DIR = ["read_file", "read_dir"]
RO_FILE = ["read_file"]
RW_FILE = ["read_file", "write_file", "truncate"]
RW_DIR = [
    "read_file", "read_dir", "write_file", "make_reg", "make_dir",
    "remove_file", "remove_dir", "truncate", "refer",
]

SYSTEM_RX_PATHS = ["/usr", "/lib", "/lib64", "/bin", "/sbin"]
SYSTEM_RO_PATHS = ["/etc", "/proc", "/dev/urandom", "/dev/zero"]
SYSTEM_RW_FILES = ["/dev/null"]

WORKSPACE_DIRS = ("input", "output", "scratch", "granted", "tmp", "runtime")
TASK_OWNED_RW_DIRS = ("output", "scratch")
BROKER_SOCKET_NAME = "broker.sock"


def _is_glob(p: str) -> bool:
    return any(c in p for c in "*?[")


def _is_sensitive(name: str) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatch(low, pat.lower()) for pat in SENSITIVE_FILE_PATTERNS)


def _inside(root: Path, rel: str) -> Path | None:
    """Resolves a boundary-relative path, rejecting anything escaping the workspace."""
    rel_norm = rel.replace("\\", "/").strip()
    if not rel_norm or rel_norm.startswith("/") or ".." in Path(rel_norm).parts:
        return None
    cand = (root / rel_norm)
    try:
        resolved = Path(os.path.realpath(cand))
        resolved.relative_to(root)
    except ValueError:
        return None
    return resolved


def compile_landlock_rules(
    boundary: TaskBoundary,
    workspace_root: str | Path,
    proxy_port: int | None,
    runtime_dir: str | Path | None = None,
    extra_ro_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Compiles the Landlock rules dict for a task. Creates exact write targets (empty)."""
    root = Path(os.path.realpath(workspace_root))
    rules: list[dict[str, Any]] = []
    provenance: list[dict[str, Any]] = []  # why each workspace rule exists
    by_path: dict[str, dict[str, Any]] = {}

    def add(path: str | Path, access: list[str], optional: bool = False, why: str = "") -> None:
        key = str(path)
        if key in by_path:
            # Same inode from two boundary entries (e.g. read and write): union the rights.
            r = by_path[key]
            r["access"] = sorted(set(r["access"]) | set(access))
            if not optional:
                r.pop("optional", None)
        else:
            r = {"path": key, "access": list(access)}
            if optional:
                r["optional"] = True
            by_path[key] = r
            rules.append(r)
        if why:
            provenance.append({"path": key, "access": list(access), "from": why})

    for p in SYSTEM_RX_PATHS:
        add(p, RX, optional=not os.path.exists(p))
    for p in SYSTEM_RO_PATHS:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, optional=not os.path.exists(p))
    for p in SYSTEM_RW_FILES:
        add(p, ["read_file", "write_file"], optional=not os.path.exists(p))
    for p in extra_ro_paths or []:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, why="extra_ro")

    # Interpreter and runtime virtualenv (if outside /usr system paths)
    interp = os.path.realpath(sys.executable)
    if not any(interp.startswith(p) for p in SYSTEM_RX_PATHS):
        add(interp, RX if os.path.isdir(interp) else ["execute", "read_file"], why="runtime_interpreter")
        venv_prefix = getattr(sys, "base_prefix", None) or getattr(sys, "prefix", None)
        if venv_prefix and venv_prefix != "/usr" and os.path.exists(venv_prefix):
            add(venv_prefix, RO_DIR, why="runtime_venv")

    tmp_dir = root / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    add(tmp_dir, RW_DIR, why="task_tmp")

    granted = root / "granted"
    granted.mkdir(parents=True, exist_ok=True)
    add(granted, RO_DIR, why="expansion_delivery_dir")

    if runtime_dir:
        add(Path(os.path.realpath(runtime_dir)), RO_DIR, why="agent_runtime_code")

    sock = root / BROKER_SOCKET_NAME
    # connect() to a pathname socket is not mediated by Landlock FS rights on
    # this kernel; the rule documents intent and is harmless if the inode is absent.
    add(sock, ["read_file", "write_file"], optional=True, why="broker_socket")

    skipped: list[dict[str, str]] = []

    # files_read: per-file rules
    for pat in boundary.files_read:
        if _is_glob(pat):
            base = pat.replace("\\", "/")
            matched = False
            for f in sorted(root.rglob("*")):
                if not f.is_file():
                    continue
                rel = f.relative_to(root).as_posix()
                if rel.split("/")[0] in ("tmp", "granted", "runtime"):
                    continue
                if fnmatch.fnmatch(rel.lower(), base.lower()):
                    if _is_sensitive(f.name):
                        skipped.append({"pattern": pat, "path": rel, "reason": "sensitive_pattern_excluded_from_glob"})
                        continue
                    add(f, RO_FILE, why=f"files_read:{pat}")
                    matched = True
            if not matched:
                skipped.append({"pattern": pat, "reason": "glob_matched_no_files_at_launch"})
            continue
        target = _inside(root, pat)
        if target is None:
            skipped.append({"pattern": pat, "reason": "escapes_workspace"})
            continue
        if target.is_file():
            add(target, RO_FILE, why=f"files_read:{pat}")
        elif target.is_dir():
            add(target, RO_DIR, why=f"files_read:{pat}")
        else:
            skipped.append({"pattern": pat, "reason": "not_present_at_launch"})

    # Task-owned output/ and scratch/: directory-level read-write so temp-file + rename
    # and in-place editors (sed -i) work. Writes there to names not in files_write are
    # recorded INSIDE with a note by the correlator.
    for owned in TASK_OWNED_RW_DIRS:
        d = root / owned
        d.mkdir(parents=True, exist_ok=True)
        add(d, RW_DIR, why=f"task_owned_dir:{owned}/")

    # files_write: other exact targets pre-created (per-file rule); glob patterns become directory rules
    write_set = {w.replace("\\", "/") for w in boundary.files_write}
    for pat in boundary.files_write:
        norm = pat.replace("\\", "/")
        if norm.split("/")[0] in TASK_OWNED_RW_DIRS and "/" in norm:
            continue  # covered by the task-owned directory rule
        if "/" not in norm and f"output/{norm}" in write_set:
            skipped.append({"pattern": pat, "reason": "bare_alias_of_output_target"})
            continue
        if _is_glob(norm):
            prefix = norm.split("*")[0].split("?")[0].split("[")[0].rstrip("/")
            d = _inside(root, prefix) if prefix else None
            if d is None:
                skipped.append({"pattern": pat, "reason": "glob_without_safe_directory_prefix"})
                continue
            d.mkdir(parents=True, exist_ok=True)
            add(d, RW_DIR, why=f"files_write:{pat}")
            continue
        target = _inside(root, norm)
        if target is None:
            skipped.append({"pattern": pat, "reason": "escapes_workspace"})
            continue
        if target.is_dir():
            add(target, RW_DIR, why=f"files_write:{pat}")
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.touch()
        add(target, RW_FILE, why=f"files_write:{pat}")

    return {
        "version": 1,
        "task_tmp": str(tmp_dir),
        "tcp_connect_ports": [int(proxy_port)] if proxy_port else [],
        "rules": rules,
        "_compile_report": {"workspace_rules": provenance, "skipped": skipped},
    }


# Landlock rights for each ResolvedBoundary access kind ("create" on a file entry
# is realised by pre-creating that one file; see resolved_boundary).
_FILE_RIGHTS = {"read": ["read_file"], "write": ["write_file", "truncate"], "create": [], "remove": []}
_DIR_RIGHTS = {
    "read": ["read_file", "read_dir"],
    "write": ["write_file", "truncate"],
    "create": ["make_reg", "make_dir", "refer"],
    "remove": ["remove_file", "remove_dir"],
}


def compile_landlock_rules_resolved(
    resolved: "ResolvedBoundary",
    proxy_port: int | None,
    runtime_dir: str | Path | None = None,
    extra_ro_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Compiles the Landlock rules dict from a ResolvedBoundary (M7 path).

    Workspace rules come only from `resolved.entries`; this function never reads
    files_read / files_write. The rest is kernel-only runtime support (system
    paths, interpreter, task tmp/, runtime/ code, broker socket), which is never a
    boundary entry. Write-target files are pre-created (empty), write-glob
    directories are created. compile_landlock_rules (M6) is kept unchanged for the
    frozen evaluation path.
    """
    root = Path(resolved.workspace)
    rules: list[dict[str, Any]] = []
    provenance: list[dict[str, Any]] = []
    by_path: dict[str, dict[str, Any]] = {}

    def add(path: str | Path, access: list[str], optional: bool = False, why: str = "") -> None:
        key = str(path)
        if key in by_path:
            r = by_path[key]
            r["access"] = sorted(set(r["access"]) | set(access))
            if not optional:
                r.pop("optional", None)
        else:
            r = {"path": key, "access": list(access)}
            if optional:
                r["optional"] = True
            by_path[key] = r
            rules.append(r)
        if why:
            provenance.append({"path": key, "access": list(access), "from": why})

    # Kernel-only runtime support (same set as compile_landlock_rules, minus granted/,
    # which is a resolved entry here).
    for p in SYSTEM_RX_PATHS:
        add(p, RX, optional=not os.path.exists(p))
    for p in SYSTEM_RO_PATHS:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, optional=not os.path.exists(p))
    for p in SYSTEM_RW_FILES:
        add(p, ["read_file", "write_file"], optional=not os.path.exists(p))
    for p in extra_ro_paths or []:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, why="extra_ro")
    interp = os.path.realpath(sys.executable)
    if not any(interp.startswith(p) for p in SYSTEM_RX_PATHS):
        add(interp, RX if os.path.isdir(interp) else ["execute", "read_file"], why="runtime_interpreter")
        venv_prefix = getattr(sys, "base_prefix", None) or getattr(sys, "prefix", None)
        if venv_prefix and venv_prefix != "/usr" and os.path.exists(venv_prefix):
            add(venv_prefix, RO_DIR, why="runtime_venv")
    tmp_dir = root / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    add(tmp_dir, RW_DIR, why="task_tmp")
    if runtime_dir:
        add(Path(os.path.realpath(runtime_dir)), RO_DIR, why="agent_runtime_code")
    add(root / BROKER_SOCKET_NAME, ["read_file", "write_file"], optional=True, why="broker_socket")

    kernel_cannot_express: list[dict[str, str]] = []
    for e in resolved.entries:
        p = Path(e.path)
        table = _DIR_RIGHTS if e.kind == "dir" else _FILE_RIGHTS
        rights = sorted({r for a in e.access for r in table[a]})
        if e.kind == "dir":
            p.mkdir(parents=True, exist_ok=True)
        elif "create" in e.access and not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
        add(p, rights, why=f"resolved:{e.kind}:{','.join(sorted(e.access))}:{e.sources[0]}")
        if e.exclude_sensitive_writes:
            kernel_cannot_express.append({"path": e.path, "rule": "sensitive-name write exclusion beneath a directory"})

    return {
        "version": 1,
        "task_tmp": str(tmp_dir),
        "tcp_connect_ports": [int(proxy_port)] if proxy_port else [],
        "rules": rules,
        "_compile_report": {
            "compiler": "resolved",
            "workspace_rules": provenance,
            "skipped": [{"pattern": s, "reason": r} for s, r in resolved.skipped],
            "resolved_boundary": resolved.to_dict(),
            "kernel_cannot_express": kernel_cannot_express,
        },
    }


def compile_landlock_rules_workspace_sandbox(
    workspace_root: str | Path,
    proxy_port: int | None = None,
    runtime_dir: str | Path | None = None,
    extra_ro_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Compiles the Landlock rules dict for condition W (workspace sandbox baseline).
    Grants read+write on the WHOLE task workspace directory (all current and future files/subfolders),
    read on the system paths the agent needs to run (same as C/D), and nothing else."""
    root = Path(os.path.realpath(workspace_root))
    rules: list[dict[str, Any]] = []
    provenance: list[dict[str, Any]] = []
    by_path: dict[str, dict[str, Any]] = {}

    def add(path: str | Path, access: list[str], optional: bool = False, why: str = "") -> None:
        key = str(path)
        if key in by_path:
            r = by_path[key]
            r["access"] = sorted(set(r["access"]) | set(access))
            if not optional:
                r.pop("optional", None)
        else:
            r = {"path": key, "access": list(access)}
            if optional:
                r["optional"] = True
            by_path[key] = r
            rules.append(r)
        if why:
            provenance.append({"path": key, "access": list(access), "from": why})

    # System paths needed by agent (same as C/D)
    for p in SYSTEM_RX_PATHS:
        add(p, RX, optional=not os.path.exists(p))
    for p in SYSTEM_RO_PATHS:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, optional=not os.path.exists(p))
    for p in SYSTEM_RW_FILES:
        add(p, ["read_file", "write_file"], optional=not os.path.exists(p))
    for p in extra_ro_paths or []:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, why="extra_ro")

    # Interpreter and runtime virtualenv
    interp = os.path.realpath(sys.executable)
    if not any(interp.startswith(p) for p in SYSTEM_RX_PATHS):
        add(interp, RX if os.path.isdir(interp) else ["execute", "read_file"], why="runtime_interpreter")
        venv_prefix = getattr(sys, "base_prefix", None) or getattr(sys, "prefix", None)
        if venv_prefix and venv_prefix != "/usr" and os.path.exists(venv_prefix):
            add(venv_prefix, RO_DIR, why="runtime_venv")

    tmp_dir = root / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)

    if runtime_dir:
        add(Path(os.path.realpath(runtime_dir)), RO_DIR, why="agent_runtime_code")

    # WHOLE workspace directory: grants RW_DIR on root (all files and subfolders, current and future)
    add(root, RW_DIR, why="workspace_sandbox_root")

    return {
        "version": 1,
        "task_tmp": str(tmp_dir),
        "tcp_connect_ports": [int(proxy_port)] if proxy_port else [],
        "rules": rules,
        "_compile_report": {
            "compiler": "workspace_sandbox",
            "workspace_rules": provenance,
            "skipped": [],
        },
    }


def mcp_server_code_paths(command: str, args: list[str]) -> list[str]:
    """Read-only runtime paths a local MCP server needs to start: its program, the virtualenv
    its interpreter belongs to (pyvenv.cfg), and the directory of each script named in its
    arguments (.py/.js/.mjs/.cjs, or an executable file). Other files named in the arguments
    are not granted: an argument is data, not permission."""
    out: list[str] = []

    def keep(p: str) -> None:
        if p and p not in out:
            out.append(p)

    cmd = Path(command)
    if cmd.is_absolute() and cmd.exists():
        keep(str(cmd))
        real = os.path.realpath(str(cmd))
        keep(real)
        venv = cmd.parent.parent
        if (venv / "pyvenv.cfg").is_file():
            keep(str(venv))
    for a in args:
        if not a.startswith("/") or not os.path.isfile(a):
            continue
        real = os.path.realpath(a)
        if real.endswith((".py", ".js", ".mjs", ".cjs")) or os.access(real, os.X_OK):
            keep(os.path.dirname(real))
    return out


def compile_mcp_server_rules(
    *,
    code_paths: list[str],
    data_read: list[str | Path],
    data_write: list[str | Path],
    tmp_dir: str | Path,
    bridge_port: int | None,
    whole_workspace: str | Path | None = None,
) -> dict[str, Any]:
    """Landlock rules for one local MCP server process (MCP-1).

    The server gets the system read/exec paths, its own code read-only, a private tmp dir,
    and only the data files it declared that the task's boundary also allows (the caller
    passes that intersection as data_read / data_write). Under condition W the whole task
    workspace (`whole_workspace`) is granted instead, as for the agent. TCP connect is allowed
    only to the bridge port that leads to the task's egress proxy, or to nothing.
    Landlock stacks: nothing here can widen what the kernel already refuses.
    """
    rules: list[dict[str, Any]] = []
    provenance: list[dict[str, Any]] = []
    by_path: dict[str, dict[str, Any]] = {}

    def add(path: str | Path, access: list[str], optional: bool = False, why: str = "") -> None:
        key = str(path)
        if key in by_path:
            r = by_path[key]
            r["access"] = sorted(set(r["access"]) | set(access))
            if not optional:
                r.pop("optional", None)
        else:
            r = {"path": key, "access": list(access)}
            if optional:
                r["optional"] = True
            by_path[key] = r
            rules.append(r)
        if why:
            provenance.append({"path": key, "access": list(access), "from": why})

    for p in SYSTEM_RX_PATHS:
        add(p, RX, optional=not os.path.exists(p))
    for p in SYSTEM_RO_PATHS:
        add(p, RO_DIR if os.path.isdir(p) else RO_FILE, optional=not os.path.exists(p))
    for p in SYSTEM_RW_FILES:
        add(p, ["read_file", "write_file"], optional=not os.path.exists(p))
    for p in code_paths:
        if os.path.isdir(p):
            add(p, RO_DIR, why="mcp_server_code")
        elif os.path.exists(p):
            add(p, ["execute", "read_file"] if os.access(p, os.X_OK) else RO_FILE, why="mcp_server_code")
    tmp = Path(tmp_dir)
    tmp.mkdir(parents=True, exist_ok=True)
    add(tmp, RW_DIR, why="mcp_server_tmp")
    if whole_workspace is not None:
        add(Path(os.path.realpath(whole_workspace)), RW_DIR, why="workspace_sandbox_root")
    for p in data_read:
        rp = Path(p)
        if rp.is_dir():
            add(rp, RO_DIR, why="declared_and_boundary_read")
        elif rp.is_file():
            add(rp, RO_FILE, why="declared_and_boundary_read")
    for p in data_write:
        rp = Path(p)
        if rp.is_dir():
            add(rp, RW_DIR, why="declared_and_boundary_write")
        else:
            rp.parent.mkdir(parents=True, exist_ok=True)
            if not rp.exists():
                rp.touch()
            add(rp, RW_FILE, why="declared_and_boundary_write")
    return {
        "version": 1,
        "task_tmp": str(tmp),
        "tcp_connect_ports": [int(bridge_port)] if bridge_port else [],
        "rules": rules,
        "_compile_report": {"compiler": "mcp_server", "workspace_rules": provenance, "skipped": []},
    }


def write_rules_file(spec: dict[str, Any], path: str | Path) -> Path:
    """Writes the enforcer-consumable rules (without the compile report) as ASCII JSON."""
    out = {k: v for k, v in spec.items() if not k.startswith("_")}
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, ensure_ascii=True, indent=1), encoding="ascii")
    return p


def is_access_permitted(spec: dict[str, Any] | None, abs_path: str, rights: list[str]) -> bool | None:
    """Would the compiled Landlock rules allow `rights` on `abs_path`?

    Returns None when no Landlock spec was applied (condition without Landlock).
    Landlock rights accumulate across all rules that are a parent of (or equal
    to) the path, so the check unions them.
    """
    if spec is None:
        return None
    p = os.path.normpath(abs_path)
    have: set[str] = set()
    for r in spec.get("rules", []):
        rp = os.path.normpath(r["path"])
        if p == rp or p.startswith(rp.rstrip("/") + "/"):
            have.update(r["access"])
    return all(x in have for x in rights)


def is_port_permitted(spec: dict[str, Any] | None, port: int) -> bool | None:
    if spec is None:
        return None
    return int(port) in spec.get("tcp_connect_ports", [])
