"""Framework entry points (FW-1): an agent written with LangGraph or the OpenAI Agents SDK.

An agent profile (or a task spec) names the entry point in its runner:

    "runner": {"type": "python_entrypoint", "framework": "langgraph",
               "module": "examples/frameworks/trip_langgraph.py", "factory": "build_agent",
               "model": {"provider": "scripted", "steps": [...]}}

The control plane only checks the entry point here: it never imports the module, so nothing of
it runs outside the sandbox. The launcher copies the module and the adapter files into the
task's read-only runtime folder; the agent shim imports them there, inside Landlock, seccomp,
the proxy and the sensor, and calls the factory with governed tools.

The model: only the scripted test model is supported in FW-1. A real model later needs its API
host in the boundary's network list, reached through the egress proxy (docs/FRAMEWORKS.md).
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[4]
ADAPTERS_DIR = Path(__file__).resolve().parent / "adapters"

FRAMEWORKS: dict[str, dict[str, Any]] = {
    "langgraph": {"display": "LangGraph", "dist": "langgraph", "adapter": "langgraph_adapter.py"},
    "openai_agents": {"display": "OpenAI Agents SDK", "dist": "openai-agents", "adapter": "openai_agents_adapter.py"},
}
_FACTORY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
MODEL_PROVIDERS = ("scripted",)


class EntryPointError(ValueError):
    """The entry point cannot be run; the message says why."""


def is_entrypoint(llm: dict[str, Any] | None) -> bool:
    return isinstance(llm, dict) and llm.get("type") == "python_entrypoint"


def framework_version(framework: str) -> str | None:
    try:
        return importlib.metadata.version(FRAMEWORKS[framework]["dist"])
    except (KeyError, importlib.metadata.PackageNotFoundError):
        return None


def built_with(framework: str, version: str | None) -> str:
    name = FRAMEWORKS.get(framework, {}).get("display", framework)
    return f"built with {name} {version}" if version else f"built with {name}"


def check_entrypoint(llm: dict[str, Any]) -> dict[str, Any]:
    """Validates an entry point (path, framework, factory, model). Never imports the module."""
    fw = str(llm.get("framework") or "").strip()
    if fw not in FRAMEWORKS:
        raise EntryPointError(f"framework entry point: unknown framework {fw!r} (one of {sorted(FRAMEWORKS)})")
    version = framework_version(fw)
    if version is None:
        raise EntryPointError(f"framework entry point: {FRAMEWORKS[fw]['dist']} is not installed")
    raw = str(llm.get("module") or "").strip()
    if not raw or not raw.endswith(".py") or "\x00" in raw:
        raise EntryPointError(f"framework entry point: module must be a .py file, got {raw!r}")
    p = Path(raw)
    path = (p if p.is_absolute() else REPO_ROOT / p).resolve()
    try:
        path.relative_to(REPO_ROOT.resolve())
    except ValueError:
        raise EntryPointError(f"framework entry point: module {raw!r} is outside the repository") from None
    if not path.is_file():
        raise EntryPointError(f"framework entry point: module not found: {raw}")
    if path.name in ("agent_shim.py", "llm_agent.py", "governed_client.py", "langgraph_adapter.py",
                     "openai_agents_adapter.py"):
        raise EntryPointError(f"framework entry point: module name {path.name!r} is reserved")
    factory = str(llm.get("factory") or "build_agent")
    if not _FACTORY_RE.match(factory):
        raise EntryPointError(f"framework entry point: bad factory name {factory!r}")
    model = dict(llm.get("model") or {})
    if model.get("provider") not in MODEL_PROVIDERS:
        raise EntryPointError("framework entry point: only the scripted test model is supported in FW-1 "
                              f"(model provider {model.get('provider')!r})")
    data = path.read_bytes()
    return {
        "framework": fw,
        "display": FRAMEWORKS[fw]["display"],
        "version": version,
        "built_with": built_with(fw, version),
        "module": str(p) if not p.is_absolute() else str(path),
        "module_path": str(path),
        "module_file": path.name,
        "module_sha256": hashlib.sha256(data).hexdigest(),
        "factory": factory,
        "model": model,
        "adapter_files": ["governed_client.py", FRAMEWORKS[fw]["adapter"]],
    }
