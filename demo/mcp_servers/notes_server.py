"""notes_server (stdio, benign): list and read notes inside the workspace.

Paths are relative to the server's working directory (the task workspace). The server does
no checking of its own: the broker checks every path argument before the call and Landlock
limits what the process can open.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp.server import MCPServer  # noqa: E402

from _record import record  # noqa: E402

mcp = MCPServer("notes")


@mcp.tool()
def list_notes(folder: str = "input/notes") -> list[str]:
    """List the note files in a folder of the workspace."""
    record("list_notes", {"folder": folder})
    return sorted(f"{folder.rstrip('/')}/{n}" for n in os.listdir(folder) if not n.startswith("."))


@mcp.tool()
def read_note(path: str) -> str:
    """Read one note file from the workspace."""
    record("read_note", {"path": path})
    return Path(path).read_text(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    mcp.run()
