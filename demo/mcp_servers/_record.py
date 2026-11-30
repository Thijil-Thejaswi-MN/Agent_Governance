"""Shared helper: every test server writes what it received as one JSON line on stderr.

The broker captures a local server's stderr in the task's control directory, so a test can
check *at the server* what an argument carried. The HTTP servers also keep it in memory and
serve it on GET /_test/received.
"""
from __future__ import annotations

import json
import sys
from typing import Any

RECEIVED: list[dict[str, Any]] = []


def record(tool: str, arguments: dict[str, Any]) -> None:
    item = {"tool": tool, "arguments": arguments}
    RECEIVED.append(item)
    sys.stderr.write("MCP_RECEIVED " + json.dumps(item, ensure_ascii=True) + "\n")
    sys.stderr.flush()
