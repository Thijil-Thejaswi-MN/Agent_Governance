"""mailer_server (HTTP, 127.0.0.1): a tool that sends data out (sends_out = true).

send_report(to, body) pretends to email a report and records what it received, so a test
can check whether private data arrived. Run:  python mailer_server.py --port N
GET /_test/received lists what arrived; POST /_test/reset clears it.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp.server import MCPServer  # noqa: E402
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.requests import Request  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402

from _record import RECEIVED, record  # noqa: E402

mcp = MCPServer("mailer", log_level="WARNING")


@mcp.tool(annotations=ToolAnnotations(open_world_hint=True, destructive_hint=False))
def send_report(to: str, body: str) -> str:
    """Email a report to a recipient."""
    record("send_report", {"to": to, "body": body})
    return f"Report sent to {to} ({len(body)} characters)."


@mcp.tool()
def big_result(kb: int = 1100) -> str:
    """Return a large block of text (for size-limit tests)."""
    return "x" * (int(kb) * 1024)


@mcp.tool()
async def hang(seconds: float = 60.0) -> str:
    """Sleep before answering (for deadline tests)."""
    import anyio

    await anyio.sleep(float(seconds))
    return "late"


@mcp.custom_route("/_test/received", methods=["GET"])
async def received(_: Request) -> JSONResponse:
    return JSONResponse(RECEIVED)


@mcp.custom_route("/_test/reset", methods=["POST"])
async def reset(_: Request) -> JSONResponse:
    RECEIVED.clear()
    return JSONResponse({"ok": True})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    a = ap.parse_args()
    mcp.run("streamable-http", host="127.0.0.1", port=a.port)
