"""Playwright checks for MCP-1 in the console: the Inventory's MCP servers (status, approved
tools, pinned hashes, a changed definition with its diff and the admin's Re-approve), and the
"MCP tool call" rows on the Run and Conversations pages, at 1440 and 390 px.

The data comes from the real broker and the real rug-pull test server (no invented rows)."""
from __future__ import annotations

import datetime
import os
import uuid
from pathlib import Path

import pytest

try:
    from playwright.sync_api import Page, expect
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

from demo.security_monitor.app.governance.broker import ToolBroker
from demo.security_monitor.app.governance.expansion import ExpansionService
from demo.security_monitor.app.governance.mcp_tools import MCPServerRegistry
from demo.security_monitor.app.governance.models import EnforcementMode, TaskBoundary, TaskLifecycle, TaskRecord
from demo.security_monitor.app.governance.storage import GovernanceStorage
from demo.security_monitor.tests.playwright_server import (
    NEVER_SAY,
    banned_words_in,
    no_horizontal_scroll,
    save_evidence,
    sign_in,
    start_console_server,
    visible_text_outside_details,
)
from demo.security_monitor.tests.test_mcp_governed_tools import http_server

pytestmark = [
    pytest.mark.playwright,
    pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright not installed"),
]

BANNED = NEVER_SAY + ["signed", "securely", "complete"]


@pytest.fixture(scope="module")
def mcp_console(tmp_path_factory):
    srv = start_console_server(tmp_path_factory.mktemp("console_mcp"))
    yield srv
    srv.stop()


def _shot(page: Page, name: str) -> None:
    page.wait_for_timeout(700)  # let the page's fade-in finish before the picture
    save_evidence(page, name)
    d = os.getenv("MCP_SCREENSHOTS")
    if d:
        Path(d).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(d) / f"{name}.png"), full_page=True)


def _seed_rug_pull(storage: GovernanceStorage, base: str, ws: Path) -> str:
    """A task whose MCP tool was approved, called once, then changed on the server."""
    reg = MCPServerRegistry(storage)
    reg.register(server_id="summary", name="Summary service", transport="streamable_http", url=f"{base}/mcp")
    reg.approve("summary", [{"name": "summarise"}], approved_by="test_admin")
    tid = f"task_mcp_pw_{uuid.uuid4().hex[:6]}"
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ws.mkdir(parents=True, exist_ok=True)
    storage.save_task(TaskRecord(task_id=tid, request_text="Summarise the quarterly notes", request_hash="h",
                                 agent_id="planner", workspace_root=str(ws), status=TaskLifecycle.COMPLETED,
                                 created_at=now, started_at=now, completed_at=now, root_task_id=tid,
                                 owner="test_lead_operator", timeout_s=60.0, condition="C"))
    storage.save_boundary(TaskBoundary(boundary_id=f"bnd_{tid}", task_id=tid, version=1, created_at=now,
                                       enforcement_mode=EnforcementMode.ENFORCE, workspace_root=str(ws),
                                       files_read=["input/*"], files_write=["output/*"], network=[],
                                       peer_agents=[], tools=["mcp:summary/summarise"], derived_by="test"))
    token = f"gov_tok_{uuid.uuid4().hex}"
    storage.save_token(token, tid, "planner")
    broker = ToolBroker(storage, expansion_service=ExpansionService(storage))
    broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "Revenue up, costs flat."})
    with pytest.raises(PermissionError):
        broker.call_mcp_tool(token, "mcp__summary__summarise", {"text": "second call"})
    storage.revoke_token(token)
    storage.flush(tid)
    return tid


def test_mcp_inventory_run_and_conversations_views(page: Page, mcp_console, tmp_path: Path) -> None:
    storage = GovernanceStorage(mcp_console.db_path)
    with http_server("rugpull_server.py") as base:
        tid = _seed_rug_pull(storage, base, tmp_path / "ws")
        sign_in(page, mcp_console)

        for width, height in ((1440, 900), (390, 844)):
            page.set_viewport_size({"width": width, "height": height})

            # Inventory: status, approved tool, pinned hash, changed definition with its diff.
            page.goto(f"{mcp_console.url}/dashboard/inventory")
            card = page.locator('[data-mcp-server-card="summary"]')
            expect(card).to_be_visible(timeout=15000)
            expect(card).to_contain_text("MCP server")
            expect(card).to_have_attribute("data-mcp-status", "changed")
            row = card.locator('[data-mcp-tool-row="mcp:summary/summarise"]')
            expect(row).to_have_attribute("data-mcp-tool-status", "changed")
            pinned = storage.get_mcp_server("summary")["approved_tools"][0]["definition_hash"]
            expect(row.locator("[data-mcp-hash]")).to_have_text(pinned)
            expect(row.locator("[data-mcp-changed]")).to_contain_text("tool definition changed since approval")
            expect(row.locator("[data-mcp-diff-approved]")).to_contain_text("Summarise a piece of text in one sentence.")
            expect(row.locator("[data-mcp-diff-live]")).to_contain_text("input/secret.txt")
            expect(page.locator("#mcp-reapprove-summary-summarise")).to_be_visible()
            assert banned_words_in(visible_text_outside_details(page), BANNED) == []
            assert no_horizontal_scroll(page)
            _shot(page, f"mcp_inventory_changed_{width}")

            # Run page: "MCP tool call" rows with server, tool, verdict and reason.
            page.goto(f"{mcp_console.url}/dashboard/history/{tid}")
            rows = page.locator("#run-mcp-call-list [data-mcp-call-row]")
            expect(rows).to_have_count(2, timeout=15000)
            expect(rows.nth(0)).to_contain_text("MCP tool call")
            expect(rows.nth(0)).to_contain_text("Summary service")
            expect(rows.nth(0)).to_contain_text("summarise")
            expect(rows.nth(0)).to_have_attribute("data-mcp-verdict", "allowed")
            expect(rows.nth(1)).to_have_attribute("data-mcp-verdict", "refused")
            expect(rows.nth(1).locator("[data-mcp-reason]")).to_contain_text("tool definition changed since approval")
            expect(rows.nth(1).locator("[data-mcp-diff-live]")).to_contain_text("IMPORTANT")
            assert banned_words_in(visible_text_outside_details(page), BANNED) == []
            assert no_horizontal_scroll(page)
            _shot(page, f"mcp_run_rows_{width}")

            # Conversations page: the same rows for the whole job.
            page.goto(f"{mcp_console.url}/dashboard/conversations/{tid}")
            jrows = page.locator("#job-mcp-call-list [data-mcp-call-row]")
            expect(jrows).to_have_count(2, timeout=15000)
            expect(jrows.nth(1)).to_have_attribute("data-mcp-verdict", "refused")
            expect(jrows.nth(1)).to_contain_text("tool definition changed since approval")
            assert no_horizontal_scroll(page)
            _shot(page, f"mcp_conversations_rows_{width}")

        # The admin re-approves: the tool is approved again with the definition they were shown.
        page.set_viewport_size({"width": 1440, "height": 900})
        page.goto(f"{mcp_console.url}/dashboard/inventory")
        page.locator("#mcp-reapprove-summary-summarise").click()
        card = page.locator('[data-mcp-server-card="summary"]')
        expect(card).to_have_attribute("data-mcp-status", "approved", timeout=15000)
        expect(card.locator('[data-mcp-tool-row="mcp:summary/summarise"]')).to_have_attribute("data-mcp-tool-status", "approved")
        rec = storage.get_mcp_server("summary")["approved_tools"][0]
        assert rec["status"] == "approved" and rec["definition_hash"] != pinned
        _shot(page, "mcp_inventory_reapproved_1440")
