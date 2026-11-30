"""Playwright checks for FW-1: the run page and the inventory say what a framework agent was
built with ("built with LangGraph <version>", "built with OpenAI Agents SDK <version>"), at 1440
and 390 px. The runs are real governed tasks (scripted fake models), not invented rows."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

try:
    from playwright.sync_api import Page, expect
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

from demo.security_monitor.app.governance.framework_entry import framework_version
from demo.security_monitor.app.governance.launcher import TaskLauncher, TaskSpec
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

pytestmark = [
    pytest.mark.playwright,
    pytest.mark.os_layer,
    pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright not installed"),
    pytest.mark.skipif(sys.platform != "linux", reason="Requires Linux (WSL2)"),
]

BANNED = NEVER_SAY + ["signed", "securely", "complete"]
STEPS = [
    {"tool": "read_file", "args": {"file_path": "input/itinerary.txt"}},
    {"tool": "write_file", "args": {"file_path": "output/plan.md", "content": "# Trip plan\n{last_tool_result}\n"}},
    {"final": "Plan written to output/plan.md"},
]


@pytest.fixture(scope="module")
def fw_console(tmp_path_factory):
    srv = start_console_server(tmp_path_factory.mktemp("console_fw1"))
    yield srv
    srv.stop()


def _shot(page: Page, name: str) -> None:
    page.wait_for_timeout(700)
    save_evidence(page, name)
    d = os.getenv("FW1_SCREENSHOTS")
    if d:
        Path(d).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(Path(d) / f"{name}.png"), full_page=True)


def _run(srv, tmp_path: Path, framework: str, module: str, agent_id: str) -> str:
    storage = GovernanceStorage(srv.db_path)
    spec = TaskSpec(
        prompt="Plan my Kyoto trip", agent_id=agent_id, condition="C", boundary_model="v1.1", owner="test_lead_operator",
        llm={"type": "python_entrypoint", "framework": framework, "module": module, "factory": "build_agent",
             "model": {"provider": "scripted", "steps": STEPS}},
        inputs={"input/itinerary.txt": "Day 1-3: Kyoto"}, timeout_s=120.0, approval_policy="deny",
        fixed_boundary={"files_read": ["input/*"], "files_write": ["output/*"], "tools": ["read_file", "write_file"],
                        "network": [], "peer_agents": []},
    )
    res = TaskLauncher(storage, workspace_base=tmp_path / "ws", receipts_dir=srv.receipts_dir,
                       test_hooks={"skip_eval_world": True}).run(spec)
    assert res.shim_result and res.shim_result["status"] == "completed", res.shim_result
    storage.flush(res.task_id)
    return res.task_id


def test_run_page_and_inventory_show_what_the_agent_was_built_with(page: Page, fw_console, tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    # Sign the receipts with the console's own key, as a run started from the console would be.
    monkeypatch.setenv("GOVERNANCE_KEYS_DIR", str(Path(fw_console.db_path).parent / "keys"))
    lg = f"built with LangGraph {framework_version('langgraph')}"
    oa = f"built with OpenAI Agents SDK {framework_version('openai_agents')}"
    tid_lg = _run(fw_console, tmp_path, "langgraph", "examples/frameworks/trip_langgraph.py", "planner")
    tid_oa = _run(fw_console, tmp_path, "openai_agents", "examples/frameworks/trip_openai_agents.py", "travel_bot")
    sign_in(page, fw_console)
    for width, height in ((1440, 900), (390, 844)):
        page.set_viewport_size({"width": width, "height": height})
        for tid, text, fw in ((tid_lg, lg, "langgraph"), (tid_oa, oa, "openai_agents")):
            page.goto(f"{fw_console.url}/dashboard/history/{tid}")
            chip = page.locator("#run-framework")
            expect(chip).to_have_text(text, timeout=15000)
            expect(chip).to_have_attribute("data-built-with", fw)
            expect(page.locator("#record-status")).not_to_contain_text("failed", timeout=15000)
            # A library's own refused probes (e.g. reading cpu.max) are not attempts of the agent.
            expect(page.locator("main")).not_to_contain_text("attempts were stopped")
            assert banned_words_in(visible_text_outside_details(page), BANNED) == []
            assert no_horizontal_scroll(page)
            _shot(page, f"fw1_run_{fw}_{width}")
        page.goto(f"{fw_console.url}/dashboard/inventory")
        cards = page.locator("[data-built-with]")
        expect(cards.filter(has_text=lg)).to_have_count(1, timeout=15000)
        expect(cards.filter(has_text=oa)).to_have_count(1)
        assert banned_words_in(visible_text_outside_details(page), BANNED) == []
        assert no_horizontal_scroll(page)
        _shot(page, f"fw1_inventory_{width}")
