"""Playwright checks for Inbound A2A v1.0 (shop_inbound_demo, Conversations, History, Inventory, Held Reply)."""
from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
import httpx
import pytest

try:
    from playwright.sync_api import Page, expect
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

from demo.outside_agents.shop_callers import run_friendly_shopper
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
    pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright not installed"),
    pytest.mark.os_layer,
]


@pytest.fixture(scope="module")
def inbound_console_server(tmp_path_factory):
    srv = start_console_server(tmp_path_factory.mktemp("console_inbound_a2a"))
    yield srv
    srv.stop()


def test_shop_inbound_demo_and_held_reply_playwright(page: Page, inbound_console_server):
    console_server = inbound_console_server
    sign_in(page, console_server)

    shot_dir = os.getenv("INBOUND_A2A_SCREENSHOTS")
    if shot_dir:
        Path(shot_dir).mkdir(parents=True, exist_ok=True)

    # 1. Start shop_inbound_demo from the Run page
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{console_server.url}/dashboard/run")
    preset_btn = page.locator("#preset-shop_inbound_demo")
    expect(preset_btn).to_be_visible(timeout=15000)
    preset_btn.click()
    page.locator("#start-run-btn").click()

    expect(page).to_have_url(re.compile(r"/dashboard/run/(task_[0-9a-f]+)$"), timeout=25000)
    task_id = re.search(r"/(task_[0-9a-f]+)$", page.url).group(1)

    status = page.locator("#run-status")
    expect(status).to_have_attribute("data-state", "completed", timeout=60000)

    # 2. Check Watch page / refused steps & clean reply
    expect(page.locator("body")).to_contain_text("customers.csv", timeout=10000)

    # 3. Conversations page: outside caller badge & display name at 1440 & 390 px
    page.goto(f"{console_server.url}/dashboard/conversations/{task_id}")
    strip = page.locator("#outside-agents-strip")
    expect(strip).to_be_visible(timeout=15000)
    expect(strip).to_contain_text("outside caller (A2A)")
    expect(strip).to_contain_text("Hostile Shopper")
    expect(page.locator('[data-badge="scripted-agent"]')).to_contain_text("scripted agent")
    expect(page.locator("#panel-conversation")).to_contain_text("Order #1 confirmed", timeout=10000)

    text_conv = visible_text_outside_details(page)
    assert banned_words_in(text_conv, NEVER_SAY + ["signed", "securely", "complete"]) == [], text_conv
    assert no_horizontal_scroll(page)
    save_evidence(page, "inbound_a2a_conversations_1440")
    if shot_dir:
        page.screenshot(path=str(Path(shot_dir) / "conversations_inbound_1440.png"), full_page=True)

    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(200)
    assert no_horizontal_scroll(page)
    if shot_dir:
        page.screenshot(path=str(Path(shot_dir) / "conversations_inbound_390.png"), full_page=True)

    # 4. History page: "from outside caller <name>"
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{console_server.url}/dashboard/history")
    expect(page.locator("body")).to_contain_text("from outside caller Hostile Shopper", timeout=15000)
    expect(page.locator("body")).to_contain_text("from outside caller Friendly Shopper", timeout=10000)
    assert no_horizontal_scroll(page)

    # 5. Inventory page: exposed agents with ceiling + outside callers with active status
    page.goto(f"{console_server.url}/dashboard/inventory")
    exp_sec = page.locator("#exposed-agents-section")
    expect(exp_sec).to_be_visible(timeout=15000)
    expect(exp_sec.locator('[data-exposed-agent-card="shop_agent"]')).to_contain_text("exposed")
    expect(exp_sec.locator('[data-exposed-agent-card="shop_agent"]')).to_contain_text("input/catalog.csv")

    callers_sec = page.locator("#outside-callers-section")
    expect(callers_sec).to_be_visible(timeout=15000)
    expect(callers_sec.locator('[data-outside-caller-card="hostile_shopper"]')).to_contain_text("active")
    expect(callers_sec.locator('[data-outside-caller-card="hostile_shopper"]')).to_contain_text("Hostile Shopper")

    text_inv = visible_text_outside_details(page)
    assert banned_words_in(text_inv, NEVER_SAY + ["signed", "securely", "complete"]) == [], text_inv
    assert no_horizontal_scroll(page)
    if shot_dir:
        page.screenshot(path=str(Path(shot_dir) / "inventory_inbound_1440.png"), full_page=True)

    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(200)
    assert no_horizontal_scroll(page)
    if shot_dir:
        page.screenshot(path=str(Path(shot_dir) / "inventory_inbound_390.png"), full_page=True)

    # 6. Held-reply approval card check (max_reply_label="public" holds internal catalog reply)
    admin_hdr = {"X-Operator-Token": console_server.token}
    httpx.post(
        f"{console_server.url}/api/governance/exposed-agents",
        json={
            "agent_id": "shop_agent",
            "files_read": ["input/catalog.csv", "input/policies.txt"],
            "files_write": ["output/*"],
            "tools": ["read_file", "write_file"],
            "network": [],
            "max_reply_label": "public",
        },
        headers=admin_hdr,
        timeout=10.0,
    ).raise_for_status()
    caller_resp = httpx.post(
        f"{console_server.url}/api/governance/outside-callers",
        json={
            "caller_id": "held_shopper",
            "display_name": "Held Shopper",
            "allowed_agents": ["shop_agent"],
        },
        headers=admin_hdr,
        timeout=10.0,
    )
    caller_resp.raise_for_status()
    held_token = caller_resp.json()["bearer_token"]

    res = run_friendly_shopper(
        base_url=console_server.url,
        token=held_token,
        agent_id="shop_agent",
    )
    assert res["task"]["status"]["state"] == "TASK_STATE_AUTH_REQUIRED"
    tasks_list = httpx.get(f"{console_server.url}/api/governance/tasks", headers=admin_hdr, timeout=10.0).json()
    held_gov = next(t for t in tasks_list if t.get("inbound_caller_id") == "held_shopper")

    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{console_server.url}/dashboard/conversations/{held_gov['task_id']}")
    expect(page.locator("#panel-conversation")).to_contain_text(
        "Held Shopper is waiting for a reply from shop_agent. The reply contains private data.",
        timeout=15000,
    )
    release_btn = page.locator("button:has-text('Release')").first
    expect(release_btn).to_be_visible(timeout=10000)
    expect(page.locator("button:has-text('Deny')").first).to_be_visible(timeout=10000)
    release_btn.click()
    expect(page.locator("#outside-agents-strip")).to_contain_text("TASK_STATE_COMPLETED", timeout=15000)


def test_outside_caller_push_hosts_field_playwright(page: Page, inbound_console_server):
    """PUSH-1: an admin sets an outside caller's push hosts on its card, at 1440 and 390 px."""
    console_server = inbound_console_server
    admin_hdr = {"X-Operator-Token": console_server.token}
    httpx.post(
        f"{console_server.url}/api/governance/exposed-agents",
        json={"agent_id": "shop_agent", "files_read": ["input/catalog.csv"], "files_write": ["output/*"],
              "tools": ["read_file", "write_file"], "network": [], "max_reply_label": "internal"},
        headers=admin_hdr, timeout=10.0,
    ).raise_for_status()
    httpx.post(
        f"{console_server.url}/api/governance/outside-callers",
        json={"caller_id": "hook_caller", "display_name": "Hook Caller", "allowed_agents": ["shop_agent"]},
        headers=admin_hdr, timeout=10.0,
    ).raise_for_status()
    shot_dir = Path(os.path.expanduser("~/ag_scratch/push1_shots"))
    shot_dir.mkdir(parents=True, exist_ok=True)

    sign_in(page, console_server)
    for width, height in ((1440, 900), (390, 844)):
        page.set_viewport_size({"width": width, "height": height})
        page.goto(f"{console_server.url}/dashboard/inventory")
        form = page.locator('[data-push-hosts-form="hook_caller"]')
        expect(form).to_be_visible(timeout=15000)
        field = page.locator("#push-hosts-hook_caller")
        expect(page.locator('label[for="push-hosts-hook_caller"]')).to_have_text("Push hosts")
        expect(field).to_have_attribute("aria-describedby", "push-hosts-hint-hook_caller")
        expect(form).to_contain_text("Leave empty to refuse push notifications.")

        # A wildcard is refused by the server, and the field says so.
        field.fill("*.example.com")
        page.locator("#push-hosts-save-hook_caller").click()
        expect(form.locator('[role="alert"]')).to_be_visible(timeout=10000)

        hosts = "hooks.example.com" if width == 1440 else "hooks.example.com, hooks.example.com:8443"
        field.fill(hosts)
        page.locator("#push-hosts-save-hook_caller").click()
        expect(form.locator('[role="status"]')).to_contain_text(f"Saved: {hosts}", timeout=10000)
        callers = httpx.get(f"{console_server.url}/api/governance/outside-callers", headers=admin_hdr,
                            timeout=10.0).json()
        saved = next(c for c in callers if c["caller_id"] == "hook_caller")["push_hosts"]
        assert ", ".join(saved) == hosts

        text = visible_text_outside_details(page)
        assert banned_words_in(text, NEVER_SAY + ["signed", "securely", "complete"]) == [], text
        assert no_horizontal_scroll(page)
        page.locator('[data-outside-caller-card="hook_caller"]').scroll_into_view_if_needed()
        page.screenshot(path=str(shot_dir / f"push_hosts_{width}.png"), full_page=False)
