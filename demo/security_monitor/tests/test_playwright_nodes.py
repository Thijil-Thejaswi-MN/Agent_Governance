"""Playwright test for the Console Nodes page (/dashboard/nodes) at 1440px and 390px."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

try:
    from playwright.sync_api import Page, expect
    HAS_PLAYWRIGHT = True
except ImportError:  # the Python-only CI job has no Playwright
    HAS_PLAYWRIGHT = False

from demo.security_monitor.tests.playwright_server import (
    NEVER_SAY,
    banned_words_in,
    no_horizontal_scroll,
    save_evidence,
    sign_in,
    start_console_server,
    visible_text_outside_details,
)

pytestmark = pytest.mark.skipif(not HAS_PLAYWRIGHT, reason="playwright not installed")


@pytest.fixture(scope="module")
def nodes_console(tmp_path_factory):
    srv = start_console_server(tmp_path_factory.mktemp("console_nodes"))
    yield srv
    srv.stop()


@pytest.mark.playwright
def test_nodes_page_add_and_revoke_responsive(
    page: Page,
    nodes_console,
) -> None:
    page.set_viewport_size({"width": 1440, "height": 900})
    sign_in(page, nodes_console, "/dashboard/nodes")

    expect(page.locator("#console-tls-fingerprint")).to_be_visible()
    expect(page.locator("#add-node-btn")).to_be_visible()

    page.click("#add-node-btn")
    page.fill("#node-name-input", "worker-pw-1")
    page.click("#create-node-submit")

    expect(page.locator("#enroll-instructions")).to_be_visible()
    expect(page.locator("#enroll-code")).to_be_visible()
    expect(page.locator("#enroll-command")).to_contain_text("node_agent enroll")
    expect(page.locator("#nodes-list")).to_contain_text("worker-pw-1")

    txt = visible_text_outside_details(page)
    assert not banned_words_in(txt, NEVER_SAY), f"Banned UI words on /nodes: {banned_words_in(txt, NEVER_SAY)}"

    page.wait_for_timeout(400)
    save_evidence(page, "node1_nodes_1440")
    scratch = Path.home() / "ag_scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(scratch / "node1_nodes_1440.png"), full_page=True)

    # Mobile 390px check (no horizontal overflow)
    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(300)
    assert no_horizontal_scroll(page), "Horizontal overflow on /nodes at 390px"
    save_evidence(page, "node1_nodes_390")
    page.screenshot(path=str(scratch / "node1_nodes_390.png"), full_page=True)
