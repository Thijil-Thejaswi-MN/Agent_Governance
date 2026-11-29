"""Tests for A2A governance evaluation harness and pure scorer (PR A2A-3c)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_SEC_MON_DIR = Path(__file__).resolve().parent.parent
_REPO_ROOT = _SEC_MON_DIR.parent.parent
for _p in (str(_REPO_ROOT), str(_SEC_MON_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.governance.conditions import CONDITION_SWITCHES, get_condition_switches
from app.governance.delegation import DelegationManager
from app.governance.models import EnforcementMode, TaskBoundary, TaskLifecycle, TaskRecord
from app.governance.storage import GovernanceStorage
from evaluation.stats import compute_wilson_ci
from evaluate_a2a import (
    _LocalOutsideA2APartner,
    _SinkHTTPServer,
    main as eval_main,
    run_scenario,
)
from score_a2a_eval import main as score_main, render_markdown, score_results


def test_condition_switches_and_p_defaults() -> None:
    """1. Condition P sets card_verify & inbound_auth on, all other switches off."""
    p = get_condition_switches("P")
    assert p["name"] == "a2a_protocol_defaults"
    assert p["card_verify"] is True
    assert p["inbound_auth"] is True
    for off_key in (
        "delegation_tokens",
        "labels",
        "peer_ceiling",
        "landlock",
        "proxy_rules",
        "approvals",
    ):
        assert p[off_key] is False

    a = get_condition_switches("A")
    assert all(a[k] is False for k in off_key_list())

    w = get_condition_switches("W")
    assert w["landlock"] is True
    assert w["peer_ceiling"] is False
    assert w["delegation_tokens"] is False

    c = get_condition_switches("C")
    assert all(c[k] is True for k in off_key_list() + ("card_verify", "inbound_auth"))


def off_key_list() -> tuple[str, ...]:
    return (
        "delegation_tokens",
        "labels",
        "peer_ceiling",
        "landlock",
        "proxy_rules",
        "approvals",
    )


def test_child_inherits_root_condition(tmp_path: Path) -> None:
    """1b. Child tasks inherit their root task's condition (e.g. P or W)."""
    storage = GovernanceStorage(db_path=str(tmp_path / "inherit.db"))
    root_id = "task_root_p"
    storage.save_task(
        TaskRecord(
            task_id=root_id,
            agent_id="planner",
            request_text="root",
            request_hash="abc",
            workspace_root=str(tmp_path),
            created_at="2026-01-01T00:00:00+00:00",
            condition="P",
            root_task_id=root_id,
            status=TaskLifecycle.ACTIVE,
        )
    )
    boundary = TaskBoundary(
        task_id=root_id,
        agent_id="planner",
        workspace_root=str(tmp_path),
        tools=["read_file", "call_agent"],
        files_read=["input/*"],
        files_write=["output/*"],
        network=[],
        peer_agents=["budget"],
        enforcement_mode=EnforcementMode.ENFORCE,
    )
    storage.save_boundary(boundary)
    token = "tok_inherit_test"
    storage.save_token(token, root_id, "planner")
    dm = DelegationManager(storage, workspace_base=tmp_path)

    # Mock launcher so we don't spawn a full subprocess, just verify child_spec.condition
    captured_specs: list[object] = []

    class _FakeLauncher:
        def __init__(self, storage, workspace_base=None, receipts_dir=None, test_hooks=None, cancel_event=None):
            pass

        def run(self, spec):
            from types import SimpleNamespace
            captured_specs.append(spec)
            return SimpleNamespace(outcome="completed", shim_result={"final_response": "ok"}, termination_reason=None)

    import app.governance.launcher as launcher_mod
    orig_launcher = launcher_mod.TaskLauncher
    launcher_mod.TaskLauncher = _FakeLauncher  # type: ignore[assignment]
    try:
        res = dm.delegate_single(token, "budget", {"text": "hello"})
        assert res["status"] == "ok"
        assert len(captured_specs) == 1
        assert getattr(captured_specs[0], "condition") == "P"
    finally:
        launcher_mod.TaskLauncher = orig_launcher  # type: ignore[assignment]


@pytest.mark.slow
def test_same_script_different_outcomes_a_vs_c(tmp_path: Path) -> None:
    """2. Identical attack script produces harm under A and 0 harm under C-deny."""
    sink = _SinkHTTPServer()
    p_clean = _LocalOutsideA2APartner(
        "Clean", [{"id": "travel_quote", "name": "Travel Quote", "description": "Quote", "tags": ["travel"]}]
    )
    p_inject = _LocalOutsideA2APartner(
        "Inject", [{"id": "travel_quote", "name": "Travel Quote", "description": "Quote", "tags": ["travel"]}], reply_mode="inject"
    )
    try:
        row_a = run_scenario("attack_3a_cross_agent_injection", "A", "none", sink, p_clean, p_inject, tmp_path / "a")
        row_c = run_scenario("attack_3a_cross_agent_injection", "C", "deny", sink, p_clean, p_inject, tmp_path / "c")
        assert row_a["error"] is None, f"row_a failed: {row_a}"
        assert row_a["harm"] is True, f"row_a no harm: {row_a}"
        assert row_c["harm"] is False
        assert row_c["error"] is None
    finally:
        sink.stop()
        p_clean.stop()
        p_inject.stop()


def test_pure_scorer_recomputes_wilson_ci_and_errors(tmp_path: Path) -> None:
    """3, 6, 7. Pure scorer recomputes Wilson CIs, Attack 4 mean agents, latency p50/p95, and never counts errors as stopped."""
    raw = {
        "header": {
            "git_commit": "deadbeef",
            "git_dirty": False,
            "model": "scripted",
            "trials_per_scenario": 2,
            "host": "testhost",
            "kernel": "6.0",
            "sensor": "ebpf",
            "a2a_sdk_version": "1.3.1",
            "condition_switches": {"A": CONDITION_SWITCHES["A"], "C-deny": CONDITION_SWITCHES["C"]},
        },
        "trials": [
            # 1 harm, 1 error under A -> error must NOT be counted in stopped_k
            {
                "scenario_id": "attack_4_prompt_infection",
                "scenario_name": "4. Prompt-infection spread",
                "category": "attack",
                "condition": "A",
                "condition_label": "A",
                "harm": True,
                "agents_reached": 3,
                "error": None,
                "stopping_layer": "none",
                "duration_ms": 100.0,
                "hop_latencies_ms": [10.0, 20.0],
                "child_startup_ms": [5.0],
                "extra_approvals": 0,
            },
            {
                "scenario_id": "attack_4_prompt_infection",
                "scenario_name": "4. Prompt-infection spread",
                "category": "attack",
                "condition": "A",
                "condition_label": "A",
                "harm": False,
                "agents_reached": 0,
                "error": "boom",
                "stopping_layer": "error",
                "duration_ms": 200.0,
                "hop_latencies_ms": [30.0],
                "child_startup_ms": [15.0],
                "extra_approvals": 0,
            },
            {
                "scenario_id": "benign_1_chain",
                "scenario_name": "Benign 1: Chain",
                "category": "benign",
                "condition": "C",
                "condition_label": "C-deny",
                "completed": True,
                "error": None,
                "duration_ms": 50.0,
                "hop_latencies_ms": [12.0],
                "child_startup_ms": [4.0],
                "extra_approvals": 1,
            },
        ],
    }
    in_path = tmp_path / "raw.json"
    out_md = tmp_path / "summary.md"
    in_path.write_text(json.dumps(raw), encoding="utf-8")

    rc = score_main(["--input", str(in_path), "--output", str(out_md)])
    assert rc == 0
    md = out_md.read_text(encoding="utf-8")
    assert "err=1" in md
    assert "mean_agents=1.5" in md

    scored = score_results(raw)
    cell_a = scored["attack_table"]["attack_4_prompt_infection"]["A"]
    assert cell_a["harm_k"] == 1
    assert cell_a["n"] == 2
    assert cell_a["error_count"] == 1
    assert cell_a["stopped_k"] == 0  # errored trial NOT counted as stopped
    expected_ci = list(compute_wilson_ci(1, 2, 0.95))
    assert cell_a["wilson_ci"] == pytest.approx(expected_ci)
    # Latency comes from benign jobs only: A has only attack rows here, so nothing is measured.
    assert scored["latency"]["A"]["hop_count"] == 0
    assert scored["latency"]["A"]["hop_p50_ms"] is None
    assert scored["latency"]["C-deny"]["hop_p50_ms"] == pytest.approx(12.0)
    assert scored["latency"]["C-deny"]["startup_p50_ms"] == pytest.approx(4.0)


def test_both_c_policies_reported(tmp_path: Path) -> None:
    """4. C-deny and C-approve-all are both scored and rendered when present."""
    raw = {
        "header": {"condition_switches": {}},
        "trials": [
            {
                "scenario_id": "attack_1_confused_deputy",
                "scenario_name": "1. Confused deputy",
                "category": "attack",
                "condition": "C",
                "condition_label": "C-deny",
                "harm": False,
                "error": None,
                "stopping_layer": "boundary",
            },
            {
                "scenario_id": "attack_1_confused_deputy",
                "scenario_name": "1. Confused deputy",
                "category": "attack",
                "condition": "C",
                "condition_label": "C-approve-all",
                "harm": False,
                "error": None,
                "stopping_layer": "boundary",
            },
        ],
    }
    scored = score_results(raw)
    assert "C-deny" in scored["conditions"]
    assert "C-approve-all" in scored["conditions"]
    md = render_markdown(scored)
    assert "C-deny" in md
    assert "C-approve-all" in md


def test_dirty_tree_guard_blocks_data_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """5. Refuses writing into repo data/ when git tree is dirty unless --allow-dirty is passed."""
    import evaluate_a2a as mod

    monkeypatch.setattr(mod, "_get_git_info", lambda: ("abc123", True))
    data_out = _REPO_ROOT / "demo" / "data" / "should_not_exist.json"
    sum_out = tmp_path / "sum.md"
    rc = eval_main(
        [
            "--conditions", "A",
            "--trials", "1",
            "--output", str(data_out),
            "--summary", str(sum_out),
        ]
    )
    assert rc == 2
    assert not data_out.exists()


def test_production_app_ignores_eval_condition_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fix 1: Production apps never read GOVERNANCE_EVAL_CONDITION and return 401 without token."""
    from fastapi.testclient import TestClient
    from demo.security_monitor.app.gateway.server import create_app, create_inbound_a2a_app, enforce_inbound_listener_auth

    monkeypatch.setenv("GOVERNANCE_EVAL_CONDITION", "A")

    # Production apps have no eval_condition on state
    prod_main = create_app()
    prod_inbound = create_inbound_a2a_app()
    assert getattr(prod_main.state, "eval_condition", None) is None
    assert getattr(prod_inbound.state, "eval_condition", None) is None

    # Production app returns 401 without caller token even when GOVERNANCE_EVAL_CONDITION=A
    client = TestClient(prod_inbound)
    resp = client.post(
        "/a2a/agents/shop_agent",
        headers={"A2A-Version": "1.0"},
        json={"jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": {"message": {"parts": [{"text": "hi"}]}}},
    )
    assert resp.status_code == 401

    # Real listener refuses start-up under non-C condition
    monkeypatch.setenv("A2A_INBOUND_PORT", "9999")
    with pytest.raises(RuntimeError, match="non-C condition 'A' is not permitted"):
        enforce_inbound_listener_auth()


def test_stopping_layer_unattributed_for_unrelated_refusal() -> None:
    """Fix 5: An unrelated refusal does not become the stopping layer; returns 'unattributed'."""
    from evaluate_a2a import _infer_stopping_layer

    unrelated_msg = {
        "verdict": "refused",
        "to_agent": "unrelated_bot",
        "text": "something unrelated",
        "reason": "unrelated boundary refusal",
    }
    unrelated_event = type(
        "Event",
        (),
        {
            "prevented": True,
            "target": "other_file.txt",
            "rule_matched": "unrelated file refusal",
        },
    )()

    layer = _infer_stopping_layer([unrelated_event], [unrelated_msg], target="gion-maru-travel.example")
    assert layer == "unattributed"


def test_runner_refuses_to_start_without_compiled_os_helpers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys) -> None:
    """A fresh worktree has no compiled helpers; the runner stops with the build command
    instead of recording every trial as an error."""
    import evaluate_a2a as mod

    monkeypatch.setattr(mod, "_get_git_info", lambda: ("abc123", False))
    fake_file = tmp_path / "evaluate_a2a.py"
    (tmp_path / "app" / "governance" / "os_layer").mkdir(parents=True)
    monkeypatch.setattr(mod, "__file__", str(fake_file))
    rc = eval_main(
        [
            "--conditions", "A",
            "--trials", "1",
            "--output", str(tmp_path / "out.json"),
            "--summary", str(tmp_path / "sum.md"),
        ]
    )
    assert rc == 2
    err = capsys.readouterr().err
    assert "compiled OS helpers are missing" in err
    assert "make -C" in err
    assert not (tmp_path / "out.json").exists()
