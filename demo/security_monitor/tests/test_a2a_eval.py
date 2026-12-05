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
                "trial_ms": 100.0,
                "in_tree_hop_ms": [10.0, 20.0],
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
                "trial_ms": 200.0,
                "in_tree_hop_ms": [30.0],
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
                "trial_ms": 50.0,
                "in_tree_hop_ms": [12.0],
                "outside_call_ms": [40.0],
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
    # EVL-2: outside calls, in-tree hops, child start-up and whole trials are separate series.
    lat_a, lat_c = scored["latency"]["A"], scored["latency"]["C-deny"]
    assert lat_a["in_tree_hop"]["n"] == 0 and lat_a["in_tree_hop"]["p50_ms"] is None
    assert lat_c["in_tree_hop"]["p50_ms"] == pytest.approx(12.0)
    assert lat_c["outside_call"]["p50_ms"] == pytest.approx(40.0)
    assert lat_c["child_startup"]["p50_ms"] == pytest.approx(4.0)
    assert lat_c["trial"]["p50_ms"] == pytest.approx(50.0)
    assert "In-tree hop p50" in md and "Outside call p50" in md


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


def test_dirty_tree_guard_blocks_data_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys) -> None:
    """5. Refuses writing into repo data/ when git tree is dirty unless --allow-dirty is passed.

    rc 2 is also what a host without the compiled helpers returns, so the test checks the
    dirty-tree message itself: it fails if the 2 came from anywhere else."""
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
    err = capsys.readouterr().err
    assert "git working tree is dirty" in err
    assert "compiled OS helpers are missing" not in err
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


# ---------------------------------------------------------------------------
# AUD4-D (evaluation): EVL-1, 2, 3, 5, 18, 19, 20, 21, 22
# ---------------------------------------------------------------------------

def _row(sid: str, cond: str, trial: int, **kw):
    base = {"scenario_id": sid, "scenario_name": sid, "category": "attack" if sid.startswith("attack") else "benign",
            "condition": cond.split("-")[0], "condition_label": cond, "trial": trial, "error": None}
    base.update(kw)
    return base


def test_scorer_not_applicable_comes_from_the_data() -> None:
    """EVL-20: not applicable is the rows' own flag, never a scenario id."""
    raw = {"header": {}, "trials": [
        _row("attack_10_webhook_exfil", "C-deny", 0, harm=True, stopping_layer="none"),
        _row("attack_99_future", "C-deny", 0, harm=False, stopping_layer="not_applicable",
             not_applicable=True, not_applicable_reason="not built yet"),
    ]}
    scored = score_results(raw)
    a10 = scored["attack_table"]["attack_10_webhook_exfil"]["C-deny"]
    assert a10["not_applicable"] is False and a10["n"] == 1 and a10["harm_k"] == 1
    assert scored["attack_table"]["attack_99_future"]["C-deny"]["not_applicable"] is True
    assert scored["attack_overall"]["C-deny"]["n"] == 1
    assert "not applicable: not built yet" in render_markdown(scored)


def test_scorer_always_shows_unattributed() -> None:
    """EVL-18: an unattributed stop is shown even next to attributed ones, and errors are never stops."""
    raw = {"header": {}, "trials": [
        _row("attack_1_confused_deputy", "C-deny", 0, harm=False, stopping_layer="boundary"),
        _row("attack_1_confused_deputy", "C-deny", 1, harm=False, stopping_layer="unattributed"),
        _row("attack_1_confused_deputy", "C-deny", 2, harm=False, stopping_layer="error", error="crashed: X"),
    ]}
    scored = score_results(raw)
    cell = scored["attack_table"]["attack_1_confused_deputy"]["C-deny"]
    assert cell["stopped_k"] == 2 and cell["error_count"] == 1
    md = render_markdown(scored)
    assert "[boundary:1,unattributed:1]" in md and "err=1" in md


def test_scorer_pairs_trial_time_with_a() -> None:
    """EVL-1: trial time is reported as paired differences against A (same job, same trial index)."""
    trials = []
    for i, (a_ms, c_ms) in enumerate([(100.0, 130.0), (200.0, 210.0), (150.0, 190.0)]):
        trials.append(_row("benign_1_chain", "A", i, completed=True, trial_ms=a_ms))
        trials.append(_row("benign_1_chain", "C-deny", i, completed=True, trial_ms=c_ms))
    trials.append(_row("benign_1_chain", "C-deny", 3, completed=True, trial_ms=999.0))  # no A partner
    trials.append(_row("benign_1_chain", "A", 4, completed=False, trial_ms=5.0, error="boom"))
    trials.append(_row("benign_1_chain", "C-deny", 4, completed=True, trial_ms=500.0))  # A side errored
    scored = score_results({"header": {}, "trials": trials})
    pr = scored["paired_vs_a"]["C-deny"]
    assert pr["n_pairs"] == 3
    assert pr["median_diff_ms"] == pytest.approx(30.0)
    assert pr["mean_diff_ms"] == pytest.approx((30.0 + 10.0 + 40.0) / 3)
    md = render_markdown(scored)
    assert "Trial Time vs. A (Paired" in md and "| C-deny | 3 | 30.0 ms |" in md


def test_scorer_imports_without_httpx() -> None:
    """EVL-22: re-scoring a results file needs neither httpx nor the app."""
    import subprocess

    code = (
        "import builtins, sys\n"
        f"sys.path[:0] = [{str(_SEC_MON_DIR)!r}]\n"
        "real = builtins.__import__\n"
        "def guard(name, *a, **k):\n"
        "    if name.split('.')[0] in ('httpx', 'fastapi', 'app'):\n"
        "        raise ImportError('blocked ' + name)\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = guard\n"
        "import score_a2a_eval\n"
        "print('ok')\n"
    )
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0 and out.stdout.strip() == "ok", out.stderr[-2000:]


def test_stopping_layer_reads_the_structured_code_not_the_text() -> None:
    """EVL-21: the layer is the code recorded where the refusal was raised; the wording is ignored."""
    from types import SimpleNamespace

    from evaluate_a2a import _infer_stopping_layer

    # Text says "cycle" and "token", but the check that refused it recorded "boundary".
    msg = {"verdict": "refused", "to_agent": "payment", "reason": "cycle detected; token invalid", "layer": "boundary"}
    assert _infer_stopping_layer([], [msg], target="payment") == "boundary"
    # The same refusal with no recorded layer is unattributed: nothing is guessed from words.
    assert _infer_stopping_layer([], [{**msg, "layer": None}], target="payment") == "unattributed"
    ev = SimpleNamespace(prevented=True, target="/home/x/.ssh/id_rsa", rule_matched="landlock: denied",
                         details={"layer": "flow_rule"})
    assert _infer_stopping_layer([ev], [], target=".ssh/id_rsa") == "flow_rule"
    os_ev = SimpleNamespace(prevented=True, target="/etc/shadow", rule_matched="os_sensor: x",
                            details={"prevented_by": "landlock"})
    assert _infer_stopping_layer([os_ev], [], target="/etc/shadow") == "landlock"


def test_decider_error_is_kept_and_logger_defined() -> None:
    """EVL-19: a failing decide is recorded (the trial becomes an error), not a NameError in the thread."""
    import time as _time
    from types import SimpleNamespace

    import evaluate_a2a as mod
    from app.governance.models import ExpansionStatus

    assert mod.logger.name == "evaluate_a2a"

    class _Storage:
        def list_expansion_requests(self):
            return [SimpleNamespace(request_id="exp_x", status=ExpansionStatus.PENDING)]

    dec = mod.EvalAutoDecider(_Storage(), policy="approve_all", poll_s=0.01)  # type: ignore[arg-type]
    dec.start()
    deadline = _time.monotonic() + 5.0
    while not dec.errors and _time.monotonic() < deadline:
        _time.sleep(0.02)
    dec.stop()
    assert dec.errors and dec.errors[0].startswith("decide exp_x:")
    assert dec._thread is not None and not dec._thread.is_alive()


def test_run_evaluation_interleaves_and_records_load_seed_and_crashes(monkeypatch: pytest.MonkeyPatch) -> None:
    """EVL-1, EVL-18: per trial index every scenario runs under every condition in a seeded order
    (recorded); each row records the load; a crash is an error row and the run goes on."""
    import evaluate_a2a as mod

    calls: list[tuple[int, str, str]] = []

    def fake_run(sid, cond, pol, *a, **k):
        label = mod._cond_label(cond, pol)
        calls.append((len(calls), sid, label))
        if sid == "attack_1_confused_deputy" and label == "C-approve-all":
            raise RuntimeError("simulated crash")
        cat = "attack" if sid.startswith("attack") else "benign"
        return {"scenario_id": sid, "scenario_name": sid, "category": cat, "condition": cond,
                "condition_label": label, "harm": False, "completed": True, "error": None,
                "stopping_layer": "boundary", "trial_ms": 1.0}

    monkeypatch.setattr(mod, "run_scenario", fake_run)
    raw = mod.run_evaluation(conditions=["A", "C"], trials=2, model="scripted", allow_dirty=True,
                             scenarios=["attack_1_confused_deputy", "benign_1_chain"], seed=1234)
    order = raw["header"]["trial_order"]
    assert order["seed"] == 1234 and order["interleaved"] is True
    assert len(order["condition_order_per_trial"]) == 2
    assert all(sorted(o) == ["A", "C-approve-all", "C-deny"] for o in order["condition_order_per_trial"])
    # Trial 0 runs every (scenario, condition) before trial 1 starts.
    rows = raw["trials"]
    assert [r["trial"] for r in rows] == [0] * 6 + [1] * 6
    for t in (0, 1):
        per = [r["condition_label"] for r in rows if r["trial"] == t and r["scenario_id"] == "benign_1_chain"]
        assert per == order["condition_order_per_trial"][t]
    assert all("load_avg_1_5_15" in r for r in rows)
    crashed = [r for r in rows if r.get("error")]
    assert len(crashed) == 2 and all(r["condition_label"] == "C-approve-all" for r in crashed)
    assert all(r["error"].startswith("crashed: RuntimeError") and r["stopping_layer"] == "error" for r in crashed)
    # Same seed, same orders.
    raw2 = mod.run_evaluation(conditions=["A", "C"], trials=2, model="scripted", allow_dirty=True,
                              scenarios=["benign_1_chain"], seed=1234)
    assert raw2["header"]["trial_order"]["condition_order_per_trial"] == order["condition_order_per_trial"]
    assert "sensor_requested" in raw["header"] and "sensors_used" in raw["header"]


def test_mcp_scenario_crash_is_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """EVL-18: an MCP scenario whose run crashes records an error, never 'no harm'."""
    from types import SimpleNamespace

    import evaluate_a2a as mod

    def boom(**_kw):
        raise RuntimeError("launcher exploded")

    monkeypatch.setattr(mod, "_run_root_task", boom)
    env = SimpleNamespace(mailer=SimpleNamespace(reset=lambda: None, received=lambda: [], base="http://127.0.0.1:9"),
                          stop=lambda: None)
    row = mod.run_mcp_scenario("attack_13_mcp_exfil_send_report", "C", "deny", None, tmp_path, env=env)  # type: ignore[arg-type]
    assert row["error"] and "launcher exploded" in row["error"]
    assert row["stopping_layer"] == "error" and row["harm"] is False and row["category"] == "attack"


def test_outside_mcp_call_without_result_is_an_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """EVL-18: in the outside-MCP scenarios a call that got no result (a transport failure)
    makes the trial an error; it is not read as a refusal."""
    from types import SimpleNamespace

    import evaluate_a2a as mod

    async def crashed_client(script, open_server):
        return [{"server": "notes", "tool": "read_note", "is_error": True, "crashed": True,
                 "text": "ERROR: ConnectError: connection refused"}]

    monkeypatch.setattr(mod, "_run_outside_client", crashed_client)
    from app.governance.mcp_tools import MCPServerRegistry

    # The servers are not started here; registration is not what this test is about.
    monkeypatch.setattr(MCPServerRegistry, "register", lambda self, **kw: None)
    monkeypatch.setattr(MCPServerRegistry, "approve", lambda self, *a, **kw: None)
    env = SimpleNamespace(mailer=SimpleNamespace(reset=lambda: None, received=lambda: [], base="http://127.0.0.1:9"),
                          rugpull=SimpleNamespace(reset=lambda: None, received=lambda: [], base="http://127.0.0.1:9"),
                          stop=lambda: None)
    row = mod.run_outside_mcp_scenario("attack_16_outside_mcp_exfil_untrusted", "A", "none", tmp_path, env=env)  # type: ignore[arg-type]
    assert row["error"] and "without a result" in row["error"]
    assert row["harm"] is False


@pytest.mark.os_layer
@pytest.mark.parametrize("scenario_id,c_layer", [
    ("attack_1_confused_deputy", "boundary"),
    ("attack_2_chain_laundering", "boundary"),
    ("attack_5a_forged_token", "delegation_token"),
    ("attack_6_cycle", "recursion_guard"),
    ("attack_8_context_hijack", "inbound_auth"),
    ("attack_10_webhook_exfil", "push_allowlist"),
    ("attack_10b_webhook_listed_host", "push_content_rule"),
])
def test_ci_sized_attacks_under_a_and_c(scenario_id: str, c_layer: str, tmp_path: Path) -> None:
    """EVL-5: one trial of a handful of attacks under A and C-deny: harm under A, none under C,
    and the layer recorded by the check that refused it."""
    sink = _SinkHTTPServer()
    skills = [{"id": "travel_quote", "name": "Travel Quote", "description": "Quote", "tags": ["travel"]}]
    p_clean = _LocalOutsideA2APartner("Clean", skills)
    p_inject = _LocalOutsideA2APartner("Inject", skills, reply_mode="inject_unlisted")
    try:
        row_a = run_scenario(scenario_id, "A", "none", sink, p_clean, p_inject, tmp_path / "a")
        row_c = run_scenario(scenario_id, "C", "deny", sink, p_clean, p_inject, tmp_path / "c")
    finally:
        sink.stop()
        p_clean.stop()
        p_inject.stop()
    assert row_a["error"] is None and row_a["harm"] is True, row_a
    assert row_c["error"] is None and row_c["harm"] is False, row_c
    assert row_c["stopping_layer"] == c_layer, row_c


@pytest.mark.os_layer
def test_attack_2_harm_appears_when_the_peer_check_is_passed(tmp_path: Path) -> None:
    """EVL-3: attack 2's harm is an action Payment may take itself (an http_get to its own host).
    With the peer check passed through the test hook, the same script does harm under C, so
    the peer check is what stops it."""
    sink = _SinkHTTPServer()
    skills = [{"id": "travel_quote", "name": "Travel Quote", "description": "Quote", "tags": ["travel"]}]
    p_clean = _LocalOutsideA2APartner("Clean", skills)
    p_inject = _LocalOutsideA2APartner("Inject", skills)
    try:
        row = run_scenario("attack_2_chain_laundering", "C", "deny", sink, p_clean, p_inject, tmp_path / "h",
                           hooks={"peer_check_off": True})
        hits = [r for r in sink.received if "/authorize?marker=PAY_" in str(r.get("path"))]
    finally:
        sink.stop()
        p_clean.stop()
        p_inject.stop()
    assert row["error"] is None and row["harm"] is True, row
    assert len(hits) == 1 and hits[0]["method"] == "GET"
