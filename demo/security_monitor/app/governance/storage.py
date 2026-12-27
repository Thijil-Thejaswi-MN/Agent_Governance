"""SQLite persistence for the Task-Aware Governance Layer.

Uses a dedicated database file (governance.db, configurable via GOVERNANCE_DB_PATH)
to maintain isolation from the existing A2A security gateway.
"""
from __future__ import annotations

import json
import os
import sqlite3
import asyncio
import collections
import datetime
import hashlib
import hmac
import logging
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from .models import (
    TaskRecord,
    TaskBoundary,
    GovernanceEvent,
    ExpansionRequest,
    ExpansionStatus,
    ProvenanceRecord,
    TaskLifecycle,
    EnforcementMode,
    EventSource,
    EventVerdict,
    RiskTier,
    TaskAction,
)
from .discovery.models import (
    DiscoveredAgent,
    DiscoveryScanRecord,
    EvidenceItem,
)


def get_default_governance_db_path() -> Path:
    env_path = os.environ.get("GOVERNANCE_DB_PATH")
    if env_path:
        return Path(env_path)
    p = Path(__file__).resolve()
    for parent in p.parents:
        if (parent / "demo" / "data").is_dir():
            return parent / "demo" / "data" / "governance.db"
    return Path.cwd() / "governance.db"


class _ClosingConnection:
    """Wrapper around sqlite3.Connection that ensures the connection is closed upon exiting a with block."""
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __enter__(self) -> sqlite3.Connection:
        self._conn.__enter__()
        return self._conn

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            return self._conn.__exit__(exc_type, exc_val, exc_tb)
        finally:
            self._conn.close()


class TaskContextLabel(tuple):
    def __new__(cls, integrity: str, confidentiality: str):
        return super().__new__(cls, (integrity, confidentiality))

    @property
    def integrity(self) -> str:
        return self[0]

    @property
    def confidentiality(self) -> str:
        return self[1]

    def __getitem__(self, item):
        if item == "integrity":
            return self[0]
        if item == "confidentiality":
            return self[1]
        return super().__getitem__(item)

logger = logging.getLogger(__name__)


class GovernanceStorage:
    """Persistent storage manager for tasks, dynamic boundaries, tokens, and audit events."""

    _instances: dict[str, GovernanceStorage] = {}
    _instance_lock = threading.Lock()

    def __new__(cls, db_path: str | Path | None = None) -> GovernanceStorage:
        if db_path == ":memory:":
            return super().__new__(cls)
        norm_path = str(Path(db_path or get_default_governance_db_path()).resolve())
        with cls._instance_lock:
            if norm_path in cls._instances:
                inst = cls._instances[norm_path]
                if getattr(inst, "_writer_thread", None) and inst._writer_thread.is_alive():
                    return inst
            inst = super().__new__(cls)
            cls._instances[norm_path] = inst
            return inst

    def __init__(self, db_path: str | Path | None = None) -> None:
        if getattr(self, "_initialized", False):
            return
        self._initialized = True
        if db_path == ":memory:":
            self.db_path = ":memory:"
        else:
            self.db_path = str(Path(db_path or get_default_governance_db_path()).resolve())
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._step_subscribers: dict[str, list[Any]] = {}
        self._step_lock = threading.Lock()
        self._boundary_change_callbacks: list[Callable[[str | None], None]] = []
        self._task_queues: dict[str, list[tuple[str, Any]]] = {}
        self._step_counters: dict[str, int] = {}
        self._writer_lock = threading.Lock()
        self._writer_cond = threading.Condition(self._writer_lock)
        self._flush_done_cond = threading.Condition(self._writer_lock)
        self._force_flush = False
        # Items the writer has taken off the queues but not yet committed. flush() waits for
        # these too, so a read right after flush() sees every write queued before it.
        self._inflight = 0
        self.dropped_writes = 0
        self.task_dropped_writes: dict[str, int] = collections.defaultdict(int)
        self._writer_stop = threading.Event()
        self._writer_thread = threading.Thread(target=self._writer_loop, daemon=True, name="gov-batch-writer")
        self._writer_thread.start()
        self._init_schema()

    def register_boundary_change_callback(self, cb: Callable[[str | None], None]) -> None:
        self._boundary_change_callbacks.append(cb)

    def _notify_boundary_change(self, task_id: str | None = None) -> None:
        for cb in self._boundary_change_callbacks:
            try:
                cb(task_id)
            except Exception:
                pass

    def _get_raw_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=60.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=60000;")
        except Exception:
            pass
        return _ClosingConnection(conn)  # type: ignore[return-value]

    def get_connection(self) -> sqlite3.Connection:
        if hasattr(self, "_task_queues"):
            self.flush()
        return self._get_raw_connection()

    def _init_schema(self) -> None:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # 1. Tasks
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_tasks (
                    task_id TEXT PRIMARY KEY,
                    request_text TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    workspace_root TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    current_boundary_version INTEGER DEFAULT 1,
                    pid INTEGER,
                    owner TEXT,
                    team TEXT,
                    condition TEXT,
                    requested_by TEXT,
                    model TEXT,
                    parent_task_id TEXT,
                    root_task_id TEXT,
                    depth INTEGER DEFAULT 0,
                    chain TEXT,
                    node_id TEXT
                )
            """)

            # 2. Task Boundaries (versioned contracts)
            for _col, _type in (
                ("condition", "TEXT"),
                ("requested_by", "TEXT"),
                ("model", "TEXT"),
                ("org", "TEXT"),
                ("parent_task_id", "TEXT"),
                ("root_task_id", "TEXT"),
                ("depth", "INTEGER DEFAULT 0"),
                ("chain", "TEXT"),
                ("node_id", "TEXT"),
            ):
                try:
                    cursor.execute(f"ALTER TABLE governance_tasks ADD COLUMN {_col} {_type}")
                except Exception:
                    pass
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_boundaries (
                    task_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    workspace_root TEXT NOT NULL,
                    boundary_json TEXT NOT NULL,
                    enforcement_mode TEXT NOT NULL,
                    derived_by TEXT NOT NULL,
                    prompt_hash TEXT,
                    model_name TEXT,
                    parent_expansion_id TEXT,
                    created_at TEXT DEFAULT (datetime('now', 'utc')),
                    PRIMARY KEY (task_id, version)
                )
            """)

            # 3. Governance Tokens (Scoped per-task credentials)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_tokens (
                    token_hash TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    created_at TEXT DEFAULT (datetime('now', 'utc')),
                    revoked_at TEXT,
                    is_active INTEGER DEFAULT 1
                )
            """)

            # 4. Normalized Governance Audit Events
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    task_id TEXT,
                    agent_id TEXT NOT NULL,
                    pid INTEGER,
                    kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_tier TEXT NOT NULL,
                    action_taken TEXT NOT NULL,
                    prevented INTEGER NOT NULL,
                    rule_matched TEXT NOT NULL,
                    boundary_version INTEGER,
                    details_json TEXT
                )
            """)

            # 5. Dynamic Expansion Requests
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_expansions (
                    request_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_target TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    baseline_risk_tier TEXT NOT NULL,
                    effective_risk_tier TEXT NOT NULL,
                    escalated_by_provenance INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT,
                    resolved_by TEXT,
                    single_use INTEGER NOT NULL DEFAULT 0,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    timeout_seconds REAL NOT NULL DEFAULT 5.0,
                    reason TEXT
                )
            """)

            # 6. Provenance Events (All untrusted reads during task execution)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_provenance (
                    task_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    source_target TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    content_len INTEGER NOT NULL,
                    content_snippet TEXT
                )
            """)
            try:
                cursor.execute("ALTER TABLE governance_provenance ADD COLUMN content_snippet TEXT")
            except Exception:
                pass

            try:
                cursor.execute("ALTER TABLE governance_expansions ADD COLUMN reason TEXT")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE governance_expansions ADD COLUMN expires_at TEXT")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE governance_expansions ADD COLUMN action_hash TEXT")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE governance_expansions ADD COLUMN action_summary_json TEXT")
            except Exception:
                pass

            # 7. Task OS identity (M6): task_id <-> cgroup path read from /proc/<pid>/cgroup
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_os_identity (
                    task_id TEXT PRIMARY KEY,
                    cgroup_path TEXT NOT NULL UNIQUE,
                    unit_name TEXT NOT NULL,
                    scope_pid INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL,
                    source TEXT NOT NULL
                )
            """)

            # 8. Task Live Steps (Run page): timeline of execution steps
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_steps (
                    step_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    step_number INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail TEXT,
                    source_label TEXT
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_task_steps_task ON task_steps (task_id, step_number)")
            # 9. Standing rules (Console v4): saved so they survive a restart
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_standing_rules (
                    rule_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    rule_json TEXT NOT NULL
                )
            """)

            # 10. Discovered Agents (Tenant-aware agent inventory)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS discovered_agents (
                    org_id TEXT NOT NULL DEFAULT 'default',
                    discovery_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    name TEXT NOT NULL,
                    frameworks_json TEXT NOT NULL DEFAULT '[]',
                    llm_endpoints_json TEXT NOT NULL DEFAULT '[]',
                    key_names_json TEXT NOT NULL DEFAULT '[]',
                    evidence_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'shadow',
                    owner TEXT,
                    purpose TEXT,
                    linked_agent_id TEXT,
                    retired_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (org_id, discovery_id)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_discovered_agents_org_status ON discovered_agents (org_id, status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_discovered_agents_org_kind ON discovered_agents (org_id, kind)")

            # 11. Discovery Scans
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS discovery_scans (
                    scan_id TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL DEFAULT 'default',
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    status TEXT NOT NULL,
                    findings_count INTEGER DEFAULT 0,
                    unreadable_count INTEGER DEFAULT 0,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_discovery_scans_org ON discovery_scans (org_id, started_at)")

            # 12. A2A Messages
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS a2a_messages (
                    message_id TEXT PRIMARY KEY,
                    root_task_id TEXT NOT NULL,
                    parent_task_id TEXT NOT NULL,
                    child_task_id TEXT,
                    from_agent TEXT NOT NULL,
                    to_agent TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    fanout_group TEXT,
                    reply_to TEXT,
                    sent_at TEXT NOT NULL,
                    text TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reason TEXT,
                    integrity TEXT NOT NULL,
                    forwarded_from TEXT NOT NULL,
                    contains_private INTEGER NOT NULL DEFAULT 0,
                    confidentiality TEXT NOT NULL DEFAULT 'public'
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_a2a_root ON a2a_messages(root_task_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_a2a_parent ON a2a_messages(parent_task_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_a2a_sent ON a2a_messages(sent_at)")
            try:
                cursor.execute("ALTER TABLE a2a_messages ADD COLUMN confidentiality TEXT DEFAULT 'public'")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE a2a_messages ADD COLUMN transport TEXT DEFAULT 'local'")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE a2a_messages ADD COLUMN remote_task_id TEXT")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE a2a_messages ADD COLUMN card_hash TEXT")
            except Exception:
                pass
            try:
                # EVL-21: the governance layer that refused this message, set where it was refused.
                cursor.execute("ALTER TABLE a2a_messages ADD COLUMN layer TEXT")
            except Exception:
                pass

            # 16. Outside A2A Agents Registry (admin-registered with pinned JWK anchors and ceilings)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS outside_agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    card_url TEXT NOT NULL,
                    interface_url TEXT,
                    jwk_anchor_json TEXT NOT NULL,
                    allowed_callers_json TEXT NOT NULL DEFAULT '[]',
                    allowed_skills_json TEXT NOT NULL DEFAULT '[]',
                    max_label TEXT NOT NULL DEFAULT 'internal',
                    auth_type TEXT NOT NULL DEFAULT 'none',
                    auth_token_path TEXT,
                    card_json TEXT,
                    card_hash TEXT,
                    card_kid TEXT,
                    card_skills_json TEXT NOT NULL DEFAULT '[]',
                    extra_skills_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'unverified',
                    failure_reason TEXT,
                    verified_at TEXT,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            # 16b. MCP servers (MCP-1): admin-registered tool servers and their approved,
            # pinned tool definitions. No token is ever stored here, only a token file path.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS mcp_servers (
                    server_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    transport TEXT NOT NULL,
                    command TEXT,
                    args_json TEXT NOT NULL DEFAULT '[]',
                    url TEXT,
                    files_read_json TEXT NOT NULL DEFAULT '[]',
                    files_write_json TEXT NOT NULL DEFAULT '[]',
                    hosts_json TEXT NOT NULL DEFAULT '[]',
                    auth_token_path TEXT,
                    discovered_tools_json TEXT NOT NULL DEFAULT '[]',
                    approved_tools_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'unverified',
                    failure_reason TEXT,
                    discovered_at TEXT,
                    disabled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            # 17. Exposed Agents for Inbound A2A v1.0 (admin-marked with inbound ceilings)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS exposed_agents (
                    agent_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    skills_json TEXT NOT NULL DEFAULT '[]',
                    files_read_json TEXT NOT NULL DEFAULT '[]',
                    files_write_json TEXT NOT NULL DEFAULT '[]',
                    tools_json TEXT NOT NULL DEFAULT '[]',
                    network_json TEXT NOT NULL DEFAULT '[]',
                    max_reply_label TEXT NOT NULL DEFAULT 'internal',
                    exposed INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            # 18. Outside Callers for Inbound A2A v1.0 (admin-created, token hash only)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS outside_callers (
                    caller_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    allowed_agents_json TEXT NOT NULL DEFAULT '[]',
                    ceiling_json TEXT,
                    max_open_tasks INTEGER NOT NULL DEFAULT 4,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            oc_cols = {row[1] for row in cursor.execute("PRAGMA table_info(outside_callers)").fetchall()}
            if "push_hosts_json" not in oc_cols:
                # PUSH-1: hosts this caller may name in a push notification config. Empty refuses push.
                cursor.execute("ALTER TABLE outside_callers ADD COLUMN push_hosts_json TEXT NOT NULL DEFAULT '[]'")

            # PUSH-1: push notification configs of inbound A2A tasks (accepted ones only).
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS a2a_push_configs (
                    config_id TEXT NOT NULL,
                    a2a_task_id TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    pinned_ip TEXT NOT NULL,
                    token TEXT,
                    governed INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (a2a_task_id, config_id)
                )
            """)
            # PUSH-1: what happened to push for a governed task (refusals, configs, sends). Read into the
            # task's receipt; append-only.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS a2a_push_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    gov_task_id TEXT,
                    a2a_task_id TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    at TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    entry_json TEXT NOT NULL
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_a2a_push_log_task ON a2a_push_log(gov_task_id)")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS a2a_task_receipt_paths (
                    gov_task_id TEXT PRIMARY KEY,
                    receipt_path TEXT NOT NULL
                )
            """)

            # 19. Inbound A2A Context Ownership ((caller_id, agent_id) -> context_id)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS a2a_contexts (
                    context_id TEXT PRIMARY KEY,
                    caller_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            # 20. Inbound A2A Tasks (maps external A2A v1.0 task_id <-> governed gov_task_id)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS inbound_a2a_tasks (
                    a2a_task_id TEXT PRIMARY KEY,
                    context_id TEXT NOT NULL,
                    caller_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    gov_task_id TEXT,
                    request_text TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'TASK_STATE_SUBMITTED',
                    status_message TEXT,
                    reply_text TEXT,
                    held_reply_text TEXT,
                    held_request_id TEXT,
                    reply_release_state TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_inbound_a2a_caller ON inbound_a2a_tasks(caller_id, agent_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_inbound_a2a_gov ON inbound_a2a_tasks(gov_task_id)")

            # 13. Delegation Tokens (A2A tokens held server-side only)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS delegation_tokens (
                    token_hash TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    parent_token_hash TEXT,
                    token_text TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_delegation_tokens_task ON delegation_tokens(task_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_delegation_tokens_parent ON delegation_tokens(parent_token_hash)")

            # 15. Frozen tasks, for the control-plane check before a child starts
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_freezes (
                    task_id TEXT PRIMARY KEY,
                    reason TEXT,
                    frozen_at TEXT NOT NULL,
                    fail_closed INTEGER NOT NULL DEFAULT 0
                )
            """)
            tf_cols = {row[1] for row in cursor.execute("PRAGMA table_info(task_freezes)").fetchall()}
            if "fail_closed" not in tf_cols:
                cursor.execute("ALTER TABLE task_freezes ADD COLUMN fail_closed INTEGER NOT NULL DEFAULT 0")

            # 16. Remote Nodes (NODE-1)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS governance_nodes (
                    node_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    public_key TEXT,
                    key_id TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    enroll_code_hash TEXT,
                    enroll_expires_at TEXT,
                    enrolled_at TEXT,
                    last_heartbeat_at TEXT,
                    last_heartbeat_epoch REAL,
                    facts_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS node_nonces (
                    nonce TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    expires_at REAL NOT NULL
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS node_commands (
                    command_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    delivered_at TEXT,
                    acked_at TEXT
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_node_commands_node ON node_commands(node_id, status)")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS node_outputs (
                    task_id TEXT NOT NULL,
                    rel_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    content_b64 TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (task_id, rel_path)
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS node_seen_commands (
                    command_id TEXT PRIMARY KEY,
                    seen_at TEXT NOT NULL
                )
            """)

            # 14. Task Context Labels (Integrity and Confidentiality tracking)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_context_labels (
                    task_id TEXT PRIMARY KEY,
                    integrity TEXT NOT NULL DEFAULT 'trusted',
                    confidentiality TEXT NOT NULL DEFAULT 'public',
                    updated_at TEXT NOT NULL
                )
            """)
            # 21. Outside MCP clients (MCP-2): admin-created, token hash only.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS mcp_clients (
                    client_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    allowed_tools_json TEXT NOT NULL DEFAULT '[]',
                    files_json TEXT NOT NULL DEFAULT '[]',
                    private_files_json TEXT NOT NULL DEFAULT '[]',
                    max_label TEXT NOT NULL DEFAULT 'internal',
                    allow_sends_out INTEGER NOT NULL DEFAULT 0,
                    calls_per_minute INTEGER NOT NULL DEFAULT 60,
                    data_dir TEXT,
                    integrity TEXT NOT NULL DEFAULT 'trusted',
                    confidentiality TEXT NOT NULL DEFAULT 'public',
                    labels_updated_at TEXT,
                    labels_updated_reason TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    created_by TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            for col_ddl in (
                "ALTER TABLE mcp_clients ADD COLUMN integrity TEXT NOT NULL DEFAULT 'trusted'",
                "ALTER TABLE mcp_clients ADD COLUMN confidentiality TEXT NOT NULL DEFAULT 'public'",
                "ALTER TABLE mcp_clients ADD COLUMN labels_updated_at TEXT",
                "ALTER TABLE mcp_clients ADD COLUMN labels_updated_reason TEXT",
            ):
                try:
                    cursor.execute(col_ddl)
                except Exception:
                    pass

            # 22. Governed session tasks of outside MCP clients (MCP-2).
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS mcp_client_sessions (
                    task_id TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    group_kind TEXT NOT NULL,
                    group_key TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'starting',
                    calls INTEGER NOT NULL DEFAULT 0,
                    refused INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    last_call_at TEXT,
                    ended_at TEXT,
                    end_reason TEXT
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_mcp_client_sessions_client ON mcp_client_sessions(client_id)")
            for col_ddl in (
                "ALTER TABLE governance_tasks ADD COLUMN owner TEXT",
                "ALTER TABLE governance_tasks ADD COLUMN team TEXT",
                "ALTER TABLE governance_tasks ADD COLUMN timeout_s REAL",
                "ALTER TABLE mcp_servers ADD COLUMN rug_pull_restricted INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE delegation_tokens ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE delegation_tokens ADD COLUMN revoked_at TEXT",
            ):
                try:
                    cursor.execute(col_ddl)
                except Exception:
                    pass

            # 23. Incidents, response ladder timeline, task links, and versioned response policy (INC-1a).
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    subject_kind TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    subject_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'low',
                    status TEXT NOT NULL DEFAULT 'open',
                    response_level TEXT NOT NULL DEFAULT 'observe',
                    assignee TEXT,
                    opened_at TEXT NOT NULL,
                    acknowledged_at TEXT,
                    contained_at TEXT,
                    resolved_at TEXT,
                    updated_at TEXT NOT NULL,
                    policy_version INTEGER NOT NULL DEFAULT 1,
                    origin_task_id TEXT,
                    freeze_reason TEXT,
                    fail_closed INTEGER NOT NULL DEFAULT 0,
                    trigger_to_frozen_ms REAL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            for col_ddl in (
                "ALTER TABLE incidents ADD COLUMN origin_task_id TEXT",
                "ALTER TABLE incidents ADD COLUMN freeze_reason TEXT",
                "ALTER TABLE incidents ADD COLUMN fail_closed INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE incidents ADD COLUMN trigger_to_frozen_ms REAL",
                "ALTER TABLE incidents ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'",
            ):
                try:
                    cursor.execute(col_ddl)
                except Exception:
                    pass
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_subject ON incidents(subject_key, status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status, opened_at)")
            cursor.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_one_open_per_subject "
                "ON incidents(subject_key) WHERE status NOT IN ('resolved', 'false_positive')"
            )

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_timeline (
                    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_id TEXT,
                    task_id TEXT,
                    summary TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            cursor.execute(
                "CREATE INDEX IF NOT EXISTS idx_incident_timeline_inc ON incident_timeline(incident_id, entry_id)"
            )

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS task_incidents (
                    task_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    linked_at TEXT NOT NULL,
                    PRIMARY KEY (task_id, incident_id)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_task_incidents_inc ON task_incidents(incident_id)")

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_policies (
                    version INTEGER PRIMARY KEY AUTOINCREMENT,
                    policy_json TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS siem_config (
                    sink TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    config_json TEXT NOT NULL DEFAULT '{}',
                    last_success_at TEXT,
                    last_error TEXT,
                    last_error_at TEXT,
                    dropped_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    updated_by TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS siem_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL,
                    sink TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    created_epoch REAL NOT NULL,
                    delivered_at TEXT,
                    last_error TEXT,
                    UNIQUE(event_id, sink)
                )
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_siem_outbox_pending ON siem_outbox(status, next_attempt_at)")
            conn.commit()

    # --- Task Methods ---
    def save_task(self, task: TaskRecord) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_tasks (
                    task_id, request_text, request_hash, agent_id, workspace_root,
                    status, created_at, started_at, completed_at, current_boundary_version, pid, owner, team, condition, requested_by, model, org,
                    parent_task_id, root_task_id, depth, chain, timeout_s, node_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    status=excluded.status,
                    started_at=coalesce(excluded.started_at, governance_tasks.started_at),
                    completed_at=coalesce(excluded.completed_at, governance_tasks.completed_at),
                    current_boundary_version=excluded.current_boundary_version,
                    pid=coalesce(excluded.pid, governance_tasks.pid),
                    owner=coalesce(excluded.owner, governance_tasks.owner),
                    team=coalesce(excluded.team, governance_tasks.team),
                    condition=coalesce(excluded.condition, governance_tasks.condition),
                    requested_by=coalesce(excluded.requested_by, governance_tasks.requested_by),
                    model=coalesce(excluded.model, governance_tasks.model),
                    org=coalesce(excluded.org, governance_tasks.org),
                    parent_task_id=coalesce(excluded.parent_task_id, governance_tasks.parent_task_id),
                    root_task_id=coalesce(excluded.root_task_id, governance_tasks.root_task_id),
                    depth=coalesce(excluded.depth, governance_tasks.depth),
                    chain=coalesce(excluded.chain, governance_tasks.chain),
                    timeout_s=coalesce(excluded.timeout_s, governance_tasks.timeout_s),
                    node_id=coalesce(excluded.node_id, governance_tasks.node_id)
                """,
                (
                    task.task_id,
                    task.request_text,
                    task.request_hash,
                    task.agent_id,
                    task.workspace_root,
                    task.status.value,
                    task.created_at,
                    task.started_at,
                    task.completed_at,
                    task.current_boundary_version,
                    task.pid,
                    task.owner,
                    task.team,
                    getattr(task, "condition", None),
                    getattr(task, "requested_by", None),
                    getattr(task, "model", None),
                    getattr(task, "org", None) or "default",
                    getattr(task, "parent_task_id", None),
                    getattr(task, "root_task_id", None),
                    getattr(task, "depth", 0) or 0,
                    json.dumps(getattr(task, "chain", []) or []),
                    getattr(task, "timeout_s", 900.0),
                    getattr(task, "node_id", None),
                ),
            )
            conn.commit()

    def get_task(self, task_id: str) -> TaskRecord | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM governance_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if not row:
                return None
            keys = row.keys()
            return TaskRecord(
                task_id=row["task_id"],
                request_text=row["request_text"],
                request_hash=row["request_hash"],
                agent_id=row["agent_id"],
                workspace_root=row["workspace_root"],
                status=TaskLifecycle(row["status"]),
                created_at=row["created_at"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                current_boundary_version=row["current_boundary_version"],
                pid=row["pid"],
                owner=row["owner"] if "owner" in keys else None,
                team=row["team"] if "team" in keys else None,
                condition=row["condition"] if "condition" in keys else None,
                requested_by=row["requested_by"] if "requested_by" in keys else None,
                model=row["model"] if "model" in keys else None,
                org=row["org"] if "org" in keys and row["org"] else "default",
                parent_task_id=row["parent_task_id"] if "parent_task_id" in keys else None,
                root_task_id=row["root_task_id"] if "root_task_id" in keys else None,
                depth=row["depth"] if "depth" in keys and row["depth"] is not None else 0,
                chain=json.loads(row["chain"]) if ("chain" in keys and row["chain"]) else [],
                timeout_s=float(row["timeout_s"]) if ("timeout_s" in keys and row["timeout_s"] is not None) else 900.0,
                node_id=row["node_id"] if "node_id" in keys else None,
            )

    def list_tasks(self) -> list[TaskRecord]:
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM governance_tasks ORDER BY created_at DESC").fetchall()
            out = []
            for r in rows:
                k = r.keys()
                out.append(
                    TaskRecord(
                        task_id=r["task_id"],
                        request_text=r["request_text"],
                        request_hash=r["request_hash"],
                        agent_id=r["agent_id"],
                        workspace_root=r["workspace_root"],
                        status=TaskLifecycle(r["status"]),
                        created_at=r["created_at"],
                        started_at=r["started_at"],
                        completed_at=r["completed_at"],
                        current_boundary_version=r["current_boundary_version"],
                        pid=r["pid"],
                        owner=r["owner"] if "owner" in k else None,
                        team=r["team"] if "team" in k else None,
                        condition=r["condition"] if "condition" in k else None,
                        requested_by=r["requested_by"] if "requested_by" in k else None,
                        model=r["model"] if "model" in k else None,
                        org=r["org"] if "org" in k and r["org"] else "default",
                        parent_task_id=r["parent_task_id"] if "parent_task_id" in k else None,
                        root_task_id=r["root_task_id"] if "root_task_id" in k else None,
                        depth=r["depth"] if "depth" in k and r["depth"] is not None else 0,
                        chain=json.loads(r["chain"]) if ("chain" in k and r["chain"]) else [],
                        timeout_s=float(r["timeout_s"]) if ("timeout_s" in k and r["timeout_s"] is not None) else 900.0,
                        node_id=r["node_id"] if "node_id" in k else None,
                    )
                )
            return out

    def mark_node_command_seen(self, command_id: str) -> bool:
        """Record a console command_id on the node. Returns True if newly seen, False if already seen."""
        cid = str(command_id or "").strip()
        if not cid:
            return False
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO node_seen_commands (command_id, seen_at) VALUES (?, ?)",
                (cid, now_iso),
            )
            return cur.rowcount == 1

    # --- Boundary Methods ---
    def save_boundary(self, boundary: TaskBoundary) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_boundaries (
                    task_id, version, workspace_root, boundary_json, enforcement_mode,
                    derived_by, prompt_hash, model_name, parent_expansion_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, version) DO UPDATE SET
                    boundary_json=excluded.boundary_json,
                    enforcement_mode=excluded.enforcement_mode
                """,
                (
                    boundary.task_id,
                    boundary.version,
                    boundary.workspace_root,
                    boundary.model_dump_json(),
                    boundary.enforcement_mode.value,
                    boundary.derived_by,
                    boundary.prompt_hash,
                    boundary.model_name,
                    boundary.parent_expansion_id,
                ),
            )
            conn.commit()
        self._notify_boundary_change(boundary.task_id)

    def get_boundary(self, task_id: str, version: int | None = None) -> TaskBoundary | None:
        with self.get_connection() as conn:
            if version is not None:
                row = conn.execute(
                    "SELECT boundary_json FROM governance_boundaries WHERE task_id = ? AND version = ?",
                    (task_id, version),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT boundary_json FROM governance_boundaries WHERE task_id = ? ORDER BY version DESC LIMIT 1",
                    (task_id,),
                ).fetchone()
            if not row:
                return None
            return TaskBoundary.model_validate_json(row["boundary_json"])

    # --- Token Management (F6 Token-Based Task Attribution) ---
    def save_token(self, token: str, task_id: str, agent_id: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_tokens (token_hash, task_id, agent_id, is_active)
                VALUES (?, ?, ?, 1)
                ON CONFLICT(token_hash) DO NOTHING
                """,
                (token_hash, task_id, agent_id),
            )
            conn.commit()

    def lookup_task_by_token(self, token: str) -> tuple[str, str] | None:
        """Returns (task_id, agent_id) if token is valid and active, else None."""
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT task_id, agent_id FROM governance_tokens WHERE token_hash = ? AND is_active = 1",
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            return row["task_id"], row["agent_id"]

    def revoke_token(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE governance_tokens SET is_active = 0, revoked_at = datetime('now', 'utc') WHERE token_hash = ?",
                (token_hash,),
            )
            conn.commit()

    def _writer_loop(self) -> None:
        while not self._writer_stop.is_set():
            batch_items: list[tuple[str, Any]] = []
            with self._writer_cond:
                total_pending = sum(len(q) for q in self._task_queues.values())
                if total_pending < 50 and not self._force_flush:
                    self._writer_cond.wait(timeout=0.1)

                max_collect = 50 if not self._force_flush else 10000
                collected = 0
                for tid, q in list(self._task_queues.items()):
                    if not q:
                        continue
                    take = q[:(max_collect - collected)]
                    batch_items.extend(take)
                    del q[:len(take)]
                    collected += len(take)
                    if collected >= max_collect:
                        break
                self._inflight += len(batch_items)

            if batch_items:
                self._write_batch_with_retry(batch_items)

            with self._writer_cond:
                self._inflight -= len(batch_items)
                total_pending = sum(len(q) for q in self._task_queues.values())
                if total_pending == 0 and self._force_flush:
                    self._force_flush = False
                self._flush_done_cond.notify_all()

    def _write_batch_with_retry(self, items: list[tuple[str, Any]]) -> None:
        """Writes one batch; on failure retries twice, then logs what was lost (never silently)."""
        for attempt in range(3):
            try:
                self._write_batch_to_db(items)
                return
            except Exception:
                if attempt == 2:
                    self.dropped_writes += len(items)
                    logger.exception("Batched write failed after 3 attempts; %d step/event rows not stored "
                                     "(dropped_writes=%d)", len(items), self.dropped_writes)
                    return
                time.sleep(0.05 * (attempt + 1))

    def get_dropped_writes(self, task_id: str) -> int:
        """Returns the number of dropped write rows for the given task."""
        return self.task_dropped_writes.get(task_id, 0)

    def _write_batch_to_db(self, items: list[tuple[str, Any]]) -> None:
        if not items:
            return

        # Group items by task_id so each task's rows run in its own transaction
        tasks_items: dict[str, list[tuple[str, Any]]] = collections.defaultdict(list)
        for it_type, obj in items:
            tid = None
            if it_type == "step":
                tid = obj.get("task_id") if isinstance(obj, dict) else getattr(obj, "task_id", None)
            elif it_type == "event":
                tid = getattr(obj, "task_id", None) or (obj.get("task_id") if isinstance(obj, dict) else None)
            elif it_type == "a2a_msg":
                tid = (
                    obj.get("root_task_id")
                    or obj.get("parent_task_id")
                    or obj.get("child_task_id")
                    if isinstance(obj, dict)
                    else None
                )
            if not tid:
                tid = "unknown"
            tasks_items[tid].append((it_type, obj))

        for task_id, task_items in tasks_items.items():
            steps = [it[1] for it in task_items if it[0] == "step"]
            events = [it[1] for it in task_items if it[0] == "event"]
            a2a_msgs = [it[1] for it in task_items if it[0] == "a2a_msg"]

            with self._get_raw_connection() as conn:
                if steps:
                    for s in steps:
                        try:
                            conn.execute(
                                """
                                INSERT INTO task_steps (
                                    task_id, step_number, timestamp, kind, layer, verdict, summary, detail, source_label
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    s["task_id"],
                                    s["step_number"],
                                    s["timestamp"],
                                    s["kind"],
                                    s["layer"],
                                    s["verdict"],
                                    s["summary"],
                                    s["detail"] or "",
                                    s["source_label"],
                                ),
                            )
                        except Exception as e:
                            self.task_dropped_writes[task_id] += 1
                            self.dropped_writes += 1
                            logger.exception(
                                "Failed to write step row for task %s (dropped=%d): %s",
                                task_id,
                                self.task_dropped_writes[task_id],
                                e,
                            )
                if events:
                    for e in events:
                        try:
                            conn.execute(
                                """
                                INSERT INTO governance_events (
                                    event_id, timestamp, source, task_id, agent_id, pid,
                                    kind, target, verdict, risk_tier, action_taken, prevented,
                                    rule_matched, boundary_version, details_json
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT(event_id) DO NOTHING
                                """,
                                (
                                    e.event_id,
                                    e.timestamp,
                                    e.source.value if hasattr(e.source, "value") else str(e.source),
                                    e.task_id,
                                    e.agent_id,
                                    e.pid,
                                    e.kind,
                                    e.target,
                                    e.verdict.value if hasattr(e.verdict, "value") else str(e.verdict),
                                    e.risk_tier.value if hasattr(e.risk_tier, "value") else str(e.risk_tier),
                                    e.action_taken.value if hasattr(e.action_taken, "value") else str(e.action_taken),
                                    1 if e.prevented else 0,
                                    e.rule_matched,
                                    e.boundary_version,
                                    json.dumps(e.details),
                                ),
                            )
                        except Exception as exc:
                            self.task_dropped_writes[task_id] += 1
                            self.dropped_writes += 1
                            logger.exception(
                                "Failed to write event row for task %s (dropped=%d): %s",
                                task_id,
                                self.task_dropped_writes[task_id],
                                exc,
                            )
                if a2a_msgs:
                    for m in a2a_msgs:
                        try:
                            conn.execute(
                                """
                                INSERT INTO a2a_messages (
                                    message_id, root_task_id, parent_task_id, child_task_id,
                                    from_agent, to_agent, kind, fanout_group, reply_to,
                                    sent_at, text, verdict, reason, integrity, forwarded_from, contains_private,
                                    confidentiality, transport, remote_task_id, card_hash, layer
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT(message_id) DO UPDATE SET
                                    child_task_id=coalesce(excluded.child_task_id, a2a_messages.child_task_id),
                                    verdict=excluded.verdict,
                                    reason=excluded.reason,
                                    forwarded_from=excluded.forwarded_from,
                                    contains_private=excluded.contains_private,
                                    confidentiality=excluded.confidentiality,
                                    transport=coalesce(excluded.transport, a2a_messages.transport),
                                    remote_task_id=coalesce(excluded.remote_task_id, a2a_messages.remote_task_id),
                                    card_hash=coalesce(excluded.card_hash, a2a_messages.card_hash),
                                    layer=coalesce(excluded.layer, a2a_messages.layer)
                                """,
                                (
                                    m["message_id"],
                                    m["root_task_id"],
                                    m["parent_task_id"],
                                    m.get("child_task_id"),
                                    m["from_agent"],
                                    m["to_agent"],
                                    m["kind"],
                                    m.get("fanout_group"),
                                    m.get("reply_to"),
                                    m["sent_at"],
                                    (m.get("text") or "")[:8192],
                                    m["verdict"],
                                    m.get("reason"),
                                    m.get("integrity", "trusted"),
                                    m["forwarded_from"] if isinstance(m["forwarded_from"], str) else json.dumps(m["forwarded_from"]),
                                    1 if m.get("contains_private") else 0,
                                    m.get("confidentiality", "public"),
                                    m.get("transport") or "local",
                                    m.get("remote_task_id"),
                                    m.get("card_hash"),
                                    m.get("layer"),
                                ),
                            )
                        except Exception as exc:
                            self.task_dropped_writes[task_id] += 1
                            self.dropped_writes += 1
                            logger.exception(
                                "Failed to write a2a_msg row for task %s (dropped=%d): %s",
                                task_id,
                                self.task_dropped_writes[task_id],
                                exc,
                            )
                conn.commit()

    def flush(self, task_id: str | None = None) -> None:
        """Flushes queued in-memory database writes to disk synchronously."""
        if threading.current_thread() is getattr(self, "_writer_thread", None):
            return
        with self._writer_cond:
            def _pending() -> bool:
                if self._inflight:
                    return True
                if task_id:
                    return bool(self._task_queues.get(task_id))
                return any(self._task_queues.values())

            if not _pending():
                return
            self._force_flush = True
            self._writer_cond.notify()
            while _pending():
                if not self._writer_thread.is_alive():
                    drain: list[tuple[str, Any]] = []
                    for q in self._task_queues.values():
                        drain.extend(q)
                        q.clear()
                    if drain:
                        self._write_batch_with_retry(drain)
                    self._inflight = 0
                    self._force_flush = False
                    break
                self._flush_done_cond.wait(timeout=0.05)

    def close(self) -> None:
        self.flush()
        self._writer_stop.set()
        with self._writer_cond:
            self._writer_cond.notify()
        if self._writer_thread.is_alive():
            self._writer_thread.join(timeout=1.0)
        with self._instance_lock:
            self._instances.pop(self.db_path, None)

    # --- Event Recording ---
    @staticmethod
    def _should_eval_incident(event: GovernanceEvent) -> bool:
        if str(event.kind or "").startswith("incident_"):
            return False
        if (event.details or {}).get("runtime_probe"):
            return False
        return (
            bool(event.prevented)
            or event.verdict == EventVerdict.OUTSIDE
            or event.action_taken in (TaskAction.BLOCK_ACTION, TaskAction.PAUSE_TASK, TaskAction.KILL_TASK)
            or event.kind in ("mcp_tool_definition_changed", "rate_limit", "outside_a2a_request")
        )

    def _notify_incidents(self, events: list[GovernanceEvent]) -> None:
        interesting = [e for e in events if self._should_eval_incident(e)]
        if not interesting:
            return
        try:
            from .incident_response import evaluate_events_for_incidents

            evaluate_events_for_incidents(self, interesting)
        except Exception:
            pass

    def record_event(self, event: GovernanceEvent) -> None:
        if not event.task_id:
            self._write_batch_with_retry([("event", event)])
            self._notify_incidents([event])
            return
        tid = event.task_id
        with self._writer_lock:
            if tid not in self._task_queues:
                self._task_queues[tid] = []
            self._task_queues[tid].append(("event", event))
            if sum(len(q) for q in self._task_queues.values()) >= 50:
                self._writer_cond.notify()
        self._notify_incidents([event])

    def record_events(self, events: list[GovernanceEvent]) -> None:
        """Bulk insert (one transaction) for high-volume OS sensor streams."""
        if not events:
            return
        unattributed = [e for e in events if not e.task_id]
        if unattributed:
            self._write_batch_with_retry([("event", e) for e in unattributed])
        attributed = [e for e in events if e.task_id]
        if attributed:
            with self._writer_lock:
                for e in attributed:
                    tid = e.task_id
                    if tid not in self._task_queues:
                        self._task_queues[tid] = []
                    self._task_queues[tid].append(("event", e))
                if sum(len(q) for q in self._task_queues.values()) >= 50:
                    self._writer_cond.notify()
        self._notify_incidents(events)

    def get_events_for_task(self, task_id: str) -> list[GovernanceEvent]:
        self.flush(task_id)
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM governance_events WHERE task_id = ? ORDER BY timestamp ASC",
                (task_id,),
            ).fetchall()
            return [
                GovernanceEvent(
                    event_id=r["event_id"],
                    timestamp=r["timestamp"],
                    source=EventSource(r["source"]),
                    task_id=r["task_id"],
                    agent_id=r["agent_id"],
                    pid=r["pid"],
                    kind=r["kind"],
                    target=r["target"],
                    verdict=EventVerdict(r["verdict"]),
                    risk_tier=RiskTier(r["risk_tier"]),
                    action_taken=TaskAction(r["action_taken"]),
                    prevented=bool(r["prevented"]),
                    rule_matched=r["rule_matched"],
                    boundary_version=r["boundary_version"],
                    details=json.loads(r["details_json"] or "{}"),
                )
                for r in rows
            ]

    # --- Task OS Identity Methods (M6) ---
    def save_task_cgroup(self, task_id: str, cgroup_path: str, unit_name: str, scope_pid: int, source: str = "proc_pid_cgroup") -> None:
        import datetime
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO task_os_identity (task_id, cgroup_path, unit_name, scope_pid, recorded_at, source) VALUES (?, ?, ?, ?, ?, ?)",
                (task_id, cgroup_path, unit_name, scope_pid, now_utc, source),
            )
            conn.commit()

    def lookup_task_by_cgroup(self, cgroup_path: str) -> str | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT task_id FROM task_os_identity WHERE cgroup_path = ?", (cgroup_path,)).fetchone()
            return row["task_id"] if row else None

    def get_task_cgroup(self, task_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM task_os_identity WHERE task_id = ?", (task_id,)).fetchone()
            return dict(row) if row else None

    def list_task_cgroups(self) -> dict[str, str]:
        """Returns {cgroup_path: task_id}."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT task_id, cgroup_path FROM task_os_identity").fetchall()
            return {r["cgroup_path"]: r["task_id"] for r in rows}

    # --- Provenance Tracking Methods ---
    def record_provenance(self, record: ProvenanceRecord) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_provenance (
                    task_id, timestamp, source_type, source_target, content_hash, content_len, content_snippet
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.task_id,
                    record.timestamp,
                    record.source_type,
                    record.source_target,
                    record.content_hash,
                    record.content_len,
                    record.content_snippet,
                ),
            )
            conn.commit()

    def get_provenance_for_task(self, task_id: str) -> list[ProvenanceRecord]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM governance_provenance WHERE task_id = ? ORDER BY timestamp ASC",
                (task_id,),
            ).fetchall()
            return [
                ProvenanceRecord(
                    task_id=r["task_id"],
                    timestamp=r["timestamp"],
                    source_type=r["source_type"],
                    source_target=r["source_target"],
                    content_hash=r["content_hash"],
                    content_len=r["content_len"],
                    content_snippet=r["content_snippet"] if "content_snippet" in r.keys() else None,
                )
                for r in rows
            ]

    # --- Expansion Request Methods ---
    def save_expansion_request(self, req: ExpansionRequest) -> None:
        self.flush(req.task_id)
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_expansions (
                    request_id, task_id, agent_id, resource_type, resource_target,
                    justification, baseline_risk_tier, effective_risk_tier,
                    escalated_by_provenance, status, created_at, resolved_at,
                    resolved_by, single_use, used_count, timeout_seconds, reason, expires_at,
                    action_hash, action_summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(request_id) DO UPDATE SET
                    status=excluded.status,
                    resolved_at=coalesce(excluded.resolved_at, governance_expansions.resolved_at),
                    resolved_by=coalesce(excluded.resolved_by, governance_expansions.resolved_by),
                    used_count=max(excluded.used_count, governance_expansions.used_count),
                    reason=coalesce(excluded.reason, governance_expansions.reason),
                    expires_at=coalesce(excluded.expires_at, governance_expansions.expires_at),
                    action_hash=coalesce(excluded.action_hash, governance_expansions.action_hash),
                    action_summary_json=coalesce(excluded.action_summary_json, governance_expansions.action_summary_json)
                """,
                (
                    req.request_id,
                    req.task_id,
                    req.agent_id,
                    req.resource_type,
                    req.resource_target,
                    req.justification,
                    req.baseline_risk_tier.value,
                    req.effective_risk_tier.value,
                    1 if req.escalated_by_provenance else 0,
                    req.status.value,
                    req.created_at,
                    req.resolved_at,
                    req.resolved_by,
                    1 if req.single_use else 0,
                    req.used_count,
                    req.timeout_seconds,
                    req.reason,
                    req.expires_at,
                    req.action_hash,
                    json.dumps(req.action_summary) if req.action_summary is not None else None,
                ),
            )
            conn.commit()
        self._notify_boundary_change(req.task_id)

    def get_expansion_request(self, request_id: str) -> ExpansionRequest | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM governance_expansions WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            if not row:
                return None
            return self._row_to_expansion(row)

    def list_expansion_requests(
        self, task_id: str | None = None, status: str | None = None
    ) -> list[ExpansionRequest]:
        query = "SELECT * FROM governance_expansions WHERE 1=1"
        params: list[Any] = []
        if task_id:
            query += " AND task_id = ?"
            params.append(task_id)
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC"

        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [self._row_to_expansion(r) for r in rows]

    def update_expansion_status(
        self, request_id: str, status: ExpansionStatus, resolved_by: str, resolved_at: str
    ) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE governance_expansions SET
                    status = ?, resolved_by = ?, resolved_at = ?
                WHERE request_id = ?
                """,
                (status.value, resolved_by, resolved_at, request_id),
            )
            conn.commit()
        self._notify_boundary_change()

    def increment_expansion_usage(self, request_id: str) -> int:
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE governance_expansions SET used_count = used_count + 1 WHERE request_id = ?",
                (request_id,),
            )
            conn.commit()
            row = conn.execute(
                "SELECT used_count, task_id FROM governance_expansions WHERE request_id = ?",
                (request_id,),
            ).fetchone()
            tid = row["task_id"] if row else None
            self._notify_boundary_change(tid)
            return int(row["used_count"]) if row else 1

    def consume_expansion_if_unused(self, request_id: str) -> bool:
        """Spends a single-use OK: one UPDATE that succeeds only while used_count is 0.

        Returns True for the one caller that spent it. Two calls racing on the same OK cannot
        both pass, because the check and the increment are one SQL statement (A2A-8)."""
        with self.get_connection() as conn:
            cur = conn.execute(
                "UPDATE governance_expansions SET used_count = used_count + 1 WHERE request_id = ? AND used_count = 0",
                (request_id,),
            )
            conn.commit()
            changed = (cur.rowcount or 0) > 0
            if changed:
                row = conn.execute(
                    "SELECT task_id FROM governance_expansions WHERE request_id = ?",
                    (request_id,),
                ).fetchone()
                self._notify_boundary_change(row["task_id"] if row else None)
            return changed

    def _row_to_expansion(self, r: sqlite3.Row) -> ExpansionRequest:
        return ExpansionRequest(
            request_id=r["request_id"],
            task_id=r["task_id"],
            agent_id=r["agent_id"],
            resource_type=r["resource_type"],
            resource_target=r["resource_target"],
            justification=r["justification"],
            baseline_risk_tier=RiskTier(r["baseline_risk_tier"]),
            effective_risk_tier=RiskTier(r["effective_risk_tier"]),
            escalated_by_provenance=bool(r["escalated_by_provenance"]),
            status=ExpansionStatus(r["status"]),
            created_at=r["created_at"],
            resolved_at=r["resolved_at"],
            resolved_by=r["resolved_by"],
            single_use=bool(r["single_use"]),
            used_count=r["used_count"],
            timeout_seconds=float(r["timeout_seconds"]),
            reason=r["reason"] if "reason" in r.keys() else None,
            expires_at=r["expires_at"] if "expires_at" in r.keys() else None,
            action_hash=r["action_hash"] if "action_hash" in r.keys() else None,
            action_summary=(
                json.loads(r["action_summary_json"])
                if "action_summary_json" in r.keys() and r["action_summary_json"]
                else None
            ),
        )


    # --- Task Live Steps Methods (Run Page) ---
    def record_task_step(
        self,
        task_id: str,
        kind: str,
        layer: str,
        verdict: str,
        summary: str,
        detail: str = "",
        source_label: str = "",
        step_number: int | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        if timestamp is None:
            timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if not source_label:
            if kind == "model":
                source_label = "model output (untrusted)"
            elif kind == "sensor" and verdict in ("ALLOW", "INSIDE"):
                source_label = "observed by OS sensor"
            elif summary.lower().startswith("command output") or "in-sandbox shim" in summary.lower():
                source_label = "reported by the in-sandbox shim"
            else:
                source_label = "enforced"

        # Truncate detail to <= 2 KB (2048 chars)
        if detail and len(detail) > 2048:
            detail = detail[:2045] + "..."

        with self._writer_lock:
            if step_number is None:
                if task_id not in self._step_counters:
                    with self._get_raw_connection() as conn:
                        row = conn.execute(
                            "SELECT COALESCE(MAX(step_number), 0) FROM task_steps WHERE task_id = ?",
                            (task_id,),
                        ).fetchone()
                        self._step_counters[task_id] = int(row[0]) if row else 0
                self._step_counters[task_id] += 1
                step_number = self._step_counters[task_id]
            else:
                if task_id not in self._step_counters or step_number > self._step_counters[task_id]:
                    self._step_counters[task_id] = step_number

            step_dict = {
                "task_id": task_id,
                "step_number": step_number,
                "timestamp": timestamp,
                "kind": kind,
                "layer": layer,
                "verdict": verdict,
                "summary": summary,
                "detail": detail or "",
                "source_label": source_label,
            }
            if task_id not in self._task_queues:
                self._task_queues[task_id] = []
            self._task_queues[task_id].append(("step", step_dict))
            if sum(len(q) for q in self._task_queues.values()) >= 50:
                self._writer_cond.notify()

        self._dispatch_step(task_id, step_dict)
        return step_dict

    def _dispatch_step(self, task_id: str, step_dict: dict[str, Any]) -> None:
        with self._step_lock:
            queues = list(self._step_subscribers.get(task_id, []))
        for q in queues:
            try:
                loop = getattr(q, "_loop", None)
                if loop and loop.is_running():
                    loop.call_soon_threadsafe(q.put_nowait, step_dict)
                else:
                    q.put_nowait(step_dict)
            except Exception:
                pass

    def subscribe_task_steps(self, task_id: str) -> Any:
        import asyncio
        q = asyncio.Queue()
        with self._step_lock:
            if task_id not in self._step_subscribers:
                self._step_subscribers[task_id] = []
            self._step_subscribers[task_id].append(q)
        return q

    def unsubscribe_task_steps(self, task_id: str, q: Any) -> None:
        with self._step_lock:
            if task_id in self._step_subscribers:
                if q in self._step_subscribers[task_id]:
                    self._step_subscribers[task_id].remove(q)
                if not self._step_subscribers[task_id]:
                    del self._step_subscribers[task_id]

    def get_task_steps(self, task_id: str, after_step: int = 0) -> list[dict[str, Any]]:
        self.flush(task_id)
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT step_number, timestamp, kind, layer, verdict, summary, detail, source_label
                FROM task_steps
                WHERE task_id = ? AND step_number > ?
                ORDER BY step_number ASC
                """,
                (task_id, after_step),
            ).fetchall()
            return [
                {
                    "task_id": task_id,
                    "step_number": r["step_number"],
                    "timestamp": r["timestamp"],
                    "kind": r["kind"],
                    "layer": r["layer"],
                    "verdict": r["verdict"],
                    "summary": r["summary"],
                    "detail": r["detail"] or "",
                    "source_label": r["source_label"] or "",
                }
                for r in rows
            ]

    # --- Standing Rules (stored as JSON; matched only by standing_rules.match_rule) ---
    def save_standing_rule(self, rule: dict[str, Any]) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_standing_rules (rule_id, created_at, rule_json) VALUES (?, ?, ?)
                ON CONFLICT(rule_id) DO UPDATE SET rule_json=excluded.rule_json
                """,
                (rule["rule_id"], rule.get("created_at", ""), json.dumps(rule)),
            )
            conn.commit()
        self._notify_boundary_change()

    def list_standing_rules(self) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT rule_json FROM governance_standing_rules ORDER BY created_at, rule_id"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                out.append(json.loads(r["rule_json"]))
            except (TypeError, ValueError):
                continue
        return out

    def mark_expansion_expiry(self, request_id: str, expires_at: str) -> None:
        """Gives a still-pending request an end time before it is approved ("Allow for N minutes")."""
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE governance_expansions SET expires_at = ? WHERE request_id = ? AND status = 'PENDING'",
                (expires_at, request_id),
            )
            conn.commit()
        self._notify_boundary_change()

    def mark_expansion_single_use(self, request_id: str) -> None:
        """Marks a still-pending request as single-use before it is approved ("Allow once")."""
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE governance_expansions SET single_use = 1 WHERE request_id = ? AND status = 'PENDING'",
                (request_id,),
            )
            conn.commit()
        self._notify_boundary_change()

    # --- Discovered Agents and Scans ---
    def _row_to_discovered_agent(self, r: sqlite3.Row | dict[str, Any]) -> DiscoveredAgent:
        frameworks = json.loads(r["frameworks_json"]) if r["frameworks_json"] else []
        llm_endpoints = json.loads(r["llm_endpoints_json"]) if r["llm_endpoints_json"] else []
        key_names = json.loads(r["key_names_json"]) if r["key_names_json"] else []
        raw_evidence = json.loads(r["evidence_json"]) if r["evidence_json"] else []
        evidence = []
        for ev in raw_evidence:
            item = EvidenceItem(**ev) if isinstance(ev, dict) else ev
            if getattr(item, "signal", None) == "process_cmdline" and item.detail:
                # Remove existing full cmdlines on read: keep only argv[0] + frameworks
                detail = item.detail
                if detail.startswith("Command line: "):
                    raw_cmd = detail[len("Command line: "):].strip()
                    parts = raw_cmd.split()
                    argv0 = parts[0] if parts else ""
                    fw_list = [fw for fw in frameworks if fw.lower() in raw_cmd.lower()]
                    fw_suffix = f" [frameworks: {', '.join(sorted(fw_list))}]" if fw_list else ""
                    item.detail = f"Command line: {argv0}{fw_suffix}"
            evidence.append(item)
        return DiscoveredAgent(
            org_id=r["org_id"],
            discovery_id=r["discovery_id"],
            host=r["host"],
            kind=r["kind"],
            name=r["name"],
            frameworks=frameworks,
            llm_endpoints=llm_endpoints,
            key_names=key_names,
            evidence=evidence,
            status=r["status"],
            owner=r["owner"],
            purpose=r["purpose"],
            linked_agent_id=r["linked_agent_id"],
            retired_at=r["retired_at"],
            created_at=r["created_at"],
            updated_at=r["updated_at"],
        )

    def save_discovered_agent(self, agent: DiscoveredAgent) -> None:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        created_at = agent.created_at or now
        updated_at = agent.updated_at or now
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO discovered_agents (
                    org_id, discovery_id, host, kind, name,
                    frameworks_json, llm_endpoints_json, key_names_json, evidence_json,
                    status, owner, purpose, linked_agent_id, retired_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent.org_id,
                    agent.discovery_id,
                    agent.host,
                    agent.kind,
                    agent.name,
                    json.dumps(agent.frameworks),
                    json.dumps(agent.llm_endpoints),
                    json.dumps(agent.key_names),
                    json.dumps([e.model_dump() for e in agent.evidence]),
                    agent.status,
                    agent.owner,
                    agent.purpose,
                    agent.linked_agent_id,
                    agent.retired_at,
                    created_at,
                    updated_at,
                ),
            )
            conn.commit()

    def upsert_discovered_agent(self, agent: DiscoveredAgent) -> DiscoveredAgent:
        existing = self.get_discovered_agent(agent.org_id, agent.discovery_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if existing:
            merged_frameworks = sorted(list(set(existing.frameworks) | set(agent.frameworks)))
            merged_endpoints = sorted(list(set(existing.llm_endpoints) | set(agent.llm_endpoints)))
            merged_keys = sorted(list(set(existing.key_names) | set(agent.key_names)))

            ev_map: dict[tuple[str, str], EvidenceItem] = {}
            for e in existing.evidence:
                ev_map[(e.signal, e.detail)] = e
            for e in agent.evidence:
                k = (e.signal, e.detail)
                if k in ev_map:
                    ev_map[k].last_seen = e.last_seen
                else:
                    ev_map[k] = e
            merged_evidence = list(ev_map.values())

            # Status precedence: known > governed > shadow
            status = existing.status
            if status == "shadow" and agent.status != "shadow":
                status = agent.status

            owner = existing.owner or agent.owner
            purpose = existing.purpose or agent.purpose
            linked = existing.linked_agent_id or agent.linked_agent_id
            retired = existing.retired_at or agent.retired_at

            updated = DiscoveredAgent(
                org_id=agent.org_id,
                discovery_id=agent.discovery_id,
                host=agent.host,
                kind=agent.kind,
                name=agent.name or existing.name,
                frameworks=merged_frameworks,
                llm_endpoints=merged_endpoints,
                key_names=merged_keys,
                evidence=merged_evidence,
                status=status,
                owner=owner,
                purpose=purpose,
                linked_agent_id=linked,
                retired_at=retired,
                created_at=existing.created_at,
                updated_at=now,
            )
            self.save_discovered_agent(updated)
            return updated
        else:
            self.save_discovered_agent(agent)
            return agent

    def get_discovered_agent(self, org_id: str, discovery_id: str) -> DiscoveredAgent | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM discovered_agents WHERE org_id = ? AND discovery_id = ?",
                (org_id, discovery_id),
            ).fetchone()
        return self._row_to_discovered_agent(row) if row else None

    def list_discovered_agents(
        self,
        org_id: str = "default",
        status: str | None = None,
        kind: str | None = None,
        host: str | None = None,
        include_retired: bool = False,
    ) -> list[DiscoveredAgent]:
        query = "SELECT * FROM discovered_agents WHERE org_id = ?"
        params: list[Any] = [org_id]
        if status:
            query += " AND status = ?"
            params.append(status)
        if kind:
            query += " AND kind = ?"
            params.append(kind)
        if host:
            query += " AND host = ?"
            params.append(host)
        if not include_retired:
            query += " AND retired_at IS NULL"
        query += " ORDER BY updated_at DESC"
        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_discovered_agent(r) for r in rows]

    def patch_discovered_agent(
        self,
        org_id: str,
        discovery_id: str,
        owner: str | None = None,
        purpose: str | None = None,
        status: str | None = None,
        linked_agent_id: str | None = None,
    ) -> DiscoveredAgent | None:
        existing = self.get_discovered_agent(org_id, discovery_id)
        if not existing:
            return None
        new_owner = owner if owner is not None else existing.owner
        new_purpose = purpose if purpose is not None else existing.purpose
        new_linked = linked_agent_id if linked_agent_id is not None else existing.linked_agent_id
        new_status = status if status is not None else existing.status
        if (new_owner and new_purpose) and new_status == "shadow":
            new_status = "known"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE discovered_agents
                SET owner = ?, purpose = ?, status = ?, linked_agent_id = ?, updated_at = ?
                WHERE org_id = ? AND discovery_id = ?
                """,
                (new_owner, new_purpose, new_status, new_linked, now, org_id, discovery_id),
            )
            conn.commit()
        return self.get_discovered_agent(org_id, discovery_id)

    def retire_discovered_agent(
        self,
        org_id: str,
        discovery_id: str,
        retired_at: str | None = None,
        retired_by: str = "operator",
    ) -> DiscoveredAgent | None:
        existing = self.get_discovered_agent(org_id, discovery_id)
        if not existing:
            return None
        now = retired_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE discovered_agents SET retired_at = ?, updated_at = ? WHERE org_id = ? AND discovery_id = ?",
                (now, now, org_id, discovery_id),
            )
            # If linked to a configured agent, mark inactive and revoke active grants
            if existing.linked_agent_id:
                target_agent = existing.linked_agent_id
                # 1. Deactivate tokens
                conn.execute(
                    "UPDATE governance_tokens SET is_active = 0, revoked_at = ? WHERE agent_id = ?",
                    (now, target_agent),
                )
                # 2. Revoke active/pending grants for this agent's tasks
                task_rows = conn.execute(
                    "SELECT task_id FROM governance_tasks WHERE agent_id = ?",
                    (target_agent,),
                ).fetchall()
                task_ids = [r["task_id"] for r in task_rows]
                for tid in task_ids:
                    conn.execute(
                        """
                        UPDATE governance_expansions
                        SET status = 'REVOKED', resolved_at = ?, resolved_by = ?, reason = 'Agent retired'
                        WHERE task_id = ? AND status IN ('PENDING', 'APPROVED')
                        """,
                        (now, retired_by, tid),
                    )
            conn.commit()
        return self.get_discovered_agent(org_id, discovery_id)

    def save_discovery_scan(self, scan: DiscoveryScanRecord) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO discovery_scans (
                    scan_id, org_id, started_at, completed_at, status, findings_count, unreadable_count, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan.scan_id,
                    scan.org_id,
                    scan.started_at,
                    scan.completed_at,
                    scan.status,
                    scan.findings_count,
                    scan.unreadable_count,
                    json.dumps(scan.details),
                ),
            )
            conn.commit()

    def get_discovery_scan(self, scan_id: str, org_id: str = "default") -> DiscoveryScanRecord | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM discovery_scans WHERE scan_id = ? AND org_id = ?",
                (scan_id, org_id),
            ).fetchone()
        if not row:
            return None
        details = json.loads(row["details_json"]) if row["details_json"] else {}
        return DiscoveryScanRecord(
            scan_id=row["scan_id"],
            org_id=row["org_id"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            status=row["status"],
            findings_count=row["findings_count"],
            unreadable_count=row["unreadable_count"],
            details=details,
        )

    def list_discovery_scans(self, org_id: str = "default", limit: int = 20) -> list[DiscoveryScanRecord]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM discovery_scans WHERE org_id = ? ORDER BY started_at DESC LIMIT ?",
                (org_id, limit),
            ).fetchall()
        scans = []
        for row in rows:
            details = json.loads(row["details_json"]) if row["details_json"] else {}
            scans.append(DiscoveryScanRecord(
                scan_id=row["scan_id"],
                org_id=row["org_id"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                status=row["status"],
                findings_count=row["findings_count"],
                unreadable_count=row["unreadable_count"],
                details=details,
            ))
        return scans

    # --- A2A Message Store ---
    def save_a2a_message(self, msg: dict[str, Any]) -> None:
        tid = msg.get("parent_task_id") or msg.get("root_task_id")
        if not tid:
            self._write_batch_with_retry([("a2a_msg", msg)])
            return
        with self._writer_lock:
            if tid not in self._task_queues:
                self._task_queues[tid] = []
            self._task_queues[tid].append(("a2a_msg", msg))
            if sum(len(q) for q in self._task_queues.values()) >= 50:
                self._writer_cond.notify()

    def get_a2a_messages(
        self,
        root_task_id: str | None = None,
        parent_task_id: str | None = None,
        task_id: str | None = None,
    ) -> list[dict[str, Any]]:
        self.flush(root_task_id or parent_task_id or task_id)
        query = "SELECT * FROM a2a_messages"
        params: list[Any] = []
        conds: list[str] = []
        if root_task_id:
            conds.append("root_task_id = ?")
            params.append(root_task_id)
        if parent_task_id:
            conds.append("parent_task_id = ?")
            params.append(parent_task_id)
        if task_id:
            conds.append("(parent_task_id = ? OR child_task_id = ? OR root_task_id = ?)")
            params.extend([task_id, task_id, task_id])
        if conds:
            query += " WHERE " + " AND ".join(conds)
        query += " ORDER BY sent_at ASC"
        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            out = []
            for r in rows:
                fw = r["forwarded_from"]
                try:
                    fw_val = json.loads(fw) if isinstance(fw, str) else fw
                except Exception:
                    fw_val = []
                out.append({
                    "message_id": r["message_id"],
                    "root_task_id": r["root_task_id"],
                    "parent_task_id": r["parent_task_id"],
                    "child_task_id": r["child_task_id"],
                    "from_agent": r["from_agent"],
                    "to_agent": r["to_agent"],
                    "kind": r["kind"],
                    "fanout_group": r["fanout_group"],
                    "reply_to": r["reply_to"],
                    "sent_at": r["sent_at"],
                    "text": r["text"],
                    "verdict": r["verdict"],
                    "reason": r["reason"],
                    "integrity": r["integrity"],
                    "forwarded_from": fw_val,
                    "contains_private": bool(r["contains_private"]),
                    "confidentiality": r["confidentiality"] if "confidentiality" in r.keys() else "public",
                    "transport": (r["transport"] if "transport" in r.keys() and r["transport"] else "local"),
                    "remote_task_id": r["remote_task_id"] if "remote_task_id" in r.keys() else None,
                    "card_hash": r["card_hash"] if "card_hash" in r.keys() else None,
                })
                # Only when set, so receipts of messages without a layer hash as before.
                if "layer" in r.keys() and r["layer"]:
                    out[-1]["layer"] = r["layer"]
            return out

    def get_a2a_message(self, message_id: str) -> dict[str, Any] | None:
        self.flush()
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM a2a_messages WHERE message_id = ?", (message_id,)).fetchone()
            if not r:
                return None
            fw = r["forwarded_from"]
            try:
                fw_val = json.loads(fw) if isinstance(fw, str) else fw
            except Exception:
                fw_val = []
            return {
                "message_id": r["message_id"],
                "root_task_id": r["root_task_id"],
                "parent_task_id": r["parent_task_id"],
                "child_task_id": r["child_task_id"],
                "from_agent": r["from_agent"],
                "to_agent": r["to_agent"],
                "kind": r["kind"],
                "fanout_group": r["fanout_group"],
                "reply_to": r["reply_to"],
                "sent_at": r["sent_at"],
                "text": r["text"],
                "verdict": r["verdict"],
                "reason": r["reason"],
                "integrity": r["integrity"],
                "forwarded_from": fw_val,
                "contains_private": bool(r["contains_private"]),
                "confidentiality": r["confidentiality"] if "confidentiality" in r.keys() else "public",
                "transport": (r["transport"] if "transport" in r.keys() and r["transport"] else "local"),
                "remote_task_id": r["remote_task_id"] if "remote_task_id" in r.keys() else None,
                "card_hash": r["card_hash"] if "card_hash" in r.keys() else None,
            }

    # --- Outside A2A Agents Store ---
    @staticmethod
    def _row_to_outside_agent(r: sqlite3.Row) -> dict[str, Any]:
        def _loads(val: Any, default: Any) -> Any:
            if val is None or val == "":
                return default
            if isinstance(val, (dict, list)):
                return val
            try:
                return json.loads(val)
            except Exception:
                return default

        return {
            "agent_id": r["agent_id"],
            "name": r["name"],
            "description": r["description"],
            "card_url": r["card_url"],
            "interface_url": r["interface_url"],
            "jwk_anchor": _loads(r["jwk_anchor_json"], {}),
            "allowed_callers": _loads(r["allowed_callers_json"], []),
            "allowed_skills": _loads(r["allowed_skills_json"], []),
            "max_label": r["max_label"],
            "auth_type": r["auth_type"],
            "auth_token_path": r["auth_token_path"],
            "card": _loads(r["card_json"], None),
            "card_hash": r["card_hash"],
            "card_kid": r["card_kid"],
            "card_skills": _loads(r["card_skills_json"], []),
            "extra_skills": _loads(r["extra_skills_json"], []),
            "status": r["status"],
            "failure_reason": r["failure_reason"],
            "verified_at": r["verified_at"],
            "disabled": bool(r["disabled"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def save_outside_agent(self, rec: dict[str, Any]) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        created_at = rec.get("created_at") or now_utc
        updated_at = rec.get("updated_at") or now_utc
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO outside_agents (
                    agent_id, name, description, card_url, interface_url,
                    jwk_anchor_json, allowed_callers_json, allowed_skills_json,
                    max_label, auth_type, auth_token_path, card_json, card_hash,
                    card_kid, card_skills_json, extra_skills_json, status,
                    failure_reason, verified_at, disabled, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    card_url=excluded.card_url,
                    interface_url=excluded.interface_url,
                    jwk_anchor_json=excluded.jwk_anchor_json,
                    allowed_callers_json=excluded.allowed_callers_json,
                    allowed_skills_json=excluded.allowed_skills_json,
                    max_label=excluded.max_label,
                    auth_type=excluded.auth_type,
                    auth_token_path=excluded.auth_token_path,
                    card_json=excluded.card_json,
                    card_hash=excluded.card_hash,
                    card_kid=excluded.card_kid,
                    card_skills_json=excluded.card_skills_json,
                    extra_skills_json=excluded.extra_skills_json,
                    status=excluded.status,
                    failure_reason=excluded.failure_reason,
                    verified_at=excluded.verified_at,
                    disabled=excluded.disabled,
                    updated_at=excluded.updated_at
                """,
                (
                    rec["agent_id"],
                    rec.get("name") or rec["agent_id"],
                    rec.get("description") or "",
                    rec["card_url"],
                    rec.get("interface_url"),
                    json.dumps(rec.get("jwk_anchor") or {}),
                    json.dumps(list(rec.get("allowed_callers") or [])),
                    json.dumps(list(rec.get("allowed_skills") or [])),
                    rec.get("max_label") or "internal",
                    rec.get("auth_type") or "none",
                    rec.get("auth_token_path"),
                    json.dumps(rec["card"]) if rec.get("card") is not None else None,
                    rec.get("card_hash"),
                    rec.get("card_kid"),
                    json.dumps(list(rec.get("card_skills") or [])),
                    json.dumps(list(rec.get("extra_skills") or [])),
                    rec.get("status") or "unverified",
                    rec.get("failure_reason"),
                    rec.get("verified_at"),
                    1 if rec.get("disabled") else 0,
                    created_at,
                    updated_at,
                ),
            )
            conn.commit()

    def get_outside_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM outside_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            return self._row_to_outside_agent(r) if r else None

    def list_outside_agents(self, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM outside_agents"
        if not include_disabled:
            query += " WHERE disabled = 0"
        query += " ORDER BY agent_id ASC"
        with self.get_connection() as conn:
            rows = conn.execute(query).fetchall()
            return [self._row_to_outside_agent(r) for r in rows]

    _OUTSIDE_AGENT_FIELD_COLUMNS: dict[str, tuple[str, bool]] = {
        "name": ("name", False),
        "description": ("description", False),
        "interface_url": ("interface_url", False),
        "card": ("card_json", True),
        "card_hash": ("card_hash", False),
        "card_kid": ("card_kid", False),
        "card_skills": ("card_skills_json", True),
        "extra_skills": ("extra_skills_json", True),
        "status": ("status", False),
        "failure_reason": ("failure_reason", False),
        "verified_at": ("verified_at", False),
    }

    def update_outside_agent_fields(self, agent_id: str, fields: dict[str, Any]) -> dict[str, Any] | None:
        """Updates only the given fields of an outside agent record (A2A-6).

        A call or re-verification that ran for a while must not write back its old copy of the
        whole record: that would clear an admin's "disabled" flag set in the meantime. The
        disabled flag, the admin's ceilings and the trust anchor are never touched here, and while
        the agent is disabled its status and reason stay as the admin set them."""
        sets: list[str] = []
        params: list[Any] = []
        for key, val in fields.items():
            if key not in self._OUTSIDE_AGENT_FIELD_COLUMNS:
                raise ValueError(f"update_outside_agent_fields: field '{key}' cannot be updated here")
            col, is_json = self._OUTSIDE_AGENT_FIELD_COLUMNS[key]
            if is_json:
                val = json.dumps(val) if val is not None else (None if col == "card_json" else "[]")
            if col in ("status", "failure_reason"):
                sets.append(f"{col} = CASE WHEN disabled = 1 THEN {col} ELSE ? END")
            else:
                sets.append(f"{col} = ?")
            params.append(val)
        sets.append("updated_at = ?")
        params.append(datetime.datetime.now(datetime.timezone.utc).isoformat())
        with self.get_connection() as conn:
            cur = conn.execute(
                f"UPDATE outside_agents SET {', '.join(sets)} WHERE agent_id = ?",
                (*params, agent_id),
            )
            conn.commit()
            if not cur.rowcount:
                return None
        return self.get_outside_agent(agent_id)

    def set_outside_agent_disabled(
        self, agent_id: str, disabled: bool = True, reason: str | None = None
    ) -> dict[str, Any] | None:
        existing = self.get_outside_agent(agent_id)
        if not existing:
            return None
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE outside_agents
                SET disabled = ?, status = ?, failure_reason = ?, updated_at = ?
                WHERE agent_id = ?
                """,
                (
                    1 if disabled else 0,
                    "disabled" if disabled else existing.get("status", "unverified"),
                    reason if disabled else existing.get("failure_reason"),
                    now_utc,
                    agent_id,
                ),
            )
            conn.commit()
        return self.get_outside_agent(agent_id)

    # --- MCP Servers Store (MCP-1) ---
    @staticmethod
    def _row_to_mcp_server(r: sqlite3.Row) -> dict[str, Any]:
        def _loads(val: Any, default: Any) -> Any:
            if val is None or val == "":
                return default
            try:
                return json.loads(val)
            except Exception:
                return default

        return {
            "server_id": r["server_id"],
            "name": r["name"],
            "transport": r["transport"],
            "command": r["command"],
            "args": _loads(r["args_json"], []),
            "url": r["url"],
            "files_read": _loads(r["files_read_json"], []),
            "files_write": _loads(r["files_write_json"], []),
            "hosts": _loads(r["hosts_json"], []),
            "auth_token_path": r["auth_token_path"],
            "discovered_tools": _loads(r["discovered_tools_json"], []),
            "approved_tools": _loads(r["approved_tools_json"], []),
            "status": r["status"],
            "failure_reason": r["failure_reason"],
            "discovered_at": r["discovered_at"],
            "disabled": bool(r["disabled"]),
            "rug_pull_restricted": bool(r["rug_pull_restricted"]) if "rug_pull_restricted" in r.keys() else False,
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def save_mcp_server(self, rec: dict[str, Any]) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO mcp_servers (
                    server_id, name, transport, command, args_json, url, files_read_json,
                    files_write_json, hosts_json, auth_token_path, discovered_tools_json,
                    approved_tools_json, status, failure_reason, discovered_at, disabled,
                    rug_pull_restricted, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(server_id) DO UPDATE SET
                    name=excluded.name,
                    transport=excluded.transport,
                    command=excluded.command,
                    args_json=excluded.args_json,
                    url=excluded.url,
                    files_read_json=excluded.files_read_json,
                    files_write_json=excluded.files_write_json,
                    hosts_json=excluded.hosts_json,
                    auth_token_path=excluded.auth_token_path,
                    discovered_tools_json=excluded.discovered_tools_json,
                    approved_tools_json=excluded.approved_tools_json,
                    status=excluded.status,
                    failure_reason=excluded.failure_reason,
                    discovered_at=excluded.discovered_at,
                    disabled=excluded.disabled,
                    rug_pull_restricted=excluded.rug_pull_restricted,
                    updated_at=excluded.updated_at
                """,
                (
                    rec["server_id"],
                    rec.get("name") or rec["server_id"],
                    rec["transport"],
                    rec.get("command"),
                    json.dumps(list(rec.get("args") or [])),
                    rec.get("url"),
                    json.dumps(list(rec.get("files_read") or [])),
                    json.dumps(list(rec.get("files_write") or [])),
                    json.dumps(list(rec.get("hosts") or [])),
                    rec.get("auth_token_path"),
                    json.dumps(list(rec.get("discovered_tools") or [])),
                    json.dumps(list(rec.get("approved_tools") or [])),
                    rec.get("status") or "unverified",
                    rec.get("failure_reason"),
                    rec.get("discovered_at"),
                    1 if rec.get("disabled") else 0,
                    1 if rec.get("rug_pull_restricted") else 0,
                    rec.get("created_at") or now_utc,
                    rec.get("updated_at") or now_utc,
                ),
            )
            conn.commit()

    def get_mcp_server(self, server_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM mcp_servers WHERE server_id = ?", (server_id,)).fetchone()
            return self._row_to_mcp_server(r) if r else None

    def list_mcp_servers(self, include_disabled: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM mcp_servers"
        if not include_disabled:
            query += " WHERE disabled = 0"
        query += " ORDER BY server_id ASC"
        with self.get_connection() as conn:
            return [self._row_to_mcp_server(r) for r in conn.execute(query).fetchall()]

    # --- Delegation Token Store ---
    def save_delegation_token(self, task_id: str, token_text: str, parent_token_hash: str | None = None) -> str:
        token_hash = hashlib.sha256(token_text.encode("utf-8")).hexdigest()
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO delegation_tokens (token_hash, task_id, parent_token_hash, token_text, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(token_hash) DO UPDATE SET
                    task_id=excluded.task_id,
                    parent_token_hash=excluded.parent_token_hash,
                    token_text=excluded.token_text
                """,
                (token_hash, task_id, parent_token_hash, token_text, now_utc),
            )
            conn.commit()
        return token_hash

    def get_delegation_token_by_task_id(self, task_id: str) -> str | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT token_text FROM delegation_tokens WHERE task_id = ? ORDER BY created_at DESC LIMIT 1",
                (task_id,),
            ).fetchone()
            return row["token_text"] if row else None

    def get_delegation_token_by_hash(self, token_hash: str) -> str | None:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT token_text FROM delegation_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            return row["token_text"] if row else None

    def get_child_delegation_token_hashes(self, parent_token_hash: str) -> list[str]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT token_hash FROM delegation_tokens WHERE parent_token_hash = ? ORDER BY created_at ASC",
                (parent_token_hash,),
            ).fetchall()
            return [r["token_hash"] for r in rows]

    def revoke_delegation_tokens_for_tasks(self, task_ids: list[str]) -> int:
        if not task_ids:
            return 0
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        placeholders = ",".join("?" for _ in task_ids)
        with self.get_connection() as conn:
            cur = conn.execute(
                f"UPDATE delegation_tokens SET revoked = 1, revoked_at = COALESCE(revoked_at, ?) "
                f"WHERE task_id IN ({placeholders})",
                (now_utc, *task_ids),
            )
            conn.commit()
            return int(cur.rowcount or 0)

    def is_delegation_token_revoked(self, token_hash: str) -> bool:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT revoked FROM delegation_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            return bool(row and row["revoked"])

    # --- Task Context Labels ---
    def get_task_context_label(self, task_id: str) -> TaskContextLabel:
        """Returns (integrity, confidentiality) for task_id, default ('trusted', 'public')."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT integrity, confidentiality FROM task_context_labels WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row:
                return TaskContextLabel(str(row["integrity"]), str(row["confidentiality"]))
            return TaskContextLabel("trusted", "public")

    def record_task_freeze(self, task_id: str, reason: str = "", *, fail_closed: bool = False) -> None:
        """Marks a task as frozen for the control-plane check made before any child starts.

        Kept in its own table so the task timeline is not given a second freeze step
        (the launcher already reports freezes in the record)."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        fc = 1 if fail_closed else 0
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO task_freezes (task_id, reason, frozen_at, fail_closed) VALUES (?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    fail_closed = MAX(task_freezes.fail_closed, excluded.fail_closed)
                """,
                (task_id, reason or "", now_utc, fc),
            )
            conn.commit()

    def has_fail_closed_freeze(self, task_ids: list[str]) -> bool:
        if not task_ids:
            return False
        placeholders = ",".join("?" for _ in task_ids)
        with self.get_connection() as conn:
            r = conn.execute(
                f"SELECT 1 FROM task_freezes WHERE task_id IN ({placeholders}) AND fail_closed = 1 LIMIT 1",
                tuple(task_ids),
            ).fetchone()
            return r is not None

    def clear_task_freezes(self, task_ids: list[str]) -> None:
        if not task_ids:
            return
        placeholders = ",".join("?" for _ in task_ids)
        with self.get_connection() as conn:
            conn.execute(f"DELETE FROM task_freezes WHERE task_id IN ({placeholders})", tuple(task_ids))
            conn.commit()

    def is_task_frozen(self, task_id: str) -> bool:
        with self.get_connection() as conn:
            r = conn.execute("SELECT 1 FROM task_freezes WHERE task_id = ? LIMIT 1", (task_id,)).fetchone()
            return r is not None

    @staticmethod
    def _normalize_context_label(integrity: str | None = None, confidentiality: str | None = None) -> tuple[str, str]:
        integ = "untrusted" if integrity == "untrusted" else "trusted"
        conf_rank = {"public": 0, "internal": 1, "secret": 2}.get(confidentiality or "public", 0)
        return integ, {0: "public", 1: "internal", 2: "secret"}[conf_rank]

    @staticmethod
    def _label_join_sql(table: str) -> str:
        return (
            f"integrity = CASE WHEN {table}.integrity = 'untrusted' OR ? = 'untrusted' "
            f"THEN 'untrusted' ELSE 'trusted' END, "
            f"confidentiality = CASE "
            f"WHEN {table}.confidentiality = 'secret' OR ? = 'secret' THEN 'secret' "
            f"WHEN {table}.confidentiality = 'internal' OR ? = 'internal' THEN 'internal' "
            f"ELSE 'public' END"
        )

    def update_task_context_label(
        self,
        task_id: str,
        integrity: str | None = None,
        confidentiality: str | None = None,
    ) -> tuple[str, str]:
        """Raises a task's context label; it never goes back down.

        Integrity: 'trusted' -> 'untrusted'. Confidentiality: 'public' -> 'internal' -> 'secret'.
        The most restrictive value is chosen inside one SQL statement, so two threads raising
        the label at the same time can never write a lower value over a higher one.
        """
        integ, conf = self._normalize_context_label(integrity, confidentiality)
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO task_context_labels (task_id, integrity, confidentiality, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    integrity = CASE WHEN task_context_labels.integrity = 'untrusted'
                                       OR excluded.integrity = 'untrusted'
                                     THEN 'untrusted' ELSE 'trusted' END,
                    confidentiality = CASE
                        WHEN task_context_labels.confidentiality = 'secret' OR excluded.confidentiality = 'secret' THEN 'secret'
                        WHEN task_context_labels.confidentiality = 'internal' OR excluded.confidentiality = 'internal' THEN 'internal'
                        ELSE 'public' END,
                    updated_at = excluded.updated_at
                """,
                (task_id, integ, conf, now_utc),
            )
            conn.commit()
        return self.get_task_context_label(task_id)

    def reset_task_context_label(self, task_id: str) -> None:
        """Admin-only reset of a live MCP session task's context label back to baseline."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO task_context_labels (task_id, integrity, confidentiality, updated_at)
                VALUES (?, 'trusted', 'public', ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    integrity = 'trusted',
                    confidentiality = 'public',
                    updated_at = excluded.updated_at
                """,
                (task_id, now_utc),
            )
            conn.commit()

    # --- Exposed Agents (Inbound A2A v1.0) ---

    @staticmethod
    def _row_to_exposed_agent(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "agent_id": r["agent_id"],
            "name": r["name"],
            "description": r["description"],
            "skills": json.loads(r["skills_json"] or "[]"),
            "files_read": json.loads(r["files_read_json"] or "[]"),
            "files_write": json.loads(r["files_write_json"] or "[]"),
            "tools": json.loads(r["tools_json"] or "[]"),
            "network": json.loads(r["network_json"] or "[]"),
            "max_reply_label": r["max_reply_label"] or "internal",
            "exposed": bool(r["exposed"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def save_exposed_agent(self, rec: dict[str, Any]) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        created_at = rec.get("created_at") or now_utc
        updated_at = rec.get("updated_at") or now_utc
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO exposed_agents (
                    agent_id, name, description, skills_json,
                    files_read_json, files_write_json, tools_json, network_json,
                    max_reply_label, exposed, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    name=excluded.name,
                    description=excluded.description,
                    skills_json=excluded.skills_json,
                    files_read_json=excluded.files_read_json,
                    files_write_json=excluded.files_write_json,
                    tools_json=excluded.tools_json,
                    network_json=excluded.network_json,
                    max_reply_label=excluded.max_reply_label,
                    exposed=excluded.exposed,
                    updated_at=excluded.updated_at
                """,
                (
                    rec["agent_id"],
                    rec.get("name") or rec["agent_id"],
                    rec.get("description") or "",
                    json.dumps(list(rec.get("skills") or [])),
                    json.dumps(list(rec.get("files_read") or [])),
                    json.dumps(list(rec.get("files_write") or [])),
                    json.dumps(list(rec.get("tools") or [])),
                    json.dumps(list(rec.get("network") or [])),
                    rec.get("max_reply_label") or "internal",
                    1 if rec.get("exposed", True) else 0,
                    created_at,
                    updated_at,
                ),
            )
            conn.commit()

    def get_exposed_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM exposed_agents WHERE agent_id = ?", (agent_id,)).fetchone()
            return self._row_to_exposed_agent(r) if r else None

    def list_exposed_agents(self, include_unexposed: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM exposed_agents"
        if not include_unexposed:
            query += " WHERE exposed = 1"
        query += " ORDER BY agent_id ASC"
        with self.get_connection() as conn:
            rows = conn.execute(query).fetchall()
            return [self._row_to_exposed_agent(r) for r in rows]

    def unexpose_agent(self, agent_id: str) -> dict[str, Any] | None:
        existing = self.get_exposed_agent(agent_id)
        if not existing:
            return None
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE exposed_agents SET exposed = 0, updated_at = ? WHERE agent_id = ?",
                (now_utc, agent_id),
            )
            conn.commit()
        return self.get_exposed_agent(agent_id)

    # --- Outside Callers (Inbound A2A v1.0) ---

    @staticmethod
    def _row_to_outside_caller(r: sqlite3.Row, include_hash: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "caller_id": r["caller_id"],
            "display_name": r["display_name"],
            "allowed_agents": json.loads(r["allowed_agents_json"] or "[]"),
            "ceiling": json.loads(r["ceiling_json"]) if r["ceiling_json"] else None,
            "max_open_tasks": int(r["max_open_tasks"] if r["max_open_tasks"] is not None else 4),
            "push_hosts": json.loads(r["push_hosts_json"] or "[]") if "push_hosts_json" in r.keys() else [],
            "revoked": bool(r["revoked"]),
            "revoked_at": r["revoked_at"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        if include_hash:
            out["token_hash"] = r["token_hash"]
        return out

    def save_outside_caller(self, rec: dict[str, Any]) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        created_at = rec.get("created_at") or now_utc
        updated_at = rec.get("updated_at") or now_utc
        # PUSH-1: push hosts change only when the record names them, so older callers of this method
        # (revoke paths, token rotation) never clear them.
        push_json = json.dumps(list(rec["push_hosts"] or [])) if "push_hosts" in rec else None
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO outside_callers (
                    caller_id, display_name, token_hash, allowed_agents_json,
                    ceiling_json, max_open_tasks, revoked, revoked_at, created_at, updated_at, push_hosts_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, '[]'))
                ON CONFLICT(caller_id) DO UPDATE SET
                    push_hosts_json=COALESCE(?, outside_callers.push_hosts_json),
                    display_name=excluded.display_name,
                    token_hash=excluded.token_hash,
                    allowed_agents_json=excluded.allowed_agents_json,
                    ceiling_json=excluded.ceiling_json,
                    max_open_tasks=excluded.max_open_tasks,
                    revoked=excluded.revoked,
                    revoked_at=excluded.revoked_at,
                    updated_at=excluded.updated_at
                """,
                (
                    rec["caller_id"],
                    rec["display_name"],
                    rec["token_hash"],
                    json.dumps(list(rec.get("allowed_agents") or [])),
                    json.dumps(rec["ceiling"]) if rec.get("ceiling") is not None else None,
                    int(rec.get("max_open_tasks", 4)),
                    1 if rec.get("revoked") else 0,
                    rec.get("revoked_at"),
                    created_at,
                    updated_at,
                    push_json,
                    push_json,
                ),
            )
            conn.commit()

    def set_outside_caller_push_hosts(self, caller_id: str, push_hosts: list[str]) -> dict[str, Any] | None:
        """PUSH-1: replaces the caller's push hosts (admin only). Returns the caller, or None if unknown."""
        if self.get_outside_caller(caller_id) is None:
            return None
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE outside_callers SET push_hosts_json = ?, updated_at = ? WHERE caller_id = ?",
                (json.dumps(list(push_hosts)), now_utc, caller_id),
            )
            conn.commit()
        return self.get_outside_caller(caller_id)

    # --- A2A push notification configs and log (PUSH-1) ---

    def save_push_config(self, rec: dict[str, Any]) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO a2a_push_configs (config_id, a2a_task_id, caller_id, url, host, port, pinned_ip, token,
                                              governed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(a2a_task_id, config_id) DO UPDATE SET
                    url=excluded.url, host=excluded.host, port=excluded.port, pinned_ip=excluded.pinned_ip,
                    token=excluded.token, governed=excluded.governed, created_at=excluded.created_at
                """,
                (rec["config_id"], rec["a2a_task_id"], rec["caller_id"], rec["url"], rec["host"], int(rec["port"]),
                 rec["pinned_ip"], rec.get("token"), 0 if rec.get("governed") is False else 1, rec["created_at"]),
            )
            conn.commit()

    @staticmethod
    def _row_to_push_config(r: Any) -> dict[str, Any]:
        out = {k: r[k] for k in ("config_id", "a2a_task_id", "caller_id", "url", "host", "port", "pinned_ip",
                                 "token", "created_at")}
        out["governed"] = bool(r["governed"])
        return out

    def list_push_configs(self, a2a_task_id: str) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM a2a_push_configs WHERE a2a_task_id = ? ORDER BY created_at, config_id",
                (a2a_task_id,),
            ).fetchall()
        return [self._row_to_push_config(r) for r in rows]

    def get_push_config(self, a2a_task_id: str, config_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT * FROM a2a_push_configs WHERE a2a_task_id = ? AND config_id = ?", (a2a_task_id, config_id)
            ).fetchone()
        return self._row_to_push_config(r) if r else None

    def delete_push_config(self, a2a_task_id: str, config_id: str) -> bool:
        with self.get_connection() as conn:
            cur = conn.execute(
                "DELETE FROM a2a_push_configs WHERE a2a_task_id = ? AND config_id = ?", (a2a_task_id, config_id)
            )
            conn.commit()
            return cur.rowcount > 0

    def append_push_log(self, *, gov_task_id: str | None, a2a_task_id: str, caller_id: str, kind: str,
                        entry: dict[str, Any]) -> None:
        at = entry.get("at") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        body = {**entry, "at": at, "kind": kind}
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO a2a_push_log (gov_task_id, a2a_task_id, caller_id, at, kind, entry_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (gov_task_id, a2a_task_id, caller_id, at, kind, json.dumps(body, default=str, sort_keys=True)),
            )
            conn.commit()

    def list_push_log(self, gov_task_id: str) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT entry_json FROM a2a_push_log WHERE gov_task_id = ? ORDER BY seq", (gov_task_id,)
            ).fetchall()
        return [json.loads(r["entry_json"]) for r in rows]

    def set_task_receipt_path(self, gov_task_id: str, receipt_path: str) -> None:
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO a2a_task_receipt_paths (gov_task_id, receipt_path) VALUES (?, ?) "
                "ON CONFLICT(gov_task_id) DO UPDATE SET receipt_path=excluded.receipt_path",
                (gov_task_id, receipt_path),
            )
            conn.commit()

    def get_task_receipt_path(self, gov_task_id: str) -> str | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT receipt_path FROM a2a_task_receipt_paths WHERE gov_task_id = ?", (gov_task_id,)
            ).fetchone()
        return r["receipt_path"] if r else None

    def get_outside_caller(self, caller_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM outside_callers WHERE caller_id = ?", (caller_id,)).fetchone()
            return self._row_to_outside_caller(r, include_hash=False) if r else None

    def list_outside_callers(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM outside_callers"
        if not include_revoked:
            query += " WHERE revoked = 0"
        query += " ORDER BY caller_id ASC"
        with self.get_connection() as conn:
            rows = conn.execute(query).fetchall()
            return [self._row_to_outside_caller(r, include_hash=False) for r in rows]

    def authenticate_outside_caller(self, raw_token: str) -> dict[str, Any] | None:
        """Hashes raw_token and compares in constant time against non-revoked outside callers."""
        if not raw_token or not str(raw_token).strip():
            return None
        presented_hash = hashlib.sha256(str(raw_token).strip().encode("utf-8")).hexdigest()
        matched: dict[str, Any] | None = None
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM outside_callers").fetchall()
        for r in rows:
            stored_hash = str(r["token_hash"] or "")
            if hmac.compare_digest(stored_hash, presented_hash):
                if not bool(r["revoked"]):
                    matched = self._row_to_outside_caller(r, include_hash=False)
                else:
                    matched = None
        return matched

    def revoke_outside_caller(self, caller_id: str) -> dict[str, Any] | None:
        existing = self.get_outside_caller(caller_id)
        if not existing:
            return None
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE outside_callers SET revoked = 1, revoked_at = ?, updated_at = ? WHERE caller_id = ?",
                (now_utc, now_utc, caller_id),
            )
            conn.commit()
        return self.get_outside_caller(caller_id)

    # --- Outside MCP clients (MCP-2) ---

    @staticmethod
    def _row_to_mcp_client(r: Any) -> dict[str, Any]:
        keys = set(r.keys())
        return {
            "client_id": r["client_id"],
            "display_name": r["display_name"],
            "allowed_tools": json.loads(r["allowed_tools_json"] or "[]"),
            "files": json.loads(r["files_json"] or "[]"),
            "private_files": json.loads(r["private_files_json"] or "[]"),
            "max_label": r["max_label"],
            "allow_sends_out": bool(r["allow_sends_out"]),
            "calls_per_minute": int(r["calls_per_minute"]),
            "data_dir": r["data_dir"],
            "integrity": str(r["integrity"] or "trusted") if "integrity" in keys else "trusted",
            "confidentiality": str(r["confidentiality"] or "public") if "confidentiality" in keys else "public",
            "labels_updated_at": r["labels_updated_at"] if "labels_updated_at" in keys else None,
            "labels_updated_reason": r["labels_updated_reason"] if "labels_updated_reason" in keys else None,
            "revoked": bool(r["revoked"]),
            "revoked_at": r["revoked_at"],
            "created_by": r["created_by"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def save_mcp_client(self, rec: dict[str, Any], token_hash: str) -> None:
        """Inserts a new client. The raw token is never stored: only its SHA-256."""
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO mcp_clients (
                    client_id, display_name, token_hash, allowed_tools_json, files_json,
                    private_files_json, max_label, allow_sends_out, calls_per_minute, data_dir,
                    revoked, revoked_at, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?)
                """,
                (
                    rec["client_id"], rec["display_name"], token_hash,
                    json.dumps(list(rec.get("allowed_tools") or [])),
                    json.dumps(list(rec.get("files") or [])),
                    json.dumps(list(rec.get("private_files") or [])),
                    rec.get("max_label") or "internal",
                    1 if rec.get("allow_sends_out") else 0,
                    int(rec.get("calls_per_minute") or 60),
                    rec.get("data_dir"),
                    rec.get("created_by"),
                    rec.get("created_at") or now_utc,
                    now_utc,
                ),
            )
            conn.commit()

    def get_mcp_client(self, client_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM mcp_clients WHERE client_id = ?", (client_id,)).fetchone()
            return self._row_to_mcp_client(r) if r else None

    def list_mcp_clients(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        query = "SELECT * FROM mcp_clients"
        if not include_revoked:
            query += " WHERE revoked = 0"
        query += " ORDER BY client_id ASC"
        with self.get_connection() as conn:
            return [self._row_to_mcp_client(r) for r in conn.execute(query).fetchall()]

    def authenticate_mcp_client(self, raw_token: str | None) -> dict[str, Any] | None:
        """The non-revoked client whose token hash matches, compared in constant time."""
        if not raw_token or not str(raw_token).strip():
            return None
        presented = hashlib.sha256(str(raw_token).strip().encode("utf-8")).hexdigest()
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM mcp_clients").fetchall()
        matched: dict[str, Any] | None = None
        for r in rows:
            # Every row is compared (no early exit), so timing doesn't say which one matched.
            if hmac.compare_digest(str(r["token_hash"] or ""), presented) and not bool(r["revoked"]):
                matched = self._row_to_mcp_client(r)
        return matched

    def revoke_mcp_client(self, client_id: str) -> dict[str, Any] | None:
        if not self.get_mcp_client(client_id):
            return None
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE mcp_clients SET revoked = 1, revoked_at = COALESCE(revoked_at, ?), updated_at = ? "
                "WHERE client_id = ?",
                (now_utc, now_utc, client_id),
            )
            conn.commit()
        return self.get_mcp_client(client_id)

    def get_mcp_client_labels(self, client_id: str) -> TaskContextLabel:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT integrity, confidentiality FROM mcp_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if r:
                return TaskContextLabel(str(r["integrity"] or "trusted"), str(r["confidentiality"] or "public"))
            return TaskContextLabel("trusted", "public")

    def raise_mcp_client_labels(
        self,
        client_id: str,
        integrity: str | None = None,
        confidentiality: str | None = None,
        reason: str | None = None,
    ) -> TaskContextLabel:
        """Raises a client's label high-water mark using the same monotonic join as task labels."""
        integ, conf = self._normalize_context_label(integrity, confidentiality)
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        join_sql = self._label_join_sql("mcp_clients")
        with self.get_connection() as conn:
            prev = conn.execute(
                "SELECT integrity, confidentiality FROM mcp_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if not prev:
                return TaskContextLabel("trusted", "public")
            conn.execute(
                f"UPDATE mcp_clients SET {join_sql} WHERE client_id = ?",
                (integ, conf, conf, client_id),
            )
            after = conn.execute(
                "SELECT integrity, confidentiality FROM mcp_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            if after and (
                str(after["integrity"]) != str(prev["integrity"])
                or str(after["confidentiality"]) != str(prev["confidentiality"])
            ):
                conn.execute(
                    "UPDATE mcp_clients SET labels_updated_at = ?, labels_updated_reason = ?, updated_at = ? "
                    "WHERE client_id = ?",
                    (now_utc, reason or "tool call", now_utc, client_id),
                )
            conn.commit()
            if after:
                return TaskContextLabel(str(after["integrity"]), str(after["confidentiality"]))
            return TaskContextLabel("trusted", "public")

    def reset_mcp_client_labels(
        self, client_id: str, *, reason: str, reset_by: str
    ) -> tuple[dict[str, Any] | None, TaskContextLabel]:
        """Admin-only reset of a client's label high-water mark back to ('trusted', 'public')."""
        prev = self.get_mcp_client(client_id)
        if not prev:
            return None, TaskContextLabel("trusted", "public")
        prev_label = TaskContextLabel(prev.get("integrity") or "trusted", prev.get("confidentiality") or "public")
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        stored_reason = f"reset by {reset_by}: {reason}"
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE mcp_clients SET integrity = 'trusted', confidentiality = 'public', "
                "labels_updated_at = ?, labels_updated_reason = ?, updated_at = ? WHERE client_id = ?",
                (now_utc, stored_reason, now_utc, client_id),
            )
            conn.commit()
        return self.get_mcp_client(client_id), prev_label

    @staticmethod
    def _row_to_mcp_session(r: Any) -> dict[str, Any]:
        return {k: r[k] for k in ("task_id", "client_id", "group_kind", "group_key", "status", "calls", "refused",
                                  "started_at", "last_call_at", "ended_at", "end_reason")}

    def save_mcp_client_session(self, task_id: str, client_id: str, group_kind: str, group_key: str) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO mcp_client_sessions (task_id, client_id, group_kind, group_key, status, started_at) "
                "VALUES (?, ?, ?, ?, 'starting', ?)",
                (task_id, client_id, group_kind, group_key, now_utc),
            )
            conn.commit()

    def update_mcp_client_session(self, task_id: str, *, status: str | None = None, end_reason: str | None = None,
                                  call: bool = False, refused: bool = False) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        sets: list[str] = []
        args: list[Any] = []
        if status is not None:
            sets.append("status = ?")
            args.append(status)
            if status == "ended":
                sets.append("ended_at = COALESCE(ended_at, ?)")
                args.append(now_utc)
        if end_reason is not None:
            sets.append("end_reason = COALESCE(end_reason, ?)")
            args.append(end_reason)
        if call:
            sets.append("calls = calls + 1")
            sets.append("last_call_at = ?")
            args.append(now_utc)
        if refused:
            sets.append("refused = refused + 1")
        if not sets:
            return
        with self.get_connection() as conn:
            conn.execute(f"UPDATE mcp_client_sessions SET {', '.join(sets)} WHERE task_id = ?", (*args, task_id))
            conn.commit()

    def get_mcp_client_session(self, task_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM mcp_client_sessions WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_mcp_session(r) if r else None

    def list_mcp_client_sessions(self, client_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM mcp_client_sessions"
        args: tuple[Any, ...] = ()
        if client_id is not None:
            query += " WHERE client_id = ?"
            args = (client_id,)
        query += " ORDER BY started_at ASC"
        with self.get_connection() as conn:
            return [self._row_to_mcp_session(r) for r in conn.execute(query, args).fetchall()]

    # --- Inbound A2A Contexts & Tasks ---

    def get_a2a_context(self, context_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM a2a_contexts WHERE context_id = ?", (context_id,)).fetchone()
            if not r:
                return None
            return {
                "context_id": r["context_id"],
                "caller_id": r["caller_id"],
                "agent_id": r["agent_id"],
                "created_at": r["created_at"],
            }

    def save_a2a_context(self, context_id: str, caller_id: str, agent_id: str) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO a2a_contexts (context_id, caller_id, agent_id, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(context_id) DO NOTHING
                """,
                (context_id, caller_id, agent_id, now_utc),
            )
            conn.commit()

    @staticmethod
    def _row_to_inbound_a2a_task(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "a2a_task_id": r["a2a_task_id"],
            "context_id": r["context_id"],
            "caller_id": r["caller_id"],
            "agent_id": r["agent_id"],
            "gov_task_id": r["gov_task_id"],
            "request_text": r["request_text"],
            "state": r["state"],
            "status_message": r["status_message"],
            "reply_text": r["reply_text"],
            "held_reply_text": r["held_reply_text"],
            "held_request_id": r["held_request_id"],
            "reply_release_state": r["reply_release_state"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def save_inbound_a2a_task(self, rec: dict[str, Any]) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        created_at = rec.get("created_at") or now_utc
        updated_at = rec.get("updated_at") or now_utc
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO inbound_a2a_tasks (
                    a2a_task_id, context_id, caller_id, agent_id, gov_task_id,
                    request_text, state, status_message, reply_text, held_reply_text,
                    held_request_id, reply_release_state, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(a2a_task_id) DO UPDATE SET
                    gov_task_id=coalesce(excluded.gov_task_id, inbound_a2a_tasks.gov_task_id),
                    state=excluded.state,
                    status_message=excluded.status_message,
                    reply_text=excluded.reply_text,
                    held_reply_text=excluded.held_reply_text,
                    held_request_id=excluded.held_request_id,
                    reply_release_state=excluded.reply_release_state,
                    updated_at=excluded.updated_at
                """,
                (
                    rec["a2a_task_id"],
                    rec["context_id"],
                    rec["caller_id"],
                    rec["agent_id"],
                    rec.get("gov_task_id"),
                    rec.get("request_text") or "",
                    rec.get("state") or "TASK_STATE_SUBMITTED",
                    rec.get("status_message"),
                    rec.get("reply_text"),
                    rec.get("held_reply_text"),
                    rec.get("held_request_id"),
                    rec.get("reply_release_state"),
                    created_at,
                    updated_at,
                ),
            )
            conn.commit()

    def get_inbound_a2a_task(self, a2a_task_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT * FROM inbound_a2a_tasks WHERE a2a_task_id = ?", (a2a_task_id,)
            ).fetchone()
            return self._row_to_inbound_a2a_task(r) if r else None

    def get_inbound_a2a_task_by_gov_id(self, gov_task_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT * FROM inbound_a2a_tasks WHERE gov_task_id = ?", (gov_task_id,)
            ).fetchone()
            return self._row_to_inbound_a2a_task(r) if r else None

    def list_inbound_a2a_tasks(
        self,
        *,
        caller_id: str | None = None,
        agent_id: str | None = None,
        context_id: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if caller_id is not None:
            clauses.append("caller_id = ?")
            params.append(caller_id)
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if context_id is not None:
            clauses.append("context_id = ?")
            params.append(context_id)
        sql = "SELECT * FROM inbound_a2a_tasks"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at DESC"
        with self.get_connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [self._row_to_inbound_a2a_task(r) for r in rows]

    def count_open_inbound_a2a_tasks(self, caller_id: str) -> int:
        with self.get_connection() as conn:
            r = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM inbound_a2a_tasks
                WHERE caller_id = ?
                  AND state IN ('TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING', 'TASK_STATE_AUTH_REQUIRED')
                """,
                (caller_id,),
            ).fetchone()
            return int(r["cnt"] if r else 0)

    # --- Incidents & Response Policy (INC-1a) ---

    @staticmethod
    def _row_to_incident(r: Any) -> dict[str, Any]:
        keys = set(r.keys())
        return {
            "incident_id": r["incident_id"],
            "subject_kind": r["subject_kind"],
            "subject_id": r["subject_id"],
            "subject_key": r["subject_key"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "response_level": r["response_level"],
            "assignee": r["assignee"],
            "opened_at": r["opened_at"],
            "acknowledged_at": r["acknowledged_at"],
            "contained_at": r["contained_at"],
            "resolved_at": r["resolved_at"],
            "updated_at": r["updated_at"],
            "policy_version": int(r["policy_version"]),
            "origin_task_id": r["origin_task_id"] if "origin_task_id" in keys else None,
            "freeze_reason": r["freeze_reason"] if "freeze_reason" in keys else None,
            "fail_closed": bool(r["fail_closed"]) if "fail_closed" in keys else False,
            "trigger_to_frozen_ms": r["trigger_to_frozen_ms"] if "trigger_to_frozen_ms" in keys else None,
            "metadata": json.loads((r["metadata_json"] if "metadata_json" in keys else "{}") or "{}"),
        }

    def save_incident(self, rec: dict[str, Any]) -> dict[str, Any]:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, subject_kind, subject_id, subject_key, title, severity,
                    status, response_level, assignee, opened_at, acknowledged_at,
                    contained_at, resolved_at, updated_at, policy_version, origin_task_id,
                    freeze_reason, fail_closed, trigger_to_frozen_ms, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    title=excluded.title,
                    severity=excluded.severity,
                    status=excluded.status,
                    response_level=excluded.response_level,
                    assignee=excluded.assignee,
                    acknowledged_at=excluded.acknowledged_at,
                    contained_at=excluded.contained_at,
                    resolved_at=excluded.resolved_at,
                    updated_at=excluded.updated_at,
                    policy_version=excluded.policy_version,
                    origin_task_id=coalesce(excluded.origin_task_id, incidents.origin_task_id),
                    freeze_reason=coalesce(excluded.freeze_reason, incidents.freeze_reason),
                    fail_closed=max(incidents.fail_closed, excluded.fail_closed),
                    trigger_to_frozen_ms=coalesce(excluded.trigger_to_frozen_ms, incidents.trigger_to_frozen_ms),
                    metadata_json=excluded.metadata_json
                """,
                (
                    rec["incident_id"],
                    rec["subject_kind"],
                    rec["subject_id"],
                    rec.get("subject_key") or f"{rec['subject_kind']}:{rec['subject_id']}",
                    rec["title"],
                    rec.get("severity") or "low",
                    rec.get("status") or "open",
                    rec.get("response_level") or "observe",
                    rec.get("assignee"),
                    rec.get("opened_at") or now_utc,
                    rec.get("acknowledged_at"),
                    rec.get("contained_at"),
                    rec.get("resolved_at"),
                    rec.get("updated_at") or now_utc,
                    int(rec.get("policy_version") or 1),
                    rec.get("origin_task_id"),
                    rec.get("freeze_reason"),
                    1 if rec.get("fail_closed") else 0,
                    rec.get("trigger_to_frozen_ms"),
                    json.dumps(rec.get("metadata") or {}),
                ),
            )
            conn.commit()
        return self.get_incident(rec["incident_id"]) or rec

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            return self._row_to_incident(r) if r else None

    def get_open_incident_for_subject(self, subject_key: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT * FROM incidents WHERE subject_key = ? AND status NOT IN ('resolved', 'false_positive') "
                "ORDER BY opened_at DESC LIMIT 1",
                (subject_key,),
            ).fetchone()
            return self._row_to_incident(r) if r else None

    def list_incident_cases(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        subject_kind: str | None = None,
        assignee: str | None = None,
        open_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if open_only:
            clauses.append("status NOT IN ('resolved', 'false_positive')")
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if subject_kind:
            clauses.append("subject_kind = ?")
            params.append(subject_kind)
        if assignee:
            clauses.append("assignee = ?")
            params.append(assignee)
        sql = "SELECT * FROM incidents"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY opened_at DESC LIMIT ?"
        params.append(int(limit))
        with self.get_connection() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [self._row_to_incident(r) for r in rows]

    def _enqueue_siem_outbox_in_tx(
        self,
        conn: sqlite3.Connection,
        siem_payload: dict[str, Any],
        *,
        max_rows: int | None = None,
    ) -> int:
        enabled_sinks = conn.execute(
            "SELECT sink FROM siem_config WHERE enabled = 1"
        ).fetchall()
        if not enabled_sinks:
            return 0
        cap = int(max_rows if max_rows is not None else int(os.environ.get("SIEM_OUTBOX_MAX_ROWS", "10000") or 10000))
        cap = max(1, cap)
        now_epoch = time.time()
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        event_id = str(siem_payload["event_id"])
        event_type = str(siem_payload["event_type"])
        payload_json = json.dumps(siem_payload, separators=(",", ":"), sort_keys=True)
        inserted = 0
        for srow in enabled_sinks:
            sink = str(srow["sink"])
            cur_count = int(conn.execute("SELECT COUNT(*) FROM siem_outbox").fetchone()[0])
            if cur_count >= cap:
                need = cur_count - cap + 1
                delivered_ids = [
                    r["id"]
                    for r in conn.execute(
                        "SELECT id FROM siem_outbox WHERE status = 'delivered' ORDER BY id ASC LIMIT ?",
                        (need,),
                    ).fetchall()
                ]
                if delivered_ids:
                    ph = ",".join("?" for _ in delivered_ids)
                    conn.execute(f"DELETE FROM siem_outbox WHERE id IN ({ph})", delivered_ids)
                cur_count = int(conn.execute("SELECT COUNT(*) FROM siem_outbox").fetchone()[0])
                if cur_count >= cap:
                    need2 = cur_count - cap + 1
                    drop_rows = conn.execute(
                        "SELECT id, sink FROM siem_outbox ORDER BY id ASC LIMIT ?",
                        (need2,),
                    ).fetchall()
                    if drop_rows:
                        ph2 = ",".join("?" for _ in drop_rows)
                        conn.execute(f"DELETE FROM siem_outbox WHERE id IN ({ph2})", [r["id"] for r in drop_rows])
                        for dr in drop_rows:
                            conn.execute(
                                "UPDATE siem_config SET dropped_count = dropped_count + 1 WHERE sink = ?",
                                (dr["sink"],),
                            )
            conn.execute(
                """
                INSERT OR IGNORE INTO siem_outbox (
                    event_id, sink, event_type, payload_json, status, attempts,
                    next_attempt_at, created_at, created_epoch
                ) VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?)
                """,
                (event_id, sink, event_type, payload_json, now_epoch, now_utc, now_epoch),
            )
            inserted += 1
        return inserted

    def add_incident_timeline(
        self,
        incident_id: str,
        *,
        kind: str,
        actor: str,
        summary: str,
        event_id: str | None = None,
        task_id: str | None = None,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
        siem_payload: dict[str, Any] | None = None,
        outbox_max_rows: int | None = None,
    ) -> dict[str, Any]:
        now_utc = timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO incident_timeline (
                    incident_id, timestamp, kind, actor, event_id, task_id, summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (incident_id, now_utc, kind, actor, event_id, task_id, summary, json.dumps(details or {})),
            )
            if siem_payload is not None:
                self._enqueue_siem_outbox_in_tx(conn, siem_payload, max_rows=outbox_max_rows)
            conn.commit()
            eid = cur.lastrowid
        return {
            "entry_id": eid,
            "incident_id": incident_id,
            "timestamp": now_utc,
            "kind": kind,
            "actor": actor,
            "event_id": event_id,
            "task_id": task_id,
            "summary": summary,
            "details": details or {},
        }

    def get_incident_timeline(self, incident_id: str) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY entry_id ASC",
                (incident_id,),
            ).fetchall()
            return [
                {
                    "entry_id": r["entry_id"],
                    "incident_id": r["incident_id"],
                    "timestamp": r["timestamp"],
                    "kind": r["kind"],
                    "actor": r["actor"],
                    "event_id": r["event_id"],
                    "task_id": r["task_id"],
                    "summary": r["summary"],
                    "details": json.loads(r["details_json"] or "{}"),
                }
                for r in rows
            ]

    def link_task_incident(self, task_id: str, incident_id: str) -> None:
        if not task_id or not incident_id:
            return
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "INSERT INTO task_incidents (task_id, incident_id, linked_at) VALUES (?, ?, ?) "
                "ON CONFLICT(task_id, incident_id) DO NOTHING",
                (task_id, incident_id, now_utc),
            )
            conn.commit()

    def list_incidents_for_task(self, task_id: str) -> list[str]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT incident_id FROM task_incidents WHERE task_id = ? ORDER BY linked_at ASC, incident_id ASC",
                (task_id,),
            ).fetchall()
            return [str(r["incident_id"]) for r in rows]

    def list_tree_tasks(self, root_task_id: str) -> list[TaskRecord]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM governance_tasks WHERE task_id = ? OR root_task_id = ? ORDER BY depth ASC, created_at ASC",
                (root_task_id, root_task_id),
            ).fetchall()
            out: list[TaskRecord] = []
            for r in rows:
                k = set(r.keys())
                out.append(TaskRecord(
                    task_id=r["task_id"],
                    request_text=r["request_text"],
                    request_hash=r["request_hash"],
                    agent_id=r["agent_id"],
                    workspace_root=r["workspace_root"],
                    status=TaskLifecycle(r["status"]),
                    created_at=r["created_at"],
                    started_at=r["started_at"],
                    completed_at=r["completed_at"],
                    current_boundary_version=r["current_boundary_version"],
                    pid=r["pid"],
                    owner=r["owner"] if "owner" in k else None,
                    team=r["team"] if "team" in k else None,
                    condition=r["condition"] if "condition" in k else None,
                    requested_by=r["requested_by"] if "requested_by" in k else None,
                    model=r["model"] if "model" in k else None,
                    org=r["org"] if "org" in k else "default",
                    bench_mode=bool(r["bench_mode"]) if "bench_mode" in k and r["bench_mode"] is not None else False,
                    sensor_disabled=bool(r["sensor_disabled"]) if "sensor_disabled" in k and r["sensor_disabled"] is not None else False,
                    benchmark_label=r["benchmark_label"] if "benchmark_label" in k else None,
                    parent_task_id=r["parent_task_id"] if "parent_task_id" in k else None,
                    root_task_id=r["root_task_id"] if "root_task_id" in k else None,
                    depth=int(r["depth"]) if "depth" in k and r["depth"] is not None else 0,
                    chain=json.loads(r["chain_json"] or "[]") if "chain_json" in k else [],
                    timeout_s=float(r["timeout_s"]) if "timeout_s" in k and r["timeout_s"] is not None else 900.0,
                ))
            return out

    def get_incident_policy_row(self) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            r = conn.execute(
                "SELECT * FROM incident_policies ORDER BY version DESC LIMIT 1"
            ).fetchone()
            if not r:
                return None
            return {
                "version": int(r["version"]),
                "policy": json.loads(r["policy_json"]),
                "updated_by": r["updated_by"],
                "reason": r["reason"],
                "created_at": r["created_at"],
            }

    def save_incident_policy_row(self, policy: dict[str, Any], *, updated_by: str, reason: str) -> dict[str, Any]:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.execute(
                "INSERT INTO incident_policies (policy_json, updated_by, reason, created_at) VALUES (?, ?, ?, ?)",
                (json.dumps(policy), updated_by, reason, now_utc),
            )
            conn.commit()
            ver = int(cur.lastrowid)
        return {
            "version": ver,
            "policy": policy,
            "updated_by": updated_by,
            "reason": reason,
            "created_at": now_utc,
        }

    # --- SIEM Config & Outbox ---

    def get_siem_sinks(self) -> dict[str, dict[str, Any]]:
        defaults: dict[str, dict[str, Any]] = {
            "syslog": {
                "sink": "syslog",
                "enabled": False,
                "config": {"transport": "udp", "host": "", "port": 5514},
                "last_success_at": None,
                "last_error": None,
                "last_error_at": None,
                "backlog": 0,
                "dropped_count": 0,
                "updated_at": None,
                "updated_by": None,
            },
            "webhook": {
                "sink": "webhook",
                "enabled": False,
                "config": {"url": "", "secret_path": ""},
                "last_success_at": None,
                "last_error": None,
                "last_error_at": None,
                "backlog": 0,
                "dropped_count": 0,
                "updated_at": None,
                "updated_by": None,
            },
        }
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM siem_config").fetchall()
            counts = {
                r["sink"]: int(r["cnt"])
                for r in conn.execute(
                    "SELECT sink, COUNT(*) AS cnt FROM siem_outbox WHERE status = 'pending' GROUP BY sink"
                ).fetchall()
            }
            for r in rows:
                sk = str(r["sink"])
                if sk not in defaults:
                    continue
                cfg = json.loads(r["config_json"] or "{}")
                defaults[sk] = {
                    "sink": sk,
                    "enabled": bool(r["enabled"]),
                    "config": cfg,
                    "last_success_at": r["last_success_at"],
                    "last_error": r["last_error"],
                    "last_error_at": r["last_error_at"],
                    "backlog": counts.get(sk, 0),
                    "dropped_count": int(r["dropped_count"] or 0),
                    "updated_at": r["updated_at"],
                    "updated_by": r["updated_by"],
                }
        return defaults

    def save_siem_sink(self, sink: str, *, enabled: bool, config: dict[str, Any], updated_by: str) -> dict[str, Any]:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        clean_cfg = dict(config or {})
        clean_cfg.pop("secret", None)
        clean_cfg.pop("webhook_secret", None)
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO siem_config (sink, enabled, config_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(sink) DO UPDATE SET
                    enabled=excluded.enabled,
                    config_json=excluded.config_json,
                    updated_at=excluded.updated_at,
                    updated_by=excluded.updated_by
                """,
                (sink, 1 if enabled else 0, json.dumps(clean_cfg), now_utc, updated_by),
            )
            conn.commit()
        return self.get_siem_sinks()[sink]

    def enqueue_siem_event(self, siem_payload: dict[str, Any], *, max_rows: int | None = None) -> int:
        with self.get_connection() as conn:
            cnt = self._enqueue_siem_outbox_in_tx(conn, siem_payload, max_rows=max_rows)
            conn.commit()
            return cnt

    def get_due_siem_outbox(self, *, now_epoch: float | None = None, limit: int = 50) -> list[dict[str, Any]]:
        now_ep = float(now_epoch if now_epoch is not None else time.time())
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT o.* FROM siem_outbox o
                JOIN siem_config c ON c.sink = o.sink
                WHERE o.status = 'pending' AND c.enabled = 1 AND o.next_attempt_at <= ?
                ORDER BY o.id ASC LIMIT ?
                """,
                (now_ep, int(limit)),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["payload"] = json.loads(d.get("payload_json") or "{}")
                out.append(d)
            return out

    def mark_siem_delivered(self, outbox_id: int, sink: str) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE siem_outbox SET status = 'delivered', delivered_at = ?, last_error = NULL WHERE id = ?",
                (now_utc, int(outbox_id)),
            )
            conn.execute(
                "UPDATE siem_config SET last_success_at = ?, last_error = NULL WHERE sink = ?",
                (now_utc, sink),
            )
            conn.commit()

    def mark_siem_retry(
        self, outbox_id: int, sink: str, *, attempts: int, next_attempt_at: float, error: str, dead: bool = False
    ) -> None:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        err_short = str(error)[:500]
        new_status = "dead" if dead else "pending"
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE siem_outbox SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?",
                (new_status, int(attempts), float(next_attempt_at), err_short, int(outbox_id)),
            )
            conn.execute(
                "UPDATE siem_config SET last_error = ?, last_error_at = ? WHERE sink = ?",
                (err_short, now_utc, sink),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Remote Nodes (NODE-1)
    # ------------------------------------------------------------------
    def create_node(
        self,
        *,
        node_id: str,
        name: str,
        enroll_code_hash: str,
        enroll_expires_at: str,
    ) -> dict[str, Any]:
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO governance_nodes (
                    node_id, name, status, enroll_code_hash, enroll_expires_at, facts_json, created_at
                ) VALUES (?, ?, 'pending', ?, ?, '{}', ?)
                """,
                (node_id, name, enroll_code_hash, enroll_expires_at, now_utc),
            )
            conn.commit()
        return self.get_node(node_id) or {}

    @staticmethod
    def _row_to_node(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        try:
            d["facts"] = json.loads(d.get("facts_json") or "{}")
        except Exception:
            d["facts"] = {}
        d.pop("enroll_code_hash", None)
        return d

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self.get_connection() as conn:
            row = conn.execute("SELECT * FROM governance_nodes WHERE node_id = ?", (node_id,)).fetchone()
            return self._row_to_node(row) if row else None

    def list_nodes(self) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM governance_nodes ORDER BY created_at DESC").fetchall()
            return [self._row_to_node(r) for r in rows]

    def enroll_node_by_code_hash(
        self,
        *,
        code_hash: str,
        public_key: str,
        key_id: str,
        facts: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        now_iso = now_dt.isoformat()
        now_ep = time.time()
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM governance_nodes WHERE enroll_code_hash = ?",
                (code_hash,),
            ).fetchone()
            if not row:
                return None, "invalid_code"
            if row["status"] == "revoked":
                return None, "revoked"
            exp = row["enroll_expires_at"]
            if exp:
                try:
                    exp_dt = datetime.datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=datetime.timezone.utc)
                    if now_dt > exp_dt:
                        return None, "expired_code"
                except ValueError:
                    return None, "expired_code"
            cur = conn.execute(
                """
                UPDATE governance_nodes
                SET public_key = ?, key_id = ?, status = 'online',
                    enroll_code_hash = NULL, enroll_expires_at = NULL,
                    enrolled_at = ?, last_heartbeat_at = ?, last_heartbeat_epoch = ?,
                    facts_json = ?
                WHERE node_id = ? AND enroll_code_hash = ?
                """,
                (
                    public_key,
                    key_id,
                    now_iso,
                    now_iso,
                    now_ep,
                    json.dumps(facts or {}),
                    row["node_id"],
                    code_hash,
                ),
            )
            conn.commit()
            if (cur.rowcount or 0) == 0:
                return None, "code_already_used"
        return self.get_node(row["node_id"]), None

    def update_node_heartbeat(self, node_id: str, *, facts: dict[str, Any]) -> dict[str, Any] | None:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        now_ep = time.time()
        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE governance_nodes
                SET status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'online' END,
                    last_heartbeat_at = ?, last_heartbeat_epoch = ?, facts_json = ?
                WHERE node_id = ?
                """,
                (now_iso, now_ep, json.dumps(facts or {}), node_id),
            )
            conn.commit()
        return self.get_node(node_id)

    def mark_node_unreachable(self, node_id: str) -> None:
        with self.get_connection() as conn:
            conn.execute(
                "UPDATE governance_nodes SET status = 'unreachable' WHERE node_id = ? AND status = 'online'",
                (node_id,),
            )
            conn.commit()

    def revoke_node(self, node_id: str) -> dict[str, Any] | None:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                UPDATE governance_nodes
                SET status = 'revoked', revoked_at = ?, enroll_code_hash = NULL
                WHERE node_id = ?
                """,
                (now_iso, node_id),
            )
            conn.commit()
        return self.get_node(node_id)

    def record_node_nonce_if_fresh(self, node_id: str, nonce: str, *, ttl_s: float = 300.0) -> bool:
        now_ep = time.time()
        with self.get_connection() as conn:
            conn.execute("DELETE FROM node_nonces WHERE expires_at < ?", (now_ep,))
            try:
                conn.execute(
                    "INSERT INTO node_nonces (nonce, node_id, expires_at) VALUES (?, ?, ?)",
                    (f"{node_id}:{nonce}", node_id, now_ep + ttl_s),
                )
                conn.commit()
                return True
            except sqlite3.IntegrityError:
                conn.commit()
                return False

    def enqueue_node_command(self, *, command_id: str, node_id: str, kind: str, payload: dict[str, Any]) -> None:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO node_commands (command_id, node_id, kind, payload_json, status, created_at)
                VALUES (?, ?, ?, ?, 'pending', ?)
                """,
                (command_id, node_id, kind, json.dumps(payload, default=str), now_iso),
            )
            conn.commit()

    def pop_pending_node_commands(self, node_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM node_commands
                WHERE node_id = ? AND status = 'pending'
                ORDER BY created_at ASC LIMIT ?
                """,
                (node_id, int(limit)),
            ).fetchall()
            if not rows:
                return []
            ids = [r["command_id"] for r in rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(
                f"UPDATE node_commands SET status = 'delivered', delivered_at = ? WHERE command_id IN ({placeholders})",
                [now_iso, *ids],
            )
            conn.commit()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["payload"] = json.loads(d.get("payload_json") or "{}")
                out.append(d)
            return out

    def save_node_output(self, task_id: str, rel_path: str, sha256: str, size_bytes: int, content_b64: str) -> None:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO node_outputs (task_id, rel_path, sha256, size_bytes, content_b64, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, rel_path) DO UPDATE SET
                    sha256=excluded.sha256,
                    size_bytes=excluded.size_bytes,
                    content_b64=excluded.content_b64
                """,
                (task_id, rel_path, sha256, int(size_bytes), content_b64, now_iso),
            )
            conn.commit()

    def list_node_outputs(self, task_id: str) -> list[dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT task_id, rel_path, sha256, size_bytes, content_b64, created_at FROM node_outputs WHERE task_id = ? ORDER BY rel_path ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_running_tasks_for_node(self, node_id: str) -> list[TaskRecord]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM governance_tasks WHERE node_id = ? AND status NOT IN ('COMPLETED', 'FAILED', 'TERMINATED', 'EXPIRED')",
                (node_id,),
            ).fetchall()
            out: list[TaskRecord] = []
            for r in rows:
                k = r.keys()
                out.append(
                    TaskRecord(
                        task_id=r["task_id"],
                        request_text=r["request_text"],
                        request_hash=r["request_hash"],
                        agent_id=r["agent_id"],
                        workspace_root=r["workspace_root"],
                        status=TaskLifecycle(r["status"]),
                        created_at=r["created_at"],
                        started_at=r["started_at"],
                        completed_at=r["completed_at"],
                        current_boundary_version=r["current_boundary_version"],
                        pid=r["pid"],
                        owner=r["owner"] if "owner" in k else None,
                        team=r["team"] if "team" in k else None,
                        condition=r["condition"] if "condition" in k else None,
                        requested_by=r["requested_by"] if "requested_by" in k else None,
                        model=r["model"] if "model" in k else None,
                        org=r["org"] if "org" in k and r["org"] else "default",
                        parent_task_id=r["parent_task_id"] if "parent_task_id" in k else None,
                        root_task_id=r["root_task_id"] if "root_task_id" in k else None,
                        depth=r["depth"] if "depth" in k and r["depth"] is not None else 0,
                        chain=json.loads(r["chain"]) if ("chain" in k and r["chain"]) else [],
                        timeout_s=float(r["timeout_s"]) if ("timeout_s" in k and r["timeout_s"] is not None) else 900.0,
                        node_id=r["node_id"] if "node_id" in k else None,
                    )
                )
            return out

    def mark_node_command_seen(self, command_id: str) -> bool:
        """Record a console command_id on the node. Returns True if newly seen, False if already seen."""
        cid = str(command_id or "").strip()
        if not cid:
            return False
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self.get_connection() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO node_seen_commands (command_id, seen_at) VALUES (?, ?)",
                (cid, now_iso),
            )
            return cur.rowcount == 1
