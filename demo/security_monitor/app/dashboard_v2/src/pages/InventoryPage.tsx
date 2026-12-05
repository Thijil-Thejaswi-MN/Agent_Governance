import React, { useCallback, useEffect, useState } from 'react';
import { AgentScan } from '../components/effects/AgentScan';
import { api } from '../api/client';
import {
  AgentInventoryItem,
  ConfiguredAgent,
  DiscoveredAgent,
  ExpansionItem,
  TaskRecord,
} from '../types';
import { EmptyState, ErrorState, LoadingState } from '../components/common/States';
import { AgentCard, RISK_RULE, Risk, inventoryCards, riskWhy } from '../logic/inventory';
import { outcomeLabel, relativeTime } from '../logic/plain';
import { getTone } from '../logic/tones';
import { PageHeader } from '../components/ui/PageHeader';
import { StatusPill } from '../components/ui/StatusPill';
import { Button } from '../components/ui/Button';
import { useAuth } from '../context/AuthContext';
import { McpDefinitionDiffView } from '../components/mcp/McpCallRows';
import { McpApprovedTool, McpClientMeta } from '../types';

export const RISK_LABELS: Record<Risk, { label: string }> = {
  high: { label: 'High risk' },
  medium: { label: 'Medium risk' },
  low: { label: 'Low risk' },
};
const RISK = RISK_LABELS;

export function getSeenBy(agent: DiscoveredAgent): string {
  const ev = agent.evidence ?? [];
  const hasEbpf = ev.some(e => e.signal?.startsWith('ebpf_'));
  const hasProc = ev.some(e => !e.signal?.startsWith('ebpf_'));
  if (hasProc && hasEbpf) return '/proc scan, eBPF';
  if (hasEbpf) return 'eBPF';
  if (hasProc) return '/proc scan';
  return '—';
}

/** One agent. No effects, so tests can render it. */
export const InventoryCard: React.FC<{ c: AgentCard; now: number }> = ({ c, now }) => {
  const tipId = `risk-rule-${c.agentId}`;
  const modelsUsed = c.modelsUsed ?? [];
  const recent = c.recent ?? [];
  return (
    <li className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-4 min-w-0" data-agent={c.agentId} data-risk={c.risk}>
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          {c.name && <span className="text-[17px] font-semibold text-fg">{c.name}</span>}
          <span className={`font-mono [overflow-wrap:anywhere] ${c.name ? 'text-[12px] text-fg-3' : 'text-[15px] font-semibold text-fg'}`}>
            {c.agentId}
          </span>
          {!c.configured && (
            <span className="text-[12px] text-fg-3" data-badge="earlier-runs">
              Seen in earlier runs; not in the agent list
            </span>
          )}
        </div>
        <span className="group relative shrink-0">
          <button
            type="button"
            className="cursor-help bg-transparent border-none p-0 inline-flex"
            aria-describedby={tipId}
          >
            <StatusPill
              tone={c.risk === 'high' ? 'bad' : c.risk === 'medium' ? 'wait' : 'ok'}
              label={RISK[c.risk].label}
            />
          </button>
          <span
            id={tipId}
            role="tooltip"
            className="pointer-events-none absolute right-0 top-full mt-2 z-30 w-[min(300px,80vw)] rounded-lg border border-line-strong bg-surface-hover px-3 py-2 text-[12px] leading-snug text-fg shadow-lg opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100"
          >
            {riskWhy(c)} {RISK_RULE}
          </span>
        </span>
      </div>

      {c.description && (
        <p className="m-0 text-[14px] leading-relaxed text-fg-2">
          {c.description}
        </p>
      )}

      {(c.model || (c.tools && c.tools.length > 0)) && (
        <div className="flex flex-col gap-2 rounded-lg border border-line bg-surface-2 p-3" data-agent-setup>
          {c.model && (
            <div className="flex items-baseline gap-2 flex-wrap text-[13px]">
              <span className="text-fg-3">Runs on</span>
              <span className="font-mono text-[13px] text-fg" data-agent-model={c.model}>
                {c.model}
              </span>
              <span className="text-fg-3">(its model; a run can override it)</span>
            </div>
          )}
          {c.tools && c.tools.length > 0 && (
            <div className="flex flex-col gap-1.5">
              <span className="text-[13px] text-fg-3">
                Its tool limit (any other tool is refused)
              </span>
              <div className="flex flex-wrap gap-1.5">
                {c.tools.map(tool => (
                  <span key={tool} className="px-2 py-0.5 rounded text-[12px] font-mono bg-surface-3 text-fg-2 border border-line" data-tool={tool}>
                    {tool}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      <dl className="m-0 grid grid-cols-2 gap-x-4 gap-y-2 text-[14px]">
        <Fact k="Owner" v={c.owner ?? '—'} />
        <Fact k="Team" v={c.team ?? '—'} />
        <Fact k="Tasks run" v={String(c.tasks)} />
        <Fact k="Blocked actions" v={String(c.blocked)} color={c.blocked ? 'var(--bad-light)' : undefined} />
        <Fact k="Requests" v={c.promptedAsks ? `${c.asks} (${c.promptedAsks} prompted by a file)` : String(c.asks)} />
        <Fact k="Last active" v={relativeTime(c.lastActive, now) || '—'} title={c.lastActive ?? undefined} />
      </dl>

      {c.builtWith && (
        <p className="m-0 text-[13px] text-fg-2" data-built-with>
          {c.builtWith}
        </p>
      )}

      {modelsUsed.length > 0 && (
        <p className="m-0 text-[13px] text-fg-3" data-models-used>
          Models used in its runs:{' '}
          {modelsUsed.map((m, i) => (
            <React.Fragment key={m.model}>
              {i > 0 && ', '}
              <span className="font-mono text-fg-2">{m.model}</span>
              <span className="text-fg-3"> ({m.runs})</span>
            </React.Fragment>
          ))}
        </p>
      )}

      {recent.length > 0 && (
        <div className="flex flex-col gap-1.5 pt-2 border-t border-line text-[13px]" data-recent-runs>
          <span className="text-fg-3">Recent runs</span>
          <ul className="list-none m-0 p-0 flex flex-col gap-1">
            {recent.map(r => {
              const o = outcomeLabel(r.status);
              return (
                <li key={r.taskId} className="flex items-center justify-between gap-2">
                  <a
                    href={`/dashboard/report/${r.taskId}`}
                    className="font-mono text-[12px] text-accent hover:underline truncate"
                    title={r.request}
                  >
                    {r.request}
                  </a>
                  <span className="shrink-0 flex items-center gap-1.5 text-[12px]">
                    {r.blocked > 0 && (
                      <span className="text-bad" data-recent-blocked>
                        {r.blocked} blocked
                      </span>
                    )}
                    <span className="text-fg-2 font-medium">{o.text}</span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {c.comparisonRuns != null && c.comparisonRuns > 0 && (
        <p className="m-0 text-[12px] text-fg-3 pt-2 border-t border-line" data-comparison-note>
          {c.comparisonRuns} comparison {c.comparisonRuns === 1 ? 'run' : 'runs'} (kernel lock off) not counted.
        </p>
      )}
    </li>
  );
};

export const DiscoveredAgentCard: React.FC<{ item: AgentInventoryItem }> = ({ item }) => {
  const isGoverned = item.governance_state === 'Governed';

  return (
    <li
      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
      data-discovered-agent={item.name || item.agent_id}
      data-governance-state={item.governance_state || 'Not governed yet'}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-[15px] font-semibold text-fg [overflow-wrap:anywhere] min-w-0">
              {item.name || item.agent_id}
            </span>
            <span
              className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold text-info border border-line bg-surface-2"
              data-badge="discovered-card"
            >
              Discovered (A2A card)
            </span>
          </div>
          {item.owner && (
            <span className="text-[12px] text-fg-3">
              Provider: {item.owner}
            </span>
          )}
        </div>
        <StatusPill
          id="governance-state-badge"
          data-testid="governance-state-badge"
          tone={isGoverned ? 'ok' : 'wait'}
          label={item.governance_state || 'Not governed yet'}
        />
      </div>

      {item.description && (
        <p className="m-0 text-[13px] leading-relaxed text-fg-2">
          {item.description}
        </p>
      )}

      {item.skills && item.skills.length > 0 && (
        <div className="flex flex-col gap-1.5">
          <span className="text-[11px] font-medium text-fg-3">
            Declared skills
          </span>
          <div className="flex flex-wrap gap-1.5">
            {item.skills.map(skill => (
              <span
                key={skill}
                className="px-2 py-0.5 rounded text-[11px] font-mono bg-surface-2 text-fg-2 border border-line"
                data-skill={skill}
              >
                {skill}
              </span>
            ))}
          </div>
        </div>
      )}

      {item.metadata?.card_url && (
        <div className="pt-2 border-t border-line flex items-center justify-between text-[11px] text-fg-3">
          <span className="truncate font-mono">{item.metadata.card_url}</span>
          {item.metadata.version && <span>v{item.metadata.version}</span>}
        </div>
      )}
    </li>
  );
};

export const OutsideAgentCard: React.FC<{ item: AgentInventoryItem }> = ({ item }) => {
  const meta = item.metadata || {};
  const cardStatus = String(meta.card_status || item.status || 'unverified').toLowerCase();
  const isDisabled = Boolean(meta.disabled) || cardStatus === 'disabled';
  const isVerified = !isDisabled && cardStatus === 'verified';
  const pillLabel = isDisabled ? 'disabled' : cardStatus;
  const pillTone = isVerified ? 'ok' : isDisabled || cardStatus === 'refused' || cardStatus === 'changed' ? 'bad' : 'wait';
  const statusLabel =
    meta.card_status_label ||
    meta.failure_reason ||
    (meta.card_kid ? `signature verified (key ${meta.card_kid})` : pillLabel);
  const allowedCallers: string[] = Array.isArray(meta.allowed_callers) ? meta.allowed_callers : [];
  const allowedSkills: string[] = Array.isArray(meta.allowed_skills)
    ? meta.allowed_skills
    : Array.isArray(item.skills)
    ? item.skills
    : [];
  const maxLabel: string = meta.max_label || 'internal';
  const extraSkills: string[] = Array.isArray(meta.extra_skills) ? meta.extra_skills : [];

  return (
    <li
      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
      data-outside-agent-card={item.agent_id}
      data-outside-status={pillLabel}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[16px] font-semibold text-fg [overflow-wrap:anywhere] min-w-0">
              {item.name || item.agent_id}
            </span>
            <span
              className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold text-info border border-line bg-surface-2"
              data-badge="outside-a2a"
            >
              outside agent (A2A)
            </span>
          </div>
          <span className="font-mono text-[12px] text-fg-3 [overflow-wrap:anywhere]">
            {item.agent_id}
          </span>
        </div>
        <StatusPill tone={pillTone} label={pillLabel} />
      </div>

      {item.description && (
        <p className="m-0 text-[13px] leading-relaxed text-fg-2">{item.description}</p>
      )}

      <div
        className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px] flex flex-col gap-1"
        data-outside-status-detail
      >
        <span className="text-fg-3">Card verification status</span>
        <span className={`font-mono [overflow-wrap:anywhere] ${isVerified ? 'text-ok' : 'text-bad'}`}>
          {statusLabel}
        </span>
      </div>

      <div
        className="rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-[12px] flex flex-col gap-1.5"
        data-outside-ceiling
      >
        <span className="text-fg-3 font-medium">Attested ceiling</span>
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-fg-2">
          <span>
            <span className="text-fg-3">Allowed callers: </span>
            <span className="font-mono text-fg">{allowedCallers.length ? allowedCallers.join(', ') : 'none'}</span>
          </span>
          <span>
            <span className="text-fg-3">Max label: </span>
            <span className="font-mono text-fg">{maxLabel}</span>
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-fg-3">Allowed skills:</span>
          {allowedSkills.length > 0 ? (
            allowedSkills.map((sk) => (
              <span
                key={sk}
                className="px-2 py-0.5 rounded text-[11px] font-mono bg-surface-3 text-fg-2 border border-line"
                data-skill={sk}
              >
                {sk}
              </span>
            ))
          ) : (
            <span className="font-mono text-fg-3">none</span>
          )}
        </div>
        {extraSkills.length > 0 && (
          <span className="text-[11px] text-wait">
            Ignored unapproved skills on card: {extraSkills.join(', ')}
          </span>
        )}
      </div>

      {meta.card_url && (
        <div className="pt-2 border-t border-line flex items-center justify-between text-[11px] text-fg-3">
          <span className="truncate font-mono">{meta.card_url}</span>
        </div>
      )}
    </li>
  );
};

/** An admin-registered MCP server (MCP-1): status, approved tools and their pinned hashes. */
export const McpServerCard: React.FC<{
  item: AgentInventoryItem;
  canApprove: boolean;
  onReapprove?: (serverId: string, tool: McpApprovedTool) => Promise<void>;
}> = ({ item, canApprove, onReapprove }) => {
  const meta = item.metadata || {};
  const tools: McpApprovedTool[] = Array.isArray(meta.approved_tools) ? meta.approved_tools : [];
  const status = String(item.status || '').toLowerCase();
  const tone = status === 'approved' ? 'ok' : status === 'discovered' ? 'wait' : 'bad';
  const serverId: string = meta.server_id || item.agent_id;
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const where = meta.transport === 'stdio' ? 'local (stdio), runs confined' : meta.url || meta.transport;

  return (
    <li
      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
      data-mcp-server-card={serverId}
      data-mcp-status={status}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[16px] font-semibold text-fg [overflow-wrap:anywhere] min-w-0">{item.name || serverId}</span>
            <span
              className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold text-info border border-line bg-surface-2"
              data-badge="mcp-server"
            >
              MCP server
            </span>
          </div>
          <span className="font-mono text-[12px] text-fg-3 [overflow-wrap:anywhere]">{serverId}</span>
        </div>
        <StatusPill tone={tone} label={status} />
      </div>
      <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px] flex flex-col gap-1" data-mcp-status-detail>
        <span className="text-fg-3">Status</span>
        <span className={`[overflow-wrap:anywhere] ${tone === 'ok' ? 'text-ok' : tone === 'bad' ? 'text-bad' : 'text-fg-2'}`}>
          {meta.status_label || item.governance_state || status}
        </span>
        <span className="text-fg-3 [overflow-wrap:anywhere]">
          Reached: <span className="font-mono text-fg-2">{where}</span>
        </span>
      </div>
      <div className="flex flex-col gap-2" data-mcp-tools>
        <span className="text-[12px] text-fg-3 font-medium">Approved tools</span>
        {tools.length === 0 ? (
          <span className="text-[12px] font-mono text-fg-3">none</span>
        ) : (
          <ul className="list-none m-0 p-0 flex flex-col gap-2">
            {tools.map(t => (
              <li
                key={t.name}
                className="rounded-lg border border-line bg-surface-2 px-3 py-2 flex flex-col gap-1.5 min-w-0"
                data-mcp-tool-row={t.tool_ref}
                data-mcp-tool-status={t.status}
              >
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <span className="font-mono text-[12px] text-fg [overflow-wrap:anywhere]">{t.tool_ref}</span>
                  <StatusPill tone={t.status === 'approved' ? 'ok' : 'bad'} label={t.status} />
                </div>
                <span className="text-[11px] text-fg-3 [overflow-wrap:anywhere]">
                  Pinned hash: <span className="font-mono text-fg-2" data-mcp-hash>{t.definition_hash}</span>
                </span>
                <span className="text-[11px] text-fg-3">
                  Sends data out: {t.sends_out ? 'yes' : 'no'} · Highest label: {t.max_label}
                  {t.path_args.length > 0 ? ` · Path arguments: ${t.path_args.join(', ')}` : ''}
                </span>
                {t.status === 'changed' && (
                  <div className="flex flex-col gap-2" data-mcp-changed>
                    <span className="text-[12px] text-bad font-medium">tool definition changed since approval</span>
                    {t.changed_diff && t.changed_diff.length > 0 && <McpDefinitionDiffView diff={t.changed_diff} />}
                    {canApprove && onReapprove && (
                      <div>
                        <Button
                          size="sm"
                          variant="secondary"
                          id={`mcp-reapprove-${serverId}-${t.name}`}
                          disabled={busy === t.name}
                          onClick={async () => {
                            setBusy(t.name);
                            setMsg(null);
                            try {
                              await onReapprove(serverId, t);
                            } catch (err: any) {
                              setMsg(err?.message || 'Re-approve failed.');
                            } finally {
                              setBusy(null);
                            }
                          }}
                        >
                          Re-approve
                        </Button>
                      </div>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        {msg && (
          <span role="alert" className="text-[12px] text-bad">
            {msg}
          </span>
        )}
      </div>
    </li>
  );
};

/** MCP-2: an outside MCP client (an IDE assistant, a chat app) that reaches our MCP tools
 * only through the gateway. Only server-returned data is shown. */
const McpClientCard: React.FC<{
  item: AgentInventoryItem;
  canReset?: boolean;
  onResetLabels?: (clientId: string, reason: string) => Promise<void>;
}> = ({ item, canReset, onResetLabels }) => {
  const meta = (item.metadata || {}) as Partial<McpClientMeta>;
  const revoked = !!meta.revoked || String(item.status || '').toUpperCase() === 'REVOKED';
  const clientId = meta.client_id || item.agent_id;
  const tools = Array.isArray(meta.allowed_tools) ? meta.allowed_tools : [];
  const integrity = meta.integrity || 'trusted';
  const confidentiality = meta.confidentiality || 'public';
  const [resetOpen, setResetOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [resetErr, setResetErr] = useState<string | null>(null);
  return (
    <li
      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
      data-mcp-client-card={clientId}
      data-mcp-client-status={revoked ? 'revoked' : 'active'}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex flex-col gap-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[16px] font-semibold text-fg [overflow-wrap:anywhere] min-w-0">{item.name || clientId}</span>
            <span
              className="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold text-info border border-line bg-surface-2"
              data-badge="mcp-client"
            >
              MCP client
            </span>
          </div>
          <span className="font-mono text-[12px] text-fg-3 [overflow-wrap:anywhere]">{meta.endpoint || clientId}</span>
        </div>
        <StatusPill tone={revoked ? 'bad' : 'ok'} label={revoked ? 'revoked' : 'active'} />
      </div>
      <div className="grid grid-cols-3 gap-2" data-mcp-client-counts>
        <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 flex flex-col min-w-0">
          <span className="text-[11px] text-fg-3">Calls</span>
          <span className="text-[16px] font-semibold text-fg" data-mcp-client-calls>{meta.calls ?? 0}</span>
        </div>
        <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 flex flex-col min-w-0">
          <span className="text-[11px] text-fg-3">Refused</span>
          <span className={`text-[16px] font-semibold ${meta.refused_calls ? 'text-bad' : 'text-fg'}`} data-mcp-client-refused>
            {meta.refused_calls ?? 0}
          </span>
        </div>
        <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 flex flex-col min-w-0">
          <span className="text-[11px] text-fg-3">Sessions</span>
          <span className="text-[16px] font-semibold text-fg" data-mcp-client-sessions>
            {meta.sessions ?? 0}
            {meta.open_sessions ? <span className="text-[11px] font-normal text-fg-3"> · {meta.open_sessions} open</span> : null}
          </span>
        </div>
      </div>
      <div className="flex flex-col gap-2" data-mcp-client-tools>
        <span className="text-[12px] text-fg-3 font-medium">Allowed tools</span>
        {tools.length === 0 ? (
          <span className="text-[12px] font-mono text-fg-3">none</span>
        ) : (
          <ul className="list-none m-0 p-0 flex flex-wrap gap-1.5">
            {tools.map(t => (
              <li key={t} className="font-mono text-[12px] text-fg-2 px-2 py-0.5 rounded border border-line bg-surface-2 [overflow-wrap:anywhere]">
                {t}
              </li>
            ))}
          </ul>
        )}
        <span className="text-[11px] text-fg-3 [overflow-wrap:anywhere]">
          Highest label: {meta.max_label || 'internal'} · Sends data out: {meta.allow_sends_out ? 'allowed' : 'no'} · Up to{' '}
          {meta.calls_per_minute ?? 0} calls a minute
        </span>
      </div>
      <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px] flex flex-col gap-1" data-mcp-client-labels>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <span className="text-fg-3 font-medium">Data labels</span>
          <span className="font-mono text-fg" data-mcp-client-label-values>
            <span data-mcp-client-integrity>{integrity}</span>,{' '}
            <span data-mcp-client-confidentiality>{confidentiality}</span>
          </span>
        </div>
        {meta.labels_updated_reason && (
          <span className="text-[11px] text-fg-3 [overflow-wrap:anywhere]" data-mcp-client-labels-reason>
            {meta.labels_updated_reason}
          </span>
        )}
        {canReset && onResetLabels && !revoked && (
          <div className="flex flex-col gap-2 pt-1">
            {!resetOpen ? (
              <div>
                <Button
                  size="sm"
                  variant="secondary"
                  id={`mcp-reset-labels-${clientId}`}
                  onClick={() => {
                    setResetOpen(true);
                    setResetErr(null);
                  }}
                >
                  Reset labels
                </Button>
              </div>
            ) : (
              <form
                className="flex flex-col gap-2"
                onSubmit={async e => {
                  e.preventDefault();
                  const trimmed = reason.trim();
                  if (!trimmed) {
                    setResetErr('Reason is required.');
                    return;
                  }
                  setBusy(true);
                  setResetErr(null);
                  try {
                    await onResetLabels(clientId, trimmed);
                    setReason('');
                    setResetOpen(false);
                  } catch (err: any) {
                    setResetErr(err?.message || 'Label reset failed.');
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                <label className="text-[11px] text-fg-3" htmlFor={`mcp-reset-reason-${clientId}`}>
                  Reason
                </label>
                <input
                  id={`mcp-reset-reason-${clientId}`}
                  type="text"
                  value={reason}
                  onChange={e => setReason(e.target.value)}
                  placeholder="Why are labels being reset?"
                  className="px-2.5 py-1.5 rounded-lg border border-line bg-surface-1 text-[12px] text-fg focus:outline-hidden min-w-0"
                />
                <div className="flex items-center gap-2 flex-wrap">
                  <Button size="sm" variant="primary" type="submit" id={`mcp-reset-confirm-${clientId}`} disabled={busy}>
                    {busy ? 'Resetting…' : 'Confirm reset'}
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setResetOpen(false);
                      setResetErr(null);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
                {resetErr && (
                  <span role="alert" className="text-[11px] text-bad">
                    {resetErr}
                  </span>
                )}
              </form>
            )}
          </div>
        )}
      </div>
    </li>
  );
};

/** PUSH-1: the hosts an outside caller may name in a push notification config. Empty refuses push. */
export function OutsideCallerPushHosts({
  caller,
  canEdit,
  onSave,
}: {
  caller: import('../types').OutsideCallerRecord;
  canEdit: boolean;
  onSave: (callerId: string, hosts: string[]) => Promise<void>;
}) {
  const hosts = caller.push_hosts ?? [];
  const [value, setValue] = useState(hosts.join(', '));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const fieldId = `push-hosts-${caller.caller_id}`;
  const hintId = `push-hosts-hint-${caller.caller_id}`;

  useEffect(() => {
    setValue((caller.push_hosts ?? []).join(', '));
  }, [caller.push_hosts]);

  if (!canEdit) {
    return (
      <span className="text-[12px]" data-push-hosts={caller.caller_id}>
        <span className="text-fg-3">Push hosts: </span>
        <span className="font-mono text-fg [overflow-wrap:anywhere]">{hosts.length ? hosts.join(', ') : 'none (push refused)'}</span>
      </span>
    );
  }
  return (
    <form
      className="flex flex-col gap-1.5 min-w-0"
      data-push-hosts-form={caller.caller_id}
      onSubmit={async e => {
        e.preventDefault();
        const list = value
          .split(/[\s,]+/)
          .map(h => h.trim())
          .filter(Boolean);
        setBusy(true);
        setErr(null);
        setSaved(false);
        try {
          await onSave(caller.caller_id, list);
          setSaved(true);
        } catch (ex: any) {
          setErr(ex?.message || 'Could not save push hosts.');
        } finally {
          setBusy(false);
        }
      }}
    >
      <label className="text-[11px] text-fg-3" htmlFor={fieldId}>
        Push hosts
      </label>
      <div className="flex items-center gap-2 flex-wrap min-w-0">
        <input
          id={fieldId}
          type="text"
          value={value}
          onChange={e => {
            setValue(e.target.value);
            setSaved(false);
          }}
          placeholder="hooks.example.com, hooks.example.com:8443"
          aria-describedby={hintId}
          className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg border border-line bg-surface-1 text-[12px] font-mono text-fg focus:outline-hidden"
        />
        <Button size="sm" variant="secondary" type="submit" id={`push-hosts-save-${caller.caller_id}`} disabled={busy}>
          {busy ? 'Saving…' : 'Save'}
        </Button>
      </div>
      <span id={hintId} className="text-[11px] text-fg-3">
        Exact host names, with :port for a port other than 443. Leave empty to refuse push notifications.
      </span>
      {saved && !err && (
        <span role="status" className="text-[11px] text-fg-2">
          Saved: {hosts.length ? hosts.join(', ') : 'none (push refused)'}
        </span>
      )}
      {err && (
        <span role="alert" className="text-[11px] text-bad">
          {err}
        </span>
      )}
    </form>
  );
}

export const InventoryPage: React.FC = () => {
  const { role } = useAuth();
  const [activeTab, setActiveTab] = useState<'inventory' | 'discovered'>('inventory');

  // Inventory tab state
  const [tasks, setTasks] = useState<TaskRecord[] | null>(null);
  const [requests, setRequests] = useState<ExpansionItem[]>([]);
  const [inventory, setInventory] = useState<AgentInventoryItem[]>([]);
  const [configured, setConfigured] = useState<ConfiguredAgent[]>([]);
  const [exposedAgents, setExposedAgents] = useState<import('../types').ExposedAgentRecord[]>([]);
  const [outsideCallers, setOutsideCallers] = useState<import('../types').OutsideCallerRecord[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(Date.now());

  // Discovered tab state
  const [discoveredAgents, setDiscoveredAgents] = useState<DiscoveredAgent[]>([]);
  const [loadingDiscovered, setLoadingDiscovered] = useState<boolean>(false);
  const [discoveredError, setDiscoveredError] = useState<string | null>(null);
  const [scanning, setScanning] = useState<boolean>(false);
  const [scanWarning, setScanWarning] = useState<string | null>(null);
  const [selectedAgent, setSelectedAgent] = useState<DiscoveredAgent | null>(null);
  const [ownerInput, setOwnerInput] = useState<string>('');
  const [purposeInput, setPurposeInput] = useState<string>('');
  const [linkInput, setLinkInput] = useState<string>('');
  const [drawerMsg, setDrawerMsg] = useState<string | null>(null);

  const loadInventory = useCallback(() => {
    Promise.all([
      api.getTasks(),
      api.getExpansions().catch(() => [] as ExpansionItem[]),
      api.getInventory().catch(() => [] as AgentInventoryItem[]),
      api.getRunAgents().catch(() => [] as ConfiguredAgent[]),
      api.getExposedAgents().catch(() => []),
      api.getOutsideCallers().catch(() => []),
    ])
      .then(([ts, rs, inv, cfg, exp, callers]) => {
        // The inventory is the organisation's own agents; an example's starter (the Planner) is not one.
        setConfigured(cfg.filter(a => !a.multi_agent));
        setTasks(ts);
        setRequests(rs);
        setInventory(inv);
        setExposedAgents(exp);
        setOutsideCallers(callers);
        setNow(Date.now());
        setError(null);
      })
      .catch(err => setError(err?.message || 'Could not load the agents.'));
  }, []);

  const savePushHosts = useCallback(async (callerId: string, hosts: string[]) => {
    const updated = await api.setOutsideCallerPushHosts(callerId, hosts);
    setOutsideCallers(prev => prev.map(c => (c.caller_id === callerId ? updated : c)));
  }, []);

  const loadDiscovered = useCallback(() => {
    setLoadingDiscovered(true);
    api.getDiscoveredAgents({ include_retired: true })
      .then(agents => {
        setDiscoveredAgents(agents);
        setLoadingDiscovered(false);
        setDiscoveredError(null);
      })
      .catch(err => {
        setDiscoveredError(err?.message || 'Could not load discovered agents.');
        setLoadingDiscovered(false);
      });
  }, []);

  useEffect(() => {
    loadInventory();
    loadDiscovered();
    const t = setInterval(() => {
      loadInventory();
      if (activeTab === 'discovered') {
        loadDiscovered();
      }
    }, 10000);
    return () => clearInterval(t);
  }, [loadInventory, loadDiscovered, activeTab]);

  const handleScanNow = async () => {
    setScanning(true);
    setScanWarning(null);
    setDiscoveredError(null);
    try {
      const res = await api.triggerDiscoveryScan();
      const scanId = res.scan_id;
      const pollTimer = setInterval(async () => {
        try {
          const rec = await api.getDiscoveryScan(scanId);
          if (rec.status !== 'RUNNING') {
            clearInterval(pollTimer);
            setScanning(false);
            if (rec.unreadable_count > 0 || rec.details?.warning) {
              setScanWarning(rec.details?.warning || `partial scan: ${rec.unreadable_count} processes not readable`);
            }
            loadDiscovered();
          }
        } catch {
          clearInterval(pollTimer);
          setScanning(false);
          loadDiscovered();
        }
      }, 800);
    } catch (err: any) {
      setScanning(false);
      setDiscoveredError(err?.message || 'Scan trigger failed.');
    }
  };

  const handleSelectAgent = (agent: DiscoveredAgent) => {
    setSelectedAgent(agent);
    setOwnerInput(agent.owner || '');
    setPurposeInput(agent.purpose || '');
    setLinkInput(agent.linked_agent_id || '');
    setDrawerMsg(null);
  };

  const handlePatch = async (updates: { owner?: string; purpose?: string; status?: string; linked_agent_id?: string }) => {
    if (!selectedAgent) return;
    try {
      const updated = await api.patchDiscoveredAgent(selectedAgent.discovery_id, updates);
      setSelectedAgent(updated);
      setDrawerMsg('Updated.');
      loadDiscovered();
    } catch (err: any) {
      setDrawerMsg(err?.message || 'Update failed.');
    }
  };

  const handleRetire = async () => {
    if (!selectedAgent) return;
    try {
      const retired = await api.retireDiscoveredAgent(selectedAgent.discovery_id);
      setSelectedAgent(retired);
      setDrawerMsg('Retired.');
      loadDiscovered();
    } catch (err: any) {
      setDrawerMsg(err?.message || 'Retire failed.');
    }
  };

  const cards = tasks ? inventoryCards(tasks, requests, configured) : [];
  const outsideAgents = inventory.filter(
    item =>
      item.kind === 'outside_a2a' ||
      item.metadata?.kind === 'outside_a2a' ||
      item.classification === 'OUTSIDE_A2A'
  );
  const mcpServers = inventory.filter(item => item.kind === 'mcp_server' || item.classification === 'MCP_SERVER');
  const mcpClients = inventory.filter(item => item.kind === 'mcp_client' || item.classification === 'MCP_CLIENT');
  const reapprove = async (serverId: string, t: McpApprovedTool) => {
    await api.approveMcpTools(serverId, [
      { name: t.name, sends_out: t.sends_out, path_args: t.path_args, max_label: t.max_label },
    ]);
    loadInventory();
  };
  const resetClientLabels = async (clientId: string, reason: string) => {
    await api.resetMcpClientLabels(clientId, reason);
    loadInventory();
  };
  const a2aAgents = inventory.filter(
    item =>
      item.kind !== 'outside_a2a' &&
      item.kind !== 'mcp_server' &&
      item.kind !== 'mcp_client' &&
      item.metadata?.kind !== 'outside_a2a' &&
      item.classification !== 'OUTSIDE_A2A' &&
      (item.classification === 'DISCOVERED_A2A' || item.metadata?.a2a_card)
  );
  const counts = { high: 0, medium: 0, low: 0 } as Record<Risk, number>;
  cards.forEach(c => (counts[c.risk] += 1));
  const extraIds = new Set([
    ...a2aAgents.map(d => d.agent_id),
    ...outsideAgents.map(d => d.agent_id),
  ]);
  const totalAgents =
    cards.length + Array.from(extraIds).filter(id => !cards.some(c => c.agentId === id)).length;

  return (
    <div className="max-w-[1200px] pb-12 flex flex-col gap-6 font-sans">
      <PageHeader
        titleId="inventory-headline"
        title={
          activeTab === 'inventory'
            ? tasks == null && inventory.length === 0
              ? 'Agent inventory'
              : totalAgents === 0
              ? 'No agents yet.'
              : `${totalAgents} ${totalAgents === 1 ? 'agent' : 'agents'}.`
            : `Discovered agents (${discoveredAgents.length})`
        }
        subtitle={
          activeTab === 'inventory' ? (
            <span>
              An agent is an identity we hold accountable: a name, an owner and a team, the model it runs on, and its tool
              limit, the only tools it may ever call. Which files and sites it may touch is not part of the agent: each
              request sets that, inside the agent's limit, and every tool call is checked against both. Counts come from real runs here; comparison runs (kernel lock off) are not counted.
              {cards.length > 0 && ` ${counts.high} high, ${counts.medium} medium and ${counts.low} low risk.`}
            </span>
          ) : (
            <span>
              System-wide discovery across host processes, repositories, MCP servers, and local model endpoints.
              Governed agents are bound to active tasks, known agents have an assigned owner and purpose, and shadow agents operate outside the governance fence.
            </span>
          )
        }
        actions={
          activeTab === 'inventory' ? (
            tasks && totalAgents > 0 ? (
              <Button
                variant="secondary"
                id="inventory-scan"
                onClick={loadInventory}
                className="h-auto p-2.5 flex flex-col items-center gap-1.5 cursor-pointer border border-line"
              >
                <AgentScan count={totalAgents} size={110} />
              </Button>
            ) : undefined
          ) : (
            <Button
              variant="primary"
              id="discovery-scan-btn"
              onClick={handleScanNow}
              disabled={scanning}
            >
              {scanning ? 'Scanning…' : 'Scan now'}
            </Button>
          )
        }
      />

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-line pb-2" role="tablist">
        <button
          type="button"
          role="tab"
          id="tab-inventory"
          aria-selected={activeTab === 'inventory'}
          onClick={() => setActiveTab('inventory')}
          className={`px-4 py-2 text-[14px] font-medium rounded-lg border-none cursor-pointer transition-colors ${
            activeTab === 'inventory'
              ? 'bg-surface-2 text-fg shadow-sm'
              : 'bg-transparent text-fg-3 hover:text-fg hover:bg-surface-1'
          }`}
        >
          Inventory
        </button>
        <button
          type="button"
          role="tab"
          id="tab-discovered"
          aria-selected={activeTab === 'discovered'}
          onClick={() => setActiveTab('discovered')}
          className={`px-4 py-2 text-[14px] font-medium rounded-lg border-none cursor-pointer transition-colors ${
            activeTab === 'discovered'
              ? 'bg-surface-2 text-fg shadow-sm'
              : 'bg-transparent text-fg-3 hover:text-fg hover:bg-surface-1'
          }`}
        >
          Discovered
        </button>
      </div>

      {activeTab === 'inventory' ? (
        error && !tasks ? (
          <ErrorState message={error} onRetry={loadInventory} id="inventory-error" />
        ) : !tasks ? (
          <div className="card p-8 rounded-xl border border-line bg-surface-1 flex justify-center">
            <AgentScan count={null} id="inventory-loading" />
          </div>
        ) : (
          <>
            <section className="flex flex-col gap-3" id="governed-agents-section">
            {(a2aAgents.length > 0 || outsideAgents.length > 0) && (
                <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">
                  Our agents
                </h2>
              )}
              {cards.length === 0 ? (
                <EmptyState id="inventory-empty" title="No agents yet." body="An agent appears here after its trial run." />
              ) : (
                <ul id="inventory-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {cards.map(c => (
                    <InventoryCard key={c.agentId} c={c} now={now} />
                  ))}
                </ul>
              )}
            </section>

              {outsideAgents.length > 0 && (
              <section className="flex flex-col gap-3" id="outside-agents-section">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">
                    Outside agents (A2A)
                  </h2>
                  <span className="text-[13px] text-fg-3">
                    Registered external agents with pinned keys and attested ceilings.
                  </span>
                </div>
                <ul id="outside-agents-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {outsideAgents.map(a => (
                    <OutsideAgentCard key={a.agent_id} item={a} />
                  ))}
                </ul>
              </section>
            )}

            {mcpServers.length > 0 && (
              <section className="flex flex-col gap-3" id="mcp-servers-section">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">MCP servers</h2>
                  <span className="text-[13px] text-fg-3">
                    Tool servers an admin registered. The model sees only the approved, pinned tool definitions.
                  </span>
                </div>
                <ul id="mcp-servers-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {mcpServers.map(m => (
                    <McpServerCard key={m.agent_id} item={m} canApprove={role === 'admin'} onReapprove={reapprove} />
                  ))}
                </ul>
              </section>
            )}

            {mcpClients.length > 0 && (
              <section className="flex flex-col gap-3" id="mcp-clients-section">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">Outside MCP clients</h2>
                  <span className="text-[13px] text-fg-3">
                    MCP clients we didn't write, using approved tools through the gateway. We see and check what they reach
                    through us, not what they do on their own machine.
                  </span>
                </div>
                <ul id="mcp-clients-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {mcpClients.map(m => (
                    <McpClientCard
                      key={m.agent_id}
                      item={m}
                      canReset={role === 'admin'}
                      onResetLabels={resetClientLabels}
                    />
                  ))}
                </ul>
              </section>
            )}

            {exposedAgents.length > 0 && (
              <section className="flex flex-col gap-3" id="exposed-agents-section">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">
                    Exposed agents (A2A)
                  </h2>
                  <span className="text-[13px] text-fg-3">
                    Our agents accepting inbound A2A v1.0 tasks within an admin-set ceiling.
                  </span>
                </div>
                <ul id="exposed-agents-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {exposedAgents.map(ea => (
                    <li
                      key={ea.agent_id}
                      data-exposed-agent-card={ea.agent_id}
                      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex flex-col gap-1 min-w-0">
                          <span className="text-[16px] font-semibold text-fg [overflow-wrap:anywhere]">{ea.name || ea.agent_id}</span>
                          <span className="font-mono text-[12px] text-fg-3">{ea.agent_id}</span>
                        </div>
                        <StatusPill tone={ea.exposed ? 'ok' : 'bad'} label={ea.exposed ? 'exposed' : 'unexposed'} />
                      </div>
                      <div className="rounded-lg border border-line bg-surface-2 px-3 py-2.5 text-[12px] flex flex-col gap-1" data-exposed-ceiling>
                        <span className="text-fg-3 font-medium">Inbound ceiling</span>
                        <span><span className="text-fg-3">Read: </span><span className="font-mono text-fg">{ea.files_read.length ? ea.files_read.join(', ') : 'none'}</span></span>
                        <span><span className="text-fg-3">Write: </span><span className="font-mono text-fg">{ea.files_write.length ? ea.files_write.join(', ') : 'none'}</span></span>
                        <span><span className="text-fg-3">Tools: </span><span className="font-mono text-fg">{ea.tools.length ? ea.tools.join(', ') : 'none'}</span></span>
                        <span><span className="text-fg-3">Max reply label: </span><span className="font-mono text-fg">{ea.max_reply_label}</span></span>
                      </div>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {outsideCallers.length > 0 && (
              <section className="flex flex-col gap-3" id="outside-callers-section">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">
                    Outside callers (A2A)
                  </h2>
                  <span className="text-[13px] text-fg-3">
                    External callers issued bearer tokens for exposed agents.
                  </span>
                </div>
                <ul id="outside-callers-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {outsideCallers.map(oc => (
                    <li
                      key={oc.caller_id}
                      data-outside-caller-card={oc.caller_id}
                      className="card p-5 rounded-xl border border-line bg-surface-1 flex flex-col gap-3 min-w-0"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex flex-col gap-1 min-w-0">
                          <span className="text-[16px] font-semibold text-fg [overflow-wrap:anywhere]">{oc.display_name}</span>
                          <span className="font-mono text-[12px] text-fg-3">{oc.caller_id}</span>
                        </div>
                        <StatusPill tone={oc.revoked ? 'bad' : 'ok'} label={oc.revoked ? 'revoked' : 'active'} />
                      </div>
                      <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px] flex flex-col gap-1">
                        <span><span className="text-fg-3">Allowed agents: </span><span className="font-mono text-fg">{oc.allowed_agents.length ? oc.allowed_agents.join(', ') : 'none'}</span></span>
                        <span><span className="text-fg-3">Open task limit: </span><span className="font-mono text-fg">{oc.max_open_tasks}</span></span>
                      </div>
                      <OutsideCallerPushHosts caller={oc} canEdit={role === 'admin'} onSave={savePushHosts} />
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {a2aAgents.length > 0 && (
              <section className="flex flex-col gap-3" id="discovered-agents-section">
                <div className="flex items-center justify-between">
                  <h2 className="m-0 text-[18px] sm:text-[20px] font-semibold text-fg">
                    Other agents found on this machine
                  </h2>
                  <span className="text-[13px] text-fg-3">
                    From their A2A Agent Cards. Not governed until they run inside our boundary.
                  </span>
                </div>
                <ul id="discovered-agents-list" className="list-none m-0 p-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                  {a2aAgents.map(a => (
                    <DiscoveredAgentCard key={a.agent_id} item={a} />
                  ))}
                </ul>
              </section>
            )}
          </>
        )
      ) : (
        /* Discovered Tab */
        <div className="flex flex-col gap-4">
          {scanWarning && (
            <div
              className="p-3.5 rounded-lg border border-line bg-surface-2 text-[13px] text-fg-2 flex items-center justify-between"
              id="discovered-scan-warning"
            >
              <span>{scanWarning}</span>
              <button
                type="button"
                className="text-fg-3 hover:text-fg border-none bg-transparent cursor-pointer text-[15px]"
                onClick={() => setScanWarning(null)}
              >
                ✕
              </button>
            </div>
          )}

          {discoveredError && (
            <ErrorState message={discoveredError} onRetry={loadDiscovered} id="discovered-error" />
          )}

          {loadingDiscovered && discoveredAgents.length === 0 ? (
            <LoadingState label="Checking discovered agents…" id="discovered-loading" />
          ) : discoveredAgents.length === 0 ? (
            <EmptyState
              id="discovered-empty"
              title="No scan yet"
              body="No agents or frameworks detected yet. Run a host and repository discovery scan."
              action={
                <Button
                  variant="primary"
                  id="discovered-scan-btn-empty"
                  onClick={handleScanNow}
                  disabled={scanning}
                >
                  {scanning ? 'Scanning…' : 'Scan now'}
                </Button>
              }
            />
          ) : (
            <div className="overflow-x-auto rounded-xl border border-line bg-surface-1">
              <table className="w-full border-collapse text-left text-[13px]" id="discovered-agents-table">
                <thead>
                  <tr className="border-b border-line bg-surface-2 text-fg-3 font-medium">
                    <th className="py-3 px-4">Name</th>
                    <th className="py-3 px-3">Kind</th>
                    <th className="py-3 px-3">Host</th>
                    <th className="py-3 px-3">Seen by</th>
                    <th className="py-3 px-3">Frameworks</th>
                    <th className="py-3 px-3">LLM Endpoints</th>
                    <th className="py-3 px-3">Key Names</th>
                    <th className="py-3 px-3">Status</th>
                    <th className="py-3 px-3">Owner</th>
                    <th className="py-3 px-4">Last Seen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {discoveredAgents.map(agent => {
                    const statusTone =
                      agent.retired_at
                        ? 'neutral'
                        : agent.status === 'governed'
                        ? 'ok'
                        : agent.status === 'known'
                        ? 'wait'
                        : 'bad';
                    const statusLabel = agent.retired_at
                      ? 'Retired'
                      : agent.status === 'governed'
                      ? 'Governed'
                      : agent.status === 'known'
                      ? 'Known'
                      : 'Shadow';

                    return (
                      <tr
                        key={agent.discovery_id}
                        onClick={() => handleSelectAgent(agent)}
                        className="cursor-pointer hover:bg-surface-2 transition-colors"
                        data-discovery-row={agent.discovery_id}
                      >
                        <td className="py-3 px-4 font-semibold text-fg">
                          <div>{agent.name}</div>
                          <div className="text-[11px] font-mono text-fg-3 truncate max-w-[200px]" title={agent.discovery_id}>
                            {agent.discovery_id}
                          </div>
                        </td>
                        <td className="py-3 px-3">
                          <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-surface-3 text-fg-2 border border-line">
                            {agent.kind}
                          </span>
                        </td>
                        <td className="py-3 px-3 font-mono text-[12px] text-fg-2">{agent.host}</td>
                        <td className="py-3 px-3 font-mono text-[12px] text-fg-2" data-seen-by={getSeenBy(agent)}>
                          {getSeenBy(agent)}
                        </td>
                        <td className="py-3 px-3">
                          {agent.frameworks.length > 0 ? (
                            <div className="flex flex-wrap gap-1 max-w-[180px]">
                              {agent.frameworks.map(f => (
                                <span key={f} className="px-1.5 py-0.5 rounded text-[11px] bg-surface-2 text-fg-2 border border-line">
                                  {f}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-fg-3">—</span>
                          )}
                        </td>
                        <td className="py-3 px-3">
                          {agent.llm_endpoints.length > 0 ? (
                            <div className="flex flex-wrap gap-1 max-w-[160px]">
                              {agent.llm_endpoints.map(e => (
                                <span key={e} className="font-mono text-[11px] text-fg-2">
                                  {e}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-fg-3">—</span>
                          )}
                        </td>
                        <td className="py-3 px-3">
                          {agent.key_names.length > 0 ? (
                            <div className="flex flex-wrap gap-1 max-w-[160px]">
                              {agent.key_names.map(k => (
                                <span key={k} className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-surface-2 text-fg-3 border border-line">
                                  {k}
                                </span>
                              ))}
                            </div>
                          ) : (
                            <span className="text-fg-3">—</span>
                          )}
                        </td>
                        <td className="py-3 px-3">
                          <StatusPill tone={statusTone} label={statusLabel} />
                        </td>
                        <td className="py-3 px-3 text-fg-2">{agent.owner || '—'}</td>
                        <td className="py-3 px-4 text-fg-3 text-[12px]">
                          {agent.updated_at ? relativeTime(agent.updated_at, now) : '—'}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Detail Drawer */}
      {selectedAgent && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/40 backdrop-blur-xs"
          id="discovered-detail-drawer"
          onClick={() => setSelectedAgent(null)}
        >
          <div
            className="w-full max-w-[480px] h-full bg-surface-1 border-l border-line p-6 flex flex-col gap-5 overflow-y-auto shadow-2xl"
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-3 border-b border-line pb-4">
              <div className="flex flex-col gap-1 min-w-0">
                <span className="text-[18px] font-semibold text-fg">{selectedAgent.name}</span>
                <span className="text-[12px] font-mono text-fg-3 truncate" title={selectedAgent.discovery_id}>
                  {selectedAgent.discovery_id}
                </span>
                <div className="flex items-center gap-2 mt-1">
                  <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-surface-3 text-fg-2 border border-line">
                    {selectedAgent.kind}
                  </span>
                  <StatusPill
                    tone={
                      selectedAgent.retired_at
                        ? 'neutral'
                        : selectedAgent.status === 'governed'
                        ? 'ok'
                        : selectedAgent.status === 'known'
                        ? 'wait'
                        : 'bad'
                    }
                    label={
                      selectedAgent.retired_at
                        ? 'Retired'
                        : selectedAgent.status === 'governed'
                        ? 'Governed'
                        : selectedAgent.status === 'known'
                        ? 'Known'
                        : 'Shadow'
                    }
                  />
                </div>
              </div>
              <button
                type="button"
                className="text-fg-3 hover:text-fg border-none bg-transparent cursor-pointer text-[20px] p-1"
                onClick={() => setSelectedAgent(null)}
                aria-label="Close"
              >
                ✕
              </button>
            </div>

            {drawerMsg && (
              <div className="p-3 rounded-lg border border-line bg-surface-2 text-[13px] text-fg">
                {drawerMsg}
              </div>
            )}

            {/* Evidence List */}
            <div className="flex flex-col gap-2">
              <span className="text-[14px] font-medium text-fg">Evidence items</span>
              {selectedAgent.evidence.length === 0 ? (
                <span className="text-[13px] text-fg-3">No direct evidence items stored.</span>
              ) : (
                <ul className="list-none m-0 p-0 flex flex-col gap-2" id="drawer-evidence-list">
                  {selectedAgent.evidence.map((ev, i) => {
                    const isEbpf = ev.signal?.startsWith('ebpf_');
                    return (
                      <li key={i} className="p-3 rounded-lg border border-line bg-surface-2 flex flex-col gap-1 text-[12px]" data-evidence-signal={ev.signal}>
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-1.5">
                            <span className="font-semibold text-fg uppercase tracking-wide text-[10px]">
                              {ev.signal}
                            </span>
                            {isEbpf && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-surface-3 text-fg-2 border border-line">
                                eBPF
                              </span>
                            )}
                          </div>
                          {ev.last_seen && (
                            <span className="text-fg-3 text-[11px]">
                              {relativeTime(ev.last_seen, now)}
                            </span>
                          )}
                        </div>
                        <div className="text-fg-2 [overflow-wrap:anywhere]">{ev.detail}</div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            {/* Actions */}
            <div className="flex flex-col gap-4 border-t border-line pt-4" id="drawer-actions">
              <span className="text-[14px] font-medium text-fg">Governance actions</span>

              {/* Assign owner */}
              <div className="flex flex-col gap-1.5">
                <label className="text-[12px] text-fg-3" htmlFor="drawer-owner-input">Owner</label>
                <div className="flex gap-2">
                  <input
                    id="drawer-owner-input"
                    type="text"
                    value={ownerInput}
                    onChange={e => setOwnerInput(e.target.value)}
                    placeholder="Engineering / Security / DevOps"
                    className="flex-1 px-3 py-1.5 rounded-lg border border-line bg-surface-2 text-[13px] text-fg focus:outline-hidden"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handlePatch({ owner: ownerInput })}
                  >
                    Save
                  </Button>
                </div>
              </div>

              {/* Purpose */}
              <div className="flex flex-col gap-1.5">
                <label className="text-[12px] text-fg-3" htmlFor="drawer-purpose-input">Purpose</label>
                <div className="flex gap-2">
                  <input
                    id="drawer-purpose-input"
                    type="text"
                    value={purposeInput}
                    onChange={e => setPurposeInput(e.target.value)}
                    placeholder="e.g. CI workflow assistant"
                    className="flex-1 px-3 py-1.5 rounded-lg border border-line bg-surface-2 text-[13px] text-fg focus:outline-hidden"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handlePatch({ purpose: purposeInput })}
                  >
                    Save
                  </Button>
                </div>
              </div>

              {/* Mark known */}
              {selectedAgent.status === 'shadow' && (
                <div className="flex items-center justify-between pt-2">
                  <span className="text-[13px] text-fg-2">Acknowledge this agent</span>
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handlePatch({ status: 'known' })}
                  >
                    Mark known
                  </Button>
                </div>
              )}

              {/* Link to agent */}
              <div className="flex flex-col gap-1.5 pt-2">
                <label className="text-[12px] text-fg-3" htmlFor="drawer-link-input">Link to registered agent ID</label>
                <div className="flex gap-2">
                  <input
                    id="drawer-link-input"
                    type="text"
                    value={linkInput}
                    onChange={e => setLinkInput(e.target.value)}
                    placeholder="e.g. brief_bot"
                    className="flex-1 px-3 py-1.5 rounded-lg border border-line bg-surface-2 text-[13px] text-fg focus:outline-hidden"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => handlePatch({ linked_agent_id: linkInput })}
                  >
                    Link
                  </Button>
                </div>
              </div>

              {/* Retire */}
              {!selectedAgent.retired_at && (
                <div className="flex items-center justify-between border-t border-line pt-3 mt-1">
                  <div className="flex flex-col">
                    <span className="text-[13px] font-medium text-bad">Retire agent</span>
                    <span className="text-[11px] text-fg-3">Deactivates tokens and cancels active grants</span>
                  </div>
                  <Button
                    variant="danger"
                    size="sm"
                    id="drawer-retire-btn"
                    onClick={handleRetire}
                  >
                    Retire
                  </Button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

const Fact: React.FC<{ k: string; v: string; color?: string; title?: string }> = ({ k, v, color, title }) => (
  <div className="flex flex-col min-w-0">
    <dt className="text-[12px] text-fg-3">
      {k}
    </dt>
    <dd className="m-0 [overflow-wrap:anywhere]" style={{ color: color ?? 'var(--text)' }} title={title}>
      {v}
    </dd>
  </div>
);
