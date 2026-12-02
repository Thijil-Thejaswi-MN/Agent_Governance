import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import {
  IncidentCase,
  IncidentCaseDetail,
  IncidentMetrics,
  IncidentResponseLevel,
  IncidentSeverity,
  IncidentStatus,
  SiemSinkStatus,
} from '../types';
import { Button } from './ui/Button';
import { StatusPill } from './ui/StatusPill';
import { Tone } from '../logic/tones';

const LEVEL_ORDER: Record<IncidentResponseLevel, number> = {
  observe: 0,
  restrict: 1,
  freeze: 2,
  terminate: 3,
};

function severityTone(sev: IncidentSeverity): Tone {
  if (sev === 'critical' || sev === 'high') return 'bad';
  if (sev === 'medium') return 'wait';
  return 'neutral';
}

function statusTone(st: IncidentStatus): Tone {
  if (st === 'open') return 'bad';
  if (st === 'contained') return 'wait';
  if (st === 'acknowledged') return 'info';
  if (st === 'resolved') return 'ok';
  return 'neutral';
}

function levelTone(lvl: IncidentResponseLevel): Tone {
  if (lvl === 'terminate' || lvl === 'freeze') return 'bad';
  if (lvl === 'restrict') return 'wait';
  return 'neutral';
}

export interface IncidentCasesViewProps {
  selectedIncidentId?: string;
}

export const IncidentCasesView: React.FC<IncidentCasesViewProps> = ({ selectedIncidentId }) => {
  const navigate = useNavigate();
  const [cases, setCases] = useState<IncidentCase[]>([]);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [severityFilter, setSeverityFilter] = useState<string>('');
  const [subjectFilter, setSubjectFilter] = useState<string>('');
  const [assigneeFilter, setAssigneeFilter] = useState<string>('');

  const [detail, setDetail] = useState<IncidentCaseDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [assigneeInput, setAssigneeInput] = useState('');
  const [noteInput, setNoteInput] = useState('');
  const [statusInput, setStatusInput] = useState<IncidentStatus>('open');
  const [pendingLevel, setPendingLevel] = useState<IncidentResponseLevel | null>(null);
  const [levelReason, setLevelReason] = useState('');
  const [metrics, setMetrics] = useState<IncidentMetrics | null>(null);
  const [siemSinks, setSiemSinks] = useState<{ syslog: SiemSinkStatus; webhook: SiemSinkStatus } | null>(null);
  const [canManageSiem, setCanManageSiem] = useState(false);
  const [siemErr, setSiemErr] = useState<string | null>(null);
  const [siemBusy, setSiemBusy] = useState(false);
  const [syslogHost, setSyslogHost] = useState('');
  const [syslogPort, setSyslogPort] = useState('514');
  const [syslogProto, setSyslogProto] = useState<'udp' | 'tcp'>('udp');
  const [webhookUrl, setWebhookUrl] = useState('');
  const [webhookSecretPath, setWebhookSecretPath] = useState('');

  const loadCases = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.getIncidents({
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
        subject_kind: subjectFilter || undefined,
        assignee: assigneeFilter.trim() || undefined,
      });
      setCases(res.cases || []);
      setMetrics(res.metrics || null);
      setErr(null);
    } catch (e: any) {
      setErr(e?.message || 'Could not load incident cases.');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, severityFilter, subjectFilter, assigneeFilter]);

  const loadSiem = useCallback(async () => {
    try {
      const res = await api.getSiemSinks();
      setSiemSinks(res.sinks);
      setCanManageSiem(Boolean(res.can_manage));
      if (res.sinks.syslog?.config) {
        if (res.sinks.syslog.config.host) setSyslogHost(String(res.sinks.syslog.config.host));
        if (res.sinks.syslog.config.port) setSyslogPort(String(res.sinks.syslog.config.port));
        if (res.sinks.syslog.config.protocol) setSyslogProto(res.sinks.syslog.config.protocol);
      }
      if (res.sinks.webhook?.config) {
        if (res.sinks.webhook.config.url) setWebhookUrl(String(res.sinks.webhook.config.url));
        if (res.sinks.webhook.config.secret_path) setWebhookSecretPath(String(res.sinks.webhook.config.secret_path));
      }
      setSiemErr(null);
    } catch {
      // Non-privileged roles cannot view SIEM sink status; keep hidden
    }
  }, []);

  useEffect(() => {
    loadCases();
    loadSiem();
  }, [loadCases, loadSiem]);

  const handleSaveSink = async (sink: 'syslog' | 'webhook', enabled: boolean) => {
    setSiemBusy(true);
    setSiemErr(null);
    try {
      const config =
        sink === 'syslog'
          ? { protocol: syslogProto, host: syslogHost.trim(), port: Number(syslogPort || 514) }
          : {
              url: webhookUrl.trim(),
              ...(webhookSecretPath.trim() ? { secret_path: webhookSecretPath.trim() } : {}),
            };
      const res = await api.updateSiemSink(sink, enabled, enabled || Object.values(config).some(Boolean) ? config : {});
      setSiemSinks(res.sinks);
    } catch (e: any) {
      setSiemErr(e?.message || 'Could not update SIEM sink.');
    } finally {
      setSiemBusy(false);
    }
  };

  const loadDetail = useCallback(async (id: string) => {
    setDetailLoading(true);
    setActionErr(null);
    try {
      const res = await api.getIncidentCase(id);
      setDetail(res);
      setAssigneeInput(res.incident.assignee || '');
      setStatusInput(res.incident.status);
      setPendingLevel(null);
      setLevelReason('');
    } catch (e: any) {
      setActionErr(e?.message || 'Could not load incident details.');
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (selectedIncidentId) {
      loadDetail(selectedIncidentId);
    } else {
      setDetail(null);
    }
  }, [selectedIncidentId, loadDetail]);

  const selectCase = (id: string) => {
    navigate(`/incidents/${encodeURIComponent(id)}`);
  };

  const handleAcknowledge = async () => {
    if (!detail) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.acknowledgeIncident(detail.incident.incident_id);
      await Promise.all([loadDetail(detail.incident.incident_id), loadCases()]);
    } catch (e: any) {
      setActionErr(e?.message || 'Acknowledge request declined.');
    } finally {
      setBusy(false);
    }
  };

  const handleAssign = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !assigneeInput.trim()) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.assignIncident(detail.incident.incident_id, assigneeInput.trim());
      await Promise.all([loadDetail(detail.incident.incident_id), loadCases()]);
    } catch (ex: any) {
      setActionErr(ex?.message || 'Assignment declined.');
    } finally {
      setBusy(false);
    }
  };

  const handleNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !noteInput.trim()) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.addIncidentNote(detail.incident.incident_id, noteInput.trim());
      setNoteInput('');
      await Promise.all([loadDetail(detail.incident.incident_id), loadCases()]);
    } catch (ex: any) {
      setActionErr(ex?.message || 'Could not add note.');
    } finally {
      setBusy(false);
    }
  };

  const handleStatusChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.setIncidentStatus(detail.incident.incident_id, statusInput);
      await Promise.all([loadDetail(detail.incident.incident_id), loadCases()]);
    } catch (ex: any) {
      setActionErr(ex?.message || 'Status update declined.');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmLevel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail || !pendingLevel) return;
    if (!levelReason.trim()) {
      setActionErr('Enter a reason before changing the response level.');
      return;
    }
    setBusy(true);
    setActionErr(null);
    try {
      await api.setIncidentResponse(detail.incident.incident_id, pendingLevel, levelReason.trim());
      setPendingLevel(null);
      setLevelReason('');
      await Promise.all([loadDetail(detail.incident.incident_id), loadCases()]);
    } catch (ex: any) {
      setActionErr(ex?.message || 'Response level change declined.');
    } finally {
      setBusy(false);
    }
  };

  const activeInc = detail?.incident;

  const availableLevels = useMemo(() => {
    if (!detail || !activeInc) return [] as Array<{ level: IncidentResponseLevel; label: string }>;
    const cur = activeInc.response_level;
    const curRank = LEVEL_ORDER[cur];
    const items: Array<{ level: IncidentResponseLevel; label: string }> = [];
    for (const lvl of ['observe', 'restrict', 'freeze', 'terminate'] as IncidentResponseLevel[]) {
      if (lvl === cur) continue;
      const isLowering = LEVEL_ORDER[lvl] < curRank;
      if (isLowering && !detail.can_lower_response) continue;
      if (cur === 'freeze' && lvl === 'observe') continue;
      if (cur === 'freeze' && isLowering && activeInc.fail_closed) continue;
      const label = cur === 'freeze' && lvl === 'restrict' ? 'Resume to restrict' : `Set ${lvl}`;
      items.push({ level: lvl, label });
    }
    return items;
  }, [detail, activeInc]);

  return (
    <div className="flex flex-col gap-4">
      {metrics && (
        <div
          id="incident-metrics-strip"
          className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4"
        >
          {[
            { id: 'ack', label: 'Time to acknowledge', m: metrics.time_to_acknowledge_s },
            { id: 'contain', label: 'Time to contain', m: metrics.time_to_contain_s },
            { id: 'resolve', label: 'Time to resolve', m: metrics.time_to_resolve_s },
            { id: 'freeze', label: 'Trigger-to-frozen', m: metrics.trigger_to_frozen_ms },
          ].map(({ id, label, m }) => (
            <div
              key={id}
              data-testid={`incident-metric-${id}`}
              className="rounded-xl border border-line bg-surface-1 px-3 py-2.5"
            >
              <div className="text-[11px] font-medium text-fg-3">{label}</div>
              <div className="mt-0.5 text-[14px] font-semibold text-fg">
                {m.enough_data ? m.display : 'not enough data'}
              </div>
              <div className="text-[11px] text-fg-3">n = {m.count}</div>
            </div>
          ))}
        </div>
      )}

      {siemSinks && (
        <div
          id="incident-siem-panel"
          className="rounded-xl border border-line bg-surface-1 p-3"
        >
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="text-[13px] font-semibold text-fg">SIEM Export Sinks</div>
            {siemErr && <div className="text-[12px] text-bad">{siemErr}</div>}
          </div>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div data-testid="siem-sink-syslog" className="rounded-lg border border-line bg-surface-2 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold text-fg">Syslog (RFC 5424)</span>
                <StatusPill tone={siemSinks.syslog.enabled ? 'ok' : 'neutral'}>
                  {siemSinks.syslog.enabled ? 'Enabled' : 'Disabled'}
                </StatusPill>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-fg-2">
                <span>Backlog: {siemSinks.syslog.backlog}</span>
                <span>Dropped: {siemSinks.syslog.dropped_count}</span>
                <span>
                  Last delivery:{' '}
                  {siemSinks.syslog.last_success_at
                    ? new Date(siemSinks.syslog.last_success_at).toLocaleString()
                    : 'none'}
                </span>
              </div>
              {siemSinks.syslog.last_error && (
                <div className="mt-1 text-[11px] text-bad">Last error: {siemSinks.syslog.last_error}</div>
              )}
              {canManageSiem && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Syslog protocol"
                    value={syslogProto}
                    onChange={e => setSyslogProto(e.target.value === 'tcp' ? 'tcp' : 'udp')}
                    className="h-7 rounded border border-line bg-surface-1 px-1.5 text-[11px] text-fg"
                  >
                    <option value="udp">UDP</option>
                    <option value="tcp">TCP</option>
                  </select>
                  <input
                    aria-label="Syslog host"
                    placeholder="host"
                    value={syslogHost}
                    onChange={e => setSyslogHost(e.target.value)}
                    className="h-7 min-w-0 flex-1 rounded border border-line bg-surface-1 px-2 text-[11px] text-fg"
                  />
                  <input
                    aria-label="Syslog port"
                    placeholder="514"
                    value={syslogPort}
                    onChange={e => setSyslogPort(e.target.value)}
                    className="h-7 w-16 rounded border border-line bg-surface-1 px-2 text-[11px] text-fg"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={siemBusy}
                    onClick={() => handleSaveSink('syslog', !siemSinks.syslog.enabled)}
                  >
                    {siemSinks.syslog.enabled ? 'Disable' : 'Enable'}
                  </Button>
                </div>
              )}
            </div>

            <div data-testid="siem-sink-webhook" className="rounded-lg border border-line bg-surface-2 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold text-fg">Webhook (JSON)</span>
                <StatusPill tone={siemSinks.webhook.enabled ? 'ok' : 'neutral'}>
                  {siemSinks.webhook.enabled ? 'Enabled' : 'Disabled'}
                </StatusPill>
              </div>
              <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-fg-2">
                <span>Backlog: {siemSinks.webhook.backlog}</span>
                <span>Dropped: {siemSinks.webhook.dropped_count}</span>
                <span>
                  Last delivery:{' '}
                  {siemSinks.webhook.last_success_at
                    ? new Date(siemSinks.webhook.last_success_at).toLocaleString()
                    : 'none'}
                </span>
              </div>
              {siemSinks.webhook.last_error && (
                <div className="mt-1 text-[11px] text-bad">Last error: {siemSinks.webhook.last_error}</div>
              )}
              {canManageSiem && (
                <div className="mt-2 flex flex-wrap items-center gap-2">
                  <input
                    aria-label="Webhook URL"
                    placeholder="https://siem.example/hook"
                    value={webhookUrl}
                    onChange={e => setWebhookUrl(e.target.value)}
                    className="h-7 min-w-0 flex-1 rounded border border-line bg-surface-1 px-2 text-[11px] text-fg"
                  />
                  <input
                    aria-label="Webhook secret path"
                    placeholder="0600 secret path (optional)"
                    value={webhookSecretPath}
                    onChange={e => setWebhookSecretPath(e.target.value)}
                    className="h-7 min-w-0 flex-1 rounded border border-line bg-surface-1 px-2 text-[11px] text-fg"
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={siemBusy}
                    onClick={() => handleSaveSink('webhook', !siemSinks.webhook.enabled)}
                  >
                    {siemSinks.webhook.enabled ? 'Disable' : 'Enable'}
                  </Button>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      <div
        id="incident-filters"
        className="flex flex-wrap items-center gap-3 rounded-xl border border-line bg-surface-1 p-3"
      >
        <label className="flex items-center gap-1.5 text-[12px] text-fg-2">
          <span>Status</span>
          <select
            id="incident-filter-status"
            value={statusFilter}
            onChange={e => setStatusFilter(e.target.value)}
            className="h-8 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
          >
            <option value="">All</option>
            <option value="open">open</option>
            <option value="acknowledged">acknowledged</option>
            <option value="contained">contained</option>
            <option value="resolved">resolved</option>
            <option value="false_positive">false_positive</option>
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-[12px] text-fg-2">
          <span>Severity</span>
          <select
            id="incident-filter-severity"
            value={severityFilter}
            onChange={e => setSeverityFilter(e.target.value)}
            className="h-8 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
          >
            <option value="">All</option>
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
            <option value="critical">critical</option>
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-[12px] text-fg-2">
          <span>Subject</span>
          <select
            id="incident-filter-subject"
            value={subjectFilter}
            onChange={e => setSubjectFilter(e.target.value)}
            className="h-8 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
          >
            <option value="">All</option>
            <option value="task_tree">task_tree</option>
            <option value="mcp_client">mcp_client</option>
            <option value="outside_caller">outside_caller</option>
            <option value="outside_agent">outside_agent</option>
          </select>
        </label>
        <label className="flex items-center gap-1.5 text-[12px] text-fg-2">
          <span>Assignee</span>
          <input
            id="incident-filter-assignee"
            type="text"
            value={assigneeFilter}
            onChange={e => setAssigneeFilter(e.target.value)}
            placeholder="Filter assignee"
            className="h-8 w-36 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
          />
        </label>
      </div>

      {err && (
        <div role="alert" className="rounded-xl border border-bad/30 bg-bad-tint px-4 py-3 text-[13px] text-bad">
          {err}
        </div>
      )}

      <div className="flex flex-col lg:flex-row gap-4 items-start">
        <div className={`w-full ${selectedIncidentId ? 'hidden lg:block lg:w-5/12' : 'w-full'}`}>
          {loading ? (
            <div className="rounded-2xl border border-line bg-surface-1 p-6 text-[13px] text-fg-3">
              Loading incidents...
            </div>
          ) : cases.length === 0 ? (
            <div
              id="incident-cases-empty"
              className="rounded-2xl border border-line bg-surface-1 p-6 text-[14px] text-fg-2"
            >
              No incidents match the selected filters.
            </div>
          ) : (
            <ul
              id="incident-cases-list"
              className="list-none m-0 p-0 rounded-2xl border border-line bg-surface-1 divide-y divide-line overflow-hidden"
            >
              {cases.map(c => {
                const isSelected = c.incident_id === selectedIncidentId;
                return (
                  <li key={c.incident_id} data-testid="incident-case-row">
                    <button
                      type="button"
                      onClick={() => selectCase(c.incident_id)}
                      className={`w-full text-left px-4 py-3.5 transition-colors flex flex-col gap-1.5 cursor-pointer border-0 ${
                        isSelected ? 'bg-surface-3' : 'bg-surface-1 hover:bg-surface-2'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[14px] text-fg truncate">{c.title}</span>
                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusPill tone={severityTone(c.severity)} label={c.severity} />
                          <StatusPill tone={levelTone(c.response_level)} label={c.response_level} />
                          <StatusPill tone={statusTone(c.status)} label={c.status} />
                          {c.fail_closed && <StatusPill tone="bad" label="fail-closed" />}
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-3 text-[12px] text-fg-3">
                        <span className="mono text-fg-2">{c.subject_key}</span>
                        <span>ID: {c.incident_id}</span>
                        {c.assignee && <span>Assignee: {c.assignee}</span>}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {selectedIncidentId && (
          <div
            id="incident-case-detail"
            className="w-full lg:w-7/12 rounded-2xl border border-line bg-surface-1 p-5 flex flex-col gap-5"
          >
            <div className="flex items-center justify-between gap-2 lg:hidden">
              <Button size="sm" variant="secondary" onClick={() => navigate('/incidents')}>
                Back to list
              </Button>
            </div>

            {detailLoading && !detail ? (
              <div className="text-[13px] text-fg-3">Loading incident case...</div>
            ) : !detail || !activeInc ? (
              <div className="text-[13px] text-bad">{actionErr || 'Incident not found.'}</div>
            ) : (
              <>
                <div className="flex flex-col gap-2 border-b border-line pb-4">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <h2 className="m-0 text-[18px] font-bold text-fg">{activeInc.title}</h2>
                      <div className="mt-1 text-[12px] text-fg-3 mono">
                        {activeInc.incident_id} · {activeInc.subject_key} · policy v{activeInc.policy_version}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusPill tone={severityTone(activeInc.severity)} label={activeInc.severity} />
                      <StatusPill tone={levelTone(activeInc.response_level)} label={activeInc.response_level} />
                      <StatusPill tone={statusTone(activeInc.status)} label={activeInc.status} />
                      {activeInc.fail_closed && <StatusPill tone="bad" label="fail-closed" />}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-4 text-[12px] text-fg-2">
                    <span>Opened: {activeInc.opened_at}</span>
                    {activeInc.acknowledged_at && <span>Acknowledged: {activeInc.acknowledged_at}</span>}
                    {activeInc.contained_at && <span>Contained: {activeInc.contained_at}</span>}
                    {activeInc.resolved_at && <span>Resolved: {activeInc.resolved_at}</span>}
                    {activeInc.origin_task_id && <span className="mono">Origin task: {activeInc.origin_task_id}</span>}
                    {activeInc.trigger_to_frozen_ms != null && (
                      <span>Trigger to freeze: {activeInc.trigger_to_frozen_ms} ms</span>
                    )}
                  </div>
                </div>

                {actionErr && (
                  <div role="alert" className="rounded-xl border border-bad/30 bg-bad-tint px-3 py-2 text-[12px] text-bad">
                    {actionErr}
                  </div>
                )}

                {detail.can_operate && (
                  <section id="incident-response-ladder" className="flex flex-col gap-3 border-b border-line pb-4">
                    <h3 className="m-0 text-[14px] font-semibold text-fg">Response ladder</h3>
                    {activeInc.response_level === 'freeze' && activeInc.fail_closed && (
                      <div
                        id="incident-fail-closed-notice"
                        className="rounded-xl border border-bad/30 bg-bad-tint px-3 py-2 text-[12px] text-bad"
                      >
                        Fail-closed freeze ({activeInc.freeze_reason || 'isolation failure'}): resume is blocked. Terminate or inspect before closing.
                      </div>
                    )}
                    <div className="flex flex-wrap gap-2">
                      {availableLevels.map(opt => (
                        <Button
                          key={opt.level}
                          id={`incident-level-${opt.level}`}
                          size="sm"
                          variant={opt.level === 'terminate' ? 'danger' : 'secondary'}
                          disabled={busy}
                          onClick={() => {
                            setPendingLevel(opt.level);
                            setActionErr(null);
                          }}
                        >
                          {opt.label}
                        </Button>
                      ))}
                    </div>
                    {pendingLevel && (
                      <form
                        onSubmit={handleConfirmLevel}
                        className="rounded-xl border border-line-strong bg-surface-2 p-3 flex flex-col gap-2"
                      >
                        <div className="text-[12px] font-medium text-fg">
                          Confirm setting response level to "{pendingLevel}"
                        </div>
                        <input
                          id="incident-response-reason"
                          type="text"
                          required
                          value={levelReason}
                          onChange={e => setLevelReason(e.target.value)}
                          placeholder="Reason for changing response level"
                          className="h-9 rounded-lg border border-line bg-surface-1 px-2.5 text-[13px] text-fg"
                        />
                        <div className="flex items-center gap-2">
                          <Button id="incident-response-confirm" type="submit" size="sm" variant="primary" disabled={busy}>
                            Confirm
                          </Button>
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={busy}
                            onClick={() => {
                              setPendingLevel(null);
                              setLevelReason('');
                            }}
                          >
                            Cancel
                          </Button>
                        </div>
                      </form>
                    )}

                    <div className="flex flex-wrap items-center gap-3 pt-1">
                      {activeInc.status === 'open' && (
                        <Button id="incident-ack-btn" size="sm" variant="secondary" disabled={busy} onClick={handleAcknowledge}>
                          Acknowledge
                        </Button>
                      )}
                      <form onSubmit={handleAssign} className="flex items-center gap-1.5">
                        <input
                          id="incident-assign-input"
                          type="text"
                          value={assigneeInput}
                          onChange={e => setAssigneeInput(e.target.value)}
                          placeholder="Assignee"
                          className="h-8 w-32 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
                        />
                        <Button id="incident-assign-btn" type="submit" size="sm" variant="secondary" disabled={busy}>
                          Assign
                        </Button>
                      </form>
                      <form onSubmit={handleStatusChange} className="flex items-center gap-1.5">
                        <select
                          id="incident-status-select"
                          value={statusInput}
                          onChange={e => setStatusInput(e.target.value as IncidentStatus)}
                          className="h-8 rounded-lg border border-line bg-surface-2 px-2 text-[12px] text-fg"
                        >
                          <option value="open">open</option>
                          <option value="acknowledged">acknowledged</option>
                          <option value="contained">contained</option>
                          <option value="resolved">resolved</option>
                          <option value="false_positive">false_positive</option>
                        </select>
                        <Button id="incident-status-btn" type="submit" size="sm" variant="secondary" disabled={busy}>
                          Update status
                        </Button>
                      </form>
                    </div>

                    <form onSubmit={handleNote} className="flex flex-col sm:flex-row gap-2">
                      <input
                        id="incident-note-input"
                        type="text"
                        value={noteInput}
                        onChange={e => setNoteInput(e.target.value)}
                        placeholder="Add case note"
                        className="h-9 flex-1 rounded-lg border border-line bg-surface-2 px-2.5 text-[13px] text-fg"
                      />
                      <Button id="incident-note-btn" type="submit" size="sm" variant="secondary" disabled={busy}>
                        Add note
                      </Button>
                    </form>
                  </section>
                )}

                <section id="incident-subject-section" className="flex flex-col gap-2 border-b border-line pb-4">
                  <h3 className="m-0 text-[14px] font-semibold text-fg">Subject</h3>
                  {detail.subject.tasks && detail.subject.tasks.length > 0 ? (
                    <div className="flex flex-col gap-1.5">
                      {detail.subject.tasks.map(t => (
                        <div
                          key={t.task_id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px]"
                        >
                          <div className="flex items-center gap-2">
                            <Link to={`/history/${encodeURIComponent(t.task_id)}`} className="mono font-medium text-fg">
                              {t.task_id}
                            </Link>
                            <span className="text-fg-2">{t.agent_id}</span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <StatusPill tone={t.frozen ? 'bad' : 'neutral'} label={t.status} />
                            {t.frozen && <StatusPill tone="bad" label="frozen" />}
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : detail.subject.client ? (
                    <div className="text-[12px] text-fg-2">
                      MCP client {detail.subject.client.display_name} ({detail.subject.id}) — revoked:{' '}
                      {String(Boolean(detail.subject.client.revoked))}
                    </div>
                  ) : detail.subject.caller ? (
                    <div className="text-[12px] text-fg-2">
                      Outside caller {detail.subject.caller.display_name} ({detail.subject.id}) — revoked:{' '}
                      {String(Boolean(detail.subject.caller.revoked))}
                    </div>
                  ) : detail.subject.agent ? (
                    <div className="text-[12px] text-fg-2">
                      Outside agent {detail.subject.agent.agent_id} — status: {detail.subject.agent.status}
                    </div>
                  ) : (
                    <div className="text-[12px] text-fg-3">{detail.subject.key}</div>
                  )}
                </section>

                <section id="incident-evidence-section" className="flex flex-col gap-2 border-b border-line pb-4">
                  <h3 className="m-0 text-[14px] font-semibold text-fg">Evidence</h3>
                  {detail.evidence.length === 0 ? (
                    <div className="text-[12px] text-fg-3">No freeze snapshot captured for this incident.</div>
                  ) : (
                    <div className="flex flex-col gap-2">
                      {detail.evidence.map(ev => (
                        <div key={ev.task_id} className="rounded-lg border border-line bg-surface-2 p-3 text-[12px]">
                          <div className="flex flex-wrap justify-between gap-2 font-medium text-fg">
                            <span className="mono">
                              {ev.task_id} ({ev.agent_id})
                            </span>
                            <span className="text-fg-3">
                              cgroup: {ev.cgroup || 'none'} · pids: {ev.pids_current ?? ev.processes.length}
                              {ev.memory_current != null ? ` · mem: ${ev.memory_current}` : ''}
                            </span>
                          </div>
                          {ev.processes.length > 0 && (
                            <ul className="m-0 mt-1.5 pl-4 text-[11px] text-fg-2 mono">
                              {ev.processes.map(p => (
                                <li key={p.pid}>
                                  pid {p.pid}: {p.cmdline || p.exe || 'unknown'}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </section>

                <section id="incident-timeline" className="flex flex-col gap-2">
                  <h3 className="m-0 text-[14px] font-semibold text-fg">Timeline</h3>
                  <ul className="list-none m-0 p-0 flex flex-col gap-2">
                    {detail.timeline.map(entry => (
                      <li
                        key={entry.entry_id}
                        className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-[12px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-fg-3">
                          <span>
                            {entry.kind} · {entry.actor}
                          </span>
                          <span className="mono">{entry.timestamp}</span>
                        </div>
                        <div className="mt-1 text-fg">{entry.summary}</div>
                      </li>
                    ))}
                  </ul>
                </section>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
