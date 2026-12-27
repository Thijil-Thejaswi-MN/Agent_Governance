import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { GovernanceNode } from '../types';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { StatusPill } from '../components/ui/StatusPill';

export const NodesPage: React.FC = () => {
  const { role } = useAuth();
  const isAdmin = role === 'admin';
  const [nodes, setNodes] = useState<GovernanceNode[]>([]);
  const [tlsFingerprint, setTlsFingerprint] = useState<string>('');
  const [orgKeyId, setOrgKeyId] = useState<string>('');
  const [orgKeySha256, setOrgKeySha256] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showAdd, setShowAdd] = useState(false);
  const [newName, setNewName] = useState('');
  const [creating, setCreating] = useState(false);
  const [enrollResult, setEnrollResult] = useState<{
    code: string;
    expires_at: string;
    tls_fingerprint: string;
    org_key_id?: string;
    org_key_sha256?: string;
    enroll_command: string;
    node_name: string;
  } | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setError(null);
      const res = await api.getNodes();
      setNodes(res.nodes || []);
      setTlsFingerprint(res.tls_fingerprint || '');
      setOrgKeyId(res.org_key_id || '');
      setOrgKeySha256(res.org_key_sha256 || '');
    } catch (e: any) {
      setError(e?.message || 'Could not load nodes.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true);
    setError(null);
    try {
      const res = await api.createNode(newName.trim());
      setEnrollResult({
        code: res.code,
        expires_at: res.expires_at,
        tls_fingerprint: res.tls_fingerprint,
        org_key_id: res.org_key_id,
        org_key_sha256: res.org_key_sha256,
        enroll_command: res.enroll_command,
        node_name: res.node?.name || newName.trim(),
      });
      setNewName('');
      setShowAdd(false);
      await load();
    } catch (err: any) {
      setError(err?.message || 'Could not add node.');
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (nodeId: string) => {
    try {
      setError(null);
      await api.revokeNode(nodeId);
      setConfirmRevokeId(null);
      await load();
    } catch (err: any) {
      setError(err?.message || 'Could not revoke node.');
    }
  };

  const statusTone = (status: string): 'ok' | 'wait' | 'bad' | 'neutral' => {
    if (status === 'online') return 'ok';
    if (status === 'pending') return 'wait';
    if (status === 'unreachable' || status === 'revoked') return 'bad';
    return 'neutral';
  };

  return (
    <div className="max-w-[1080px] pb-12 flex flex-col gap-5 font-sans">
      <PageHeader
        title="Nodes"
        subtitle="Remote Linux machines enrolled with this console."
        actions={
          isAdmin ? (
            <Button
              id="add-node-btn"
              variant="primary"
              size="md"
              onClick={() => {
                setShowAdd(s => !s);
                setEnrollResult(null);
              }}
            >
              Add node
            </Button>
          ) : undefined
        }
      />

      {tlsFingerprint && (
        <div className="rounded-xl border border-line bg-surface-1 px-4 py-3 text-[13px] flex flex-col gap-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-fg-2">Console TLS fingerprint</span>
            <code id="console-tls-fingerprint" className="font-mono text-[12px] text-fg break-all">
              {tlsFingerprint}
            </code>
          </div>
          {orgKeySha256 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-fg-2">Org signing key ({orgKeyId || 'default'}) SHA-256</span>
              <code id="console-org-key-sha256" className="font-mono text-[12px] text-fg break-all">
                {orgKeySha256}
              </code>
            </div>
          )}
        </div>
      )}

      {error && (
        <p id="nodes-error" role="alert" className="text-bad text-[14px] m-0">
          {error}
        </p>
      )}

      {isAdmin && showAdd && (
        <form
          id="add-node-form"
          onSubmit={handleCreate}
          className="rounded-xl border border-line bg-surface-1 p-4 flex flex-col gap-3"
        >
          <label htmlFor="node-name-input" className="text-[14px] font-medium text-fg">
            Node display name
          </label>
          <div className="flex flex-wrap gap-2">
            <input
              id="node-name-input"
              type="text"
              value={newName}
              onChange={e => setNewName(e.target.value)}
              placeholder="e.g. worker-gpu-1"
              className="flex-1 min-w-[200px] px-3 py-2 rounded-lg border border-line bg-surface-2 text-fg text-[14px]"
            />
            <Button id="create-node-submit" type="submit" variant="primary" disabled={creating || !newName.trim()}>
              {creating ? 'Creating…' : 'Create code'}
            </Button>
          </div>
        </form>
      )}

      {enrollResult && (
        <div
          id="enroll-instructions"
          className="rounded-xl border border-ok/40 bg-surface-1 p-4 flex flex-col gap-2 text-[13px]"
        >
          <div className="font-semibold text-fg text-[15px]">
            Enrolment code for {enrollResult.node_name} (shown once)
          </div>
          <div className="text-fg-2">
            One-time code: <code id="enroll-code" className="font-mono text-fg">{enrollResult.code}</code>
          </div>
          <div className="text-fg-2">
            TLS fingerprint: <code className="font-mono text-fg break-all">{enrollResult.tls_fingerprint}</code>
          </div>
          {enrollResult.org_key_sha256 && (
            <div className="text-fg-2">
              Org key ({enrollResult.org_key_id || 'default'}) SHA-256:{' '}
              <code id="enroll-org-key" className="font-mono text-fg break-all">{enrollResult.org_key_sha256}</code>
            </div>
          )}
          <div className="text-fg-2">Run on the node machine:</div>
          <pre
            id="enroll-command"
            className="m-0 p-3 rounded-lg bg-surface-2 border border-line font-mono text-[12px] text-fg overflow-x-auto"
          >
            {enrollResult.enroll_command}
          </pre>
        </div>
      )}

      {loading && <p className="text-fg-2">Loading…</p>}

      {!loading && nodes.length === 0 && (
        <p id="nodes-empty" className="text-fg-2 text-[15px]">
          No nodes enrolled yet.
        </p>
      )}

      <div className="grid grid-cols-1 gap-3" id="nodes-list">
        {nodes.map(n => {
          const facts = n.facts || {};
          const isoOk = facts.isolation_ok;
          const running = Array.isArray(facts.running_tasks) ? facts.running_tasks : [];
          return (
            <div
              key={n.node_id}
              data-node-id={n.node_id}
              className="rounded-xl border border-line bg-surface-1 p-4 flex flex-col gap-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="font-semibold text-[16px] text-fg">{n.name}</span>
                  <code className="text-[12px] font-mono text-fg-3">{n.node_id}</code>
                  <StatusPill tone={statusTone(n.status)} label={n.status} />
                </div>
                {isAdmin && n.status !== 'revoked' && (
                  <div className="flex items-center gap-2">
                    {confirmRevokeId === n.node_id ? (
                      <>
                        <Button
                          variant="danger"
                          size="sm"
                          data-testid={`confirm-revoke-${n.node_id}`}
                          onClick={() => handleRevoke(n.node_id)}
                        >
                          Confirm revoke
                        </Button>
                        <Button variant="secondary" size="sm" onClick={() => setConfirmRevokeId(null)}>
                          Cancel
                        </Button>
                      </>
                    ) : (
                      <Button
                        variant="secondary"
                        size="sm"
                        data-testid={`revoke-node-${n.node_id}`}
                        onClick={() => setConfirmRevokeId(n.node_id)}
                      >
                        Revoke
                      </Button>
                    )}
                  </div>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3 text-[13px]">
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Last heartbeat</div>
                  <div className="text-fg font-mono text-[12px] truncate">{n.last_heartbeat_at || '—'}</div>
                </div>
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Kernel</div>
                  <div className="text-fg font-mono text-[12px] truncate">{facts.kernel || '—'}</div>
                </div>
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Landlock ABI</div>
                  <div className="text-fg font-mono text-[12px]">{facts.landlock_abi ?? '—'}</div>
                </div>
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Sensor</div>
                  <div className="text-fg font-mono text-[12px]">{facts.sensor || '—'}</div>
                </div>
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Isolation</div>
                  <div className={`text-[12px] font-medium ${isoOk === false ? 'text-bad' : 'text-fg'}`}>
                    {isoOk === true ? 'ok' : isoOk === false ? "can't run enforced tasks" : '—'}
                  </div>
                </div>
                <div>
                  <div className="text-fg-3 text-[11px] uppercase">Running tasks</div>
                  <div className="text-fg font-mono text-[12px]">{running.length}</div>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
