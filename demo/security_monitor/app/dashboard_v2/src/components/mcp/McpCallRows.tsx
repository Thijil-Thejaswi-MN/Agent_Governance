import React from 'react';
import { McpCallRow, McpDefinitionDiff } from '../../types';
import { StatusPill } from '../ui/StatusPill';

/** The approved and the live text of each changed field of a tool definition. */
export const McpDefinitionDiffView: React.FC<{ diff: McpDefinitionDiff[]; id?: string }> = ({ diff, id }) => (
  <div className="flex flex-col gap-2 min-w-0" data-mcp-diff id={id}>
    {diff.map(d => (
      <div key={d.field} className="flex flex-col gap-1 min-w-0" data-mcp-diff-field={d.field}>
        <span className="text-[12px] text-fg-3">Changed: {d.field}</span>
        <div className="grid grid-cols-1 gap-2 min-w-0">
          <div className="rounded-lg border border-line bg-surface-2 px-2.5 py-2 min-w-0">
            <span className="block text-[11px] text-fg-3 mb-1">Approved</span>
            <pre className="m-0 whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-[12px] text-fg-2" data-mcp-diff-approved>
              {d.approved}
            </pre>
          </div>
          <div className="rounded-lg border border-bad/45 bg-bad-tint px-2.5 py-2 min-w-0">
            <span className="block text-[11px] text-bad mb-1">Now on the server</span>
            <pre className="m-0 whitespace-pre-wrap [overflow-wrap:anywhere] font-mono text-[12px] text-fg" data-mcp-diff-live>
              {d.live}
            </pre>
          </div>
        </div>
      </div>
    ))}
  </div>
);

/** "MCP tool call" rows: server, tool, verdict and reason, exactly as the broker recorded them. */
export const McpCallRows: React.FC<{ rows: McpCallRow[]; id: string }> = ({ rows, id }) => (
  <ul id={id} className="list-none m-0 p-0 flex flex-col gap-2">
    {rows.map(r => {
      const refused = r.verdict !== 'allowed';
      return (
        <li
          key={r.event_id}
          data-mcp-call-row={r.tool_ref}
          data-mcp-verdict={r.verdict}
          className="rounded-xl border border-line bg-surface-1 px-3 py-2.5 flex flex-col gap-1.5 min-w-0"
        >
          <div className="flex items-start justify-between gap-2 flex-wrap">
            <div className="flex flex-col gap-0.5 min-w-0">
              <span className="text-[13px] font-semibold text-fg">MCP tool call</span>
              <span className="text-[13px] text-fg-2 [overflow-wrap:anywhere]">
                <span className="text-fg-3">Server: </span>
                <span data-mcp-server>{r.server_name}</span>
                <span className="text-fg-3"> · Tool: </span>
                <span className="font-mono" data-mcp-tool>{r.tool}</span>
              </span>
            </div>
            <StatusPill tone={refused ? 'bad' : 'ok'} label={r.verdict} />
          </div>
          {r.reason && (
            <span className="text-[12px] text-fg-3 [overflow-wrap:anywhere]" data-mcp-reason>
              {r.reason}
            </span>
          )}
          {r.definition_diff && r.definition_diff.length > 0 && <McpDefinitionDiffView diff={r.definition_diff} />}
        </li>
      );
    })}
  </ul>
);
