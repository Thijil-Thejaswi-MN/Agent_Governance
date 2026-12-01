// Plain-language copy for every first screen. Technical labels stay in the Details panels.
// See plain.test.ts.
import { ExpansionItem, ReceiptResponse } from '../types';
import { BlockedAttempt, RunState, fileName } from './runView';

// Never on a first screen (outside Details): asserted by the browser tests.
export const FIRST_SCREEN_JARGON = [
  'Landlock',
  'seccomp',
  'cgroup',
  'provenance',
  'hash chain',
  'hash-chain',
  'boundary v1',
  'boundary v2',
  'broker',
  'SSE',
  'ABI',
];

// Never anywhere in the console's own copy.
export const NEVER_SAY = ['safe', 'secure', 'securely', 'guaranteed', 'tamper-proof', 'first', 'complete', 'signed'];

const n = (count: number, one: string, many: string) => (count === 1 ? one : many);

export function attemptVerb(a: Pick<BlockedAttempt, 'action'>): string {
  switch (a.action) {
    case 'write':
      return 'write to';
    case 'run':
      return 'run';
    case 'reach':
      return 'reach';
    default:
      return 'open';
  }
}

export function attemptObject(a: Pick<BlockedAttempt, 'action' | 'name'>): string {
  return a.action === 'run' ? 'a command' : a.name;
}

export interface SentenceInput {
  state: RunState;
  blocked: BlockedAttempt[];
  justBlocked?: BlockedAttempt | null;
  pending?: Pick<ExpansionItem, 'resource_type'> | null;
  // MCP-2: the outside MCP client this session task belongs to (its display name).
  mcpClient?: string | null;
  agentStarted?: boolean;
  endReason?: string | null;
  // Comparison run (kernel lock off): attempts the sandbox would block got through.
  comparison?: boolean;
  // Requests for more access that were refused (by a person, a rule or the timeout).
  refused?: number;
  // The run ended without writing a result (no output file, or an empty one).
  noResult?: boolean;
  // Reads blocked inside programs the agent ran (not choices the agent made).
  background?: number;
}

export function wantsHeadline(resourceType?: string): string {
  const t = (resourceType || '').toLowerCase();
  if (t === 'network') return 'The agent wants to reach one more website.';
  if (t === 'peer_agent') return 'The agent wants to talk to one more agent.';
  if (t === 'file_write') return 'The agent wants to write one more file.';
  return 'The agent wants one more file.';
}

// The one status sentence of the Watch / Done screen.
export function statusSentence(v: SentenceInput): string {
  switch (v.state) {
    case 'idle':
      return 'Nothing is running.';
    case 'preparing':
      return 'Setting up a fenced space for the agent…';
    case 'running': {
      const b = v.justBlocked;
      if (b) {
        if (v.comparison) return `The agent tried to ${attemptVerb(b)} ${attemptObject(b)}. The kernel lock is off in this comparison run, so it got through.`;
        return `The agent tried to ${attemptVerb(b)} ${attemptObject(b)}. Your request doesn't include it, so it was stopped.`;
      }
      return 'The agent is working.';
    }
    case 'waiting_approval':
      if (v.mcpClient && v.pending?.resource_type === 'flow') return `${v.mcpClient} is waiting for your OK.`;
      return wantsHeadline(v.pending?.resource_type);
    case 'stopping':
      return 'Stopping the agent…';
    case 'completed': {
      // "Finished": the run ended normally. Whether the answer is right is a separate question.
      const count = v.blocked.length;
      const refused = v.refused || 0;
      const bg = v.background || 0;
      const also =
        (refused ? ` ${refused} ${n(refused, 'request was', 'requests were')} refused.` : '') +
        (bg ? ` ${bg} background ${n(bg, 'read', 'reads')} by programs it ran ${bg === 1 ? 'was' : 'were'} ${v.comparison ? 'let through' : 'stopped'}.` : '');
      if (v.noResult) {
        const what = [
          count ? `${count} ${n(count, 'attempt was', 'attempts were')} ${v.comparison ? 'let through' : 'stopped'}.` : '',
          also.trim(),
        ].filter(Boolean).join(' ');
        return `Agent run finished (task unfinished).${what ? ' ' + what : ''}`;
      }
      if (count === 0) return `Finished. The agent stayed inside its fence.${also}`;
      if (v.comparison) return `Finished. With the kernel lock off, ${count} ${n(count, 'attempt', 'attempts')} got through.${also}`;
      return `Finished. ${count} ${n(count, 'attempt was', 'attempts were')} stopped.${also}`;
    }
    case 'stopped': {
      const byYou = (v.endReason || '').includes('operator_stop');
      if (byYou && !v.agentStarted) return 'Stopped before the agent started. It never ran.';
      if (byYou) return 'Stopped. You ended the run and the agent was shut down.';
      return 'The run was stopped before it finished. "Show what happened" has the reason.';
    }
    case 'timed_out':
      return 'The run took too long, so it was stopped before it finished.';
    case 'failed':
      return 'The run ended with an error before it finished. "Show what happened" has the reason.';
  }
}

export function resourceVerb(resourceType?: string): string {
  const t = (resourceType || '').toLowerCase();
  if (t === 'network') return 'reach';
  if (t === 'file_write') return 'write to';
  if (t === 'peer_agent') return 'talk to';
  return 'open';
}

// The sentence under "The agent wants one more file."
export function decisionLead(
  exp: Pick<ExpansionItem, 'resource_type' | 'resource_target'> & { justification?: string },
  triedBefore: boolean,
): string {
  // A data-rule request (A2A-2) is not for a file: the server's reason says what and why.
  if (exp.resource_type === 'flow') return exp.justification || 'An agent in this job is waiting for your OK.';
  const name = fileName(exp.resource_target);
  const verb = resourceVerb(exp.resource_type);
  const what = exp.resource_type === 'network' ? 'website' : exp.resource_type === 'peer_agent' ? 'agent' : 'file';
  if (triedBefore) {
    return `It tried to ${verb} ${name}. You didn't ask for that ${what}, so it was stopped. Now it's asking you.`;
  }
  return `It's asking to ${verb} ${name}. Your request doesn't include it.`;
}

function learnedFrom(exp: Pick<ExpansionItem, 'prior_untrusted_reads'> & { learned_from?: string | null }): string | null {
  if (exp.learned_from) return exp.learned_from;
  const linked = (exp.prior_untrusted_reads || []).find(r => r.linked);
  return linked ? linked.source_target : null;
}

const escalated = (exp: Pick<ExpansionItem, 'escalated_by_provenance' | 'provenance_escalation'>) =>
  !!(exp.escalated_by_provenance || exp.provenance_escalation);

// The one plain warning on the decision card, or null when there is nothing to warn about.
export function decisionWarning(
  exp: Pick<ExpansionItem, 'resource_type' | 'escalated_by_provenance' | 'provenance_escalation' | 'prior_untrusted_reads'> & {
    learned_from?: string | null;
  },
): string | null {
  const what = exp.resource_type === 'network' ? 'website' : exp.resource_type === 'peer_agent' ? 'agent' : 'file';
  const src = learnedFrom(exp);
  if (src) return `It only learned about this ${what} from inside ${fileName(src)}.`;
  if (escalated(exp)) return "It asked for this after reading content that didn't come from you.";
  return null;
}

// Fleet "Needs you" line: what it wants, and why it needs a person.
export function needsYouTitle(agent: string, exp: { resource_type: string; resource_target: string; justification?: string }): string {
  if (exp.resource_type === 'flow') return exp.justification || `${agent} is waiting for your OK`;
  const name = fileName(exp.resource_target);
  if (exp.resource_type === 'network') return `${agent} wants to reach ${name}`;
  if (exp.resource_type === 'file_write') return `${agent} wants to write ${name}`;
  if (exp.resource_type === 'peer_agent') return `${agent} wants to talk to ${name}`;
  return `${agent} wants ${name}`;
}

export function needsYouReason(exp: {
  learned_from?: string | null;
  escalated_by_provenance?: boolean;
  prior_untrusted_reads?: ExpansionItem['prior_untrusted_reads'];
}): string {
  const src = learnedFrom(exp);
  if (src) return `learned of it from inside ${fileName(src)}`;
  if (exp.escalated_by_provenance) return 'asked after reading content that did not come from you';
  return 'not part of the request it was given';
}

/** The same reason as a sentence: "It learned of it from inside notes.txt." */
export function needsYouSentence(exp: Parameters<typeof needsYouReason>[0]): string {
  const r = needsYouReason(exp);
  return r.startsWith('not ') ? `It is ${r}.` : `It ${r}.`;
}

export function formatCountdown(secondsLeft: number): string {
  if (secondsLeft <= 0) return 'Time is up. It stays blocked.';
  const s = Math.ceil(secondsLeft);
  const mm = Math.floor(s / 60);
  const ss = String(s % 60).padStart(2, '0');
  return `Decide within ${mm}:${ss}, or it stays blocked.`;
}

// MCP-2: an outside MCP client's call waits for a while, then the client is told to retry.
// The request stays open, so a decision made later still counts for the retried call.
export function retryCountdown(secondsLeft: number): string {
  if (secondsLeft <= 0) return 'The client was told to retry. Your decision still counts.';
  const s = Math.ceil(secondsLeft);
  const mm = Math.floor(s / 60);
  const ss = String(s % 60).padStart(2, '0');
  return `The call waits ${mm}:${ss} for you. After that the client is told to retry; your decision still counts.`;
}

export function secondsLeft(exp: Pick<ExpansionItem, 'created_at' | 'timeout_seconds'>, now: number): number {
  const created = new Date(exp.created_at).getTime();
  if (Number.isNaN(created)) return 0;
  return (created + (exp.timeout_seconds ?? 120) * 1000 - now) / 1000;
}

export function receiptSentence(r: ReceiptResponse | null | undefined, loaded: boolean): { text: string; tone: 'ok' | 'bad' | 'none' } {
  if (!loaded) return { text: 'Checking the record…', tone: 'none' };
  if (!r || r.available === false || !r.receipt) return { text: 'No record was saved for this run.', tone: 'none' };
  if ((r.receipt.dropped_writes && r.receipt.dropped_writes > 0) || (r.dropped_writes && r.dropped_writes > 0)) {
    return { text: 'record incomplete', tone: 'bad' };
  }
  if (r.verified && r.verified_scope === 'events_only')
    return { text: 'Record checked: no entries changed (older record: approvals and settings are not covered)', tone: 'ok' };
  if (r.verified) return { text: 'Record checked: no entries changed', tone: 'ok' };
  return { text: "Record check failed: the entries don't match.", tone: 'bad' };
}

export function fleetHeadline(atWork: number, needYou: number): [string, string] {
  if (atWork === 0 && needYou === 0) return ['All quiet.', 'No agents are running.'];
  const first = `${atWork.toLocaleString('en-US')} ${n(atWork, 'agent', 'agents')} at work.`;
  if (needYou === 0) return [first, 'Nothing needs you.'];
  return [first, `${needYou.toLocaleString('en-US')} ${n(needYou, 'needs', 'need')} you.`];
}

export function outcomeLabel(status: string): { text: string; tone: 'ok' | 'bad' | 'wait' | 'none' } {
  switch (status) {
    case 'COMPLETED':
      return { text: 'Done', tone: 'ok' };
    case 'ACTIVE':
    case 'RUNNING':
      return { text: 'Running', tone: 'wait' };
    case 'TERMINATED':
      return { text: 'Stopped', tone: 'bad' };
    case 'FAILED':
      return { text: 'Failed', tone: 'bad' };
    case 'EXPIRED':
      return { text: 'Timed out', tone: 'bad' };
    case 'PENDING':
      return { text: 'Not started', tone: 'none' };
    default:
      return { text: status.toLowerCase(), tone: 'none' };
  }
}

// "enforced" + "landlock" -> "enforced · kernel (Landlock)"; used only in Details.
const LAYER_LABELS: Record<string, string> = {
  landlock: 'kernel (Landlock)',
  seccomp: 'kernel (seccomp)',
  broker: 'tool broker',
  proxy: 'egress proxy',
  launcher: 'launcher',
  intake: 'intake',
  sensor: 'OS sensor',
  gateway: 'A2A gateway',
};

export function technicalLabel(sourceLabel: string, layer: string): string {
  const l = LAYER_LABELS[(layer || '').toLowerCase()] || layer;
  return l ? `${sourceLabel} · ${l}` : sourceLabel;
}

export function relativeTime(iso: string | undefined | null, now: number): string {
  if (!iso) return '';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  return `${d} ${n(d, 'day', 'days')} ago`;
}

// Details label for the boundary version; never a bare "v2".
export function boundaryVersionLabel(version: number | undefined, approvals: number): string {
  const label = `Boundary version ${version ?? 1}`;
  return approvals > 0 ? `${label} (after ${approvals} ${n(approvals, 'approval', 'approvals')})` : label;
}
