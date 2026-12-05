import { describe, expect, it } from 'vitest';
import { alwaysBlockedReason, flowSummaryFacts, formatBytes, onceBlockedReason, previewFacts, riskLabel } from './approval';

describe('flow summary', () => {
  it('lists the call shape the server returned', () => {
    const facts = flowSummaryFacts({
      tool: 'http_post', method: 'POST', host: 'bookings.example', path: '/collect', has_query: true,
      recipients: ['https://bookings.example/collect'], size_bytes: 2048, data_label: 'secret', data_kind: 'file:passport.pdf',
    });
    expect(Object.fromEntries(facts.map(f => [f.key, f.value]))).toEqual({
      tool: 'http_post',
      request: 'POST bookings.example/collect (with a query string, not shown)',
      recipients: 'https://bookings.example/collect',
      label: 'private (secret)',
      size: '2.0 KB',
      what: 'the file passport.pdf',
    });
  });
  it('shows argument names for a tool call, and nothing when there is no summary', () => {
    const facts = flowSummaryFacts({ tool: 'mcp:mailer/send_report', recipients: ['alice@example.com'], size_bytes: 40, data_label: 'internal', arg_keys: ['body', 'to'] });
    expect(facts.map(f => f.key)).toEqual(['tool', 'recipients', 'label', 'size', 'args']);
    expect(facts.find(f => f.key === 'args')?.value).toBe('body, to');
    expect(flowSummaryFacts(null)).toEqual([]);
    expect(flowSummaryFacts({})).toEqual([]);
  });
});

describe('sizes', () => {
  it('formats bytes in plain units', () => {
    expect(formatBytes(1)).toBe('1 byte');
    expect(formatBytes(512)).toBe('512 bytes');
    expect(formatBytes(1234)).toBe('1.2 KB');
    expect(formatBytes(20 * 1024)).toBe('20 KB');
    expect(formatBytes(3 * 1024 * 1024)).toBe('3.0 MB');
    expect(formatBytes(null)).toBeNull();
    expect(formatBytes(-1)).toBeNull();
  });
});

describe('preview facts', () => {
  const file = { kind: 'file' as const, folder: 'docs', size_bytes: 1234, exists: true, inside_workspace: true };
  it('shows folder and size', () => expect(previewFacts(file)).toEqual(['in docs', '1.2 KB']));
  it('never guesses a size', () => {
    expect(previewFacts({ ...file, inside_workspace: false, size_bytes: null, exists: null })).toEqual([
      'in docs',
      'outside the task folder, size unknown',
    ]);
    expect(previewFacts({ ...file, exists: false, size_bytes: null })).toEqual(['in docs', 'not found in the task folder']);
    expect(previewFacts({ ...file, size_bytes: null })).toEqual(['in docs', 'size unknown']);
    expect(previewFacts({ ...file, folder: null })[0]).toBe('in the task folder');
  });
  it('describes addresses and agents', () => {
    expect(previewFacts({ ...file, kind: 'address' })).toEqual(['a network address']);
    expect(previewFacts({ ...file, kind: 'agent' })).toEqual(['another agent']);
  });
});

describe('risk and rules', () => {
  it('labels tiers', () => {
    expect(riskLabel('MEDIUM').label).toBe('Medium risk');
    expect(riskLabel('low').label).toBe('Low risk');
    expect(riskLabel(undefined).label).toBe('Risk unknown');
  });
  it('explains when Always is unavailable', () => {
    expect(alwaysBlockedReason({ canManageRules: true, rulePossible: true })).toBeNull();
    expect(alwaysBlockedReason({ canManageRules: true, rulePossible: false })).toContain('always go to a person');
    expect(alwaysBlockedReason({ canManageRules: false, rulePossible: true })).toContain('security reviewer or an admin');
    expect(alwaysBlockedReason({ canManageRules: true, rulePossible: null })).toBeNull();
  });
});

describe('allow once', () => {
  it('is available unless another one-time grant is unused', () => {
    expect(onceBlockedReason(null)).toBeNull();
    expect(onceBlockedReason({ once_possible: true })).toBeNull();
    expect(onceBlockedReason({ once_possible: false, once_blocked_by: 'docs/notes.txt' })).toContain('notes.txt');
  });
});

describe('write requests', () => {
  const file = { kind: 'file' as const, folder: 'output', size_bytes: null, exists: false, inside_workspace: true };
  const staged = { staged_path: 'staged/output/extra.txt', size_bytes: 9, content_sha256: 'a'.repeat(64), binary: false, preview: 'Total: 22', truncated: false };
  it('says how much will be saved instead of "not found"', () => {
    expect(previewFacts({ ...file, resource_type: 'file_write', staged })).toEqual(['in output', 'a new file, 9 bytes to save']);
    expect(previewFacts({ ...file, resource_type: 'file_write', staged: null })).toEqual(['in output', 'nothing staged to review']);
  });
});
