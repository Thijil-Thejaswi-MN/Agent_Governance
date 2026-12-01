// MCP-2: the run page of an outside MCP client's session task.
import { describe, expect, it } from 'vitest';
import { formatCountdown, retryCountdown, statusSentence } from './plain';
import { inventoryCards } from './inventory';

describe('outside MCP client sessions', () => {
  it('names the client while a data-rule OK is waiting', () => {
    const s = statusSentence({ state: 'waiting_approval', blocked: [], pending: { resource_type: 'flow' }, mcpClient: 'IDE Assistant' });
    expect(s).toBe('IDE Assistant is waiting for your OK.');
  });

  it('keeps the existing headline for our own agents', () => {
    expect(statusSentence({ state: 'waiting_approval', blocked: [], pending: { resource_type: 'flow' } })).toBe(
      'The agent wants one more file.',
    );
  });

  it('says the client is told to retry and a later decision still counts', () => {
    expect(retryCountdown(65)).toBe('The call waits 1:05 for you. After that the client is told to retry; your decision still counts.');
    expect(retryCountdown(0)).toBe('The client was told to retry. Your decision still counts.');
    expect(formatCountdown(0)).toBe('Time is up. It stays blocked.');
  });

  it('does not list a session task as one of our agents', () => {
    const cards = inventoryCards(
      [
        { task_id: 't1', agent_id: 'mcp_client:ide' },
        { task_id: 't2', agent_id: 'notes_bot' },
      ],
      [],
    );
    expect(cards.map(c => c.agentId)).toEqual(['notes_bot']);
  });
});
