import { existsSync, readFileSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { afterAll, describe, expect, it } from 'vitest';

const root = resolve(import.meta.dirname, '..');
const auditPath = resolve(root, '.tmp-cli-audit.jsonl');

afterAll(() => rmSync(auditPath, { force: true }));

describe('cli over stdio', () => {
  it('runs as a stdio server in front of a stdio upstream', async () => {
    rmSync(auditPath, { force: true });
    const client = new Client({ name: 'agent', version: '1' }, { versionNegotiation: { mode: 'auto' } });
    await client.connect(
      new StdioClientTransport({ command: 'node', args: ['src/cli.ts', 'test/fixtures/guard.config.json'], cwd: root, stderr: 'inherit' }),
    );
    try {
      const ok = await client.callTool({ name: 'execute_sql', arguments: { query: 'select 1' } });
      expect((ok.content as { text: string }[])[0]!.text).toBe('ran: select 1');
      const bad = await client.callTool({ name: 'execute_sql', arguments: { query: 'drop table t' } });
      expect(bad.isError).toBe(true);
    } finally {
      await client.close();
    }
    expect(existsSync(auditPath)).toBe(true);
    const lines = readFileSync(auditPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    expect(lines.map((l) => l.decision)).toEqual(['allow', 'refused']);
  });
});
