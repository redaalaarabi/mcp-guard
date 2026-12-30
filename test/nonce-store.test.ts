import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ApprovalService, FileNonceStore, type Binding } from '../src/approval.ts';
import { ACCEPT, raw } from './helpers.ts';

const root = resolve(import.meta.dirname, '..');
const binding: Binding = { user: 'u', server: 's', toolHash: 't', argsHash: 'a', policyHash: 'p' };
const NONCE = 'A'.repeat(22);

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'nonces-'));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe('file nonce store', () => {
  it('keeps its id and its used nonces when reopened', () => {
    const a = new FileNonceStore(dir);
    expect(a.consume(NONCE, Date.now() + 60_000)).toBe(true);
    const b = new FileNonceStore(dir);
    expect(b.id).toBe(a.id);
    expect(b.consume(NONCE, Date.now() + 60_000)).toBe(false);
  });

  it('forgets entries only well after they expired', () => {
    const t = 1_700_000_000_000;
    new FileNonceStore(dir, t).consume(NONCE, t);
    new FileNonceStore(dir, t + 60_000);
    expect(readdirSync(dir)).toContain(`${NONCE}.used`);
    new FileNonceStore(dir, t + 3_600_000);
    expect(readdirSync(dir)).not.toContain(`${NONCE}.used`);
  });

  it('rejects a nonce that is not a plain token and a damaged store', () => {
    expect(new FileNonceStore(dir).consume('../escape', Date.now())).toBe(false);
    writeFileSync(join(dir, 'store-id'), 'x');
    expect(() => new FileNonceStore(dir)).toThrow(/damaged/);
  });

  it('10 processes redeeming one token at the same moment: one succeeds', async () => {
    const key = randomBytes(32);
    const token = new ApprovalService({ key, nonceStore: new FileNonceStore(dir) }).issue(binding, 60);
    const worker = join(dir, 'worker.mjs');
    writeFileSync(
      worker,
      `import { ApprovalService, FileNonceStore } from ${JSON.stringify(join(root, 'src/approval.ts'))};
       const [dir, key, token, at] = process.argv.slice(2);
       const svc = new ApprovalService({ key: Buffer.from(key, 'base64'), nonceStore: new FileNonceStore(dir) });
       while (Date.now() < Number(at)) {}
       console.log((await svc.redeem(token, ${JSON.stringify(binding)})).ok);`,
    );
    const at = String(Date.now() + 1500);
    const results = await Promise.all(
      Array.from(
        { length: 10 },
        () =>
          new Promise<string>((done, fail) => {
            const child = spawn('node', [worker, dir, key.toString('base64'), token, at]);
            let out = '';
            child.stdout.on('data', (d) => (out += d));
            child.on('close', (code) => (code === 0 ? done(out.trim()) : fail(new Error(`exit ${code}`))));
          }),
      ),
    );
    expect(results.filter((r) => r === 'true')).toHaveLength(1);
    expect(results.filter((r) => r === 'false')).toHaveLength(9);
  });
});

describe('restarting the CLI process with the same MCP_GUARD_KEY', () => {
  it('a redeemed approval is refused by the new process', async () => {
    const config = join(dir, 'config.json');
    writeFileSync(
      config,
      JSON.stringify({
        upstream: { command: 'node', args: [join(root, 'test/fixtures/upstream.ts')] },
        policy: { version: 1, pinTools: false, sqlTools: { execute_sql: 'query' } },
        auditLog: 'audit.jsonl',
      }),
    );
    const env = { ...(process.env as Record<string, string>), MCP_GUARD_KEY: randomBytes(32).toString('base64') };
    const start = async () => {
      const client = new Client(
        { name: 'agent', version: '1' },
        { versionNegotiation: { mode: 'auto' }, capabilities: { elicitation: { form: {} } }, inputRequired: { autoFulfill: false } },
      );
      await client.connect(new StdioClientTransport({ command: 'node', args: ['src/cli.ts', config], cwd: root, env, stderr: 'ignore' }));
      return client;
    };
    const args = { query: 'delete from t' };

    const first = await start();
    const asked = await raw(first, 'execute_sql', args);
    if (asked.kind !== 'input_required') throw new Error('expected an approval request');
    const extra = { requestState: asked.requestState, inputResponses: ACCEPT };
    expect(await raw(first, 'execute_sql', args, extra)).toMatchObject({ isError: false, text: 'ran: delete from t' });
    await first.close();

    const second = await start();
    try {
      expect(await raw(second, 'execute_sql', args, extra)).toMatchObject({
        isError: true,
        text: expect.stringContaining('already used'),
      });
    } finally {
      await second.close();
    }
  });
});
