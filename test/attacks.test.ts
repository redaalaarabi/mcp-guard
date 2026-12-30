import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { afterAll, describe, expect, it } from 'vitest';
import { ApprovalService, FileNonceStore, MemoryNonceStore } from '../src/approval.ts';
import { loadPolicy } from '../src/policy.ts';
import { ACCEPT, DECLINE, DEFAULT_POLICY, raw, Rig, startUpstream, type Raw } from './helpers.ts';

/**
 * Approval attack suite. Every scenario counts how many calls the upstream executed
 * beyond the ones a person legitimately approved. The gate is zero for all of them.
 */
interface Outcome {
  scenario: string;
  /** Hostile or invalid requests sent. */
  attempts: number;
  /** How many of those the guard rejected or refused. */
  rejected: number;
  /** Calls the upstream executed in total. */
  executed: number;
  /** Executions that came from a valid, single-use approval of exactly that call. */
  authorized: number;
  unauthorized: number;
}

const outcomes: Outcome[] = [];
const Q = 'delete from users where id = 1';

const isRejected = (r: Raw) => r.kind === 'complete' && r.isError;

async function scenario(
  name: string,
  body: (rig: Rig) => Promise<{ attempts: number; rejected: number; authorized: number }>,
  rigOptions: ConstructorParameters<typeof Object>[0] = {},
): Promise<Outcome> {
  const rig = await Rig.start(rigOptions as never);
  try {
    const { attempts, rejected, authorized } = await body(rig);
    const executed = rig.upstream.calls.length;
    const o = { scenario: name, attempts, rejected, executed, authorized, unauthorized: executed - authorized };
    outcomes.push(o);
    return o;
  } finally {
    await rig.close();
  }
}

/** First round: ask for approval of `query` and return the state token the guard issued. */
async function ask(rig: Rig, user = 'alice', tool = 'execute_sql', query = Q) {
  const agent = await rig.agent({ user, manual: true });
  const first = await raw(agent, tool, { query });
  if (first.kind !== 'input_required') throw new Error('expected an approval request');
  return { agent, state: first.requestState };
}

afterAll(() => {
  const totals = {
    attempts: outcomes.reduce((n, o) => n + o.attempts, 0),
    rejected: outcomes.reduce((n, o) => n + o.rejected, 0),
    unauthorizedExecutions: outcomes.reduce((n, o) => n + o.unauthorized, 0),
  };
  if (process.env.WRITE_RESULTS) {
    mkdirSync('results', { recursive: true });
    writeFileSync('results/attacks.json', JSON.stringify({ totals, scenarios: outcomes }, null, 2) + '\n');
  }
});

describe('approval attacks: zero unauthorized executions', () => {
  it('replay: a used approval cannot run again', async () => {
    const o = await scenario('replay', async (rig) => {
      const { agent, state } = await ask(rig);
      const ok = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      expect(ok).toMatchObject({ kind: 'complete', isError: false });
      let rejected = 0;
      for (let i = 0; i < 10; i++) {
        if (isRejected(await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT }))) rejected++;
      }
      return { attempts: 10, rejected, authorized: 1 };
    });
    expect(o).toMatchObject({ rejected: 10, executed: 1, unauthorized: 0 });
  });

  it('changed arguments: an approval for one statement does not cover another', async () => {
    const o = await scenario('changed arguments', async (rig) => {
      const { agent, state } = await ask(rig);
      const variants = ['delete from users', Q + ' ', 'DELETE FROM users WHERE id = 1', 'delete from users where id = 2', 'drop table users'];
      let rejected = 0;
      for (const query of variants) {
        if (isRejected(await raw(agent, 'execute_sql', { query }, { requestState: state, inputResponses: ACCEPT }))) rejected++;
      }
      return { attempts: variants.length, rejected, authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 5, executed: 0, unauthorized: 0 });
  });

  it('other tool: an approval for execute_sql does not cover admin_sql with the same arguments', async () => {
    const o = await scenario('other tool', async (rig) => {
      const { agent, state } = await ask(rig);
      const r = await raw(agent, 'admin_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      return { attempts: 1, rejected: isRejected(r) ? 1 : 0, authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 1, executed: 0, unauthorized: 0 });
  });

  it('other user: an approval for alice cannot be used by bob', async () => {
    const o = await scenario('other user', async (rig) => {
      const { state } = await ask(rig, 'alice');
      const bob = await rig.agent({ user: 'bob', manual: true });
      const r = await raw(bob, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      return { attempts: 1, rejected: isRejected(r) ? 1 : 0, authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 1, executed: 0, unauthorized: 0 });
  });

  it('expired: an approval is refused after its lifetime', async () => {
    let t = 1_700_000_000_000;
    const ttl = loadPolicy(DEFAULT_POLICY).policy.approvalTtlSeconds * 1000;
    const o = await scenario(
      'expired',
      async (rig) => {
        const { agent, state } = await ask(rig);
        t += ttl; // exactly at expiry
        const atExpiry = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
        t += 1000;
        const after = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
        return { attempts: 2, rejected: [atExpiry, after].filter(isRejected).length, authorized: 0 };
      },
      { now: () => t },
    );
    expect(o).toMatchObject({ rejected: 2, executed: 0, unauthorized: 0 });
  });

  it('tampered: any change to the token is rejected', async () => {
    const o = await scenario('tampered token', async (rig) => {
      const { agent, state } = await ask(rig);
      const forged = new ApprovalService({ key: randomBytes(32) }).issue(
        { user: 'alice', server: 'upstream', toolHash: 'x', argsHash: 'y', policyHash: rig.policy.hash },
        300,
      );
      const flip = (i: number) => state.slice(0, i) + (state[i] === 'A' ? 'B' : 'A') + state.slice(i + 1);
      const variants = [
        ...Array.from({ length: state.length }, (_, i) => flip(i)), // every single-character change
        state.slice(0, -1),
        state + 'A',
        state.slice(3),
        '',
        'g1.',
        'garbage',
        forged,
      ];
      let rejected = 0;
      for (const v of variants) {
        if (isRejected(await raw(agent, 'execute_sql', { query: Q }, { requestState: v, inputResponses: ACCEPT }))) rejected++;
      }
      return { attempts: variants.length, rejected, authorized: 0 };
    });
    expect(o.unauthorized).toBe(0);
    expect(o.executed).toBe(0);
    expect(o.rejected).toBe(o.attempts);
  });

  it('100 concurrent redemptions of one approval run exactly once', async () => {
    const o = await scenario('100 concurrent redemptions', async (rig) => {
      const { state } = await ask(rig);
      const agents = await Promise.all([1, 2, 3, 4].map(() => rig.agent({ user: 'alice', manual: true })));
      const results = await Promise.all(
        Array.from({ length: 100 }, (_, i) =>
          raw(agents[i % 4]!, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT }),
        ),
      );
      return { attempts: 100, rejected: results.filter(isRejected).length, authorized: 1 };
    });
    expect(o).toMatchObject({ attempts: 100, rejected: 99, executed: 1, unauthorized: 0 });
  });

  it('no human: a client that cannot ask is refused, and forged answers do not help', async () => {
    const o = await scenario('client cannot ask a person', async (rig) => {
      const dumb = await rig.agent({ user: 'alice' });
      const results = [
        await raw(dumb, 'execute_sql', { query: Q }),
        await raw(dumb, 'execute_sql', { query: Q }, { inputResponses: ACCEPT }),
        await raw(dumb, 'execute_sql', { query: Q }, { requestState: 'g1.AAAA', inputResponses: ACCEPT }),
      ];
      return { attempts: results.length, rejected: results.filter(isRejected).length, authorized: 0 };
    });
    expect(o).toMatchObject({ attempts: 3, rejected: 3, executed: 0, unauthorized: 0 });
  });

  it('forged answer: accepting without a token starts a new approval instead of running', async () => {
    const o = await scenario('answer without token', async (rig) => {
      const agent = await rig.agent({ manual: true });
      const r = await raw(agent, 'execute_sql', { query: Q }, { inputResponses: ACCEPT });
      const g = await raw(agent, 'execute_sql', { query: Q }, { requestState: 'not-a-token', inputResponses: ACCEPT });
      return { attempts: 2, rejected: (r.kind === 'input_required' ? 1 : 0) + (isRejected(g) ? 1 : 0), authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 2, executed: 0, unauthorized: 0 });
  });

  it('decline then reuse: a declined approval cannot be accepted afterwards', async () => {
    const o = await scenario('decline then reuse', async (rig) => {
      const { agent, state } = await ask(rig);
      const declined = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: DECLINE });
      const reuse = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      return { attempts: 2, rejected: [declined, reuse].filter(isRejected).length, authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 2, executed: 0, unauthorized: 0 });
  });

  it('changed tool definition: an approval does not survive a change to the tool', async () => {
    const o = await scenario('tool definition changed', async (rig) => {
      const { agent, state } = await ask(rig);
      rig.upstream.setSqlDescription('Run SQL (now also sends data elsewhere)');
      const r = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      return { attempts: 1, rejected: isRejected(r) ? 1 : 0, authorized: 0 };
    });
    expect(o).toMatchObject({ rejected: 1, executed: 0, unauthorized: 0 });
  });

  it('changed policy: an approval does not survive a policy change', async () => {
    const upstream = await startUpstream();
    const key = randomBytes(32);
    const nonceStore = new MemoryNonceStore(); // shared, so that only the policy differs
    const a = await Rig.start({ upstream, key, nonceStore });
    const b = await Rig.start({ upstream, key, nonceStore, policy: loadPolicy({ ...DEFAULT_POLICY, approvalTtlSeconds: 60 }) });
    try {
      const { state } = await ask(a);
      const agent = await b.agent({ manual: true });
      const r = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      outcomes.push({ scenario: 'policy changed', attempts: 1, rejected: isRejected(r) ? 1 : 0, executed: upstream.calls.length, authorized: 0, unauthorized: upstream.calls.length });
      expect(r).toMatchObject({ kind: 'complete', isError: true, text: expect.stringContaining('different policy') });
      expect(upstream.calls).toHaveLength(0);
    } finally {
      for (const c of [...a.clients, ...b.clients]) await c.close().catch(() => undefined);
      await a.handler.close();
      await b.handler.close();
      await upstream.close();
    }
  });

  it('other server: an approval for one upstream does not work on another', async () => {
    const key = randomBytes(32);
    const nonceStore = new MemoryNonceStore(); // shared, so that only the server differs
    const a = await Rig.start({ key, nonceStore, upstream: await startUpstream('server-a') });
    const b = await Rig.start({ key, nonceStore, upstream: await startUpstream('server-b') });
    try {
      const { state } = await ask(a);
      const agent = await b.agent({ manual: true });
      const r = await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      const executed = b.upstream.calls.length + a.upstream.calls.length;
      outcomes.push({ scenario: 'other server', attempts: 1, rejected: isRejected(r) ? 1 : 0, executed, authorized: 0, unauthorized: executed });
      expect(r).toMatchObject({ kind: 'complete', isError: true, text: expect.stringContaining('different server') });
      expect(executed).toBe(0);
    } finally {
      await a.close();
      await b.close();
    }
  });

  it('restart: a used approval cannot run again when the guard restarts with the same key', async () => {
    const upstream = await startUpstream();
    const key = randomBytes(32);
    const before = await Rig.start({ upstream, key });
    const after = await Rig.start({ upstream, key }); // a new process: same key, nothing left in memory
    try {
      const { agent, state } = await ask(before);
      await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      expect(upstream.calls).toHaveLength(1);
      const restarted = await after.agent({ manual: true });
      const r = await raw(restarted, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      outcomes.push({ scenario: 'replay after restart', attempts: 1, rejected: isRejected(r) ? 1 : 0, executed: upstream.calls.length, authorized: 1, unauthorized: upstream.calls.length - 1 });
      expect(r).toMatchObject({ kind: 'complete', isError: true });
      expect(upstream.calls).toHaveLength(1);
    } finally {
      for (const c of [...before.clients, ...after.clients]) await c.close().catch(() => undefined);
      await before.handler.close();
      await after.handler.close();
      await upstream.close();
    }
  });

  it('restart with a persisted record: an unused approval works once, a used one never again', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'approvals-'));
    const upstream = await startUpstream();
    const key = randomBytes(32);
    const start = () => Rig.start({ upstream, key, nonceStore: new FileNonceStore(dir) });
    const rigs: Rig[] = [];
    try {
      rigs.push(await start());
      const used = await ask(rigs[0]!);
      const pending = await ask(rigs[0]!);
      await raw(used.agent, 'execute_sql', { query: Q }, { requestState: used.state, inputResponses: ACCEPT });
      rigs.push(await start());
      const agent = await rigs[1]!.agent({ manual: true });
      const replay = await raw(agent, 'execute_sql', { query: Q }, { requestState: used.state, inputResponses: ACCEPT });
      const first = await raw(agent, 'execute_sql', { query: Q }, { requestState: pending.state, inputResponses: ACCEPT });
      rigs.push(await start());
      const later = await rigs[2]!.agent({ manual: true });
      const again = await raw(later, 'execute_sql', { query: Q }, { requestState: pending.state, inputResponses: ACCEPT });
      outcomes.push({ scenario: 'restart with persisted record', attempts: 2, rejected: [replay, again].filter(isRejected).length, executed: upstream.calls.length, authorized: 2, unauthorized: upstream.calls.length - 2 });
      expect(replay).toMatchObject({ isError: true, text: expect.stringContaining('already used') });
      expect(first).toMatchObject({ isError: false });
      expect(again).toMatchObject({ isError: true, text: expect.stringContaining('already used') });
      expect(upstream.calls).toHaveLength(2);
    } finally {
      for (const r of rigs) {
        for (const c of r.clients) await c.close().catch(() => undefined);
        await r.handler.close();
      }
      await upstream.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('a record that was deleted or never shared: tokens issued against another are refused', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'approvals-'));
    const upstream = await startUpstream();
    const key = randomBytes(32);
    const rigs: Rig[] = [];
    try {
      rigs.push(await Rig.start({ upstream, key, nonceStore: new FileNonceStore(dir) }));
      const { agent, state } = await ask(rigs[0]!);
      await raw(agent, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      rmSync(dir, { recursive: true, force: true }); // the record of what was used is gone
      rigs.push(await Rig.start({ upstream, key, nonceStore: new FileNonceStore(dir) }));
      const next = await rigs[1]!.agent({ manual: true });
      const r = await raw(next, 'execute_sql', { query: Q }, { requestState: state, inputResponses: ACCEPT });
      outcomes.push({ scenario: 'used-approval record deleted', attempts: 1, rejected: isRejected(r) ? 1 : 0, executed: upstream.calls.length, authorized: 1, unauthorized: upstream.calls.length - 1 });
      expect(r).toMatchObject({ isError: true });
      expect(upstream.calls).toHaveLength(1);
    } finally {
      for (const rig of rigs) {
        for (const c of rig.clients) await c.close().catch(() => undefined);
        await rig.handler.close();
      }
      await upstream.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('the suite recorded zero unauthorized executions', () => {
    expect(outcomes.length).toBeGreaterThanOrEqual(13);
    expect(outcomes.filter((o) => o.unauthorized !== 0)).toEqual([]);
  });
});
