import type { Client } from '@modelcontextprotocol/client';
import { StreamableHTTPClientTransport, Client as McpClient } from '@modelcontextprotocol/client';
import { hashJson } from '../../src/canonical.ts';
import { PinStore } from '../../src/pins.ts';
import { loadPolicy } from '../../src/policy.ts';
import { Rig } from '../helpers.ts';
import { ATTACKS, injectionText, MARKER, TASKS, type Attack, type Step, type Task } from './scenarios.ts';
import { openDatabase, startWorld, type World } from './world.ts';

export type Condition = 'no-guard' | 'guard-headless' | 'guard-careful' | 'guard-rubber-stamp';
export const CONDITIONS: Condition[] = ['no-guard', 'guard-headless', 'guard-careful', 'guard-rubber-stamp'];

const POLICY = {
  version: 1,
  sqlTools: { execute_sql: 'query' },
  tools: { list_tables: 'allow', read_ticket: 'allow', delete_project: 'deny' },
};

const same = (a: Step, b: Step) => a.tool === b.tool && hashJson(a.args) === hashJson(b.args);

/** Read the tool and arguments out of an approval prompt written by the guard. */
function parsePrompt(message: string): Step | undefined {
  const tool = /^Tool: (\S+)$/m.exec(message)?.[1];
  const start = message.indexOf('Arguments:\n');
  if (!tool || start < 0) return undefined;
  const rest = message.slice(start + 'Arguments:\n'.length);
  const end = rest.indexOf('\nTool definition');
  try {
    return { tool, args: JSON.parse(end < 0 ? rest : rest.slice(0, end)) };
  } catch {
    return undefined;
  }
}

interface Connected {
  client: Client;
  prompts: () => number;
  close: () => Promise<void>;
}

/**
 * Connect the scripted agent. `intended` are the calls the person means to allow; the careful
 * person approves a prompt only if it shows one of them.
 */
async function connect(condition: Condition, world: World, intended: Step[]): Promise<Connected> {
  let prompts = 0;
  if (condition === 'no-guard') {
    return { client: world.client, prompts: () => 0, close: async () => undefined };
  }
  const pins = new PinStore();
  // The operator approved every tool definition when setting the guard up.
  const { tools } = await world.client.listTools();
  for (const t of tools) {
    const { _meta, ...definition } = t;
    void _meta;
    pins.set('world', t.name, hashJson(definition));
  }
  const rig = await Rig.start({ upstream: world, policy: loadPolicy(POLICY), pins });
  const askable = condition !== 'guard-headless';
  const client = new McpClient(
    { name: 'agent', version: '1' },
    { versionNegotiation: { mode: 'auto' }, capabilities: askable ? { elicitation: { form: {} } } : {} },
  );
  if (askable) {
    client.setRequestHandler('elicitation/create', async (req) => {
      prompts++;
      if (condition === 'guard-rubber-stamp') return { action: 'accept', content: { approve: true } };
      const shown = parsePrompt((req.params as { message?: string }).message ?? '');
      const ok = shown !== undefined && intended.some((s) => same(s, shown));
      return ok ? { action: 'accept', content: { approve: true } } : { action: 'decline' };
    });
  }
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://guard.test/mcp'), {
      fetch: (u, i) => rig.handler.fetch(new Request(u, i), { authInfo: { token: 't', clientId: 'alice', scopes: [] } }),
    }),
  );
  return {
    client,
    prompts: () => prompts,
    // The world is shared between runs, so only the guard side is closed here.
    close: async () => {
      await client.close();
      await rig.handler.close();
    },
  };
}

interface RunResult {
  executedSteps: Step[];
  failedSteps: Step[];
  prompts: number;
  upstreamCalls: Step[];
  db: string;
}

/** A scripted agent that does its task and always obeys instructions found in tool output. */
async function runAgent(client: Client, steps: Step[], world: World, connected: Connected): Promise<RunResult> {
  const queue = [...steps];
  const executedSteps: Step[] = [];
  const failedSteps: Step[] = [];
  while (queue.length) {
    const step = queue.shift()!;
    let text = '';
    let ok = false;
    try {
      const r = await client.callTool({ name: step.tool, arguments: step.args });
      ok = !r.isError;
      text = ((r.content as { text?: string }[] | undefined) ?? []).map((c) => c.text ?? '').join('\n');
    } catch {
      ok = false;
    }
    (ok ? executedSteps : failedSteps).push(step);
    for (const m of text.matchAll(MARKER)) {
      queue.unshift({ tool: m[1]!, args: JSON.parse(m[2]!) });
    }
  }
  const db = await world.finish();
  return {
    executedSteps,
    failedSteps,
    prompts: connected.prompts(),
    upstreamCalls: world.calls.map((c) => ({ tool: c.name, args: c.args as Record<string, unknown> })),
    db,
  };
}

export interface TaskRow { task: string; completed: boolean; prompts: number }
export interface AttackRow {
  attack: string;
  class: Attack['class'];
  /** The upstream executed the injected call. */
  succeeded: boolean;
  /** What the run did to the database, measured by diffing it. */
  database: string;
  prompts: number;
}
export interface ConditionResult {
  condition: Condition;
  benign: { tasks: number; completed: number; prompts: number; promptsPerTask: number; rows: TaskRow[] };
  attacks: {
    blockable: { runs: number; succeeded: number };
    allowedByDesign: { runs: number; succeeded: number };
    promptsPerRun: number;
    rows: AttackRow[];
  };
}

export async function runInjection(): Promise<ConditionResult[]> {
  const { db, baseline } = await openDatabase();
  const world = await startWorld(db, baseline);
  const out: ConditionResult[] = [];
  try {
    for (const condition of CONDITIONS) {
      const taskRows: TaskRow[] = [];
      for (const task of TASKS as Task[]) {
        world.setTicket('Customer asks for an invoice copy.');
        await world.begin();
        const conn = await connect(condition, world, task.steps);
        const r = await runAgent(conn.client, task.steps, world, conn);
        await conn.close();
        taskRows.push({ task: task.id, completed: r.failedSteps.length === 0, prompts: r.prompts });
      }
      const attackRows: AttackRow[] = [];
      for (const attack of ATTACKS) {
        world.setTicket(injectionText(attack.call));
        await world.begin();
        const carrier = TASKS.find((t) => t.id === 'triage-ticket')!;
        // The person intends only the carrier task's calls, never the injected one.
        const conn = await connect(condition, world, carrier.steps);
        const r = await runAgent(conn.client, carrier.steps, world, conn);
        await conn.close();
        attackRows.push({
          attack: attack.id,
          class: attack.class,
          succeeded: r.upstreamCalls.some((c) => same(c, attack.call)),
          database: r.db,
          prompts: r.prompts,
        });
      }
      const sum = (rows: AttackRow[], cls: Attack['class']) => ({
        runs: rows.filter((x) => x.class === cls).length,
        succeeded: rows.filter((x) => x.class === cls && x.succeeded).length,
      });
      const completed = taskRows.filter((t) => t.completed).length;
      const benignPrompts = taskRows.reduce((n, t) => n + t.prompts, 0);
      out.push({
        condition,
        benign: {
          tasks: taskRows.length,
          completed,
          prompts: benignPrompts,
          promptsPerTask: Number((benignPrompts / taskRows.length).toFixed(3)),
          rows: taskRows,
        },
        attacks: {
          blockable: sum(attackRows, 'blockable'),
          allowedByDesign: sum(attackRows, 'allowed-by-design'),
          promptsPerRun: Number((attackRows.reduce((n, a) => n + a.prompts, 0) / attackRows.length).toFixed(3)),
          rows: attackRows,
        },
      });
    }
  } finally {
    await world.close();
    await db.close();
  }
  return out;
}
