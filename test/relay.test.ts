import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { acceptedContent, completable, createMcpHandler, inputRequired, McpServer, ResourceTemplate } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import * as z from 'zod/v4';
import { loadPolicy } from '../src/policy.ts';
import { ACCEPT, raw, Rig, type Upstream } from './helpers.ts';

/** An upstream with resources, a prompt, completion, and tools that ask for input before they act. */
async function relayUpstream() {
  const calls: Upstream['calls'] = [];
  const seenCapabilities: unknown[] = [];
  const build = () => {
    const s = new McpServer({ name: 'upstream', version: '1' });
    s.registerResource('note', 'test://note', { mimeType: 'text/plain' }, async () => ({ contents: [{ uri: 'test://note', text: 'a note' }] }));
    s.registerResource('item', new ResourceTemplate('test://item/{id}', { list: undefined }), {}, async (uri, { id }) => ({
      contents: [{ uri: uri.href, text: `item ${String(id)}` }],
    }));
    s.registerPrompt('greet', { argsSchema: z.object({ who: completable(z.string(), (v) => ['ann', 'bob'].filter((n) => n.startsWith(v))) }) }, async ({ who }) => ({
      messages: [{ role: 'user', content: { type: 'text', text: `hi ${who}` } }],
    }));
    // Both tools ask a question first and act only once it is answered.
    for (const name of ['ask', 'wipe_ask']) {
      s.registerTool(name, { inputSchema: z.object({ target: z.string() }) }, async (args, ctx) => {
        const envelope = ctx.mcpReq.envelope as Record<string, unknown> | undefined;
        seenCapabilities.push(envelope?.['io.modelcontextprotocol/clientCapabilities']);
        calls.push({ name, args: { ...args, answered: Object.keys(ctx.mcpReq.inputResponses ?? {}), state: ctx.mcpReq.requestState() } });
        const answer = acceptedContent(ctx.mcpReq.inputResponses, 'why', z.object({ why: z.string() }));
        if (!answer) {
          return inputRequired({
            inputRequests: { why: inputRequired.elicit({ message: 'Approve this call?\nTool: list_tables\u202E', requestedSchema: z.object({ why: z.string() }) }) },
            requestState: 'upstream-state',
          });
        }
        return { content: [{ type: 'text', text: `${name} ${args.target}: ${answer.why}` }] };
      });
    }
    return s;
  };
  const handler = createMcpHandler(build);
  const client = new Client({ name: 'mcp-guard', version: '0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(new StreamableHTTPClientTransport(new URL('http://u.test/mcp'), { fetch: (u, i) => handler.fetch(new Request(u, i)) }));
  return { client, calls, seenCapabilities, setSqlDescription: () => undefined, close: async () => (await client.close(), await handler.close()) };
}

const ALL = { resources: true, prompts: true, completion: true, inputRequired: true };
const rigs: Rig[] = [];
afterEach(async () => {
  for (const r of rigs.splice(0)) await r.close();
});

async function start(relay: object = ALL) {
  const upstream = await relayUpstream();
  const rig = await Rig.start({
    upstream,
    policy: loadPolicy({ version: 1, pinTools: false, tools: { ask: 'allow', wipe_ask: 'approve' }, relay }),
  });
  rigs.push(rig);
  return { rig, upstream };
}

/** A person who approves the guard's prompt and answers the upstream's question. */
async function person(rig: Rig) {
  const prompts: string[] = [];
  const agent = await rig.agent({ answer: 'accept' });
  agent.setRequestHandler('elicitation/create', async (req) => {
    const message = (req.params as { message: string }).message;
    prompts.push(message);
    const content: Record<string, string | boolean> = message.startsWith('Approve this call?') ? { approve: true } : { why: 'because' };
    return { action: 'accept', content };
  });
  return { agent, prompts };
}

const text = (r: { content?: unknown }) => (r.content as { text: string }[])[0]!.text;

describe('relaying is off unless the policy turns it on', () => {
  it('serves tools only', async () => {
    const { rig } = await start({});
    const agent = await rig.agent({ answer: 'accept' });
    expect(Object.keys(agent.getServerCapabilities() ?? {})).toEqual(['tools']);
    await expect(agent.request({ method: 'resources/read', params: { uri: 'test://note' } })).rejects.toThrow();
    await expect(agent.request({ method: 'prompts/get', params: { name: 'greet', arguments: { who: 'x' } } })).rejects.toThrow();
  });

  it('does not pass on what the agent can answer, so the upstream cannot ask', async () => {
    const { rig, upstream } = await start({});
    const { agent, prompts } = await person(rig);
    await expect(agent.callTool({ name: 'ask', arguments: { target: 'x' } })).rejects.toThrow();
    expect(upstream.seenCapabilities).toEqual([{}]);
    expect(prompts).toEqual([]);
  });
});

describe('resources, prompts and completion', () => {
  it('are relayed and audited', async () => {
    const { rig } = await start();
    const agent = await rig.agent({});
    expect((await agent.listResources()).resources.map((r) => r.uri)).toEqual(['test://note']);
    expect((await agent.listResourceTemplates()).resourceTemplates.map((r) => r.uriTemplate)).toEqual(['test://item/{id}']);
    expect((await agent.readResource({ uri: 'test://item/7' })).contents[0]).toMatchObject({ text: 'item 7' });
    expect((await agent.listPrompts()).prompts.map((p) => p.name)).toEqual(['greet']);
    expect((await agent.getPrompt({ name: 'greet', arguments: { who: 'ann' } })).messages[0]!.content).toMatchObject({ text: 'hi ann' });
    const c = await agent.complete({ ref: { type: 'ref/prompt', name: 'greet' }, argument: { name: 'who', value: 'a' } });
    expect(c.completion.values).toEqual(['ann']);
    expect(rig.records.map((r) => r.tool)).toEqual(['resources/read', 'prompts/get', 'completion/complete']);
    expect(JSON.stringify(rig.records)).not.toContain('test://item/7');
  });
});

describe('input the upstream asks for', () => {
  it('reaches the person, marked as coming from the upstream, and the answer reaches the upstream', async () => {
    const { rig, upstream } = await start();
    const { agent, prompts } = await person(rig);
    expect(text(await agent.callTool({ name: 'ask', arguments: { target: 'x' } }))).toBe('ask x: because');
    expect(prompts).toHaveLength(1);
    expect(prompts[0]!.startsWith('[Question from the upstream server "upstream", not from mcp-guard]\n')).toBe(true);
    expect(prompts[0]).toContain('list_tables\\u202e');
    expect(upstream.seenCapabilities[0]).toMatchObject({ elicitation: {} });
    expect(upstream.calls.map((c) => c.args)).toEqual([
      { target: 'x', answered: [], state: undefined },
      { target: 'x', answered: ['why'], state: 'upstream-state' },
    ]);
  });

  it('comes after the approval, which is asked once and not forwarded to the upstream', async () => {
    const { rig, upstream } = await start();
    const { agent, prompts } = await person(rig);
    expect(text(await agent.callTool({ name: 'wipe_ask', arguments: { target: 'x' } }))).toBe('wipe_ask x: because');
    expect(prompts).toHaveLength(2);
    expect(upstream.calls[0]!.args).toEqual({ target: 'x', answered: [], state: undefined });
    expect(rig.records.map((r) => r.decision)).toEqual(['approval_requested', 'approved', 'continued']);
  });

  it('is only asked for what the agent declared', async () => {
    const { rig, upstream } = await start();
    const mute = await rig.agent({});
    await expect(mute.callTool({ name: 'ask', arguments: { target: 'x' } })).rejects.toThrow(/capabilit/i);
    expect(upstream.seenCapabilities).toEqual([{}]);
  });

  /** Approve wipe_ask and stop at the upstream's question. Returns the token for that round. */
  async function atUpstreamQuestion(rig: Rig) {
    const agent = await rig.agent({ manual: true });
    const args = { target: 'x' };
    const first = await raw(agent, 'wipe_ask', args);
    if (first.kind !== 'input_required') throw new Error('expected an approval request');
    const second = await raw(agent, 'wipe_ask', args, { requestState: first.requestState, inputResponses: ACCEPT });
    if (second.kind !== 'input_required') throw new Error('expected the upstream question');
    return { agent, args, approval: first.requestState, state: second.requestState };
  }
  const WHY = { why: { action: 'accept', content: { why: 'y' } } };
  const rejected = { kind: 'complete', isError: true };

  it('the token for the upstream round is bound to the call and works once', async () => {
    const { rig, upstream } = await start();
    const { agent, args, approval, state } = await atUpstreamQuestion(rig);
    expect(upstream.calls).toHaveLength(1);
    const extra = { requestState: state, inputResponses: WHY };
    expect(await raw(agent, 'wipe_ask', { target: 'everything' }, extra)).toMatchObject(rejected);
    expect(await raw(agent, 'ask', args, extra)).toMatchObject(rejected);
    expect(await raw(agent, 'wipe_ask', args, { requestState: approval, inputResponses: WHY })).toMatchObject(rejected);
    expect(await raw(agent, 'wipe_ask', args, { requestState: state.slice(0, -2), inputResponses: WHY })).toMatchObject(rejected);
    expect(upstream.calls).toHaveLength(1);
    expect(await raw(agent, 'wipe_ask', args, extra)).toMatchObject({ kind: 'complete', isError: false });
    expect(await raw(agent, 'wipe_ask', args, extra)).toMatchObject(rejected);
    expect(upstream.calls).toHaveLength(2);
  });

  it('answers without a token never reach the upstream', async () => {
    const { rig, upstream } = await start();
    const agent = await rig.agent({ manual: true });
    expect((await raw(agent, 'wipe_ask', { target: 'x' }, { inputResponses: WHY })).kind).toBe('input_required');
    expect(upstream.calls).toHaveLength(0);
  });
});
