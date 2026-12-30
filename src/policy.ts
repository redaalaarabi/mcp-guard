import { readFileSync } from 'node:fs';
import * as z from 'zod/v4';
import { classify, type Classification, type Effect } from './classifier.ts';
import { hashJson } from './canonical.ts';

const Action = z.enum(['allow', 'approve', 'deny']);
export type Action = z.infer<typeof Action>;

export const PolicySchema = z.strictObject({
  version: z.literal(1),
  /** Tools that take SQL, mapped to the name of the argument that holds it. */
  sqlTools: z.record(z.string(), z.string()).default({}),
  /** What to do with each effect class for SQL tools. Input that does not parse is always denied. */
  effects: z
    .strictObject({
      read: Action.default('allow'),
      additive: Action.default('allow'),
      destructive: Action.default('approve'),
      opaque: Action.default('approve'),
    })
    .prefault({}),
  /** Per-tool action for tools that do not take SQL. */
  tools: z.record(z.string(), Action).default({}),
  /** Action for a tool that is neither in `sqlTools` nor in `tools`. */
  defaultToolAction: Action.default('approve'),
  /**
   * Require a person to approve each tool definition before its first call, and again whenever the
   * definition changes. The approval is part of the first call's approval prompt.
   */
  pinTools: z.boolean().default(true),
  /** How long an approval stays valid after it is requested. */
  approvalTtlSeconds: z.number().int().positive().max(3600).default(300),
});
export type Policy = z.infer<typeof PolicySchema>;

export interface LoadedPolicy {
  policy: Policy;
  /** SHA-256 of the canonical JSON of the parsed policy, defaults included. */
  hash: string;
}

export function loadPolicy(input: unknown): LoadedPolicy {
  const policy = PolicySchema.parse(input);
  return { policy, hash: hashJson(policy) };
}

export function loadPolicyFile(path: string): LoadedPolicy {
  return loadPolicy(JSON.parse(readFileSync(path, 'utf8')));
}

export interface Decision {
  action: Action;
  /** Set for SQL tools. */
  effect?: Effect | 'deny';
  reasons: string[];
  statements?: Classification['statements'];
}

export async function decide(
  { policy }: LoadedPolicy,
  tool: string,
  args: Record<string, unknown> | undefined,
): Promise<Decision> {
  const sqlArg = policy.sqlTools[tool];
  if (sqlArg === undefined) {
    const action = policy.tools[tool] ?? policy.defaultToolAction;
    return { action, reasons: [policy.tools[tool] ? `tool rule: ${action}` : `default tool action: ${action}`] };
  }
  const sql = args?.[sqlArg];
  if (typeof sql !== 'string') {
    return { action: 'deny', effect: 'deny', reasons: [`argument "${sqlArg}" must be a string`] };
  }
  const c = await classify(sql);
  if (c.effect === 'deny') {
    return { action: 'deny', effect: 'deny', reasons: [`SQL does not parse: ${c.error ?? 'unknown error'}`], statements: [] };
  }
  const action = policy.effects[c.effect];
  const reasons = c.statements.flatMap((s) => s.reasons);
  return { action, effect: c.effect, reasons: reasons.length ? reasons : [`classified ${c.effect}`], statements: c.statements };
}
