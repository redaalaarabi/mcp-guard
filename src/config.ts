import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import * as z from 'zod/v4';
import { ApprovalService, FileNonceStore, MemoryNonceStore, parseKey } from './approval.ts';
import { randomBytes } from 'node:crypto';
import { AuditLog, fileSink } from './audit.ts';
import { Guard } from './guard.ts';
import { PinStore } from './pins.ts';
import { loadPolicy, PolicySchema } from './policy.ts';

const ConfigSchema = z.strictObject({
  upstream: z.union([
    z.strictObject({ command: z.string(), args: z.array(z.string()).default([]), env: z.record(z.string(), z.string()).optional() }),
    z.strictObject({ url: z.url() }),
  ]),
  /** The policy itself, or a path to a policy file relative to the config file. */
  policy: z.union([PolicySchema, z.string()]),
  /** JSONL audit file, relative to the config file. */
  auditLog: z.string(),
  /** Write argument values to the audit log. Default false: only their shape is written. */
  auditArguments: z.boolean().default(false),
  /** File that stores approved tool-definition hashes, relative to the config file. Default: kept in memory. */
  pinFile: z.string().optional(),
  /** Directory recording used approvals, relative to the config file. Used when MCP_GUARD_KEY is set. */
  approvalDir: z.string().default('.mcp-guard-approvals'),
  user: z.string().default('local'),
});
export type Config = z.infer<typeof ConfigSchema>;

export function readConfig(path: string): { config: Config; dir: string } {
  return { config: ConfigSchema.parse(JSON.parse(readFileSync(path, 'utf8'))), dir: dirname(resolve(path)) };
}

export async function guardFromConfig(path: string): Promise<{ guard: Guard; close: () => Promise<void> }> {
  const { config, dir } = readConfig(path);
  const policy = loadPolicy(
    typeof config.policy === 'string' ? JSON.parse(readFileSync(resolve(dir, config.policy), 'utf8')) : config.policy,
  );
  const upstream = new Client({ name: 'mcp-guard', version: '0.0.0' }, { versionNegotiation: { mode: 'auto' } });
  const transport =
    'url' in config.upstream
      ? new StreamableHTTPClientTransport(new URL(config.upstream.url))
      : new StdioClientTransport({
          command: config.upstream.command,
          args: config.upstream.args,
          env: config.upstream.env,
          stderr: 'inherit',
        });
  await upstream.connect(transport);
  const audit = new AuditLog(fileSink(resolve(dir, config.auditLog)), { includeArgs: config.auditArguments });
  // Without MCP_GUARD_KEY the key is random and pending approvals end with the process. With it they
  // survive a restart, so the record of used ones has to survive too.
  const configuredKey = process.env.MCP_GUARD_KEY;
  const approvals = new ApprovalService({
    key: configuredKey ? parseKey(configuredKey) : randomBytes(32),
    nonceStore: configuredKey ? new FileNonceStore(resolve(dir, config.approvalDir)) : new MemoryNonceStore(),
  });
  return { guard: new Guard({ upstream, policy, audit, approvals, pins: new PinStore(config.pinFile ? resolve(dir, config.pinFile) : undefined), user: config.user }), close: () => upstream.close() };
}
