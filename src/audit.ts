import { appendFileSync } from 'node:fs';

export interface AuditRecord {
  ts: string;
  user: string;
  server: string;
  tool: string;
  /** What the guard did with this call. */
  decision: string;
  effect?: string;
  reasons: string[];
  policyHash: string;
  toolHash?: string;
  argsHash: string;
  args?: unknown;
  statements?: { effect: string; reasons: string[] }[];
  detail?: string;
}

/** Replace every leaf value with its type, so keys and shape stay visible and values do not. */
export function redact(value: unknown): unknown {
  if (value === null) return null;
  if (Array.isArray(value)) return value.map(redact);
  if (typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as object).map(([k, v]) => [k, redact(v)]));
  }
  return `[redacted ${typeof value}]`;
}

export type Sink = (line: string) => void;

export const fileSink = (path: string): Sink => (line) => appendFileSync(path, line + '\n');

export class AuditLog {
  private readonly sink: Sink;
  private readonly includeArgs: boolean;

  /** `includeArgs: true` writes argument values. The default writes only their shape. */
  constructor(sink: Sink, options: { includeArgs?: boolean } = {}) {
    this.sink = sink;
    this.includeArgs = options.includeArgs ?? false;
  }

  record(rec: Omit<AuditRecord, 'ts' | 'args'> & { args?: unknown }): void {
    const out: AuditRecord = { ts: new Date().toISOString(), ...rec };
    if (rec.args !== undefined) out.args = this.includeArgs ? rec.args : redact(rec.args);
    this.sink(JSON.stringify(out));
  }
}
