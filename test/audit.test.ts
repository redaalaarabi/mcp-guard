import { describe, expect, it } from 'vitest';
import { AuditLog, redact } from '../src/audit.ts';

describe('audit log', () => {
  const rec = { user: 'u', server: 's', tool: 't', decision: 'allow', reasons: [], policyHash: 'p', argsHash: 'a' };

  it('redacts argument values but keeps keys and shape', () => {
    expect(redact({ query: 'select secret', n: 3, nested: { a: [1, 'x'], ok: true }, none: null })).toEqual({
      query: '[redacted string]',
      n: '[redacted number]',
      nested: { a: ['[redacted number]', '[redacted string]'], ok: '[redacted boolean]' },
      none: null,
    });
  });

  it('writes one JSON line per record and redacts by default', () => {
    const lines: string[] = [];
    const log = new AuditLog((l) => lines.push(l));
    log.record({ ...rec, args: { query: 'select secret' } });
    log.record({ ...rec, decision: 'deny' });
    expect(lines).toHaveLength(2);
    const first = JSON.parse(lines[0]!);
    expect(first.args).toEqual({ query: '[redacted string]' });
    expect(lines[0]).not.toContain('secret');
    expect(first.ts).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(JSON.parse(lines[1]!).decision).toBe('deny');
  });

  it('writes values only when asked', () => {
    const lines: string[] = [];
    new AuditLog((l) => lines.push(l), { includeArgs: true }).record({ ...rec, args: { query: 'select 1' } });
    expect(JSON.parse(lines[0]!).args).toEqual({ query: 'select 1' });
  });
});
