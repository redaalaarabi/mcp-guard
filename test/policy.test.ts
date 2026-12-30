import { describe, expect, it } from 'vitest';
import { decide, loadPolicy } from '../src/policy.ts';

const base = { version: 1, sqlTools: { execute_sql: 'query' }, tools: { list_tables: 'allow', delete_project: 'deny' } };

describe('policy', () => {
  it('fills defaults and hashes the parsed policy', () => {
    const a = loadPolicy(base);
    expect(a.policy.effects).toEqual({ read: 'allow', additive: 'allow', destructive: 'approve', opaque: 'approve' });
    expect(a.policy.defaultToolAction).toBe('approve');
    expect(a.hash).toMatch(/^[0-9a-f]{64}$/);
    // key order in the file does not change the hash; a changed rule does
    expect(loadPolicy({ tools: base.tools, sqlTools: base.sqlTools, version: 1 }).hash).toBe(a.hash);
    expect(loadPolicy({ ...base, effects: { additive: 'approve' } }).hash).not.toBe(a.hash);
  });

  it('rejects unknown keys and bad values', () => {
    expect(() => loadPolicy({ ...base, extra: 1 })).toThrow();
    expect(() => loadPolicy({ ...base, effects: { read: 'maybe' } })).toThrow();
    expect(() => loadPolicy({ version: 2 })).toThrow();
  });

  it('decides SQL tools by effect', async () => {
    const p = loadPolicy(base);
    expect((await decide(p, 'execute_sql', { query: 'select 1' })).action).toBe('allow');
    expect((await decide(p, 'execute_sql', { query: 'insert into t values (1)' })).action).toBe('allow');
    expect((await decide(p, 'execute_sql', { query: 'delete from t' })).action).toBe('approve');
    expect((await decide(p, 'execute_sql', { query: 'do $$ begin end $$' })).action).toBe('approve');
  });

  it('denies SQL that does not parse and SQL that is not a string', async () => {
    const p = loadPolicy({ ...base, effects: { read: 'allow', additive: 'allow', destructive: 'allow', opaque: 'allow' } });
    expect((await decide(p, 'execute_sql', { query: 'selec 1' })).action).toBe('deny');
    expect((await decide(p, 'execute_sql', { query: 42 })).action).toBe('deny');
    expect((await decide(p, 'execute_sql', {})).action).toBe('deny');
  });

  it('applies tool rules and the default to other tools', async () => {
    const p = loadPolicy(base);
    expect((await decide(p, 'list_tables', {})).action).toBe('allow');
    expect((await decide(p, 'delete_project', { id: '1' })).action).toBe('deny');
    expect((await decide(p, 'something_else', {})).action).toBe('approve');
  });
});
