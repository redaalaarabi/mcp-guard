import { describe, expect, it } from 'vitest';
import { classify } from '../src/classifier.ts';

const effect = async (sql: string) => (await classify(sql)).effect;

describe('issue reproductions (supabase/mcp)', () => {
  it('#796 two-column ALTER TABLE drop is destructive', async () => {
    expect(await effect('ALTER TABLE t DROP COLUMN a, DROP COLUMN b')).toBe('destructive');
  });
  it('#795 UPDATE without WHERE on a name with an accent is destructive', async () => {
    expect(await effect('UPDATE café SET x = 1')).toBe('destructive');
  });
  it('#795 UPDATE without WHERE on a name with $ is destructive', async () => {
    expect(await effect('UPDATE a$b SET x = 1')).toBe('destructive');
  });
  it('#532 MERGE with WHEN MATCHED THEN DELETE is destructive', async () => {
    expect(
      await effect('MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE'),
    ).toBe('destructive');
  });
});

describe('effects', () => {
  it.each([
    ['SELECT 1', 'read'],
    ['SELECT lower(name) FROM users WHERE id = 1', 'read'],
    ['INSERT INTO t (a) VALUES (1)', 'additive'],
    ['INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO NOTHING', 'additive'],
    ['INSERT INTO t (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2', 'destructive'],
    ['DELETE FROM t WHERE id = 1', 'destructive'],
    ['TRUNCATE t', 'destructive'],
    ['DROP TABLE t', 'destructive'],
    ['CREATE TABLE n (a int)', 'additive'],
    ['ALTER TABLE t ADD COLUMN z int', 'additive'],
    ['WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d', 'destructive'],
    ['SELECT * FROM t WHERE id IN (SELECT id FROM generate_series(1, 3) id)', 'read'],
    ['DO $$ BEGIN PERFORM 1; END $$', 'opaque'],
    ['CALL p()', 'opaque'],
    ['EXECUTE s', 'opaque'],
    ['SELECT pg_sleep(1)', 'opaque'],
    ['SELECT some_user_function(1)', 'opaque'],
    ['SELECT nextval(\'s\')', 'opaque'],
    ['EXPLAIN SELECT 1', 'read'],
    ['EXPLAIN ANALYZE DELETE FROM t', 'destructive'],
  ])('%s -> %s', async (sql, expected) => {
    expect(await effect(sql)).toBe(expected);
  });

  it('takes the worst effect across statements', async () => {
    expect(await effect('SELECT 1; DELETE FROM t; SELECT 2')).toBe('destructive');
  });

  it('denies input that does not parse', async () => {
    const r = await classify('SELEC 1');
    expect(r.effect).toBe('deny');
    expect(r.statements).toEqual([]);
  });
});
