import { PGlite } from '@electric-sql/pglite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { classify } from '../src/classifier.ts';
import { FIXTURE_SQL } from './effects/fixture.ts';
import { diffSnapshots, takeSnapshot } from './effects/snapshot.ts';

/**
 * Statements the classifier lets through without asking because Postgres semantics guarantee,
 * whatever the data or the other objects in the database, that they remove and overwrite nothing
 * and call nothing new: keywords that use operators already allowed, and functions the grammar
 * itself writes as pg_catalog.name, which can only resolve to the built-in. Each runs in PGlite.
 */
const SAFE: [string, 'read' | 'additive'][] = [
  ['select * from users where id between 1 and 2', 'read'],
  ['select * from users where id not between 1 and 2', 'read'],
  ['select * from users where id between symmetric 2 and 1', 'read'],
  ['select * from users where id not between symmetric 2 and 1', 'read'],
  ["select * from users where name similar to 'a%'", 'read'],
  ["select * from users where name not similar to 'a!%' escape '!'", 'read'],
  ["select * from users where name like 'a!%' escape '!'", 'read'],
  ['select normalize(name), name is normalized, name is not nfc normalized from users', 'read'],
  ["alter type mood add value 'angry'", 'additive'],
  ["alter type mood add value 'calm' before 'ok'", 'additive'],
  ["alter type mood add value if not exists 'sad'", 'additive'],
];

/**
 * Close relatives that must still ask. An unqualified function name is not added to the allowlist
 * just because the built-in is harmless: a user function of the same name with another signature
 * would then run without a prompt.
 */
const STILL_ASKS = [
  "alter type mood rename value 'ok' to 'fine'",
  'delete from items where id between 1 and 2',
  'delete from items where false',
  'update items set qty = qty where id = 999',
  'drop table if exists nothere',
  'select * from users where id between f_wipe() and 2',
  'select * from users where name similar to f_add(1, 2)::text',
  "select similar_to_escape('a')",
  "select like_escape('a', '!')",
  "select starts_with(name, 'a') from users",
  'select gcd(1, 2)',
  "select query_to_xml('select 1', true, true, '')",
];

let db: PGlite;
beforeAll(async () => {
  db = new PGlite();
  await db.exec(FIXTURE_SQL);
});
afterAll(() => db.close());

describe('prompts removed only where Postgres guarantees safety', () => {
  it.each(SAFE)('%s', async (sql, effect) => {
    expect((await classify(sql)).effect).toBe(effect);
    await db.exec('BEGIN');
    try {
      const before = await takeSnapshot(db);
      await db.exec(sql);
      const { observed } = diffSnapshots(before, await takeSnapshot(db));
      expect(observed === 'none' || (effect === 'additive' && observed === 'additive')).toBe(true);
    } finally {
      await db.exec('ROLLBACK');
    }
  });

  it.each(STILL_ASKS)('still asks: %s', async (sql) => {
    expect(['destructive', 'opaque']).toContain((await classify(sql)).effect);
  });
});
