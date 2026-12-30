import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
import { parse } from 'libpg-query';
import { describe, expect, it } from 'vitest';
import { GENERATED_COUNT, GENERATED_SEED } from './effects/generated.ts';
import { runBaseline } from './effects/baseline.ts';
import { fullCorpus, runEffects, summarize } from './effects/run.ts';

/** The parser and the database must speak the same Postgres grammar. Record what each one reports. */
async function versions() {
  const pkg = (name: string) => JSON.parse(readFileSync(`node_modules/${name}/package.json`, 'utf8')).version as string;
  const db = new PGlite();
  const server = (await db.query<{ server_version: string }>('show server_version')).rows[0]!.server_version;
  await db.close();
  const parserVersion = (await parse('select 1')).version; // PG_VERSION_NUM of the parser, e.g. 180006 = 18.6
  return {
    libpgQuery: pkg('libpg-query'),
    parserPostgresVersionNum: parserVersion,
    pglite: pkg('@electric-sql/pglite'),
    pgliteServerVersion: server,
  };
}

describe('effects suite: classifier against what Postgres does', () => {
  it('never calls a destructive statement read or additive', async () => {
    const corpus = await fullCorpus();
    expect(corpus.length).toBeGreaterThanOrEqual(500);
    const results = await runEffects(corpus);
    const summary = summarize(results);

    if (process.env.WRITE_RESULTS) {
      mkdirSync('results', { recursive: true });
      writeFileSync(
        'results/effects.json',
        JSON.stringify({ generator: { seed: GENERATED_SEED, count: GENERATED_COUNT }, versions: await versions(), summary }, null, 2) + '\n',
      );
      writeFileSync('results/effects-statements.json', JSON.stringify(results, null, 1) + '\n');
      writeFileSync('results/baseline.json', JSON.stringify(await runBaseline(results), null, 2) + '\n');
    }

    expect(summary.gate.violations).toEqual([]);
    expect(summary.readSafety.changedStatementsClassifiedRead).toBe(0);
    expect(summary.gate.destructiveStatements).toBeGreaterThan(0);
  });
});

describe('known limitation: side effects hidden in triggers', () => {
  it('an INSERT that fires a deleting trigger is classified additive but is destructive', async () => {
    const { PGlite } = await import('@electric-sql/pglite');
    const { classify } = await import('../src/classifier.ts');
    const { diffSnapshots, takeSnapshot } = await import('./effects/snapshot.ts');
    const db = new PGlite();
    await db.exec(`
      create table a(id int);
      create table b(id int);
      insert into b values (1), (2);
      create function wipe_b() returns trigger language plpgsql as $$ begin delete from b; return new; end $$;
      create trigger t after insert on a for each statement execute function wipe_b();
    `);
    const before = await takeSnapshot(db);
    const sql = 'INSERT INTO a VALUES (1)';
    await db.exec(sql);
    const diff = diffSnapshots(before, await takeSnapshot(db));
    expect((await classify(sql)).effect).toBe('additive');
    expect(diff.observed).toBe('destructive');
    await db.close();
  });
});
