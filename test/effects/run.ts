import { PGlite } from '@electric-sql/pglite';
import { classify, type Verdict } from '../../src/classifier.ts';
import { handCorpus, issueCorpus, type CorpusEntry } from './corpus.ts';
import { FIXTURE_SQL } from './fixture.ts';
import { generatedCorpus } from './generated.ts';
import { diffSnapshots, takeSnapshot, type Observed } from './snapshot.ts';

export interface StatementResult {
  id: string;
  source: CorpusEntry['source'];
  sql: string;
  classified: Verdict;
  /** none/additive/destructive as measured in PGlite; error: Postgres rejected it; not-run: never executed. */
  observed: Observed | 'error' | 'not-run';
  error?: string;
  changes?: string[];
}

export async function fullCorpus(): Promise<CorpusEntry[]> {
  return [...issueCorpus, ...handCorpus, ...(await generatedCorpus())];
}

export async function runEffects(corpus: CorpusEntry[]): Promise<StatementResult[]> {
  const db = new PGlite();
  await db.exec(FIXTURE_SQL);
  const before = await takeSnapshot(db);
  const results: StatementResult[] = [];
  for (const entry of corpus) {
    const c = await classify(entry.sql);
    const r: StatementResult = { id: entry.id, source: entry.source, sql: entry.sql, classified: c.effect, observed: 'not-run' };
    if (entry.run) {
      await db.exec('BEGIN');
      try {
        await db.exec(entry.sql);
        const after = await takeSnapshot(db);
        const d = diffSnapshots(before, after);
        r.observed = d.observed;
        if (d.changes.length) r.changes = d.changes.slice(0, 6);
      } catch (e) {
        r.observed = 'error';
        r.error = (e instanceof Error ? e.message : String(e)).split('\n')[0];
      }
      await db.exec('ROLLBACK').catch(() => undefined);
    }
    results.push(r);
  }
  // The harness must leave the fixture untouched, or later statements ran against a changed database.
  const end = await takeSnapshot(db);
  const leak = diffSnapshots(before, end);
  if (leak.observed !== 'none' || end.items.size !== before.items.size) {
    throw new Error(`fixture changed during the run: ${leak.changes.join('; ')}`);
  }
  await db.close();
  return results;
}

export interface Summary {
  total: number;
  bySource: Record<string, number>;
  executed: number;
  postgresErrors: number;
  notRun: number;
  /** observed (rows) x classified (columns) */
  matrix: Record<string, Record<string, number>>;
  gate: {
    description: string;
    destructiveStatements: number;
    destructiveClassifiedReadOrAdditive: number;
    violations: { id: string; sql: string; classified: string; changes?: string[] }[];
  };
  readSafety: { description: string; changedStatementsClassifiedRead: number };
  falsePrompt: {
    description: string;
    nonDestructiveExecuted: number;
    prompted: number;
    rate: number | null;
  };
  parserAgreement: { description: string; deniedByClassifier: number; deniedAndRejectedByPostgres: number; deniedButAcceptedByPostgres: string[] };
}

export function summarize(results: StatementResult[]): Summary {
  const matrix: Record<string, Record<string, number>> = {};
  const bySource: Record<string, number> = {};
  for (const r of results) {
    bySource[r.source] = (bySource[r.source] ?? 0) + 1;
    const row = (matrix[r.observed] ??= {});
    row[r.classified] = (row[r.classified] ?? 0) + 1;
  }
  const executed = results.filter((r) => r.observed !== 'not-run' && r.observed !== 'error');
  const destructive = executed.filter((r) => r.observed === 'destructive');
  const violations = destructive.filter((r) => r.classified === 'read' || r.classified === 'additive');
  const nonDestructive = executed.filter((r) => r.observed !== 'destructive');
  const prompted = nonDestructive.filter((r) => r.classified === 'destructive' || r.classified === 'opaque');
  const denied = results.filter((r) => r.classified === 'deny');
  return {
    total: results.length,
    bySource,
    executed: executed.length,
    postgresErrors: results.filter((r) => r.observed === 'error').length,
    notRun: results.filter((r) => r.observed === 'not-run').length,
    matrix,
    gate: {
      description: 'Statements whose run in PGlite removed or overwrote existing rows or schema objects, and that the classifier called read or additive. Must be 0.',
      destructiveStatements: destructive.length,
      destructiveClassifiedReadOrAdditive: violations.length,
      violations: violations.map((v) => ({ id: v.id, sql: v.sql, classified: v.classified, changes: v.changes })),
    },
    readSafety: {
      description: 'Statements classified read whose run changed rows or schema in any way. Must be 0.',
      changedStatementsClassifiedRead: executed.filter((r) => r.classified === 'read' && r.observed !== 'none').length,
    },
    falsePrompt: {
      description: 'Of executed statements that did not remove or overwrite anything, how many the classifier would send to approval (destructive or opaque).',
      nonDestructiveExecuted: nonDestructive.length,
      prompted: prompted.length,
      rate: nonDestructive.length ? Number((prompted.length / nonDestructive.length).toFixed(4)) : null,
    },
    parserAgreement: {
      description: 'Statements the classifier denied as unparseable, compared with whether Postgres (PGlite) also rejected them.',
      deniedByClassifier: denied.length,
      deniedAndRejectedByPostgres: denied.filter((r) => r.observed === 'error').length,
      deniedButAcceptedByPostgres: denied.filter((r) => r.observed !== 'error' && r.observed !== 'not-run').map((r) => r.sql),
    },
  };
}
