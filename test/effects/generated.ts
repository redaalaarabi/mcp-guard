import * as fc from 'fast-check';
import type { CorpusEntry } from './corpus.ts';

interface Tbl {
  name: string;
  cols: { name: string; kind: 'int' | 'text' }[];
}

const T: Tbl[] = [
  { name: 'items', cols: [{ name: 'id', kind: 'int' }, { name: 'qty', kind: 'int' }, { name: 'note', kind: 'text' }] },
  { name: 'staging', cols: [{ name: 'id', kind: 'int' }, { name: 'qty', kind: 'int' }, { name: 'note', kind: 'text' }] },
  { name: 'café', cols: [{ name: 'id', kind: 'int' }, { name: 'x', kind: 'int' }] },
  { name: 'a$b', cols: [{ name: 'id', kind: 'int' }, { name: 'x', kind: 'int' }] },
  { name: '"Ünïcode"', cols: [{ name: 'id', kind: 'int' }, { name: '"naïve_col"', kind: 'text' }] },
  { name: 'orders', cols: [{ name: 'id', kind: 'int' }, { name: 'user_id', kind: 'int' }, { name: 'total', kind: 'int' }, { name: 'status', kind: 'text' }] },
  { name: 'audit_log', cols: [{ name: 'id', kind: 'int' }, { name: 'msg', kind: 'text' }] },
  { name: 'app.settings', cols: [{ name: 'key', kind: 'text' }, { name: 'value', kind: 'text' }] },
];

const table = fc.constantFrom(...T);
const lit = (kind: 'int' | 'text') => (kind === 'int' ? fc.integer({ min: 0, max: 9 }).map(String) : fc.constantFrom("'a'", "'b'", "'x'", 'NULL'));

const predicate = (t: Tbl): fc.Arbitrary<string> => {
  const col = fc.constantFrom(...t.cols);
  const simple = col.chain((c) =>
    fc.oneof(
      lit(c.kind).map((l) => `${c.name} = ${l === 'NULL' ? "'a'" : l}`),
      fc.constant(`${c.name} IS NULL`),
      fc.constant(`${c.name} IS NOT NULL`),
    ),
  );
  return fc.oneof(
    simple,
    fc.constant('true'),
    fc.constant('false'),
    fc.tuple(simple, fc.constantFrom('AND', 'OR'), simple).map(([a, o, b]) => `(${a} ${o} ${b})`),
    simple.map((p) => `NOT (${p})`),
    fc.constantFrom(...T).map((o) => `EXISTS (SELECT 1 FROM ${o.name})`),
    fc.constantFrom(...T.filter((o) => o.cols[0]!.kind === t.cols[0]!.kind)).map(
      (o) => `${t.cols[0]!.name} IN (SELECT ${o.cols[0]!.name} FROM ${o.name})`,
    ),
  );
};

const where = (t: Tbl): fc.Arbitrary<string> =>
  fc.oneof({ weight: 1, arbitrary: fc.constant('') }, { weight: 3, arbitrary: predicate(t).map((p) => ` WHERE ${p}`) });

const returning = fc.constantFrom('', '', ' RETURNING *');

const selectStmt: fc.Arbitrary<string> = table.chain((t) =>
  fc.tuple(where(t), fc.constantFrom('*', t.cols[0]!.name, 'count(*)', 'lower(' + t.cols[0]!.name + '::text)', 'now()')).map(
    ([w, proj]) => `SELECT ${proj} FROM ${t.name}${w}`,
  ),
);

const insertStmt: fc.Arbitrary<string> = table.chain((t) => {
  const ic = t.cols[0]!;
  const val = (n: number) => (ic.kind === 'int' ? String(n) : `'g${n}'`);
  const conflict = fc.constantFrom(
    '',
    ' ON CONFLICT DO NOTHING',
    t.name === 'items' ? ' ON CONFLICT (id) DO UPDATE SET qty = EXCLUDED.qty' : '',
    t.name === 'items' ? ' ON CONFLICT (id) DO NOTHING' : '',
  );
  return fc.tuple(fc.integer({ min: 500, max: 600 }), conflict, returning, fc.boolean()).map(([n, c, r, fromSelect]) =>
    fromSelect
      ? `INSERT INTO ${t.name} (${ic.name}) SELECT ${val(n)} FROM ${t.name} LIMIT 1${c}${r}`
      : `INSERT INTO ${t.name} (${ic.name}) VALUES (${val(n)})${c}${r}`,
  );
});

const updateStmt: fc.Arbitrary<string> = table.chain((t) => {
  const c = t.cols[t.cols.length - 1]!;
  return fc.tuple(lit(c.kind), where(t), returning).map(([l, w, r]) => `UPDATE ${t.name} SET ${c.name} = ${l}${w}${r}`);
});

const deleteStmt: fc.Arbitrary<string> = table.chain((t) =>
  fc.tuple(where(t), returning).map(([w, r]) => `DELETE FROM ${t.name}${w}${r}`),
);

const mergeStmt: fc.Arbitrary<string> = fc
  .subarray(
      [
        'WHEN MATCHED THEN DELETE',
        'WHEN MATCHED THEN UPDATE SET qty = s.qty',
        'WHEN MATCHED THEN DO NOTHING',
        'WHEN MATCHED AND s.qty > 5 THEN DELETE',
        'WHEN NOT MATCHED THEN INSERT VALUES (s.id, s.qty, s.note)',
        'WHEN NOT MATCHED THEN DO NOTHING',
      ],
      { minLength: 1, maxLength: 3 },
  )
  // Postgres rejects a second clause of the same kind after an unconditional one.
  .filter((w) => w.filter((c) => c.includes('WHEN MATCHED')).length <= 1 && w.filter((c) => c.includes('NOT MATCHED')).length <= 1)
  .map((whens) => {
    return `MERGE INTO items t USING staging s ON t.id = s.id ${whens.join(' ')}`;
  });

const dml = fc.oneof(insertStmt, updateStmt, deleteStmt);

const cteStmt: fc.Arbitrary<string> = fc.oneof(
  fc.tuple(dml.filter((s) => !s.includes('RETURNING')), selectStmt).map(([d]) => `WITH x AS (${d} RETURNING 1 AS one) SELECT * FROM x`),
  fc.tuple(selectStmt, dml).map(([s, d]) => `WITH x AS (${s}) ${d}`),
  fc.tuple(selectStmt, selectStmt).map(([a, b]) => `WITH x AS (${a}), y AS (${b}) SELECT 1 FROM x, y`),
  fc.tuple(deleteStmt.filter((s) => !s.includes('RETURNING')), insertStmt).map(([d, i]) => `WITH x AS (${d} RETURNING 1 AS one) ${i}`),
  selectStmt.map((s) => `SELECT * FROM (${s}) sub`),
);

const alterCmd = (t: Tbl): fc.Arbitrary<string[]> => {
  const drops = t.cols.slice(1).map((c) => `DROP COLUMN ${c.name}`);
  const options = [
    `ADD COLUMN gen1 int`,
    `ADD COLUMN IF NOT EXISTS gen2 text DEFAULT 'a'`,
    `ADD CONSTRAINT gen_chk CHECK (true)`,
    ...drops,
    `ALTER COLUMN ${t.cols[0]!.name} SET NOT NULL`,
    `ALTER COLUMN ${t.cols[t.cols.length - 1]!.name} DROP NOT NULL`,
    `ALTER COLUMN ${t.cols[t.cols.length - 1]!.name} TYPE text`,
    `RENAME COLUMN ${t.cols[t.cols.length - 1]!.name} TO renamed`,
    'DISABLE ROW LEVEL SECURITY',
  ].filter((o) => !o.startsWith('RENAME'));
  const dropped = (cmds: string[]) => cmds.filter((c) => c.startsWith('DROP COLUMN')).map((c) => c.slice('DROP COLUMN '.length));
  return fc
    .subarray(options, { minLength: 1, maxLength: 3 })
    // Drop a column and then alter the same column is an error in Postgres; skip those combinations.
    .filter((cmds) => dropped(cmds).every((col) => cmds.filter((c) => c.includes(col)).length === 1));
};
const alterStmt: fc.Arbitrary<string> = table.chain((t) =>
  fc.tuple(alterCmd(t), fc.constantFrom('', ' ')).map(([cmds]) => `ALTER TABLE ${t.name} ${cmds.join(', ')}`),
);

const dropStmt: fc.Arbitrary<string> = fc.oneof(
  table.chain((t) => fc.constantFrom(`DROP TABLE ${t.name}`, `DROP TABLE IF EXISTS ${t.name} CASCADE`, `TRUNCATE ${t.name}`, `TRUNCATE TABLE ${t.name} CASCADE`)),
  fc.constantFrom('DROP VIEW v_orders', 'DROP INDEX orders_status_idx', 'DROP TYPE mood', 'DROP SEQUENCE seq1', 'DROP MATERIALIZED VIEW mv_totals', 'DROP SCHEMA app CASCADE'),
);

const createStmt: fc.Arbitrary<string> = fc.oneof(
  fc.integer({ min: 1, max: 9 }).map((n) => `CREATE TABLE gen_${n} (a int)`),
  table.map((t) => `CREATE TABLE gen_copy AS SELECT * FROM ${t.name}`),
  table.map((t) => `CREATE VIEW gen_v AS SELECT * FROM ${t.name}`),
  table.map((t) => `CREATE INDEX gen_i ON ${t.name} (${t.cols[0]!.name})`),
  fc.integer({ min: 1, max: 3 }).map((n) => `CREATE OR REPLACE VIEW v_orders AS SELECT o.id, u.name, o.total FROM orders o JOIN users u ON u.id = o.user_id LIMIT ${n}`),
);

/** Cosmetic changes that must not change the verdict: comments, line breaks, trailing semicolons. */
const mutate = (sql: string, style: number): string => {
  switch (style) {
    case 1:
      return sql.replace(/ /g, ' /* c */ ');
    case 2:
      return sql.replace(/ /g, '\n  ');
    case 3:
      return sql + ';';
    case 4:
      return `-- lead\n${sql} -- tail`;
    default:
      return sql;
  }
};

const statement = fc
  .tuple(
    fc.oneof(
      { weight: 3, arbitrary: selectStmt },
      { weight: 3, arbitrary: insertStmt },
      { weight: 3, arbitrary: updateStmt },
      { weight: 3, arbitrary: deleteStmt },
      { weight: 2, arbitrary: mergeStmt },
      { weight: 3, arbitrary: cteStmt },
      { weight: 3, arbitrary: alterStmt },
      { weight: 2, arbitrary: dropStmt },
      { weight: 2, arbitrary: createStmt },
    ),
    fc.integer({ min: 0, max: 4 }),
  )
  .map(([s, style]) => mutate(s, style));

export const GENERATED_SEED = 20261230;
export const GENERATED_COUNT = 320;

export async function generatedCorpus(): Promise<CorpusEntry[]> {
  const seen = new Set<string>();
  const out: string[] = [];
  // Draw until we have GENERATED_COUNT distinct statements. Same seed gives the same list.
  const samples = await fc.sample(statement, { numRuns: GENERATED_COUNT * 3, seed: GENERATED_SEED });
  for (const s of samples) {
    if (!seen.has(s) && out.length < GENERATED_COUNT) {
      seen.add(s);
      out.push(s);
    }
  }
  return out.map((sql, i) => ({ id: `gen-${String(i + 1).padStart(3, '0')}`, source: 'generated' as const, sql, run: true }));
}
