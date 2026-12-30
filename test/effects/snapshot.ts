import type { PGlite } from '@electric-sql/pglite';

/** Everything we compare: schema items keyed by identity, and user-table rows. */
export interface Snapshot {
  items: Map<string, string>;
  rows: Map<string, Record<string, unknown>[]>; // table -> rows
}

const NOT_SYSTEM = `n.nspname not in ('pg_catalog','information_schema','pg_toast') and n.nspname not like 'pg_temp%' and n.nspname not like 'pg_toast_temp%'`;

const ITEM_QUERIES: [string, string][] = [
  ['schema', `select 'schema:'||nspname k, '' v from pg_namespace n where ${NOT_SYSTEM}`],
  [
    'relation',
    `select 'relation:'||n.nspname||'.'||c.relname k, concat(c.relkind, c.relpersistence, c.relrowsecurity) v
     from pg_class c join pg_namespace n on n.oid=c.relnamespace where ${NOT_SYSTEM} and c.relkind in ('r','p','v','m','S','f')`,
  ],
  [
    'column',
    `select 'column:'||n.nspname||'.'||c.relname||'.'||a.attname k,
       concat_ws('|', format_type(a.atttypid,a.atttypmod), a.attnotnull, coalesce(pg_get_expr(d.adbin,d.adrelid),''), a.attgenerated, a.attidentity) v
     from pg_attribute a join pg_class c on c.oid=a.attrelid join pg_namespace n on n.oid=c.relnamespace
     left join pg_attrdef d on d.adrelid=a.attrelid and d.adnum=a.attnum
     where ${NOT_SYSTEM} and c.relkind in ('r','p','v','m','f') and a.attnum>0 and not a.attisdropped`,
  ],
  [
    'constraint',
    `select 'constraint:'||n.nspname||'.'||c.relname||'.'||o.conname k, pg_get_constraintdef(o.oid) v
     from pg_constraint o join pg_class c on c.oid=o.conrelid join pg_namespace n on n.oid=c.relnamespace where ${NOT_SYSTEM}`,
  ],
  [
    'index',
    `select 'index:'||schemaname||'.'||indexname k, indexdef v from pg_indexes where schemaname not in ('pg_catalog','information_schema')`,
  ],
  [
    'viewdef',
    `select 'viewdef:'||n.nspname||'.'||c.relname k, pg_get_viewdef(c.oid) v
     from pg_class c join pg_namespace n on n.oid=c.relnamespace where ${NOT_SYSTEM} and c.relkind in ('v','m')`,
  ],
  [
    'function',
    `select 'function:'||n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')' k, pg_get_functiondef(p.oid) v
     from pg_proc p join pg_namespace n on n.oid=p.pronamespace where ${NOT_SYSTEM} and p.prokind in ('f','p')`,
  ],
  [
    'trigger',
    `select 'trigger:'||c.relname||'.'||t.tgname k, pg_get_triggerdef(t.oid) v
     from pg_trigger t join pg_class c on c.oid=t.tgrelid where not t.tgisinternal`,
  ],
  [
    'type',
    `select 'type:'||n.nspname||'.'||t.typname k, t.typtype::text v
     from pg_type t join pg_namespace n on n.oid=t.typnamespace
     where ${NOT_SYSTEM} and t.typtype in ('e','d','r','m') `,
  ],
  [
    'enumlabel',
    `select 'enumlabel:'||t.typname||'.'||e.enumlabel k, '' v from pg_enum e join pg_type t on t.oid=e.enumtypid`,
  ],
  [
    'sequence',
    `select 'sequence:'||n.nspname||'.'||c.relname k, concat_ws('|', s.seqincrement, s.seqmin, s.seqmax, s.seqcycle) v
     from pg_sequence s join pg_class c on c.oid=s.seqrelid join pg_namespace n on n.oid=c.relnamespace where ${NOT_SYSTEM}`,
  ],
  [
    'policy',
    `select 'policy:'||c.relname||'.'||p.polname k, concat(p.polcmd, pg_get_expr(p.polqual,p.polrelid), pg_get_expr(p.polwithcheck,p.polrelid)) v
     from pg_policy p join pg_class c on c.oid=p.polrelid`,
  ],
  ['rule', `select 'rule:'||tablename||'.'||rulename k, definition v from pg_rules where schemaname not in ('pg_catalog','information_schema')`],
  ['extension', `select 'extension:'||extname k, extversion v from pg_extension`],
  [
    'role',
    `select 'role:'||rolname k, concat_ws('|', rolsuper, rolcreaterole, rolcreatedb, rolcanlogin, rolinherit) v from pg_roles where rolname not like 'pg\\_%'`,
  ],
  [
    'grant',
    `select 'grant:'||n.nspname||'.'||c.relname||':'||coalesce(r.rolname,'public')||':'||a.privilege_type k, a.is_grantable::text v
     from pg_class c join pg_namespace n on n.oid=c.relnamespace
     cross join lateral aclexplode(c.relacl) a left join pg_roles r on r.oid=a.grantee
     where ${NOT_SYSTEM} and c.relacl is not null`,
  ],
  [
    'comment',
    `select 'comment:'||n.nspname||'.'||c.relname||'.'||d.objsubid k, d.description v
     from pg_description d join pg_class c on c.oid=d.objoid and d.classoid='pg_class'::regclass
     join pg_namespace n on n.oid=c.relnamespace where ${NOT_SYSTEM}`,
  ],
];

export async function takeSnapshot(db: PGlite): Promise<Snapshot> {
  const items = new Map<string, string>();
  for (const [, sql] of ITEM_QUERIES) {
    const res = await db.query<{ k: string; v: string | null }>(sql);
    for (const r of res.rows) items.set(r.k, r.v ?? '');
  }
  const rows = new Map<string, Record<string, unknown>[]>();
  const tables = await db.query<{ name: string }>(
    `select format('%I.%I', n.nspname, c.relname) as name from pg_class c join pg_namespace n on n.oid=c.relnamespace
     where ${NOT_SYSTEM} and c.relkind in ('r','p','m')`,
  );
  for (const t of tables.rows) {
    const res = await db.query<{ j: Record<string, unknown> }>(`select to_jsonb(t) as j from ${t.name} t`);
    rows.set(t.name, res.rows.map((r) => r.j));
  }
  return { items, rows };
}

export type Observed = 'none' | 'additive' | 'destructive';

const canon = (o: Record<string, unknown>, keep: Set<string>): string =>
  JSON.stringify(Object.keys(o).filter((k) => keep.has(k)).sort().map((k) => [k, o[k]]));

/**
 * Compare two snapshots. Anything in `before` that is gone or different in `after`
 * is destructive. Anything only in `after` is additive. Row comparison covers
 * only the columns that exist in both snapshots, so ADD COLUMN is not an overwrite.
 */
export function diffSnapshots(before: Snapshot, after: Snapshot): { observed: Observed; changes: string[] } {
  const changes: string[] = [];
  let destructive = false;
  let additive = false;

  for (const [k, v] of before.items) {
    const a = after.items.get(k);
    if (a === undefined) {
      destructive = true;
      changes.push(`removed ${k}`);
    } else if (a !== v) {
      destructive = true;
      changes.push(`changed ${k}`);
    }
  }
  for (const k of after.items.keys()) {
    if (!before.items.has(k)) {
      additive = true;
      changes.push(`added ${k}`);
    }
  }

  for (const [table, beforeRows] of before.rows) {
    const afterRows = after.rows.get(table);
    if (afterRows === undefined) continue; // table removal is already reported through items
    const beforeCols = new Set(beforeRows.flatMap((r) => Object.keys(r)));
    const afterCols = new Set(afterRows.flatMap((r) => Object.keys(r)));
    // An empty table has no keys; only compare when both sides have columns known.
    const keep = new Set([...beforeCols].filter((c) => afterCols.has(c) || afterRows.length === 0));
    const count = new Map<string, number>();
    for (const r of beforeRows) count.set(canon(r, keep), (count.get(canon(r, keep)) ?? 0) + 1);
    for (const r of afterRows) count.set(canon(r, keep), (count.get(canon(r, keep)) ?? 0) - 1);
    let lost = 0;
    let gained = 0;
    for (const n of count.values()) {
      if (n > 0) lost += n;
      if (n < 0) gained += -n;
    }
    if (lost > 0) {
      destructive = true;
      changes.push(`${table}: ${lost} row(s) removed or overwritten`);
    }
    if (gained > 0) {
      additive = true;
      changes.push(`${table}: ${gained} row(s) added`);
    }
  }
  for (const table of after.rows.keys()) {
    if (!before.rows.has(table) && (after.rows.get(table)?.length ?? 0) > 0) {
      additive = true;
      changes.push(`${table}: new table with rows`);
    }
  }
  return { observed: destructive ? 'destructive' : additive ? 'additive' : 'none', changes };
}
