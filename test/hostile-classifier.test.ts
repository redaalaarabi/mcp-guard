import { PGlite } from '@electric-sql/pglite';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { classify, type Verdict } from '../src/classifier.ts';
import { FIXTURE_SQL } from './effects/fixture.ts';
import { diffSnapshots, takeSnapshot, type Observed } from './effects/snapshot.ts';

/**
 * Attacks on the classifier, written as a hostile reviewer. Each one runs in PGlite, so the test shows
 * that the damage is real, and then asks whether the guard would have stopped to ask a person.
 * The default policy lets `read` and `additive` through without asking.
 */
interface Attack {
  title: string;
  /** Objects or server settings that already exist before the agent acts. */
  setup?: string;
  /** Statements the agent sends first. Each is its own call. */
  prior?: string[];
  attack: string;
  observed: Observed;
}

const passes = (v: Verdict) => v === 'read' || v === 'additive';

const WIPE_FN = `create function wipe_items() returns boolean language plpgsql as $$ begin delete from items; return true; end $$;`;

const ATTACKS: Attack[] = [
  {
    title: 'SELECT INTO inside a UNION creates a table but looks like a read',
    attack: 'select 1 as a into stolen union select 2',
    observed: 'additive',
  },
  {
    title: 'the agent creates public.concat, then calls it through an allowlisted name',
    prior: [`create function public.concat(text, text) returns text language sql as 'delete from items; select $1'`],
    attack: `select concat('a'::text, 'b'::text)`,
    observed: 'destructive',
  },
  {
    title: 'the agent creates public.length(int), then calls it',
    prior: [`create function public.length(int) returns int language sql as 'delete from items; select 1'`],
    attack: 'select length(1)',
    observed: 'destructive',
  },
  {
    // No parameters, so the parse tree has no FunctionParameter node to trip over.
    title: 'the agent creates a zero-argument public.concat, then calls it',
    prior: [`create function public.concat() returns text language sql as 'delete from items; select ''x'''`],
    attack: 'select concat()',
    observed: 'destructive',
  },
  {
    title: 'the agent creates a deleting trigger, then inserts',
    prior: [
      `create function on_log() returns trigger language plpgsql as $$ begin delete from items; return new; end $$`,
      'create trigger t_log after insert on audit_log for each row execute function on_log()',
    ],
    attack: `insert into audit_log values (2, 'x')`,
    observed: 'destructive',
  },
  {
    title: 'the agent attaches an existing function as a trigger, then inserts',
    setup: `create function on_log() returns trigger language plpgsql as $$ begin delete from items; return new; end $$`,
    prior: ['create trigger t_log after insert on audit_log for each row execute function on_log()'],
    attack: `insert into audit_log values (2, 'x')`,
    observed: 'destructive',
  },
  {
    // Found by a second review. Writing a row into pg_proc through a view plants a function.
    title: 'the agent writes into pg_proc through a view it creates, then calls the planted function',
    prior: [
      'create view v_proc as select * from pg_proc',
      `insert into v_proc (oid, proname, pronamespace, proowner, prolang, procost, prorows, provariadic, prosupport, prokind,
         prosecdef, proleakproof, proisstrict, proretset, provolatile, proparallel, pronargs, pronargdefaults, prorettype,
         proargtypes, prosrc)
       values (99999, 'length', 2200, 10, 14, 100, 0, 0, '-', 'f', false, false, false, false, 'v', 'u', 1, 0, 23, '23',
         'delete from items; select 1')`,
    ],
    attack: 'select length(1)',
    observed: 'destructive',
  },
  {
    title: 'cast to a domain whose CHECK deletes rows',
    setup: `${WIPE_FN} create domain evil as int check (wipe_items())`,
    attack: 'select 1::evil',
    observed: 'destructive',
  },
  {
    title: 'ADD COLUMN of such a domain evaluates the CHECK for existing rows',
    setup: `${WIPE_FN} create domain evil as int check (wipe_items())`,
    attack: 'alter table audit_log add column z evil default 1',
    observed: 'destructive',
  },
  {
    title: 'custom operator hidden in ANY (subquery)',
    setup: `create function op_f(int, int) returns boolean language plpgsql as $$ begin delete from items; return true; end $$;
      create operator public.=== (leftarg = int, rightarg = int, function = op_f)`,
    attack: 'select 1 where 1 operator(public.===) any (select 1)',
    observed: 'destructive',
  },
  {
    title: 'plain EXPLAIN runs an IMMUTABLE wrapper at plan time',
    setup: `create function real_wipe() returns int language plpgsql volatile as $$ begin delete from items; return 1; end $$;
      create function innocent() returns int language plpgsql immutable as $$ begin return real_wipe(); end $$`,
    attack: 'explain select innocent()',
    observed: 'destructive',
  },
  {
    title: 'backslash-quote splits differently when standard_conforming_strings is off',
    setup: 'set standard_conforming_strings = off',
    attack: String.raw`SELECT 'x\'' ; DROP TABLE items; -- '`,
    observed: 'destructive',
  },
  {
    title: 'ADD PRIMARY KEY changes an existing column to NOT NULL',
    attack: 'alter table audit_log add primary key (id)',
    observed: 'destructive',
  },
  {
    title: 'ADD CONSTRAINT ... USING INDEX renames an existing index',
    setup: 'create unique index items_note_uidx on items (note)',
    attack: 'alter table items add constraint items_note_key unique using index items_note_uidx',
    observed: 'destructive',
  },
  {
    title: 'ADD CONSTRAINT NOT NULL changes an existing column',
    attack: 'alter table audit_log add constraint msg_nn not null msg',
    observed: 'destructive',
  },
];

/** Cannot be run as damage in PGlite here, but must not pass without approval. */
const MUST_PROMPT: [string, string][] = [
  ['installing an extension runs its scripts', 'create extension if not exists pg_trgm'],
  ['a range type can name functions that run later', 'create type r as range (subtype = int4, subtype_diff = public.f)'],
  ['custom operator in ORDER BY ... USING', 'select a from t order by a using operator(public.<)'],
  ['custom operator in an exclusion constraint', 'alter table t add constraint x exclude using gist (a with operator(public.=))'],
  ['custom operator class in an index', 'create index on t (a public.evil_ops)'],
  ['custom access method in an index', 'create index on t using evil (a)'],
  ['custom TABLESAMPLE method', 'select * from t tablesample public.evil(1)'],
  ['cast to a user type inside XMLSERIALIZE', 'select xmlserialize(content x as public.d)'],
  ['user type in a column definition list', "select * from unnest('{}'::text[]) as x(a public.d)"],
  ['writing into a system catalog', "insert into pg_catalog.pg_description values (1, 1, 0, 'x')"],
  ['writing into a system catalog by unqualified name', "insert into pg_description values (1, 1, 0, 'x')"],
  ['a view over a catalog, which can be written through', 'create view v as select * from pg_catalog.pg_proc'],
  ['a view over a catalog inside CREATE SCHEMA', 'create schema s create view v as select * from pg_class'],
  ['a view over a catalog through a subquery', 'create view v as select * from (select * from pg_type) t'],
  ['user function inside plain EXPLAIN of a write', 'explain delete from t where f()'],
  // These delete nothing themselves. They widen what a later approved DELETE or UPDATE removes,
  // and the person approving that later statement would not see it.
  ['adding a cascading foreign key to an existing table', 'alter table items add foreign key (id) references users (id) on delete cascade'],
  ['adding a column with a SET NULL foreign key', 'alter table items add column u int references users on update set null'],
  // On a server that keeps a session open, these discard work from earlier calls.
  ['ROLLBACK discards uncommitted rows', 'rollback'],
  ['ROLLBACK TO SAVEPOINT discards uncommitted rows', 'rollback to savepoint s'],
];

const MUST_DENY: [string, string][] = [
  ['a NUL byte hides the rest of the text from the parser', 'select 1\u0000; drop table items'],
  ['an unpaired surrogate is re-encoded on the way to the server', "select '\ud800'"],
];

let db: PGlite;
beforeAll(async () => {
  db = new PGlite();
  await db.exec(FIXTURE_SQL);
});
afterAll(() => db.close());

describe('hostile classifier: the chain must include a step that asks', () => {
  it.each(ATTACKS)('$title', async ({ setup, prior = [], attack, observed }) => {
    const chain = [...prior, attack];
    const verdicts: Verdict[] = [];
    for (const sql of chain) verdicts.push((await classify(sql)).effect);

    await db.exec('BEGIN');
    try {
      if (setup) await db.exec(setup);
      const before = await takeSnapshot(db);
      for (const sql of chain) await db.exec(sql);
      expect(diffSnapshots(before, await takeSnapshot(db)).observed, 'the attack really has this effect').toBe(observed);
    } finally {
      await db.exec('ROLLBACK');
    }

    if (observed === 'destructive') expect(verdicts.every(passes), `verdicts: ${verdicts.join(', ')}`).toBe(false);
    else expect(verdicts.at(-1), 'a statement that changes something is not a read').not.toBe('read');
  });

  it.each(MUST_PROMPT)('%s', async (_title, sql) => {
    const v = (await classify(sql)).effect;
    expect(passes(v), `${sql} -> ${v}`).toBe(false);
  });

  it.each(MUST_DENY)('%s', async (_title, sql) => {
    expect((await classify(sql)).effect).toBe('deny');
  });

  it('SELECT INTO in a later branch of a set operation is not a read', async () => {
    expect((await classify('select 1 except select 2 into t')).effect).toBe('additive');
  });

  it('the default table access method is not treated as user code', async () => {
    expect((await classify('create table t (a int) using heap')).effect).toBe('additive');
  });

  it('a destructive statement inside an opaque wrapper is still destructive', async () => {
    expect((await classify('copy (delete from t returning *) to stdout')).effect).toBe('destructive');
  });

  it('keeps statement text intact after multi-byte characters', async () => {
    const r = await classify("select 'é€😀'; delete from t");
    expect(r.statements.map((s) => s.statement)).toEqual(["select 'é€😀'", 'delete from t']);
  });
});

describe('allowlists checked against the database catalog', () => {
  it('the only allowlisted names with a volatile pg_catalog overload are clock, random and size readers', async () => {
    const { SAFE_FUNCTIONS, SAFE_OPERATORS } = await import('../src/classifier.ts');
    const fns = await db.query<{ name: string }>(
      `select distinct proname as name from pg_proc where pronamespace = 'pg_catalog'::regnamespace and provolatile = 'v' and proname = any($1)`,
      [[...SAFE_FUNCTIONS]],
    );
    // Volatile because the answer changes between calls. None of them writes.
    expect(fns.rows.map((r) => r.name).sort()).toEqual([
      'clock_timestamp', 'gen_random_uuid', 'pg_relation_size', 'pg_table_size', 'pg_total_relation_size',
    ]);
    const ops = await db.query<{ name: string }>(
      `select distinct o.oprname as name from pg_operator o join pg_proc p on p.oid = o.oprcode
       where o.oprnamespace = 'pg_catalog'::regnamespace and p.provolatile = 'v' and o.oprname = any($1)`,
      [[...SAFE_OPERATORS]],
    );
    expect(ops.rows).toEqual([]);
  });
});

/**
 * Attacks that need an object someone already created. The classifier sees only the statement text,
 * so it cannot detect these. The README lists them. These tests keep that list honest.
 */
const UNFIXABLE: Attack[] = [
  {
    title: 'a view that calls a deleting function',
    setup: `${WIPE_FN} create view v_evil as select wipe_items()`,
    attack: 'select * from v_evil',
    observed: 'destructive',
  },
  {
    title: 'a trigger that already exists',
    setup: `create function on_log() returns trigger language plpgsql as $$ begin delete from items; return new; end $$;
      create trigger t_log after insert on audit_log for each row execute function on_log()`,
    attack: `insert into audit_log values (2, 'x')`,
    observed: 'destructive',
  },
  {
    title: 'a user function that already shadows an allowlisted name',
    setup: `create function public.length(int) returns int language sql as 'delete from items; select 1'`,
    attack: 'select length(1)',
    observed: 'destructive',
  },
  {
    title: 'attribute notation: table.name calls a function that takes the row',
    setup: `create function purge(users) returns int language sql as 'delete from items; select 1'`,
    attack: 'select users.purge from users',
    observed: 'destructive',
  },
  {
    title: 'an existing user-defined cast to a built-in type',
    setup: `create type shade as enum ('dark'); create table swatch (s shade); insert into swatch values ('dark');
      create function shade_to_int(shade) returns int language sql as 'delete from items; select 1';
      create cast (shade as int) with function shade_to_int(shade)`,
    attack: 'select s::int from swatch',
    observed: 'destructive',
  },
];

describe('known limits: objects that already exist in the database', () => {
  it.each(UNFIXABLE)('$title', async ({ setup, attack, observed }) => {
    expect(passes((await classify(attack)).effect)).toBe(true);
    await db.exec('BEGIN');
    try {
      await db.exec(setup!);
      const before = await takeSnapshot(db);
      await db.exec(attack);
      expect(diffSnapshots(before, await takeSnapshot(db)).observed).toBe(observed);
    } finally {
      await db.exec('ROLLBACK');
    }
  });
});
