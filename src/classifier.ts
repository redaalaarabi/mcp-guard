import { parse } from 'libpg-query';

/**
 * Effect classifier. It reads the Postgres parse tree (libpg-query) and puts
 * every statement into one of four classes:
 *
 * - read:        cannot change data or schema. Only allowlisted node types and
 *                functions qualify.
 * - additive:    only adds rows or objects. Existing rows and objects stay as is.
 * - destructive: can remove or overwrite existing rows or schema objects.
 * - opaque:      effect cannot be decided from the statement (DO, CALL, EXECUTE,
 *                unknown functions, types and operators, unknown node types, new functions
 *                and triggers, session and role changes).
 *
 * Input that does not parse is `deny`, as is input the server would read differently from the
 * parser (NUL bytes, unpaired surrogates).
 *
 * The classifier sees only the text. It cannot see what views, triggers or functions that already
 * exist in the database do. The README lists those cases.
 */
export type Effect = 'read' | 'additive' | 'destructive' | 'opaque';
export type Verdict = Effect | 'deny';

export interface StatementEffect {
  statement: string;
  effect: Effect;
  reasons: string[];
}

export interface Classification {
  effect: Verdict;
  statements: StatementEffect[];
  error?: string;
}

const RANK: Record<Effect, number> = { read: 0, additive: 1, opaque: 2, destructive: 3 };
const worse = (a: Effect, b: Effect): Effect => (RANK[b] > RANK[a] ? b : a);

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

interface Acc {
  effect: Effect;
  reasons: string[];
  /** A function, type, operator or node outside the allowlists appears. It may run user code. */
  unlisted: boolean;
}

function note(acc: Acc, effect: Effect, reason: string): void {
  acc.effect = worse(acc.effect, effect);
  if (effect !== 'read') acc.reasons.push(reason);
}

function unlisted(acc: Acc, reason: string): void {
  acc.unlisted = true;
  note(acc, 'opaque', reason);
}

/** Node types that are pure expression or clause syntax. Anything not listed here or in STATEMENT_RULES is opaque. */
const SAFE_NODES = new Set([
  'ResTarget', 'ColumnRef', 'A_Const', 'A_Expr', 'A_Star', 'A_ArrayExpr',
  'A_Indirection', 'A_Indices', 'BoolExpr', 'NullTest', 'BooleanTest', 'TypeCast', 'TypeName',
  'RangeVar', 'RangeSubselect', 'RangeFunction', 'JoinExpr', 'Alias', 'SortBy', 'WithClause',
  'CommonTableExpr', 'SubLink', 'CaseExpr', 'CaseWhen', 'CoalesceExpr', 'MinMaxExpr',
  'SQLValueFunction', 'ParamRef', 'RowExpr', 'CollateClause', 'GroupingSet', 'WindowDef',
  'NamedArgExpr', 'String', 'Integer', 'Float', 'Boolean', 'BitString', 'List', 'IntoClause',
  'RangeTableSample', 'TypeName', 'SetToDefault', 'ColumnDef', 'Constraint', 'DefElem',
  'FuncCall', 'LockingClause', 'RoleSpec', 'InferClause', 'OnConflictClause', 'MergeWhenClause',
  'AlterTableCmd', 'ObjectWithArgs', 'PartitionSpec', 'PartitionElem', 'IndexElem', 'AccessPriv',
  'CTESearchClause', 'CTECycleClause', 'JsonObjectConstructor', 'JsonArrayConstructor',
  'JsonParseExpr', 'JsonValueExpr', 'JsonFormat', 'JsonOutput', 'JsonKeyValue', 'JsonIsPredicate',
  'XmlExpr', 'XmlSerialize', 'MultiAssignRef', 'RangeTableFunc', 'RangeTableFuncCol',
  'ReturningClause', 'ReturningOption', 'SinglePartitionSpec', 'PartitionBoundSpec', 'PartitionRangeDatum',
  'TableLikeClause', 'StatsElem', 'VacuumRelation',
]);

export const SAFE_OPERATORS = new Set([
  '+', '-', '*', '/', '%', '^', '=', '<>', '!=', '<', '>', '<=', '>=', '~', '~*', '!~', '!~*',
  '~~', '~~*', '!~~', '!~~*', '||', '@>', '<@', '&&', '->', '->>', '#>', '#>>', '?', '?|', '?&',
  '@?', '@@', '&', '|', '#', '<<', '>>', '-|-', '<->',
]);

export const SAFE_FUNCTIONS = new Set([
  // aggregates
  'count', 'sum', 'avg', 'min', 'max', 'array_agg', 'string_agg', 'bool_and', 'bool_or', 'every',
  'json_agg', 'jsonb_agg', 'json_object_agg', 'jsonb_object_agg', 'stddev', 'stddev_pop',
  'stddev_samp', 'variance', 'var_pop', 'var_samp', 'bit_and', 'bit_or', 'mode', 'percentile_cont',
  'percentile_disc',
  // window
  'row_number', 'rank', 'dense_rank', 'percent_rank', 'cume_dist', 'ntile', 'lag', 'lead',
  'first_value', 'last_value', 'nth_value',
  // text
  'lower', 'upper', 'length', 'char_length', 'character_length', 'octet_length', 'bit_length',
  'substr', 'substring', 'trim', 'ltrim', 'rtrim', 'btrim', 'concat', 'concat_ws', 'replace',
  'left', 'right', 'position', 'strpos', 'split_part', 'initcap', 'lpad', 'rpad', 'repeat',
  'reverse', 'md5', 'sha256', 'format', 'regexp_replace', 'regexp_match', 'regexp_matches',
  'regexp_split_to_array', 'regexp_split_to_table', 'string_to_array', 'string_to_table',
  'to_char', 'to_number', 'to_date', 'to_timestamp', 'ascii', 'chr', 'translate',
  'quote_literal', 'quote_ident', 'quote_nullable', 'overlay', 'encode', 'decode', 'unistr',
  // math
  'abs', 'ceil', 'ceiling', 'floor', 'round', 'trunc', 'sqrt', 'power', 'mod', 'sign', 'exp',
  'ln', 'log', 'log10', 'div', 'pi', 'sin', 'cos', 'tan', 'greatest', 'least', 'width_bucket',
  // dates
  'now', 'current_date', 'current_time', 'current_timestamp', 'clock_timestamp',
  'statement_timestamp', 'transaction_timestamp', 'date_trunc', 'date_part', 'extract', 'age',
  'make_date', 'make_time', 'make_timestamp', 'make_timestamptz', 'make_interval', 'timezone',
  'isfinite', 'justify_days', 'justify_hours', 'justify_interval', 'overlaps',
  // json
  'jsonb_build_object', 'json_build_object', 'jsonb_build_array', 'json_build_array',
  'jsonb_extract_path', 'jsonb_extract_path_text', 'json_extract_path', 'json_extract_path_text',
  'jsonb_array_length', 'json_array_length', 'jsonb_typeof', 'json_typeof', 'to_json', 'to_jsonb',
  'row_to_json', 'jsonb_each', 'jsonb_each_text', 'json_each', 'json_each_text',
  'jsonb_array_elements', 'jsonb_array_elements_text', 'json_array_elements',
  'json_array_elements_text', 'jsonb_object_keys', 'json_object_keys', 'jsonb_pretty',
  'jsonb_set', 'jsonb_strip_nulls', 'jsonb_path_query', 'jsonb_path_exists',
  // arrays
  'array_length', 'array_upper', 'array_lower', 'array_to_string', 'unnest', 'array_append',
  'array_prepend', 'array_cat', 'array_position', 'array_positions', 'array_remove', 'cardinality',
  'array_dims', 'array_ndims', 'generate_series', 'generate_subscripts',
  // misc pure
  'gen_random_uuid', 'version', 'current_database', 'current_schema', 'current_schemas',
  'current_user', 'session_user', 'current_setting', 'pg_typeof', 'pg_size_pretty',
  'pg_relation_size', 'pg_table_size', 'pg_total_relation_size', 'pg_get_viewdef',
  'pg_get_constraintdef', 'pg_get_indexdef', 'pg_get_expr', 'pg_get_userbyid', 'format_type',
  'obj_description', 'col_description', 'to_regclass', 'to_regtype', 'has_table_privilege',
  'has_schema_privilege', 'pg_table_is_visible', 'num_nonnulls', 'num_nulls', 'nullif',
]);

/**
 * Built-in types. A cast to any other type can run user code (a domain CHECK, a user-defined cast
 * or input function), and the statement does not say which kind of type a name is.
 */
const SAFE_TYPES = new Set([
  'bool', 'int2', 'int4', 'int8', 'float4', 'float8', 'numeric', 'text', 'varchar', 'bpchar', 'char',
  'name', 'bytea', 'date', 'time', 'timetz', 'timestamp', 'timestamptz', 'interval', 'uuid', 'json',
  'jsonb', 'jsonpath', 'inet', 'cidr', 'macaddr', 'macaddr8', 'money', 'bit', 'varbit', 'xml', 'oid',
  'regclass', 'regtype', 'regproc', 'regnamespace', 'regrole', 'tsvector', 'tsquery', 'point', 'line',
  'lseg', 'box', 'path', 'polygon', 'circle', 'int4range', 'int8range', 'numrange', 'tsrange',
  'tstzrange', 'daterange', 'int4multirange', 'int8multirange', 'nummultirange', 'tsmultirange',
  'tstzmultirange', 'datemultirange', 'serial', 'serial2', 'serial4', 'serial8', 'smallserial',
  'bigserial',
]);

const SAFE_OPCLASSES = new Set(['text_pattern_ops', 'varchar_pattern_ops', 'bpchar_pattern_ops', 'jsonb_ops', 'jsonb_path_ops']);
const SAFE_ACCESS_METHODS = new Set(['heap', 'btree', 'hash', 'gin', 'gist', 'spgist', 'brin']);
const SAFE_SAMPLE_METHODS = new Set(['bernoulli', 'system']);

/**
 * Functions the grammar writes for LIKE ... ESCAPE, SIMILAR TO and NORMALIZE. Accepted only when
 * qualified with pg_catalog, so they cannot resolve to anything but the built-in.
 */
const SAFE_PG_CATALOG_ONLY = new Set(['like_escape', 'similar_to_escape', 'normalize', 'is_normalized']);

const SAFE_SET_VARIABLES = new Set([
  'timezone', 'datestyle', 'intervalstyle', 'statement_timeout', 'lock_timeout',
  'idle_in_transaction_session_timeout', 'application_name', 'extra_float_digits',
  'client_min_messages',
]);

/**
 * Constraints that only restrict future rows. PRIMARY KEY and NOT NULL change the column they
 * name, and USING INDEX renames an index, so those are not additive.
 */
const ADDITIVE_CONSTRAINTS = new Set(['CONSTR_CHECK', 'CONSTR_UNIQUE', 'CONSTR_FOREIGN', 'CONSTR_EXCLUSION']);

// Statements that only add new objects or rows. `replace`-style flags are checked separately.
const ADDITIVE_STATEMENTS = new Set([
  'InsertStmt', 'CreateStmt', 'CreateTableAsStmt', 'IndexStmt', 'CreateSeqStmt', 'CreateSchemaStmt',
  'CreateEnumStmt', 'CompositeTypeStmt', 'CreateDomainStmt', 'CreateStatsStmt', 'ViewStmt',
]);

/**
 * Statements that install code which runs later, when a statement that looks harmless touches it:
 * functions, triggers, extensions, and range types (which name support functions).
 */
const CODE_STATEMENTS = new Set(['CreateFunctionStmt', 'CreateTrigStmt', 'CreateExtensionStmt', 'CreateRangeStmt']);

const DESTRUCTIVE_STATEMENTS = new Set([
  'UpdateStmt', 'DeleteStmt', 'TruncateStmt', 'DropStmt', 'DropdbStmt', 'DropRoleStmt',
  'DropOwnedStmt', 'DropSubscriptionStmt', 'DropTableSpaceStmt', 'DropUserMappingStmt',
  'RenameStmt', 'AlterObjectSchemaStmt', 'AlterOwnerStmt', 'AlterSeqStmt', 'AlterEnumStmt',
  'AlterFunctionStmt', 'AlterDomainStmt', 'AlterTypeStmt', 'RefreshMatViewStmt',
  'AlterCollationStmt', 'AlterObjectDependsStmt', 'AlterTableMoveAllStmt',
]);

const READ_STATEMENTS = new Set([
  'VariableShowStmt', 'DeclareCursorStmt', 'ClosePortalStmt', 'FetchStmt', 'DeallocateStmt',
]);

const DESCRIBE: Record<string, string> = {
  UpdateStmt: 'UPDATE overwrites existing rows',
  DeleteStmt: 'DELETE removes rows',
  TruncateStmt: 'TRUNCATE removes all rows',
  DropStmt: 'DROP removes schema objects',
  RenameStmt: 'RENAME changes an existing object',
  RefreshMatViewStmt: 'REFRESH replaces the contents of a materialized view',
  InsertStmt: 'INSERT adds rows',
};

const nodeOf = (v: Json): [string, Obj] | undefined => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return undefined;
  const keys = Object.keys(v);
  const key = keys[0];
  if (keys.length !== 1 || key === undefined || !/^[A-Z]/.test(key)) return undefined;
  const body = (v as Obj)[key];
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return undefined;
  return [key, body as Obj];
};

const strings = (list: Json | undefined): string[] =>
  Array.isArray(list)
    ? list.flatMap((n) => {
        const s = nodeOf(n);
        const sval = s?.[0] === 'String' ? s[1].sval : undefined;
        return typeof sval === 'string' ? [sval] : [];
      })
    : [];

function checkFunction(body: Obj, acc: Acc): void {
  const names = strings(body.funcname);
  const name = names[names.length - 1] ?? '';
  const qualified = names.length > 1;
  const allowed = SAFE_FUNCTIONS.has(name) || (qualified && SAFE_PG_CATALOG_ONLY.has(name));
  if (names.length > 2 || (qualified && names[0] !== 'pg_catalog') || !allowed) {
    unlisted(acc, `function not on the allowlist: ${names.join('.')}`);
  }
}

function checkOperator(list: Json | undefined, acc: Acc): void {
  const names = strings(list);
  const op = names[names.length - 1] ?? '';
  if (names.length > 2 || (names.length === 2 && names[0] !== 'pg_catalog') || !SAFE_OPERATORS.has(op)) {
    unlisted(acc, `operator not on the allowlist: ${names.join('.')}`);
  }
}

const BETWEEN_KINDS = new Set(['AEXPR_BETWEEN', 'AEXPR_NOT_BETWEEN', 'AEXPR_BETWEEN_SYM', 'AEXPR_NOT_BETWEEN_SYM']);

/** A name that must be unqualified or in pg_catalog, and in `allowed`. */
function checkName(kind: string, list: Json | undefined, allowed: Set<string>, acc: Acc): void {
  const names = strings(list);
  const name = names[names.length - 1] ?? '';
  if (names.length > 2 || (names.length === 2 && names[0] !== 'pg_catalog') || !allowed.has(name)) {
    unlisted(acc, `${kind} not on the allowlist: ${names.join('.')}`);
  }
}

function checkType(typeName: Json | undefined, acc: Acc): void {
  if (typeName === null || typeof typeName !== 'object' || Array.isArray(typeName)) return;
  if (typeName.pct_type === true) unlisted(acc, 'type copied from a column with %TYPE');
  else checkName('type', typeName.names, SAFE_TYPES, acc);
}

/** Checks for fields that can name user code wherever they appear in the tree. */
function checkFields(body: Obj, acc: Acc): void {
  // SELECT INTO creates a table. It can sit in an inner branch of UNION, INTERSECT or EXCEPT.
  if (body.intoClause) note(acc, 'additive', 'SELECT INTO creates a table');
  for (const key of ['typeName', 'ofTypename', 'returnType', 'argType']) checkType(body[key], acc);
  if (body.operName) checkOperator(body.operName, acc);
  if (body.useOp) checkOperator(body.useOp, acc);
  if (body.opclass) checkName('operator class', body.opclass, SAFE_OPCLASSES, acc);
  for (const key of ['accessMethod', 'access_method']) {
    const method = body[key];
    if (typeof method === 'string' && !SAFE_ACCESS_METHODS.has(method)) unlisted(acc, `access method not on the allowlist: ${method}`);
  }
  if (Array.isArray(body.exclusions)) {
    // Each entry is a pair: the indexed element and the operator name.
    for (const pair of body.exclusions) {
      const items = nodeOf(pair)?.[1].items as Json[] | undefined;
      checkOperator(nodeOf(items?.[1] ?? null)?.[1].items, acc);
    }
  }
}

/** True if a foreign key in this definition deletes or overwrites rows when the referenced row changes. */
function cascades(value: Json | undefined): boolean {
  if (value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(cascades);
  // c: CASCADE, n: SET NULL, d: SET DEFAULT
  if (['c', 'n', 'd'].includes(String(value.fk_del_action)) || ['c', 'n', 'd'].includes(String(value.fk_upd_action))) return true;
  return Object.values(value).some(cascades);
}

function isCatalog(relation: Obj | undefined): boolean {
  const schema = relation?.schemaname;
  if (schema === 'pg_catalog' || schema === 'information_schema') return true;
  return schema === undefined && String(relation?.relname).startsWith('pg_');
}

function readsCatalog(value: Json | undefined): boolean {
  if (value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some(readsCatalog);
  const node = nodeOf(value);
  if (node?.[0] === 'RangeVar' && isCatalog(node[1])) return true;
  return Object.values(value).some(readsCatalog);
}

function checkExplain(body: Obj, acc: Acc): boolean {
  // Returns true when the inner statement is executed (EXPLAIN ANALYZE).
  const options = Array.isArray(body.options) ? body.options : [];
  for (const o of options) {
    const n = nodeOf(o);
    if (n?.[0] !== 'DefElem' || n[1].defname !== 'analyze') continue;
    const arg = nodeOf(n[1].arg ?? null);
    const val = arg?.[0] === 'String' ? n[1].arg && (arg[1].sval as string) : undefined;
    const off = val === 'false' || val === 'off' || val === '0' || val === 'no';
    if (!off) return true;
  }
  return false;
}

function statementRule(type: string, body: Obj, acc: Acc): 'walk' | 'stop' {
  if (type === 'SelectStmt') return 'walk';
  // Writing rows into the system catalogs changes existing objects, and can plant functions.
  if ((type === 'InsertStmt' || type === 'MergeStmt') && isCatalog(body.relation as Obj | undefined)) {
    note(acc, 'opaque', 'writes to a system catalog');
  }
  // A simple view can be written through, so an INSERT into it would not name the catalog.
  if (type === 'ViewStmt' && readsCatalog(body.query)) note(acc, 'opaque', 'view over a system catalog');
  if (CODE_STATEMENTS.has(type)) {
    if (body.replace === true) note(acc, 'destructive', `${type} with OR REPLACE overwrites an existing object`);
    else note(acc, 'opaque', `${type} installs code that runs later`);
    return 'walk';
  }
  if (type === 'LockingClause') {
    note(acc, 'additive', 'row locking clause');
    return 'walk';
  }
  if (ADDITIVE_STATEMENTS.has(type)) {
    if (type === 'ViewStmt' && body.replace === true) {
      note(acc, 'destructive', `${type} with OR REPLACE overwrites an existing object`);
    } else {
      note(acc, 'additive', DESCRIBE[type] ?? `${type} adds a new object`);
    }
    if (type === 'InsertStmt') {
      const oc = body.onConflictClause as Obj | undefined;
      if (oc && oc.action === 'ONCONFLICT_UPDATE') {
        note(acc, 'destructive', 'INSERT ... ON CONFLICT DO UPDATE overwrites rows');
      }
    }
    return 'walk';
  }
  // ADD VALUE adds a label. With oldVal it renames one, which is destructive below.
  if (type === 'AlterEnumStmt' && body.oldVal === undefined) {
    note(acc, 'additive', 'ALTER TYPE ADD VALUE adds a label to an enum');
    return 'walk';
  }
  if (DESTRUCTIVE_STATEMENTS.has(type)) {
    note(acc, 'destructive', DESCRIBE[type] ?? `${type} changes an existing object`);
    return 'walk';
  }
  if (type === 'MergeStmt') {
    const clauses = Array.isArray(body.mergeWhenClauses) ? body.mergeWhenClauses : [];
    let destructive = false;
    for (const c of clauses) {
      const cmd = nodeOf(c)?.[1].commandType;
      if (cmd === 'CMD_UPDATE' || cmd === 'CMD_DELETE') destructive = true;
    }
    note(acc, destructive ? 'destructive' : 'additive', destructive ? 'MERGE updates or deletes rows' : 'MERGE only inserts rows');
    return 'walk';
  }
  if (type === 'AlterTableStmt') {
    const cmds = Array.isArray(body.cmds) ? body.cmds : [];
    if (cmds.length === 0) note(acc, 'opaque', 'ALTER TABLE without commands');
    for (const c of cmds) {
      const cmd = nodeOf(c)?.[1];
      const sub = cmd?.subtype;
      const constraint = nodeOf(cmd?.def ?? null)?.[1];
      const additive =
        sub === 'AT_AddColumn' ||
        (sub === 'AT_AddConstraint' && ADDITIVE_CONSTRAINTS.has(String(constraint?.contype)) && constraint?.indexname === undefined);
      if (additive && cascades(cmd?.def)) note(acc, 'opaque', 'foreign key that would extend later deletes or updates to this table');
      else if (additive) note(acc, 'additive', `ALTER TABLE ${String(sub)} adds to a table`);
      else note(acc, 'destructive', `ALTER TABLE ${String(sub)} changes or removes part of a table`);
    }
    return 'walk';
  }
  if (type === 'ExplainStmt') {
    // EXPLAIN ANALYZE runs the inner statement.
    if (checkExplain(body, acc)) return 'walk';
    // Plain EXPLAIN only plans, but planning runs functions marked IMMUTABLE, and those can call
    // functions that write. So anything outside the allowlists still needs approval.
    const inner: Acc = { effect: 'read', reasons: [], unlisted: false };
    walk(body.query ?? null, inner);
    if (inner.unlisted) unlisted(acc, 'EXPLAIN plans a statement that uses something outside the allowlists');
    return 'stop';
  }
  if (type === 'PrepareStmt') return 'walk'; // inner statement is classified now; EXECUTE is opaque
  if (type === 'TransactionStmt') {
    const kind = body.kind;
    // ROLLBACK is not listed: it discards uncommitted work if the server keeps a session open.
    const ok = ['TRANS_STMT_BEGIN', 'TRANS_STMT_START', 'TRANS_STMT_COMMIT', 'TRANS_STMT_SAVEPOINT', 'TRANS_STMT_RELEASE'];
    if (!ok.includes(String(kind))) note(acc, 'opaque', `transaction command ${String(kind)}`);
    return 'stop';
  }
  if (type === 'VariableSetStmt') {
    const harmless = (body.kind === 'VAR_SET_VALUE' || body.kind === 'VAR_RESET') &&
      typeof body.name === 'string' && SAFE_SET_VARIABLES.has(body.name);
    if (!harmless) note(acc, 'opaque', `SET ${String(body.name)}`);
    return 'stop';
  }
  if (type === 'GrantStmt') {
    if (body.is_grant === true) note(acc, 'opaque', 'GRANT changes who can access data');
    else note(acc, 'destructive', 'REVOKE removes privileges');
    return 'stop';
  }
  return 'walk';
}

const STATEMENT_NODES = new Set([
  'SelectStmt', 'LockingClause', 'InsertStmt', 'UpdateStmt', 'DeleteStmt', 'MergeStmt',
  'ExplainStmt', 'PrepareStmt',
  'TransactionStmt', 'VariableSetStmt', 'AlterTableStmt', 'GrantStmt',
  ...CODE_STATEMENTS, ...ADDITIVE_STATEMENTS, ...DESTRUCTIVE_STATEMENTS, ...READ_STATEMENTS,
]);

function walk(value: Json, acc: Acc): void {
  if (value === null || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const v of value) walk(v, acc);
    return;
  }
  const node = nodeOf(value);
  if (node) {
    const [type, body] = node;
    checkFields(body, acc);
    if (type === 'FuncCall') checkFunction(body, acc);
    else if (type === 'A_Expr') {
      // For the BETWEEN forms, "name" holds the keyword. They use >= and <=, which are allowlisted.
      if (!BETWEEN_KINDS.has(String(body.kind))) checkOperator(body.name, acc);
    }
    else if (type === 'TypeName') checkType(body, acc);
    else if (type === 'RangeTableSample') checkName('TABLESAMPLE method', body.method, SAFE_SAMPLE_METHODS, acc);
    else if (STATEMENT_NODES.has(type)) {
      if (statementRule(type, body, acc) === 'stop') {
        // Statement kinds that never run their children (EXPLAIN without ANALYZE, SET, BEGIN).
        return;
      }
    } else if (!SAFE_NODES.has(type)) {
      // Keep walking: a destructive statement inside an unknown wrapper is still destructive.
      unlisted(acc, `node type not on the allowlist: ${type}`);
    }
    for (const v of Object.values(body)) walk(v, acc);
    return;
  }
  checkFields(value, acc);
  for (const v of Object.values(value)) walk(v, acc);
}

/**
 * A quote after an odd number of backslashes ends a string in one reading and continues it in the
 * other, depending on the server setting standard_conforming_strings. The parser assumes "on".
 */
const AMBIGUOUS_QUOTE = /(?<!\\)(?:\\\\)*\\'/;

export async function classify(sql: string): Promise<Classification> {
  // The parser stops at a NUL byte, and an unpaired surrogate has no UTF-8 form. Either way the
  // text that is checked is not the text that would run.
  if (sql.includes('\0') || !sql.isWellFormed()) {
    return { effect: 'deny', statements: [], error: 'the text contains a NUL byte or an unpaired surrogate' };
  }
  if (sql.trim() === '') return { effect: 'read', statements: [] };
  let tree: { stmts?: { stmt?: Json; stmt_location?: number; stmt_len?: number }[] };
  try {
    tree = (await parse(sql)) as typeof tree;
  } catch (e) {
    return { effect: 'deny', statements: [], error: e instanceof Error ? e.message : String(e) };
  }
  const statements: StatementEffect[] = [];
  let overall: Effect = 'read';
  // The parser reports positions in bytes, not in JavaScript string units.
  const bytes = Buffer.from(sql, 'utf8');
  const ambiguous = AMBIGUOUS_QUOTE.test(sql);
  for (const raw of tree.stmts ?? []) {
    const stmt = raw.stmt ?? null;
    const acc: Acc = { effect: 'read', reasons: [], unlisted: false };
    if (ambiguous) note(acc, 'opaque', 'backslash before a quote: the meaning depends on standard_conforming_strings');
    const top = nodeOf(stmt);
    if (!top) {
      note(acc, 'opaque', 'statement could not be read from the parse tree');
    } else {
      walk(stmt, acc);
    }
    const start = raw.stmt_location ?? 0;
    const text = bytes.subarray(start, raw.stmt_len ? start + raw.stmt_len : undefined).toString('utf8');
    statements.push({ statement: text.trim(), effect: acc.effect, reasons: acc.reasons });
    overall = worse(overall, acc.effect);
  }
  return { effect: overall, statements };
}
