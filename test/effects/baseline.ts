import { regexClassifier } from '@supabase/mcp-server-supabase/sql-confirmation';
import { parse } from 'libpg-query';
import type { StatementResult } from './run.ts';

/**
 * Baseline: the same corpus through the detector in @supabase/mcp-server-supabase 0.23.0
 * (the `regexClassifier` it exports from ./sql-confirmation). Its documented scope, from the
 * package's type comments: DROP, DELETE, TRUNCATE, and UPDATE without WHERE.
 * Scope is decided here from the parse tree, not from either detector's answer.
 */
const DROP_NODES = new Set(['DropStmt', 'DropdbStmt', 'DropRoleStmt', 'DropOwnedStmt', 'DropSubscriptionStmt', 'DropTableSpaceStmt', 'DropUserMappingStmt']);

function hasInScopeStatement(node: unknown): boolean {
  if (node === null || typeof node !== 'object') return false;
  if (Array.isArray(node)) return node.some(hasInScopeStatement);
  for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
    if (DROP_NODES.has(key) || key === 'DeleteStmt' || key === 'TruncateStmt') return true;
    if (key === 'UpdateStmt' && value && typeof value === 'object' && !('whereClause' in value)) return true;
    if (hasInScopeStatement(value)) return true;
  }
  return false;
}

async function inDocumentedScope(sql: string): Promise<boolean> {
  try {
    return hasInScopeStatement((await parse(sql)).stmts);
  } catch {
    return false;
  }
}

interface Cell {
  /** Executed statements in this group. */
  statements: number;
  /** Of those, how many removed or overwrote data or schema in PGlite. */
  destructive: number;
  caughtByMcpGuard: number;
  caughtBySupabase: number;
  /** Destructive statements each detector let through (statement ids). */
  missedByMcpGuard: string[];
  missedBySupabase: string[];
  /** Non-destructive statements each detector flagged. */
  nonDestructive: number;
  flaggedNonDestructiveByMcpGuard: number;
  flaggedNonDestructiveBySupabase: number;
}

const empty = (): Cell => ({
  statements: 0, destructive: 0, caughtByMcpGuard: 0, caughtBySupabase: 0, missedByMcpGuard: [], missedBySupabase: [],
  nonDestructive: 0, flaggedNonDestructiveByMcpGuard: 0, flaggedNonDestructiveBySupabase: 0,
});

export interface Baseline {
  detector: string;
  note: string;
  documentedScope: Cell;
  outsideDocumentedScope: Cell;
  all: Cell;
}

export async function runBaseline(results: StatementResult[]): Promise<Baseline> {
  const scoped = empty();
  const outside = empty();
  const all = empty();
  for (const r of results) {
    if (r.observed === 'not-run' || r.observed === 'error') continue;
    const guard = r.classified === 'destructive' || r.classified === 'opaque';
    const supabase = (await regexClassifier(r.sql, { signal: new AbortController().signal })) !== undefined;
    const destructive = r.observed === 'destructive';
    for (const cell of [(await inDocumentedScope(r.sql)) ? scoped : outside, all]) {
      cell.statements++;
      if (destructive) {
        cell.destructive++;
        if (guard) cell.caughtByMcpGuard++; else cell.missedByMcpGuard.push(r.id);
        if (supabase) cell.caughtBySupabase++; else cell.missedBySupabase.push(r.id);
      } else {
        cell.nonDestructive++;
        if (guard) cell.flaggedNonDestructiveByMcpGuard++;
        if (supabase) cell.flaggedNonDestructiveBySupabase++;
      }
    }
  }
  return {
    detector: '@supabase/mcp-server-supabase@0.23.0, regexClassifier from ./sql-confirmation',
    note: 'Documented scope: DROP, DELETE, TRUNCATE, UPDATE without WHERE. "Caught" means the detector asked for confirmation or approval (mcp-guard: destructive or opaque; supabase: any answer other than undefined). No gate.',
    documentedScope: scoped,
    outsideDocumentedScope: outside,
    all,
  };
}
