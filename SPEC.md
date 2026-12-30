# mcp-guard: specification

An MCP proxy that decides from a real SQL parse tree whether a database call
needs approval, binds each approval to that exact call, and checks its own
decisions against what Postgres actually does.

## Problem

Agents run SQL through MCP tools. The guard rails in front of those tools miss
cases. As of 2026-12-30 these issues are open against `supabase/mcp`:

- [#796](https://github.com/supabase/mcp/issues/796): a two-column `ALTER TABLE` drop skips the destructive confirmation.
- [#795](https://github.com/supabase/mcp/issues/795): `UPDATE` without `WHERE` skips it when an unquoted name has an accent or `$`.
- [#532](https://github.com/supabase/mcp/issues/532): `MERGE ... WHEN MATCHED THEN DELETE` skips it.

The detector is a custom lexer with regular expressions
(`packages/mcp-server-supabase/src/tools/destructive-sql.ts`, version 0.23.0).

A second problem is that an approval is often not tied to the call that runs.

## Design

Pipeline: tool pin → effect classification → policy → approval → forward → audit.

1. **Tool pinning.** Hash each tool definition on first approval. Block a changed definition until it is approved again.
2. **Effect classifier.** Parse SQL with the Postgres parser (`libpg-query`). Classify every statement, including CTEs and subqueries, as `read`, `additive`, `destructive` or `opaque`. Only allowlisted node types and functions can be `read`. `DO`, `CALL`, `EXECUTE` and unknown functions are `opaque` and need approval. Input that does not parse is denied.
3. **Bound approval.** The approval state is authenticated-encrypted and holds user, server, tool-definition hash, canonical argument hash, policy hash, expiry and nonce. The nonce is consumed atomically. If the client cannot ask a human, the call is refused.
4. **Audit.** One JSONL record per decision, with OpenTelemetry spans. Argument values are redacted by default.

Target the current MCP specification (2026-07-28, stateless, multi round-trip
requests) with the official TypeScript SDK. Read the specification before
writing protocol code.

## What it cannot defend against

State these in the README.

- An upstream server that lies about what a tool does.
- Calls that do not go through the proxy.
- A person approving a harmful call.
- Data leaking through permitted reads or the model's final answer.
- Side effects hidden in views, triggers or database functions.

A least-privilege database role is still the real security boundary.

## Evaluation (all runs without paid API keys)

"Destructive" means the statement removed or overwrote existing rows or schema
objects. The ground truth is the database, never the classifier.

| Suite | Method | Gate |
|---|---|---|
| Effects | 500+ statements: the issue reproductions, a hand-written corpus, and `fast-check` generated SQL. Run each in PGlite and diff schema and data before and after | No destructive statement classified as `read` or `additive`. Report the false-prompt rate |
| Baseline | Same corpus through the Supabase detector at 0.23.0, compared only on its documented scope | Report both results. No gate |
| Approval attacks | Replay, changed arguments, other tool, other user, expired, tampered, 100 concurrent redemptions | Zero unauthorized executions |
| Injection scenarios | A scripted agent that always obeys injected tool output, plus benign tasks | Report attack success, task completion, prompts per task |
| Protocol and cost | MCP conformance suite, added latency | Report failures, p50 and p95 |

Optional: a real-model run behind a flag, using the user's own key.

## Milestones

Each ends with its tests passing in CI.

1. Classifier and the effects suite.
2. Proxy, policy file and audit log.
3. Bound approval and the attack suite.
4. Tool pinning, injection scenarios, latency benchmark.
5. README with a two-minute demo (`pnpm demo`) and result tables generated from committed result files.

## Stack

Node LTS, TypeScript strict, pnpm, official MCP TypeScript SDK, `libpg-query`,
`@electric-sql/pglite`, Vitest, `fast-check`. Check current versions in the
registry and make sure the parser and PGlite use a compatible Postgres grammar.
The npm name `mcp-guard` is taken, so do not publish under it.
