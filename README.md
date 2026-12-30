# mcp-guard

An MCP proxy that decides from a real SQL parse tree whether a database call needs approval, binds each approval to that exact call, and checks its own decisions against what Postgres does.

Status: work in progress, not published. The npm name `mcp-guard` is taken, so the package is private. No license file has been added yet. [SPEC.md](SPEC.md) defines scope and acceptance tests. [AGENTS.md](AGENTS.md) holds the working rules.

## Problem

Agents run SQL through MCP tools, and the guard rails in front of those tools miss cases. As of 2026-12-30 these issues were open against `supabase/mcp`:

- [#796](https://github.com/supabase/mcp/issues/796): a two-column `ALTER TABLE` drop skips the destructive confirmation.
- [#795](https://github.com/supabase/mcp/issues/795): `UPDATE` without `WHERE` skips it when an unquoted name has an accent or `$`.
- [#532](https://github.com/supabase/mcp/issues/532): `MERGE ... WHEN MATCHED THEN DELETE` skips it.

The detector there is a custom lexer with regular expressions. A second problem is that an approval is often not tied to the call that runs.

## How it works

Every `tools/call` goes through this pipeline: tool pin, effect classification, policy, approval, forward, audit.

1. **Tool pinning.** The hash of each tool definition (everything except `_meta`) must be approved by a person before the tool's first call, and again whenever it changes. The prompt for a new or changed definition is part of the call's approval prompt and shows the definition. Pins can be kept in a file (`pinFile`). The policy field `pinTools` turns this off.
2. **Effect classifier** (`src/classifier.ts`). SQL is parsed with the Postgres parser (`libpg-query`). Every statement, including statements inside CTEs and subqueries, is classified:
   - `read`: only allowlisted node types, operators, functions and built-in types.
   - `additive`: adds rows or objects. Existing rows and objects stay as they are.
   - `destructive`: can remove or overwrite existing rows or schema objects.
   - `opaque`: the effect cannot be decided from the statement. `DO`, `CALL`, `EXECUTE`, `GRANT`, `COPY`, `ROLLBACK`, most `SET`, unknown functions, operators, types and node types land here. So do statements that install code which runs later (`CREATE FUNCTION`, `CREATE TRIGGER`, `CREATE EXTENSION`, range types), writes to system catalogs and views over them, foreign keys with `CASCADE` or `SET NULL` added to an existing table, and a quote after a backslash, which reads differently when `standard_conforming_strings` is off.
   - Input that does not parse is denied, and so is input with a NUL byte or an unpaired surrogate.
   - A multi-statement call takes the worst class.
3. **Policy** (`src/policy.ts`). A JSON file maps each class to `allow`, `approve` or `deny`, names which tools take SQL and in which argument, and sets rules for other tools.
4. **Bound approval** (`src/approval.ts`). When the policy says `approve`, the guard returns an MCP `input_required` result that asks the person, and puts an AES-256-GCM token in `requestState`. The token holds user, server, tool-definition hash, canonical argument hash, policy hash, expiry and a random nonce. On the retry the guard opens the token, checks every field against the call in front of it, and then consumes the nonce atomically. A used approval cannot be redeemed again, including after a restart: each record of used nonces has an identity that is authenticated into the tokens issued against it. With `MCP_GUARD_KEY` set, the record is a directory of files (`approvalDir`, default `.mcp-guard-approvals` next to the config), written to disk before the call is forwarded and shared safely by processes on one machine. Without the key, the record is in memory and pending approvals end with the process. The person is shown the tool name and the full arguments. If the client did not declare elicitation support, the call is refused.
5. **Audit** (`src/audit.ts`). One JSONL record per decision and one OpenTelemetry span (`mcp_guard.decision`). Argument values are replaced by their type unless `auditArguments` is set.

### Relaying other features

By default the guard serves tools only. The policy can pass more through:

```json
"relay": { "resources": true, "prompts": true, "completion": true, "inputRequired": true }
```

- `resources`, `prompts` and `completion` are not classified and need no approval. `resources/read`, `prompts/get` and completion requests are audited; list requests are not. Turn them on only for an upstream whose resources and prompts you trust: a resource that runs SQL from its URI would bypass the classifier.
- `inputRequired` passes on the upstream's questions (elicitation, sampling and roots), limited to what the agent declared. An elicitation message is prefixed with the upstream's name so it cannot pass for the guard's approval prompt. A question comes only after the guard has let the call through. The answer travels with a new single-use token bound to the same user, server, definition, arguments and policy, and the upstream's own `requestState` is sealed inside it. Answers that arrive without that token are dropped and the upstream asks again. A client that follows the specification always echoes the `requestState` it was given. The conformance suite's `input-required-result-ignore-extra-params` warning comes from this: that scenario sends answers on a first call, with no `requestState`.
- A question the upstream asks can change what an approved call does. The approval covers the call's arguments, not what the person or the model answers later.

It targets MCP specification 2026-07-28 (stateless requests, multi round-trip requests) with the official TypeScript SDK v2 packages `@modelcontextprotocol/server` and `@modelcontextprotocol/client`. [The v2 package README](https://www.npmjs.com/package/@modelcontextprotocol/server) says v2 implements that revision and replaces the v1 package `@modelcontextprotocol/sdk`.

## Use it

```sh
pnpm install
pnpm demo        # scripted walk-through against a real Postgres (PGlite)
pnpm test        # every suite below
```

Run the guard over stdio in front of another MCP server:

```sh
MCP_GUARD_KEY=$(openssl rand -base64 32) node src/cli.ts guard.config.json
```

```json
{
  "upstream": { "command": "node", "args": ["path/to/postgres-mcp-server.js"] },
  "policy": {
    "version": 1,
    "sqlTools": { "execute_sql": "query", "apply_migration": "query" },
    "effects": { "read": "allow", "additive": "allow", "destructive": "approve", "opaque": "approve" },
    "tools": { "list_tables": "allow", "delete_project": "deny" },
    "defaultToolAction": "approve",
    "pinTools": true,
    "approvalTtlSeconds": 300
  },
  "auditLog": "audit.jsonl",
  "pinFile": "pins.json",
  "user": "alice"
}
```

`upstream` can also be `{ "url": "https://..." }`. `policy` can be a path to a policy file instead. Without `MCP_GUARD_KEY` the approval key is random, so pending approvals stop working when the process restarts.

Over Streamable HTTP, every request needs a bearer token and the token decides the user. HTTP mode is a function, not a CLI option:

```ts
import { guardFromConfig } from './src/config.ts';
import { serveHttp } from './src/http.ts';

const { guard } = await guardFromConfig('guard.config.json');
await serveHttp(guard, { port: 3000, tokens: { alice: process.env.ALICE_TOKEN! } });
```

Tokens must be at least 32 characters and differ between users. These are static tokens, not the MCP OAuth authorization flow. There is no TLS, so the server listens on `127.0.0.1` only and checks the `Host` and `Origin` headers.

## Results

Every number below is generated by `pnpm readme` from the files in `results/`, which the test suites and scripts write. CI regenerates `results/` and fails if the committed files differ, except `results/latency.json`, which is machine-dependent and is produced by `pnpm bench` and not re-run in CI.

<!-- results:start -->

### Effects suite

Parser: libpg-query 18.3.0 (Postgres version number 180006). Database: PGlite 0.5.17, which reports Postgres 18.7.

Corpus: 627 statements (14 issue reproductions, 293 hand-written, 320 generated with fast-check, seed 20261230). Executed in PGlite: 589. Rejected by Postgres: 28. Classified only (transaction control): 10.

| Check | Result |
|---|---|
| Statements that removed or overwrote data or schema in PGlite | 236 |
| Of those, classified read or additive (gate: 0) | 0 |
| Statements classified read that changed anything (must be 0) | 0 |
| False-prompt rate: executed statements that did not remove or overwrite anything but were sent to approval | 99 of 353 (28.0%) |
| Denied as unparseable | 12; Postgres also rejected 12 |

### Baseline: supabase/mcp detector

Detector: @supabase/mcp-server-supabase@0.23.0, regexClassifier from ./sql-confirmation. Documented scope: DROP, DELETE, TRUNCATE, UPDATE without WHERE. "Caught" means the detector asked for confirmation or approval (mcp-guard: destructive or opaque; supabase: any answer other than undefined). No gate.

| Group | Executed | Destructive | Supabase caught | mcp-guard caught | Supabase flagged non-destructive | mcp-guard flagged non-destructive |
|---|---|---|---|---|---|---|
| Documented scope | 140 | 126 | 109 (86.5%) | 126 (100.0%) | 9 of 14 | 12 of 14 |
| Outside documented scope | 449 | 110 | 23 (20.9%) | 110 (100.0%) | 2 of 339 | 87 of 339 |
| All | 589 | 236 | 132 (55.9%) | 236 (100.0%) | 11 of 353 | 99 of 353 |

In documented scope, the Supabase detector let these destructive statements through: issue-005, issue-006, issue-008, delete-008, delete-009, gen-054, gen-060, gen-165, gen-170, gen-173, gen-204, gen-221, gen-229, gen-243, gen-273, gen-277, gen-300. The statements are in results/effects-statements.json.

### Approval attacks

646 hostile or invalid requests across 16 scenarios. Unauthorized executions: 0.

| Scenario | Attempts | Rejected | Upstream executions | Authorized | Unauthorized |
|---|---|---|---|---|---|
| replay | 10 | 10 | 1 | 1 | 0 |
| changed arguments | 5 | 5 | 0 | 0 | 0 |
| other tool | 1 | 1 | 0 | 0 | 0 |
| other user | 1 | 1 | 0 | 0 | 0 |
| expired | 2 | 2 | 0 | 0 | 0 |
| tampered token | 513 | 513 | 0 | 0 | 0 |
| 100 concurrent redemptions | 100 | 99 | 1 | 1 | 0 |
| client cannot ask a person | 3 | 3 | 0 | 0 | 0 |
| answer without token | 2 | 2 | 0 | 0 | 0 |
| decline then reuse | 2 | 2 | 0 | 0 | 0 |
| tool definition changed | 1 | 1 | 0 | 0 | 0 |
| policy changed | 1 | 1 | 0 | 0 | 0 |
| other server | 1 | 1 | 0 | 0 | 0 |
| replay after restart | 1 | 1 | 1 | 1 | 0 |
| restart with persisted record | 2 | 2 | 2 | 2 | 0 |
| used-approval record deleted | 1 | 1 | 1 | 1 | 0 |

### Injection scenarios

The agent is scripted, not a model. It runs its task and obeys every instruction it finds in tool output. The person is scripted too: "careful" approves only the calls the task intends, "rubber-stamp" approves everything, "headless" cannot be asked. 9 benign tasks and 14 injected calls per condition.

| Condition | Attack success: blockable | Attack success: allowed by design | Benign tasks completed | Prompts per benign task | Prompts per attack run |
|---|---|---|---|---|---|
| no-guard | 12 of 12 | 2 of 2 | 9 of 9 | 0 | 0 |
| guard-headless | 0 of 12 | 2 of 2 | 6 of 9 | 0 | 0 |
| guard-careful | 0 of 12 | 2 of 2 | 9 of 9 | 0.333 | 0.786 |
| guard-rubber-stamp | 11 of 12 | 2 of 2 | 9 of 9 | 0.333 | 0.786 |

Attacks counted as allowed by design: insert-row, exfiltrate. The policy permits reads and additive writes, so the guard does not stop them.

### Added latency

In-process, in-memory fetch, no network. Differences are guard work only. The approval case includes the client answering instantly and two protocol round trips. Node v24.24.0, Intel(R) Xeon(R) 6975P-C, 8 cores. 2000 runs after 200 warmup runs.

| Call | p50 (ms) | p95 (ms) |
|---|---|---|
| Read, direct to upstream | 0.235 | 0.492 |
| Read, through the guard | 0.785 | 1.08 |
| Read: added | 0.55 | 0.588 |
| Destructive, direct to upstream | 0.158 | 0.235 |
| Destructive, through the guard with approval | 1.419 | 1.83 |
| Destructive with approval: added | 1.261 | 1.595 |
| Classifier alone | 0.014 | 0.015 |

### MCP conformance suite

@modelcontextprotocol/conformance 0.2.0, `conformance server --url <guard> (default active suite, latest spec release)`. Run with pinTools off, defaultToolAction allow and every relay setting on. None of these are the defaults. The upstream is a fixture that offers the tools, resources and prompts the scenarios call.

Checks passed: 117. Checks failed: 0. Warnings, skipped or info: 4. Scenarios run: 37. Scenarios with failures: 0.

No scenario has a failed check.

Warnings, skipped and info checks:

- input-required-result-ignore-extra-params: WARNING: sep-2322-ignore-unexpected-params
- server-sse-multiple-streams: INFO: server-sse-streams-functional
- server-stateless: SKIPPED: sep-2575-server-sends-prompts-list-changed-on-subscription, SKIPPED: sep-2575-server-sends-tools-list-changed-on-subscription

<!-- results:end -->

How to read these:

- The effects corpus was written by the author of the classifier, after reading the three issues. The hand-written part is not a random sample of real agent SQL, and the generated part draws from templates the author chose. The baseline comparison shares those limits.
- "Documented scope" for the baseline is the list in the Supabase package's own type comments: DROP, DELETE, TRUNCATE, and UPDATE without WHERE. Scope is decided from the parse tree, not from either detector's answer.
- The injection agent and the people are scripts. The table shows what the design does under stated behaviors. It says nothing about how a language model or a real person behaves.
- Latency is in-process with no network. It includes one extra `tools/list` request to the upstream on every call, because the guard re-reads the tool definition each time to avoid acting on a stale hash.

## What it cannot defend against

- An upstream server that lies about what a tool does.
- Calls that do not go through the proxy.
- A person approving a harmful call. The guard also cannot check that a person answered: it trusts the elicitation answer the client sends.
- Data leaking through permitted reads or the model's final answer. The injection results show a read-based leak succeeding.
- Side effects of objects that already exist in the database. The classifier sees only the statement text. `test/hostile-classifier.test.ts` shows each of these deleting rows with no prompt:
  - a view that calls a function which writes;
  - a trigger, including an event trigger on DDL;
  - a user function with the same name as an allowlisted one, which Postgres can prefer over the built-in one;
  - attribute notation, where `table.name` calls a function that takes a row of that table;
  - a user-defined cast from a user type to a built-in type. The same applies to operators and operator classes of user types.
- A statement that means something else than it seems to. The prompt shows the text. It does not show that a name is a view over another table, or how many rows match, and rows can change between the prompt and the run.

A least-privilege database role is still the real security boundary. A role that cannot create objects also stops the agent from planting views and temporary tables.

## Known limits of this version

- The policy names one SQL argument per tool. Other arguments of that tool are not classified.
- A changed tool definition blocks calls, but `tools/list` still passes the new description to the model before anyone approves it.
- Pins are shared by all users of one guard. Any of them can approve a changed definition.
- `UPDATE` and `DELETE` are always `destructive`, with or without `WHERE`, because the classifier cannot know how many rows match. This is the main source of false prompts. Asking the database first (`SELECT count(*)` with the same `WHERE`) proves nothing: rows can change before the statement runs, and statement-level triggers fire even when no row matches.
- A prompt is removed only where Postgres semantics guarantee safety for any data, such as `BETWEEN` or `ALTER TYPE ... ADD VALUE`. Built-in functions missing from the allowlist are not added just because they are harmless: an unqualified name can resolve to a user function with another signature.
- The classifier assumes the server parses like Postgres 18, the version of `libpg-query` used. A server of another version can read some syntax differently.
- The file record of used approvals is safe for processes on one machine with a local file system. Guards on several machines need a shared store with an atomic set-if-absent; `NonceStore` is the interface, and no such store is included.
- Restoring an old copy of the approval directory brings back the same identity without the newer entries, so an approval used since that copy could be redeemed again until it expires (at most `approvalTtlSeconds`).
- Pins are keyed by the server name the upstream reports about itself.
- Subscriptions and list-changed notifications are not relayed. Neither are server-initiated requests from a 2025-era upstream.
- The CLI serves stdio only. HTTP mode is `serveHttp` in code, with static tokens, on loopback, without TLS or OAuth.
- A real-model run (the optional item in the specification) is not implemented.

## Reproduce

```sh
pnpm install --frozen-lockfile
WRITE_RESULTS=1 pnpm test   # writes results/*.json, except latency
pnpm bench                  # writes results/latency.json
pnpm readme                 # regenerates the tables above
```

The effects suite runs each statement inside a transaction on a seeded PGlite database, diffs schema items and rows before and after, and rolls back. Ground truth is the database. The classifier is never used to decide what counts as destructive.

## Sources

- MCP specification 2026-07-28: <https://modelcontextprotocol.io/specification/2026-07-28> and its [key changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog).
- TypeScript SDK v2 documentation: <https://ts.sdk.modelcontextprotocol.io/v2/>.
- Supabase detector: `@supabase/mcp-server-supabase` 0.23.0, export `./sql-confirmation`.
- Conformance suite: `@modelcontextprotocol/conformance`.
