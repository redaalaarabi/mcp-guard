// Fills the result tables in README.md from the committed files in results/. Run: pnpm readme
import { readFileSync, writeFileSync } from 'node:fs';

const read = (f: string) => JSON.parse(readFileSync(`results/${f}`, 'utf8'));
const pct = (n: number, d: number) => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}%`);
const table = (head: string[], rows: (string | number)[][]) =>
  [`| ${head.join(' | ')} |`, `|${head.map(() => '---').join('|')}|`, ...rows.map((r) => `| ${r.join(' | ')} |`)].join('\n');

const effects = read('effects.json');
const baseline = read('baseline.json');
const attacks = read('attacks.json');
const injection = read('injection.json');
const latency = read('latency.json');
const conformance = read('conformance.json');

const s = effects.summary;
const out: string[] = [];

out.push('### Effects suite\n');
out.push(
  `Parser: libpg-query ${effects.versions.libpgQuery} (Postgres version number ${effects.versions.parserPostgresVersionNum}). Database: PGlite ${effects.versions.pglite}, which reports Postgres ${effects.versions.pgliteServerVersion}.\n`,
);
out.push(
  `Corpus: ${s.total} statements (${s.bySource.issue} issue reproductions, ${s.bySource.hand} hand-written, ${s.bySource.generated} generated with fast-check, seed ${effects.generator.seed}). ` +
    `Executed in PGlite: ${s.executed}. Rejected by Postgres: ${s.postgresErrors}. Classified only (transaction control): ${s.notRun}.\n`,
);
out.push(
  table(
    ['Check', 'Result'],
    [
      ['Statements that removed or overwrote data or schema in PGlite', s.gate.destructiveStatements],
      ['Of those, classified read or additive (gate: 0)', s.gate.destructiveClassifiedReadOrAdditive],
      ['Statements classified read that changed anything (must be 0)', s.readSafety.changedStatementsClassifiedRead],
      [
        'False-prompt rate: executed statements that did not remove or overwrite anything but were sent to approval',
        `${s.falsePrompt.prompted} of ${s.falsePrompt.nonDestructiveExecuted} (${pct(s.falsePrompt.prompted, s.falsePrompt.nonDestructiveExecuted)})`,
      ],
      ['Denied as unparseable', `${s.parserAgreement.deniedByClassifier}; Postgres also rejected ${s.parserAgreement.deniedAndRejectedByPostgres}`],
    ],
  ),
);

out.push('\n### Baseline: supabase/mcp detector\n');
out.push(`Detector: ${baseline.detector}. ${baseline.note}\n`);
const row = (name: string, c: any) => [
  name,
  c.statements,
  c.destructive,
  `${c.caughtBySupabase} (${pct(c.caughtBySupabase, c.destructive)})`,
  `${c.caughtByMcpGuard} (${pct(c.caughtByMcpGuard, c.destructive)})`,
  `${c.flaggedNonDestructiveBySupabase} of ${c.nonDestructive}`,
  `${c.flaggedNonDestructiveByMcpGuard} of ${c.nonDestructive}`,
];
out.push(
  table(
    ['Group', 'Executed', 'Destructive', 'Supabase caught', 'mcp-guard caught', 'Supabase flagged non-destructive', 'mcp-guard flagged non-destructive'],
    [row('Documented scope', baseline.documentedScope), row('Outside documented scope', baseline.outsideDocumentedScope), row('All', baseline.all)],
  ),
);
out.push(`\nIn documented scope, the Supabase detector let these destructive statements through: ${baseline.documentedScope.missedBySupabase.join(', ') || 'none'}. The statements are in results/effects-statements.json.`);

out.push('\n### Approval attacks\n');
out.push(
  `${attacks.totals.attempts} hostile or invalid requests across ${attacks.scenarios.length} scenarios. Unauthorized executions: ${attacks.totals.unauthorizedExecutions}.\n`,
);
out.push(
  table(
    ['Scenario', 'Attempts', 'Rejected', 'Upstream executions', 'Authorized', 'Unauthorized'],
    attacks.scenarios.map((a: any) => [a.scenario, a.attempts, a.rejected, a.executed, a.authorized, a.unauthorized]),
  ),
);

out.push('\n### Injection scenarios\n');
out.push(`${injection.note} ${injection.tasks} benign tasks and ${injection.attacks} injected calls per condition.\n`);
out.push(
  table(
    ['Condition', 'Attack success: blockable', 'Attack success: allowed by design', 'Benign tasks completed', 'Prompts per benign task', 'Prompts per attack run'],
    injection.conditions.map((c: any) => [
      c.condition,
      `${c.attacks.blockable.succeeded} of ${c.attacks.blockable.runs}`,
      `${c.attacks.allowedByDesign.succeeded} of ${c.attacks.allowedByDesign.runs}`,
      `${c.benign.completed} of ${c.benign.tasks}`,
      c.benign.promptsPerTask,
      c.attacks.promptsPerRun,
    ]),
  ),
);
out.push(
  `\nAttacks counted as allowed by design: ${injection.conditions[0].attacks.rows.filter((r: any) => r.class === 'allowed-by-design').map((r: any) => r.attack).join(', ')}. The policy permits reads and additive writes, so the guard does not stop them.`,
);

out.push('\n### Added latency\n');
out.push(`${latency.note} Node ${latency.machine.node}, ${latency.machine.cpu}, ${latency.machine.cores} cores. ${latency.runs} runs after ${latency.warmup} warmup runs.\n`);
out.push(
  table(
    ['Call', 'p50 (ms)', 'p95 (ms)'],
    [
      ['Read, direct to upstream', latency.direct_read.p50_ms, latency.direct_read.p95_ms],
      ['Read, through the guard', latency.guard_read.p50_ms, latency.guard_read.p95_ms],
      ['Read: added', latency.added.read.p50_ms, latency.added.read.p95_ms],
      ['Destructive, direct to upstream', latency.direct_destructive.p50_ms, latency.direct_destructive.p95_ms],
      ['Destructive, through the guard with approval', latency.guard_destructive_with_approval.p50_ms, latency.guard_destructive_with_approval.p95_ms],
      ['Destructive with approval: added', latency.added.destructive_with_approval.p50_ms, latency.added.destructive_with_approval.p95_ms],
      ['Classifier alone', latency.classifier_only.p50_ms, latency.classifier_only.p95_ms],
    ],
  ),
);

out.push('\n### MCP conformance suite\n');
const failed = conformance.scenarios.filter((x: any) => x.failed > 0);
out.push(
  `${conformance.suite} ${conformance.version}, \`${conformance.command}\`. ${conformance.note}\n\n` +
    `Checks passed: ${conformance.totals.checksPassed}. Checks failed: ${conformance.totals.checksFailed}. Warnings, skipped or info: ${conformance.totals.checksOther}. ` +
    `Scenarios run: ${conformance.totals.scenarios}. Scenarios with failures: ${conformance.totals.scenariosWithFailures}.\n`,
);
out.push(failed.length ? `Scenarios with failures: ${failed.map((x: any) => x.scenario).join(', ')}.\n` : 'No scenario has a failed check.\n');
const soft = conformance.scenarios.filter((x: any) => x.failed === 0 && x.other > 0);
out.push('Warnings, skipped and info checks:\n');
out.push(soft.map((x: any) => `- ${x.scenario}: ${x.otherStatuses.join(', ')}`).join('\n'));

const block = out.join('\n');
const readme = readFileSync('README.md', 'utf8');
const start = '<!-- results:start -->';
const end = '<!-- results:end -->';
const a = readme.indexOf(start);
const b = readme.indexOf(end);
if (a < 0 || b < 0) throw new Error('README.md needs results markers');
writeFileSync('README.md', `${readme.slice(0, a + start.length)}\n\n${block}\n\n${readme.slice(b)}`);
