import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

interface Scenario { scenario: string; passed: number; failed: number; failures: { check: string; message: string }[] }

describe('MCP conformance suite against the guard', () => {
  it('has no failed check, with relaying switched on', () => {
    // Writes results/conformance.json.
    execFileSync('node', ['scripts/conformance.ts'], { stdio: 'pipe' });
    const { scenarios } = JSON.parse(readFileSync('results/conformance.json', 'utf8')) as { scenarios: Scenario[] };
    expect(scenarios.length).toBeGreaterThan(30);
    expect(scenarios.filter((s) => s.failed > 0)).toEqual([]);
  });
});
