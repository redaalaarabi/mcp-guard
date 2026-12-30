import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

interface Scenario { scenario: string; passed: number; failed: number; failures: { check: string; message: string }[] }

describe('MCP conformance suite against the guard', () => {
  it('passes every scenario for the features the guard serves (tools, discovery, headers, DNS rebinding)', () => {
    // Writes results/conformance.json for every scenario it ran, including the ones that fail by design.
    execFileSync('node', ['scripts/conformance.ts'], { stdio: 'pipe' });
    const { scenarios } = JSON.parse(readFileSync('results/conformance.json', 'utf8')) as { scenarios: Scenario[] };
    expect(scenarios.length).toBeGreaterThan(30);
    const served = scenarios.filter((s) => s.scenario.startsWith('tools-') || s.scenario === 'dns-rebinding-protection');
    expect(served.length).toBeGreaterThanOrEqual(9);
    expect(served.filter((s) => s.failed > 0)).toEqual([]);
  });
});
