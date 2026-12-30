import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';

describe('demo', () => {
  it('runs and shows the decline, the replay rejection and the intact tables', () => {
    const out = execFileSync('node', ['scripts/demo.ts'], { encoding: 'utf8' });
    expect(out).toContain('person declines -> mcp-guard: the call was not approved.');
    expect(out).toContain('approval already used');
    expect(out).toContain('approval was for a different arguments');
    expect(out).toMatch(/users:\s+\[\{"count":3\}\]/);
  });
});
