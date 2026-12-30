import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { ApprovalService, MemoryNonceStore, parseKey, type Binding } from '../src/approval.ts';

const binding: Binding = { user: 'u', server: 's', toolHash: 't', argsHash: 'a', policyHash: 'p' };

describe('approval token', () => {
  it('does not reveal its contents', () => {
    const token = new ApprovalService({ key: randomBytes(32) }).issue({ ...binding, user: 'distinctive-user-name' }, 60);
    const decoded = Buffer.from(token.slice(3), 'base64url').toString('latin1');
    expect(token).not.toContain('distinctive-user-name');
    expect(decoded).not.toContain('distinctive-user-name');
  });

  it('redeems once and then reports it as used', async () => {
    const svc = new ApprovalService({ key: randomBytes(32) });
    const token = svc.issue(binding, 60);
    expect(await svc.redeem(token, binding)).toEqual({ ok: true, kind: 'approval' });
    expect(await svc.redeem(token, binding)).toEqual({ ok: false, reason: 'approval already used' });
  });

  it('does not consume the nonce when a binding does not match', async () => {
    const svc = new ApprovalService({ key: randomBytes(32) });
    const token = svc.issue(binding, 60);
    expect((await svc.redeem(token, { ...binding, argsHash: 'other' })).ok).toBe(false);
    expect((await svc.redeem(token, binding)).ok).toBe(true);
  });

  it('two instances with the same key and a shared store redeem a token once between them', async () => {
    const key = randomBytes(32);
    const store = new MemoryNonceStore();
    const a = new ApprovalService({ key, nonceStore: store });
    const b = new ApprovalService({ key, nonceStore: store });
    const token = a.issue(binding, 60);
    expect([(await a.redeem(token, binding)).ok, (await b.redeem(token, binding)).ok]).toEqual([true, false]);
  });

  it('accepts only 32-byte keys', () => {
    expect(() => parseKey(Buffer.alloc(16).toString('base64'))).toThrow();
    expect(parseKey(Buffer.alloc(32).toString('base64'))).toHaveLength(32);
    expect(() => new ApprovalService({ key: Buffer.alloc(31) })).toThrow();
  });
});
