import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

/**
 * What an approval is bound to. All of it is inside an authenticated-encrypted
 * token, so the client that carries the token cannot read or change it.
 */
export interface Binding {
  user: string;
  server: string;
  /** Hash of the tool definition the call was approved against. */
  toolHash: string;
  /** Hash of the canonical JSON of the call arguments. */
  argsHash: string;
  policyHash: string;
}

interface Claims extends Binding {
  v: 1;
  /** Expiry, milliseconds since the epoch. */
  exp: number;
  nonce: string;
}

const AAD = Buffer.from('mcp-guard/approval/v1');
const PREFIX = 'g1.';

export function parseKey(base64: string): Buffer {
  const key = Buffer.from(base64, 'base64');
  if (key.length !== 32) throw new Error('approval key must be 32 bytes, base64-encoded');
  return key;
}

/** Atomic one-time use. `consume` returns true for the first caller of a nonce and false for every later one. */
export interface NonceStore {
  consume(nonce: string, expiresAt: number, now: number): boolean | Promise<boolean>;
}

/**
 * In-process store. The check and the insert run in one synchronous step, so two
 * concurrent redemptions cannot both succeed. Running several proxy processes
 * needs a shared store with an atomic set-if-absent (for example Redis SET NX).
 */
export class MemoryNonceStore implements NonceStore {
  private readonly used = new Map<string, number>();

  consume(nonce: string, expiresAt: number, now: number): boolean {
    for (const [n, exp] of this.used) if (exp <= now) this.used.delete(n);
    if (this.used.has(nonce)) return false;
    this.used.set(nonce, expiresAt);
    return true;
  }
}

export type Redemption = { ok: true } | { ok: false; reason: string };

export interface ApprovalOptions {
  /** 32-byte AES-256-GCM key. Every proxy instance that may redeem a token needs the same key. */
  key: Buffer;
  nonceStore?: NonceStore;
  now?: () => number;
}

export class ApprovalService {
  private readonly key: Buffer;
  private readonly store: NonceStore;
  readonly now: () => number;

  constructor(options: ApprovalOptions) {
    if (options.key.length !== 32) throw new Error('approval key must be 32 bytes');
    this.key = options.key;
    this.store = options.nonceStore ?? new MemoryNonceStore();
    this.now = options.now ?? Date.now;
  }

  issue(binding: Binding, ttlSeconds: number): string {
    const claims: Claims = {
      v: 1,
      ...binding,
      exp: this.now() + ttlSeconds * 1000,
      nonce: randomBytes(16).toString('base64url'),
    };
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(AAD);
    const body = Buffer.concat([cipher.update(JSON.stringify(claims), 'utf8'), cipher.final()]);
    return PREFIX + Buffer.concat([iv, body, cipher.getAuthTag()]).toString('base64url');
  }

  private open(token: string): Claims | undefined {
    if (!token.startsWith(PREFIX)) return undefined;
    const encoded = token.slice(PREFIX.length);
    const raw = Buffer.from(encoded, 'base64url');
    // Reject non-canonical encodings, so one token has exactly one valid spelling.
    if (raw.length < 12 + 16 + 1 || raw.toString('base64url') !== encoded) return undefined;
    try {
      const decipher = createDecipheriv('aes-256-gcm', this.key, raw.subarray(0, 12));
      decipher.setAAD(AAD);
      decipher.setAuthTag(raw.subarray(raw.length - 16));
      const plain = Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]);
      const claims = JSON.parse(plain.toString('utf8')) as Claims;
      return claims.v === 1 ? claims : undefined;
    } catch {
      return undefined;
    }
  }

  /**
   * Check every binding, then consume the nonce. The nonce is consumed only when
   * everything else matched, and in one atomic step.
   */
  async redeem(token: string, expected: Binding): Promise<Redemption> {
    const c = this.open(token);
    if (!c) return { ok: false, reason: 'approval token is not valid' };
    const now = this.now();
    if (c.exp <= now) return { ok: false, reason: 'approval expired' };
    const labels = { user: 'user', server: 'server', toolHash: 'tool definition', argsHash: 'arguments', policyHash: 'policy' } as const;
    for (const field of Object.keys(labels) as (keyof typeof labels)[]) {
      if (c[field] !== expected[field]) return { ok: false, reason: `approval was for a different ${labels[field]}` };
    }
    if (!(await this.store.consume(c.nonce, c.exp, now))) return { ok: false, reason: 'approval already used' };
    return { ok: true };
  }
}
