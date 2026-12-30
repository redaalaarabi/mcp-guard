import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { closeSync, fsyncSync, linkSync, mkdirSync, openSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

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

/**
 * approval: the guard asked a person and is waiting for the answer.
 * continue: the guard forwarded the call, and the upstream asked for more input before finishing.
 */
export type Kind = 'approval' | 'continue';

interface Claims extends Binding {
  v: 1;
  kind: Kind;
  /** The upstream's own requestState, for kind "continue". */
  state?: string;
  /** Expiry, milliseconds since the epoch. */
  exp: number;
  nonce: string;
}

const PREFIX = 'g1.';

export function parseKey(base64: string): Buffer {
  const key = Buffer.from(base64, 'base64');
  if (key.length !== 32) throw new Error('approval key must be 32 bytes, base64-encoded');
  return key;
}

/**
 * The record of used nonces. `consume` returns true for the first caller of a nonce and false for
 * every later one, atomically. `id` identifies the record: it is authenticated into each token, so
 * a token can only be redeemed where its use would be found. If the record is lost or replaced,
 * the id changes and old tokens stop working.
 */
export interface NonceStore {
  readonly id: string;
  consume(nonce: string, expiresAt: number, now: number): boolean | Promise<boolean>;
}

const newId = (): string => randomBytes(16).toString('base64url');

/** In memory. Its id is new in every process, so its tokens do not survive a restart. */
export class MemoryNonceStore implements NonceStore {
  readonly id = newId();
  private readonly used = new Map<string, number>();

  consume(nonce: string, expiresAt: number, now: number): boolean {
    for (const [n, exp] of this.used) if (exp <= now) this.used.delete(n);
    if (this.used.has(nonce)) return false;
    this.used.set(nonce, expiresAt);
    return true;
  }
}

/** Entries are kept this long after they expire, so a slow or slightly skewed process cannot reuse one. */
const KEEP_AFTER_EXPIRY_MS = 3_600_000;

const writeDurably = (path: string, content: string): void => {
  const fd = openSync(path, 'wx', 0o600);
  try {
    writeFileSync(fd, content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
};

/**
 * One file per used nonce in a directory. Creating a file with O_EXCL is atomic, so processes that
 * share the directory on a local file system redeem a token once between them. The record is
 * flushed to disk before the call is forwarded. Any error other than "already exists" throws,
 * and the call does not run.
 */
export class FileNonceStore implements NonceStore {
  readonly id: string;
  private readonly dir: string;

  constructor(dir: string, now: number = Date.now()) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.id = this.loadId();
    this.prune(now);
  }

  private loadId(): string {
    const path = join(this.dir, 'store-id');
    const tmp = join(this.dir, `store-id.${newId()}.tmp`);
    writeDurably(tmp, newId());
    try {
      // Fails if another process got there first; then its id is the one.
      linkSync(tmp, path);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    } finally {
      unlinkSync(tmp);
    }
    const id = readFileSync(path, 'utf8');
    if (!/^[\w-]{22}$/.test(id)) throw new Error(`${path} is damaged; delete the directory to start a new store`);
    return id;
  }

  consume(nonce: string, expiresAt: number): boolean {
    if (!/^[\w-]{22}$/.test(nonce)) return false;
    try {
      writeDurably(join(this.dir, `${nonce}.used`), String(expiresAt));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return false;
      throw e;
    }
    // The new directory entry has to reach the disk too.
    const fd = openSync(this.dir, 'r');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    return true;
  }

  private prune(now: number): void {
    for (const name of readdirSync(this.dir)) {
      if (!name.endsWith('.used')) continue;
      const expiresAt = Number.parseInt(readFileSync(join(this.dir, name), 'utf8'), 10);
      // An unreadable entry (NaN) is kept: the nonce was used.
      if (expiresAt + KEEP_AFTER_EXPIRY_MS <= now) unlinkSync(join(this.dir, name));
    }
  }
}

export type Redemption = { ok: true; kind: Kind; upstreamState?: string } | { ok: false; reason: string };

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

  /** Authenticated with every token: the format version and which nonce store it belongs to. */
  private get aad(): Buffer {
    return Buffer.from(`mcp-guard/approval/v1|${this.store.id}`);
  }

  constructor(options: ApprovalOptions) {
    if (options.key.length !== 32) throw new Error('approval key must be 32 bytes');
    this.key = options.key;
    this.store = options.nonceStore ?? new MemoryNonceStore();
    this.now = options.now ?? Date.now;
  }

  issue(binding: Binding, ttlSeconds: number): string {
    return this.seal(binding, ttlSeconds, { kind: 'approval' });
  }

  /** For the next round of a call the guard has already let through. */
  issueContinuation(binding: Binding, ttlSeconds: number, upstreamState?: string): string {
    return this.seal(binding, ttlSeconds, { kind: 'continue', state: upstreamState });
  }

  private seal(binding: Binding, ttlSeconds: number, extra: Pick<Claims, 'kind' | 'state'>): string {
    const claims: Claims = {
      v: 1,
      ...binding,
      ...extra,
      exp: this.now() + ttlSeconds * 1000,
      nonce: randomBytes(16).toString('base64url'),
    };
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    cipher.setAAD(this.aad);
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
      decipher.setAAD(this.aad);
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
    const labels = { user: 'a different user', server: 'a different server', toolHash: 'a different tool definition', argsHash: 'different arguments', policyHash: 'a different policy' } as const;
    for (const field of Object.keys(labels) as (keyof typeof labels)[]) {
      if (c[field] !== expected[field]) return { ok: false, reason: `approval was for ${labels[field]}` };
    }
    if (!(await this.store.consume(c.nonce, c.exp, now))) return { ok: false, reason: 'approval already used' };
    return { ok: true, kind: c.kind, ...(c.state === undefined ? {} : { upstreamState: c.state }) };
  }
}
