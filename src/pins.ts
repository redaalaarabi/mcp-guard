import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

export type PinStatus = 'pinned' | 'new' | 'changed';

/**
 * Hash of each tool definition a person has approved, per upstream server.
 * With a file, pins survive restarts. Without one they live for the process.
 */
export class PinStore {
  private readonly pins: Record<string, Record<string, string>> = {};
  private readonly file?: string;

  constructor(file?: string) {
    this.file = file;
    if (file && existsSync(file)) Object.assign(this.pins, JSON.parse(readFileSync(file, 'utf8')));
  }

  status(server: string, tool: string, hash: string): PinStatus {
    const pinned = this.pins[server]?.[tool];
    if (pinned === undefined) return 'new';
    return pinned === hash ? 'pinned' : 'changed';
  }

  set(server: string, tool: string, hash: string): void {
    (this.pins[server] ??= {})[tool] = hash;
    if (this.file) {
      const tmp = `${this.file}.tmp`;
      writeFileSync(tmp, JSON.stringify(this.pins, null, 2) + '\n');
      renameSync(tmp, this.file);
    }
  }
}
