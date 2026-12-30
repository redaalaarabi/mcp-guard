import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

export type PinStatus = 'pinned' | 'new' | 'changed';

/**
 * Hash of each tool definition a person has approved, per upstream server.
 * With a file, pins survive restarts. Without one they live for the process.
 */
export class PinStore {
  // Maps, because server and tool names come from the upstream and may be "constructor" or "__proto__".
  private readonly pins = new Map<string, Map<string, string>>();
  private readonly file?: string;

  constructor(file?: string) {
    this.file = file;
    if (file && existsSync(file)) {
      const stored = JSON.parse(readFileSync(file, 'utf8')) as Record<string, Record<string, string>>;
      for (const [server, tools] of Object.entries(stored)) this.pins.set(server, new Map(Object.entries(tools)));
    }
  }

  status(server: string, tool: string, hash: string): PinStatus {
    const pinned = this.pins.get(server)?.get(tool);
    if (pinned === undefined) return 'new';
    return pinned === hash ? 'pinned' : 'changed';
  }

  set(server: string, tool: string, hash: string): void {
    let tools = this.pins.get(server);
    if (!tools) this.pins.set(server, (tools = new Map()));
    tools.set(tool, hash);
    if (this.file) {
      const tmp = `${this.file}.tmp`;
      const out = Object.fromEntries([...this.pins].map(([s, t]) => [s, Object.fromEntries(t)]));
      writeFileSync(tmp, JSON.stringify(out, null, 2) + '\n');
      renameSync(tmp, this.file);
    }
  }
}
