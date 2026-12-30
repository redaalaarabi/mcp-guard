#!/usr/bin/env node
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import { guardFromConfig } from './config.ts';

const path = process.argv[2];
if (!path) {
  console.error('usage: node src/cli.ts <config.json>');
  process.exit(2);
}

const { guard, close } = await guardFromConfig(path);
const handle = serveStdio(() => guard.createServer());
console.error('mcp-guard: listening on stdio');
process.on('SIGINT', () => void handle.close().then(close).then(() => process.exit(0)));
