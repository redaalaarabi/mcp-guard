import { createServer, type Server as HttpServer } from 'node:http';
import { localhostHostValidation, localhostOriginValidation, toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler } from '@modelcontextprotocol/server';
import type { Guard } from './guard.ts';

/**
 * Serve the guard over Streamable HTTP on a loopback address. The Host and Origin checks stop DNS rebinding.
 * The handler does no authentication: put a verifier in front of it before binding anywhere but loopback.
 */
export async function serveHttp(guard: Guard, port: number, host = '127.0.0.1'): Promise<{ server: HttpServer; url: string; close: () => Promise<void> }> {
  const handler = createMcpHandler(() => guard.createServer());
  const nodeHandler = toNodeHandler(handler);
  const validateHost = localhostHostValidation();
  const validateOrigin = localhostOriginValidation();
  const server = createServer((req, res) => {
    if (!validateHost(req, res) || !validateOrigin(req, res)) return;
    void nodeHandler(req, res);
  });
  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const address = server.address();
  const actual = typeof address === 'object' && address ? address.port : port;
  return {
    server,
    url: `http://${host}:${actual}/mcp`,
    close: async () => {
      await handler.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
