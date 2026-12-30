import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server as HttpServer } from 'node:http';
import { localhostHostValidation, localhostOriginValidation, toNodeHandler } from '@modelcontextprotocol/node';
import {
  bearerAuthChallengeResponse,
  createMcpHandler,
  OAuthError,
  OAuthErrorCode,
  verifyBearerToken,
  type AuthInfo,
  type OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import type { Guard } from './guard.ts';

export interface HttpOptions {
  /** One bearer token for each user name. Tokens need at least 32 characters; generate them randomly. */
  tokens: Record<string, string>;
  /** Default: a free port. */
  port?: number;
}

const digest = (text: string): Buffer => createHash('sha256').update(text).digest();

function staticTokens(tokens: Record<string, string>): OAuthTokenVerifier {
  const users = Object.entries(tokens).map(([user, token]) => {
    if (token.length < 32) throw new Error(`the token for "${user}" is shorter than 32 characters`);
    return { user, digest: digest(token) };
  });
  if (users.length === 0) throw new Error('HTTP mode needs at least one user token');
  if (new Set(users.map((u) => u.digest.toString('hex'))).size !== users.length) throw new Error('two users have the same token');
  return {
    verifyAccessToken: async (token) => {
      const given = digest(token);
      const match = users.find((u) => timingSafeEqual(u.digest, given));
      if (!match) throw new OAuthError(OAuthErrorCode.InvalidToken, 'unknown token');
      // The SDK refuses tokens without an expiry. These are checked again on every request.
      return { token, clientId: match.user, scopes: [], expiresAt: Math.floor(Date.now() / 1000) + 60 };
    },
  };
}

/**
 * Serve the guard over Streamable HTTP. Every request needs a bearer token, and the token decides
 * which user the call is recorded and approved under. These are static tokens, not the MCP OAuth
 * authorization flow. There is no TLS, so the server listens on the loopback address only; the Host
 * and Origin checks stop DNS rebinding.
 */
export async function serveHttp(guard: Guard, options: HttpOptions): Promise<{ server: HttpServer; url: string; close: () => Promise<void> }> {
  const verifier = staticTokens(options.tokens);
  const handler = createMcpHandler(() => guard.createServer());
  const nodeHandler = toNodeHandler(handler);
  const validateHost = localhostHostValidation();
  const validateOrigin = localhostOriginValidation();

  const server = createServer(async (req: IncomingMessage & { auth?: AuthInfo }, res) => {
    if (!validateHost(req, res) || !validateOrigin(req, res)) return;
    try {
      req.auth = await verifyBearerToken(req.headers.authorization, { verifier });
    } catch (e) {
      const refusal = bearerAuthChallengeResponse(e);
      res.writeHead(refusal.status, Object.fromEntries(refusal.headers));
      res.end(await refusal.text());
      return;
    }
    await nodeHandler(req, res);
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port ?? 0, '127.0.0.1', resolve);
  });
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : options.port;
  return {
    server,
    url: `http://127.0.0.1:${port}/mcp`,
    close: async () => {
      await handler.close();
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
