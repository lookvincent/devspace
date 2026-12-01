import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { loadConfig } from "./config.js";
import { createServer } from "./server.js";
import { writeTestDevspaceConfig } from "./test-support/config.js";

// Gemini's custom connected app registers through DCR with this redirect host.
const GEMINI_REDIRECT = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test";

interface RunningServer {
  baseUrl: string;
  mcpUrl: string;
}

async function startServer(t: test.TestContext, root: string): Promise<RunningServer> {
  const config = loadConfig(writeTestDevspaceConfig(join(root, "config"), {
    server: { publicBaseUrl: "https://agent.example.com" },
    storage: { stateDir: join(root, "state") },
    workspaces: { allowedRoots: [root] },
    oauth: { allowedRedirectHosts: ["chatgpt.com", "localhost", "127.0.0.1", "oauth-redirect.googleusercontent.com"] },
    logging: { level: "silent" },
  }));
  const running = createServer(config);
  const listener = running.app.listen(0, "127.0.0.1");
  t.after(async () => {
    await running.close();
    listener.closeAllConnections();
    await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
    await rm(root, { recursive: true, force: true });
  });
  await once(listener, "listening");
  const address = listener.address();
  assert.ok(address && typeof address !== "string");
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return { baseUrl, mcpUrl: `${baseUrl}/mcp` };
}

async function registerClient(baseUrl: string): Promise<{ client_id: string }> {
  const response = await fetch(`${baseUrl}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "generic-mcp-client",
      redirect_uris: [GEMINI_REDIRECT],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }),
  });
  assert.equal(response.status, 201);
  return await response.json() as { client_id: string };
}

interface AuthorizeOptions {
  clientId: string;
  scope?: string;
  resource?: string;
  verifier: string;
  challenge: string;
}

async function approve(
  baseUrl: string,
  { clientId, scope, resource, verifier, challenge }: AuthorizeOptions,
): Promise<{ status: number; location: string }> {
  const form = new URLSearchParams({
    client_id: clientId,
    redirect_uri: GEMINI_REDIRECT,
    response_type: "code",
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "state-1",
    owner_token: "test-owner-token-that-is-long-enough",
  });
  if (scope !== undefined) form.set("scope", scope);
  if (resource !== undefined) form.set("resource", resource);
  const response = await fetch(`${baseUrl}/authorize`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form,
    redirect: "manual",
  });
  return { status: response.status, location: response.headers.get("location") ?? "" };
}

async function callMcp(mcpUrl: string, accessToken: string): Promise<{ status: number; body: string }> {
  const response = await fetch(mcpUrl, {
    method: "POST",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "compat-test", version: "1.0.0" } },
    }),
    signal: AbortSignal.timeout(5000),
  });
  return { status: response.status, body: await response.text() };
}

function pkce(): { verifier: string; challenge: string } {
  const verifier = randomBytes(32).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

test("authorize defaults omitted resource and scope to this server's values", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-oauth-compat-"));
  const { baseUrl, mcpUrl } = await startServer(t, root);
  const client = await registerClient(baseUrl);
  const { verifier, challenge } = pkce();

  // GET renders the owner-password form even though the client sent neither parameter.
  const authorizeUrl = new URL(`${baseUrl}/authorize`);
  authorizeUrl.searchParams.set("client_id", client.client_id);
  authorizeUrl.searchParams.set("redirect_uri", GEMINI_REDIRECT);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");
  authorizeUrl.searchParams.set("state", "state-1");
  const form = await fetch(authorizeUrl, { redirect: "manual" });
  assert.equal(form.status, 200);
  const html = await form.text();
  assert.match(html, /name="owner_token"/);
  assert.match(html, /name="resource" value="https:\/\/agent\.example\.com\/mcp"/);
  assert.match(html, /name="scope" value="devspace"/);

  // POST approves and issues a code that is bound to the server's own resource.
  const approved = await approve(baseUrl, { clientId: client.client_id, verifier, challenge });
  assert.equal(approved.status, 302);
  const code = new URL(approved.location).searchParams.get("code");
  assert.ok(code);

  // Token exchange without a resource parameter still succeeds.
  const tokenResponse = await fetch(`${baseUrl}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: GEMINI_REDIRECT,
      client_id: client.client_id,
      code_verifier: verifier,
    }),
  });
  assert.equal(tokenResponse.status, 200);
  const tokens = await tokenResponse.json() as { access_token?: string; scope?: string };
  assert.ok(tokens.access_token);
  assert.equal(tokens.scope, "devspace");

  // The token carries the configured scope, so MCP requests are not rejected as
  // insufficient_scope (the failure mode when an omitted scope yields an empty set).
  const call = await callMcp(mcpUrl, tokens.access_token);
  assert.equal(call.status, 200, call.body);
  assert.match(call.body, /"serverInfo"/);
});

test("authorize still rejects a foreign resource and an unsupported scope", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "devspace-oauth-compat-negative-"));
  const { baseUrl } = await startServer(t, root);
  const client = await registerClient(baseUrl);

  const foreign = pkce();
  const foreignResult = await approve(baseUrl, {
    clientId: client.client_id,
    verifier: foreign.verifier,
    challenge: foreign.challenge,
    resource: "https://evil.example.com/mcp",
  });
  assert.equal(foreignResult.status, 302);
  assert.match(foreignResult.location, /error=invalid_request/);
  assert.match(foreignResult.location, /error_description=Invalid\+OAuth\+resource/);

  const badScope = pkce();
  const scopeResult = await approve(baseUrl, {
    clientId: client.client_id,
    verifier: badScope.verifier,
    challenge: badScope.challenge,
    scope: "openid profile",
  });
  assert.equal(scopeResult.status, 302);
  assert.match(scopeResult.location, /error=invalid_request/);
  assert.match(scopeResult.location, /error_description=Requested\+scope\+is\+not\+supported/);
});
