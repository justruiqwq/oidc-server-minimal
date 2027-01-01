import http from "node:http";
import { randomBytes, generateKeyPairSync, createHash, sign, verify } from "node:crypto";

const port = Number(process.env.PORT || 3000);
const issuer = (process.env.OIDC_ISSUER || `http://localhost:${port}`).replace(/\/$/, "");
const clientId = process.env.OIDC_CLIENT_ID || "demo-client";
const defaultRedirectUri = process.env.OIDC_REDIRECT_URI || "http://localhost:3001/callback";
const codeLifetimeMs = 60_000;
const accessTokenLifetimeSec = 3600;

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const publicJwk = publicKey.export({ format: "jwk" });
const keyId = randomBytes(8).toString("hex");
publicJwk.kid = keyId;
publicJwk.use = "sig";
publicJwk.alg = "RS256";

const authorizationCodes = new Map();
const users = new Map([
  ["demo-user", { sub: "demo-user", name: "Demo User", preferred_username: "demo", email: "demo@example.test", email_verified: true }]
]);

function base64url(value) {
  return Buffer.from(value).toString("base64").replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function json(res, status, payload, headers = {}) {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", ...headers });
  res.end(JSON.stringify(payload));
}

function sendError(res, status, error, description) {
  json(res, status, { error, ...(description ? { error_description: description } : {}) });
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", chunk => { body += chunk; if (body.length > 64 * 1024) req.destroy(); });
    req.on("end", () => resolve(new URLSearchParams(body)));
    req.on("error", reject);
  });
}

function jwt(payload) {
  const header = { alg: "RS256", typ: "JWT", kid: keyId };
  const encodedHeader = base64url(JSON.stringify(header));
  const encodedPayload = base64url(JSON.stringify(payload));
  const input = `${encodedHeader}.${encodedPayload}`;
  const signature = sign("RSA-SHA256", Buffer.from(input), privateKey);
  return `${input}.${base64url(signature)}`;
}

function now() { return Math.floor(Date.now() / 1000); }

function discovery() {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks.json`,
    response_types_supported: ["code"],
    subject_types_supported: ["public"],
    id_token_signing_alg_values_supported: ["RS256"],
    token_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["openid", "profile", "email"],
    claims_supported: ["sub", "name", "preferred_username", "email", "email_verified"],
    code_challenge_methods_supported: ["S256"]
  };
}

function redirectWithError(res, redirectUri, error, state, description) {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  if (description) target.searchParams.set("error_description", description);
  if (state) target.searchParams.set("state", state);
  res.writeHead(302, { location: target.toString() });
  res.end();
}

async function handle(req, res) {
  const url = new URL(req.url, issuer);
  if (req.method === "GET" && url.pathname === "/.well-known/openid-configuration") return json(res, 200, discovery());
  if (req.method === "GET" && url.pathname === "/jwks.json") return json(res, 200, { keys: [publicJwk] });
  if (req.method === "GET" && url.pathname === "/healthz") return json(res, 200, { ok: true });

  if (req.method === "GET" && url.pathname === "/authorize") {
    const responseType = url.searchParams.get("response_type");
    const requestedClient = url.searchParams.get("client_id");
    const redirectUri = url.searchParams.get("redirect_uri");
    const scope = (url.searchParams.get("scope") || "").split(/\s+/).filter(Boolean);
    const state = url.searchParams.get("state");
    const codeChallenge = url.searchParams.get("code_challenge");
    const method = url.searchParams.get("code_challenge_method");
    if (requestedClient !== clientId || responseType !== "code" || redirectUri !== defaultRedirectUri) {
      return sendError(res, 400, "invalid_request", "unsupported client, response type, or redirect URI");
    }
    if (!scope.includes("openid")) return redirectWithError(res, redirectUri, "invalid_scope", state, "openid scope is required");
    if (method !== "S256" || !codeChallenge) return redirectWithError(res, redirectUri, "invalid_request", state, "S256 PKCE is required");
    const code = randomBytes(32).toString("hex");
    authorizationCodes.set(code, { clientId: requestedClient, redirectUri, scope, codeChallenge, userId: "demo-user", expiresAt: Date.now() + codeLifetimeMs });
    const target = new URL(redirectUri);
    target.searchParams.set("code", code);
    if (state) target.searchParams.set("state", state);
    res.writeHead(302, { location: target.toString() });
    return res.end();
  }

  if (req.method === "POST" && url.pathname === "/token") {
    const form = await parseBody(req);
    if (form.get("grant_type") !== "authorization_code") return sendError(res, 400, "unsupported_grant_type");
    const code = form.get("code");
    const record = code && authorizationCodes.get(code);
    if (!record || record.expiresAt < Date.now()) return sendError(res, 400, "invalid_grant", "authorization code is invalid or expired");
    authorizationCodes.delete(code);
    if (record.clientId !== form.get("client_id") || record.redirectUri !== form.get("redirect_uri")) return sendError(res, 400, "invalid_grant", "client or redirect URI mismatch");
    const verifier = form.get("code_verifier") || "";
    const challenge = base64url(createHashSha256(verifier));
    if (challenge !== record.codeChallenge) return sendError(res, 400, "invalid_grant", "PKCE verification failed");
    const issuedAt = now();
    const user = users.get(record.userId);
    const idToken = jwt({ iss: issuer, sub: user.sub, aud: record.clientId, iat: issuedAt, exp: issuedAt + accessTokenLifetimeSec, nonce: form.get("nonce") || undefined, ...user });
    const accessToken = jwt({ iss: issuer, sub: user.sub, aud: record.clientId, iat: issuedAt, exp: issuedAt + accessTokenLifetimeSec, scope: record.scope.join(" "), typ: "Bearer" });
    return json(res, 200, { access_token: accessToken, token_type: "Bearer", expires_in: accessTokenLifetimeSec, scope: record.scope.join(" "), id_token: idToken });
  }

  if (req.method === "GET" && url.pathname === "/userinfo") {
    const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    if (!token) return sendError(res, 401, "invalid_token");
    const parts = token.split(".");
    if (parts.length !== 3) return sendError(res, 401, "invalid_token");
    try {
      const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`);
      const signature = Buffer.from(parts[2], "base64url");
      if (!verify("RSA-SHA256", signingInput, publicKey, signature)) return sendError(res, 401, "invalid_token");
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
      if (payload.iss !== issuer || payload.exp <= now()) return sendError(res, 401, "invalid_token");
      const user = users.get(payload.sub);
      if (!user) return sendError(res, 401, "invalid_token");
      return json(res, 200, user);
    } catch { return sendError(res, 401, "invalid_token"); }
  }
  return json(res, 404, { error: "not_found" });
}

function createHashSha256(input) {
  return createHash("sha256").update(input).digest();
}

export function createServer() {
  return http.createServer((req, res) => handle(req, res).catch(err => { console.error(err); sendError(res, 500, "server_error"); }));
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const server = createServer();
  server.listen(port, () => console.log(`Minimal OIDC server listening on ${issuer}`));
}
