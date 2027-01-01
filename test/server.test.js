import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "../src/server.js";
import { createHash, randomBytes } from "node:crypto";

const clientId = "demo-client";
const redirectUri = "http://localhost:3001/callback";
const b64 = value => Buffer.from(value).toString("base64url");

test("discovery, PKCE code exchange, and userinfo work", async t => {
  const server = createServer();
  await new Promise(resolve => server.listen(0, resolve));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const discovery = await fetch(`${base}/.well-known/openid-configuration`).then(r => r.json());
  assert.equal(discovery.issuer, base.startsWith("http://127.0.0.1") ? "http://localhost:3000" : base);
  assert.equal(discovery.code_challenge_methods_supported[0], "S256");
  const verifier = b64(randomBytes(32));
  const challenge = b64(createHash("sha256").update(verifier).digest());
  const auth = new URL(`${base}/authorize`);
  auth.search = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope: "openid profile email", state: "state123", code_challenge: challenge, code_challenge_method: "S256" }).toString();
  const authResponse = await fetch(auth, { redirect: "manual" });
  assert.equal(authResponse.status, 302);
  const callback = new URL(authResponse.headers.get("location"));
  assert.equal(callback.searchParams.get("state"), "state123");
  const tokenResponse = await fetch(`${base}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code"), client_id: clientId, redirect_uri: redirectUri, code_verifier: verifier }) });
  assert.equal(tokenResponse.status, 200);
  const tokens = await tokenResponse.json();
  assert.match(tokens.id_token, /^ey/);
  const userinfo = await fetch(`${base}/userinfo`, { headers: { authorization: `Bearer ${tokens.access_token}` } });
  assert.equal(userinfo.status, 200);
  assert.equal((await userinfo.json()).sub, "demo-user");
});

test("bad PKCE is rejected", async t => {
  const server = createServer();
  await new Promise(resolve => server.listen(0, resolve));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const challenge = b64(createHash("sha256").update("correct").digest());
  const auth = new URL(`${base}/authorize`);
  auth.search = new URLSearchParams({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope: "openid", code_challenge: challenge, code_challenge_method: "S256" }).toString();
  const response = await fetch(auth, { redirect: "manual" });
  const callback = new URL(response.headers.get("location"));
  const tokenResponse = await fetch(`${base}/token`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: callback.searchParams.get("code"), client_id: clientId, redirect_uri: redirectUri, code_verifier: "wrong" }) });
  assert.equal(tokenResponse.status, 400);
  assert.equal((await tokenResponse.json()).error, "invalid_grant");
});
