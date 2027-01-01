# Minimal OIDC Server

This is a small, dependency-free OpenID Connect Provider for local development and protocol experiments. It implements discovery, an in-memory authorization-code flow with mandatory S256 PKCE, RS256 ID/access tokens, JWKS, and a userinfo endpoint.

**It is a demo, not a production identity provider.** Keys and state are generated in memory at startup, there is no login/consent UI, and there is one demo user. Do not expose it to the Internet or use it for real accounts.

## Run

Requires Node.js 18 or newer.

```sh
npm test
npm start
```

Defaults:

- Issuer: `http://localhost:3000`
- Client ID: `demo-client`
- Redirect URI: `http://localhost:3001/callback`

Override these with `PORT`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `OIDC_REDIRECT_URI`. The redirect URI is deliberately exact-matched.

Discovery is at `/.well-known/openid-configuration`; keys are at `/jwks.json`; health is at `/healthz`.

## Flow

1. Create a random `code_verifier` and an S256 `code_challenge`.
2. Open `/authorize` with `response_type=code`, the client ID, exact redirect URI, `scope=openid profile email`, and the PKCE challenge.
3. Follow the redirect and POST the returned code to `/token` with the verifier.
4. Send the returned access token as `Authorization: Bearer ...` to `/userinfo`.

The tests exercise discovery, the complete PKCE flow, userinfo, and rejection of an incorrect verifier.
