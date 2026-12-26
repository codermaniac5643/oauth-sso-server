# Using this server from your other projects

**In one sentence:** this server is a shared "front desk" for logging people in. Your other projects (Trading App, Blog, whatever) stop having their own login pages and passwords. They send users here, and get back a key card (a token) that says "this is user X".

Unfamiliar word? See the [glossary in LEARNING.md](../LEARNING.md#glossary). The hotel analogy there explains the roles.

---

## 1. What you gain

```mermaid
flowchart LR
    subgraph before["Without this server: every project does its own login"]
        direction TB
        t1["Trading App<br/>own users, own passwords,<br/>own Google/GitHub setup"]
        b1["Blog<br/>own users, own passwords,<br/>own Google/GitHub setup"]
    end
    subgraph after["With this server: one login for all"]
        direction TB
        t2["Trading App<br/>no passwords stored"]
        b2["Blog<br/>no passwords stored"]
        fd["THIS SERVER<br/>users, passwords, Google, GitHub,<br/>one place, one set of security rules"]
        t2 --> fd
        b2 --> fd
    end
    before ~~~ after
```

- **Write login once.** Password rules, rate limiting, Google and GitHub are here and nowhere else.
- **Projects store no passwords.** If a project's database leaks, no passwords leak.
- **One identity.** The same person has the **same `user.id`** in every project, so you can recognise them across projects.
- **Logged in once, quickly everywhere.** After signing in at the front desk, the next project doesn't ask for the password again (for up to 1 hour, the length of the front-desk session).

## 2. The whole thing in 8 steps (what happens when a user clicks "Log in" on Project A)

```mermaid
sequenceDiagram
    autonumber
    actor U as User
    participant A as Project A (your app)
    participant S as This server (front desk)
    participant G as Google / GitHub

    U->>A: clicks "Log in"
    A->>U: redirect to S with: who I am (client_id), where to come back (redirect_uri), what I want (scope), a random state, a PKCE fingerprint
    U->>S: arrives at the front desk
    S->>U: login page: password, or "Continue with Google / GitHub"
    opt user picks Google or GitHub
        U->>G: signs in there (project A never knows or cares)
        G-->>S: "this is person X, email verified"
    end
    S->>U: consent: "Project A wants your email. Allow?"
    U->>S: Approve
    S->>U: redirect back to Project A with a one-time code
    U->>A: arrives with the code
    A->>S: (server to server) code + PKCE secret + client secret
    S-->>A: access token (the key card)
    A->>S: GET /api/me with the token
    S-->>A: { id, email }  →  Project A logs the user in
```

The key idea: **the browser only ever carries the short-lived one-time code.** The valuable stuff (token, client secret) travels directly between the two servers.

## 3. Step by step: add login to a new project

### Step 0: run this server

```bash
npm run dev          # http://localhost:3000
```

For real deployments see section 8.

### Step 1: register your project (once)

Registering tells the server "Project A exists, and it may send users back to these addresses". Use the admin key from this server's `.env`:

```bash
curl -X POST http://localhost:3000/api/oauth/clients \
  -H "Content-Type: application/json" \
  -H "x-admin-api-key: YOUR_ADMIN_API_KEY" \
  -d '{
        "name": "Project A",
        "redirectUris": ["http://localhost:4000/callback"],
        "grantTypes": ["authorization_code", "refresh_token"],
        "scopes": ["openid", "profile", "email", "offline_access"]
      }'
```

You get back:

```json
{ "client": { "clientId": "6oo-s0DT…", "name": "Project A", … },
  "clientSecret": "ukr7zXbt…" }
```

> **The `clientSecret` is shown exactly once.** Put it straight into Project A's server-side configuration (an environment variable). It is never shown again, because only a hash is stored. Lost it? Issue a new one with `POST /api/oauth/clients/:clientId/rotate-secret` (the old secret stops working at once).

What each field means:

| Field | Meaning | Rules |
|---|---|---|
| `name` | Shown to users on the consent screen | |
| `redirectUris` | The **only** places users may be sent back to | Compared **exactly** (port, path, no trailing slash differences). Must be `https://`, except `http://localhost` is allowed in development |
| `grantTypes` | Which methods this project may use | `authorization_code` (login) and optionally `refresh_token` (stay logged in) |
| `scopes` | The most this project may ever ask for | From: `openid`, `profile`, `email`, `offline_access` |
| `isConfidential` (optional, default `true`) | `true` = a server that can keep a secret. `false` = a browser/mobile app with no secret | Public clients rely on PKCE alone |

### Step 2: put three values in Project A's configuration

```env
AUTH_SERVER_URL=http://localhost:3000
CLIENT_ID=6oo-s0DT…
CLIENT_SECRET=ukr7zXbt…          # server-side only. Never in browser code or git.
REDIRECT_URI=http://localhost:4000/callback
```

### Step 3: add three routes to Project A

The complete, **tested** implementation is [`examples/client-app/app.js`](../examples/client-app/app.js) (about 150 lines, needs `express`, `express-session` and `jose`; it verifies the id_token). In outline:

**`/login`** creates three random values and sends the user to the front desk:

```js
const state = randomBytes(16).toString("base64url");           // anti-CSRF
const codeVerifier = randomBytes(32).toString("base64url");    // PKCE secret, keep it
const codeChallenge = sha256(codeVerifier).toString("base64url"); // PKCE fingerprint, send it
req.session.oauth = { state, codeVerifier };                   // remember for later

res.redirect(`${AUTH_SERVER_URL}/oauth/authorize?` + new URLSearchParams({
  response_type: "code",
  client_id: CLIENT_ID,
  redirect_uri: REDIRECT_URI,
  scope: "openid profile email",
  state,
  code_challenge: codeChallenge,
  code_challenge_method: "S256",
}));
```

**`/callback`** is where the user comes back. Check `state`, then swap the code for a token **server to server**:

```js
if (req.query.state !== req.session.oauth.state) return res.status(400).send("bad state");

const tokens = await fetch(`${AUTH_SERVER_URL}/oauth/token`, {
  method: "POST",
  headers: {
    "Content-Type": "application/x-www-form-urlencoded",
    Authorization: "Basic " + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64"),
  },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code: req.query.code,
    redirect_uri: REDIRECT_URI,
    code_verifier: req.session.oauth.codeVerifier,
  }),
}).then((r) => r.json());
// → { access_token, token_type: "Bearer", expires_in: 3600, scope, refresh_token? }
```

Then ask who the user is. (The example client does this better: it also sends a `nonce` and reads the user from the signed `id_token`, verified with the public keys from `/oauth/jwks`. The `/api/me` call below is the simpler alternative.)

```js
const me = await fetch(`${AUTH_SERVER_URL}/api/me`, {
  headers: { Authorization: `Bearer ${tokens.access_token}` },
}).then((r) => r.json());
// → { id: "cm…", createdAt: "…", email: "…" }   (email only with the "email" scope)
```

Store `me` in **Project A's own session**. The user is now logged in to Project A.

**`/logout`** tells the front desk to cancel the token, then forgets the user locally:

```js
await fetch(`${AUTH_SERVER_URL}/oauth/revoke`, {
  method: "POST",
  headers: { /* same Basic auth as above */ },
  body: new URLSearchParams({ token: accessToken }),
});
req.session.destroy(...);
```

### Step 4: link users to your own data

Project A usually has its own tables (orders, trades, posts). Key them by **`me.id`**, which is permanent and identical in every project. **Don't key by email** (an email can change; the id doesn't).

```sql
-- Project A's own database
CREATE TABLE trades (id serial, auth_user_id text NOT NULL, symbol text, ...);
```

### Step 5 (optional): stay logged in with a refresh token

If the user approved `offline_access`, step 3's response also has a `refresh_token`. When the 1-hour access token expires, trade the refresh token for a fresh pair, with no user interaction:

```bash
curl -X POST http://localhost:3000/oauth/token \
  -u "CLIENT_ID:CLIENT_SECRET" \
  -d "grant_type=refresh_token" -d "refresh_token=THE_REFRESH_TOKEN"
```

Every refresh returns a **new** refresh token and invalidates the old one. **Always save the new one.** Re-using an old one is treated as theft and kills the whole chain (the user must log in again).

## 4. Try it right now (about 3 minutes)

```bash
# terminal 1: this server
npm run dev

# terminal 2: register the example client, copy the clientId + clientSecret from the response
curl -X POST http://localhost:3000/api/oauth/clients \
  -H "Content-Type: application/json" -H "x-admin-api-key: $ADMIN_API_KEY" \
  -d '{"name":"Example","redirectUris":["http://localhost:4000/callback"],
       "grantTypes":["authorization_code"],"scopes":["openid","profile","email"]}'

# terminal 2: run the example project on port 4000
CLIENT_ID=... CLIENT_SECRET=... node examples/client-app/server.js
```

Open <http://localhost:4000> and click **Log in**. You'll land on this server's login page (with the Google/GitHub buttons), then the consent screen, then back on port 4000 showing your email.

The same journey runs automatically in [`tests/example-client.test.js`](../tests/example-client.test.js): two real servers and a scripted "browser".

## 5. What the user experiences with several projects

| Moment | What happens |
|---|---|
| First visit to Project A | Front-desk login page (password / Google / GitHub), then a consent screen |
| Then Project B within the hour | **No password prompt** (the front-desk session is still alive), but the consent screen for Project B appears |
| The consent screen | Currently shown every time. "Trusted first-party project, skip it" is planned (`isFirstParty` exists in the database but is not enforced yet) |
| Logging out of Project A | Cancels Project A's token. The front-desk session stays until it expires (1 hour) or the user signs out at `/auth/account` |

## 6. What Phase 6 added (and the limits that remain)

This server is now an OpenID Connect provider, so these work:

| Feature | How to use it |
|---|---|
| `id_token` | Ask for the `openid` scope; the token response includes a signed `id_token`. Send a `nonce` on `/oauth/authorize` and check it comes back. The example client does this. |
| Discovery | Give a standard OIDC library the issuer URL (`PUBLIC_BASE_URL`); it reads `/.well-known/openid-configuration` and finds everything else. |
| Token introspection | Your backend API checks a token with `POST /oauth/introspect` (client id + secret, form field `token`). `{active:true,...}` or `{active:false}`. You can only inspect your own project's tokens. |
| CORS | A browser app on a registered redirect-URI origin can call `/oauth/token` and `/oauth/revoke`. Public clients still must not hold a secret. |
| Client management | Admin API (`x-admin-api-key`): `GET/PATCH /api/oauth/clients/:clientId`, `POST .../rotate-secret`, `.../disable`, `.../enable`. |
| Per-project settings | `isFirstParty` (skip consent), `allowedProviders` (e.g. `["google"]`), `logoUrl`, `homepageUrl`; set at registration or by PATCH. |
| `userinfo` | `GET /oauth/userinfo` with the access token returns `sub`, `email`, `name`, `picture` according to scopes. |

Limits that remain: rate limits are kept in memory (one server only); no password reset, email verification or "unlink" yet; an access token is not revoked when its refresh token is; a pure SPA with no backend is possible with CORS but you must use a public client and PKCE.

## 7. Troubleshooting

| What you see | Meaning | Fix |
|---|---|---|
| `{"error":"invalid_redirect_uri"}` at `/oauth/authorize` | `redirect_uri` isn't an exact match of a registered one | Compare character by character (port, `localhost` vs `127.0.0.1`, trailing slash) |
| `{"error":"invalid_client"}` | Wrong id/secret, unknown client, **or the client is disabled** | Check env values; check `disabledAt` isn't set |
| `{"error":"invalid_scope"}` | Asked for a scope the client isn't registered for (or `offline_access` without the `refresh_token` grant) | Register the scope, or drop it |
| `{"error":"invalid_request"}` at `/oauth/authorize` | Missing/odd `state`, `code_challenge` (must be S256, 43 chars) or `response_type` | Follow the example exactly |
| `{"error":"invalid_grant"}` at `/oauth/token` | Code already used, expired (5 min), wrong `redirect_uri`, wrong `code_verifier`, or a replayed refresh token | Start the login again. Make sure `redirect_uri` is identical in both requests |
| `{"error":"unauthorized_client"}` | The client isn't registered for that grant type | Add `authorization_code` / `refresh_token` to its `grantTypes` |
| `429 Too Many Requests` | Rate limit (e.g. 10 failed logins per 15 min per IP) | Wait; see `Retry-After` |
| User lands on "Sign-in successful" instead of the consent screen | An old session-saving race (fixed 2026-12-15, see CHANGELOG) | Update to the current code |

## 8. Before using it for real (production checklist)

- [ ] Serve over **HTTPS** only. Redirect URIs for real projects must be `https://`.
- [ ] Set `NODE_ENV=production` (turns on `secure` cookies and HSTS).
- [ ] Behind a proxy or load balancer? Set `TRUST_PROXY=<number of proxies>`. Otherwise all users share one rate-limit bucket.
- [ ] Set `PUBLIC_BASE_URL=https://auth.yourdomain.com` and add `…/auth/google/callback` and `…/auth/github/callback` in the Google and GitHub consoles (GitHub needs a separate OAuth App for production, since it allows one callback URL each).
- [ ] Set `OIDC_SIGNING_KEY` (generate with `npm run keys:generate`); the server refuses to start in production without it. To rotate: put the new key in `OIDC_SIGNING_KEY` and the OLD public JWK into `OIDC_RETIRED_PUBLIC_KEYS` until old id_tokens have expired (1 hour).
- [ ] Set `MFA_ENCRYPTION_KEY` (`openssl rand -hex 32`); the server refuses MFA operations in production without it. **Never change it later** or users' authenticator secrets become unreadable (back it up with your other secrets).
- [ ] Strong unique `SESSION_SECRET` and `ADMIN_API_KEY` (32+ chars).
- [ ] Back up the database. Run `npx prisma migrate deploy` on each deploy.
- [ ] Each project keeps its `CLIENT_SECRET` in its server's environment, never in git or browser code.
