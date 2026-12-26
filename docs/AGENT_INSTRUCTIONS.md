# Agent instructions: add login through the central OAuth server

**Audience:** a coding agent working in a *different* project (the "client app") that must let users sign in through this server.
**Server project:** `oauth-sso-server` (this repo). **Reference implementations:** `examples/client-app/app.js` (Node/Express, tested) and, for Python/FastAPI, the QuantForge project (`src/quantforge/web/sso.py`, `tests/auth/test_sso.py`).
**Read this whole file before writing code.** Humans' longer explanation: `docs/USING_THIS_FROM_OTHER_PROJECTS.md`.

---

## 0. What you are building

The central server is an **OpenID Connect (OIDC) provider**. The client app becomes an OIDC **client** using the **Authorization Code flow with PKCE**:

```
browser ─► client app /login ─► central /oauth/authorize ─► (user signs in: password / Google / GitHub, + MFA)
                                                                │
client app /callback ◄──────── redirect with ?code&state ◄──────┘
   │  server-to-server: POST /oauth/token (code + PKCE verifier + client secret)
   ▼
 id_token (signed JWT)  ─► VERIFY it ─► open the client app's OWN session
```

The client app **never** sees passwords, and **never** talks to Google/GitHub itself. It keeps its own session after login. Everything about the user it can rely on is in the verified `id_token`.

## 1. Facts about the server (do not guess these)

| Item | Value |
|---|---|
| Issuer (`SSO_ISSUER`) | The server's `PUBLIC_BASE_URL`, e.g. `http://localhost:3000` in development. **Compare issuer strings exactly** (`localhost` ≠ `127.0.0.1`). |
| Discovery | `GET {issuer}/.well-known/openid-configuration` gives every endpoint; prefer reading it over hard-coding paths |
| Authorize | `GET {issuer}/oauth/authorize` |
| Token | `POST {issuer}/oauth/token` (client auth: HTTP Basic `client_id:client_secret`) |
| Keys (JWKS) | `GET {issuer}/oauth/jwks` (RS256; `kid` in the token header selects the key) |
| Userinfo | `GET {issuer}/oauth/userinfo` with `Authorization: Bearer <access_token>` (needs `openid`) |
| Introspect | `POST {issuer}/oauth/introspect` (client auth) for backend APIs that receive access tokens |
| Revoke | `POST {issuer}/oauth/revoke` (client auth) |
| Scopes | `openid` `profile` `email` `offline_access` (refresh tokens). Ask only for what you need. |
| PKCE | **Required**, method `S256` only |
| `state` | **Required** on `/authorize` |
| `nonce` | Strongly required by you: send it, check it comes back in the id_token (max 512 chars) |
| `prompt` (optional, on authorize) | `select_account`: someone already signed in at the server first sees "Continue as <email> / Use a different account" (and cannot reach consent or first-party auto-approval before choosing). `login`: ignore the current sign-in and ask for credentials again. **Without `prompt`, a person already signed in at the central server is passed straight through silently, with no chance to pick another account.** Other values are ignored. |
| `provider` (optional, on authorize) | `google` or `github`: a *signed-out* visitor skips the central login page and goes straight to that provider's own account picker. Only enabled providers are honoured, and the client's `allowedProviders` still applies. A person who is already signed in at the server is NOT sent to the provider unless you also send `prompt=login`. |
| Redirect URI | Must match the registered one **exactly** (scheme, host, port, path). `http` only allowed for localhost / 127.0.0.1 in development |
| id_token claims | `iss`, `aud` (= your client_id), `sub` (stable user id), `exp`, `iat`, `nonce`, `at_hash`; with `email` scope `email`, `email_verified`; with `profile` scope `name`, `picture` |

`sub` is the user's permanent id, identical in every project. **Key your own user table by `(issuer, sub)`, never by email** (emails change, and `email_verified` can be false).

## 2. Step 0: ask the human for the things you cannot do yourself

You (the agent) must **not** have, read, print or store the server's `ADMIN_API_KEY`. Registration needs it, so **ask the human** to register the client, or to run the command you give them. Give them this (fill in the real values):

```bash
curl -X POST {issuer}/api/oauth/clients \
  -H "Content-Type: application/json" -H "x-admin-api-key: $ADMIN_API_KEY" \
  -d '{
    "name": "<App name shown to users>",
    "redirectUris": ["<exact callback URL of the app>"],
    "grantTypes": ["authorization_code"],
    "scopes": ["openid", "profile", "email"],
    "isFirstParty": false
  }'
```

Options worth knowing: add `"refresh_token"` to `grantTypes` and `"offline_access"` to `scopes` only if the app needs long sessions; `"isFirstParty": true` skips the consent screen (only for the owner's own apps); `"allowedProviders": ["google"]` limits login methods (`password`, `google`, `github`); `"logoUrl"` (https) shows on the login page. Public clients (no server to keep a secret, e.g. a SPA/mobile app) use `"isConfidential": false` and rely on PKCE alone.

The response contains `clientId` and **`clientSecret` (shown once)**. Tell the human to put these four settings into the client app's **git-ignored** environment file themselves:

```
SSO_ISSUER=<issuer>
SSO_CLIENT_ID=...
SSO_CLIENT_SECRET=...          # server-side only
SSO_REDIRECT_URI=<exact callback URL>
```

**Two settings the human must decide (explain them, do not choose silently):**
- **`isFirstParty`**: `true` = the consent screen ("Authorize application") is skipped and the user is approved automatically. That is right for the owner's own apps and wrong for third-party apps. It is *not* an access control: it only removes the "share my email with this app?" question.
- **Who may use the client app at all.** If the client app lets unknown identities create accounts (`allow_signup`-style setting), then **anyone who can sign in on the central server can get an account in the client app**, and the central server's own registration may be open. If the app should be private, turn new-account creation **off** in the client app (then only identities already linked can sign in) and say so in your report.

If the human pastes a secret into the chat, do not repeat it, do not write it into any tracked file, and suggest rotating it (`POST {issuer}/api/oauth/clients/{clientId}/rotate-secret` with the admin key).

## 3. Step 1: look at the client app first

Before writing anything, find out and write down:
1. Language/framework (Express, FastAPI, Django, Next.js, ...) and how it already does sessions/users.
2. Whether it **already has its own login** (users table, passwords). If yes, SSO is an *extra* way in; do not remove the existing login unless told to.
3. Where users' data is keyed (id? username? email?). You will map `(issuer, sub)` onto it.
4. How it is tested, and run the existing tests to get a baseline.
5. Its project rules (`AGENTS.md`, `CLAUDE.md`, docs conventions). Follow them, including changelog/doc updates.

Make the feature **off by default**: enabled only when all four `SSO_*` settings exist.

## 4. Step 2: implement (the exact protocol)

### 4.1 `GET /sso/start` (or `/login`)
1. Generate with a CSPRNG: `state` (≥16 bytes), `nonce` (≥16 bytes), `code_verifier` (43–128 chars, `[A-Za-z0-9-._~]`).
2. `code_challenge = base64url(SHA256(code_verifier))` with no `=` padding.
3. Store `{state, nonce, code_verifier, next}` where **only this browser** can bring it back, and make it expire in ~10 minutes. Two good options: the app's server-side session, or a signed HttpOnly cookie. **If your session cookie is `SameSite=Strict`, it will NOT be sent when the user returns from the central server (a cross-site redirect); use `Lax` for this one cookie.**
4. Redirect (303) to `authorize` with: `response_type=code`, `client_id`, `redirect_uri`, `scope=openid profile email`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`, and a **`prompt`** chosen as follows (accept only these values from your own query string, never pass user input through):
   - **Plain "Sign in with single sign-on" button:** `prompt=select_account`, so someone already signed in at the central server can pick another account.
   - **"Continue with Google" / "Continue with GitHub" buttons:** `provider=google|github` **and `prompt=login`**. The central server then drops any sign-in it has and sends the person straight to Google's or GitHub's own account picker: no central login page, no "Continue as" page, only one sign-in. (`provider` alone is not enough for someone who is already signed in centrally: they would be passed through silently.)
   - Unknown `prompt`/`provider` values fall back to the defaults above (`select_account`, no provider).
5. `next` (where to go after login) must be a **local path only**: starts with `/`, not `//`, no backslash. Otherwise use `/`.

### 4.2 `GET /sso/callback`
1. Load and **delete** the stored values (single use). If missing/expired: refuse.
2. If `error` is in the query (user denied): go back to the login page with a friendly message.
3. Compare `state` from the query with the stored one using a **constant-time** compare. Mismatch: refuse.
4. Exchange the code **server-to-server**: `POST token_endpoint`, form body `grant_type=authorization_code`, `code`, `redirect_uri` (same as step 4.1), `code_verifier`; header `Authorization: Basic base64(client_id:client_secret)`. Never do this from browser JavaScript.
5. **Verify the `id_token` yourself. Never trust it unverified.** Use a maintained JWT/OIDC library:
   - Signature: RS256 only, key chosen by `kid` from the JWKS (cache it ~10 min; on an unknown `kid` refetch once, then fail).
   - `iss` equals `SSO_ISSUER` exactly.
   - `aud` equals your `client_id`.
   - `exp` in the future (small clock skew allowed), `iat` present.
   - `nonce` equals the stored nonce (constant-time).
   - Reject `alg: none`, HS256 or any other algorithm.
6. Only now identify the user (4.3) and open **your app's own session** (a new session id after login, to prevent session fixation). Then land on the safe `next`.
   - **If your session cookie is `SameSite=Strict`, do NOT finish with a 303 redirect.** The browser withholds a Strict cookie from the request that ends a redirect chain which started on another site (your app → central server → Google/GitHub → back). The next page then arrives with no session and bounces to your own login page, even though sign-in worked. Answer with a **200 page that sets the cookies and navigates by itself** (`<meta http-equiv="refresh" content="0;url=/">` plus a visible link), or use `SameSite=Lax` for the session cookie. Apply the same to the link flow.
7. On any failure show a generic message; log the detail server-side; never reveal tokens, never log secrets.

### 4.3 Mapping the identity to a local user (security-critical)
Create a table (name it for your project), e.g. `identities(user_id, issuer, subject, email, created_at)` with a **unique constraint on `(issuer, subject)`**.

- **Known `(issuer, sub)`** → sign in that local user (refuse if the user is disabled).
- **Unknown `(issuer, sub)`** → create a new local user (if the app allows sign-ups), with an **unusable random password** (or none), and link the identity.
- **NEVER auto-link to an existing local account just because the email matches**, unless the local app has *verified* that email itself. Local emails are often unverified, so email matching enables account takeover (someone registers locally with a victim's address first). If the email already exists locally: refuse with a message to sign in the old way and **link from inside the account**.
- **Link flow:** a signed-in local user hits `/sso/start?link=1`; remember their user id inside the signed state (not trusting the query string alone), and at the callback attach the identity to *that* user. Refuse if the identity is already linked to someone else. Tell the human the owner/admin account must do this once, **before** ever using plain SSO, so existing data stays with the original account.

### 4.4 Logout
Close the app's own session. Optionally revoke the access token (`POST /oauth/revoke`). Note for the human: this does not end the central server's session. With `prompt=select_account` or `prompt=login` (4.1) the next SSO click still lets them choose another account.

### 4.5 Backend APIs that receive access tokens (only if the app has an API)
Either call `introspect` (authenticated as the client; `{"active": true, "sub", "scope", "exp"...}` or `{"active": false}`) or `userinfo`. A client can only inspect tokens issued **to itself**. Cache results for seconds, not minutes.

## 5. Non-negotiable security rules

- [ ] `client_secret` only on the server, only from environment/secret storage, never in git, logs, URLs, browser code, HTML or error messages.
- [ ] PKCE S256 on every login. `state` and `nonce` generated per attempt, single use, short-lived.
- [ ] Verify the id_token fully (4.2 step 5). Do not decode-without-verify; do not skip `aud`/`iss`/`nonce`.
- [ ] Exact `redirect_uri` equality; never build it from request input.
- [ ] `next` is a local path only (no open redirect). `prompt` and `provider` are checked against a fixed allow-list before use.
- [ ] Never match accounts by email alone (4.3).
- [ ] Constant-time comparisons for `state`/`nonce`.
- [ ] Cookies: `HttpOnly`; `Secure` over HTTPS; the temporary SSO cookie is `Lax`, path-limited, ≤10 min.
- [ ] Rate-limit your own login endpoints if the app has no rate limiting.
- [ ] HTTPS everywhere in production (`https://` issuer and redirect URI).
- [ ] Do not add a CORS exception to make the token exchange work from a browser; the exchange belongs on your server.

## 6. Tests to write (mirror QuantForge's `tests/auth/test_sso.py`)

Do **not** call the real server in tests. Build a small fake central server (discovery document, JWKS from a throwaway RSA key, and a token endpoint that checks the Basic auth, the code and the PKCE verifier, then returns a signed id_token with the nonce it saw). Cover:

1. Start redirects to authorize with `S256`, `state`, `nonce`, correct `client_id`/`redirect_uri`/scope.
2. Happy path: new user created, session opened, identity stored.
3. Same `sub` signs in to the same user even if the email changed.
4. Callback with missing/old/wrong `state` is refused and opens no session.
5. id_token refused for: wrong `aud`, wrong `iss`, expired, wrong `nonce`, signature from another key.
6. Existing local email is **not** taken over.
7. Disabled user refused; sign-ups off blocks new accounts.
8. Link flow: needs login; attaches to the right user; an identity cannot be linked to two users.
9. Feature off when any `SSO_*` setting is missing; open-redirect `next` becomes `/`.
10. The plain button sends `prompt=select_account`; a provider button sends `provider` + `prompt=login`; unknown `prompt`/`provider` values fall back to the defaults.
11. A finished sign-in is a 200 page with the cookies and a meta refresh (not a redirect) when the session cookie is Strict.
12. If the app is private: with new-account creation off, an unknown identity is refused.

Then **break each security check on purpose** (nonce, audience, issuer, state, email matching) and confirm a test fails; restore it. Run the project's whole test suite before and after.

## 7. Done checklist (report these to the human)

- [ ] Existing tests still pass; new tests pass (give counts).
- [ ] Feature is off unless all four `SSO_*` settings are set.
- [ ] No secrets in tracked files (`git diff` and `git status` checked; `.env` is git-ignored).
- [ ] Database migration written, **not** applied to a real database without telling the human first (take a backup, additive only).
- [ ] Docs/changelog updated per the project's own rules.
- [ ] A short "how to try it" for the human: start central server, register client (their admin step), set four settings, run the app, click the SSO button, and the one-time **link** step for any existing owner account.
- [ ] Anything not verified is stated plainly (e.g. "not clicked through in a real browser").
- [ ] Tell the human: **restart the central server and the client app** after any change (they run old code until restarted), and use **one hostname consistently** (`localhost` or `127.0.0.1`, not both) for the client app, the registered redirect URI and `SSO_ISSUER`.
- [ ] Tell the human who can get an account in the client app (see section 2) and what to change if that is wrong.
- [ ] Nothing committed or pushed unless the human asked.

## 8. Troubleshooting (what the errors mean)

| Symptom | Cause |
|---|---|
| `400 invalid_redirect_uri` at authorize | `redirect_uri` differs from the registered one (port, path, trailing slash, `localhost` vs `127.0.0.1`) |
| `400 invalid_request` at authorize | missing `state`, or no PKCE `S256` challenge, or `nonce` > 512 chars |
| `400 invalid_client` | wrong/disabled `client_id` |
| `400 invalid_grant` at token | code already used or older than 5 min, wrong `redirect_uri`, or wrong PKCE verifier |
| `401` at token | wrong client secret (rotate it, the old one stops working immediately) |
| `400 invalid_scope` | scope not in the client's registered scopes, or `offline_access` without the refresh grant |
| id_token `iss` mismatch | `SSO_ISSUER` differs from the server's `PUBLIC_BASE_URL` (check `localhost` vs `127.0.0.1`, trailing slash) |
| After signing in with Google/GitHub, back on the client app's own sign-in page | The client's `SameSite=Strict` session cookie was withheld after the cross-site redirect chain. End the callback with a 200 page + meta refresh, not a 303 (4.2 step 6) |
| Google/GitHub button lands on the central server's `/auth/login` | The central server is running old code (restart it), or the person is already signed in centrally and the client sent `provider` without `prompt=login` (4.1 step 4) |
| Already signed in centrally, never asked which account | The client sent no `prompt`; send `prompt=select_account` (4.1 step 4) |
| "Authorize application" page never shown | The client is registered `isFirstParty: true`; that is by design (section 2) |
| Anyone with a central account got an account in the client app | New-account creation is on in the client app (section 2) |
| Returns to login page forever | the app's own session cookie was not saved (check `SameSite`, `Secure` on http, cookie name clashes between apps on `localhost`: give each app a different session cookie name) |
| `invalid state` after returning | the state cookie was `SameSite=Strict` or expired, or the browser started the flow on a different host than the callback (e.g. opened `localhost:8765` but the redirect URI says `127.0.0.1:8765`) |
| Login page offers fewer methods than expected | the client has `allowedProviders` set |
| User got a second, empty account | they used SSO before linking; merge by hand or have them link properly, never merge by email automatically |

## 9. Admin endpoints (for the human; you do not call these)

`GET/POST /api/oauth/clients`, `GET/PATCH /api/oauth/clients/{clientId}`, `POST /api/oauth/clients/{clientId}/rotate-secret|disable|enable`, all with the `x-admin-api-key` header. No CORS; server-to-server only.
