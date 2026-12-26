# Project guide (read this offline)

One place for everything about this project. Written 2026-12-24 from the code and docs in this folder.
All links are to local files, so they work without internet.

## Contents

1. [What it is](#1-what-it-is)
2. [Current state](#2-current-state)
3. [Running it offline](#3-running-it-offline)
4. [One sign-in, step by step](#4-one-sign-in-step-by-step)
5. [Code map](#5-code-map)
6. [Endpoints](#6-endpoints)
7. [Database](#7-database)
8. [Security rules and limits](#8-security-rules-and-limits)
9. [Configuration](#9-configuration)
10. [Using it from another project](#10-using-it-from-another-project)
11. [What is left to do](#11-what-is-left-to-do)
12. [Other documents](#12-other-documents)

---

## 1. What it is

A central login server. Other projects ("clients") send users here to sign in with Google, GitHub or
email and password, and get back tokens saying who the user is. It speaks OAuth 2.0 and OpenID Connect (OIDC).

```
 Project A ─┐                     ┌─► Google
 Project B ─┼─► THIS SERVER ──────┤
 Project C ─┘   (+ email/password)└─► GitHub
```

All projects share one pool of users, so a person has the same id everywhere.

**Stack:** Node 24 (ES modules), Express 5, PostgreSQL, Prisma 7, `jose`, `helmet`,
`express-rate-limit`, `nodemailer`, `qrcode`.

## 2. Current state

- **Tests:** 116 of 116 passed on 2026-12-24 (`npm test`).
- **Done:** phases 0 to 7, and from phase 8: unlinking providers, email verification, password reset,
  two-step verification, and the account chooser (`prompt=select_account` / `prompt=login`).
- **Not done:** admin UI and multi-tenancy.
- **Not verified:** the Docker build, and a real-browser click-through of the account chooser.
- **First real client:** QuantForge (separate project), registered in the development database.
- **Git:** branch `master`, remote `origin` on GitHub. Some work is **not committed** (run `git status`).
  Until it is committed and pushed it exists only on this computer.

## 3. Running it offline

### What works without internet

| Works | Needs internet |
|---|---|
| The server, database and tests | "Continue with Google" / "Continue with GitHub" |
| Email and password sign-in | Sending real emails |
| Two-step verification | `npm install` of new packages |
| The example client app | Downloading Docker images, `git push` |

### Before you disconnect

- `node_modules` is already installed. Don't delete it.
- PostgreSQL runs on this machine (both database URLs point at `localhost`). Make sure it is running.
- Email is currently configured in `.env`. Offline, comment out `EMAIL_USER` and `EMAIL_PASS`;
  verification and reset links are then printed in the server console instead.
- To test sign-in offline, have an email and password account.

### Commands

```bash
npm run dev             # server on http://localhost:3000
npm test                # all tests, in the separate test database
npm run test:db:setup   # only once, or after a new migration
npx prisma migrate deploy   # apply migrations to the development database
```

Check the server is up:

```bash
curl http://localhost:3000/health
```

### Try a full sign-in locally

Register the example client (use the `ADMIN_API_KEY` from your `.env`):

```bash
curl -X POST http://localhost:3000/api/oauth/clients -H "Content-Type: application/json" -H "x-admin-api-key: YOUR_ADMIN_API_KEY" -d '{"name":"Example","redirectUris":["http://localhost:4000/callback"],"grantTypes":["authorization_code"],"scopes":["openid","profile","email"]}'
```

Then run it with the `clientId` and `clientSecret` from the reply (the secret is shown once):

```bash
CLIENT_ID=... CLIENT_SECRET=... node examples/client-app/server.js
```

Open `http://localhost:4000` and click **Log in**.

## 4. One sign-in, step by step

There are two OAuth flows, one inside the other: your app is a client of this server,
and this server is a client of Google or GitHub.

```
App ──1──► /oauth/authorize ──► /auth/google ──2──► Google
                                                      │
App ◄──4── code ◄── /oauth/consent ◄── callback ◄──3──┘
App ──5──► /oauth/token ──► tokens
```

1. **App redirects here** ([app.js](../examples/client-app/app.js), `/login`). It makes a `state`
   (ties the reply to this browser), a `nonce` (comes back in the `id_token`) and a PKCE
   `codeVerifier` (only its hash, the `code_challenge`, is sent now).
2. **Server checks the request** ([authorization.routes.js](../src/routes/authorization.routes.js),
   `GET /authorize`): client, exact redirect URI, PKCE S256, scopes. It saves the request as
   `pendingAuthorization` in the session. A signed-out user goes to the login page, or straight to a
   provider if the app passed `provider=`.
3. **Sign-in.** For Google ([social.routes.js](../src/routes/social.routes.js),
   [google.js](../src/providers/google.js)): a second set of `state`, `nonce` and verifier, then the
   callback checks `state`, swaps Google's code for an `id_token` and verifies it.
   [identity.service.js](../src/services/identity.service.js) finds or creates the user.
   [loginSession.js](../src/utils/loginSession.js) issues a fresh session id, or asks for the
   two-step code first.
4. **Consent** (`GET /oauth/consent`). First-party apps skip it. The server records consent, creates a
   5-minute one-time code, stores only its hash, and redirects back with `code` and `state`.
5. **Code for tokens** ([token.routes.js](../src/routes/token.routes.js)). The app's backend sends the
   code, its secret and the verifier. The server checks them, marks the code used atomically, and
   returns a 1-hour access token, an `id_token` (with `openid`) and a refresh token (with `offline_access`).
6. **App verifies the `id_token`** with the public keys from `/oauth/jwks`, checks the `nonce` and logs
   the user in. `sub` is the user's permanent id.

**Account linking rule** (prevents account takeover): a Google or GitHub sign-in joins an existing
account by email only if that account's email is already verified. Otherwise the person signs in with
their password and links from the account page.

**Refresh tokens** last 30 days and are replaced on every use. Reusing an old one revokes the whole chain.

## 5. Code map

| Path | What it does |
|---|---|
| [src/server.js](../src/server.js) | Starts listening and the cleanup job |
| [src/app.js](../src/app.js) | Wires middleware and routes |
| [src/config/env.js](../src/config/env.js) | Loads and validates `.env`; refuses to start if wrong |
| [src/config/keys.js](../src/config/keys.js) | Signing key for `id_token` |
| [src/config/session.js](../src/config/session.js) | Sessions in Postgres (`sessions` schema), 1 hour |
| [src/config/prisma.js](../src/config/prisma.js) | Database client |
| [src/routes/](../src/routes/) | HTTP endpoints, one file per area |
| [src/providers/](../src/providers/) | Google and GitHub |
| `src/services/oauthClient.service.js` | Registering and managing clients |
| `src/services/clientAuth.service.js`, `clientSecret.service.js` | Checking a client's id and secret |
| `src/services/refreshToken.service.js` | Rotation and replay detection |
| `src/services/idToken.service.js` | Claims and signing |
| `src/services/identity.service.js` | Linking and unlinking Google/GitHub |
| `src/services/loginPolicy.service.js` | Which sign-in methods a client allows |
| `src/services/password.service.js` | Password hashing |
| `src/services/mfa.service.js` | Two-step verification |
| `src/services/email.service.js`, `emailToken.service.js` | Emails and one-time links |
| [src/middleware/](../src/middleware/) | Rate limits, security headers, CORS, errors, token and admin checks |
| [src/utils/](../src/utils/) | Hashing, CSRF, PKCE, TOTP, encryption, HTML escaping |
| [src/jobs/cleanup.js](../src/jobs/cleanup.js) | Hourly: deletes codes and tokens expired over a day ago |
| [tests/](../tests/) | Automated tests |

## 6. Endpoints

**For client apps**

| Method and path | Purpose |
|---|---|
| GET `/oauth/authorize` | Start a sign-in |
| POST `/oauth/token` | Code or refresh token for new tokens |
| POST `/oauth/revoke` | Cancel a token |
| POST `/oauth/introspect` | Ask whether a token is still valid |
| GET or POST `/oauth/userinfo` | User details (needs `openid` scope) |
| GET `/api/me` | Simple user details (needs `profile` scope) |
| GET `/.well-known/openid-configuration` | Discovery document |
| GET `/oauth/jwks` | Public signing keys |
| GET `/health` | Server is up |

**Pages for people**

| Path | Purpose |
|---|---|
| `/oauth/account`, `/oauth/consent` | Choose account, approve access |
| `/auth/register`, `/auth/login`, `/auth/logout`, `/auth/account` | Basic account pages |
| `/auth/google`, `/auth/github` (and `/callback`) | Provider sign-in |
| `/auth/unlink/:provider` | Remove a provider |
| `/auth/forgot-password`, `/auth/reset-password` | Password reset |
| `/auth/verify-email`, `/auth/verify-email/send` | Email verification |
| `/auth/mfa`, `/auth/mfa/setup`, `/auth/mfa/disable`, `/auth/mfa/recovery-codes` | Two-step verification |

**Admin** (header `x-admin-api-key`), base `/api/oauth/clients`:

| Method and path | Purpose |
|---|---|
| POST `/`, GET `/` | Register, list |
| GET, PATCH `/:clientId` | Read, update |
| POST `/:clientId/rotate-secret` | New secret |
| POST `/:clientId/disable`, `/enable` | Turn a client off or on |

**Scopes:** `openid`, `profile`, `email`, `offline_access`.

## 7. Database

Full definition: [prisma/schema.prisma](../prisma/schema.prisma).

| Table | Holds |
|---|---|
| `User` | Email, password hash (empty for social-only users), verification and two-step fields |
| `ExternalIdentity` | A linked Google or GitHub account |
| `OAuthClient` | A registered project: secret hash, redirect URIs, scopes, `isFirstParty`, `allowedProviders` |
| `UserConsent` | What a user approved for a client |
| `AuthorizationCode` | One-time codes (hashed) |
| `AccessToken`, `RefreshToken` | Tokens (hashed); refresh tokens are grouped by `familyId` |
| `EmailToken` | Verification and reset links (hashed) |
| `MfaRecoveryCode` | Backup codes (hashed) |

## 8. Security rules and limits

- PKCE S256 and `state` are required; redirect URIs must match exactly.
- Codes, tokens and client secrets are stored hashed; authenticator secrets are encrypted.
- Forms are CSRF protected; the session id changes at sign-in.
- Access tokens and `id_token`s last 1 hour, codes 5 minutes, refresh tokens 30 days.

| Limit | Value |
|---|---|
| Failed logins per IP | 10 per 15 minutes |
| Failed logins per email | 20 per hour |
| Registrations per IP | 10 per hour |
| Google/GitHub starts | 30 per 10 minutes |
| `/oauth/authorize` | 60 per minute |
| Token, revoke, introspect | 120 per minute |
| Wrong admin key | 10 per 15 minutes |
| Emails | 10 per hour per IP, 3 per address |
| Wrong two-step codes per IP | 15 per 15 minutes |

Limits are kept in memory, so restarting the server clears them, and only one server instance is supported.

## 9. Configuration

Every setting is explained in [.env.example](../.env.example). Never commit `.env` or `.keys/`.

| Setting | Needed |
|---|---|
| `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_API_KEY` | Always (secrets 32+ characters) |
| `PUBLIC_BASE_URL`, `PORT` | Defaults to `http://localhost:3000` |
| `GOOGLE_*`, `GITHUB_*` | Optional; set both values or neither |
| `EMAIL_USER`, `EMAIL_PASS` | Optional; without them emails print to the console in development |
| `TEST_DATABASE_URL` | For tests |
| `OIDC_SIGNING_KEY`, `MFA_ENCRYPTION_KEY` | Production. Never change the MFA key once in use |
| `TRUST_PROXY` | Production behind a proxy |

Copy your `.env` and `.keys/` somewhere safe yourself: they are not in git.

Production checklist: section 8 of [USING_THIS_FROM_OTHER_PROJECTS.md](USING_THIS_FROM_OTHER_PROJECTS.md).

## 10. Using it from another project

1. Register the project once (admin API) and keep its `clientSecret` in that project's server settings.
2. Add `/login`, `/callback` and `/logout` routes. Copy [examples/client-app/app.js](../examples/client-app/app.js).
3. Key your own data by the user's `sub` id, not by email.

Full walkthrough: [USING_THIS_FROM_OTHER_PROJECTS.md](USING_THIS_FROM_OTHER_PROJECTS.md).
To have a coding agent do it: [AGENT_INSTRUCTIONS.md](AGENT_INSTRUCTIONS.md).

| Error | Usual cause |
|---|---|
| `invalid_redirect_uri` | Not an exact match (port, `localhost` vs `127.0.0.1`, trailing slash) |
| `invalid_client` | Wrong id or secret, or the client is disabled |
| `invalid_scope` | Scope not registered for this client |
| `invalid_grant` | Code used or expired, wrong verifier or redirect URI, or reused refresh token |
| `429` | A rate limit |

## 11. What is left to do

- Commit and push the uncommitted work.
- Click through the account chooser in a real browser.
- Test the Docker build.
- Before going live: HTTPS, production settings (section 9), database backups.
- Later, optional: admin UI, multi-tenancy, a shared rate-limit store for more than one server.

## 12. Other documents

| File | Read it for | Note |
|---|---|---|
| [README.md](../README.md) | Short overview and quick start | |
| [LEARNING.md](../LEARNING.md) | OAuth from zero, with a glossary | Best place to start learning |
| [OAUTH_VISUAL_GUIDE.md](../OAUTH_VISUAL_GUIDE.md) | Diagrams | Needs a Mermaid-capable preview |
| [PLAN.md](../PLAN.md) | Why it was designed this way | Its "problems found" list describes the old code |
| [CHANGELOG.md](../CHANGELOG.md) | Every change, newest first | |
| [Progress_OAuth.md](../Progress_OAuth.md) | History of the first build phases | Historical |
| [GOOGLE_SETUP.md](GOOGLE_SETUP.md), [GITHUB_SETUP.md](GITHUB_SETUP.md) | Creating provider credentials | Needs internet |

Sections 5 and 6 of `USING_THIS_FROM_OTHER_PROJECTS.md` are out of date in two places: first-party
clients **do** skip consent, and password reset, email verification and unlinking **do** exist.
