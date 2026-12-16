# Plan — Reusable OAuth Service with Google & GitHub Login

> Status: **Phases 0-7 done (Docker build untested) (2026-12-15); Google and GitHub (link mode) verified live. Example client + integration guide (part of Phase 7) done early. Phase 8 started: unlinking, email verification, password reset and MFA done; admin UI/multi-tenancy remain.** All changes are logged in [CHANGELOG.md](CHANGELOG.md).
> Last reviewed: 2026-12-14

---

## 1. Goal

Build **one central, reusable auth service** that any number of projects can plug into. Users can sign in with **Google**, **GitHub**, or email + password. Each consuming project (a "client") registers once and then uses the standard OAuth 2.0 / OIDC flow against this service. Projects never touch Google/GitHub credentials directly.

### Architecture (recommended)

```
 Project A ─┐                                   ┌─► Google  (OIDC)
 Project B ─┼─► THIS SERVICE (Authorization  ───┤
 Project C ─┘    Server / mini-IdP)             └─► GitHub  (OAuth2)
   (clients)     issues its own tokens           (upstream identity providers)
```

- The existing server is already the **left half**: it acts as an OAuth provider for client apps.
- Google/GitHub are added as **upstream login methods** on the `/auth/login` page. After upstream login succeeds, the user gets a local session and the existing `/oauth/authorize → consent → token` flow continues unchanged.
- Result: the Google/GitHub app credentials live in one place only; every project gets Google + GitHub login for free.

> **Assumption to confirm:** this is the intended model (central IdP). The alternative, a library each project imports, is a different design. Section 9 lists this as an open question.

---

## 2. What is already built (and works in principle)

| Area | Where | Notes |
|---|---|---|
| Express 5 server, ES modules | [src/server.js](src/server.js) | Everything wired inline; `app.js` is empty |
| Prisma 7 + Postgres schema | [prisma/schema.prisma](prisma/schema.prisma) | User, OAuthClient, AuthorizationCode, UserConsent, AccessToken, RefreshToken |
| Client registration (admin API key) | [oauthClient.routes.js](src/routes/oauthClient.routes.js), [oauthClient.service.js](src/services/oauthClient.service.js) | Hashed secrets (scrypt), redirect-URI validation, one-time secret reveal |
| Email/password register + login | [auth.routes.js](src/routes/auth.routes.js) | scrypt hashing, session fixation protection (`regenerate`), CSRF |
| Sessions | [session.js](src/config/session.js) | Postgres store, httpOnly, sameSite=lax, secure in prod |
| `/oauth/authorize` + consent | [authorization.routes.js](src/routes/authorization.routes.js) | PKCE S256 mandatory, state mandatory, exact redirect-URI match |
| `/oauth/token` (auth code) | [token.routes.js](src/routes/token.routes.js) | Client auth (Basic/body), PKCE verify, atomic code consumption, hashed tokens |
| Refresh token rotation + reuse detection | [refreshToken.service.js](src/services/refreshToken.service.js) | Family revocation on replay |
| Revocation (RFC 7009) | [revocation.routes.js](src/routes/revocation.routes.js) | |
| Bearer middleware w/ scopes | [requireAccessToken.js](src/middleware/requireAccessToken.js) | |
| Protected resource | [resource.routes.js](src/routes/resource.routes.js) | `GET /api/me` |

Security fundamentals are good: tokens/codes/secrets stored hashed, timing-safe compares, single-use codes, PKCE required.

## 3. What is NOT built

- **Google login**, **GitHub login** (the core request).
- Account linking / external identity storage.
- OIDC: no `id_token`, no `/.well-known/openid-configuration`, no JWKS, no `/oauth/userinfo`.
- Token introspection (RFC 7662), needed so other projects' backends can validate tokens.
- Client management beyond create (no list/update/rotate secret/delete).
- Real error handling, rate limiting, security headers, logging, tests, deployment config.
- Anything that makes it *reusable* (config-driven branding, docs/SDK snippets, multi-tenant separation).

---

## 4. Problems found in existing code (fix before building on top)

### Bugs (functional)

| # | Issue | Location | Impact |
|---|---|---|---|
| B1 | **Refresh-token grant is unreachable.** The handler rejects any `grant_type` other than `authorization_code` first, and also requires `code`/`redirect_uri`/`code_verifier` before reaching the `refresh_token` branch. | [token.routes.js:68-87](src/routes/token.routes.js#L68-L87) vs [:121](src/routes/token.routes.js#L121) | Refresh flow can never work |
| B2 | **`offline_access` cannot be requested.** Client registration allows it, but `/authorize` uses `ALLOWED_SCOPES = [openid, profile, email]`. | [authorization.routes.js:7](src/routes/authorization.routes.js#L7) | No refresh tokens ever issued |
| B3 | Client registration only allows `grantTypes: ["authorization_code"]`, so `refresh_token` can't be granted to a client. | [oauthClient.service.js:67](src/services/oauthClient.service.js#L67) | Same as above |
| B4 | Leftover junk: `verifyPkce(codeVerifier, "placeholder")` block is dead/confusing logic. | [token.routes.js:149-154](src/routes/token.routes.js#L149-L154) | Cleanup |
| B5 | Revoking a refresh token revokes only that row, not its family. | [revocation.routes.js](src/routes/revocation.routes.js) | Logout leaves rotated siblings valid |
| B6 | `User.passwordHash` is required; social-only users have no password. | [schema.prisma](prisma/schema.prisma) | Blocks Google/GitHub users |
| B7 | `express.json()` registered twice; the second has no size limit and overrides the 10kb cap. | [server.js:14-18](src/server.js#L14-L18) | Hardening gap |
| B8 | No global error handler → unhandled async errors in `/authorize`, `/consent`, `/register` can hang or crash (Express 5 forwards rejections, but no handler formats them). | routes | Robustness |
| B9 | Duplicated helpers (`escapeHtml`, `parseBasicAuthorization`, `hashToken`) in 3–4 files. | multiple | Maintainability |
| B10 | Register route reflects/echoes nothing unsafe, but `loginPage(message)` injects `message` unescaped (currently only static strings; becomes XSS if ever dynamic, which it will with OAuth errors). | [auth.routes.js:10](src/routes/auth.routes.js#L10) | Latent XSS |

### Security / hygiene

| # | Issue | Fix |
|---|---|---|
| S1 | **`.gitignore` is empty and `.env` exists** — secrets will be committed once `git init` happens. | Fill `.gitignore` (`.env`, `node_modules`, etc.) **before** first commit |
| S2 | [utilitys.md](utilitys.md) contains a real-looking client secret, auth code, and verifier. | Delete or scrub; rotate that client |
| S3 | `.env.example` is empty. | Document every variable |
| S4 | Project is not a git repo. | `git init` after S1 |
| S5 | No login rate limiting, no lockout. Login also leaks account existence via timing (no dummy hash when user missing). | `express-rate-limit`; always run a dummy scrypt |
| S6 | No security headers (CSP, HSTS, X-Frame-Options → clickjacking of consent page). | `helmet` |
| S7 | `trust proxy` not set → `secure` cookies break behind a reverse proxy in production. | Configure for deploy |
| S8 | Scrypt with default params (N=16384). | Raise cost / consider argon2id |
| S9 | Access tokens are opaque and DB-checked on every call (fine), but expired tokens/codes are never purged. | Cleanup job |
| S10 | Consent screen is shown every time; no "first-party client, skip consent" option. | Add `isFirstParty` flag on client |

---

## 5. Target design

### 5.1 Database changes (new migration)

```prisma
model User {
  passwordHash   String?          // CHANGED: nullable (social-only users)
  name           String?          // NEW: from provider profile
  avatarUrl      String?          // NEW
  emailVerified  Boolean @default(false)  // NEW
  identities     ExternalIdentity[]       // NEW
}

model ExternalIdentity {            // NEW — one row per (provider, account)
  id              String   @id @default(cuid())
  userId          String
  provider        String            // "google" | "github"
  providerUserId  String            // Google `sub` / GitHub numeric id
  email           String?
  emailVerified   Boolean  @default(false)
  createdAt       DateTime @default(now())
  lastLoginAt     DateTime?
  user User @relation(fields: [userId], references: [id], onDelete: Cascade)
  @@unique([provider, providerUserId])
  @@index([userId])
}

model OAuthClient {
  isFirstParty  Boolean @default(false)  // NEW: skip consent
  allowedProviders String[] @default([]) // NEW: per-project: which login buttons to show (empty = all)
  logoUrl       String?                  // NEW: branding on consent/login
  homepageUrl   String?
  disabledAt    DateTime?                // NEW: soft-disable a client
}
```

Upstream provider tokens (Google/GitHub access tokens) are **not stored** — we only need them once to read the profile. If a project later needs to call Google/GitHub APIs on the user's behalf, that is a separate feature (encrypted token storage).

### 5.2 New code layout

```
src/
  app.js                    # build & export Express app (testable); server.js only listens
  config/env.js             # validate env vars on boot (fail fast)
  config/providers.js       # Google/GitHub settings, built from env
  providers/
    google.js               # authorize URL, code exchange, id_token verify, profile map
    github.js               # authorize URL, code exchange, /user + /user/emails, profile map
    index.js                # registry: getProvider(name)
  routes/
    social.routes.js        # GET /auth/:provider  and  GET /auth/:provider/callback
  services/
    identity.service.js     # find-or-create user from provider profile; linking rules
  middleware/errorHandler.js, rateLimit.js, security.js
  utils/{html.js, crypto.js, oauthErrors.js, basicAuth.js}   # dedupe B9
tests/                      # node:test + supertest
```

### 5.3 Social login flow

```
Browser → GET /auth/login                 (buttons: Google / GitHub / email form)
        → GET /auth/google
             server: generate state + nonce + PKCE verifier, store in session
             302 → accounts.google.com/o/oauth2/v2/auth
        ← GET /auth/google/callback?code&state
             server: check state (timing-safe), exchange code (with PKCE verifier),
                     verify id_token (sig, iss, aud, exp, nonce), read sub/email/email_verified
             identity.service → find or create User + ExternalIdentity
             session.regenerate(); set userId; keep pendingAuthorization
             303 → /oauth/consent   (or /auth/login success page)
```

Key rules:

- **Google** is OIDC: request `openid email profile`; verify `id_token` (use `jose` + Google JWKS) and require `email_verified === true`.
- **GitHub** is plain OAuth2 (no id_token): request `read:user user:email`; call `GET /user` and `GET /user/emails`; use only the **primary + verified** email; identify the user by numeric `id`, never by login/username (usernames can be reassigned).
- Use `sub`/GitHub `id` as the identity key, never the email.
- **Account linking policy (important, account-takeover risk):**
  1. Identity already known → log in that user.
  2. Else if provider email is **verified** and matches an existing user whose email is verified → link automatically.
  3. Else if matching local user has an **unverified** email → do **not** auto-link; require password login first, then link from a settings page.
  4. Else create a new user.
- Social login must preserve `req.session.pendingAuthorization` across the `regenerate()` (same pattern as the existing password login).
- Callback errors (`access_denied`, state mismatch) render a safe, escaped error page with a "back to login" link.

### 5.4 Making it reusable for multiple projects

1. **Client management API** (admin-key protected): list, get, update (redirect URIs, scopes, branding, providers), rotate secret, disable, delete.
2. **Per-client config**: `allowedProviders`, branding (name/logo) shown on login + consent, `isFirstParty` consent skipping.
3. **OIDC completion** so any standard library works with zero custom code:
   - `id_token` (signed RS256/ES256) when `openid` scope is granted, including `sub`, `email`, `name`, `nonce`.
   - `GET /.well-known/openid-configuration`, `GET /oauth/jwks`, `GET /oauth/userinfo`.
   - Key management: generate signing key, `kid`, rotation plan.
4. **Token introspection** (`POST /oauth/introspect`, RFC 7662) so each project's backend can validate opaque tokens; later optionally issue JWT access tokens for offline validation.
5. **Client onboarding doc** (`docs/INTEGRATION.md`): register a client, example Node/Express and generic OIDC config, redirect-URI rules, scopes.
6. **Config via env only** (no project-specific code): `ISSUER_URL`, `GOOGLE_CLIENT_ID/SECRET`, `GITHUB_CLIENT_ID/SECRET`, `PUBLIC_BASE_URL`.
7. **Deployable**: Dockerfile + docker-compose (app + Postgres), health/readiness endpoint, migration on deploy.
8. *(Optional, later)* Multi-tenancy (`Tenant` model scoping users/clients). Not needed if all projects share one user pool, which is the usual "SSO" goal. Decide in §9.

### 5.5 Provider setup (manual, outside the code)

| Provider | Console | Callback URL to register |
|---|---|---|
| Google | Google Cloud Console → APIs & Services → OAuth consent screen + Credentials → OAuth client ID (Web) | `{PUBLIC_BASE_URL}/auth/google/callback` |
| GitHub | GitHub → Settings → Developer settings → OAuth Apps | `{PUBLIC_BASE_URL}/auth/github/callback` |

Create separate dev and prod apps (localhost callback vs real domain). Google needs the consent screen published before non-test users can sign in.

---

## 6. Phased work plan

| Phase | Work | Output |
|---|---|---|
| **0 — Hygiene** | S1–S4: fill `.gitignore`, `.env.example`, scrub `utilitys.md`, `git init`. Move `server.js` wiring into `app.js`, env validation, error handler, remove duplicate `express.json`, dedupe helpers (B7–B10). | Safe, clean base |
| **1 — Fix core flow** | B1–B5: make refresh grant reachable, allow `offline_access`/`refresh_token`, remove dead PKCE code, family revoke on logout. Add tests for the full code → token → refresh → revoke flow. | Provider flow verified end to end |
| **2 — Schema** | Migration: nullable `passwordHash`, `ExternalIdentity`, client branding/flags (§5.1). | Migration + regenerated client |
| **3 — Google login** | `providers/google.js`, `social.routes.js`, `identity.service.js`, login-page button. | Google sign-in working |
| **4 — GitHub login** | `providers/github.js`, verified-primary-email logic. | GitHub sign-in working |
| **5 — Hardening** | Review/fix `npm audit` findings (8 production advisories), rate limit, helmet, dummy-hash timing fix, trust proxy, purge job, scrypt cost. | Production-safe |
| **6 — OIDC & reuse** ✅ done 2026-12-15 | `id_token`, discovery, JWKS, userinfo, introspection, client-management API, per-client providers/branding. | Any project can integrate with a standard OIDC library |
| **7 — Docs & deploy** ✅ done 2026-12-15 | `docs/INTEGRATION.md`, Dockerfile/compose, sample client app, README. | Reusable by others |
| **8 — Optional** | Account settings (link/unlink providers), password reset + email verification, MFA, multi-tenancy, admin UI. | Later |

Suggested order is strictly 0 → 1 → 2 → 3 → 4; phases 5–7 can then be done in any order, but **5 must finish before any public deployment**.

### New dependencies

| Package | Purpose |
|---|---|
| `jose` | Verify Google `id_token`, sign our own tokens, publish JWKS |
| `helmet` | Security headers |
| `express-rate-limit` | Brute-force protection on login/token endpoints |
| `supertest` (dev) + built-in `node:test` | Tests |

(Provider calls use Node's built-in `fetch`; no Passport needed, and keeping it hand-rolled matches the existing code style and avoids hidden behaviour.)

---

## 7. Testing plan

- Unit: PKCE verify, hashing helpers, identity linking rules (all 4 branches in §5.3), redirect-URI validation.
- Integration (`supertest`, test DB): register client → authorize → login → consent → token → `/api/me` → refresh → replay detection → revoke.
- Social: provider modules tested against mocked HTTP (no live Google/GitHub in CI); one manual end-to-end per provider documented in the changelog.
- Negative cases: bad `state`, replayed code, wrong redirect URI, unverified email, mismatched `nonce`, expired tokens.

## 8. Risks

| Risk | Mitigation |
|---|---|
| Account takeover through email-based linking | Link only on verified emails on both sides (§5.3) |
| GitHub returns no public/verified email | Require `user:email` scope; fail with clear message if none verified |
| Open redirect / redirect URI abuse | Keep exact-match redirect URIs (already done); never accept redirects from query on social routes |
| Signing-key loss/compromise (once OIDC added) | Key rotation via `kid`; keys in env/secret store, not in repo |
| Prisma 7 / Express 5 are new; docs differ from older tutorials | Pin versions, test migrations on a scratch DB first |

## 9. Open questions for you

1. **Model:** central login service that other projects talk to over OAuth/OIDC (this plan), or a shared library/package each project imports? *Plan assumes the first.*
2. **User pool:** one shared user base across all projects (SSO), or isolated per project (multi-tenancy)? *Plan assumes shared.*
3. Do the consuming projects need **only identity** (who is this user), or also to call **Google/GitHub APIs** as the user (e.g. read repos, Gmail)? *Plan assumes identity only.*
4. Keep email + password login alongside social login? *Plan assumes yes.*
5. Where will it be hosted (affects Phase 5/7: domain, HTTPS, proxy)?
6. Do you want opaque access tokens (current) or JWT access tokens too?

---

## 10. Change-tracking convention

Every change from now on is recorded in [CHANGELOG.md](CHANGELOG.md): date, phase, files touched, what and why, and how it was verified. Every phase must also update [OAUTH_VISUAL_GUIDE.md](OAUTH_VISUAL_GUIDE.md) (diagrams of the flow and of what changed) and [LEARNING.md](LEARNING.md) (concepts). [Progress_OAuth.md](Progress_OAuth.md) remains the historical record of phases 1–10; new work is tracked in the changelog.
