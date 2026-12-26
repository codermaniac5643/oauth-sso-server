# Changelog

All changes to this project are recorded here, newest first.
Plan and rationale: [PLAN.md](PLAN.md).

Entry format:

```
## YYYY-MM-DD — <short title>  (Phase N)
**Files:** added / modified / deleted
**What & why:** ...
**Verified by:** tests run / manual steps / "not verified"
```

---

## 2026-12-24 — Offline project guide  (docs)
**Files added:** `docs/PROJECT_GUIDE.md`
**What & why:** one document with the whole project (state, offline running, sign-in flow, code map, endpoints, database, security, configuration) so it can be read and worked on without internet.
**Verified by:** local links checked; `npm test` 116 passed. Commands in the guide were not run.

---

## 2026-12-16 — Agent instructions updated with the integration lessons  (docs)
**File:** `docs/AGENT_INSTRUCTIONS.md`. Added from the QuantForge integration: the `prompt` (`select_account`/`login`) and `provider` authorize options and exactly when each button should send which; the Strict-cookie redirect trap (finish with a 200 meta-refresh page, not a 303); the `isFirstParty` and "who may get an account" decisions the human must make; allow-list rule for `prompt`/`provider`; three more tests to write; restart-both-servers and one-hostname reminders; five more troubleshooting rows. Also repaired a garbled sentence in step 4.2.

---

## 2026-12-16 — Fix: signing in with Google/GitHub from QuantForge bounced back to its sign-in page  (integration bug, fix is in QuantForge)
**Cause:** QuantForge's session cookie is `SameSite=Strict`. After Google/GitHub sign-in the browser had followed a redirect chain that began on another site, and browsers do not send a Strict cookie on the request that ends such a chain. QuantForge's callback answered with a 303 redirect to `/`, so `/` arrived without the new session cookie and was sent to `/signin/`. Sign-in itself had worked. **Fix (QuantForge `web/sso.py`):** the callback now returns a small 200 page (meta refresh) that sets the cookies and then navigates, which is a fresh same-site navigation. This server needed no change. Added to `docs/AGENT_INSTRUCTIONS.md` so other projects avoid it.
**Verified by:** QuantForge suite 1622 passed; a test asserts the callback is a page, not a redirect. **Not verified in a real browser** (cookie handling of redirect chains is browser behaviour, which tests cannot reproduce).

---

## 2026-12-16 — Account chooser: `prompt=select_account` and `prompt=login`  (Phase 8, OIDC)
**Files added:** `tests/prompt.test.js`; **modified:** `src/routes/authorization.routes.js`, `src/providers/github.js`, docs
**Problem (reported):** someone already signed in on this server was passed straight through to a client (QuantForge) with no chance to pick another account. **Fix:** support the standard OIDC `prompt` parameter on `/oauth/authorize`:
- `prompt=select_account`: a signed-in user first sees "Continue as <email> / Use a different account" (`/oauth/account`, CSRF-protected). "Different account" ends the sign-in on this server only, keeps the pending request, and after the next login the flow carries on. The consent page (and a first-party client's auto-approval) cannot be reached until the choice is made, on GET and POST.
- `prompt=login`: the current sign-in is ignored and credentials are asked again.
- No `prompt`: behaviour unchanged. A signed-out visitor just gets the login page.
- GitHub sign-in now also sends `prompt=select_account` (Google already did), so the upstream provider does not silently reuse the browser's account either.
**Client side:** QuantForge's `/api/auth/sso/start` sends `prompt=select_account` by default (`?prompt=login` also allowed). **Provider buttons (Google/GitHub) send `prompt=login` with `provider=`**: the central sign-in is dropped and the person goes straight to Google's or GitHub's account picker, with no central login page and no "continue as" page (reported: the button landed on `/auth/login`; the cause was a central server not yet restarted with the provider shortcut, or an existing central session). Extra test: signed-in user + provider + `prompt=login` goes to the provider.
**Verified by:** 8 new tests (115 total, 3 runs); mutation checks, each seen to fail a test: consent skipping the choice, "switch" not signing out, `prompt=login` ignored, POST consent skipping the choice (this one first survived because the test sent a bad CSRF token, so the test was fixed and re-checked). QuantForge: 1620 tests. **Not verified:** a real browser click-through. **Note:** a running server must be restarted to load this.

---

## 2026-12-16 — Agent instructions for integrating other projects  (docs)
**Files added:** `docs/AGENT_INSTRUCTIONS.md`; **modified:** `README.md` (doc index)
A step-by-step brief for a coding agent working in another project: server facts, what to ask the human for (the agent never handles the admin key), the exact start/callback protocol with PKCE, state and nonce, full id_token verification, the never-link-by-email rule, security checklist, tests to write (fake central server plus mutation checks), a done checklist and a troubleshooting table. Based on the examples/client-app and QuantForge integrations. **Verified by:** read against the real code paths; not run by an agent yet.

---

## 2026-12-16 — QuantForge registered as a client (first real consumer)  (integration, no code change here)
**Database (dev):** one new `OAuthClient` row, "QuantForge": redirect URI `http://127.0.0.1:8765/api/auth/sso/callback`, grant `authorization_code`, scopes `openid profile email`, `isFirstParty: true` (no consent screen). The secret was written straight into QuantForge's git-ignored `.env`; it was never printed or stored here.
**In the QuantForge project (separate repo, not committed):** `src/quantforge/web/sso.py`, `AuthService.sign_in_sso/link_sso`, table `web_identities` (migration 012), a "Continue with single sign-on" link, `tests/auth/test_sso.py`, and docs in `docs/spec/WEB_AUTH.md`. Its sign-in is unchanged; single sign-on is an extra way in and is never matched to an existing account by email (link from inside the account instead).
**Also in the docs here:** fixed stale lines in `docs/USING_THIS_FROM_OTHER_PROJECTS.md` (rotate-secret exists; the example client verifies the id_token).
**Verified by:** QuantForge's full suite 1618 passed (21 new, run against a fake central server); six guards broken on purpose (nonce, audience, issuer, state, email takeover, disabled account) each failed a test; live check: QuantForge's start link produces an authorize URL that this server accepts (redirects to its login page). **Not verified:** a full click-through in a browser with a real login.

---

## 2026-12-16 — Two-step verification (TOTP) with recovery codes  (Phase 8)
**Files added:** `src/utils/totp.js`, `src/utils/secretBox.js`, `src/utils/loginSession.js`, `src/services/mfa.service.js`, `src/routes/mfa.routes.js`, `tests/mfa.test.js`, migration `add_mfa`
**Files modified:** `prisma/schema.prisma` (`User.mfaSecretEnc/mfaEnabledAt/mfaLastStep`, `MfaRecoveryCode`), `src/routes/auth.routes.js` and `src/routes/social.routes.js` (sign-in now goes through one shared `startSession`), `src/services/email.service.js` (bug fix below), `src/middleware/rateLimit.js`, `src/app.js`, `.env.example`, `package.json` (`qrcode`), docs
**What & why**
- **Setup** (`/auth/mfa/setup` from the account page): QR code + manual key, confirm with the first 6-digit code, then 10 one-time recovery codes are shown once. The secret is stored **AES-256-GCM encrypted** (`MFA_ENCRYPTION_KEY`, required in production), recovery codes only as hashes.
- **Sign-in:** password, Google and GitHub all pass through `startSession`. With MFA on, the session is only "half signed in" (`mfaPending`, 10 minutes) until `/auth/mfa` accepts a code, so no method can skip the second step. Linking a provider while already signed in is not challenged. A fresh session id is issued after each stage.
- **Abuse limits:** a TOTP time-slot is accepted once (atomic update, stops replay); recovery codes are single use; 5 wrong codes end the attempt; 10 wrong codes per account in 15 min pause checking for that account; 15 per IP in 15 min.
- **Turning MFA off / new recovery codes** needs a valid code, so a stolen session alone cannot remove it. A password reset does **not** remove MFA.
- **Bug fixed along the way:** once real Gmail credentials were in `.env`, test runs tried to send real email (and failed). Tests now never use the real transport. A few test runs before this fix may have attempted mail to `@example.test` addresses (undeliverable).
**Verified by:** 9 new tests (104 total, 3 runs in a row): RFC 6238 test vector, clock drift, encryption round-trip and tamper detection, full setup, wrong setup code, password stage not a login, replay refused, recovery single use and attempt cap, disable needs a code, GitHub sign-in cannot skip MFA. Mutation checks each seen to fail: MFA skipped, replay protection off, recovery code reusable, attempt cap removed, disable without code, secret stored in plaintext. **Not verified:** a real authenticator app (the tests compute codes themselves); the in-memory failure counters across several servers.
**Not done / ideas:** OIDC `amr` claim (tell client apps MFA was used), per-client "require MFA", re-asking the password before enabling.

---

## 2026-12-16 — Email verification and password reset  (Phase 8)
**Files added:** `src/services/email.service.js`, `src/services/emailToken.service.js`, `src/routes/emailAccount.routes.js`, `tests/emailAccount.test.js`, migration `20261216084824_add_email_tokens`
**Files modified:** `prisma/schema.prisma` (`EmailToken`), `src/config/env.js` (`EMAIL_USER`/`EMAIL_PASS`/`EMAIL_FROM`), `src/routes/auth.routes.js`, `src/middleware/rateLimit.js`, `src/app.js`, `.env.example`, `package.json` (`nodemailer`), docs
**What & why**
- **Email sending** reuses the approach of your price-alert project: `nodemailer` over Gmail SMTP with an App Password. No credentials were copied; add `EMAIL_USER` / `EMAIL_PASS` to this project's `.env` yourself. Without them: development prints the email (and its link) in the server console, tests capture it in memory, production refuses to send and logs an error.
- **Verify email.** Sent automatically on registration (best effort) and on request from the account page. The link opens a confirmation page; only the button (POST + CSRF) verifies, so mail scanners that open links cannot verify for you. Token: random, hashed in the database, single use, valid 24 h. A link cannot verify an address the user has since changed. Verified status feeds the account-linking rules (a verified local email may be auto-linked to a Google/GitHub login).
- **Forgot / reset password** (`/auth/forgot-password`, `/auth/reset-password`). The request answers identically for known and unknown emails; link valid 30 min, single use (race-safe). Choosing a too-short password does not waste the link. A successful reset changes the password, marks the email verified, **revokes all the user's access and refresh tokens and deletes all their browser sessions**. It also works for accounts that only had Google/GitHub, giving them a password.
- **Rate limits:** 10 emails/hour per IP, and 3/hour per target address (so we cannot be used to flood someone's inbox).
**Verified by:** 6 new tests (95 total, passing 3 runs in a row). Mutation checks, each seen to fail a test: sessions not deleted, access tokens not revoked, single-use guard removed (needed a new race test, which then failed), expiry ignored, user enumeration, address-change check. **Not verified:** real delivery through Gmail (no credentials here); rate limits for these endpoints have no test.

---

## 2026-12-15 — Unlink a sign-in method  (Phase 8, first item)
**Files added:** `tests/unlink.test.js`
**Files modified:** `src/services/identity.service.js` (`unlinkIdentity`), `src/routes/auth.routes.js` (`POST /auth/unlink/:provider`, Unlink buttons and a message on `/auth/account`), `PLAN.md`, `LEARNING.md`, `OAUTH_VISUAL_GUIDE.md`
**What & why:** a signed-in user can remove Google or GitHub from their account. Rule: the account must keep another way in (a password or another linked provider), otherwise the request is refused with a message; this prevents self lock-out. The check and delete happen in one serializable transaction, so two simultaneous unlinks cannot remove both methods. Needs login and a CSRF token. Existing access/refresh tokens are not affected.
**Verified by:** 4 new tests (only method refused, last provider refused, race leaves one, web flow with login/CSRF); mutation (guard disabled) made 3 tests fail; full suite 89/89 three times. **Still open in Phase 8:** password reset, email verification, MFA, admin UI, multi-tenancy (they need an email-sending service, so they need your decisions first).

---

## 2026-12-15 — Docker, compose and README  (Phase 7)
**Files added:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `scripts/docker-entrypoint.sh`, `README.md`
**Files modified:** `.env.example` (`POSTGRES_PASSWORD`), `PLAN.md`
**What & why:** one-command packaging. The image (Node 24, non-root user) installs dependencies, generates the Prisma client, and on start runs `prisma migrate deploy` then the server. `docker-compose.yml` adds Postgres 17 with a health check and a volume, overrides `DATABASE_URL` to point at it, and keeps the development signing key in a volume (set `NODE_ENV=production` plus `OIDC_SIGNING_KEY` for real deployments). The README gives the overview, quick start (local and Docker), first client registration, doc index, config and test instructions. Integration guide and sample client already existed from earlier.
**Verified by:** `docker compose config` parses (with `POSTGRES_PASSWORD` set); shell entrypoint is executable. **Not verified:** `docker build` / `docker compose up`, because the Docker daemon was not running here. Please run `docker compose up --build` once and tell me if anything fails.

---

## 2026-12-15 — OpenID Connect, introspection, CORS, client management, per-client settings  (Phase 6)
**Files added:** `src/config/keys.js`, `src/services/idToken.service.js`, `src/services/loginPolicy.service.js`, `src/middleware/cors.js`, `src/routes/oidc.routes.js`, `src/routes/introspection.routes.js`, `scripts/generate-signing-key.js`, `tests/oidc.test.js`, migration `20261215134247_add_authorization_code_nonce`
**Files modified:** `prisma/schema.prisma` (`AuthorizationCode.nonce`), `src/app.js`, `src/routes/{authorization,token,auth,social,oauthClient}.routes.js`, `src/services/{refreshToken,oauthClient}.service.js`, `src/middleware/{requireAccessToken,security}.js`, `examples/client-app/app.js`, `tests/example-client.test.js`, `.gitignore`, `.env.example`, `package.json` (script `keys:generate`), docs

**What & why**
1. **id_token (OpenID Connect).** When the `openid` scope is approved, `/oauth/token` also returns a signed JWT (RS256) saying who logged in: `iss`, `sub` (our user id), `aud` (the client's id), `exp`, `iat`, `nonce`, `at_hash`, plus `email`/`email_verified` (scope `email`) and `name`/`picture` (scope `profile`). A refresh also returns a fresh id_token (no nonce). `/oauth/authorize` accepts `nonce` (≤512 chars) and stores it on the authorization code (new column, nullable).
2. **Signing keys.** `OIDC_SIGNING_KEY` (PEM, ≥2048-bit) is required in production; in development a key is generated once into `.keys/` (git-ignored, mode 0600); tests use a throwaway key. `kid` is the JWK thumbprint. `OIDC_RETIRED_PUBLIC_KEYS` keeps old public keys published after a rotation. `npm run keys:generate` prints a new key.
3. **Discovery, JWKS, userinfo.** `/.well-known/openid-configuration`, `/oauth/jwks` (public parts only), `/oauth/userinfo` (needs `openid` scope; same claim rules as the id_token). Standard OIDC libraries can now configure themselves from the issuer URL.
4. **Introspection (RFC 7662).** `POST /oauth/introspect`, authenticated as a client; a client can only inspect tokens issued to itself; every "no" is `{active:false}`. Rate-limited like the token endpoint.
5. **CORS.** Public read endpoints (discovery, JWKS, userinfo, `/api/me`) allow any origin; `/oauth/token` and `/oauth/revoke` allow only origins of enabled clients' redirect URIs (cached 30 s, cleared on admin changes); never credentials; introspection and the admin API get no CORS.
6. **Client management API** (admin key): list, get, PATCH (name, redirectUris, grantTypes, scopes, logoUrl, homepageUrl, isFirstParty, allowedProviders; unknown fields rejected), `rotate-secret`, `disable`, `enable`. Validation is shared with registration; logo/homepage must be https.
7. **Per-client settings now enforced.** `isFirstParty` skips the consent screen. `allowedProviders` limits sign-in methods: the login page shows only those (plus the client's name and logo), and the server also refuses disallowed password/social sign-in and disallowed sessions at consent (`req.session.authMethod`). CSP `img-src` now allows https images for logos.
8. **Example client** now sends a `nonce` and verifies the id_token (signature via JWKS from discovery, issuer, audience, nonce) instead of calling `/api/me`; it needs `jose`.

**Verified by:** `npm test`: 85/85 passing, repeated 3 times (20 new tests in `tests/oidc.test.js`: discovery, JWKS has no private fields, id_token verified through the public JWKS, wrong audience and forged signature rejected, nonce/at_hash, scope-limited claims, refresh id_token, userinfo, introspection incl. cross-client and revoked, CORS allow/deny/disabled, admin API validation/rotation/disable, first-party skip, allowedProviders). Mutation checks, each seen to fail a test: nonce dropped, wrong audience, introspection without client filter, first-party skip off, password-method check off, admin auth removed. Dev server started and served discovery/JWKS; dev DB `oauth_server` was only touched by the nonce migration (backup taken first). **Not verified:** a third-party OIDC library, production HTTPS/proxy, key rotation in practice.

---

## 2026-12-15 — Client swap, explanations rewritten, example client, session-race fix  (maintenance + docs; part of Phase 7 pulled forward)
**Files added:** `examples/client-app/app.js`, `examples/client-app/server.js`, `tests/example-client.test.js`, `src/utils/session.js`, `docs/USING_THIS_FROM_OTHER_PROJECTS.md`
**Files modified:** `src/routes/authorization.routes.js` (bug fix below), `LEARNING.md` (new glossary, rewritten GitHub section), `OAUTH_VISUAL_GUIDE.md` (new plain-English big picture), `PLAN.md`

**1. Leaked client replaced (database, dev DB)**
- The "Trading Application" client (client id began `U3IINq…`) had its secret in a plain file earlier. I registered a replacement with **identical settings** (same name, redirect URI `http://localhost:4000/callback`, grant `authorization_code`, scopes `openid profile email`, confidential) and set `disabledAt` on the old one. The new id begins `6oo-s0…`; the secret was shown to you once in chat and is **not** written to any file.
- Because of the Phase 5 check, the old client's already-issued access tokens stop working too, and it can no longer log anyone in. The old row is kept (disabled), not deleted.
- **Action for you:** put the new `CLIENT_ID` / `CLIENT_SECRET` into the trading app's configuration.

**2. Real bug found and fixed: session race on redirect**
- **Symptom:** intermittently (about 3 in 15 runs of the new example-client test) a user who had just been sent to the login page would, after typing the password, see "Sign-in successful" instead of the consent screen.
- **Cause:** `express-session` writes the response headers (including a redirect's `Location`) *before* the session has finished saving to Postgres. `/oauth/authorize` stored the pending request in the session and redirected without waiting, so a fast client could follow the redirect and arrive before the session existed. The login and social-login routes already waited; `/authorize` and the consent decision did not. Real browsers could hit this occasionally.
- **Fix:** new helper `saveSession(req)` (`utils/session.js`) awaited before the redirects in `/oauth/authorize` and in both consent decisions (approve and deny).
- **Verified:** 40/40 runs of the example test pass with the fix; with the fix removed it failed 2 of 30, so the test does detect it. (A fully deterministic test of a timing race isn't practical, so the guard is statistical.)

**3. Example client app (separate project in miniature)**
- `examples/client-app/` is a ~100-line Express app that logs users in through this server (login, callback with state and PKCE, token exchange with Basic client auth, `/api/me`, logout with token revocation). It needs only `express` and `express-session`. `tests/example-client.test.js` runs both servers over real HTTP with a scripted browser (cookie jar, redirects, password, consent) and covers: full login and logout (token revoked), forged `state` and error callbacks, and the Deny button.

**4. Documentation rewritten (your feedback: terms not defined, big picture unclear)**
- `LEARNING.md` section 0 is now a plain-English start: a hotel analogy plus a glossary of about 55 terms (people, keys, request settings, standards, cryptography, attacks, web plumbing), each with "here:" pointers. Defines PKCE, state, nonce, scope, JWT, JWKS, CORS, CSP, etc.
- `LEARNING.md` section 6 (GitHub vs OpenID Connect) rewritten with the "signed ID card vs key card" explanation and a problem/why/what-we-do table.
- `OAUTH_VISUAL_GUIDE.md` section 1 now has four diagrams: 1a hotel analogy, 1b who holds what, 1c three steps to plug in a project, 1d the old technical map.
- New `docs/USING_THIS_FROM_OTHER_PROJECTS.md`: why, the 8-step flow, registering a project, the three routes to add (with code), keying your data by `user.id`, refresh tokens, a 3-minute try-it, what users experience across several projects, honest current limits, troubleshooting, production checklist.

**Verified by:** `npm test` 65/65, four runs in a row (62 earlier + 3 new). The code in the guide is the code the test runs. The guide's `curl` register command was also run as written against a throwaway server on the test database and returned the documented shape (`client` + one-time `clientSecret`). The example-client launch command (`node examples/client-app/server.js` with env vars) was not run by hand, only through the test.
**Known gaps:** the limits listed in section 6 of the new guide (no id_token/discovery/introspection/CORS/client-management API yet) are exactly Phase 6.

## 2026-12-15 — Phase 5: hardening  (Phase 5)
**Files added:** `src/middleware/security.js`, `src/middleware/rateLimit.js`, `src/jobs/cleanup.js`, `scripts/setup-test-db.js`, `tests/setup.js`, `tests/hardening.test.js`, `tests/ratelimit.test.js`
**Files modified:** `src/app.js`, `src/server.js`, `src/config/env.js`, `src/config/session.js`, `src/services/password.service.js`, `src/routes/auth.routes.js`, `src/middleware/requireAccessToken.js`, `package.json` / `package-lock.json`, `.env.example`, `.env` (added `TEST_DATABASE_URL`), `OAUTH_VISUAL_GUIDE.md`, `LEARNING.md`, `PLAN.md` status
**Dependencies:** added `helmet`, `express-rate-limit`; `npm audit fix` (non-breaking) updated `body-parser`, `cross-spawn`, `mysql2`, `fast-uri`, `prisma` CLI 7.10.0 -> 7.10.1 and others; aligned `@prisma/client` and `@prisma/adapter-pg` to 7.10.1.

**Database changes (dev DB `oauth_server`) :**
- Created schema `sessions` and moved the table with `ALTER TABLE public.session SET SCHEMA sessions` (557 sessions preserved, nobody logged out). **Why:** Prisma saw `public.session` as drift and offered to reset the database. Verified: `prisma migrate diff` is now empty and `prisma migrate dev` produces an empty migration (I deleted that empty file). **`migrate dev` is safe to use again.**
- Created database `oauth_server_test` and applied all 5 migrations to it.
- Backups taken before: `/private/tmp/claude-501/s/808341083478/scratchpad/oauth_backup_before_phase5.sql` (scratchpad; may be cleared on reboot).
- No Prisma migration was needed: the schema in `schema.prisma` did not change.

**What changed**
1. **Security headers** (helmet): CSP (`script-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `nosniff`, no `X-Powered-By`, HSTS only when `NODE_ENV=production`. Overrode two helmet defaults on purpose: `form-action` (would block the post-consent redirect to the client app) and `upgrade-insecure-requests` (breaks http://localhost).
2. **`Cache-Control: no-store`** on `/auth`, `/oauth`, `/api`.
3. **Rate limiting** (in-memory; runs before the session middleware so blocked requests don't hit the DB): login failures 10/15 min per IP and 20/hour per email; register 10/hour; social start+callback 30/10 min (real providers only); `/oauth/authorize` 60/min; `/oauth/token` + `/oauth/revoke` 120/min shared; admin API 10 failed keys/15 min. 429 with `Retry-After`; JSON for machine endpoints, simple page for browser routes. Off under `NODE_ENV=test` unless `RATE_LIMIT_IN_TEST=1`.
4. **`TRUST_PROXY`** env (whole number of proxy hops, 1-10; unset = off). Needed in production behind a proxy, otherwise all users share one rate-limit bucket.
5. **Login timing**: unknown emails and password-less (social-only) users now cost one full scrypt run against a dummy hash.
6. **Password hashing**: new format `scrypt$N$r$p$salt$key`, N=2^16, r=8, p=2 (OWASP), parameters bounded on read. Legacy `salt:key` hashes still verify and are **re-hashed automatically on the next successful login**. Hash time is ~0.1-0.2 s now (was ~0.03 s); registration/login are correspondingly slower by design.
7. **Disabled clients**: `requireAccessToken` now rejects tokens of a disabled client (previously they lived out their hour).
8. **Cleanup job** (`jobs/cleanup.js`): hourly purge of authorization codes, access tokens and refresh tokens that expired more than 1 day ago.
9. **Session table creation** moved to startup under a Postgres advisory lock (`createTableIfMissing` off). **Why:** found a real race: parallel processes creating the table at the same time crashed with `duplicate key ... pg_type_typname_nsp_index` (2 of 3 fresh-database test runs failed). Applies equally to several servers starting together.
10. **Separate test database**: `tests/setup.js` (loaded via `node --import`) points `DATABASE_URL` at `TEST_DATABASE_URL` and refuses to run unless the name contains "test" and differs from the dev DB. `npm run test:db:setup` creates the DB and migrates it. **Tests no longer touch your dev data** (verified by counting rows before/after).
11. **Dependencies**: see above. Remaining `npm audit`: 5 findings (3 high, 2 moderate): `effect` ReDoS via `@prisma/config` (Prisma CLI config loader) and `minimatch` via `nodemon`. **Accepted, not forced:** both are developer tooling that never processes request data, and npm's only "fix" is downgrading to Prisma 6 / an older nodemon.

**Behaviour changes to be aware of**
- Existing password users keep working; their hashes upgrade silently at next login.
- After 10 failed logins from one IP in 15 minutes that IP gets 429 even with the correct password, until the window passes. Restarting the server clears the in-memory counters.
- `npm test` now requires `TEST_DATABASE_URL` in `.env` (added for you) and an existing test DB (`npm run test:db:setup`).
- Test count increased because new tests run against an isolated DB.

**Verified by**
- `npm test`: 62/62 pass (44 earlier + 18 new), repeated several times and on a freshly dropped session schema 6 times in a row.
- Mutation checks, each seen to FAIL a test and then restored: dummy hash removed; login limiter counting successes; `frame-ancestors` weakened; disabled-client check removed; cleanup grace period removed; hash-parameter bounds removed; all limiters disabled. (My first attempt at the limiter mutation silently did not apply and falsely "passed"; I redid it and confirmed the failure.)
- Real server on the dev DB: correct headers, both login buttons, no deprecation warnings, session table in `sessions` serving requests.
- Dev DB row counts unchanged by test runs; test DB left clean.

**Not done / known gaps (carried forward)**
- Rate-limit counters are in memory: with several server instances use a shared store (Redis/Postgres).
- No CORS: browser-based (SPA) client apps cannot call `/oauth/token` or `/api/*` directly yet; planned with Phase 6.
- Client secrets still use scrypt with Node defaults (they are 256-bit random values, so cracking is infeasible; the cost matters only for CPU load on `/oauth/token`).
- Registration still reveals whether an email exists (409), unavoidable without email verification.
- No email verification / password reset yet (Phase 8); no unlink of providers.
- Access tokens already issued are not revoked when their refresh token is revoked (they expire within 1 hour).
- Not yet tested in a real production environment (HTTPS, proxy, `secure` cookies).

## 2026-12-15 — Phase 4: GitHub login  (Phase 4)
**Files added:** `src/providers/github.js`, `src/providers/common.js`, `tests/github.login.test.js`
**Files modified:** `src/providers/google.js` (shared pieces moved out), `src/providers/index.js` (registers GitHub when configured), `src/routes/social.routes.js` (import path), `tests/google.login.test.js` (now independent of `.env`), `.env.example`, `OAUTH_VISUAL_GUIDE.md`, `LEARNING.md`, `PLAN.md` status
**New endpoints:** `GET /auth/github`, `GET /auth/github/callback` (same `?link=1` link mode). The login and account pages show GitHub buttons automatically once credentials are set; no other route or page changed.
**What & why:**
- GitHub is plain OAuth 2.0 (no id_token): after the code exchange we call `GET /user` and `GET /user/emails` with the access token. Identity key is the numeric `id`; email is taken only from an entry that is `primary` AND `verified` (the public profile email is ignored). With no such email, sign-in is refused (link mode still works).
- State and PKCE (S256) are used as for Google; there is no nonce (nothing to bind it to). GitHub's HTTP-200 error responses are treated as failures, and its error text is never shown to users. The GitHub access token is discarded after reading the profile.
- Refactor: `ProviderError` and `generateSocialSecrets` moved to `providers/common.js`. Linking rules (`identity.service.js`) are unchanged and shared, so a person who has both providers resolves to one user when emails are verified and equal.
- Test hygiene: the Google test file now switches GitHub off explicitly (it asserted `/auth/github` is 404, which would have failed once your GitHub credentials are saved).
**Status of your credentials:** at the time of this change `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` were **not present in `.env` on disk** (only the GOOGLE_* keys and PUBLIC_BASE_URL). If you pasted them, save the file (Cmd+S) and restart the server. Until both are set, GitHub is simply disabled (no button, `/auth/github` is 404).
**Verified by:**
- `npm test`: 44/44 pass (31 earlier + 13 new), also when run with dummy `GITHUB_*` variables set. New tests use a fake GitHub (token endpoint, `/user`, `/user/emails`) and cover: authorization URL (scopes, PKCE, no nonce); new user from the primary verified email while ignoring the public-profile and secondary emails; PKCE verifier and Bearer/User-Agent headers; identity by numeric id surviving a rename and email change; no verified email; HTTP-200 error body; API failures; forged state; unverified-local-email takeover refusal; Google user + GitHub login collapsing into one user with two identities; link mode (verifying the email only when addresses match); buttons.
- Mutation checks: dropping the `verified` filter failed 1 test; keying on the username instead of the id failed 2; removing the `tokens.error` check failed none (the next check on `access_token` already rejects error bodies, so that line is redundant defence).
- No test records left in the database. The 2 `ExternalIdentity` rows present are your own real Google links.
**Live test (2026-12-15, by the owner):** in link mode from `/auth/account`, GitHub linked to the existing account whose email differs from the GitHub primary email; the page then listed both `google (...)` and `github (...)` under linked sign-in methods. Direct "Continue with GitHub" sign-in after signing out, and the "GitHub email equals a verified account email" auto-link path, were not reported live (both are covered by automated tests).
**Known gaps:** no unlink; rate limiting and other hardening are Phase 5.

## 2026-12-15 — GitHub setup guide  (Phase 4 prerequisite, documentation)
**Files added:** `docs/GITHUB_SETUP.md`. **Modified:** `CHANGELOG.md` (live-test result on the Phase 3 entry). No source, schema or config changed.
**What & why:** step-by-step instructions for registering a GitHub OAuth App (callback `http://localhost:3000/auth/github/callback`) and adding `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` to `.env`, plus a Google-vs-GitHub comparison of what Phase 4 must handle (no id_token, API calls for profile and emails, numeric id as identity key, only primary+verified email trusted). Phase 4 is blocked on you completing this.
**Verified by:** documentation only; GitHub's UI labels were written from memory and may differ slightly.

## 2026-12-15 — Phase 3: Google login  (Phase 3)
**Files added:** `src/providers/google.js`, `src/providers/index.js`, `src/services/identity.service.js`, `src/routes/social.routes.js`, `tests/google.login.test.js`
**Files modified:** `src/config/env.js` (PUBLIC_BASE_URL, GOOGLE_*/GITHUB_* credentials), `src/app.js` (mounts social routes), `src/routes/auth.routes.js` (Google button on login page, new `GET /auth/account` page, password-login success message now links to it), `.env.example`, `docs/GOOGLE_SETUP.md`, `package.json` / `package-lock.json` (+ `jose`), `OAUTH_VISUAL_GUIDE.md`, `LEARNING.md`, `PLAN.md` status
**Config (your `.env`):** I renamed the keys `Client_ID` -> `GOOGLE_CLIENT_ID` and `Client_secret` -> `GOOGLE_CLIENT_SECRET` and added `PUBLIC_BASE_URL=http://localhost:3000`. Values were not changed or printed. (The file is git-ignored.)
**New endpoints:**
- `GET /auth/google` starts login (`?link=1` = link Google to the logged-in user).
- `GET /auth/google/callback` finishes it.
- `GET /auth/account` shows the signed-in user, linked providers, link buttons, sign-out.
**What & why:**
- Google OIDC login: we send state + nonce + PKCE (S256), exchange the code server-side, and verify the `id_token` with `jose` (signature via Google JWKS, issuer, audience = our client id, expiry, nonce). Only `sub`, verified email, name and picture are used. Google's tokens are discarded, not stored.
- `state`, `nonce` and verifier live in the server session, are single-use and expire after 10 minutes; state is compared in constant time.
- Account linking (`identity.service.js`): known identity -> sign in; verified local email -> auto-link; UNVERIFIED local email -> refused with instructions (prevents pre-registration takeover); unknown -> create user (no password, `emailVerified = true`). Link mode (logged-in user) links safely and promotes the user's email to verified when Google confirms the same address. A Google account already linked to another user cannot be re-linked. A unique-constraint race is retried once.
- After success the session id is regenerated (session-fixation protection) and any pending `/oauth/authorize` request is preserved, so the user continues to `/oauth/consent`.
- Providers are enabled only when both credentials are set (`providers/index.js`); setting only one is a startup error. With none set, no button or route exists.
- Failures show a generic escaped error page; provider error bodies are logged server-side only, never shown.
**Impact on existing users:** both existing password accounts have `emailVerified = false`, so "Continue with Google" with the same email is **refused**, by design. To connect Google to your existing account: sign in with your password, open `/auth/account`, click "Link Google".
**Verified by:**
- `npm test`: 31/31 pass (15 earlier + 16 new). The new tests use a fake Google that signs real id_tokens with a throwaway RSA key and cover new user, repeat login, PKCE verifier/challenge, verified/unverified/unverified-provider email cases, link mode, already-linked account, forged state, user cancelling, forged tokens (wrong nonce / audience / issuer / expired / wrong signing key), Google refusing the code, and preservation of a pending `/oauth/authorize`.
- Mutation checks: removing the nonce check, the unverified-email rule, or the state check each made exactly one test fail; all restored.
- Booted the real server: login page shows the button; `/auth/google` redirects to `accounts.google.com` with your real client id, redirect URI `http://localhost:3000/auth/google/callback`, state, nonce, S256 challenge, scope `openid email profile`.
- No test records left in the database.
**Live test (2026-12-15, by the owner):** signed in with a password, used "Link Google" on `/auth/account`; the page then showed the account email as verified and `google (<gmail>)` under linked sign-in methods. Direct "Continue with Google" sign-in after signing out was not reported yet.
**Known gaps:** no way to unlink a provider yet; no email verification for password signups; rate limiting still missing (Phase 5).

## 2026-12-15 — Google setup guide  (Phase 3 prerequisite, documentation)
**Files added:** `docs/GOOGLE_SETUP.md`. No source, schema or config changed. `.env` was not touched.
**What & why:** step-by-step instructions for creating the Google OAuth client (project, consent screen, Web client with redirect URI `http://localhost:3000/auth/google/callback`, test users) and for adding `PUBLIC_BASE_URL`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` to `.env`. Phase 3 is blocked on you completing this; it cannot be done from code.
**Verified by:** documentation only; not run. Google's console labels change often, so the guide names the concepts as well as the menus.

## 2026-12-15 — Phase 2: database schema for social login  (Phase 2)
**Files added:** `prisma/migrations/20261215090500_add_social_login_schema/migration.sql`, `tests/schema.test.js`
**Files modified:** `prisma/schema.prisma`, `src/services/password.service.js`, `src/services/clientAuth.service.js`, `src/routes/authorization.routes.js`, `OAUTH_VISUAL_GUIDE.md` (ER diagram, Phase 2 diagrams), `LEARNING.md`, `PLAN.md` status
**Database changes (applied to the dev DB `oauth_server`):**
- `User`: `passwordHash` now nullable; added `name`, `avatarUrl`, `emailVerified` (default false).
- New table `ExternalIdentity` (`provider`, `providerUserId`, `email`, `emailVerified`, `createdAt`, `lastLoginAt`), unique on `(provider, providerUserId)`, FK to `User` with cascade delete.
- `OAuthClient`: added `isFirstParty` (default false), `allowedProviders` (default empty), `logoUrl`, `homepageUrl`, `disabledAt`.
- All changes are additive except the nullable `passwordHash`. Existing rows are unaffected: your 2 users keep their passwords and have `emailVerified = false`.
**Code changes forced by the schema:**
- `verifyPassword` returns false for a null/non-string hash (it would have thrown a 500 for a social-only user).
- `disabledAt` is enforced: `authenticateClient` (token/revoke) treats a disabled client as `invalid_client`, and `/authorize`, `GET /consent`, `POST /consent` reject it.
- **Not enforced yet (stored only):** `isFirstParty` (consent skipping), `allowedProviders`, `logoUrl`, `homepageUrl`. They are for Phases 3/6.
- Gap: access tokens already issued to a client stay valid after it is disabled (up to 1 hour); `requireAccessToken` does not check `disabledAt`. Noted for Phase 5.
**How the migration was applied (important):** `prisma migrate dev` detected "drift" because the `session` table (created by `connect-pg-simple`, not Prisma) is not in the schema, and asked to reset the whole database. I did NOT reset. I took a backup (`/private/tmp/claude-501/s/808341083478/scratchpad/oauth_backup_before_phase2.sql`, scratchpad, may be cleared on reboot), generated the SQL with `prisma migrate diff`, removed its `DROP TABLE "session"` line, and applied it with `prisma migrate deploy`. Consequence: **future `migrate dev` runs will keep reporting this drift**; use the same diff + `migrate deploy` approach, or move sessions into the Prisma schema / a separate schema (candidate task for Phase 5).
**Verified by:** `prisma validate`; `migrate status` reports up to date; table structure checked with psql; `session` table still present with its rows; `npm test` 15/15 pass (11 earlier + 4 new: defaults, social-only user cannot password-login, ExternalIdentity uniqueness and cascade, disabled client rejected). No test records left in the DB.

## 2026-12-15 — Added visual guide  (documentation)
**Files added:** `OAUTH_VISUAL_GUIDE.md`. **Modified:** `LEARNING.md` and `PLAN.md` (links/convention only). No source code changed.
**What & why:** you asked for an .md that explains the OAuth changes with diagrams. It contains Mermaid diagrams for: the big picture, the authorization-code + PKCE sequence, attack-to-defense map, token endpoint before/after (Phase 1), refresh rotation and replay detection (sequence + state machine), revocation before/after, the data model (ER), Phase 0 and Phase 1 change diagrams, code organisation, and the planned Google/GitHub login flow and account-linking decision tree. **Convention from now on:** every phase updates this file (new "what changed" diagram + any flow that changed) in addition to this changelog.
**Verified by:** diagrams were written against the current code (token.routes, revocation.routes, refreshToken.service, schema). They were **not rendered** in this session, so I could not confirm the Mermaid syntax displays correctly; if one fails to render, tell me which and I'll fix it.

## 2026-12-14 — Phase 1: fix core OAuth flow + tests  (Phase 1)
**Files added:** `src/utils/pkce.js`, `src/services/clientAuth.service.js`, `tests/pkce.test.js`, `tests/oauth.flow.test.js`
**Files modified:** `src/routes/token.routes.js` (rewritten), `src/routes/revocation.routes.js` (rewritten), `src/routes/authorization.routes.js`, `src/services/oauthClient.service.js`, `package.json` (`test` script, devDependency `supertest`), `package-lock.json`, `LEARNING.md`, `PLAN.md` status
**What & why:**
- **B1 fixed:** `/oauth/token` now authenticates the client, then dispatches on `grant_type` (`authorization_code` or `refresh_token`). Previously every request had to look like an authorization-code request, so refresh could never run.
- **B2 fixed:** `offline_access` added to the server's allowed scopes. `/authorize` rejects it with `invalid_scope` for clients lacking the `refresh_token` grant.
- **B3 fixed:** client registration accepts `refresh_token` as a grant type, and requires `authorization_code` alongside it.
- **B4 fixed:** removed the dead `verifyPkce(..., "placeholder")` block. PKCE logic moved to `utils/pkce.js` with a timing-safe comparison.
- **B5 fixed:** revoking a refresh token revokes its whole family (same client only).
- Refresh tokens are issued only when the code's scopes include `offline_access` AND the client has the `refresh_token` grant. The refresh branch now returns `Cache-Control: no-store`, and unexpected errors surface as 500 rather than being reported as `invalid_grant`.
- Token and revoke endpoints share `authenticateClient` (replaces two near-identical copies).
- **Behaviour changes to be aware of:** (1) a client without `authorization_code` in `grantTypes` now gets `unauthorized_client` before code validation; (2) existing clients registered earlier only have `authorization_code`, so they cannot use refresh tokens until re-registered (no update API yet; planned in Phase 6).
- Tests: 11 added (`npm test`): PKCE unit tests incl. the RFC 7636 test vector, and an end-to-end flow covering code exchange, single-use code, wrong verifier, `/api/me`, refresh rotation, replay detection killing the family, revocation (access, and refresh family), grant/scope restrictions, bad client credentials, PKCE and exact redirect-URI enforcement.
**Verified by:** `npm test` passes 11/11 against the local Postgres. Tests create random-named records and delete them afterwards (confirmed zero leftovers). Mutation check: breaking PKCE comparison made 2 tests fail; breaking family revocation on replay made the flow test fail; both restored. Note the tests use the dev database from `.env`; a separate test database is a Phase 5 task.
**Known leftovers:** `npm audit` reports 10 advisories (8 in production dependencies, e.g. `body-parser` via Express, `cross-spawn` (critical, Windows-only), `fast-uri`; details not yet reviewed). `npm audit fix` was NOT run because it may bump major versions; scheduled for Phase 5 (hardening). Access tokens are not linked to the refresh token that produced them, so revoking a refresh token does not revoke already-issued access tokens (they expire in at most 1 hour); linking them is a candidate for Phase 5/6.

## 2026-12-14 — Phase 0: hygiene and cleanup  (Phase 0)
**Files added:** `.gitignore` (was empty), `.env.example` (was empty), `LEARNING.md`, `src/config/env.js`, `src/middleware/errorHandler.js`, `src/utils/crypto.js`, `src/utils/html.js`, `src/utils/basicAuth.js`
**Files modified:** `src/app.js` (was empty; now builds the Express app), `src/server.js` (now only listens), `src/routes/token.routes.js`, `src/routes/revocation.routes.js`, `src/routes/authorization.routes.js`, `src/routes/auth.routes.js`, `src/middleware/requireAccessToken.js`, `src/services/refreshToken.service.js`, `utilitys.md` (secrets replaced by placeholders), `PLAN.md` status
**Other:** ran `git init` (no commit made).
**What & why:**
- S1/S3/S4: `.gitignore` now covers `.env`, `node_modules`, and `utilitys.md`; `.env.example` documents all variables; repo initialised.
- S2: removed the real client secret, auth code and verifier from `utilitys.md`. **Action for you:** that client (`Trading Application`) and its secret were exposed in a file, so treat them as compromised and re-register the client when convenient. This is dev data only.
- Env validation at boot (`env.js`): requires `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_API_KEY`; secrets must be at least 32 chars.
- B7: removed the duplicate unlimited `express.json()`; body limit of 10kb now applies.
- B8: added a global 404 handler and error handler (JSON, no stack leaks).
- B9: one shared `sha256Hex`, `escapeHtml`, `parseBasicAuthorization` replace 3-4 copies each. Side effect: the revocation route now also handles malformed Basic headers safely (it previously could throw).
- B10: login-page message is now HTML-escaped.
- `app.js` / `server.js` split so the app can be tested without a port.
**Not changed (deliberately, later phases):** B1-B5 (refresh grant, `offline_access`, dead PKCE block) are Phase 1. `session.js` and `prisma.js` still read `process.env` directly.
**Verified by:** `node --check` on all source files; booted the server against the local database: `GET /health` returns 200, unknown route returns JSON 404, malformed JSON and a bad token request return `invalid_request`, `/auth/login` returns 200; startup with a too-short `SESSION_SECRET` is rejected. Full OAuth flow was not re-run end to end (no tests exist yet; Phase 1 adds them).

## 2026-12-14 — Project review and plan created  (Phase: planning)
**Files:** added `PLAN.md`, added `CHANGELOG.md`. No source code, schema, or config changed.
**What & why:**
- Reviewed the full codebase and `Progress_OAuth.md`. Existing work is a complete-in-principle OAuth 2.0 authorization server (auth code + PKCE, consent, refresh rotation, revocation, bearer middleware).
- Documented what is built, what is missing (Google/GitHub login, OIDC, introspection, client management, hardening, tests), and 10 bugs / 10 hygiene issues found (notably: refresh-token grant is unreachable, `offline_access` can't be requested, `.gitignore` is empty while `.env` exists).
- Defined target architecture (central IdP with Google/GitHub as upstream providers), schema changes, file layout, phased roadmap, and open questions.
**Verified by:** read-only review; the code was not run.
