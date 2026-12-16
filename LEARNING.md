# Learning OAuth — as we build

A running guide. For diagrams of every flow and change, see [OAUTH_VISUAL_GUIDE.md](OAUTH_VISUAL_GUIDE.md). Each phase adds a section here that explains the concepts behind the code we just wrote. Code comments marked `LEARN:` point at the same ideas.

---

## 0. Start here: the idea in plain English, then every word defined

### The hotel analogy (keep this in mind for everything below)

Imagine a hotel with a restaurant, a gym and a spa. Each of them wants to let in only hotel guests, but none of them wants to check passports itself.

- The **front desk** checks your passport once, then hands you a **key card**.
- The key card opens only the doors you agreed to (restaurant yes, spa no).
- The restaurant never sees your passport. It only sees that the card works.
- The card expires, and the front desk can cancel it at any time.

| Hotel | This project |
|---|---|
| You, the guest | the **user** |
| Front desk | **this server** (the "authorization server") |
| Restaurant, gym, spa | your **other projects** ("client apps") |
| Your passport | the user's **password**, or their **Google / GitHub** account |
| Key card | the **access token** |
| "Which doors it opens" | the **scopes** |
| A country that issued your passport | **Google / GitHub** (they vouch for who you are) |

So "using this project from another project" means: **your project is the restaurant. It sends guests to our front desk and accepts our key cards.** See [docs/USING_THIS_FROM_OTHER_PROJECTS.md](docs/USING_THIS_FROM_OTHER_PROJECTS.md) for the step-by-step version.

### Glossary

Each entry says what the word means, then "Here:" where it lives in this project.

#### The cast

- **User** (the standard calls them *resource owner*): the real person. Here: a row in the `User` table.
- **Client app**: a program that wants to act on the user's behalf, such as one of your other projects. Not "client" in the sense of a browser. Here: a row in `OAuthClient`.
- **Authorization server**: the program that checks who the user is, asks "do you allow this app?", and hands out tokens. Here: **this whole repo**.
- **Identity provider (IdP)**: a service whose job is to prove who someone is. Google and GitHub are identity providers for us. We are one for your other projects.
- **Resource server**: a program holding data that only accepts requests carrying a valid token. Here: `/api/me`.

#### The keys

- **Access token**: a long random string meaning "the bearer of this string may do X". Anyone holding it can use it, like cash, so it is short-lived (1 hour). Here: stored only as a hash in `AccessToken`.
- **Refresh token**: a longer-lived string that can only be used to get a *new* access token, so users aren't asked to log in every hour. Here: 30 days, replaced on every use (*rotation*).
- **Authorization code**: a one-time ticket sent through the user's browser after they approve. The client app swaps it for tokens behind the scenes. Valid for 5 minutes, usable once.
- **Client ID**: the public name of a client app (like a username). Safe to show.
- **Client secret**: the client app's private password. Only the app's *server* may know it. Never put it in browser code or git.
- **Session**: the server's memory of "this browser is logged in". Here: stored in Postgres, found via a cookie.
- **Cookie**: a small value the browser stores and sends back on every request to the same site. Ours holds only a random session id, never data.
- **Bearer token**: any token you present by just *bearing* it: `Authorization: Bearer <token>`. Access tokens are bearer tokens.
- **ID token** (`id_token`): a signed card that states *who the user is* (name, email). Google gives us one. Our own server does not issue them yet (planned, Phase 6).

#### The settings inside a login request

- **Scope**: a named permission such as `profile` or `email`. The app asks for scopes, the user sees them on the consent screen, and the token carries only what was approved. `offline_access` means "let me keep access later" and yields a refresh token.
- **Redirect URI**: the web address the server sends the user back to after login. Registered in advance and compared **exactly**, so an attacker can't redirect the login result to their own site.
- **Grant type**: the "method" used to obtain a token. We support `authorization_code` (the login flow) and `refresh_token` (getting a new access token).
- **Consent**: the screen asking "Allow *App X* to see your email?".
- **`state`**: a random value the app invents before sending the user away, and checks when they return. If it doesn't match, the response isn't for a login this app started. It blocks *CSRF* (below).
- **`nonce`**: like `state`, but written *into the id_token* so a captured id_token can't be replayed into a different login.
- **PKCE** (said "pixie", short for *Proof Key for Code Exchange*): protection for the authorization code. Before leaving, the app makes a random secret (the **code verifier**) and sends only its fingerprint (the **code challenge** = SHA-256 of the verifier). When swapping the code for tokens, the app shows the verifier and the server re-computes the fingerprint. A thief who stole only the code cannot finish the swap because they never saw the verifier. We **require** PKCE for every client.

#### The standards

- **OAuth 2.0**: the standard for letting an app act for a user *without ever getting their password*. Think "valet key": it lets the valet park the car, but it doesn't say who you are.
- **OpenID Connect (OIDC)**: OAuth plus an official way to learn **who the user is**: the valet key plus a name badge. Google supports it; GitHub does not.
- **RFC**: the numbered documents that define these standards (e.g. RFC 6749 is OAuth 2.0, RFC 7636 is PKCE).

#### Cryptography basics

- **Hash**: a one-way fingerprint of some data. You can compute it from the data, but you can't get the data back. We store only hashes of tokens and passwords, so a stolen database doesn't hand out working credentials.
- **SHA-256**: a fast hash. Used for tokens, which are long random strings, so guessing is hopeless anyway.
- **Salt**: random bytes mixed into a password before hashing, so two users with the same password get different hashes.
- **scrypt**: a deliberately *slow, memory-hungry* hash for passwords, so an attacker with a stolen database can only try a few guesses per second.
- **Signature**: proof that data was produced by the holder of a private key and not altered. Anyone with the matching public key can check it.
- **JWT** (*JSON Web Token*, said "jot"): a compact signed message, three base64 parts joined by dots. Google's id_token is a JWT.
- **JWKS**: a web page listing a service's *public* keys, so anyone can check its signatures. Google publishes one; we check id_tokens against it.
- **base64url**: a way to write bytes using only URL-safe letters and digits. Our tokens look like `kJ3x…` because of it.

#### Attacks the code defends against

- **CSRF** (*Cross-Site Request Forgery*): a malicious site makes your browser send a request you didn't intend, using your existing login. Defence: `state`, CSRF tokens in forms, `SameSite` cookies.
- **XSS** (*Cross-Site Scripting*): an attacker gets their JavaScript to run on *our* page, where it could steal anything. Defence: escape all text put into HTML, plus CSP.
- **Clickjacking**: a malicious page loads ours invisibly in a frame so you "click Approve" without knowing. Defence: `frame-ancestors 'none'`.
- **Session fixation**: an attacker plants a known session id in your browser before login, then uses it after. Defence: issue a *new* session id on login.
- **Replay attack**: re-sending a captured valid message. Defence: single-use codes, `nonce`, refresh-token rotation.
- **Brute force / credential stuffing**: trying many passwords, or passwords leaked elsewhere. Defence: rate limiting, slow hashing.
- **Timing attack**: measuring how long a response takes to learn a secret fact (e.g. "this email has an account"). Defence: do the same work either way.
- **Account takeover via email linking**: an attacker registers *your* email on our site first, so when you later log in with Google the accounts merge and they keep access. Defence: only auto-link when our copy of the email is verified.
- **Open redirect**: a site that can be tricked into sending users to any address. Defence: exact-match redirect URIs.

#### Web plumbing

- **CORS**: browser rule that blocks a web page from calling a *different* website's API unless that site opts in. Not built yet; matters for browser-only (SPA) client apps.
- **CSP** (*Content-Security-Policy*): a header telling the browser what scripts, frames and forms a page may use.
- **HSTS**: header saying "only ever use HTTPS for this site".
- **Rate limiting**: capping requests per caller per time window.
- **Reverse proxy**: a server in front of ours (nginx, a cloud load balancer) that forwards requests. Changes what IP address we see.
- **Migration**: a versioned script that changes the database structure, so every copy of the database evolves the same way. Here: `prisma/migrations`.
- **ORM** (*Object-Relational Mapper*): a library that lets code talk to the database without hand-written SQL. Here: Prisma.

---

## 1. The Authorization Code flow with PKCE (what we already have)

```
Client app            Browser/User             Our server
   | 1. make verifier + challenge=SHA256(verifier)
   |---- redirect -------> GET /oauth/authorize?client_id&redirect_uri&scope&state&code_challenge
   |                         | 2. login (password now; Google/GitHub later)
   |                         | 3. consent screen: Approve / Deny
   |<--- redirect to redirect_uri?code=...&state=... ------|
   | 4. POST /oauth/token  code + code_verifier (+ client secret)
   |<--- access_token (+ refresh_token) --------------------|
   | 5. GET /api/me  Authorization: Bearer <access_token>
```

Why each piece exists:

- **Code instead of a token in the redirect:** the redirect travels through the browser (history, logs, referrers). The short-lived, single-use *code* is useless without step 4, which happens server-to-server.
- **`state`:** the client invents a random value and checks it comes back unchanged. This stops CSRF, i.e. an attacker making your browser finish *their* login.
- **PKCE (`code_challenge` / `code_verifier`):** if an attacker steals the code, they still can't redeem it because only the real client knows the verifier whose SHA-256 was sent in step 1. We require it for *every* client.
- **Exact redirect-URI matching:** if prefixes or wildcards were allowed, an attacker could redirect the code to their own page.
- **Client secret:** only for *confidential* clients (servers). Browser/mobile apps are *public* and rely on PKCE alone.

## 2. Phase 0 — what we did and why it matters

| Change | Lesson |
|---|---|
| `.gitignore` for `.env` | Secrets in git history are effectively permanent — even if deleted later, they live in old commits. Ignore *before* the first commit. |
| `.env.example` | Documents required configuration without exposing values. |
| Scrubbed `utilitys.md` | Notes files tend to collect real tokens. A bearer token is a password. |
| `config/env.js` (fail-fast) | Crash at boot with a clear message rather than misbehave later. Minimum 32 chars for secrets. |
| `app.js` / `server.js` split | An importable `app` is testable without opening a port. |
| `errorHandler.js` | Return OAuth-style JSON errors; log details server-side, never leak internals. |
| `utils/crypto.js`, `html.js`, `basicAuth.js` | One implementation of security-sensitive helpers; a fix in one place fixes all. |
| Escaping the login message | Latent XSS: social login (Phase 3) will put provider-supplied text into this page. |
| Removed 2nd `express.json()` | The second one had no size cap and silently overrode the 10kb limit. |

### Hash types you'll see in this code

| What | How it's stored | Why |
|---|---|---|
| Passwords, client secrets | scrypt + random salt | Humans choose weak passwords, so make each guess slow |
| Access/refresh tokens, auth codes | SHA-256 | 256 random bits can't be guessed; a fast hash is enough |
| PKCE challenge | SHA-256, base64url | Defined by RFC 7636 |

## 3. Phase 1 — refresh tokens, and why they are rotated

**Problem they solve:** access tokens are short-lived (1 hour) so a leaked one is only briefly useful. But making users log in hourly is unusable. A *refresh token* is a long-lived credential that can do exactly one thing: ask the token endpoint for a new access token. It is sent only to the token endpoint, never to APIs, so it is exposed far less often.

**Getting one:** the client requests the `offline_access` scope. The user sees it on the consent screen, and the token response then includes `refresh_token`. We additionally require the client to be registered with the `refresh_token` grant type.

```
POST /oauth/token  grant_type=refresh_token & refresh_token=R1   (+ client auth)
  -> access_token A2, refresh_token R2     R1 is now "used"
```

**Rotation:** every refresh returns a NEW refresh token and kills the old one. Each token belongs to a *family* (all tokens descended from one login).

**Replay detection:** if R1 shows up again after being used, either the legitimate client or a thief is holding a stale copy. We cannot tell which, so we revoke the *entire family*, so R2 dies too. The user simply logs in again; the thief is locked out. The test `full flow` proves this: after replaying R1, the newest token R2 no longer works.

**What we fixed and what it teaches:**

| Fix | Lesson |
|---|---|
| `/token` dispatches on `grant_type` after authenticating the client | One endpoint, several grants, each with its own parameters. Authenticate first, then branch. |
| `offline_access` now allowed at `/authorize` | Scopes must be allowed in *two* places: on the client registration and in the server's list. A mismatch silently disables a feature. |
| Revoking one refresh token revokes the family | "Logout" must kill every token that could continue the session. |
| Only expected OAuth errors become `invalid_grant` | Don't catch-all: a database outage should be a 500, not a misleading "bad token". |
| Shared `authenticateClient` | Token and revoke endpoints must authenticate clients identically. |
| Constant-time PKCE compare | Comparing secrets with `===` can leak information through timing. |

**How to read the tests:** `tests/oauth.flow.test.js` plays both the client app and the user, step by step. It is the best executable description of the protocol. Run with `npm test`.

## 4. Phase 2 — data model for "Sign in with Google / GitHub"

**Key idea: separate "who the person is" from "how they proved it".**

- `User` = the person in *our* system (one row, however they sign in).
- `ExternalIdentity` = one login method attached to that person: "Google account `sub=1087…`" or "GitHub id `4821…`".
- `passwordHash` = just another login method, now optional.

**Why not identify people by email?** Emails change and get recycled (an old employee's address handed to a new hire). Google's `sub` and GitHub's numeric `id` are permanent for the account, so they are the key. The database enforces it: `@@unique([provider, providerUserId])`.

**`emailVerified`:** a provider telling us "this email is verified" is proof the person controls it; a user typing an email into our signup form is not. If we linked accounts on unverified emails, an attacker could register `victim@gmail.com` on our site first, and later "Sign in with Google" as the real victim would merge into the attacker's account. Existing users start as `false` for this reason.

**Client columns:** `disabledAt` (a kill-switch, enforced now), and `isFirstParty`, `allowedProviders`, `logoUrl`, `homepageUrl` (stored now, used in later phases).

**Engineering lesson, migrations and shared databases:** Prisma assumed it owned the whole database, found `session` (created by `connect-pg-simple`), called it "drift" and offered to reset everything. Reading the proposed action before accepting is the habit to build. We took a backup, asked Prisma for the SQL only, removed the `DROP TABLE "session"` line, and applied it with `migrate deploy`.

## 5. Phase 3 — "Sign in with Google" (we become an OAuth *client*)

Until now **we** were the provider and other apps were clients. For Google login the roles flip: Google is the provider and **our server is the client**. It is the same protocol, seen from the other side, and every protection you learned shows up again:

| You learned (we as provider) | Same idea (we as client of Google) |
|---|---|
| `state` returned by the client app | We create `state`, keep it in the session, and compare it on the callback. This stops *login CSRF*: an attacker making your browser finish **their** Google login. |
| PKCE `code_verifier` | We send a `code_challenge` to Google and the verifier at the code exchange. |
| client secret at `/oauth/token` | We send `GOOGLE_CLIENT_SECRET` to Google's token endpoint. It never reaches the browser. |
| exact redirect URI | Google only redirects to the URI we registered in the console. |

**New concept: OpenID Connect and the `id_token`.** Plain OAuth gives you an access token (permission to call an API). It does not say who the user is. OIDC adds the `id_token`, a signed JWT with claims about the user. We trust it only after checking:
1. **Signature** against Google's public keys (JWKS), so nobody can forge one.
2. **`iss`** is Google and **`aud`** is *our* client id, so a token minted for a different app is rejected.
3. **`exp`** has not passed.
4. **`nonce`** equals the random value we sent. A thief who captured an old id_token cannot replay it into a new login.

**`sub`, not email, identifies the person.** Emails can change or be recycled; `sub` is permanent. (See Phase 2.)

**The account-linking problem.** The riskiest line in any social login is "find the local user with this email". `identity.service.js` follows four rules: known identity logs in; a local account with a *verified* matching email is linked; a local account with an *unverified* email is refused (an attacker could have registered it first); otherwise a new account is created. Existing password users link safely **while logged in** via `/auth/account` ("link mode"), because being logged in is the proof of ownership.

**Engineering lessons**
- *Dependency injection for tests:* the provider takes `fetchImpl` and `getKey`, so tests can sign real tokens with a throwaway key and use a fake Google. Security checks (signature, nonce, audience) are exercised for real without calling Google.
- *Generic errors:* provider failures show "could not complete sign-in" and log details server-side only.
- *Mutation testing:* we temporarily removed the nonce check, the unverified-email rule and the state check, and each time exactly one test failed. That is how you know a test guards something.

## 6. Phase 4 — GitHub: OAuth without OpenID Connect

(New words used here are defined in the [glossary](#glossary) above.)

### The core difference, in the hotel analogy

- **Google** hands us **a signed ID card** (the `id_token`). It already says who the person is, and we can check the signature ourselves.
- **GitHub** hands us **only a key card** (an access token). It opens GitHub's API, but says nothing about who holds it. To find out, we must walk to GitHub's front desk with the key card and ask: *"Whose card is this? What is their email?"*

Technically: Google implements **OpenID Connect** (OAuth *plus* identity), GitHub implements only plain **OAuth 2.0**. Plain OAuth was designed for "may this app do things", not "who is this person", and sign-in with GitHub is a slightly improvised use of it.

```
Google:   code ──► Google token endpoint ──► id_token (signed ID card)  ──► check signature ──► who they are
GitHub:   code ──► GitHub token endpoint ──► access_token (key card)
                                             └──► GET api.github.com/user         ──► id, name
                                             └──► GET api.github.com/user/emails  ──► emails + which are verified
```

### What goes wrong if you treat GitHub like Google, and what we do instead

| Problem | Why it matters | What we do |
|---|---|---|
| A GitHub **username** (`login`) can be renamed, and the old name can be claimed by someone else | If we identified people by username, the new owner of "alice" could log in as the old alice | We identify people by GitHub's **numeric `id`**, which never changes |
| The email in `GET /user` is whatever the user chose to show publicly, **unverified** | An attacker could type *your* email as their public email and get merged into your account | We ignore it. We read `GET /user/emails` and only accept an address marked **both `primary` and `verified`** |
| No id_token means **no `nonce`** | Nothing to bind a replay-protection value to | `state` and **PKCE** protect the exchange instead |
| GitHub sometimes answers errors with HTTP **200** and `{"error": ...}` | Checking only the status code would treat a failure as success | We read the response body too |
| Email needs a special permission (**scope**) `user:email` | Without it the emails call fails | We request `read:user user:email` |

### "Trusting" a signature vs trusting a call we made

With Google we trust *a signature* we verified mathematically. With GitHub we trust *the answer we received when we called GitHub ourselves over HTTPS* with a token we had just been given. Both are safe, but GitHub's answer is only as trustworthy as that one response, so the code checks types (`Number.isInteger(user.id)`) and uses no unverified field.

### The good design payoff

Adding GitHub meant **one new file** (`providers/github.js`). Everything after it was unchanged, because every provider returns the same small "profile" (`provider`, `providerUserId`, `email`, `emailVerified`, `name`, `avatarUrl`), and `identity.service.js` only consumes that. A person with both a Google and a GitHub account ends up as **one** `User` with two `ExternalIdentity` rows, as long as the verified emails match (or when they link the second one while logged in).

### Engineering lessons
- Shared code (`ProviderError`, the random-value generator) got a neutral home, `providers/common.js`, instead of living in Google's file.
- A test must not depend on what is in your `.env`. One of ours would have broken the moment GitHub credentials were saved, so it now switches GitHub off explicitly.

## 7. Phase 5 — hardening: assuming someone is attacking you

Phases 1-4 made the system *work*. Phase 5 asks "what if someone is actively attacking it?" Each item answers one concrete attack:

| Attack | Defence added | Idea to remember |
|---|---|---|
| Guess passwords by the thousand | Rate limiting: 10 failed logins / 15 min per IP, 20 / hour per email | Slow the attacker, not the user: only *failed* attempts count. |
| Spread guesses over many IPs | Per-email limiter | Limit by every dimension an attacker can't cheaply change. The trade-off is that anyone can trigger a temporary lockout of someone's email, so that limit is set high. |
| "Which emails have accounts?" by measuring response time | Dummy password hash for unknown users | Make failure paths cost the same as success paths. |
| Stolen database, offline cracking | scrypt at OWASP cost, parameters stored inside each hash, silent upgrade on login | Cost must be raisable later; so store the parameters with the data. |
| Malicious page puts ours in an invisible iframe (clickjacking) | `frame-ancestors 'none'` + `X-Frame-Options: DENY` | The browser enforces it; one header closes a whole attack class. |
| Injected script on our pages | CSP: `script-src 'self'` (our pages have no scripts at all) | Defence in depth: escaping is layer 1, CSP is layer 2. |
| Secrets cached in the browser or a proxy | `Cache-Control: no-store` on `/auth`, `/oauth`, `/api` | Anything containing a code or token must not be cached. |
| Tokens living on after a client is disabled | `requireAccessToken` checks `disabledAt` | A kill-switch must really kill. |
| Tables growing forever | Hourly purge of rows expired for more than a day | Keep recent expired rows for investigations and replay detection. |
| Known-vulnerable dependencies | `npm audit fix`: patched `body-parser` (denial of service) and others | Check dependencies regularly; read what a "fix" changes before using `--force`. |

**Rate limits and proxies.** Behind a reverse proxy every request seems to come from the proxy's IP, so one limit would block *everyone at once*. `TRUST_PROXY=<hops>` tells Express how many proxies to believe when reading `X-Forwarded-For`. It must be an exact number: trusting the header blindly lets any client fake its IP and dodge limits.

**Content-Security-Policy and our own redirects.** Browsers apply `form-action` to the redirect that *follows* a form POST. The consent page POSTs, then redirects to the client app on another origin, so helmet's default `form-action 'self'` would break "Approve". Security settings are not copy-paste: you have to know your own flows.

**Engineering lessons**
- *Race conditions only show up under concurrency.* Parallel test files all created the session table at once and crashed 2 runs in 3. A Postgres *advisory lock* around schema creation fixed it, and the same bug would have hit two servers booting together.
- *Don't share one database between tests and development.* Tests create and delete rows; a bug could have deleted real accounts. Now `tests/setup.js` redirects to a separate database and refuses to run otherwise.
- *Two schemas, two owners.* The session table lives in `sessions`, so Prisma's drift detection no longer wants to reset your database.
- *Mutation testing again:* 7 deliberate breakages (no dummy hash, limiter counting successes, weaker frame-ancestors, no disabled-client check, no purge grace period, no hash-parameter bounds, limiters off) each failed a test. One of my first attempts silently didn't apply and "passed", which is why a mutation must be seen to *fail* before you trust it.
- *Accepted risk, written down:* 5 `npm audit` findings remain, in the Prisma CLI's config loader (`effect`) and `nodemon` (`minimatch`). Both are developer tooling that never sees request data, and npm's "fix" would downgrade Prisma to v6 / nodemon, so they are documented rather than forced.

## 8. Phase 6 — becoming an OpenID Connect provider

**The idea.** OAuth answers "may this app act for the user?". It never promised to say *who the user is*. OpenID Connect (OIDC) adds that: when an app asks for the `openid` scope, the token response also contains an **id_token**, a signed ID card.

**Why a signature.** The id_token is a JWT: `header.payload.signature`. We sign with a **private key** that never leaves the server. Anyone can check the signature with our **public key**, published at `/oauth/jwks` (JWKS = a list of public keys). An app does not need to call us to know the card is real; it also checks:
- `iss` (issuer): we issued it, `aud` (audience): it was issued for THIS app (a card made for app A is useless to app B), `exp`: not expired,
- `nonce`: the random value the app invented for this login came back unchanged, so an old stolen id_token cannot be replayed,
- `at_hash`: the id_token belongs to the access token delivered with it.

**Discovery** (`/.well-known/openid-configuration`) is a "business card" listing our endpoints, so libraries need only the issuer URL.

**Key rotation.** Keys should change sometimes. Each key has a `kid` (id) in the token header; the JWKS can list the new key and old public keys together, so tokens signed before the change still verify until they expire.

**Introspection (RFC 7662)** is the other way to check a token: the app's backend asks us "is this access token still good?". Unlike a signed id_token, an access token here is a random string, so only we know if it was revoked. A client may only ask about its own tokens, so introspection cannot be used to spy on other projects' users.

**CORS.** Browsers block page scripts from calling another origin unless that server opts in with headers. We opt in everything public (keys, discovery) for anyone, but the token endpoints only for origins of registered apps, and never with cookies.

**Per-client settings.** `isFirstParty` apps (yours) skip the consent screen, since asking "Allow your own app?" is noise. `allowedProviders` lets a project say "Google only". Remember: hiding a button is not security, so the server also rejects the other methods.

**Engineering lessons.** (1) Verify tokens the way a client would (through the published JWKS), not by reading server internals. (2) Every security guard got a mutation test: break it on purpose, watch a test fail.

## 9. Phase 8 (in progress): account management

**Unlinking.** Linking proved you own the account (you had to be logged in). Unlinking has the opposite danger: removing your last way in locks you out forever. So the server counts the other ways in (password plus other providers) and refuses at zero. Two browser tabs could click "unlink" at the same moment and each see "one method left", so the check and the delete run in one *serializable transaction*: the database makes them take turns.

**Emailed links (verification and password reset).** An email link is a *bearer secret*: whoever holds it can use it, so we treat it like a password: random (32 bytes), stored only as a hash, short-lived, single use. Four details matter:
- *GET shows, POST acts.* Mail programs and security scanners open links automatically; if opening the link did the action, a scanner would burn or abuse it.
- *Same answer for unknown emails.* Otherwise "forgot password" tells attackers which addresses have accounts.
- *A reset logs everyone out.* If an attacker was already in, changing the password must also kill their sessions and tokens.
- *Rate limits per address.* Otherwise our server is a free tool for flooding somebody's inbox.

**MFA (multi-factor authentication).** Proof comes in kinds: something you *know* (password), *have* (phone), *are* (fingerprint). One kind can be stolen or guessed; two kinds together rarely both are. Our version is **TOTP** (RFC 6238): at setup the server and your phone share a random secret (the QR code). Afterwards both compute `HMAC(secret, current 30-second slot)` and show 6 digits; nothing secret travels at login time.
- *Why encrypt the secret?* It must be read back to compute codes, so it cannot be hashed like a password; AES-GCM encryption means a leaked database alone is not enough.
- *Replay:* a code is valid for about 90 seconds (3 slots), so we remember the last used slot and refuse older or equal ones.
- *Two-stage login:* after the password the session is "half signed in"; only the code makes it a real session. Every sign-in method (password, Google, GitHub) runs through the same function, so none can skip the step.
- *Recovery codes* are the fire escape for a lost phone: single use, stored hashed.
- *Why disabling needs a code:* otherwise anyone who grabbed an open browser could turn the protection off.

## 10. Coming next

Phase 7 (Dockerfile/compose, README) and the optional Phase 8 (password reset, email verification, unlinking providers, MFA, admin UI).

## 11. Useful reading

- RFC 6749 — OAuth 2.0 core · RFC 7636 — PKCE · RFC 7009 — Revocation · RFC 7662 — Introspection
- OpenID Connect Core 1.0 · OAuth 2.0 Security Best Current Practice (RFC 9700)
