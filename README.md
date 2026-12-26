# OAuth 2.0 / OpenID Connect server

One central login service for all your projects. Users sign in with **Google**, **GitHub** or email + password; each project ("client") registers once and uses the standard OAuth 2.0 + OIDC flow. Projects never see passwords or Google/GitHub credentials.

```
 Project A ─┐                               ┌─► Google (OIDC)
 Project B ─┼─►  THIS SERVER  ──────────────┤
 Project C ─┘   (issues id_tokens,          └─► GitHub (OAuth2)
                 access + refresh tokens)
```

**Supported:** Authorization Code + PKCE (S256), refresh-token rotation with replay detection, revocation (RFC 7009), introspection (RFC 7662), OIDC (id_token, discovery, JWKS, userinfo), per-client settings (first-party, allowed login methods, branding), client management API, rate limiting, security headers, email verification, password reset, unlinking providers, two-step verification (TOTP + recovery codes).

## Quick start (local)

Requires Node 24 and PostgreSQL.

```bash
npm install
cp .env.example .env            # then fill it in (see comments inside)
npx prisma migrate deploy       # create the tables
npm run dev                     # http://localhost:3000
```

Check it works: `curl localhost:3000/.well-known/openid-configuration`

### Or with Docker

```bash
cp .env.example .env            # fill in SESSION_SECRET, ADMIN_API_KEY, POSTGRES_PASSWORD
docker compose up --build       # server + Postgres, migrations applied automatically
```

## Register your first project

```bash
curl -X POST http://localhost:3000/api/oauth/clients \
  -H "x-admin-api-key: $ADMIN_API_KEY" -H "Content-Type: application/json" \
  -d '{"name":"My App","redirectUris":["http://localhost:4000/callback"],
       "grantTypes":["authorization_code","refresh_token"],
       "scopes":["openid","profile","email","offline_access"]}'
```

The response contains `clientId` and a `clientSecret` that is shown **once**. Then follow [docs/USING_THIS_FROM_OTHER_PROJECTS.md](docs/USING_THIS_FROM_OTHER_PROJECTS.md); a working sample is in [examples/client-app](examples/client-app).

## Documentation

| File | For |
|---|---|
| [docs/USING_THIS_FROM_OTHER_PROJECTS.md](docs/USING_THIS_FROM_OTHER_PROJECTS.md) | Plugging a project in; production checklist |
| [docs/AGENT_INSTRUCTIONS.md](docs/AGENT_INSTRUCTIONS.md) | Instructions for a coding agent that adds login to another project |
| [docs/GOOGLE_SETUP.md](docs/GOOGLE_SETUP.md), [docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md) | Creating the Google / GitHub credentials |
| [LEARNING.md](LEARNING.md), [OAUTH_VISUAL_GUIDE.md](OAUTH_VISUAL_GUIDE.md) | Learning OAuth: glossary, diagrams |
| [PLAN.md](PLAN.md), [CHANGELOG.md](CHANGELOG.md) | Plan and history of every change |

## Configuration

All settings are environment variables; `.env.example` documents each one. Required: `DATABASE_URL`, `SESSION_SECRET`, `ADMIN_API_KEY`. Email (verification / reset links) uses Gmail SMTP: set `EMAIL_USER` and `EMAIL_PASS` (a Google App Password); without them, emails are printed to the console in development. Production also needs `MFA_ENCRYPTION_KEY` (`openssl rand -hex 32`, never change it), `NODE_ENV=production`, `PUBLIC_BASE_URL` (https), `OIDC_SIGNING_KEY` (`npm run keys:generate`) and `TRUST_PROXY` if behind a proxy.

## Tests

```bash
npm run test:db:setup   # once: creates the separate test database
npm test
```

Tests use their own database (`TEST_DATABASE_URL`) and never touch your dev data.

## Security notes

Never commit `.env` or `.keys/`. Client secrets and tokens are stored hashed. Rate limits are in memory, so run a single instance (or add a shared store) before scaling out.
