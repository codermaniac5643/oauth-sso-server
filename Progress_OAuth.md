# OAuth 2.0 Authorization Server — Project Progress

> **Purpose:** This document tracks the progress of building a custom OAuth 2.0 Authorization Server from scratch using Node.js, Express, Prisma, and PostgreSQL. It is organized phase by phase, each with an explanation and a flow diagram.

---

## Project Overview

The server authenticates users, lets them authorize client applications, issues authorization codes, and exchanges those codes for access tokens.

The project implements the **Authorization Code Grant with PKCE (S256)**.

### Technology Stack

| Technology | Purpose |
|---|---|
| Node.js | JavaScript runtime |
| Express 5 | HTTP server and routing |
| PostgreSQL | Persistent database |
| Prisma 7 | ORM and database schema management |
| `pg` | PostgreSQL driver |
| `@prisma/adapter-pg` | Connects Prisma 7 to PostgreSQL |
| `dotenv` | Loads environment variables |
| `express-session` | Manages user sessions |
| `connect-pg-simple` | Stores sessions in PostgreSQL |
| Node.js `crypto` | Generates random secrets, hashes passwords, creates PKCE values |
| Postman | Tests HTTP endpoints |

### JavaScript Module System

The project uses **ES Modules** (`"type": "module"` in `package.json`).
Use `import` / `export` instead of `require()` / `module.exports`.

---

## Project Structure

```
oauth-project/
├── .env
├── .env.example
├── .gitignore
├── package.json
├── package-lock.json
├── prisma.config.ts
├── prisma/
│   ├── schema.prisma
│   └── migrations/
├── src/
│   ├── server.js
│   ├── config/
│   │   ├── prisma.js
│   │   └── session.js
│   ├── middleware/
│   │   ├── requireAdmin.js
│   │   └── requireAccessToken.js
│   ├── routes/
│   │   ├── auth.routes.js
│   │   ├── authorization.routes.js
│   │   ├── oauthClient.routes.js
│   │   ├── token.routes.js
│   │   └── resource.routes.js
│   ├── services/
│   │   ├── oauthClient.service.js
│   │   └── password.service.js
│   └── utils/
│       └── csrf.js
└── tests/
```

---

## Environment Configuration

```env
PORT=3000
NODE_ENV=development
DATABASE_URL="postgresql://postgres:YOUR_POSTGRES_PASSWORD@localhost:5432/oauth_server"
ADMIN_API_KEY="YOUR_RANDOM_ADMIN_API_KEY"
SESSION_SECRET="YOUR_RANDOM_SESSION_SECRET"
```

Generate strong random secrets:

```bash
openssl rand -hex 32
```

> **Important:** Keep `.env` private. Never commit it to Git or expose secrets to browser code.

### Development Commands

| Command | Purpose |
|---|---|
| `npm run dev` | Start with Nodemon (hot-reload) |
| `npm start` | Start without Nodemon |
| `npx prisma migrate dev --name <name>` | Run a new migration |
| `npx prisma generate` | Regenerate the Prisma client |

---

## All Endpoints

| Method | Endpoint | Purpose | Status |
|---|---|---|---|
| `GET` | `/health` | Health check | Done |
| `POST` | `/api/oauth/clients` | Register OAuth client | Done |
| `GET` | `/auth/register` | Display registration form | Done |
| `POST` | `/auth/register` | Create user account | Done |
| `GET` | `/auth/login` | Display login form | Done |
| `POST` | `/auth/login` | Authenticate user | Done |
| `POST` | `/auth/logout` | Destroy user session | Done |
| `GET` | `/oauth/authorize` | Validate authorization request | Done |
| `GET` | `/oauth/consent` | Display consent form | Done |
| `POST` | `/oauth/consent` | Approve or deny authorization | Done |
| `POST` | `/oauth/token` | Exchange code for tokens | Done |
| `GET` | `/api/resource` | Protected resource example | Done |
| `GET` | `/.well-known/openid-configuration` | OpenID Connect metadata | Not implemented |
| `GET` | `/oauth/jwks` | Publish public signing keys | Not implemented |

> "Done" means the code has been provided. End-to-end verification in the local environment is still required.

---

---

# Phase 1 — Project Foundation

## What Was Done

The base project was initialized and all core dependencies were installed.

- Created the `oauth-project` directory.
- Initialized a Node.js project with `package.json`.
- Installed Express, Prisma, dotenv, Nodemon, and PostgreSQL dependencies.
- Standardized on **Prisma 7**.
- Selected **ES Modules** as the module system (`"type": "module"`).
- Added `dev` and `start` scripts.

## Flow

```mermaid
flowchart TD
    A([Start]) --> B[Create Project Directory]
    B --> C[npm init]
    C --> D["Install Dependencies: Express, Prisma, dotenv, pg, Nodemon"]
    D --> E["Set type=module in package.json"]
    E --> F["Add npm scripts: dev and start"]
    F --> G([Foundation Ready])
```

---

---

# Phase 2 — Database and Prisma Foundation

## What Was Done

The database layer was set up and the initial Prisma schema was defined.

- Selected **PostgreSQL** as the database engine.
- Created the `oauth_server` database locally.
- Configured Prisma 7 with the `@prisma/adapter-pg` driver adapter.
- Defined the initial database models in `prisma/schema.prisma`.
- Ran the first migration to create the tables.

## Database Schema (Entity Relationships)

```mermaid
erDiagram
    USER ||--o{ AUTHORIZATION_CODE : receives
    OAUTH_CLIENT ||--o{ AUTHORIZATION_CODE : issues_for
    USER ||--o{ USER_CONSENT : grants
    OAUTH_CLIENT ||--o{ USER_CONSENT : receives

    USER {
        string id PK
        string email UK
        string passwordHash
        datetime createdAt
        datetime updatedAt
    }

    OAUTH_CLIENT {
        string id PK
        string clientId UK
        string clientSecretHash
        string name
        string[] redirectUris
        string[] grantTypes
        string[] scopes
        boolean isConfidential
    }

    AUTHORIZATION_CODE {
        string id PK
        string codeHash UK
        string oauthClientId FK
        string userId FK
        string redirectUri
        string[] scopes
        string codeChallenge
        string codeChallengeMethod
        datetime expiresAt
        datetime usedAt
    }

    USER_CONSENT {
        string id PK
        string userId FK
        string oauthClientId FK
        string[] scopes
        datetime createdAt
        datetime updatedAt
    }
```

### Model Responsibilities

| Model | Responsibility |
|---|---|
| `User` | Stores registered user identities and hashed passwords. |
| `OAuthClient` | Stores registered OAuth applications and their configuration. |
| `AuthorizationCode` | Stores hashed codes, PKCE data, expiry, and use status. |
| `UserConsent` | Records the scopes a user has approved for a client. |

## Flow

```mermaid
flowchart TD
    A([Start]) --> B[Create oauth_server database in PostgreSQL]
    B --> C[Configure DATABASE_URL in .env]
    C --> D["Define schema.prisma: User, OAuthClient, AuthorizationCode, UserConsent"]
    D --> E[npx prisma migrate dev]
    E --> F[Tables Created in PostgreSQL]
    F --> G[npx prisma generate]
    G --> H([Database Layer Ready])
```

---

---

# Phase 3 — OAuth Client Management

## What Was Done

An admin-protected endpoint was implemented to register OAuth client applications.

- Generates a unique **client ID**.
- Generates a random **client secret** for confidential clients.
- **Hashes** the client secret before storing it (raw secret is never stored).
- Stores client name, redirect URIs, grant types, and scopes.
- Restricts redirect URI protocols (no javascript:, data: URIs).
- Validates permitted grant types and scopes.
- Protects the registration endpoint with an **admin API key**.

### Registration Endpoint

```
POST /api/oauth/clients
```

Required header:

```
x-admin-api-key: YOUR_ADMIN_API_KEY
```

Example request body:

```json
{
  "name": "Demo Web Application",
  "redirectUris": ["http://localhost:3001/callback"],
  "grantTypes": ["authorization_code"],
  "scopes": ["openid", "profile", "email"],
  "isConfidential": true
}
```

> The **raw client secret** is returned only once at registration time. Save it securely.

## Flow

```mermaid
flowchart TD
    A["Admin sends POST /api/oauth/clients"] --> B{x-admin-api-key valid?}
    B -->|No| C[Return 401 Unauthorized]
    B -->|Yes| D["Validate redirectUris, grantTypes, scopes"]
    D --> E{Validation passes?}
    E -->|No| F[Return 400 Bad Request]
    E -->|Yes| G[Generate unique clientId]
    G --> H{isConfidential?}
    H -->|Yes| I["Generate random clientSecret, Hash with SHA-256"]
    H -->|No| J[No secret generated]
    I --> K[Store client in PostgreSQL]
    J --> K
    K --> L[Return clientId + raw clientSecret]
    L --> M([Client Registered])
```

---

---

# Phase 4 — Authorization Request Validation

## What Was Done

The `GET /oauth/authorize` endpoint was implemented to validate incoming authorization requests from client applications.

The route validates all required parameters before proceeding:

| Parameter | Validation |
|---|---|
| `response_type` | Must be `code` |
| `client_id` | Must exist in the database |
| `redirect_uri` | Must exactly match a registered URI for the client |
| `scope` | Must be a subset of the client's registered scopes |
| `state` | Must be present |
| `code_challenge` | Must be present (PKCE required) |
| `code_challenge_method` | Must be `S256` |

If the client or redirect URI is invalid, the server returns an error directly (no redirect). For other errors, it redirects with an error query parameter.

At this stage, the route returned `login_required` because authentication was not yet implemented.

## Flow

```mermaid
flowchart TD
    A["Browser: GET /oauth/authorize"] --> B["Parse: client_id, redirect_uri, response_type, scope, state, code_challenge, method"]
    B --> C{client_id exists?}
    C -->|No| D[Return 400 invalid_client]
    C -->|Yes| E{redirect_uri exactly matches?}
    E -->|No| D
    E -->|Yes| F{response_type = code?}
    F -->|No| G[Redirect: unsupported_response_type]
    F -->|Yes| H{scope allowed?}
    H -->|No| G
    H -->|Yes| I{state present?}
    I -->|No| G
    I -->|Yes| J{"PKCE code_challenge present? method = S256?"}
    J -->|No| G
    J -->|Yes| K{User authenticated?}
    K -->|No| L["Redirect: login_required — go to Phase 5"]
    K -->|Yes| M["Proceed to Consent — go to Phase 6"]
```

---

---

# Phase 5 — User Authentication and Sessions

## What Was Done

A full user authentication system was implemented backed by PostgreSQL sessions.

- **User registration** with email and password.
- Password hashed using Node.js `scrypt` (never stored in plaintext).
- **User login** with credential verification.
- **PostgreSQL-backed sessions** via `express-session` + `connect-pg-simple`.
- **Session regeneration** after login (prevents session fixation).
- **CSRF token** generation and validation on all mutating routes.
- Logout route that destroys the session.

### Routes

```
GET  /auth/register   - Show registration form
POST /auth/register   - Create user account
GET  /auth/login      - Show login form
POST /auth/login      - Authenticate user and start session
POST /auth/logout     - Destroy session
```

## Flow

```mermaid
flowchart TD
    A(["User visits /auth/register or /auth/login"]) --> B{Action}

    B -->|Register| C[Submit email + password]
    C --> D{Email already exists?}
    D -->|Yes| E[Return 409 Conflict]
    D -->|No| F[Hash password with scrypt]
    F --> G[Store User in PostgreSQL]
    G --> H([Registration Complete])

    B -->|Login| I[Submit email + password]
    I --> J[Find user by email]
    J --> K{User found?}
    K -->|No| L[Return 401 Invalid credentials]
    K -->|Yes| M[Verify password with scrypt]
    M --> N{Password matches?}
    N -->|No| L
    N -->|Yes| O["Regenerate Session ID, Store userId in session"]
    O --> P[Set CSRF token]
    P --> Q(["Session Active — User Logged In"])

    Q --> R["POST /auth/logout"]
    R --> S[Destroy session in PostgreSQL]
    S --> T([Logged Out])
```

---

---

# Phase 6 — Consent and Authorization Code Issuance

## What Was Done

The authorization flow was completed by connecting login, consent, and code issuance.

- Stores the pending authorization request in the **session** before redirecting to login.
- Redirects unauthenticated users to the login page, then returns them to the consent flow.
- Displays the **client name and requested scopes** on the consent screen.
- Allows the user to **approve** or **deny** the request.
- Records **consent** in the database (`UserConsent` model).
- Generates a random **authorization code**.
- Stores a **SHA-256 hash** of the code (never the raw code).
- Sets a **5-minute expiry** on the code.
- Redirects to the registered callback with `code` and `state`.

> **The authorization code is not an access token.** The client must exchange it at the token endpoint (Phase 7).

## Full Authorization Flow

```mermaid
flowchart TD
    A[Client Application] --> B[Generate PKCE Verifier]
    B --> C[Calculate S256 Challenge]
    C --> D["Browser: GET /oauth/authorize"]
    D --> E{"Validate Client and Request (Phase 4)"}
    E -->|Invalid| F[Return Error]
    E -->|Valid| G{User Authenticated?}
    G -->|No| H["Store auth request in session, Redirect to /auth/login"]
    H --> I["User logs in (Phase 5)"]
    I --> J["Redirect back to /oauth/authorize"]
    J --> G
    G -->|Yes| K["Show Consent Screen: Client name + requested scopes"]
    K --> L{User Decision}
    L -->|Deny| M["Redirect to callback with error=access_denied + state"]
    L -->|Approve| N[Record consent in UserConsent table]
    N --> O[Generate random Authorization Code]
    O --> P["Store SHA-256 hash of code with 5-min expiry in AuthorizationCode table"]
    P --> Q["Redirect to callback with code and state"]
    Q --> R([Client Receives Authorization Code])
    R --> S["Proceed to Token Endpoint (Phase 7)"]
```

---

---

# Phase 7 — Token Endpoint

## What Was Done

The `POST /oauth/token` endpoint was implemented. It exchanges a valid authorization code for an access token.

This is the final step of the Authorization Code Grant flow. After the user approves access and the client receives an authorization code, the client calls this endpoint to get the actual access token.

### Endpoint

```
POST /oauth/token
Content-Type: application/x-www-form-urlencoded
```

### Why `x-www-form-urlencoded`?

The OAuth 2.0 specification requires the token endpoint to accept form-encoded parameters — not JSON. Postman's **Body → x-www-form-urlencoded** tab encodes these automatically.

### Request Parameters

| Key | Value | Purpose |
|---|---|---|
| `grant_type` | `authorization_code` | Identifies the grant being used |
| `code` | Actual authorization code | Proves prior approval from the authorization server |
| `redirect_uri` | `http://localhost:3001/callback` | Must match the URI used in the authorization request |
| `code_verifier` | Original PKCE verifier | Proves possession of the secret used to generate the challenge |

### Client Authentication (Confidential Clients)

In Postman: **Authorization → Basic Auth**

- **Username:** Client ID
- **Password:** Raw client secret (from registration, not the hash)

> Do **not** use the stored hash as the password. Do **not** send both Basic Auth and body credentials in the same request.

## PKCE — How the Verifier and Challenge Work

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Authorization Server
    participant T as Token Endpoint

    C->>C: Generate random code_verifier (32 bytes)
    C->>C: code_challenge = BASE64URL(SHA256(code_verifier))
    C->>A: GET /oauth/authorize with code_challenge
    A->>A: Validate request, store code_challenge with auth code
    A-->>C: Redirect with authorization_code
    C->>T: POST /oauth/token with code + code_verifier
    T->>T: Recompute BASE64URL(SHA256(code_verifier))
    T->>T: Compare with stored code_challenge
    T-->>C: Return access token if match
```

Generate a valid verifier/challenge pair:

```bash
node --input-type=module -e '
import { randomBytes, createHash } from "node:crypto";
const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
console.log("code_verifier:", verifier);
console.log("code_challenge:", challenge);
'
```

> Save both values. Use `code_challenge` in the browser authorization request. Use `code_verifier` only at the token endpoint.

## Token Endpoint Validation Flow

```mermaid
flowchart TD
    A["Client: POST /oauth/token"] --> B[Parse form-encoded body]
    B --> C{grant_type = authorization_code?}
    C -->|No| D[Return unsupported_grant_type]
    C -->|Yes| E["Authenticate OAuth Client via Basic Auth or body credentials"]
    E --> F{Client credentials valid?}
    F -->|No| G[Return invalid_client]
    F -->|Yes| H["SHA-256 hash the submitted code, Look up in AuthorizationCode table"]
    H --> I{Code exists?}
    I -->|No| J[Return invalid_grant]
    I -->|Yes| K{Code expired or already used?}
    K -->|Yes| J
    K -->|No| L{client_id matches code record?}
    L -->|No| J
    L -->|Yes| M{redirect_uri matches code record?}
    M -->|No| J
    M -->|Yes| N["Recompute BASE64URL SHA256 of code_verifier"]
    N --> O{Matches stored code_challenge?}
    O -->|No| J
    O -->|Yes| P["Mark code as used, Set usedAt timestamp"]
    P --> Q{Code consumed successfully?}
    Q -->|No| J
    Q -->|Yes| R[Generate random opaque access token]
    R --> S[Store SHA-256 hash of token in PostgreSQL]
    S --> T[Return access token response]
```

## Successful Token Response

HTTP `200 OK`:

```json
{
  "access_token": "GENERATED_OPAQUE_TOKEN",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid profile"
}
```

| Field | Meaning |
|---|---|
| `access_token` | Opaque bearer token issued to the client |
| `token_type` | Bearer — possession grants access |
| `expires_in` | Token lifetime in seconds (1 hour) |
| `scope` | Scopes granted during the authorization |

> The server stores only the **SHA-256 hash** of the token in PostgreSQL. The raw token is returned once and never stored.

## Common Token Endpoint Errors

| Error | Meaning | Possible Cause |
|---|---|---|
| `invalid_client` | Client authentication failed | Wrong client ID or secret |
| `invalid_grant` | Authorization grant is invalid | Expired, reused, or mismatched code; wrong verifier; URI mismatch |
| `invalid_request` | Required parameters are missing | Missing `code`, `redirect_uri`, or `code_verifier` |
| `unsupported_grant_type` | Grant type not supported | `grant_type` is not `authorization_code` |
| `unauthorized_client` | Client not permitted for this grant | Client's registered grant types do not include `authorization_code` |

> Authorization codes expire after **5 minutes** and can be used **only once**. If a code has been exchanged, start a new authorization flow.

---

---

# Complete End-to-End OAuth Flow

This sequence diagram shows the entire flow from client to access token across all phases.

```mermaid
sequenceDiagram
    participant U as User Browser
    participant C as Client Application
    participant A as Authorization Server
    participant DB as PostgreSQL

    Note over C: Phase 1-2 Setup complete
    C->>C: Generate PKCE verifier + challenge
    C->>A: GET /oauth/authorize with client_id and code_challenge
    A->>DB: Look up client by client_id
    DB-->>A: Client record

    alt User not authenticated
        A-->>U: Redirect to /auth/login
        U->>A: POST /auth/login with email and password
        A->>DB: Verify user credentials
        DB-->>A: User record
        A->>A: Regenerate session and store userId
        A-->>U: Redirect back to /oauth/authorize
    end

    A-->>U: Show consent screen
    U->>A: POST /oauth/consent with approve
    A->>DB: Record UserConsent
    A->>DB: Store SHA-256 of auth_code with 5-min expiry
    A-->>C: Redirect to callback with code and state

    C->>A: POST /oauth/token with code and code_verifier
    A->>DB: Find code by SHA-256 hash
    A->>A: Validate expiry, client, redirect_uri
    A->>A: Verify PKCE BASE64URL SHA256 of verifier equals stored challenge
    A->>DB: Mark code as used
    A->>DB: Store SHA-256 of access_token
    A-->>C: Return access_token as Bearer
```

---

---

---

# Phase 9 — Token Revocation

## What Was Done

A standards-compliant token revocation endpoint was implemented following **RFC 7009**.

This allows a client to explicitly invalidate an access token it no longer needs — for example, when a user logs out of the client application. After revocation, the token is rejected by all protected resource endpoints.

Key behaviours:

- Accepts the token as a form-encoded `token` parameter.
- **Authenticates the client** before revoking — a client can only revoke tokens it issued.
- Supports **both confidential and public clients** (confidential clients must provide their secret; public clients must not).
- Accepts client credentials via **HTTP Basic Auth** or in the **request body**, but never both at the same time.
- Sets the `revokedAt` timestamp on the `AccessToken` record in PostgreSQL.
- Always returns **HTTP 200** — even if the token is unknown or already revoked. This prevents token probing attacks.
- Sets `Cache-Control: no-store` and `Pragma: no-cache` response headers.

### Revocation Endpoint

```
POST /oauth/revoke
Content-Type: application/x-www-form-urlencoded
```

### Request Parameters

| Key | Value | Purpose |
|---|---|---|
| `token` | The access token string | The token to be revoked |
| `client_id` | Client ID (body method) | Identifies the client (alternative to Basic Auth) |
| `client_secret` | Client secret (body method) | Authenticates a confidential client (alternative to Basic Auth) |

### Client Authentication Options

| Client Type | Method | Notes |
|---|---|---|
| Confidential | HTTP Basic Auth (`Authorization: Basic ...`) | Preferred method |
| Confidential | Body parameters (`client_id` + `client_secret`) | Accepted, but do not mix with Basic Auth |
| Public | `client_id` in body only | No secret required or accepted |

### How the `requireAccessToken` Middleware Enforces Revocation

The `requireAccessToken` middleware (used by all protected routes) checks the `revokedAt` field on every request:

```js
if (!token || token.revokedAt !== null || token.expiresAt <= new Date()) {
    // Reject: token is missing, revoked, or expired
}
```

Once a token is revoked, it is immediately rejected on all protected endpoints — no cache, no grace period.

### Schema — `AccessToken` model

The `revokedAt` field was added to the `AccessToken` Prisma model to track revocation:

```prisma
model AccessToken {
  id            String    @id @default(cuid())
  tokenHash     String    @unique
  userId        String
  oauthClientId String
  scopes        String[]
  expiresAt     DateTime
  revokedAt     DateTime?   // null = active, set = revoked
  createdAt     DateTime  @default(now())

  user   User        @relation(fields: [userId], references: [id], onDelete: Cascade)
  client OAuthClient @relation(fields: [oauthClientId], references: [id], onDelete: Cascade)
}
```

## Revocation Flow

```mermaid
flowchart TD
    A["Client: POST /oauth/revoke"] --> B[Parse form-encoded body]
    B --> C{token parameter present?}
    C -->|No| D[Return 400 invalid_request]
    C -->|Yes| E[Parse client credentials]
    E --> F{Basic Auth AND body credentials both present?}
    F -->|Yes| D
    F -->|No| G{client_id resolved?}
    G -->|No| H[Return 401 invalid_client]
    G -->|Yes| I[Look up client by clientId in PostgreSQL]
    I --> J{Client exists?}
    J -->|No| H
    J -->|Yes| K{isConfidential?}
    K -->|Yes| L{clientSecret provided and valid?}
    L -->|No| M["Return 401 invalid_client + WWW-Authenticate header"]
    L -->|Yes| N["SHA-256 hash the token
Look up AccessToken by tokenHash AND oauthClientId"]
    K -->|No| O{Any secret provided?}
    O -->|Yes| M
    O -->|No| N
    N --> P{"Token found, active, and owned by this client?"}
    P -->|No| Q["Return 200 OK — no-op, token unknown or not owned"]
    P -->|Yes| R[Set revokedAt = now()]
    R --> S["Set Cache-Control: no-store, Pragma: no-cache"]
    S --> T[Return 200 OK]
```

## Revocation and Protected Resource Interaction

```mermaid
sequenceDiagram
    participant C as Client Application
    participant A as Authorization Server
    participant DB as PostgreSQL
    participant R as Protected Resource

    Note over C: Client holds a valid access token
    C->>R: GET /api/me with Bearer token
    R->>DB: Find AccessToken by SHA-256 hash
    DB-->>R: Token record (revokedAt = null)
    R-->>C: 200 OK with user data

    Note over C: User logs out — client revokes token
    C->>A: POST /oauth/revoke with token + client credentials
    A->>A: Authenticate client
    A->>DB: updateMany: set revokedAt = now() where tokenHash matches
    DB-->>A: 1 record updated
    A-->>C: 200 OK

    Note over C: Same token used again after revocation
    C->>R: GET /api/me with same Bearer token
    R->>DB: Find AccessToken by SHA-256 hash
    DB-->>R: Token record (revokedAt = timestamp)
    R-->>C: 401 invalid_token
```

## Common Revocation Errors

| Error | HTTP Status | Meaning | Possible Cause |
|---|---|---|---|
| `invalid_request` | 400 | Required parameter missing or malformed | Missing `token`; both Basic Auth and body credentials provided |
| `invalid_client` | 401 | Client authentication failed | Unknown client ID; wrong secret; public client sent a secret |
| _(no error)_ | 200 | Success (or silent no-op) | Token revoked, already revoked, expired, or not found |

> **RFC 7009 requires HTTP 200 even when the token is unknown.** This prevents an attacker from using the revocation endpoint to check whether a stolen token is still valid.

---

---

# Complete End-to-End OAuth Flow (Including Revocation)

This sequence diagram shows the full lifecycle — from authorization through token use to revocation.

```mermaid
sequenceDiagram
    participant U as User Browser
    participant C as Client Application
    participant A as Authorization Server
    participant DB as PostgreSQL
    participant R as Protected Resource

    Note over C: Phase 1-2 Setup complete
    C->>C: Generate PKCE verifier + challenge
    C->>A: GET /oauth/authorize with client_id and code_challenge
    A->>DB: Look up client by client_id
    DB-->>A: Client record

    alt User not authenticated
        A-->>U: Redirect to /auth/login
        U->>A: POST /auth/login with email and password
        A->>DB: Verify user credentials
        DB-->>A: User record
        A->>A: Regenerate session and store userId
        A-->>U: Redirect back to /oauth/authorize
    end

    A-->>U: Show consent screen
    U->>A: POST /oauth/consent with approve
    A->>DB: Record UserConsent
    A->>DB: Store SHA-256 of auth_code with 5-min expiry
    A-->>C: Redirect to callback with code and state

    C->>A: POST /oauth/token with code and code_verifier
    A->>DB: Find code by SHA-256 hash
    A->>A: Validate expiry, client, redirect_uri
    A->>A: Verify PKCE BASE64URL SHA256 of verifier equals stored challenge
    A->>DB: Mark code as used
    A->>DB: Store SHA-256 of access_token
    A-->>C: Return access_token as Bearer

    C->>R: GET /api/me with Bearer access_token
    R->>DB: Find token by SHA-256 hash, check revokedAt and expiresAt
    DB-->>R: Valid token with scopes
    R-->>C: 200 OK with user data

    Note over C: User logs out
    C->>A: POST /oauth/revoke with token + client credentials
    A->>A: Authenticate client
    A->>DB: Set revokedAt = now() on AccessToken record
    A-->>C: 200 OK

    C->>R: GET /api/me with same Bearer token
    R->>DB: Find token — revokedAt is set
    R-->>C: 401 invalid_token
```

---

---

# Phase 10 — Refresh Tokens and Token Rotation

## What Was Done

Refresh token support was added following the **RFC 6749 §6** token refresh grant and the **token rotation** security model recommended by the OAuth 2.0 Security Best Current Practice.

Refresh tokens allow a client to obtain new access tokens without asking the user to log in again. They are long-lived (30 days) but are rotated on every use — each use produces a **new** refresh token and invalidates the old one.

### Key design decisions

- Refresh tokens are issued **only** when the `offline_access` scope is requested and granted.
- Each refresh token belongs to a **family** identified by `familyId`. All tokens in the same family share a lineage from the original authorization.
- If a **previously used** refresh token is submitted (replay attack), the **entire family** is immediately revoked. This prevents an attacker from silently reusing a stolen token.
- Tokens are stored as **SHA-256 hashes** — the raw token is never persisted.
- The `POST /oauth/token` endpoint now handles two grant types: `authorization_code` and `refresh_token`.
- The `POST /oauth/revoke` endpoint now also revokes any matching refresh token (by the same hash), covering the case where the client submits a refresh token for revocation.

### `offline_access` scope

The `offline_access` scope was added to the list of allowed scopes in `oauthClient.service.js`. A client must register with `offline_access` in its scopes and request it during authorization for a refresh token to be issued.

---

## Schema — `RefreshToken` model

```prisma
model RefreshToken {
  id            String    @id @default(cuid())
  tokenHash     String    @unique
  familyId      String              // Groups a chain of rotated tokens
  userId        String
  oauthClientId String
  scopes        String[]
  expiresAt     DateTime            // 30-day lifetime
  usedAt        DateTime?           // Set when consumed; never null after first use
  revokedAt     DateTime?           // Set on revocation or replay detection
  createdAt     DateTime  @default(now())

  user   User        @relation(fields: [userId], references: [id], onDelete: Cascade)
  client OAuthClient @relation(fields: [oauthClientId], references: [id], onDelete: Cascade)

  @@index([userId])
  @@index([oauthClientId])
  @@index([familyId])
  @@index([expiresAt])
}
```

| Field | Purpose |
|---|---|
| `tokenHash` | SHA-256 of the raw refresh token; used for lookups |
| `familyId` | Shared by all rotated descendants; enables family-wide revocation |
| `usedAt` | Set atomically when the token is consumed; replay detection trigger |
| `revokedAt` | Set by revocation, expiry enforcement, or replay detection |

---

## Files Changed

| File | Change |
|---|---|
| `prisma/schema.prisma` | Added `RefreshToken` model; added `refreshTokens` relation to `User` and `OAuthClient` |
| `src/services/refreshToken.service.js` | New file — `createRefreshToken` and `rotateRefreshToken` functions |
| `src/services/oauthClient.service.js` | Added `offline_access` to the allowed scopes list |
| `src/routes/token.routes.js` | Added `refresh_token` grant handling; issues refresh token alongside access token when `offline_access` scope is granted |
| `src/routes/revocation.routes.js` | Added `refreshToken.updateMany` call so revocation covers refresh tokens too |

---

## Initial Refresh Token Issuance (Authorization Code Exchange)

When a client exchanges an authorization code and the granted scopes include `offline_access`, a refresh token is created inside the same database transaction as the access token.

```mermaid
flowchart TD
    A["POST /oauth/token with grant_type=authorization_code"] --> B[Validate code, client, PKCE]
    B --> C{Scopes include offline_access?}
    C -->|No| D[Issue access token only]
    C -->|Yes| E["createRefreshToken(tx, { userId, oauthClientId, scopes })
    - Generate random 32-byte token
    - SHA-256 hash it
    - Assign new familyId
    - Store in RefreshToken table with 30-day expiry"]
    E --> F[Mark auth code as used]
    F --> G["Issue access token (SHA-256 hash stored)"]
    G --> H["Return: access_token + refresh_token + expires_in + scope"]
    D --> F
```

---

## Refresh Token Rotation Flow

When a client submits a refresh token to get a new access token, the server rotates the token atomically.

```mermaid
flowchart TD
    A["POST /oauth/token with grant_type=refresh_token"] --> B[Authenticate OAuth client]
    B --> C{Client auth valid?}
    C -->|No| D[Return invalid_client]
    C -->|Yes| E[Parse refresh_token from body]
    E --> F{refresh_token present?}
    F -->|No| G[Return invalid_request]
    F -->|Yes| H["SHA-256 hash the token
Look up in RefreshToken table"]
    H --> I{Token found?}
    I -->|No| J[Return invalid_grant]
    I -->|Yes| K{oauthClientId matches authenticated client?}
    K -->|No| J
    K -->|Yes| L{usedAt already set?}
    L -->|Yes| M["REPLAY DETECTED
Revoke entire family: set revokedAt on all family tokens"]
    M --> J
    L -->|No| N{revokedAt set or expired?}
    N -->|Yes| J
    N -->|No| O["Atomic updateMany: set usedAt + revokedAt on old token
count must equal 1"]
    O --> P{count = 1?}
    P -->|No| Q["Race condition detected
Revoke entire family"]
    Q --> J
    P -->|Yes| R["Create new AccessToken (SHA-256 hash, 1-hr expiry)"]
    R --> S["Create new RefreshToken with same familyId (30-day expiry)"]
    S --> T["Return: access_token + refresh_token + expires_in + scope"]
```

---

## Replay Attack Detection (Family Revocation)

If a refresh token that has already been used (`usedAt` is set) is submitted again, it means either:

- The client has a bug and is replaying old tokens, **or**
- An attacker has obtained a previously issued refresh token.

In either case, the server immediately revokes all tokens in the same family — invalidating every descendant token from that original authorization.

```mermaid
sequenceDiagram
    participant Attacker
    participant A as Authorization Server
    participant DB as PostgreSQL

    Note over DB: Token RT-1 (familyId=F) was already used
    Note over DB: RT-2 is the current active token in family F

    Attacker->>A: POST /oauth/token with RT-1 (stolen old token)
    A->>DB: Find RefreshToken by hash
    DB-->>A: RT-1 found (usedAt is set)
    A->>DB: updateMany: set revokedAt on all tokens where familyId = F
    DB-->>A: RT-2 also revoked
    A-->>Attacker: 400 invalid_grant

    Note over Attacker: RT-2 is now dead — attacker gains nothing
```

---

## Updated Token Endpoint — Both Grant Types

```mermaid
flowchart TD
    A["POST /oauth/token"] --> B[Parse form-encoded body]
    B --> C[Authenticate client]
    C --> D{grant_type?}
    D -->|refresh_token| E[rotateRefreshToken]
    D -->|authorization_code| F[Exchange auth code]
    D -->|other| G[Return unsupported_grant_type]
    E --> H[Return new access_token + refresh_token]
    F --> I{offline_access scope?}
    I -->|Yes| J[createRefreshToken inside transaction]
    I -->|No| K[Access token only]
    J --> L[Return access_token + refresh_token]
    K --> M[Return access_token only]
```

---

## Revocation and Refresh Tokens

The `POST /oauth/revoke` endpoint now handles both access tokens and refresh tokens using the same submitted `token` value.

The server computes `SHA-256(token)` and runs two `updateMany` calls:

1. Match `AccessToken` by `tokenHash` + `oauthClientId` → set `revokedAt`
2. Match `RefreshToken` by `tokenHash` + `oauthClientId` → set `revokedAt`

If the submitted token is a refresh token, the refresh token is revoked but any active access tokens from the same family are **not** automatically revoked (they will expire naturally within their 1-hour window).

> **Note:** RFC 7009 does not require cascading revocation. Revoking a refresh token does not automatically revoke already-issued access tokens.

---

## Common Refresh Token Errors

| Error | HTTP Status | Meaning | Possible Cause |
|---|---|---|---|
| `invalid_request` | 400 | Missing parameter | `refresh_token` not included in body |
| `invalid_grant` | 400 | Token is invalid | Unknown token; already used (replay); revoked; expired; wrong client |
| `invalid_client` | 401 | Client auth failed | Wrong client ID or secret |

---

---

# Complete End-to-End OAuth Flow (All Phases)

```mermaid
sequenceDiagram
    participant U as User Browser
    participant C as Client Application
    participant A as Authorization Server
    participant DB as PostgreSQL
    participant R as Protected Resource

    Note over C: Phase 1-2 Setup complete
    C->>C: Generate PKCE verifier + challenge
    C->>A: GET /oauth/authorize?scope=openid+profile+offline_access
    A->>DB: Look up client by client_id

    alt User not authenticated
        A-->>U: Redirect to /auth/login
        U->>A: POST /auth/login
        A->>DB: Verify credentials, regenerate session
        A-->>U: Redirect back to /oauth/authorize
    end

    A-->>U: Show consent screen
    U->>A: POST /oauth/consent with approve
    A->>DB: Record UserConsent
    A->>DB: Store SHA-256 of auth_code
    A-->>C: Redirect with code + state

    C->>A: POST /oauth/token (authorization_code grant)
    A->>DB: Validate code, client, PKCE
    A->>DB: Mark code as used
    A->>DB: Store SHA-256 of access_token
    A->>DB: Store SHA-256 of refresh_token (offline_access)
    A-->>C: access_token + refresh_token

    C->>R: GET /api/me with Bearer access_token
    R->>DB: Validate token (revokedAt=null, not expired)
    R-->>C: 200 OK with user data

    Note over C: Access token expires after 1 hour
    C->>A: POST /oauth/token (refresh_token grant)
    A->>DB: Find old refresh token, check usedAt
    A->>DB: Mark old token used+revoked, create new access+refresh token
    A-->>C: New access_token + new refresh_token

    Note over C: User logs out
    C->>A: POST /oauth/revoke with refresh_token
    A->>DB: Set revokedAt on RefreshToken record
    A-->>C: 200 OK

    C->>A: POST /oauth/token (refresh_token grant)
    A->>DB: Find token — revokedAt is set
    A-->>C: 400 invalid_grant
```

---

# Implementation Status

| Component | Status |
|---|---|
| Project and dependencies | Complete |
| Prisma schema and migrations | Complete |
| OAuth client registration | Code provided — test locally |
| Authorization request validation | Code provided — test locally |
| User registration and login | Code provided — test locally |
| Session and CSRF handling | Code provided — test locally |
| Consent flow | Code provided — test locally |
| Authorization code issuance | Code provided — test locally |
| Token endpoint (authorization_code grant) | Code provided — test locally |
| Token endpoint (refresh_token grant) | Code provided — test locally |
| Access token storage (hashed + revokedAt) | Complete |
| Refresh token storage with family rotation | Complete |
| Protected resource endpoint | Code provided — test locally |
| Token revocation — RFC 7009 (access + refresh) | Code provided — test locally |
| OpenID Connect discovery + JWKS | Not implemented |
| Production security hardening | Not completed |

---

**Next milestone:** Test the full refresh token lifecycle with Postman — request `offline_access` scope, receive a refresh token, use it to rotate tokens, detect replay by reusing an old refresh token, and confirm the entire token family is revoked.
