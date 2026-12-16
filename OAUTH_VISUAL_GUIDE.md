# OAuth Visual Guide

Diagrams that explain how this project's OAuth works and what each change did.
**Updated every phase.** Last updated: 2026-12-15 (after Phase 5, plus the new plain-English big picture).

> Diagrams use [Mermaid](https://mermaid.js.org/). They render in VS Code (Markdown Preview Mermaid extension), GitHub, and most markdown viewers.
> Legend used in "what changed" diagrams: 🟥 was broken · 🟩 fixed/new in this phase · ⬜ unchanged.

Contents: [1. Big picture](#1-big-picture) · [2. Login & token flow](#2-the-main-flow-authorization-code--pkce) · [3. Token endpoint](#3-inside-the-token-endpoint-phase-1) · [4. Refresh rotation](#4-refresh-token-rotation-and-replay-detection) · [5. Revocation](#5-revocation-phase-1-change) · [6. Data model](#6-what-is-stored-in-the-database) · [7. Change history](#7-change-history-in-pictures) · [8. Roadmap](#8-where-google--github-will-plug-in-phases-34)

---

## 1. Big picture

> New to the words here (PKCE, scope, token...)? Every term is defined in the [glossary](LEARNING.md#glossary). To actually plug a project into this server, follow [docs/USING_THIS_FROM_OTHER_PROJECTS.md](docs/USING_THIS_FROM_OTHER_PROJECTS.md).

### 1a. The idea: a hotel front desk

Without this project, every app (restaurant, gym, spa) would check passports itself. With it, **one front desk checks you once and gives you a key card**; each app only checks the card.

```mermaid
flowchart LR
    G(["👤 Guest<br/>(the user)"])
    FD["🛎️ FRONT DESK<br/><b>this server</b><br/>checks your ID once<br/>issues key cards"]
    ID["🪪 ID from another authority<br/>Google / GitHub<br/>(optional ways to prove who you are)"]
    R["🍽️ Restaurant = Project A"]
    GY["🏋️ Gym = Project B"]
    SP["💆 Spa = Project C"]

    G -- "1. show ID (password, or Google / GitHub)" --> FD
    ID -. "vouches for you" .-> FD
    FD -- "2. key card (access token)<br/>opens only the doors you approved" --> G
    G -- "3. show key card" --> R
    G -- "3. show key card" --> GY
    G -- "3. show key card" --> SP
    R -. "is this card real?" .-> FD
```

What matters in that picture:
- Projects A, B, C **never see your password** and never talk to Google or GitHub.
- The card carries *limited permissions* (the "scopes" you approved) and **expires**.
- The front desk can **cancel** a card at any time (that is "revoke" / logout).

### 1b. Who holds what (the part that is easy to mix up)

```mermaid
flowchart TB
    subgraph user["The user's browser"]
        u1["Front-desk session cookie<br/>(random id only)"]
        u2["Project A's own cookie<br/>(random id only)"]
    end
    subgraph fd["This server (front desk)"]
        f1["Users + hashed passwords"]
        f2["Registered projects:<br/>client_id + HASH of client_secret + allowed redirect URIs"]
        f3["Hashes of codes / access tokens / refresh tokens"]
        f4["Google + GitHub app credentials<br/>(the only place they exist)"]
    end
    subgraph pa["Project A's server"]
        p1["client_id (public)"]
        p2["client_secret (private)"]
        p3["Its own data keyed by the user's id"]
        p4["NO passwords, NO Google/GitHub credentials"]
    end
```

Nothing is stored in "raw" form where a database leak could be used: the front desk keeps only *hashes* of the secrets and tokens it hands out.

### 1c. How a new project plugs in (3 things to do, details in the guide)

```mermaid
flowchart LR
    A["1. REGISTER once<br/>POST /api/oauth/clients<br/>→ you get client_id + client_secret"] -->
    B["2. ADD LOGIN<br/>/login → redirect to /oauth/authorize<br/>/callback → swap code for token<br/>(about 100 lines, see examples/client-app)"] -->
    C["3. USE THE USER<br/>GET /api/me with the token<br/>→ { id, email }<br/>key your own data by id"]
```

### 1d. Technical map (every endpoint and connection)

Who talks to whom. Project apps never see user passwords. They only receive tokens from our server.

```mermaid
flowchart LR
    U([👤 User in browser])
    subgraph Apps["Your projects (clients)"]
        A[Project A]
        B[Project B]
        C[Project C]
    end
    subgraph Server["This repo: Authorization Server"]
        L["/auth/login<br/>/auth/register"]
        Z["/oauth/authorize<br/>/oauth/consent"]
        T["/oauth/token"]
        R["/oauth/revoke"]
        API["/api/me<br/>(protected resource)"]
    end
    DB[(PostgreSQL)]

    U --> A & B & C
    A & B & C -- "1. send user here" --> Z
    U -- "2. sign in + approve" --> L
    A & B & C -- "3. swap code for tokens" --> T
    A & B & C -- "4. call with Bearer token" --> API
    A & B & C -- "logout" --> R
    Server <--> DB

    G[/"Google ✅ Phase 3"/] --> L
    H[/"GitHub ✅ Phase 4"/] --> L
```

Google and GitHub login are both built (solid arrows).

---

## 2. The main flow: Authorization Code + PKCE

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant App as Client app (Project A)
    participant Auth as Our server
    participant DB as Database

    Note over App: Makes random code_verifier<br/>challenge = SHA256(verifier)
    App->>User: Redirect browser to /oauth/authorize
    User->>Auth: GET /oauth/authorize?client_id&redirect_uri<br/>&scope&state&code_challenge
    Auth->>DB: Look up client, check exact redirect_uri
    Auth-->>User: Not logged in → /auth/login
    User->>Auth: POST email + password (+CSRF token)
    Auth-->>User: Session cookie → /oauth/consent
    User->>Auth: Click "Approve"
    Auth->>DB: Save SHA256(code), challenge, expiry (5 min)
    Auth-->>App: Redirect to redirect_uri?code=…&state=…
    Note over App: Checks state matches
    App->>Auth: POST /oauth/token<br/>code + code_verifier + client secret
    Auth->>DB: Check code unused, client, redirect_uri, PKCE
    Auth->>DB: Mark code used, store SHA256(access token)
    Auth-->>App: access_token (+ refresh_token if offline_access)
    App->>Auth: GET /api/me  Authorization: Bearer …
    Auth->>DB: Hash token → look up → not expired/revoked?
    Auth-->>App: 200 user data
```

**Why each security piece exists**

```mermaid
flowchart TD
    subgraph threats["Attack"]
        t1["Someone steals the code from the redirect"]
        t2["Attacker tricks your browser into finishing THEIR login"]
        t3["Attacker redirects the code to their own site"]
        t4["Database leaks"]
        t5["Fake app pretends to be a real client"]
    end
    subgraph defenses["Defense in this project"]
        d1["PKCE: code is useless without the verifier"]
        d2["state: client checks the value returned unchanged"]
        d3["Exact redirect_uri match, no wildcards"]
        d4["Tokens and codes stored only as SHA-256 hashes"]
        d5["Client secret (scrypt-hashed) checked at /token"]
    end
    t1 --> d1
    t2 --> d2
    t3 --> d3
    t4 --> d4
    t5 --> d5
```

---

## 3. Inside the token endpoint (Phase 1)

### Before (🟥 broken)

```mermaid
flowchart TD
    A["POST /oauth/token"] --> B{"grant_type =<br/>authorization_code?"}
    B -- "no (including refresh_token)" --> X["🟥 400 unsupported_grant_type"]
    B -- yes --> C{"has code, redirect_uri,<br/>code_verifier?"}
    C -- no --> Y["400 invalid_request"]
    C -- yes --> D["authenticate client"]
    D --> E["...code exchange"]
    D -.-> F["🟥 refresh_token branch<br/>UNREACHABLE: refresh requests<br/>never got this far"]
```

### After (🟩 fixed)

```mermaid
flowchart TD
    A["POST /oauth/token"] --> B{"grant_type is<br/>authorization_code<br/>or refresh_token?"}
    B -- no --> X["400 unsupported_grant_type"]
    B -- yes --> C["🟩 authenticateClient()<br/>(header OR body, secret check)"]
    C -- fail --> Y["401 invalid_client"]
    C -- ok --> D{"🟩 client registered<br/>for this grant?"}
    D -- no --> Z["400 unauthorized_client"]
    D -- yes --> E{grant_type}
    E -- authorization_code --> F["handleAuthorizationCode<br/>code + redirect_uri + PKCE"]
    E -- refresh_token --> G["🟩 handleRefreshToken<br/>rotateRefreshToken()"]
    F --> H["access_token<br/>+ refresh_token ONLY IF<br/>scope has offline_access<br/>AND client has refresh grant"]
    G --> I["new access_token + new refresh_token"]
```

---

## 4. Refresh token rotation and replay detection

Access tokens last 1 hour. A refresh token gets a new one without asking the user to log in again, and is **replaced on every use**.

```mermaid
sequenceDiagram
    autonumber
    participant App as Client app
    participant Auth as Our server
    actor Thief

    App->>Auth: /token grant_type=refresh_token (R1)
    Auth-->>App: access A2 + refresh R2 (R1 now "used")
    Note over Auth: R1 and R2 are in the same "family"

    Thief->>Auth: /token with stolen old R1
    Auth->>Auth: R1 already used → REPLAY!
    Auth->>Auth: 🟩 revoke the whole family (R1, R2…)
    Auth-->>Thief: 400 invalid_grant

    App->>Auth: /token with R2
    Auth-->>App: 400 invalid_grant (family dead)
    Note over App,Auth: User must log in again.<br/>The thief is locked out too.
```

Token state machine:

```mermaid
stateDiagram-v2
    [*] --> Active: issued
    Active --> Used: refreshed (new token issued)
    Active --> Revoked: logout / revoke
    Active --> Expired: after 30 days
    Used --> FamilyRevoked: used token shown again (replay)
    Revoked --> [*]
    Expired --> [*]
    FamilyRevoked --> [*]
```

---

## 5. Revocation (Phase 1 change)

Rotation creates a chain: **R1 → R2 → R3**. Revoking only the token the client sends would leave the others alive.

```mermaid
flowchart LR
    subgraph before["🟥 Before"]
        direction LR
        b1["R1 (revoked)"] --> b2["R2 ✅ still works"] --> b3["R3 ✅ still works"]
    end
    subgraph after["🟩 After"]
        direction LR
        a1["R1 (revoked)"] --> a2["R2 (revoked)"] --> a3["R3 (revoked)"]
    end
    before ~~~ after
```

```mermaid
flowchart TD
    A["POST /oauth/revoke token=…"] --> B["🟩 authenticateClient()"]
    B -- fail --> X["401"]
    B -- ok --> C["hash token"]
    C --> D["revoke matching access token<br/>(this client only)"]
    C --> E{"matches a refresh token<br/>of this client?"}
    E -- yes --> F["🟩 revoke ALL tokens with the same familyId"]
    E -- no --> G["nothing more to do"]
    D & F & G --> H["always 200 {}<br/>(never reveal if a token existed)"]
```

Known gap: access tokens already issued from a refresh token are not revoked with it. They expire in at most 1 hour (noted for a later phase).

---

## 6. What is stored in the database

```mermaid
erDiagram
    USER ||--o{ EXTERNAL_IDENTITY : "signs in with (new 🟩)"
    USER ||--o{ USER_CONSENT : grants
    USER ||--o{ AUTHORIZATION_CODE : receives
    USER ||--o{ ACCESS_TOKEN : owns
    USER ||--o{ REFRESH_TOKEN : owns
    OAUTH_CLIENT ||--o{ USER_CONSENT : "approved by"
    OAUTH_CLIENT ||--o{ AUTHORIZATION_CODE : requests
    OAUTH_CLIENT ||--o{ ACCESS_TOKEN : "issued to"
    OAUTH_CLIENT ||--o{ REFRESH_TOKEN : "issued to"

    USER {
        string id
        string email
        string passwordHash "scrypt, NULL for social-only users (Phase 2)"
        string name "Phase 2"
        string avatarUrl "Phase 2"
        boolean emailVerified "Phase 2, default false"
    }
    EXTERNAL_IDENTITY {
        string provider "google or github"
        string providerUserId "Google sub / GitHub numeric id"
        string email
        boolean emailVerified
        datetime lastLoginAt
    }
    OAUTH_CLIENT {
        string clientId
        string clientSecretHash "scrypt"
        string_array redirectUris
        string_array grantTypes "authorization_code, refresh_token"
        string_array scopes
        boolean isConfidential
        boolean isFirstParty "Phase 2, not enforced yet"
        string_array allowedProviders "Phase 2, not enforced yet"
        string logoUrl "Phase 2"
        datetime disabledAt "Phase 2, enforced"
    }
    AUTHORIZATION_CODE {
        string codeHash "SHA-256"
        string codeChallenge "PKCE"
        datetime expiresAt "5 min"
        datetime usedAt
    }
    ACCESS_TOKEN {
        string tokenHash "SHA-256"
        datetime expiresAt "1 hour"
        datetime revokedAt
    }
    REFRESH_TOKEN {
        string tokenHash "SHA-256"
        string familyId "groups rotated tokens"
        datetime usedAt
        datetime revokedAt
        datetime expiresAt "30 days"
    }
```

---

## 7. Change history in pictures

### Phase 0 — hygiene and cleanup

```mermaid
flowchart LR
    subgraph old["Before"]
        o1["server.js: builds app AND listens"]
        o2["empty .gitignore, .env at risk"]
        o3["real secret in utilitys.md"]
        o4["3-4 copies of hash / escape / basic-auth helpers"]
        o5["no error handler"]
        o6["no env validation"]
    end
    subgraph new["After 🟩"]
        n1["app.js builds · server.js only listens"]
        n2[".gitignore + .env.example"]
        n3["secrets scrubbed"]
        n4["utils/crypto · html · basicAuth"]
        n5["errorHandler: JSON 404 and 500"]
        n6["config/env.js fails fast"]
    end
    o1 --> n1
    o2 --> n2
    o3 --> n3
    o4 --> n4
    o5 --> n5
    o6 --> n6
```

### Phase 1 — core flow fixed

```mermaid
flowchart LR
    subgraph bugs["🟥 Bugs found"]
        b1["B1 refresh grant unreachable"]
        b2["B2 offline_access not allowed at /authorize"]
        b3["B3 refresh_token grant not allowed at registration"]
        b4["B4 dead PKCE 'placeholder' code"]
        b5["B5 revoke one refresh token only"]
    end
    subgraph fixes["🟩 Fixes"]
        f1["token.routes: authenticate, then dispatch on grant_type"]
        f2["ALLOWED_SCOPES includes offline_access"]
        f3["registerOAuthClient allows refresh_token"]
        f4["utils/pkce.js, timing-safe"]
        f5["revoke whole familyId"]
    end
    b1 --> f1
    b2 --> f2
    b3 --> f3
    b4 --> f4
    b5 --> f5
    f1 & f2 & f3 & f4 & f5 --> t["tests/ : 11 passing"]
```

### Phase 2 — database ready for Google / GitHub

```mermaid
flowchart TD
    subgraph before["Before"]
        u1["User: email + passwordHash REQUIRED"]
        c1["Client: no branding, no on/off switch"]
    end
    subgraph after["After 🟩"]
        u2["User: passwordHash OPTIONAL<br/>+ name, avatarUrl, emailVerified"]
        i2["NEW table ExternalIdentity<br/>(provider, providerUserId) is unique"]
        c2["Client: + disabledAt (enforced)<br/>+ isFirstParty, allowedProviders,<br/>logoUrl, homepageUrl (stored only)"]
    end
    u1 --> u2
    u2 --- i2
    c1 --> c2
```

One person, several ways to sign in:

```mermaid
flowchart LR
    P(("👤 One person"))
    P --> U["User row<br/>id, email, emailVerified"]
    U --> I1["ExternalIdentity<br/>google · sub=1087…"]
    U --> I2["ExternalIdentity<br/>github · id=4821…"]
    U --> PW["passwordHash<br/>(optional)"]
```

Why identities are keyed by `(provider, providerUserId)` and not by email: an email can change or be recycled, while Google's `sub` and GitHub's numeric `id` never change for that account.

How the migration was applied (the session-table trap):

```mermaid
flowchart TD
    A["prisma migrate dev"] --> B{"DB matches<br/>migration history?"}
    B -- "no: extra 'session' table<br/>(made by connect-pg-simple)" --> C["🟥 wants to RESET the database<br/>(would delete all data)"]
    B -- yes --> D["apply"]
    C -.-> E["🟩 Instead: backup, generate SQL with migrate diff,<br/>delete the DROP TABLE session line,<br/>apply with migrate deploy"]
    E --> F["Data and sessions untouched"]
```

### Phase 3 — "Continue with Google"

Two separate OAuth relationships now exist. Do not mix them up:

```mermaid
flowchart LR
    subgraph rel1["Relationship 1: we are the PROVIDER (Phases 0-2)"]
        direction LR
        ca["Project A"] -- "uses our /oauth/*" --> us1["Our server"]
    end
    subgraph rel2["Relationship 2: we are the CLIENT of Google (Phase 3 🟩)"]
        direction LR
        us2["Our server"] -- "uses Google's OAuth/OIDC" --> goog["Google"]
    end
    rel2 -. "result: a verified identity<br/>feeds the login step of relationship 1" .-> rel1
```

What happens at each step of the Google round trip, and what we check:

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Auth as Our server
    participant G as Google

    User->>Auth: GET /auth/google
    Auth->>Auth: 🟩 make state + nonce + PKCE verifier, save in SESSION
    Auth-->>User: 303 to Google (state, nonce, code_challenge, scope=openid email profile)
    User->>G: signs in, approves
    G-->>User: 303 to /auth/google/callback?code&state
    User->>Auth: GET /auth/google/callback
    Auth->>Auth: 🟩 check 1: session has pending login, under 10 min, state matches (one-time)
    Auth->>G: POST token endpoint: code + client_secret + code_verifier
    G-->>Auth: id_token (signed JWT)
    Auth->>Auth: 🟩 check 2: signature (Google public keys), issuer, audience = us, not expired
    Auth->>Auth: 🟩 check 3: nonce in token = nonce we saved
    Auth->>Auth: 🟩 identity.service: find / link / create user
    Auth->>Auth: new session id (regenerate), keep pending /oauth/authorize
    Auth-->>User: 303 to /oauth/consent (or /auth/account)
```

Anatomy of what we trust from Google (inside the verified `id_token`):

```mermaid
flowchart TD
    T["id_token (JWT)"] --> H["header: alg RS256, kid"]
    T --> P["payload"]
    T --> SIG["signature"]
    P --> sub["sub: permanent account id 🔑 identity key"]
    P --> em["email + email_verified"]
    P --> nm["name, picture"]
    P --> iss["iss: must be accounts.google.com"]
    P --> aud["aud: must be OUR client id"]
    P --> exp["exp: must be in the future"]
    P --> non["nonce: must equal ours"]
    SIG --> key["checked against Google's published keys (JWKS)"]
```

Link mode, the safe way for an existing password user to add Google:

```mermaid
flowchart TD
    A["Logged in with password<br/>(this proves they own the account)"] --> B["/auth/account → 'Link Google'"]
    B --> C["/auth/google?link=1<br/>session remembers linkUserId"]
    C --> D["Google round trip (same checks)"]
    D --> E{"Google account already<br/>linked to someone else?"}
    E -- yes --> X["403 refused"]
    E -- no --> F["create ExternalIdentity for linkUserId"]
    F --> G{"Google email = our email<br/>and Google says verified?"}
    G -- yes --> H["🟩 user.emailVerified = true<br/>(auto-link works from now on)"]
    G -- no --> I["linked; email stays unverified"]
```

New files in Phase 3:

```mermaid
flowchart TD
    app["app.js"] --> social["🟩 routes/social.routes.js<br/>/auth/:provider and /callback"]
    app --> authr["routes/auth.routes.js<br/>🟩 login button, /auth/account"]
    social --> reg["🟩 providers/index.js<br/>registry (only configured providers)"]
    social --> ids["🟩 services/identity.service.js<br/>linking rules"]
    reg --> goo["🟩 providers/google.js<br/>auth URL, code exchange, id_token checks (jose)"]
    authr --> reg
    ids --> db[("User + ExternalIdentity")]
    env["config/env.js 🟩<br/>PUBLIC_BASE_URL, GOOGLE_*"] --> reg
```

### Phase 4 — "Continue with GitHub"

**In plain words:** Google gives us a signed ID card, so we can read who the person is straight off it. GitHub only gives us a key card, so we have to take that key card to GitHub's own API desk and ask "whose is this, and what is their verified email?". The picture below shows that extra step (steps 10 and 11):

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Auth as Our server
    participant GH as GitHub

    User->>Auth: GET /auth/github
    Auth->>Auth: save state + PKCE verifier in SESSION (no nonce: nothing to bind it to)
    Auth-->>User: 303 to github.com/login/oauth/authorize (scope: read:user user:email)
    User->>GH: signs in, approves
    GH-->>User: 303 to /auth/github/callback?code&state
    User->>Auth: callback
    Auth->>Auth: 🟩 check state (one-time, 10 min)
    Auth->>GH: POST /login/oauth/access_token (code + secret + verifier)
    GH-->>Auth: access_token  (errors come back as HTTP 200 + "error" field!)
    Auth->>GH: GET /user  (Bearer token) → numeric id, login, name, avatar
    Auth->>GH: GET /user/emails → pick primary AND verified
    Auth->>Auth: same identity.service rules as Google
    Auth-->>User: session → /oauth/consent or /auth/account
```

Google vs GitHub inside our code. Everything after "profile" is shared:

```mermaid
flowchart LR
    subgraph google["providers/google.js (OIDC)"]
        g1["token endpoint → id_token"] --> g2["verify signature, iss, aud, exp, nonce"] --> g3["profile from token claims"]
    end
    subgraph github["providers/github.js (plain OAuth 2.0) 🟩"]
        h1["token endpoint → access_token"] --> h2["GET /user + GET /user/emails"] --> h3["profile from API<br/>(only primary + verified email)"]
    end
    g3 --> P["profile {provider, providerUserId, email, emailVerified, name, avatarUrl}"]
    h3 --> P
    P --> I["services/identity.service<br/>find / link / create"]
    I --> S["session + continue to consent"]
```

Why the numeric id, and why not the public email:

```mermaid
flowchart TD
    subgraph bad["❌ Identify by username or profile email"]
        b1["alice renames to alice2"] --> b2["someone registers 'alice'"] --> b3["they log in as OLD alice's account"]
        b4["GET /user .email = what user chose to show; unverified"] --> b5["attacker sets it to victim's address"]
    end
    subgraph good["✅ What we do 🟩"]
        g1["identity key = numeric id (permanent)"]
        g2["email only from /user/emails<br/>where primary = true AND verified = true"]
    end
```

One person with both providers (the whole point of `ExternalIdentity`):

```mermaid
flowchart LR
    U["User<br/>you@gmail.com<br/>emailVerified = true"]
    U --- G["ExternalIdentity google · sub=111…"]
    U --- H["ExternalIdentity github · id=482…"]
    U -. "optional" .- PW["passwordHash"]
```

### Phase 5 — hardening

The request pipeline now has layers. A request is stopped as early (and as cheaply) as possible:

```mermaid
flowchart TD
    R["Incoming request"] --> H["🟩 Security headers (helmet)<br/>CSP, frame-ancestors none, nosniff, HSTS in prod"]
    H --> B["Body parsers (10 kb limit)"]
    B --> L{"🟩 Rate limiter for this route?"}
    L -- "too many" --> X["429 + Retry-After<br/>(no session, no database touched)"]
    L -- ok --> N["🟩 Cache-Control: no-store<br/>on /auth /oauth /api"]
    N --> S["Session (Postgres, schema 'sessions')"]
    S --> RT["Route handler"]
    RT --> E["Error handler (JSON, no leaks)"]
```

Which limiter protects what:

```mermaid
flowchart LR
    subgraph guess["Guessing attacks"]
        a["POST /auth/login"] --> a1["10 failed / 15 min per IP"]
        a --> a2["20 failed / hour per EMAIL<br/>(many IPs, one victim)"]
        b["POST /api/oauth/clients"] --> b1["10 wrong admin keys / 15 min"]
    end
    subgraph abuse["Abuse and cost"]
        c["POST /auth/register"] --> c1["10 / hour per IP"]
        d["/auth/google, /auth/github (+callbacks)"] --> d1["30 / 10 min per IP"]
        e["/oauth/authorize"] --> e1["60 / min per IP"]
        f["POST /oauth/token + /revoke"] --> f1["120 / min per IP (shared budget)"]
    end
```

Only FAILED logins count, so a legitimate user is never locked out by logging in successfully.

Login timing, before and after (an attacker can measure response time):

```mermaid
sequenceDiagram
    participant A as Attacker
    participant S as Our server

    Note over A,S: 🟥 Before: unknown email answers instantly
    A->>S: login ghost@x.com
    S-->>A: 401 in ~3 ms  (so this email has no account)
    A->>S: login real@x.com + wrong password
    S-->>A: 401 in ~150 ms (so this email DOES have an account)

    Note over A,S: 🟩 After: both paths do one full scrypt run
    A->>S: login ghost@x.com
    S->>S: hash against a throwaway dummy hash
    S-->>A: 401 in ~150 ms
    A->>S: login real@x.com + wrong password
    S-->>A: 401 in ~150 ms  (indistinguishable)
```

Password hashes that can be strengthened later without locking anyone out:

```mermaid
flowchart TD
    A["User logs in with the right password"] --> B{"Stored hash format?"}
    B -- "salt:key (legacy, N=16384)" --> C["verify with legacy parameters"]
    B -- "scrypt$65536$8$2$salt$key (current)" --> D["verify with the parameters stored in the hash"]
    C --> E{"valid?"}
    D --> E
    E -- no --> F["401"]
    E -- yes --> G{"parameters weaker than today's?"}
    G -- yes --> H["🟩 re-hash the plaintext we hold right now<br/>and store the upgraded hash"]
    G -- no --> I["done"]
    H --> I
```

Where session data lives, and why Prisma stopped complaining:

```mermaid
flowchart LR
    subgraph before["🟥 Before: one schema"]
        direction TB
        p1["public.User, AccessToken, ..."]
        p2["public.session  ← unknown to Prisma"]
        d1["prisma migrate dev: 'drift!', offers to RESET the database"]
        p2 --> d1
    end
    subgraph after["🟩 After: two schemas"]
        direction TB
        q1["public.* ← Prisma owns this"]
        q2["sessions.session ← the app owns this<br/>created at startup under an advisory lock"]
        d2["prisma migrate dev: in sync"]
        q1 --> d2
    end
```

Tests no longer touch your real data:

```mermaid
flowchart LR
    T["npm test"] --> SU["tests/setup.js<br/>DATABASE_URL := TEST_DATABASE_URL<br/>refuses unless the name contains 'test'<br/>and differs from the dev DB"]
    SU --> TD[("oauth_server_test")]
    DEV[("oauth_server (your data)")] -. "never touched" .- T
```

Housekeeping job: every hour, expired authorization codes, access tokens and refresh tokens that are more than 1 day past expiry are purged. Live tokens and recently-expired ones are kept.

### Phase 6 — OpenID Connect and reuse

1. The token response now carries an **id_token**: a signed ID card. The app verifies it with our public keys.

```mermaid
sequenceDiagram
    participant App as Project A (client)
    participant U as User's browser
    participant AS as This server
    App->>App: invent state, PKCE verifier, 🟩 nonce
    App->>U: redirect to /oauth/authorize (scope has openid, + nonce)
    U->>AS: login + consent (🟩 skipped if first-party)
    AS->>AS: 🟩 store nonce on the one-time code
    AS->>U: redirect back with code
    U->>App: /callback?code=...
    App->>AS: POST /oauth/token (code + verifier + client secret)
    AS->>App: access_token, 🟩 id_token (signed with PRIVATE key)
    App->>AS: GET /.well-known/openid-configuration  →  jwks_uri
    App->>AS: GET /oauth/jwks  (PUBLIC keys)
    App->>App: 🟩 check signature, iss, aud, exp, nonce
    Note over App: now App knows WHO logged in (sub, email)
```

2. What is inside the id_token and who checks what:

```mermaid
flowchart LR
    subgraph T["id_token (JWT)"]
      H["header: alg RS256, kid"]
      P["payload: iss, sub, aud, exp, iat,<br/>nonce, at_hash, email, name"]
      S["signature"]
    end
    K[("🔑 private key<br/>OIDC_SIGNING_KEY<br/>never leaves server")] -- signs --> S
    J["/oauth/jwks<br/>🔓 public keys"] -- verifies --> S
    P -- "aud must equal my client_id" --> A["Project A"]
    P -- "nonce must equal what I sent" --> A
```

3. New endpoints and who may call them:

```mermaid
flowchart TD
    subgraph Any["Any website (CORS: *)"]
      D["/.well-known/openid-configuration"]
      J["/oauth/jwks"]
      UI["/oauth/userinfo (needs access token)"]
    end
    subgraph Reg["Only origins of registered apps (CORS allowlist)"]
      T["/oauth/token"]
      R["/oauth/revoke"]
    end
    subgraph Srv["Server to server only (no CORS)"]
      I["/oauth/introspect (client id + secret)"]
      A["/api/oauth/clients/* admin API (admin key)"]
    end
```

4. Introspection: a client only ever sees its own tokens.

```mermaid
flowchart LR
    B["Project A backend"] -- "token + A's secret" --> I["POST /oauth/introspect"]
    I --> Q{"issued to A, not expired, not revoked?"}
    Q -- yes --> Y["active: true, scope, sub, exp"]
    Q -- "no / unknown / belongs to B" --> N["active: false (all 'no' look identical)"]
```

5. Login methods per client (`allowedProviders`):

```mermaid
flowchart TD
    AZ["/oauth/authorize for client X"] --> L["login page shows only X's allowed methods<br/>+ X's name and logo"]
    L --> C{"user signs in with a method X allows?"}
    C -- yes --> OK["consent (or skipped if first-party)"]
    C -- "no (forged POST, other provider URL, old session)" --> NO["🟥 refused by the server too"]
```

### Phase 7 — packaging (no OAuth logic changed)

```mermaid
flowchart LR
    DC["docker compose up --build"] --> DB[("Postgres 17<br/>volume: dbdata")]
    DC --> IMG["auth image (Node 24, non-root)"]
    IMG --> M["entrypoint: prisma migrate deploy"]
    M --> S["node src/server.js :3000"]
    S --> DB
    ENV[".env<br/>secrets + OIDC_SIGNING_KEY"] --> S
```

### Phase 8 — unlinking a sign-in method

```mermaid
flowchart TD
    B["POST /auth/unlink/github (logged in + CSRF)"] --> Q{"after removing it, is there still<br/>a password or another provider?"}
    Q -- yes --> D["🟩 delete the link"]
    Q -- no --> R["🟥 refused: you would be locked out"]
```

### Phase 8 — password reset and email verification

```mermaid
sequenceDiagram
    participant U as User
    participant AS as This server
    participant M as Mailbox
    U->>AS: POST /auth/forgot-password (email)
    AS->>U: "If an account exists, a link is on its way" (same for everyone)
    AS->>M: link with one-time token (hash stored, 30 min)
    U->>AS: GET /auth/reset-password?token=… (only shows a form)
    U->>AS: POST new password + CSRF
    AS->>AS: 🟩 use token once, set password, mark email verified
    AS->>AS: 🟩 revoke all tokens, delete all sessions
    AS->>U: "Password changed, sign in again"
```

Email verification works the same way (24 h link, GET shows a button, POST verifies).

### Phase 8 — two-step verification (MFA)

```mermaid
sequenceDiagram
    participant U as User
    participant AS as This server
    U->>AS: password (or Google / GitHub)
    AS->>AS: identity proven, account has MFA on
    AS->>U: 🟨 session is only "half signed in" → /auth/mfa
    U->>AS: 6-digit code (or recovery code)
    AS->>AS: 🟩 code valid? slot not used before? under attempt limits?
    AS->>U: 🟩 new session id, now really signed in → consent / account
```

Where the secrets live: authenticator secret = encrypted in the database (key `MFA_ENCRYPTION_KEY`); recovery codes = hashed; the phone holds the other copy of the secret.

### How the new code is organised (after Phase 1)

```mermaid
flowchart TD
    server["server.js<br/>listen()"] --> app["app.js<br/>build Express app"]
    app --> env["config/env.js<br/>validate env"]
    app --> session["config/session.js"]
    app --> r1["routes/auth.routes"]
    app --> r2["routes/authorization.routes"]
    app --> r3["routes/token.routes"]
    app --> r4["routes/revocation.routes"]
    app --> r5["routes/resource.routes"]
    app --> r6["routes/oauthClient.routes"]
    app --> eh["middleware/errorHandler"]

    r3 --> ca["services/clientAuth.service 🟩"]
    r4 --> ca
    r3 --> rt["services/refreshToken.service"]
    r3 --> pk["utils/pkce 🟩"]
    r3 & r4 & r2 & r5 --> cr["utils/crypto: sha256Hex"]
    r1 & r2 --> h["utils/html: escapeHtml"]
    ca --> ba["utils/basicAuth"]
    r5 --> mw["middleware/requireAccessToken"]
    r2 & r3 & r4 & rt & ca --> db[("config/prisma")]
```

---

## 8. Where Google & GitHub plug in (both built: Phases 3 and 4)

Nothing changes in the OAuth flow above. Google/GitHub only replace **step "sign in"**. After they succeed, the user gets the same session and continues to consent.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant App as Project A
    participant Auth as Our server
    participant G as Google / GitHub

    App->>User: redirect to our /oauth/authorize
    User->>Auth: authorize request (saved in session)
    Auth-->>User: /auth/login (buttons: Google · GitHub · email)
    User->>Auth: click "Sign in with Google"
    Auth-->>User: redirect to Google (state + nonce + PKCE)
    User->>G: sign in at Google
    G-->>User: redirect back with code
    User->>Auth: /auth/google/callback?code&state
    Auth->>G: exchange code, verify id_token
    G-->>Auth: sub, verified email, name
    Auth->>Auth: find or create User + ExternalIdentity
    Auth-->>User: session cookie → /oauth/consent
    Note over User,App: …then the normal flow from section 2 continues
```

Account-linking decision (**built in Phase 3**, `identity.service.js`):

```mermaid
flowchart TD
    S["Provider login succeeded"] --> Q1{"Identity (provider + id)<br/>already known?"}
    Q1 -- yes --> L1["Log in that user"]
    Q1 -- no --> Q2{"Provider email verified<br/>AND matches existing user<br/>with verified email?"}
    Q2 -- yes --> L2["Link identity to that user, log in"]
    Q2 -- no --> Q3{"Email matches a user<br/>with UNVERIFIED email?"}
    Q3 -- yes --> L3["Do NOT auto-link<br/>(takeover risk). Ask for password login first"]
    Q3 -- no --> L4["Create new user + identity"]
```

---

## How to keep this file current

Each phase adds: a "what changed" diagram under section 7, and updates to any flow diagram that changed. The text log stays in [CHANGELOG.md](CHANGELOG.md); the concept explanations stay in [LEARNING.md](LEARNING.md).
