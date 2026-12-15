# Google OAuth setup (needed for Phase 3)

You do this once in Google's console. It gives you a **Client ID** and **Client Secret** that identify *our server* to Google. Time: about 10 minutes. Cost: free.

> Google renames menus now and then. If a label differs, look for the closest match; the concepts are the same. The console area is called **Google Auth Platform** (older name: "APIs & Services -> OAuth consent screen").

## What you are creating (and why)

```mermaid
flowchart LR
    U([User]) -->|"Sign in with Google"| S["Our server"]
    S -->|"redirect, using Client ID"| G["Google"]
    G -->|"asks user: allow 'Your App Name' to see your email?"| U
    G -->|"redirect back to the Redirect URI with a code"| S
    S -->|"code + Client ID + Client Secret"| G
```

- **Client ID**: public name of our app at Google (safe to see in URLs).
- **Client Secret**: proves the code exchange really comes from our server. **Never commit it, never put it in browser code.**
- **Redirect URI**: the only address Google will send users back to. Google compares it character by character, same idea as our own exact-match rule for client apps.

## Steps

### 1. Create a project
1. Open <https://console.cloud.google.com/> and sign in with the Google account that should own this (a personal account is fine for development).
2. Top bar -> project picker -> **New project**. Name: `oauth-server-dev` -> **Create**. Make sure it is selected afterwards.

### 2. Configure the consent screen ("Google Auth Platform")
1. Menu -> **APIs & Services -> OAuth consent screen** (or search "Google Auth Platform"). Click **Get started** if shown.
2. **App information**: App name `My Auth Server (dev)`, User support email = your email.
3. **Audience**: choose **External** (works for any Google account).
4. **Contact information**: your email.
5. Agree to the policy -> **Create**.
6. **Data access / Scopes** -> add only these three (they are "non-sensitive", so no Google review is needed):
   - `openid`
   - `.../auth/userinfo.email`
   - `.../auth/userinfo.profile`
7. **Audience -> Test users** -> **Add users** -> add your own Gmail address (and anyone who will test). While the app is in **Testing** status, only listed test users can sign in. That is expected and fine for development.

### 3. Create the OAuth client
1. **Clients** (or **Credentials -> Create credentials -> OAuth client ID**).
2. Application type: **Web application**. Name: `auth-server-local`.
3. **Authorized redirect URIs** -> **Add URI** -> exactly:

   ```
   http://localhost:3000/auth/google/callback
   ```

   - Must match our server's `PUBLIC_BASE_URL` + `/auth/google/callback` exactly (port 3000, `http`, no trailing slash).
   - `http://localhost` is allowed by Google for development. Production must be `https://your-domain/auth/google/callback` and added as a second URI later (or a separate prod client).
   - Leave **Authorized JavaScript origins** empty (we do the exchange on the server).
4. **Create**. A dialog shows **Client ID** and **Client secret**. Copy both (you can also download the JSON; do not commit it).

### 4. Put them in `.env` (this file is git-ignored)

Open `.env` and add (replace the values):

```env
PUBLIC_BASE_URL=http://localhost:3000
GOOGLE_CLIENT_ID=1234567890-abc123.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-xxxxxxxxxxxxxxxxxxxx
```

The variable names must be exactly `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` (the console just says "Client ID" / "Client secret").

Do **not** paste the secret into chat, an issue, or a markdown file. If it ever leaks, go to the client in the console -> **Reset/Add secret**, and update `.env`.

### 5. Tell me when it is done
Say "Google credentials added". I will check that the three variables exist (without printing the secret) and then build Phase 3.

## Common mistakes

| Symptom later | Cause |
|---|---|
| `Error 400: redirect_uri_mismatch` | Redirect URI in the console differs from what the server sends (port, `http` vs `https`, trailing slash, `127.0.0.1` vs `localhost`) |
| `Error 403: access_denied` / "app not verified" | You are not in the **Test users** list while the app is in Testing |
| `invalid_client` on code exchange | Wrong or truncated Client ID / secret in `.env` |
| Works for you, not for a friend | They are not a test user; or publish the app (only needed for real users; non-sensitive scopes need no review) |

## Later (not now)
- Production: create a second client (or add a second redirect URI) with your real HTTPS domain, and move the consent screen from **Testing** to **In production**.
- GitHub needs the same kind of one-time setup: see Phase 4 (<https://github.com/settings/developers> -> New OAuth App, callback `http://localhost:3000/auth/github/callback`).
