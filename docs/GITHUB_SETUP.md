# GitHub OAuth setup (needed for Phase 4)

One-time, about 3 minutes, free. GitHub is simpler than Google: no consent-screen wizard and no test-user list.

## Steps

1. Sign in to GitHub, then open <https://github.com/settings/developers> (profile picture -> Settings -> Developer settings -> **OAuth Apps**).
2. **New OAuth App** (not "GitHub App": those are a different, more complex system).
3. Fill in:

   | Field | Value |
   |---|---|
   | Application name | `My Auth Server (dev)` (users see this on GitHub's approval screen) |
   | Homepage URL | `http://localhost:3000` |
   | Application description | optional |
   | Authorization callback URL | `http://localhost:3000/auth/github/callback` |
   | Enable Device Flow | leave **unchecked** |

4. **Register application**.
5. On the next page copy the **Client ID**, then click **Generate a new client secret** and copy the secret. **GitHub shows the secret only once.** If you lose it, generate another.
6. Add to your git-ignored `.env` (exact names):

   ```env
   GITHUB_CLIENT_ID=...
   GITHUB_CLIENT_SECRET=...
   ```

   Do not paste the secret into chat.
7. Check your GitHub account has a **verified primary email**: Settings -> Emails. Our login only trusts a primary, verified email (see below).
8. Say "GitHub credentials added".

## Differences from Google (what Phase 4 has to handle)

| | Google | GitHub |
|---|---|---|
| Protocol | OAuth 2.0 + OpenID Connect | Plain OAuth 2.0 (**no id_token**) |
| Who is the user? | Read from the signed `id_token` | Call the GitHub API with the access token: `GET /user` and `GET /user/emails` |
| Permanent id | `sub` | numeric `id` (never the username, which can be changed and reassigned) |
| Email | `email` + `email_verified` in the token | `/user/emails` list; use only the one that is `primary` and `verified` (needs scope `user:email`) |
| Callback URLs | several allowed | **one** per OAuth App, so production needs a second app |
| PKCE | supported, we use it | supported by GitHub; we will use it |

## Common mistakes

| Symptom | Cause |
|---|---|
| "The redirect_uri is not associated with this application" | Callback URL differs (port, `http`/`https`, trailing slash) |
| Login works but "no verified email" | No primary verified email on the GitHub account |
| `bad_verification_code` | Code used twice or expired (codes last 10 minutes and are single-use) |
