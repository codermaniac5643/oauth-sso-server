import { createHash } from "node:crypto";
import { ProviderError } from "./common.js";

/**
 * LEARN: GitHub is plain OAuth 2.0, NOT OpenID Connect. The token response has
 * no id_token, so nothing tells us who the user is until we ASK the GitHub API,
 * using the access token as a Bearer credential (exactly what our own /api/me
 * expects from client apps). Differences from Google that matter here:
 *
 *  - Identity key is the numeric `id` from GET /user, never `login`
 *    (usernames can be renamed and later claimed by someone else).
 *  - The `email` field of GET /user is whatever the user chose to show publicly;
 *    it is NOT guaranteed verified. We ignore it and read GET /user/emails,
 *    trusting only an address that is both `primary` and `verified`.
 *  - No nonce: there is no id_token to bind it to. `state` + PKCE protect the flow.
 *  - GitHub reports many token-endpoint errors with HTTP 200 and an `error` field,
 *    so we must check the body, not just the status.
 */
const AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const TOKEN_URL = "https://github.com/login/oauth/access_token";
const API_BASE = "https://api.github.com";

export function createGithubProvider({
    clientId,
    clientSecret,
    redirectUri,
    fetchImpl = fetch,
}) {
    async function api(path, accessToken) {
        const response = await fetchImpl(`${API_BASE}${path}`, {
            headers: {
                Authorization: `Bearer ${accessToken}`,
                Accept: "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "oauth-auth-server", // GitHub rejects requests without one
            },
            signal: AbortSignal.timeout(10_000),
        });

        if (!response.ok) {
            throw new ProviderError(`GitHub API ${path} returned ${response.status}`);
        }

        return response.json();
    }

    return {
        name: "github",
        label: "GitHub",

        buildAuthorizationUrl({ state, codeVerifier }) {
            const url = new URL(AUTHORIZE_URL);
            url.search = new URLSearchParams({
                client_id: clientId,
                redirect_uri: redirectUri,
                // read:user = profile; user:email = needed to read /user/emails
                scope: "read:user user:email",
                state,
                code_challenge: createHash("sha256").update(codeVerifier).digest("base64url"),
                code_challenge_method: "S256",
                // Let the user pick the GitHub account instead of silently reusing the browser's one.
                prompt: "select_account",
            }).toString();
            return url.toString();
        },

        async fetchProfile({ code, codeVerifier }) {
            const tokenResponse = await fetchImpl(TOKEN_URL, {
                method: "POST",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded",
                    Accept: "application/json", // otherwise GitHub answers in form-encoding
                },
                body: new URLSearchParams({
                    client_id: clientId,
                    client_secret: clientSecret,
                    code,
                    redirect_uri: redirectUri,
                    code_verifier: codeVerifier,
                }),
                signal: AbortSignal.timeout(10_000),
            });

            const tokens = await tokenResponse.json().catch(() => ({}));

            if (!tokenResponse.ok || tokens.error || typeof tokens.access_token !== "string") {
                throw new ProviderError("GitHub rejected the sign-in request");
            }

            const accessToken = tokens.access_token;
            const user = await api("/user", accessToken);

            if (!Number.isInteger(user?.id)) {
                throw new ProviderError("GitHub returned no user id");
            }

            // Only a primary, verified address is trustworthy for account matching.
            let email = null;
            const emails = await api("/user/emails", accessToken);

            if (Array.isArray(emails)) {
                const best = emails.find(
                    (entry) => entry?.primary === true && entry?.verified === true
                );
                if (best && typeof best.email === "string") {
                    email = best.email.toLowerCase();
                }
            }

            // Our server only needed the token to read the profile. It is not stored.
            return {
                provider: "github",
                providerUserId: String(user.id),
                email,
                emailVerified: email !== null,
                name: (typeof user.name === "string" && user.name) || user.login || null,
                avatarUrl: typeof user.avatar_url === "string" ? user.avatar_url : null,
            };
        },
    };
}
