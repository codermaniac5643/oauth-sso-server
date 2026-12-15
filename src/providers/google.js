import { createHash } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { ProviderError } from "./common.js";

/**
 * LEARN: Google as an "upstream identity provider".
 * Google speaks OpenID Connect (OIDC) = OAuth 2.0 + an `id_token`.
 * The id_token is a signed JWT that says WHO the user is:
 *     sub            permanent unique id of the Google account (our identity key)
 *     email, email_verified, name, picture
 *     iss, aud, exp  who issued it, who it is for (us), when it expires
 *     nonce          the random value WE sent, proving this token was minted for
 *                    THIS login attempt (stops replay of a captured id_token)
 * Our server is the "client" here, exactly like the client apps are clients of us.
 */
const AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const ISSUERS = ["https://accounts.google.com", "accounts.google.com"];

/**
 * `fetchImpl` and `getKey` are injectable so tests can run without contacting Google.
 */
export function createGoogleProvider({
    clientId,
    clientSecret,
    redirectUri,
    fetchImpl = fetch,
    getKey = createRemoteJWKSet(new URL(JWKS_URL)),
}) {
    return {
        name: "google",
        label: "Google",

        /** Step 1: the URL we send the user's browser to. */
        buildAuthorizationUrl({ state, nonce, codeVerifier }) {
            const url = new URL(AUTHORIZE_URL);
            url.search = new URLSearchParams({
                response_type: "code",
                client_id: clientId,
                redirect_uri: redirectUri,
                scope: "openid email profile",
                state,
                nonce,
                // PKCE: same idea as for our own clients, protects the code exchange.
                code_challenge: createHash("sha256").update(codeVerifier).digest("base64url"),
                code_challenge_method: "S256",
                // Always let the user pick the account (avoids silently using the wrong one).
                prompt: "select_account",
            }).toString();
            return url.toString();
        },

        /** Step 2: trade the one-time code for tokens, then validate the id_token. */
        async fetchProfile({ code, codeVerifier, nonce }) {
            const response = await fetchImpl(TOKEN_URL, {
                method: "POST",
                headers: { "Content-Type": "application/x-www-form-urlencoded" },
                body: new URLSearchParams({
                    grant_type: "authorization_code",
                    code,
                    client_id: clientId,
                    client_secret: clientSecret,
                    redirect_uri: redirectUri,
                    code_verifier: codeVerifier,
                }),
                signal: AbortSignal.timeout(10_000),
            });

            const tokens = await response.json().catch(() => ({}));

            if (!response.ok || typeof tokens.id_token !== "string") {
                // Never include Google's response body in user-facing errors.
                throw new ProviderError("Google rejected the sign-in request");
            }

            let payload;

            try {
                // Verifies: signature (against Google's public keys), issuer,
                // audience (must be OUR client id), and expiry.
                ({ payload } = await jwtVerify(tokens.id_token, getKey, {
                    issuer: ISSUERS,
                    audience: clientId,
                }));
            } catch {
                throw new ProviderError("Google returned an invalid identity token");
            }

            if (payload.nonce !== nonce) {
                throw new ProviderError("Identity token does not match this sign-in attempt");
            }

            if (typeof payload.sub !== "string" || !payload.sub) {
                throw new ProviderError("Identity token has no subject");
            }

            return {
                provider: "google",
                providerUserId: payload.sub,
                email: typeof payload.email === "string" ? payload.email.toLowerCase() : null,
                emailVerified: payload.email_verified === true,
                name: typeof payload.name === "string" ? payload.name : null,
                avatarUrl: typeof payload.picture === "string" ? payload.picture : null,
            };
        },
    };
}
