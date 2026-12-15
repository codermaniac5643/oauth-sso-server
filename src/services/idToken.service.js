import { createHash } from "node:crypto";
import env from "../config/env.js";
import keyStore from "../config/keys.js";

export const ID_TOKEN_TTL_SECONDS = 60 * 60;

/**
 * LEARN (claims): a "claim" is one fact the token states about the user.
 * OpenID Connect ties claims to scopes, so an app only learns what the user approved:
 *   openid   -> sub (always)
 *   email    -> email, email_verified
 *   profile  -> name, picture
 * The same rule feeds both the id_token and the /oauth/userinfo endpoint.
 */
export function userClaims(user, scopes) {
    const claims = { sub: user.id };

    if (scopes.includes("email")) {
        claims.email = user.email;
        claims.email_verified = user.emailVerified === true;
    }

    if (scopes.includes("profile")) {
        if (user.name) claims.name = user.name;
        if (user.avatarUrl) claims.picture = user.avatarUrl;
    }

    return claims;
}

/**
 * `at_hash` binds the id_token to the access token issued alongside it:
 * the left half of SHA-256(access_token), base64url (OIDC Core 3.1.3.6).
 */
export function accessTokenHash(accessToken) {
    const digest = createHash("sha256").update(accessToken).digest();
    return digest.subarray(0, digest.length / 2).toString("base64url");
}

/**
 * Builds and signs an id_token.
 *   iss    who issued it (this server's public address)
 *   sub    who it is about (our stable user id)
 *   aud    who it is for (the client's client_id); a token for app A is useless to app B
 *   exp    when it stops being valid
 *   nonce  echo of the value the client sent, proving the token answers THAT login
 */
export function issueIdToken({ user, client, scopes, nonce, accessToken }) {
    const { sub, ...profileClaims } = userClaims(user, scopes);

    return keyStore.signJwt(
        {
            ...profileClaims,
            ...(nonce ? { nonce } : {}),
            ...(accessToken ? { at_hash: accessTokenHash(accessToken) } : {}),
        },
        {
            issuer: env.PUBLIC_BASE_URL,
            audience: client.clientId,
            subject: sub,
            expiresInSeconds: ID_TOKEN_TTL_SECONDS,
        }
    );
}
