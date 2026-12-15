import { randomBytes } from "node:crypto";

/** Thrown when an upstream provider misbehaves; shown to users only as a generic error. */
export class ProviderError extends Error {
    constructor(message) {
        super(message);
        this.name = "ProviderError";
    }
}

/**
 * Random values for one login attempt (kept in the server session):
 *   state         binds the callback to the browser that started it
 *   nonce         (OIDC providers only) bound into the id_token
 *   codeVerifier  PKCE secret for the code exchange
 */
export function generateSocialSecrets() {
    return {
        state: randomBytes(32).toString("base64url"),
        nonce: randomBytes(32).toString("base64url"),
        codeVerifier: randomBytes(32).toString("base64url"),
    };
}
