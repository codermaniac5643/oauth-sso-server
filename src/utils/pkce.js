import { createHash, timingSafeEqual } from "node:crypto";

/**
 * LEARN (PKCE, RFC 7636): At /authorize the client sends
 *     code_challenge = BASE64URL(SHA256(code_verifier))
 * and keeps the random code_verifier secret. At /token it reveals the verifier.
 * We re-hash it and compare. A thief who intercepted only the authorization code
 * cannot redeem it because they never saw the verifier.
 *
 * The verifier must be 43-128 chars from the "unreserved" set (RFC 7636 §4.1).
 */
const VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

export function isValidCodeVerifier(verifier) {
    return typeof verifier === "string" && VERIFIER_PATTERN.test(verifier);
}

export function verifyPkce(verifier, challenge) {
    if (!isValidCodeVerifier(verifier) || typeof challenge !== "string") {
        return false;
    }

    const calculated = Buffer.from(
        createHash("sha256").update(verifier).digest("base64url")
    );
    const expected = Buffer.from(challenge);

    return calculated.length === expected.length && timingSafeEqual(calculated, expected);
}
