import { createHash } from "node:crypto";

/**
 * LEARN: Why do we hash tokens before storing them?
 * An access token, refresh token or authorization code is a "bearer" credential:
 * whoever holds the string can use it. If the database leaks and we stored raw
 * tokens, attackers could use them immediately. We store only SHA-256(token).
 * On each request we hash what the client sent and look that hash up.
 * (SHA-256 is fine here because tokens are 256 bits of randomness; passwords
 * and client secrets are low-entropy, so they use slow salted scrypt instead.)
 */
export function sha256Hex(value) {
    return createHash("sha256").update(value).digest("hex");
}
