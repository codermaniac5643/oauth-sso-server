import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

/**
 * LEARN: a TOTP secret must be READ back later (to compute codes), so unlike a
 * password it cannot be hashed. Instead it is ENCRYPTED at rest with AES-256-GCM:
 * a database leak alone then reveals nothing. GCM also detects tampering.
 * The key comes from MFA_ENCRYPTION_KEY (64 hex chars). In development/tests it
 * falls back to a key derived from SESSION_SECRET; production requires the real one.
 */
function getKey() {
    const configured = process.env.MFA_ENCRYPTION_KEY;

    if (configured) {
        if (!/^[0-9a-f]{64}$/i.test(configured)) {
            throw new Error("MFA_ENCRYPTION_KEY must be 64 hex characters (openssl rand -hex 32)");
        }
        return Buffer.from(configured, "hex");
    }

    if (process.env.NODE_ENV === "production") {
        throw new Error("MFA_ENCRYPTION_KEY is required in production");
    }

    return createHash("sha256").update(`mfa:${process.env.SESSION_SECRET}`).digest();
}

export function encryptSecret(plaintext) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", getKey(), iv);
    const data = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    return `v1.${iv.toString("base64url")}.${cipher.getAuthTag().toString("base64url")}.${data.toString("base64url")}`;
}

export function decryptSecret(stored) {
    const [version, iv, tag, data] = String(stored).split(".");
    if (version !== "v1" || !iv || !tag || !data) throw new Error("bad encrypted value");

    const decipher = createDecipheriv("aes-256-gcm", getKey(), Buffer.from(iv, "base64url"));
    decipher.setAuthTag(Buffer.from(tag, "base64url"));
    return Buffer.concat([decipher.update(Buffer.from(data, "base64url")), decipher.final()]).toString("utf8");
}
