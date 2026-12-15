import { createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
    calculateJwkThumbprint,
    exportPKCS8,
    generateKeyPair,
    importPKCS8,
    SignJWT,
} from "jose";
import env from "./env.js";

/**
 * LEARN (why signing keys exist): an id_token is a signed message saying "this is user X".
 * Other projects must be able to CHECK that we really wrote it, without calling us.
 * So we hold a PRIVATE key (never leaves this server) and publish the matching PUBLIC key
 * at /oauth/jwks. Anyone can verify a signature with the public key, but only we can make one.
 *
 *   private key  --signs-->  id_token  --verified with-->  public key (published, JWKS)
 *
 * `kid` ("key id") labels which key signed a token, which is what makes ROTATION possible:
 * publish the new key, keep the old public key listed until old tokens have expired.
 *
 * Rotation procedure:
 *   1. Generate a new key:  npm run keys:generate
 *   2. Put the OLD key's public JWK into OIDC_RETIRED_PUBLIC_KEYS (a JSON array)
 *   3. Put the NEW private key into OIDC_SIGNING_KEY and restart.
 *   4. After at least one id_token lifetime (1 hour) you may drop the retired entry.
 */
const ALG = "RS256";
const MIN_MODULUS_BITS = 2048;

function normalisePem(value) {
    // Environment variables often hold PEM with literal "\n" instead of line breaks.
    return value.replace(/\\n/g, "\n").trim();
}

function publicJwkFromPrivatePem(pem) {
    const jwk = createPublicKey(createPrivateKey(pem)).export({ format: "jwk" });
    return { kty: jwk.kty, n: jwk.n, e: jwk.e };
}

/**
 * Builds the key store from a PEM string. Exported so tests can exercise rotation
 * without touching environment variables.
 */
export async function createKeyStore({ privatePem, retiredPublicJwks = [] }) {
    const publicJwk = publicJwkFromPrivatePem(privatePem);

    // `n` is base64url of the modulus: 4 characters per 3 bytes.
    const modulusBits = Math.floor((publicJwk.n.length * 6) / 8) * 8;

    if (publicJwk.kty !== "RSA" || modulusBits < MIN_MODULUS_BITS) {
        throw new Error(`OIDC signing key must be RSA with at least ${MIN_MODULUS_BITS} bits`);
    }

    const kid = await calculateJwkThumbprint(publicJwk); // RFC 7638: stable id derived from the key itself
    const privateKey = await importPKCS8(privatePem, ALG);

    const retired = [];

    for (const jwk of retiredPublicJwks) {
        if (!jwk || jwk.kty !== "RSA" || !jwk.n || !jwk.e) {
            throw new Error("OIDC_RETIRED_PUBLIC_KEYS must be a JSON array of RSA public JWKs");
        }

        const retiredKid = jwk.kid || (await calculateJwkThumbprint({ kty: jwk.kty, n: jwk.n, e: jwk.e }));

        if (retiredKid !== kid) {
            retired.push({ kty: "RSA", n: jwk.n, e: jwk.e, kid: retiredKid, use: "sig", alg: ALG });
        }
    }

    return {
        kid,
        alg: ALG,

        /** Public keys for GET /oauth/jwks: the current one first, then retired ones. */
        publicJwks() {
            return [{ ...publicJwk, kid, use: "sig", alg: ALG }, ...retired];
        },

        /** Signs a JWT with the current key. */
        signJwt(claims, { issuer, audience, subject, expiresInSeconds }) {
            return new SignJWT(claims)
                .setProtectedHeader({ alg: ALG, kid, typ: "JWT" })
                .setIssuer(issuer)
                .setAudience(audience)
                .setSubject(subject)
                .setIssuedAt()
                .setExpirationTime(`${expiresInSeconds}s`)
                .sign(privateKey);
        },
    };
}

/** Generates a fresh PKCS8 PEM (used by the dev fallback, tests and `npm run keys:generate`). */
export async function generateSigningKeyPem() {
    const { privateKey } = await generateKeyPair(ALG, { extractable: true, modulusLength: 3072 });
    return exportPKCS8(privateKey);
}

const here = dirname(fileURLToPath(import.meta.url));
const DEV_KEY_PATH = join(here, "..", "..", ".keys", "oidc-dev-signing-key.pem");

async function loadPem() {
    if (process.env.OIDC_SIGNING_KEY) {
        return normalisePem(process.env.OIDC_SIGNING_KEY);
    }

    if (env.isProduction) {
        // A key that silently changes on every restart, or differs between servers,
        // would make every previously issued id_token unverifiable.
        throw new Error("OIDC_SIGNING_KEY is required in production (generate one with: npm run keys:generate)");
    }

    if (env.NODE_ENV === "test") {
        return generateSigningKeyPem(); // throwaway: tests must not depend on files
    }

    // Development convenience: create once, keep in a git-ignored file so
    // restarts (and `nodemon`) keep issuing tokens the same key can verify.
    if (!existsSync(DEV_KEY_PATH)) {
        mkdirSync(dirname(DEV_KEY_PATH), { recursive: true });
        writeFileSync(DEV_KEY_PATH, await generateSigningKeyPem(), { mode: 0o600 });
        console.log("[oidc] generated a development signing key in .keys/ (git-ignored)");
    }

    return readFileSync(DEV_KEY_PATH, "utf8").trim();
}

function loadRetired() {
    if (!process.env.OIDC_RETIRED_PUBLIC_KEYS) return [];

    try {
        const parsed = JSON.parse(process.env.OIDC_RETIRED_PUBLIC_KEYS);
        if (!Array.isArray(parsed)) throw new Error("not an array");
        return parsed;
    } catch {
        throw new Error("OIDC_RETIRED_PUBLIC_KEYS must be a JSON array of public JWKs");
    }
}

const keyStore = await createKeyStore({
    privatePem: await loadPem(),
    retiredPublicJwks: loadRetired(),
});

export default keyStore;
