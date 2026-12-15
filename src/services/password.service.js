import {
    randomBytes,
    scrypt as scryptCallback,
    timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCallback);

/**
 * LEARN: password hashing must be SLOW and memory-hungry on purpose, so an attacker
 * who steals the database can only try a few guesses per second per CPU.
 * scrypt has three cost knobs: N (CPU/memory), r (block size), p (parallelism).
 * Computers get faster, so the cost must be raisable later WITHOUT locking anyone out.
 * That is why each stored hash records the parameters it was made with:
 *
 *   v2:      scrypt$N$r$p$saltHex$keyHex     (current)
 *   legacy:  saltHex:keyHex                  (N=16384, r=8, p=1, from Phase 4 and earlier)
 *
 * After a successful login with an old-parameter hash we silently re-hash the password
 * (we only have the plaintext at that moment) with the current parameters.
 *
 * Current cost follows OWASP's scrypt recommendation (N=2^16, r=8, p=2), about 64 MB
 * of memory and ~0.1-0.2 s per hash.
 */
const CURRENT = { N: 2 ** 16, r: 8, p: 2 };
const LEGACY = { N: 2 ** 14, r: 8, p: 1 };
const KEY_LENGTH = 64;
const MAX_MEMORY = 256 * 1024 * 1024; // scrypt refuses > 32 MB unless told otherwise

function derive(password, salt, { N, r, p }) {
    return scrypt(password, salt, KEY_LENGTH, { N, r, p, maxmem: MAX_MEMORY });
}

/** Returns { params, salt, keyHex } or null if the stored value is not a hash we understand. */
function parseStoredHash(stored) {
    if (typeof stored !== "string") return null;

    if (stored.startsWith("scrypt$")) {
        const [, n, r, p, salt, keyHex] = stored.split("$");
        const params = { N: Number(n), r: Number(r), p: Number(p) };

        if (
            !salt || !/^[a-f0-9]{128}$/i.test(keyHex ?? "") ||
            // Sanity bounds: never let a corrupted row make us allocate gigabytes.
            !Number.isInteger(Math.log2(params.N)) || params.N < 2 ** 14 || params.N > 2 ** 18 ||
            !Number.isInteger(params.r) || params.r < 1 || params.r > 16 ||
            !Number.isInteger(params.p) || params.p < 1 || params.p > 8
        ) {
            return null;
        }

        return { params, salt, keyHex };
    }

    const [salt, keyHex, extra] = stored.split(":");

    if (!salt || extra !== undefined || !/^[a-f0-9]{128}$/i.test(keyHex ?? "")) {
        return null;
    }

    return { params: LEGACY, salt, keyHex };
}

export async function hashPassword(password) {
    const salt = randomBytes(16).toString("hex");
    const key = await derive(password, salt, CURRENT);

    return `scrypt$${CURRENT.N}$${CURRENT.r}$${CURRENT.p}$${salt}$${key.toString("hex")}`;
}

export async function verifyPassword(password, storedHash) {
    // LEARN: users who signed up only with Google/GitHub have passwordHash = null.
    // They simply cannot log in with a password, which must be "false", not a crash.
    if (typeof password !== "string") return false;

    const parsed = parseStoredHash(storedHash);
    if (!parsed) return false;

    const expected = Buffer.from(parsed.keyHex, "hex");
    const actual = await derive(password, parsed.salt, parsed.params);

    return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/** True when the stored hash uses weaker parameters than we use today (or the old format). */
export function passwordNeedsRehash(storedHash) {
    const parsed = parseStoredHash(storedHash);
    if (!parsed) return false;

    const { params } = parsed;
    return params.N !== CURRENT.N || params.r !== CURRENT.r || params.p !== CURRENT.p;
}

/**
 * LEARN (timing attacks): if "no such user" returned instantly while "wrong password"
 * took 150 ms, an attacker could measure the difference and learn which emails have
 * accounts. So when there is nothing to compare against (unknown email, or a
 * social-only user without a password) we still perform one full scrypt run against
 * a throwaway hash, making every failed login take about the same time.
 */
const DUMMY_HASH = await hashPassword(randomBytes(16).toString("hex"));

export async function verifyLoginPassword(password, storedHash) {
    if (parseStoredHash(storedHash)) {
        return verifyPassword(password, storedHash);
    }

    await verifyPassword(typeof password === "string" ? password : "", DUMMY_HASH);
    return false;
}
