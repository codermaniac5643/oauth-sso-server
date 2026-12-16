import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * LEARN: TOTP (RFC 6238), the "6-digit code from an authenticator app".
 *   1. Server and phone share a random secret ONCE (the QR code carries it).
 *   2. Every 30 seconds both compute  HMAC-SHA1(secret, current-30s-slot-number)
 *      and turn the result into 6 digits. Same secret + same clock = same code.
 *   3. The server accepts the previous/next slot too (clocks drift a little).
 * Nothing is sent to the phone; the code is never transmitted until you type it.
 */
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // base32, what authenticator apps expect
export const STEP_SECONDS = 30;
export const DIGITS = 6;

export function base32Encode(buffer) {
    let bits = 0, value = 0, out = "";

    for (const byte of buffer) {
        value = (value << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            out += ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }

    if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
    return out;
}

export function base32Decode(text) {
    let bits = 0, value = 0;
    const bytes = [];

    for (const char of text.toUpperCase().replace(/[\s=-]/g, "")) {
        const index = ALPHABET.indexOf(char);
        if (index < 0) throw new Error("invalid base32");
        value = (value << 5) | index;
        bits += 5;
        if (bits >= 8) {
            bytes.push((value >>> (bits - 8)) & 255);
            bits -= 8;
        }
    }

    return Buffer.from(bytes);
}

export function generateSecret() {
    return base32Encode(randomBytes(20)); // 160 bits, the size the RFC recommends
}

export function codeForStep(secret, step, digits = DIGITS) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));

    const hmac = createHmac("sha1", base32Decode(secret)).update(counter).digest();
    const offset = hmac[hmac.length - 1] & 15;
    const binary = hmac.readUInt32BE(offset) & 0x7fffffff;

    return String(binary % 10 ** digits).padStart(digits, "0");
}

/** Returns the matching time-step number, or null. `window` = how many steps either side. */
export function verifyTotp(secret, input, { now = Date.now(), window = 1 } = {}) {
    const code = String(input ?? "").replace(/\s/g, "");
    if (!/^\d{6}$/.test(code)) return null;

    const current = Math.floor(now / 1000 / STEP_SECONDS);
    let match = null;

    // Check every slot (no early exit) so timing does not reveal which one matched.
    for (let step = current - window; step <= current + window; step++) {
        const expected = Buffer.from(codeForStep(secret, step));
        if (timingSafeEqual(expected, Buffer.from(code))) match = step;
    }

    return match;
}

export function otpauthUri({ secret, account, issuer }) {
    const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
    const query = new URLSearchParams({ secret, issuer, algorithm: "SHA1", digits: "6", period: "30" });
    return `otpauth://totp/${label}?${query}`;
}
