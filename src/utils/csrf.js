import { randomBytes, timingSafeEqual } from "node:crypto";

export function getCsrfToken(req) {
    if (!req.session.csrfToken) {
        req.session.csrfToken = randomBytes(32).toString("hex");
    }

    return req.session.csrfToken;
}

export function isValidCsrfToken(req, token) {
    const expected = req.session.csrfToken;

    if (typeof token !== "string" || typeof expected !== "string") {
        return false;
    }

    const a = Buffer.from(expected);
    const b = Buffer.from(token);

    return a.length === b.length && timingSafeEqual(a, b);
}