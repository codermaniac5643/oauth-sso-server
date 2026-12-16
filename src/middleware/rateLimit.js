import { rateLimit, ipKeyGenerator, MemoryStore } from "express-rate-limit";
import env from "../config/env.js";

/**
 * LEARN: rate limiting caps how fast one caller can hit an endpoint. It is the
 * main defence against password guessing, credential stuffing and token-endpoint
 * abuse. We count per client IP (and, for logins, per target email).
 *
 * `skipSuccessfulRequests` on login limiters means only FAILED attempts count, so
 * a legitimate user is never locked out by logging in successfully many times.
 *
 * Limits live in memory, which is correct for a single server process. With
 * several instances, use a shared store (Redis or Postgres) so counters add up.
 *
 * Disabled while running tests, except when a test sets RATE_LIMIT_IN_TEST=1.
 */
const enabled = env.NODE_ENV !== "test" || process.env.RATE_LIMIT_IN_TEST === "1";

const MINUTE = 60_000;

function respond(json) {
    return (req, res) => {
        if (json) {
            return res.status(429).json({
                error: "too_many_requests",
                error_description: "Too many requests. Try again later.",
            });
        }

        return res
            .status(429)
            .type("html")
            .send(
                "<!doctype html><html><head><meta charset=\"utf-8\"><title>Too many requests</title></head>" +
                "<body><h1>Too many requests</h1><p>Please wait a few minutes and try again.</p></body></html>"
            );
    };
}

export function createLimiter({
    windowMs,
    limit,
    json = false,
    skipSuccessfulRequests = false,
    keyGenerator = (req) => ipKeyGenerator(req.ip),
}) {
    return rateLimit({
        windowMs,
        limit,
        standardHeaders: "draft-7", // RateLimit-* headers and Retry-After
        legacyHeaders: false,
        skipSuccessfulRequests,
        keyGenerator,
        skip: () => !enabled,
        handler: respond(json),
        store: new MemoryStore(),
    });
}

// Failed password logins per IP.
export const loginIpLimiter = createLimiter({
    windowMs: 15 * MINUTE, limit: 10, skipSuccessfulRequests: true,
});

// Failed password logins against one email, from any IP: slows guessing spread over
// many IPs. The limit is deliberately higher than the per-IP one, because anyone can
// trigger it for someone else's email (a temporary lockout), so it must be hard to hit by accident.
export function createLoginAccountLimiter() {
    return createLimiter({
        windowMs: 60 * MINUTE,
        limit: 20,
        skipSuccessfulRequests: true,
        keyGenerator: (req) =>
            typeof req.body?.email === "string"
                ? `email:${req.body.email.trim().toLowerCase().slice(0, 254)}`
                : `ip:${ipKeyGenerator(req.ip)}`,
    });
}
export const loginAccountLimiter = createLoginAccountLimiter();

export const registerLimiter = createLimiter({ windowMs: 60 * MINUTE, limit: 10 });

// "Continue with Google/GitHub" start + callback.
export const socialLimiter = createLimiter({ windowMs: 10 * MINUTE, limit: 30 });

// /oauth/authorize (browser redirects from client apps).
export const authorizeLimiter = createLimiter({ windowMs: MINUTE, limit: 60 });

// /oauth/token and /oauth/revoke: machine-to-machine, JSON errors.
export const tokenLimiter = createLimiter({ windowMs: MINUTE, limit: 120, json: true });

// Wrong admin API key guesses.
export const adminLimiter = createLimiter({
    windowMs: 15 * MINUTE, limit: 10, json: true, skipSuccessfulRequests: true,
});

// Emails we send (verification, password reset). Per IP, and per target address so
// nobody can use us to flood a victim's inbox.
export const emailIpLimiter = createLimiter({ windowMs: 60 * MINUTE, limit: 10 });
export const emailTargetLimiter = createLimiter({
    windowMs: 60 * MINUTE,
    limit: 3,
    keyGenerator: (req) =>
        typeof req.body?.email === "string"
            ? `email:${req.body.email.trim().toLowerCase().slice(0, 254)}`
            : `ip:${ipKeyGenerator(req.ip)}`,
});

// Wrong two-step codes per IP (successful ones do not count).
export const mfaLimiter = createLimiter({ windowMs: 15 * MINUTE, limit: 15, skipSuccessfulRequests: true });
