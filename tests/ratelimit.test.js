/**
 * Phase 5: rate limiting. Limiters are normally switched off under test; this file
 * turns them on BEFORE the app loads. Counters live in memory per process, so the
 * tests in this file share them and run in order.
 */
process.env.RATE_LIMIT_IN_TEST = "1";

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import express from "express";
import request from "supertest";

const { default: app } = await import("../src/app.js");
const { default: prisma } = await import("../src/config/prisma.js");
const { hashPassword } = await import("../src/services/password.service.js");
const { createLoginAccountLimiter } = await import("../src/middleware/rateLimit.js");
const { setProviderForTesting } = await import("../src/providers/index.js");
const { createGoogleProvider } = await import("../src/providers/google.js");

const suffix = randomBytes(5).toString("hex");
const DOMAIN = `@rl-${suffix}.test`;
const EMAIL = `limited${DOMAIN}`;
const PASSWORD = "the right password 123";
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];

await prisma.user.create({ data: { email: EMAIL, passwordHash: await hashPassword(PASSWORD) } });

setProviderForTesting("google", createGoogleProvider({
    clientId: "x.apps.googleusercontent.com", clientSecret: "s",
    redirectUri: "http://localhost:3000/auth/google/callback",
    getKey: async () => { throw new Error("not used"); },
}));

after(async () => {
    await prisma.user.deleteMany({ where: { email: { endsWith: DOMAIN } } });
    await prisma.$disconnect();
});

async function login(password) {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    return agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password });
}

test("successful logins are NOT counted against the limit", async () => {
    for (let i = 0; i < 12; i++) {
        assert.equal((await login(PASSWORD)).status, 200, `login ${i + 1}`);
    }
});

test("login: after 10 FAILED attempts from one IP, further attempts get 429 with Retry-After", async () => {
    for (let i = 0; i < 10; i++) {
        assert.equal((await login("wrong password 000")).status, 401, `attempt ${i + 1}`);
    }

    const blocked = await login("wrong password 000");
    assert.equal(blocked.status, 429);
    assert.ok(Number(blocked.headers["retry-after"]) > 0);
    assert.match(blocked.headers["ratelimit"] ?? "", /remaining=0/);
    assert.match(blocked.text, /Too many requests/);

    // While blocked, even the CORRECT password is refused: that is what stops guessing.
    assert.equal((await login(PASSWORD)).status, 429);
});

test("ordinary page views are not rate limited", async () => {
    for (let i = 0; i < 40; i++) {
        assert.equal((await request(app).get("/auth/login")).status, 200);
    }
});

test("social login start is limited to 30 per 10 minutes, with a friendly page", async () => {
    for (let i = 0; i < 30; i++) {
        assert.equal((await request(app).get("/auth/google")).status, 303, `start ${i + 1}`);
    }
    const blocked = await request(app).get("/auth/google");
    assert.equal(blocked.status, 429);
    assert.match(blocked.text, /Too many requests/);
});

test("token endpoint: 120 requests per minute, then a JSON 429", async () => {
    for (let i = 0; i < 120; i++) {
        const res = await request(app).post("/oauth/token").type("form").send({ grant_type: "nope" });
        assert.equal(res.status, 400);
    }
    const blocked = await request(app).post("/oauth/token").type("form").send({ grant_type: "nope" });
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error, "too_many_requests");
    assert.ok(blocked.headers["retry-after"]);

    // /oauth/revoke shares the same budget, so it is not a way around the limit.
    const revoke = await request(app).post("/oauth/revoke").type("form").send({ token: "x" });
    assert.equal(revoke.status, 429);
});

test("registration: 10 per hour per IP", async () => {
    const agent = request.agent(app);
    const page = await agent.get("/auth/register");
    const csrf = csrfFrom(page.text);

    let last;
    for (let i = 0; i < 10; i++) {
        last = await agent.post("/auth/register").type("form")
            .send({ _csrf: csrf, email: `reg${i}${DOMAIN}`, password: "a long enough password" });
        assert.notEqual(last.status, 429, `attempt ${i + 1}`);
    }
    assert.equal((await agent.post("/auth/register").type("form")
        .send({ _csrf: csrf, email: `reg-x${DOMAIN}`, password: "a long enough password" })).status, 429);
});

test("admin API: 10 wrong keys then blocked, even for the right key", async () => {
    for (let i = 0; i < 10; i++) {
        const res = await request(app).post("/api/oauth/clients").set("x-admin-api-key", "wrong").send({});
        assert.equal(res.status, 401, `guess ${i + 1}`);
    }
    const blocked = await request(app).post("/api/oauth/clients")
        .set("x-admin-api-key", process.env.ADMIN_API_KEY).send({});
    assert.equal(blocked.status, 429);
    assert.equal(blocked.body.error, "too_many_requests");
});

test("per-email limiter: guessing one account from MANY IPs is still capped (20 failures/hour)", async () => {
    // A tiny app with `trust proxy` so each request can claim a different client IP.
    const mini = express();
    mini.set("trust proxy", 1);
    mini.use(express.urlencoded({ extended: false }));
    mini.post("/login", createLoginAccountLimiter(), (_req, res) => res.status(401).end());

    const attempt = (email, ip) =>
        request(mini).post("/login").set("X-Forwarded-For", ip).type("form").send({ email, password: "x" });

    for (let i = 0; i < 20; i++) {
        assert.equal((await attempt("Victim@Example.test", `10.0.0.${i + 1}`)).status, 401, `attempt ${i + 1}`);
    }
    // 21st attempt from yet another IP, and with different letter case: same account, blocked.
    assert.equal((await attempt("victim@example.test", "10.0.9.9")).status, 429);
    // Other accounts are unaffected.
    assert.equal((await attempt("someone-else@example.test", "10.0.9.9")).status, 401);
});
