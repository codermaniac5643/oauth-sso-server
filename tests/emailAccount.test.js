/**
 * Email verification and password reset (Phase 8).
 * Mail is captured in the in-memory outbox (test mode of email.service.js).
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { outbox } from "../src/services/email.service.js";
import { PURPOSE_RESET, consumeEmailToken, createEmailToken } from "../src/services/emailToken.service.js";

const suffix = randomBytes(5).toString("hex");
const EMAIL = `mail-${suffix}@example.test`;
const PASSWORD = "the original password 1";
const NEW_PASSWORD = "a brand new password 2";
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];
const tokenFrom = (text) => /token=([A-Za-z0-9_-]+)/.exec(text)[1];
const lastMailTo = (to) => [...outbox].reverse().find((m) => m.to === to);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForMail(to, count) {
    for (let i = 0; i < 50; i++) {
        if (outbox.filter((m) => m.to === to).length >= count) return lastMailTo(to);
        await sleep(20);
    }
    throw new Error(`no mail #${count} for ${to}`);
}

async function login(email, password) {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email, password });
    return { agent, res };
}

before(async () => {
    const agent = request.agent(app);
    const page = await agent.get("/auth/register");
    const reg = await agent.post("/auth/register").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password: PASSWORD });
    assert.equal(reg.status, 303);
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: EMAIL } });
    await prisma.$disconnect();
});

test("registration sends a verification mail; GET shows a page, POST verifies once", async () => {
    const mail = await waitForMail(EMAIL, 1);
    assert.match(mail.subject, /Confirm/);
    const token = tokenFrom(mail.text);

    // Opening the link (as a mail scanner would) must not verify anything.
    const peek = await request(app).get(`/auth/verify-email?token=${token}`);
    assert.equal(peek.status, 200);
    assert.equal((await prisma.user.findUnique({ where: { email: EMAIL } })).emailVerified, false);

    const agent = request.agent(app);
    const page = await agent.get(`/auth/verify-email?token=${token}`);
    const done = await agent.post("/auth/verify-email").type("form")
        .send({ _csrf: csrfFrom(page.text), token });
    assert.equal(done.status, 200);
    assert.equal((await prisma.user.findUnique({ where: { email: EMAIL } })).emailVerified, true);

    const again = await agent.post("/auth/verify-email").type("form")
        .send({ _csrf: csrfFrom(page.text), token });
    assert.equal(again.status, 400); // single use
});

test("forgot password: same answer for unknown emails, and no mail is sent for them", async () => {
    const before = outbox.length;
    const agent = request.agent(app);
    const page = await agent.get("/auth/forgot-password");
    const known = await agent.post("/auth/forgot-password").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL });
    const unknown = await agent.post("/auth/forgot-password").type("form")
        .send({ _csrf: csrfFrom(page.text), email: `nobody-${suffix}@example.test` });
    assert.equal(known.status, 200);
    assert.equal(known.text, unknown.text);
    await waitForMail(EMAIL, 2);
    await sleep(100);
    assert.equal(outbox.length - before, 1);
});

test("password reset: weak password keeps the link, success cuts off old sessions and tokens", async () => {
    const mail = await waitForMail(EMAIL, 2);
    assert.match(mail.subject, /Reset/);
    const token = tokenFrom(mail.text);

    // A session and an app token that existed before the reset.
    const { agent: oldSession, res: loginRes } = await login(EMAIL, PASSWORD);
    assert.equal(loginRes.status, 200);
    const user = await prisma.user.findUnique({ where: { email: EMAIL } });
    const client = await prisma.oAuthClient.create({
        data: { clientId: `c-${suffix}`, name: "x", redirectUris: ["http://localhost:1/cb"], grantTypes: [], scopes: [] },
    });
    const access = randomBytes(16).toString("hex");
    await prisma.accessToken.create({
        data: {
            tokenHash: createHash("sha256").update(access).digest("hex"),
            userId: user.id, oauthClientId: client.id, scopes: [],
            expiresAt: new Date(Date.now() + 3600_000),
        },
    });

    const agent = request.agent(app);
    const form = await agent.get(`/auth/reset-password?token=${token}`);
    assert.equal(form.status, 200);

    const weak = await agent.post("/auth/reset-password").type("form")
        .send({ _csrf: csrfFrom(form.text), token, password: "short" });
    assert.equal(weak.status, 400);

    const ok = await agent.post("/auth/reset-password").type("form")
        .send({ _csrf: csrfFrom(form.text), token, password: NEW_PASSWORD });
    assert.equal(ok.status, 200);

    // Old password stops working, new one works.
    assert.equal((await login(EMAIL, PASSWORD)).res.status, 401);
    assert.equal((await login(EMAIL, NEW_PASSWORD)).res.status, 200);

    // Previously logged-in browser session is gone.
    const account = await oldSession.get("/auth/account");
    assert.equal(account.status, 303);

    // Old app token is revoked.
    const tokenRow = await prisma.accessToken.findFirst({ where: { userId: user.id } });
    assert.ok(tokenRow.revokedAt);
    await prisma.oAuthClient.delete({ where: { id: client.id } });

    // The link is single use.
    const reuse = await agent.post("/auth/reset-password").type("form")
        .send({ _csrf: csrfFrom(form.text), token, password: "another password 33" });
    assert.equal(reuse.status, 400);
});

test("expired and forged reset links are rejected", async () => {
    const forged = await request(app).get(`/auth/reset-password?token=${randomBytes(32).toString("base64url")}`);
    assert.equal(forged.status, 400);

    await prisma.emailToken.updateMany({
        where: { user: { email: EMAIL } }, data: { expiresAt: new Date(Date.now() - 1000), usedAt: null },
    });
    const agent = request.agent(app);
    const page = await agent.get("/auth/forgot-password");
    await agent.post("/auth/forgot-password").type("form").send({ _csrf: csrfFrom(page.text), email: EMAIL });
    const mail = await waitForMail(EMAIL, 3);
    const token = tokenFrom(mail.text);
    await prisma.emailToken.updateMany({
        where: { user: { email: EMAIL }, purpose: "reset_password", usedAt: null },
        data: { expiresAt: new Date(Date.now() - 1000) },
    });
    assert.equal((await request(app).get(`/auth/reset-password?token=${token}`)).status, 400);
});

test("a verification link for an address the user has since changed does not verify", async () => {
    const user = await prisma.user.findUnique({ where: { email: EMAIL } });
    await prisma.user.update({ where: { id: user.id }, data: { emailVerified: false } });

    const agent = request.agent(app);
    const { agent: loggedIn } = await login(EMAIL, NEW_PASSWORD);
    const account = await loggedIn.get("/auth/account");
    const send = await loggedIn.post("/auth/verify-email/send").type("form")
        .send({ _csrf: csrfFrom(account.text) });
    assert.equal(send.status, 303);
    const mail = await waitForMail(EMAIL, 4);
    const token = tokenFrom(mail.text);

    await prisma.emailToken.updateMany({ where: { tokenHash: createHash("sha256").update(token).digest("hex") }, data: { email: "old-address@example.test" } });
    const page = await agent.get(`/auth/verify-email?token=${token}`);
    const done = await agent.post("/auth/verify-email").type("form").send({ _csrf: csrfFrom(page.text), token });
    assert.equal(done.status, 400);
    assert.equal((await prisma.user.findUnique({ where: { email: EMAIL } })).emailVerified, false);
});

test("two simultaneous uses of one token: exactly one wins", async () => {
    const user = await prisma.user.findUnique({ where: { email: EMAIL } });
    const raw = await createEmailToken(user, PURPOSE_RESET);
    const results = await Promise.all(Array.from({ length: 5 }, () => consumeEmailToken(raw, PURPOSE_RESET)));
    assert.equal(results.filter(Boolean).length, 1);
});
