/**
 * Unlinking a sign-in method (Phase 8): allowed only when another way in remains.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { hashPassword } from "../src/services/password.service.js";
import { IdentityError, unlinkIdentity } from "../src/services/identity.service.js";

const suffix = randomBytes(5).toString("hex");
const PASSWORD = "a long enough password 123";
const emails = [];
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];

async function makeUser(label, { password, providers }) {
    const email = `unlink-${label}-${suffix}@example.test`;
    emails.push(email);
    return prisma.user.create({
        data: {
            email,
            passwordHash: password ? await hashPassword(PASSWORD) : null,
            identities: {
                create: providers.map((provider) => ({
                    provider, providerUserId: `${provider}-${label}-${suffix}`, email,
                })),
            },
        },
    });
}

after(async () => {
    await prisma.user.deleteMany({ where: { email: { in: emails } } });
    await prisma.$disconnect();
});

test("cannot unlink the only sign-in method", async () => {
    const user = await makeUser("only", { password: false, providers: ["google"] });
    await assert.rejects(unlinkIdentity(user.id, "google"),
        (error) => error instanceof IdentityError && error.status === 409);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: user.id } }), 1);
});

test("can unlink when another provider remains, but not the last one", async () => {
    const user = await makeUser("two", { password: false, providers: ["google", "github"] });
    await unlinkIdentity(user.id, "github");
    await assert.rejects(unlinkIdentity(user.id, "google"), IdentityError);
    await assert.rejects(unlinkIdentity(user.id, "github"),
        (error) => error.status === 404);
});

test("two simultaneous unlinks cannot remove both methods", async () => {
    const user = await makeUser("race", { password: false, providers: ["google", "github"] });
    const results = await Promise.allSettled([
        unlinkIdentity(user.id, "google"),
        unlinkIdentity(user.id, "github"),
    ]);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: user.id } }), 1,
        JSON.stringify(results.map((r) => r.status)));
});

test("account page: unlink needs login and CSRF, works with a password", async () => {
    const user = await makeUser("web", { password: true, providers: ["github"] });

    assert.equal((await request(app).post("/auth/unlink/github")).status, 303); // not logged in

    const agent = request.agent(app);
    const login = await agent.get("/auth/login");
    await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(login.text), email: user.email, password: PASSWORD });

    const noCsrf = await agent.post("/auth/unlink/github").type("form").send({});
    assert.equal(noCsrf.status, 403);

    const page = await agent.get("/auth/account");
    assert.match(page.text, /Unlink/);
    const done = await agent.post("/auth/unlink/github").type("form")
        .send({ _csrf: csrfFrom(page.text) });
    assert.equal(done.status, 303);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: user.id } }), 0);
});
