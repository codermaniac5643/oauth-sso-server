/**
 * Phase 2: tests for the new schema (social-login-ready users, external
 * identities, disabled clients). Uses random names and cleans up afterwards.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { registerOAuthClient } from "../src/services/oauthClient.service.js";

const suffix = randomBytes(6).toString("hex");
const SOCIAL_EMAIL = `social-${suffix}@example.test`;
const REDIRECT = "http://localhost:4000/callback";
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];

let socialUser;
let clientRecord;
let clientSecret;

before(async () => {
    // A user created the way Google/GitHub login will create one: no password.
    socialUser = await prisma.user.create({
        data: { email: SOCIAL_EMAIL, passwordHash: null, name: "Social User", emailVerified: true },
    });
    const reg = await registerOAuthClient({
        name: `Schema Test ${suffix}`, redirectUris: [REDIRECT],
        grantTypes: ["authorization_code", "refresh_token"], scopes: ["openid"],
    });
    clientRecord = reg.client;
    clientSecret = reg.clientSecret;
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: SOCIAL_EMAIL } });
    await prisma.oAuthClient.deleteMany({ where: { id: clientRecord.id } });
    await prisma.$disconnect();
});

test("new columns have safe defaults", async () => {
    const user = await prisma.user.create({
        data: { email: `defaults-${suffix}@example.test`, passwordHash: "x:y" },
    });
    assert.equal(user.emailVerified, false, "email is unverified until proven");
    assert.equal(user.name, null);

    const client = await prisma.oAuthClient.findUnique({ where: { id: clientRecord.id } });
    assert.equal(client.isFirstParty, false);
    assert.deepEqual(client.allowedProviders, []);
    assert.equal(client.disabledAt, null);

    await prisma.user.delete({ where: { id: user.id } });
});

test("a user without a password cannot password-login (401, not a crash)", async () => {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email: SOCIAL_EMAIL, password: "anything at all 123" });
    assert.equal(res.status, 401);
});

test("ExternalIdentity: unique per (provider, providerUserId) and cascades on user delete", async () => {
    const data = {
        userId: socialUser.id, provider: "github", providerUserId: `gh-${suffix}`,
        email: SOCIAL_EMAIL, emailVerified: true,
    };
    await prisma.externalIdentity.create({ data });

    // The same GitHub account cannot be attached twice (even to another user).
    const other = await prisma.user.create({
        data: { email: `other-${suffix}@example.test`, passwordHash: null },
    });
    await assert.rejects(
        prisma.externalIdentity.create({ data: { ...data, userId: other.id } }),
        (error) => error.code === "P2002"
    );

    // Same provider id under a DIFFERENT provider is fine.
    await prisma.externalIdentity.create({ data: { ...data, provider: "google" } });

    // Deleting the user deletes its identities.
    await prisma.user.delete({ where: { id: socialUser.id } });
    const left = await prisma.externalIdentity.count({ where: { userId: socialUser.id } });
    assert.equal(left, 0);
    await prisma.user.delete({ where: { id: other.id } });
});

test("a disabled client is rejected at /authorize and /token", async () => {
    await prisma.oAuthClient.update({
        where: { id: clientRecord.id }, data: { disabledAt: new Date() },
    });

    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");

    const authz = await request(app).get("/oauth/authorize").query({
        response_type: "code", client_id: clientRecord.clientId, redirect_uri: REDIRECT,
        scope: "openid", state: "s", code_challenge: challenge, code_challenge_method: "S256",
    });
    assert.equal(authz.status, 400);
    assert.equal(authz.body.error, "invalid_client");

    const token = await request(app).post("/oauth/token")
        .auth(clientRecord.clientId, clientSecret).type("form")
        .send({ grant_type: "refresh_token", refresh_token: "x" });
    assert.equal(token.status, 401);
    assert.equal(token.body.error, "invalid_client");
});
