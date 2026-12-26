/**
 * A client may name the sign-in method it wants on /oauth/authorize (provider=github or google),
 * so the person skips the login page. Only an enabled provider is honoured, and the client's
 * allowedProviders rule is still applied by /auth/:provider. Nothing contacts GitHub or Google.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { setProviderForTesting } from "../src/providers/index.js";
import { createGithubProvider } from "../src/providers/github.js";

const REDIRECT = "http://localhost:4000/callback";
const createdIds = [];

before(() => {
    setProviderForTesting("google", null);   // this file runs in its own process: make "not enabled" certain
    setProviderForTesting("github", createGithubProvider({
        clientId: "gh-client-id", clientSecret: "gh-secret",
        redirectUri: "http://localhost:3000/auth/github/callback",
        fetchImpl: async () => new Response("{}", { status: 404 }),
    }));
});

after(async () => {
    setProviderForTesting("github", null);
    await prisma.oAuthClient.deleteMany({ where: { id: { in: createdIds } } });
    await prisma.$disconnect();
});

async function registerClient(extra = {}) {
    const res = await request(app)
        .post("/api/oauth/clients")
        .set("x-admin-api-key", process.env.ADMIN_API_KEY)
        .send({ name: "Hint test", redirectUris: [REDIRECT], grantTypes: ["authorization_code"],
                scopes: ["openid", "email"], ...extra });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    createdIds.push(res.body.client.id);
    return res.body.client.clientId;
}

const authorize = (clientId, extra = {}) => request(app).get("/oauth/authorize").query({
    response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "openid email", state: "s",
    code_challenge: createHash("sha256").update(randomBytes(32)).digest("base64url"),
    code_challenge_method: "S256", ...extra,
});

test("naming an enabled provider goes straight to it", async () => {
    const res = await authorize(await registerClient(), { provider: "github" });
    assert.equal(res.status, 303);
    assert.equal(res.headers.location, "/auth/github");
});

test("a provider that is not enabled, or nonsense, falls back to the login page", async () => {
    const clientId = await registerClient();
    for (const provider of ["google", "../admin", "x".repeat(50)]) {
        const res = await authorize(clientId, { provider });
        assert.equal(res.headers.location, "/auth/login", provider);
    }
    assert.equal((await authorize(clientId)).headers.location, "/auth/login");
});

test("the client's allowedProviders still applies to a named provider", async () => {
    const clientId = await registerClient({ allowedProviders: ["password"] });
    const agent = request.agent(app);
    const start = await agent.get("/oauth/authorize").query({
        response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "openid email", state: "s",
        code_challenge: createHash("sha256").update(randomBytes(32)).digest("base64url"),
        code_challenge_method: "S256", provider: "github",
    });
    assert.equal(start.headers.location, "/auth/github");
    const next = await agent.get("/auth/github");
    assert.equal(next.status, 403);
});
