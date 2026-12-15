/**
 * End-to-end test of the whole OAuth flow against the real app and database.
 *
 * LEARN: this walks the same steps a real client app and user perform:
 *   register client -> user signs up/logs in -> authorize -> consent -> code
 *   -> token -> call API -> refresh (rotation) -> replay attack -> revoke.
 * Test data uses random names and is deleted afterwards (cascade deletes tokens).
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";

const suffix = randomBytes(6).toString("hex");
const EMAIL = `flow-${suffix}@example.test`;
const PASSWORD = "correct horse battery staple";
const REDIRECT = "http://localhost:4000/callback";

let client;       // { clientId, clientSecret }
let publicClient; // client without refresh_token grant
const createdClientIds = [];

const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];

function pkcePair() {
    const verifier = randomBytes(32).toString("base64url");
    return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

async function registerClient(body) {
    const res = await request(app)
        .post("/api/oauth/clients")
        .set("x-admin-api-key", process.env.ADMIN_API_KEY)
        .send(body);
    assert.equal(res.status, 201, JSON.stringify(res.body));
    createdClientIds.push(res.body.client.id);
    return { clientId: res.body.client.clientId, clientSecret: res.body.clientSecret };
}

/** Log a fresh browser session in. Returns a supertest agent holding the cookie. */
async function loggedInAgent() {
    const agent = request.agent(app);
    let page = await agent.get("/auth/login");
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password: PASSWORD });
    assert.equal(res.status, 200);
    return agent;
}

/** Run /authorize -> consent(approve) and return the authorization code. */
async function getAuthorizationCode(agent, clientId, scope, challenge) {
    const authz = await agent.get("/oauth/authorize").query({
        response_type: "code", client_id: clientId, redirect_uri: REDIRECT,
        scope, state: "st-123", code_challenge: challenge, code_challenge_method: "S256",
    });
    if (authz.status !== 303) return { authz };
    assert.equal(authz.headers.location, "/oauth/consent");

    const consent = await agent.get("/oauth/consent");
    const decision = await agent.post("/oauth/consent").type("form")
        .send({ _csrf: csrfFrom(consent.text), decision: "approve" });
    assert.equal(decision.status, 303);

    const url = new URL(decision.headers.location);
    assert.equal(url.searchParams.get("state"), "st-123");
    return { code: url.searchParams.get("code") };
}

const tokenRequest = (c, form) =>
    request(app).post("/oauth/token")
        .auth(c.clientId, c.clientSecret).type("form").send(form);

before(async () => {
    // Register the user through the real signup form.
    const agent = request.agent(app);
    const page = await agent.get("/auth/register");
    const reg = await agent.post("/auth/register").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password: PASSWORD });
    assert.equal(reg.status, 303);

    client = await registerClient({
        name: `Test App ${suffix}`, redirectUris: [REDIRECT],
        grantTypes: ["authorization_code", "refresh_token"],
        scopes: ["openid", "profile", "email", "offline_access"],
    });
    publicClient = await registerClient({
        name: `No Refresh ${suffix}`, redirectUris: [REDIRECT],
        grantTypes: ["authorization_code"], scopes: ["openid", "profile", "offline_access"],
    });
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: EMAIL } });
    await prisma.oAuthClient.deleteMany({ where: { id: { in: createdClientIds } } });
    await prisma.$disconnect();
});

test("full flow: code -> token -> API -> refresh -> replay -> revoke", async () => {
    const agent = await loggedInAgent();
    const { verifier, challenge } = pkcePair();
    const { code } = await getAuthorizationCode(
        agent, client.clientId, "openid profile email offline_access", challenge);
    assert.ok(code);

    // 1. Exchange the code. A wrong PKCE verifier must fail (and not burn the code).
    const bad = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT,
        code_verifier: pkcePair().verifier,
    });
    assert.equal(bad.status, 400);
    assert.equal(bad.body.error, "invalid_grant");

    const tokens = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    assert.equal(tokens.status, 200, JSON.stringify(tokens.body));
    assert.equal(tokens.body.token_type, "Bearer");
    assert.ok(tokens.body.access_token);
    assert.ok(tokens.body.refresh_token, "offline_access should yield a refresh token");
    assert.equal(tokens.headers["cache-control"], "no-store");

    // 2. The code is single-use.
    const reuse = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    assert.equal(reuse.body.error, "invalid_grant");

    // 3. Call the protected API.
    const me = await request(app).get("/api/me")
        .set("Authorization", `Bearer ${tokens.body.access_token}`);
    assert.equal(me.status, 200);
    assert.equal(me.body.email, EMAIL);

    // 4. Refresh: new pair issued, old refresh token consumed.
    const refreshed = await tokenRequest(client, {
        grant_type: "refresh_token", refresh_token: tokens.body.refresh_token,
    });
    assert.equal(refreshed.status, 200, JSON.stringify(refreshed.body));
    assert.notEqual(refreshed.body.refresh_token, tokens.body.refresh_token);
    const me2 = await request(app).get("/api/me")
        .set("Authorization", `Bearer ${refreshed.body.access_token}`);
    assert.equal(me2.status, 200);

    // 5. Replay the OLD refresh token -> rejected AND the whole family is revoked.
    const replay = await tokenRequest(client, {
        grant_type: "refresh_token", refresh_token: tokens.body.refresh_token,
    });
    assert.equal(replay.status, 400);
    assert.equal(replay.body.error, "invalid_grant");

    const afterReplay = await tokenRequest(client, {
        grant_type: "refresh_token", refresh_token: refreshed.body.refresh_token,
    });
    assert.equal(afterReplay.body.error, "invalid_grant",
        "the newest token must be dead after replay detection");

    // 6. Revoke an access token.
    const revoke = await request(app).post("/oauth/revoke")
        .auth(client.clientId, client.clientSecret).type("form")
        .send({ token: refreshed.body.access_token });
    assert.equal(revoke.status, 200);
    const me3 = await request(app).get("/api/me")
        .set("Authorization", `Bearer ${refreshed.body.access_token}`);
    assert.equal(me3.status, 401);
});

test("revoking a refresh token revokes its whole family", async () => {
    const agent = await loggedInAgent();
    const { verifier, challenge } = pkcePair();
    const { code } = await getAuthorizationCode(
        agent, client.clientId, "openid profile offline_access", challenge);
    const t1 = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    const t2 = await tokenRequest(client, {
        grant_type: "refresh_token", refresh_token: t1.body.refresh_token,
    });
    assert.equal(t2.status, 200);

    // Revoke the OLD (already-rotated) token; the newest one must die too.
    await request(app).post("/oauth/revoke")
        .auth(client.clientId, client.clientSecret).type("form")
        .send({ token: t1.body.refresh_token });

    const res = await tokenRequest(client, {
        grant_type: "refresh_token", refresh_token: t2.body.refresh_token,
    });
    assert.equal(res.body.error, "invalid_grant");
});

test("a client without the refresh_token grant cannot use refresh tokens", async () => {
    const agent = await loggedInAgent();
    const { verifier, challenge } = pkcePair();
    const { code } = await getAuthorizationCode(
        agent, client.clientId, "openid offline_access", challenge);
    const t = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    const res = await tokenRequest(publicClient, {
        grant_type: "refresh_token", refresh_token: t.body.refresh_token,
    });
    assert.equal(res.status, 400);
    assert.equal(res.body.error, "unauthorized_client");
});

test("offline_access is refused for a client without the refresh_token grant", async () => {
    const agent = await loggedInAgent();
    const res = await getAuthorizationCode(
        agent, publicClient.clientId, "openid offline_access", pkcePair().challenge);
    assert.equal(res.authz.status, 400);
    assert.equal(res.authz.body.error, "invalid_scope");
});

test("without offline_access no refresh token is issued", async () => {
    const agent = await loggedInAgent();
    const { verifier, challenge } = pkcePair();
    const { code } = await getAuthorizationCode(agent, client.clientId, "openid profile", challenge);
    const t = await tokenRequest(client, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    assert.equal(t.status, 200);
    assert.equal(t.body.refresh_token, undefined);
});

test("token endpoint rejects bad client credentials and unknown grants", async () => {
    const badSecret = await tokenRequest(
        { clientId: client.clientId, clientSecret: "wrong" },
        { grant_type: "refresh_token", refresh_token: "x" });
    assert.equal(badSecret.status, 401);
    assert.equal(badSecret.body.error, "invalid_client");

    const unknown = await tokenRequest(client, { grant_type: "password" });
    assert.equal(unknown.body.error, "unsupported_grant_type");

    const missing = await tokenRequest(client, { grant_type: "refresh_token" });
    assert.equal(missing.body.error, "invalid_request");
});

test("authorize requires PKCE and an exact redirect URI", async () => {
    const agent = await loggedInAgent();
    const noPkce = await agent.get("/oauth/authorize").query({
        response_type: "code", client_id: client.clientId, redirect_uri: REDIRECT,
        scope: "openid", state: "s",
    });
    assert.equal(noPkce.status, 400);

    const badUri = await agent.get("/oauth/authorize").query({
        response_type: "code", client_id: client.clientId,
        redirect_uri: "http://localhost:4000/callback/evil", scope: "openid", state: "s",
        code_challenge: pkcePair().challenge, code_challenge_method: "S256",
    });
    assert.equal(badUri.body.error, "invalid_redirect_uri");
});
