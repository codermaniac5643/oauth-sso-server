/**
 * Phase 6 tests: OpenID Connect (id_token, discovery, JWKS, userinfo), token
 * introspection, CORS, client management API, first-party clients and
 * per-client login methods.
 *
 * LEARN: the id_token tests verify the signature the way a real client would:
 * by fetching the public keys from /oauth/jwks, not by peeking at server internals.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";
import { createLocalJWKSet, jwtVerify } from "jose";

import app from "../src/app.js";
import env from "../src/config/env.js";
import prisma from "../src/config/prisma.js";

const suffix = randomBytes(6).toString("hex");
const EMAIL = `oidc-${suffix}@example.test`;
const PASSWORD = "correct horse battery staple";
const REDIRECT = "http://localhost:4100/callback";
const ORIGIN = "http://localhost:4100";
const ALL_SCOPES = ["openid", "profile", "email", "offline_access"];

const createdClientIds = [];
let main;   // normal client
let other;  // a second client (cross-client checks)

const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];
const admin = (req) => req.set("x-admin-api-key", process.env.ADMIN_API_KEY);

function pkcePair() {
    const verifier = randomBytes(32).toString("base64url");
    return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
}

async function registerClient(extra = {}) {
    const res = await admin(request(app).post("/api/oauth/clients")).send({
        name: `OIDC App ${suffix}`,
        redirectUris: [REDIRECT],
        grantTypes: ["authorization_code", "refresh_token"],
        scopes: ALL_SCOPES,
        ...extra,
    });
    assert.equal(res.status, 201, JSON.stringify(res.body));
    createdClientIds.push(res.body.client.id);
    return { clientId: res.body.client.clientId, clientSecret: res.body.clientSecret };
}

async function loggedInAgent() {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password: PASSWORD });
    assert.equal(res.status, 200);
    return agent;
}

const authorizeQuery = (c, challenge, extra = {}) => ({
    response_type: "code", client_id: c.clientId, redirect_uri: REDIRECT,
    scope: "openid profile email offline_access", state: "st-1",
    code_challenge: challenge, code_challenge_method: "S256", ...extra,
});

/** authorize -> consent(approve) -> authorization code */
async function getCode(agent, c, challenge, extra = {}) {
    const authz = await agent.get("/oauth/authorize").query(authorizeQuery(c, challenge, extra));
    assert.equal(authz.status, 303, authz.text);
    const consent = await agent.get("/oauth/consent");
    const decision = await agent.post("/oauth/consent").type("form")
        .send({ _csrf: csrfFrom(consent.text), decision: "approve" });
    assert.equal(decision.status, 303);
    return new URL(decision.headers.location).searchParams.get("code");
}

const tokenRequest = (c, form) =>
    request(app).post("/oauth/token").auth(c.clientId, c.clientSecret).type("form").send(form);

async function fullLogin(c, extra = {}) {
    const agent = await loggedInAgent();
    const { verifier, challenge } = pkcePair();
    const code = await getCode(agent, c, challenge, extra);
    const res = await tokenRequest(c, {
        grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier,
    });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    return res.body;
}

async function verifyIdToken(idToken, audience) {
    const jwks = await request(app).get("/oauth/jwks");
    return jwtVerify(idToken, createLocalJWKSet(jwks.body), {
        issuer: env.PUBLIC_BASE_URL,
        audience,
    });
}

before(async () => {
    const agent = request.agent(app);
    const page = await agent.get("/auth/register");
    const reg = await agent.post("/auth/register").type("form")
        .send({ _csrf: csrfFrom(page.text), email: EMAIL, password: PASSWORD });
    assert.equal(reg.status, 303);

    main = await registerClient();
    other = await registerClient({ name: `Other App ${suffix}` });
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: EMAIL } });
    await prisma.oAuthClient.deleteMany({ where: { id: { in: createdClientIds } } });
    await prisma.$disconnect();
});

// ---------------------------------------------------------------- discovery

test("discovery document points at working endpoints", async () => {
    const res = await request(app).get("/.well-known/openid-configuration");
    assert.equal(res.status, 200);
    assert.equal(res.body.issuer, env.PUBLIC_BASE_URL);
    assert.equal(res.body.jwks_uri, `${env.PUBLIC_BASE_URL}/oauth/jwks`);
    assert.deepEqual(res.body.code_challenge_methods_supported, ["S256"]);
    assert.ok(res.body.id_token_signing_alg_values_supported.includes("RS256"));
    assert.equal(res.headers["access-control-allow-origin"], "*");
});

test("JWKS publishes only public key material", async () => {
    const res = await request(app).get("/oauth/jwks");
    assert.equal(res.status, 200);
    assert.ok(res.body.keys.length >= 1);
    for (const key of res.body.keys) {
        assert.equal(key.kty, "RSA");
        assert.ok(key.kid);
        for (const secretField of ["d", "p", "q", "dp", "dq", "qi"]) {
            assert.equal(key[secretField], undefined, `${secretField} must never be published`);
        }
    }
});

// ---------------------------------------------------------------- id_token

test("id_token is signed, bound to the client, nonce and access token", async () => {
    const body = await fullLogin(main, { nonce: "nonce-abc" });
    assert.ok(body.id_token);

    const { payload, protectedHeader } = await verifyIdToken(body.id_token, main.clientId);
    assert.equal(protectedHeader.alg, "RS256");
    assert.equal(payload.nonce, "nonce-abc");
    assert.equal(payload.email, EMAIL);
    assert.equal(payload.email_verified, false);
    assert.ok(payload.sub);

    const expectedAtHash = createHash("sha256").update(body.access_token).digest()
        .subarray(0, 16).toString("base64url");
    assert.equal(payload.at_hash, expectedAtHash);
});

test("id_token for one client is rejected for another audience", async () => {
    const body = await fullLogin(main);
    await assert.rejects(verifyIdToken(body.id_token, other.clientId));
});

test("a token signed by a different key does not verify", async () => {
    const body = await fullLogin(main);
    const [header, payload] = body.id_token.split(".");
    const forged = `${header}.${payload}.${randomBytes(256).toString("base64url")}`;
    await assert.rejects(verifyIdToken(forged, main.clientId));
});

test("no openid scope means no id_token", async () => {
    const body = await fullLogin(main, { scope: "profile" });
    assert.equal(body.id_token, undefined);
});

test("scopes limit the claims in the id_token", async () => {
    const body = await fullLogin(main, { scope: "openid" });
    const { payload } = await verifyIdToken(body.id_token, main.clientId);
    assert.equal(payload.email, undefined);
    assert.equal(payload.name, undefined);
});

test("refreshing returns a fresh id_token without a nonce", async () => {
    const first = await fullLogin(main, { nonce: "n1" });
    const res = await tokenRequest(main, {
        grant_type: "refresh_token", refresh_token: first.refresh_token,
    });
    assert.equal(res.status, 200);
    const { payload } = await verifyIdToken(res.body.id_token, main.clientId);
    assert.equal(payload.nonce, undefined);
    assert.equal(payload.email, EMAIL);
});

test("an over-long nonce is rejected at /authorize", async () => {
    const agent = await loggedInAgent();
    const res = await agent.get("/oauth/authorize")
        .query(authorizeQuery(main, pkcePair().challenge, { nonce: "x".repeat(513) }));
    assert.equal(res.status, 400);
});

// ---------------------------------------------------------------- userinfo

test("userinfo returns claims allowed by the granted scopes", async () => {
    const body = await fullLogin(main);
    const res = await request(app).get("/oauth/userinfo")
        .set("Authorization", `Bearer ${body.access_token}`);
    assert.equal(res.status, 200);
    assert.equal(res.body.email, EMAIL);
    assert.ok(res.body.sub);
    assert.equal(res.headers["access-control-allow-origin"], "*");
});

test("userinfo refuses tokens without the openid scope and missing tokens", async () => {
    const body = await fullLogin(main, { scope: "profile" });
    const res = await request(app).get("/oauth/userinfo")
        .set("Authorization", `Bearer ${body.access_token}`);
    assert.equal(res.status, 403);

    const none = await request(app).get("/oauth/userinfo");
    assert.equal(none.status, 401);
});

// ------------------------------------------------------------ introspection

const introspect = (c, token) =>
    request(app).post("/oauth/introspect").auth(c.clientId, c.clientSecret)
        .type("form").send({ token });

test("introspection: active for the owner client, inactive for another client", async () => {
    const body = await fullLogin(main);

    const mine = await introspect(main, body.access_token);
    assert.equal(mine.body.active, true);
    assert.equal(mine.body.client_id, main.clientId);
    assert.equal(mine.body.scope, "openid profile email offline_access");

    const theirs = await introspect(other, body.access_token);
    assert.deepEqual(theirs.body, { active: false });

    const refresh = await introspect(main, body.refresh_token);
    assert.equal(refresh.body.active, true);
    assert.equal(refresh.body.token_type, "refresh_token");
});

test("introspection: garbage, revoked and unauthenticated calls", async () => {
    const body = await fullLogin(main);

    const garbage = await introspect(main, "not-a-real-token");
    assert.deepEqual(garbage.body, { active: false });

    const revoke = await request(app).post("/oauth/revoke")
        .auth(main.clientId, main.clientSecret).type("form").send({ token: body.access_token });
    assert.equal(revoke.status, 200);
    const after = await introspect(main, body.access_token);
    assert.deepEqual(after.body, { active: false });

    const anon = await request(app).post("/oauth/introspect").type("form")
        .send({ token: body.access_token });
    assert.equal(anon.status, 401);
});

// --------------------------------------------------------------------- CORS

test("CORS: token endpoint allows registered client origins only", async () => {
    const ok = await request(app).options("/oauth/token")
        .set("Origin", ORIGIN).set("Access-Control-Request-Method", "POST");
    assert.equal(ok.status, 204);
    assert.equal(ok.headers["access-control-allow-origin"], ORIGIN);
    assert.equal(ok.headers["access-control-allow-credentials"], undefined);
    assert.match(ok.headers.vary, /Origin/);

    const evil = await request(app).options("/oauth/token")
        .set("Origin", "https://evil.example").set("Access-Control-Request-Method", "POST");
    assert.equal(evil.headers["access-control-allow-origin"], undefined);

    // Introspection and the admin API are server-to-server: never CORS-enabled.
    const intro = await request(app).options("/oauth/introspect").set("Origin", ORIGIN);
    assert.equal(intro.headers["access-control-allow-origin"], undefined);
    const adminCall = await request(app).get("/api/oauth/clients").set("Origin", ORIGIN);
    assert.equal(adminCall.headers["access-control-allow-origin"], undefined);
});

test("CORS: a disabled client's origin stops being allowed", async () => {
    const lone = await registerClient({ redirectUris: ["http://localhost:4333/cb"] });
    const probe = () => request(app).options("/oauth/token")
        .set("Origin", "http://localhost:4333").set("Access-Control-Request-Method", "POST");

    assert.equal((await probe()).headers["access-control-allow-origin"], "http://localhost:4333");
    await admin(request(app).post(`/api/oauth/clients/${lone.clientId}/disable`)).send();
    assert.equal((await probe()).headers["access-control-allow-origin"], undefined);
});

// ------------------------------------------------------- client management

test("admin API: needs the key, lists, reads, updates and validates", async () => {
    assert.equal((await request(app).get("/api/oauth/clients")).status, 401);

    const list = await admin(request(app).get("/api/oauth/clients"));
    assert.equal(list.status, 200);
    assert.ok(list.body.clients.some((c) => c.clientId === main.clientId));
    assert.ok(list.body.clients.every((c) => c.clientSecretHash === undefined));

    const patch = await admin(request(app).patch(`/api/oauth/clients/${other.clientId}`))
        .send({ name: "Renamed", logoUrl: "https://example.test/logo.png" });
    assert.equal(patch.status, 200);
    assert.equal(patch.body.client.name, "Renamed");

    const get = await admin(request(app).get(`/api/oauth/clients/${other.clientId}`));
    assert.equal(get.body.client.logoUrl, "https://example.test/logo.png");

    for (const bad of [
        { clientId: "x" },
        { isConfidential: false },
        { logoUrl: "javascript:alert(1)" },
        { redirectUris: ["ftp://x.test/cb"] },
        { allowedProviders: ["facebook"] },
        { grantTypes: ["refresh_token"] },
    ]) {
        const res = await admin(request(app).patch(`/api/oauth/clients/${other.clientId}`)).send(bad);
        assert.equal(res.status, 400, JSON.stringify(bad));
    }

    const missing = await admin(request(app).get("/api/oauth/clients/does-not-exist"));
    assert.equal(missing.status, 404);
});

test("admin API: rotating the secret invalidates the old one", async () => {
    const c = await registerClient();
    const probe = (secret) => request(app).post("/oauth/introspect")
        .auth(c.clientId, secret).type("form").send({ token: "x" });

    assert.equal((await probe(c.clientSecret)).status, 200);

    const rotated = await admin(request(app).post(`/api/oauth/clients/${c.clientId}/rotate-secret`)).send();
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.body.clientSecret, c.clientSecret);

    assert.equal((await probe(c.clientSecret)).status, 401);
    assert.equal((await probe(rotated.body.clientSecret)).status, 200);
});

test("admin API: a disabled client cannot start logins; enabling restores it", async () => {
    const c = await registerClient();
    await admin(request(app).post(`/api/oauth/clients/${c.clientId}/disable`)).send();

    const agent = await loggedInAgent();
    const blocked = await agent.get("/oauth/authorize")
        .query(authorizeQuery(c, pkcePair().challenge));
    assert.equal(blocked.status, 400);

    await admin(request(app).post(`/api/oauth/clients/${c.clientId}/enable`)).send();
    const ok = await agent.get("/oauth/authorize")
        .query(authorizeQuery(c, pkcePair().challenge));
    assert.equal(ok.status, 303);
});

// ------------------------------------------------------------ first-party

test("first-party clients skip the consent screen; others do not", async () => {
    const firstParty = await registerClient({ isFirstParty: true });
    const agent = await loggedInAgent();

    const authz = await agent.get("/oauth/authorize")
        .query(authorizeQuery(firstParty, pkcePair().challenge));
    assert.equal(authz.status, 303);
    const consent = await agent.get("/oauth/consent");
    assert.equal(consent.status, 303);
    assert.match(consent.headers.location, /^http:\/\/localhost:4100\/callback\?code=/);

    const normal = await agent.get("/oauth/authorize")
        .query(authorizeQuery(main, pkcePair().challenge));
    assert.equal(normal.status, 303);
    const page = await agent.get("/oauth/consent");
    assert.equal(page.status, 200);
});

// ----------------------------------------------------- allowed login methods

test("allowedProviders: login page, password POST and consent respect the client's list", async () => {
    const googleOnly = await registerClient({ allowedProviders: ["google"], name: `G Only ${suffix}` });

    // Anonymous visitor: login page shows only the allowed method + client name.
    const visitor = request.agent(app);
    const authz = await visitor.get("/oauth/authorize")
        .query(authorizeQuery(googleOnly, pkcePair().challenge));
    assert.equal(authz.status, 303);
    const login = await visitor.get("/auth/login");
    assert.match(login.text, /G Only/);
    assert.match(login.text, /Continue with Google/);
    assert.doesNotMatch(login.text, /Continue with GitHub/);
    assert.doesNotMatch(login.text, /name="password"/);

    // Hiding the form is not enough: the server refuses a password login too.
    const register = await visitor.get("/auth/register"); // any page that carries a CSRF token
    const attempt = await visitor.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(register.text), email: EMAIL, password: PASSWORD });
    assert.equal(attempt.status, 403);

    // …and GitHub sign-in cannot be started for this client.
    const gh = await visitor.get("/auth/github");
    assert.equal(gh.status, 403);

    // A user already signed in by password is sent back to sign in properly.
    const agent = await loggedInAgent();
    const again = await agent.get("/oauth/authorize")
        .query(authorizeQuery(googleOnly, pkcePair().challenge));
    assert.equal(again.status, 303);
    const consent = await agent.get("/oauth/consent");
    assert.equal(consent.status, 303);
    assert.equal(consent.headers.location, "/auth/login");
});
