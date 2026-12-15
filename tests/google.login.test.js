/**
 * Phase 3: "Sign in with Google", tested against a FAKE Google.
 * The fake signs real id_tokens with a throwaway RSA key, so our verification
 * (signature, issuer, audience, expiry, nonce) really runs. Nothing contacts Google.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";
import { generateKeyPair, SignJWT } from "jose";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { setProviderForTesting } from "../src/providers/index.js";
import { createGoogleProvider } from "../src/providers/google.js";
import { hashPassword } from "../src/services/password.service.js";

const suffix = randomBytes(5).toString("hex");
const DOMAIN = `@gtest-${suffix}.test`;
const CLIENT_ID = "test-client-id.apps.googleusercontent.com";
const email = (name) => `${name}${DOMAIN}`;
let counter = 0;
const newSub = () => `sub-${suffix}-${++counter}`;

let privateKey, wrongKey;
let tokenRequests;      // what our server sent to the (fake) token endpoint
let claims;             // what the fake Google will put in the id_token
let signWith;           // key used to sign
let tokenEndpointOk;

function fakeFetch(url, init) {
    const body = Object.fromEntries(new URLSearchParams(init.body));
    tokenRequests.push({ url: String(url), body });

    if (!tokenEndpointOk) {
        return Promise.resolve(new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 }));
    }

    const { exp = "5m", iss = "https://accounts.google.com", aud = CLIENT_ID, ...rest } = claims;

    return new SignJWT(rest)
        .setProtectedHeader({ alg: "RS256" })
        .setIssuer(iss).setAudience(aud).setIssuedAt().setExpirationTime(exp)
        .sign(signWith)
        .then((idToken) => new Response(JSON.stringify({ id_token: idToken }), { status: 200 }));
}

before(async () => {
    // Independent of whatever is in .env: GitHub is switched off in this file.
    setProviderForTesting("github", null);

    const pair = await generateKeyPair("RS256");
    privateKey = pair.privateKey;
    wrongKey = (await generateKeyPair("RS256")).privateKey;

    setProviderForTesting("google", createGoogleProvider({
        clientId: CLIENT_ID,
        clientSecret: "test-secret",
        redirectUri: "http://localhost:3000/auth/google/callback",
        fetchImpl: fakeFetch,
        // The "JWKS": returns the public key the fake Google signs with.
        getKey: async () => pair.publicKey,
    }));
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: { endsWith: DOMAIN } } });
    await prisma.oAuthClient.deleteMany({ where: { name: { startsWith: `G-${suffix}` } } });
    await prisma.$disconnect();
});

function reset(overrides = {}) {
    tokenRequests = [];
    tokenEndpointOk = true;
    signWith = privateKey;
    claims = {
        sub: newSub(), email: email("person"), email_verified: true,
        name: "Test Person", picture: "https://example.test/p.png", ...overrides,
    };
}

/** Click "Continue with Google": returns what Google would receive. */
async function startGoogle(agent, path = "/auth/google") {
    const res = await agent.get(path);
    assert.equal(res.status, 303);
    const url = new URL(res.headers.location);
    assert.equal(url.origin + url.pathname, "https://accounts.google.com/o/oauth2/v2/auth");
    return {
        state: url.searchParams.get("state"),
        nonce: url.searchParams.get("nonce"),
        challenge: url.searchParams.get("code_challenge"),
        params: url.searchParams,
    };
}

/** Google redirects the browser back to us. */
async function callback(agent, { state, nonce }, { claimNonce = nonce, query = {} } = {}) {
    claims.nonce = claimNonce;
    return agent.get("/auth/google/callback").query({ code: "fake-code", state, ...query });
}

async function loginWithGoogle(overrides, agent = request.agent(app)) {
    reset(overrides);
    const s = await startGoogle(agent);
    const res = await callback(agent, s);
    return { agent, res, s };
}

test("authorization URL carries state, nonce, PKCE and the right scopes", async () => {
    reset();
    const s = await startGoogle(request.agent(app));
    assert.equal(s.params.get("client_id"), CLIENT_ID);
    assert.equal(s.params.get("scope"), "openid email profile");
    assert.equal(s.params.get("code_challenge_method"), "S256");
    assert.ok(s.state.length >= 40 && s.nonce.length >= 40);
    assert.notEqual(s.state, s.nonce);
});

test("new Google user: account created without password, email verified, signed in", async () => {
    const { agent, res } = await loginWithGoogle({ email: email("newbie") });
    assert.equal(res.status, 303);
    assert.equal(res.headers.location, "/auth/account");

    const user = await prisma.user.findUnique({
        where: { email: email("newbie") }, include: { identities: true },
    });
    assert.equal(user.passwordHash, null);
    assert.equal(user.emailVerified, true);
    assert.equal(user.name, "Test Person");
    assert.equal(user.identities.length, 1);
    assert.equal(user.identities[0].provider, "google");
    assert.equal(user.identities[0].providerUserId, claims.sub);

    const page = await agent.get("/auth/account");
    assert.equal(page.status, 200);
    assert.match(page.text, /newbie/);
});

test("PKCE: the verifier sent to Google's token endpoint matches the challenge", async () => {
    reset({ email: email("pkce") });
    const agent = request.agent(app);
    const s = await startGoogle(agent);
    await callback(agent, s);

    assert.equal(tokenRequests.length, 1);
    const sent = tokenRequests[0].body;
    assert.equal(sent.code, "fake-code");
    assert.equal(sent.client_secret, "test-secret");
    assert.equal(createHash("sha256").update(sent.code_verifier).digest("base64url"), s.challenge);
});

test("same Google account signing in again reuses the same user", async () => {
    const sub = newSub();
    await loginWithGoogle({ sub, email: email("again") });
    await loginWithGoogle({ sub, email: email("again") });
    const users = await prisma.user.count({ where: { email: email("again") } });
    const identities = await prisma.externalIdentity.count({ where: { providerUserId: sub } });
    assert.equal(users, 1);
    assert.equal(identities, 1);
});

test("verified local account with the same email is linked automatically", async () => {
    const local = await prisma.user.create({
        data: { email: email("verified"), passwordHash: await hashPassword("a long enough password"), emailVerified: true },
    });
    const { res } = await loginWithGoogle({ email: email("verified") });
    assert.equal(res.status, 303);
    const ids = await prisma.externalIdentity.findMany({ where: { userId: local.id } });
    assert.equal(ids.length, 1);
    assert.equal(await prisma.user.count({ where: { email: email("verified") } }), 1);
});

test("UNVERIFIED local account with the same email is NOT linked (takeover protection)", async () => {
    const local = await prisma.user.create({
        data: { email: email("unverified"), passwordHash: await hashPassword("attacker chosen password"), emailVerified: false },
    });
    const { res } = await loginWithGoogle({ email: email("unverified") });
    assert.equal(res.status, 403);
    assert.match(res.text, /Sign in with your password/);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: local.id } }), 0);
});

test("Google account whose email is not verified is refused", async () => {
    const { res } = await loginWithGoogle({ email: email("noverify"), email_verified: false });
    assert.equal(res.status, 403);
    assert.equal(await prisma.user.count({ where: { email: email("noverify") } }), 0);
});

test("link mode: logged-in password user links Google and email becomes verified", async () => {
    const password = "my own long password";
    const local = await prisma.user.create({
        data: { email: email("linker"), passwordHash: await hashPassword(password), emailVerified: false },
    });

    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const csrf = /name="_csrf" value="([^"]+)"/.exec(page.text)[1];
    const login = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrf, email: email("linker"), password });
    assert.equal(login.status, 200);

    reset({ email: email("linker") });
    const s = await startGoogle(agent, "/auth/google?link=1");
    const res = await callback(agent, s);
    assert.equal(res.status, 303);

    const after = await prisma.user.findUnique({ where: { id: local.id }, include: { identities: true } });
    assert.equal(after.emailVerified, true);
    assert.equal(after.identities.length, 1);
});

test("link mode requires being logged in", async () => {
    const res = await request(app).get("/auth/google?link=1");
    assert.equal(res.status, 303);
    assert.equal(res.headers.location, "/auth/login");
});

test("a Google account already linked to another user cannot be linked again", async () => {
    const sub = newSub();
    await loginWithGoogle({ sub, email: email("owner") });

    const other = await prisma.user.create({
        data: { email: email("thief"), passwordHash: await hashPassword("some long password"), emailVerified: true },
    });
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const csrf = /name="_csrf" value="([^"]+)"/.exec(page.text)[1];
    await agent.post("/auth/login").type("form")
        .send({ _csrf: csrf, email: email("thief"), password: "some long password" });

    reset({ sub, email: email("owner") });
    const s = await startGoogle(agent, "/auth/google?link=1");
    const res = await callback(agent, s);
    assert.equal(res.status, 403);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: other.id } }), 0);
});

test("bad or missing state is rejected before any token exchange", async () => {
    reset({ email: email("badstate") });
    const agent = request.agent(app);
    const s = await startGoogle(agent);
    const res = await callback(agent, { ...s, state: "forged-state" });
    assert.equal(res.status, 400);
    assert.equal(tokenRequests.length, 0);

    // The state is single-use: the genuine one no longer works afterwards.
    const replay = await callback(agent, s);
    assert.equal(replay.status, 400);

    const noSession = await request(app).get("/auth/google/callback").query({ code: "x", state: "y" });
    assert.equal(noSession.status, 400);
});

test("user pressing 'Cancel' at Google (error=access_denied) gets a friendly page", async () => {
    reset();
    const agent = request.agent(app);
    const s = await startGoogle(agent);
    const res = await agent.get("/auth/google/callback").query({ error: "access_denied", state: s.state });
    assert.equal(res.status, 400);
    assert.match(res.text, /cancelled or denied/);
    assert.equal(tokenRequests.length, 0);
});

test("forged id_tokens are rejected and create nothing", async () => {
    const cases = {
        "wrong nonce": { claimNonce: "someone-elses-nonce" },
        "wrong audience": { overrides: { aud: "another-app.apps.googleusercontent.com" } },
        "wrong issuer": { overrides: { iss: "https://evil.example" } },
        "expired": { overrides: { exp: "-1m" } },
        "signed with a different key": { wrongSig: true },
    };

    for (const [name, c] of Object.entries(cases)) {
        reset({ email: email("forged"), ...c.overrides });
        if (c.wrongSig) signWith = wrongKey;
        const agent = request.agent(app);
        const s = await startGoogle(agent);
        const res = await callback(agent, s, { claimNonce: c.claimNonce ?? s.nonce });
        assert.equal(res.status, 502, name);
    }

    assert.equal(await prisma.user.count({ where: { email: email("forged") } }), 0);
});

test("Google refusing the code exchange shows a generic error (no details leaked)", async () => {
    reset({ email: email("refused") });
    tokenEndpointOk = false;
    const agent = request.agent(app);
    const s = await startGoogle(agent);
    const res = await callback(agent, s);
    assert.equal(res.status, 502);
    assert.doesNotMatch(res.text, /invalid_grant/);
});

test("pending /oauth/authorize request survives the Google round trip", async () => {
    const reg = await request(app).post("/api/oauth/clients")
        .set("x-admin-api-key", process.env.ADMIN_API_KEY)
        .send({
            name: `G-${suffix} App`, redirectUris: ["http://localhost:4000/callback"],
            grantTypes: ["authorization_code"], scopes: ["openid", "email"],
        });
    assert.equal(reg.status, 201);

    const agent = request.agent(app);
    const verifier = randomBytes(32).toString("base64url");
    const authz = await agent.get("/oauth/authorize").query({
        response_type: "code", client_id: reg.body.client.clientId,
        redirect_uri: "http://localhost:4000/callback", scope: "openid email", state: "abc",
        code_challenge: createHash("sha256").update(verifier).digest("base64url"),
        code_challenge_method: "S256",
    });
    assert.equal(authz.headers.location, "/auth/login");

    reset({ email: email("viaclient") });
    const s = await startGoogle(agent);
    const res = await callback(agent, s);
    assert.equal(res.headers.location, "/oauth/consent");
});

test("login page shows the Google button; unknown providers 404", async () => {
    const page = await request(app).get("/auth/login");
    assert.match(page.text, /Continue with Google/);
    assert.equal((await request(app).get("/auth/nope")).status, 404);
    assert.equal((await request(app).get("/auth/github")).status, 404);
});
