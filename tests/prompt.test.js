/**
 * OIDC `prompt` on /oauth/authorize: select_account (choose who to continue as) and login
 * (ask for credentials again), so someone already signed in can use another account.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { setProviderForTesting } from "../src/providers/index.js";
import { createGithubProvider } from "../src/providers/github.js";

const suffix = randomBytes(5).toString("hex");
const PASSWORD = "prompt test password 123";
const A = `prompt-a-${suffix}@example.test`;
const B = `prompt-b-${suffix}@example.test`;
const REDIRECT = "http://localhost:4200/callback";
const createdClients = [];
let client, firstParty;

const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];
const challenge = () => createHash("sha256").update(randomBytes(32)).digest("base64url");

async function register(email) {
    const agent = request.agent(app);
    const page = await agent.get("/auth/register");
    const res = await agent.post("/auth/register").type("form")
        .send({ _csrf: csrfFrom(page.text), email, password: PASSWORD });
    assert.equal(res.status, 303);
}

async function login(agent, email) {
    const page = await agent.get("/auth/login");
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email, password: PASSWORD });
    assert.ok([200, 303].includes(res.status), `login ${res.status}`);
    return res;
}

const authorize = (agent, c, extra = {}) =>
    agent.get("/oauth/authorize").query({
        response_type: "code", client_id: c.clientId, redirect_uri: REDIRECT, scope: "openid email",
        state: "st", code_challenge: challenge(), code_challenge_method: "S256", ...extra,
    });

async function newClient(extra = {}) {
    const res = await request(app).post("/api/oauth/clients").set("x-admin-api-key", process.env.ADMIN_API_KEY)
        .send({
            name: `Prompt App ${suffix}`, redirectUris: [REDIRECT], grantTypes: ["authorization_code"],
            scopes: ["openid", "email"], ...extra,
        });
    assert.equal(res.status, 201);
    createdClients.push(res.body.client.id);
    return { clientId: res.body.client.clientId };
}

before(async () => {
    await register(A);
    await register(B);
    client = await newClient();
    firstParty = await newClient({ isFirstParty: true });
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: { in: [A, B] } } });
    await prisma.oAuthClient.deleteMany({ where: { id: { in: createdClients } } });
    await prisma.$disconnect();
});

test("without prompt, a signed-in user goes straight on (unchanged behaviour)", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    const res = await authorize(agent, client);
    assert.equal(res.headers.location, "/oauth/consent");
});

test("prompt=select_account shows who you are and offers another account", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    const res = await authorize(agent, client, { prompt: "select_account" });
    assert.equal(res.headers.location, "/oauth/account");

    const page = await agent.get("/oauth/account");
    assert.equal(page.status, 200);
    assert.ok(page.text.includes(A));
    assert.match(page.text, /Use a different account/);
});

test("the account choice cannot be skipped by going to the consent page", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    await authorize(agent, client, { prompt: "select_account" });

    const consent = await agent.get("/oauth/consent");
    assert.equal(consent.headers.location, "/oauth/account");

    // A valid CSRF token (taken from the chooser page), so only the missing choice can refuse it.
    const chooser = await agent.get("/oauth/account");
    const post = await agent.post("/oauth/consent").type("form")
        .send({ _csrf: csrfFrom(chooser.text), decision: "approve" });
    assert.equal(post.status, 400);
    assert.equal(await prisma.authorizationCode.count({ where: { client: { clientId: client.clientId } } }), 0);
});

test("a first-party client's auto-approval also waits for the account choice", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    await authorize(agent, firstParty, { prompt: "select_account" });
    assert.equal((await agent.get("/oauth/consent")).headers.location, "/oauth/account");

    const page = await agent.get("/oauth/account");
    const done = await agent.post("/oauth/account").type("form")
        .send({ _csrf: csrfFrom(page.text), decision: "continue" });
    assert.equal(done.headers.location, "/oauth/consent");
    const consent = await agent.get("/oauth/consent");
    assert.match(consent.headers.location, /^http:\/\/localhost:4200\/callback\?code=/);
});

test("'Use a different account' signs out here, keeps the request, and the next login gets the code", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    await authorize(agent, firstParty, { prompt: "select_account" });

    const page = await agent.get("/oauth/account");
    const sw = await agent.post("/oauth/account").type("form")
        .send({ _csrf: csrfFrom(page.text), decision: "switch" });
    assert.equal(sw.headers.location, "/auth/login");
    assert.equal((await agent.get("/auth/account")).headers.location, "/auth/login", "A is signed out");

    const res = await login(agent, B);
    assert.equal(res.headers.location, "/oauth/consent", "the original request was kept");
    const consent = await agent.get("/oauth/consent");
    assert.match(consent.headers.location, /code=/);

    const user = await prisma.user.findUnique({ where: { email: B } });
    assert.equal(await prisma.authorizationCode.count({ where: { userId: user.id } }), 1);
});

test("the chooser needs a CSRF token and a valid decision", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    await authorize(agent, client, { prompt: "select_account" });
    const page = await agent.get("/oauth/account");

    const noCsrf = await agent.post("/oauth/account").type("form").send({ decision: "continue" });
    assert.equal(noCsrf.status, 403);
    const bad = await agent.post("/oauth/account").type("form")
        .send({ _csrf: csrfFrom(page.text), decision: "whatever" });
    assert.equal(bad.status, 400);
});

test("prompt=login ignores the existing sign-in and asks for credentials", async () => {
    const agent = request.agent(app);
    await login(agent, A);
    const res = await authorize(agent, client, { prompt: "login" });
    assert.equal(res.headers.location, "/auth/login");
    assert.equal((await agent.get("/auth/account")).headers.location, "/auth/login");

    await login(agent, B);                                   // a different person, request still pending
    assert.equal((await agent.get("/oauth/consent")).status, 200);
});

test("a signed-out visitor with prompt=select_account just gets the login page", async () => {
    const agent = request.agent(app);
    const res = await authorize(agent, client, { prompt: "select_account" });
    assert.equal(res.headers.location, "/auth/login");
    await login(agent, A);
    // After signing in they chose an account already: no second question, straight to consent.
    const afterLogin = await agent.get("/oauth/consent");
    assert.equal(afterLogin.status, 200);
});

test("provider hint + prompt=login: someone signed in here goes straight to the provider, not a login or chooser page", async () => {
    setProviderForTesting("github", createGithubProvider({
        clientId: "id", clientSecret: "s", redirectUri: "http://localhost:3000/auth/github/callback",
        fetchImpl: async () => new Response("{}", { status: 404 }),
    }));

    const agent = request.agent(app);
    await login(agent, A);

    // Without prompt=login a signed-in user is not sent to the provider (they are already signed in).
    const plain = await authorize(agent, client, { provider: "github" });
    assert.equal(plain.headers.location, "/oauth/consent");

    const res = await authorize(agent, client, { provider: "github", prompt: "login" });
    assert.equal(res.headers.location, "/auth/github");
    const start = await agent.get("/auth/github");
    assert.match(start.headers.location, /^https:\/\/github\.com\/login\/oauth\/authorize/);
    assert.match(start.headers.location, /prompt=select_account/);
});
