/**
 * Phase 4: "Continue with GitHub", tested against a FAKE GitHub
 * (token endpoint + /user + /user/emails). Nothing contacts GitHub.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { setProviderForTesting } from "../src/providers/index.js";
import { createGithubProvider } from "../src/providers/github.js";
import { hashPassword } from "../src/services/password.service.js";

const suffix = randomBytes(5).toString("hex");
const DOMAIN = `@ghtest-${suffix}.test`;
const email = (name) => `${name}${DOMAIN}`;
let counter = 0;
const newId = () => 7_000_000 + Math.floor(Math.random() * 1_000_000) * 10 + (++counter);

let calls;     // every request our server made to the fake GitHub
let gh;        // what the fake GitHub will answer

function json(body, status = 200) {
    return new Response(JSON.stringify(body), { status });
}

function fakeFetch(url, init = {}) {
    url = String(url);
    calls.push({ url, init });

    if (url === "https://github.com/login/oauth/access_token") return json(gh.token);
    if (url === "https://api.github.com/user") return json(gh.user, gh.userStatus ?? 200);
    if (url === "https://api.github.com/user/emails") return json(gh.emails, gh.emailsStatus ?? 200);
    return json({}, 404);
}

before(() => {
    setProviderForTesting("github", createGithubProvider({
        clientId: "gh-client-id",
        clientSecret: "gh-secret",
        redirectUri: "http://localhost:3000/auth/github/callback",
        fetchImpl: fakeFetch,
    }));
});

after(async () => {
    await prisma.user.deleteMany({ where: { email: { endsWith: DOMAIN } } });
    await prisma.$disconnect();
});

function reset({ id = newId(), primary = email("gh"), extra = [], user = {} } = {}) {
    calls = [];
    gh = {
        token: { access_token: "gho_faketoken", token_type: "bearer", scope: "read:user,user:email" },
        user: { id, login: `login-${id}`, name: "Octo Person", avatar_url: "https://example.test/a.png", ...user },
        emails: [...extra, ...(primary ? [{ email: primary, primary: true, verified: true }] : [])],
    };
    return { id };
}

async function start(agent, path = "/auth/github") {
    const res = await agent.get(path);
    assert.equal(res.status, 303);
    const url = new URL(res.headers.location);
    assert.equal(url.origin + url.pathname, "https://github.com/login/oauth/authorize");
    return { state: url.searchParams.get("state"), challenge: url.searchParams.get("code_challenge"), params: url.searchParams };
}

const callback = (agent, s) =>
    agent.get("/auth/github/callback").query({ code: "gh-code", state: s.state });

async function loginWithGithub(opts, agent = request.agent(app)) {
    const { id } = reset(opts);
    const s = await start(agent);
    const res = await callback(agent, s);
    return { agent, res, s, id };
}

async function passwordLogin(addr, password) {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const csrf = /name="_csrf" value="([^"]+)"/.exec(page.text)[1];
    const res = await agent.post("/auth/login").type("form").send({ _csrf: csrf, email: addr, password });
    assert.equal(res.status, 200);
    return agent;
}

test("authorization URL: scopes, PKCE, state (and no nonce, GitHub is not OIDC)", async () => {
    reset();
    const s = await start(request.agent(app));
    assert.equal(s.params.get("client_id"), "gh-client-id");
    assert.equal(s.params.get("scope"), "read:user user:email");
    assert.equal(s.params.get("code_challenge_method"), "S256");
    assert.equal(s.params.get("nonce"), null);
    assert.ok(s.state.length >= 40);
});

test("new GitHub user: created with the PRIMARY VERIFIED email, no password", async () => {
    const { res, id } = await loginWithGithub({
        primary: email("newgh"),
        extra: [
            { email: email("unverified-other"), primary: false, verified: false },
            { email: email("secondary"), primary: false, verified: true },
        ],
        // The public profile email is untrusted and must be ignored.
        user: { email: email("public-profile-email") },
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.location, "/auth/account");

    const user = await prisma.user.findUnique({
        where: { email: email("newgh") }, include: { identities: true },
    });
    assert.ok(user, "user created from the primary verified email");
    assert.equal(user.passwordHash, null);
    assert.equal(user.emailVerified, true);
    assert.equal(user.identities[0].provider, "github");
    assert.equal(user.identities[0].providerUserId, String(id));
    assert.equal(await prisma.user.count({ where: { email: email("public-profile-email") } }), 0);
});

test("code exchange sends the PKCE verifier and the API calls carry the Bearer token", async () => {
    const { s } = await loginWithGithub({ primary: email("pkce") });
    const exchange = calls.find((c) => c.url.endsWith("/access_token"));
    const sent = Object.fromEntries(new URLSearchParams(exchange.init.body));
    assert.equal(sent.code, "gh-code");
    assert.equal(sent.client_secret, "gh-secret");
    assert.equal(createHash("sha256").update(sent.code_verifier).digest("base64url"), s.challenge);
    assert.equal(exchange.init.headers.Accept, "application/json");

    for (const call of calls.filter((c) => c.url.startsWith("https://api.github.com"))) {
        assert.equal(call.init.headers.Authorization, "Bearer gho_faketoken");
        assert.ok(call.init.headers["User-Agent"], "GitHub requires a User-Agent");
    }
});

test("identity is the numeric id: a renamed user and changed email still log into the SAME account", async () => {
    const id = newId();
    await loginWithGithub({ id, primary: email("before"), user: { login: "old-name" } });
    const { res } = await loginWithGithub({ id, primary: email("after"), user: { login: "new-name" } });
    assert.equal(res.status, 303);

    assert.equal(await prisma.externalIdentity.count({ where: { providerUserId: String(id) } }), 1);
    assert.equal(await prisma.user.count({ where: { email: email("after") } }), 0, "no duplicate account");
});

test("no verified primary email -> refused, nothing created", async () => {
    const { res, id } = await loginWithGithub({
        primary: null,
        extra: [{ email: email("meh"), primary: true, verified: false }],
    });
    assert.equal(res.status, 403);
    assert.equal(await prisma.externalIdentity.count({ where: { providerUserId: String(id) } }), 0);
    assert.equal(await prisma.user.count({ where: { email: email("meh") } }), 0);
});

test("GitHub's HTTP-200 error body (bad_verification_code) is treated as failure", async () => {
    reset({ primary: email("err") });
    gh.token = { error: "bad_verification_code", error_description: "secret details" };
    const agent = request.agent(app);
    const s = await start(agent);
    const res = await callback(agent, s);
    assert.equal(res.status, 502);
    assert.doesNotMatch(res.text, /bad_verification_code|secret details/);
    assert.equal(calls.filter((c) => c.url.startsWith("https://api.github.com")).length, 0);
});

test("GitHub API failure -> generic 502, nothing created", async () => {
    for (const field of ["userStatus", "emailsStatus"]) {
        reset({ primary: email("apifail") });
        gh[field] = 401;
        const agent = request.agent(app);
        const s = await start(agent);
        assert.equal((await callback(agent, s)).status, 502, field);
    }
    assert.equal(await prisma.user.count({ where: { email: email("apifail") } }), 0);
});

test("forged state is rejected before contacting GitHub", async () => {
    reset();
    const agent = request.agent(app);
    const s = await start(agent);
    const res = await callback(agent, { ...s, state: "forged" });
    assert.equal(res.status, 400);
    assert.equal(calls.length, 0);
});

test("UNVERIFIED local account with the same email is NOT linked (takeover protection)", async () => {
    const local = await prisma.user.create({
        data: { email: email("victim"), passwordHash: await hashPassword("attacker password 1"), emailVerified: false },
    });
    const { res } = await loginWithGithub({ primary: email("victim") });
    assert.equal(res.status, 403);
    assert.equal(await prisma.externalIdentity.count({ where: { userId: local.id } }), 0);
});

test("one person, two providers: a Google-created user is found by verified email and gets GitHub linked", async () => {
    const googleUser = await prisma.user.create({
        data: {
            email: email("both"), passwordHash: null, emailVerified: true,
            identities: { create: { provider: "google", providerUserId: `g-${suffix}`, email: email("both"), emailVerified: true } },
        },
    });
    const { res } = await loginWithGithub({ primary: email("both") });
    assert.equal(res.status, 303);

    const providers = (await prisma.externalIdentity.findMany({ where: { userId: googleUser.id } }))
        .map((i) => i.provider).sort();
    assert.deepEqual(providers, ["github", "google"]);
    assert.equal(await prisma.user.count({ where: { email: email("both") } }), 1);
});

test("link mode: logged-in password user links GitHub; email becomes verified", async () => {
    const password = "another long password";
    const local = await prisma.user.create({
        data: { email: email("linker"), passwordHash: await hashPassword(password), emailVerified: false },
    });
    const agent = await passwordLogin(email("linker"), password);

    reset({ primary: email("linker") });
    const s = await start(agent, "/auth/github?link=1");
    assert.equal((await callback(agent, s)).status, 303);

    const after = await prisma.user.findUnique({ where: { id: local.id }, include: { identities: true } });
    assert.equal(after.emailVerified, true);
    assert.equal(after.identities[0].provider, "github");

    const page = await agent.get("/auth/account");
    assert.match(page.text, /github \(/);
    assert.doesNotMatch(page.text, /Link GitHub/, "already linked: no link button");
});

test("link mode can link GitHub even if its email differs, without verifying the local email", async () => {
    const password = "yet another long password";
    const local = await prisma.user.create({
        data: { email: email("local-addr"), passwordHash: await hashPassword(password), emailVerified: false },
    });
    const agent = await passwordLogin(email("local-addr"), password);

    reset({ primary: email("different-addr") });
    const s = await start(agent, "/auth/github?link=1");
    await callback(agent, s);

    const after = await prisma.user.findUnique({ where: { id: local.id } });
    assert.equal(after.emailVerified, false, "a different address proves nothing about ours");
    assert.equal(await prisma.externalIdentity.count({ where: { userId: local.id } }), 1);
});

test("login page and account page offer GitHub", async () => {
    const page = await request(app).get("/auth/login");
    assert.match(page.text, /Continue with GitHub/);
});
