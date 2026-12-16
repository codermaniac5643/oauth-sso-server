/**
 * Two-step verification (TOTP) tests, Phase 8.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { setProviderForTesting } from "../src/providers/index.js";
import { createGithubProvider } from "../src/providers/github.js";
import { codeForStep, verifyTotp, base32Decode, base32Encode, STEP_SECONDS } from "../src/utils/totp.js";
import { decryptSecret, encryptSecret } from "../src/utils/secretBox.js";
import { resetMfaFailuresForTests } from "../src/routes/mfa.routes.js";

const suffix = randomBytes(5).toString("hex");
const PASSWORD = "mfa test password 123";
const emails = [];
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];
const stepNow = () => Math.floor(Date.now() / 1000 / STEP_SECONDS);
const wrongCode = (secret) => {
    const real = [stepNow() - 1, stepNow(), stepNow() + 1].map((s) => codeForStep(secret, s));
    let c; do { c = String(Math.floor(Math.random() * 1e6)).padStart(6, "0"); } while (real.includes(c));
    return c;
};

async function makeUser(label) {
    const { hashPassword } = await import("../src/services/password.service.js");
    const email = `mfa-${label}-${suffix}@example.test`;
    emails.push(email);
    return prisma.user.create({ data: { email, passwordHash: await hashPassword(PASSWORD), emailVerified: true } });
}

async function passwordLogin(agent, email) {
    const page = await agent.get("/auth/login");
    return agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email, password: PASSWORD });
}

/** Sign in and switch MFA on through the real pages. Returns { secret, recovery[] }. */
async function enableMfaFor(user) {
    const agent = request.agent(app);
    assert.equal((await passwordLogin(agent, user.email)).status, 200);
    const setup = await agent.get("/auth/mfa/setup");
    assert.match(setup.text, /<svg/);
    const secret = /<code>([A-Z2-7]+)<\/code>/.exec(setup.text)[1];
    const done = await agent.post("/auth/mfa/setup").type("form")
        .send({ _csrf: csrfFrom(setup.text), code: codeForStep(secret, stepNow()) });
    assert.equal(done.status, 200);
    const recovery = [...done.text.matchAll(/\b([a-z0-9]{5}-[a-z0-9]{5})\b/g)].map((m) => m[1]);
    return { secret, recovery };
}

before(() => resetMfaFailuresForTests());
after(async () => {
    await prisma.user.deleteMany({ where: { email: { in: emails } } });
    await prisma.$disconnect();
});

// ------------------------------------------------------------------ unit

test("TOTP matches the RFC 6238 test vector and tolerates one step of clock drift", () => {
    const secret = base32Encode(Buffer.from("12345678901234567890"));
    assert.equal(codeForStep(secret, 1, 8), "94287082"); // RFC 6238, time = 59 s
    assert.deepEqual(base32Decode(secret), Buffer.from("12345678901234567890"));

    const now = 1_700_000_000_000;
    const step = Math.floor(now / 1000 / 30);
    assert.equal(verifyTotp(secret, codeForStep(secret, step), { now }), step);
    assert.equal(verifyTotp(secret, codeForStep(secret, step - 1), { now }), step - 1);
    assert.equal(verifyTotp(secret, codeForStep(secret, step + 5), { now }), null);
    assert.equal(verifyTotp(secret, "abc123", { now }), null);
});

test("encrypted secrets round-trip and detect tampering", () => {
    const stored = encryptSecret("JBSWY3DPEHPK3PXP");
    assert.ok(!stored.includes("JBSWY3DPEHPK3PXP"));
    assert.equal(decryptSecret(stored), "JBSWY3DPEHPK3PXP");
    const parts = stored.split(".");
    parts[3] = Buffer.from("tampered!").toString("base64url");
    assert.throws(() => decryptSecret(parts.join(".")));
});

// ------------------------------------------------------------------ flows

test("setup stores the secret encrypted and gives 10 recovery codes", async () => {
    const user = await makeUser("setup");
    const { secret, recovery } = await enableMfaFor(user);
    assert.equal(recovery.length, 10);

    const row = await prisma.user.findUnique({ where: { id: user.id } });
    assert.ok(row.mfaEnabledAt);
    assert.ok(!row.mfaSecretEnc.includes(secret), "secret must not be stored in plaintext");
    const stored = await prisma.mfaRecoveryCode.findMany({ where: { userId: user.id } });
    assert.ok(stored.every((r) => !recovery.includes(r.codeHash)), "recovery codes are hashed");
});

test("a wrong code during setup does not enable MFA", async () => {
    const user = await makeUser("badsetup");
    const agent = request.agent(app);
    await passwordLogin(agent, user.email);
    const setup = await agent.get("/auth/mfa/setup");
    const secret = /<code>([A-Z2-7]+)<\/code>/.exec(setup.text)[1];
    const res = await agent.post("/auth/mfa/setup").type("form")
        .send({ _csrf: csrfFrom(setup.text), code: wrongCode(secret) });
    assert.equal(res.status, 400);
    assert.equal((await prisma.user.findUnique({ where: { id: user.id } })).mfaEnabledAt, null);
});

test("password login with MFA on is NOT a login until the code is entered", async () => {
    const user = await makeUser("login");
    const { secret } = await enableMfaFor(user);

    const agent = request.agent(app);
    const stage1 = await passwordLogin(agent, user.email);
    assert.equal(stage1.status, 303);
    assert.equal(stage1.headers.location, "/auth/mfa");

    // Half signed in: protected pages still bounce to login.
    const account = await agent.get("/auth/account");
    assert.equal(account.headers.location, "/auth/login");

    const form = await agent.get("/auth/mfa");
    const wrong = await agent.post("/auth/mfa").type("form")
        .send({ _csrf: csrfFrom(form.text), code: wrongCode(secret) });
    assert.equal(wrong.status, 401);

    const good = await agent.post("/auth/mfa").type("form")
        .send({ _csrf: csrfFrom(wrong.text), code: codeForStep(secret, stepNow()) });
    assert.equal(good.status, 303);
    assert.equal((await agent.get("/auth/account")).status, 200);
});

test("the same code cannot be used twice (replay)", async () => {
    const user = await makeUser("replay");
    const { secret } = await enableMfaFor(user);
    // enableMfaFor did not consume a login step, so use a fresh slot twice:
    const code = codeForStep(secret, stepNow() + 1);

    const attempt = async () => {
        const agent = request.agent(app);
        await passwordLogin(agent, user.email);
        const form = await agent.get("/auth/mfa");
        return agent.post("/auth/mfa").type("form").send({ _csrf: csrfFrom(form.text), code });
    };

    assert.equal((await attempt()).status, 303);
    assert.equal((await attempt()).status, 401);
});

test("recovery codes work once; five wrong codes end the sign-in attempt", async () => {
    const user = await makeUser("recovery");
    const { secret, recovery } = await enableMfaFor(user);

    const signIn = async (code) => {
        const agent = request.agent(app);
        await passwordLogin(agent, user.email);
        const form = await agent.get("/auth/mfa");
        return { agent, res: await agent.post("/auth/mfa").type("form").send({ _csrf: csrfFrom(form.text), code }) };
    };

    assert.equal((await signIn(recovery[0])).res.status, 303);
    assert.equal((await signIn(recovery[0])).res.status, 401, "used recovery code");

    const agent = request.agent(app);
    await passwordLogin(agent, user.email);
    let form = await agent.get("/auth/mfa");
    let last;
    for (let i = 0; i < 5; i++) {
        last = await agent.post("/auth/mfa").type("form").send({ _csrf: csrfFrom(form.text), code: wrongCode(secret) });
        if (last.status === 401) form = last;
    }
    assert.equal(last.status, 429);
    assert.equal((await agent.get("/auth/mfa")).headers.location, "/auth/login");
});

test("turning MFA off or renewing recovery codes needs a valid code", async () => {
    const user = await makeUser("disable");
    const { secret, recovery } = await enableMfaFor(user);

    // Sign in properly with a code from the NEXT slot, then try to disable with a different one.
    const agent = request.agent(app);
    await passwordLogin(agent, user.email);
    let form = await agent.get("/auth/mfa");
    const login = await agent.post("/auth/mfa").type("form")
        .send({ _csrf: csrfFrom(form.text), code: codeForStep(secret, stepNow() + 1) });
    assert.equal(login.status, 303);

    form = await agent.get("/auth/mfa/disable");
    const bad = await agent.post("/auth/mfa/disable").type("form")
        .send({ _csrf: csrfFrom(form.text), code: wrongCode(secret) });
    assert.equal(bad.status, 401);
    assert.ok((await prisma.user.findUnique({ where: { id: user.id } })).mfaEnabledAt);

    const ok = await agent.post("/auth/mfa/disable").type("form")
        .send({ _csrf: csrfFrom(bad.text), code: recovery[0] });
    assert.equal(ok.status, 303);
    const row = await prisma.user.findUnique({ where: { id: user.id } });
    assert.equal(row.mfaEnabledAt, null);
    assert.equal(row.mfaSecretEnc, null);
    assert.equal(await prisma.mfaRecoveryCode.count({ where: { userId: user.id } }), 0);
});

test("social sign-in cannot skip MFA either", async () => {
    const user = await makeUser("github");
    await enableMfaFor(user);

    const json = (body) => new Response(JSON.stringify(body), { status: 200 });
    setProviderForTesting("github", createGithubProvider({
        clientId: "id", clientSecret: "s", redirectUri: "http://localhost:3000/auth/github/callback",
        fetchImpl: (url) => {
            url = String(url);
            if (url.endsWith("/access_token")) return json({ access_token: "gho_x", token_type: "bearer" });
            if (url.endsWith("/user")) return json({ id: 9_100_000 + Math.floor(Math.random() * 90000), login: "x", name: "X" });
            return json([{ email: user.email, primary: true, verified: true }]);
        },
    }));

    const agent = request.agent(app);
    const start = await agent.get("/auth/github");
    const state = new URL(start.headers.location).searchParams.get("state");
    const cb = await agent.get("/auth/github/callback").query({ code: "c", state });
    assert.equal(cb.status, 303);
    assert.equal(cb.headers.location, "/auth/mfa");
    assert.equal((await agent.get("/auth/account")).headers.location, "/auth/login");
});
