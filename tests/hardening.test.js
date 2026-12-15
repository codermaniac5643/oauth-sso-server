/**
 * Phase 5: security headers, password hashing upgrade, timing equalisation,
 * expired-row cleanup, and disabled-client access tokens.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, scrypt as scryptCb } from "node:crypto";
import { promisify } from "node:util";
import request from "supertest";

import app from "../src/app.js";
import prisma from "../src/config/prisma.js";
import { purgeExpired } from "../src/jobs/cleanup.js";
import { registerOAuthClient } from "../src/services/oauthClient.service.js";
import { sha256Hex } from "../src/utils/crypto.js";
import {
    hashPassword,
    passwordNeedsRehash,
    verifyLoginPassword,
    verifyPassword,
} from "../src/services/password.service.js";

const scrypt = promisify(scryptCb);
const suffix = randomBytes(5).toString("hex");
const DOMAIN = `@hard-${suffix}.test`;
const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];
const createdClients = [];

after(async () => {
    await prisma.user.deleteMany({ where: { email: { endsWith: DOMAIN } } });
    await prisma.oAuthClient.deleteMany({ where: { id: { in: createdClients } } });
    await prisma.$disconnect();
});

async function passwordLogin(email, password) {
    const agent = request.agent(app);
    const page = await agent.get("/auth/login");
    const started = performance.now();
    const res = await agent.post("/auth/login").type("form")
        .send({ _csrf: csrfFrom(page.text), email, password });
    return { res, ms: performance.now() - started };
}

// ---------------------------------------------------------------- headers

test("security headers: CSP, clickjacking, nosniff, no X-Powered-By, no HSTS over http", async () => {
    const res = await request(app).get("/auth/login");
    const csp = res.headers["content-security-policy"];

    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /form-action/, "form-action would block the consent redirect");
    assert.doesNotMatch(csp, /upgrade-insecure-requests/, "would break http://localhost");
    assert.equal(res.headers["x-frame-options"], "DENY");
    assert.equal(res.headers["x-content-type-options"], "nosniff");
    assert.equal(res.headers["x-powered-by"], undefined);
    assert.equal(res.headers["strict-transport-security"], undefined);
});

test("credential-bearing routes are never cached", async () => {
    for (const path of ["/auth/login", "/api/me"]) {
        const res = await request(app).get(path);
        assert.equal(res.headers["cache-control"], "no-store", path);
    }
    const token = await request(app).post("/oauth/token").type("form").send({ grant_type: "x" });
    assert.equal(token.headers["cache-control"], "no-store");
});

// ---------------------------------------------------------------- password hashing

test("new hashes carry their parameters and verify", async () => {
    const hash = await hashPassword("a perfectly fine password");
    assert.match(hash, /^scrypt\$65536\$8\$2\$[a-f0-9]{32}\$[a-f0-9]{128}$/);
    assert.equal(await verifyPassword("a perfectly fine password", hash), true);
    assert.equal(await verifyPassword("a perfectly fine passwor", hash), false);
    assert.equal(passwordNeedsRehash(hash), false);
});

test("legacy salt:key hashes still verify and are flagged for upgrade", async () => {
    const salt = randomBytes(16).toString("hex");
    const key = await scrypt("legacy password 123", salt, 64);
    const legacy = `${salt}:${key.toString("hex")}`;

    assert.equal(await verifyPassword("legacy password 123", legacy), true);
    assert.equal(await verifyPassword("nope", legacy), false);
    assert.equal(passwordNeedsRehash(legacy), true);
});

test("malformed or hostile stored hashes are rejected, never crash or allocate huge memory", async () => {
    const key = "a".repeat(128);
    const bad = [
        null, undefined, "", "garbage", "scrypt$", `scrypt$65536$8$2$salt`,
        `scrypt$1073741824$8$2$salt$${key}`,    // N far above our maximum
        `scrypt$65537$8$2$salt$${key}`,         // N not a power of two
        `scrypt$65536$8$99$salt$${key}`,        // p out of range
        `a:b:c`,
    ];
    for (const stored of bad) {
        assert.equal(await verifyPassword("x", stored), false, String(stored));
        assert.equal(passwordNeedsRehash(stored), false, String(stored));
    }
});

test("login upgrades a legacy hash to the current parameters (and only on success)", async () => {
    const password = "upgrade me please 1";
    const salt = randomBytes(16).toString("hex");
    const legacy = `${salt}:${(await scrypt(password, salt, 64)).toString("hex")}`;
    const email = `legacy${DOMAIN}`;
    const user = await prisma.user.create({ data: { email, passwordHash: legacy } });

    const wrong = await passwordLogin(email, "wrong password 12345");
    assert.equal(wrong.res.status, 401);
    assert.equal((await prisma.user.findUnique({ where: { id: user.id } })).passwordHash, legacy);

    const ok = await passwordLogin(email, password);
    assert.equal(ok.res.status, 200);
    const upgraded = (await prisma.user.findUnique({ where: { id: user.id } })).passwordHash;
    assert.match(upgraded, /^scrypt\$65536\$8\$2\$/);

    const again = await passwordLogin(email, password);
    assert.equal(again.res.status, 200, "still works with the upgraded hash");
});

// ---------------------------------------------------------------- timing

test("unknown email and password-less users still cost a full password hash", async () => {
    const socialEmail = `social${DOMAIN}`;
    await prisma.user.create({ data: { email: socialEmail, passwordHash: null } });

    const real = await prisma.user.create({
        data: { email: `real${DOMAIN}`, passwordHash: await hashPassword("some password 1234") },
    });
    void real;

    const wrongPassword = await passwordLogin(`real${DOMAIN}`, "not the password 1");
    const unknown = await passwordLogin(`ghost${DOMAIN}`, "not the password 1");
    const social = await passwordLogin(socialEmail, "not the password 1");

    for (const { res } of [wrongPassword, unknown, social]) {
        assert.equal(res.status, 401);
    }

    // An un-padded "user not found" would answer in a few ms; hashing takes much longer.
    assert.ok(unknown.ms > 20, `unknown email took only ${unknown.ms.toFixed(1)} ms`);
    assert.ok(social.ms > 20, `password-less user took only ${social.ms.toFixed(1)} ms`);

    // And they are in the same ballpark as a genuine wrong password.
    const slowest = Math.max(wrongPassword.ms, unknown.ms, social.ms);
    const fastest = Math.min(wrongPassword.ms, unknown.ms, social.ms);
    assert.ok(slowest / fastest < 6, `timing spread too wide: ${fastest.toFixed(0)}-${slowest.toFixed(0)} ms`);
});

test("verifyLoginPassword never throws on odd input", async () => {
    assert.equal(await verifyLoginPassword(undefined, null), false);
    assert.equal(await verifyLoginPassword("x", "garbage"), false);
});

// ---------------------------------------------------------------- cleanup

test("purgeExpired removes long-expired rows and keeps everything still useful", async () => {
    const user = await prisma.user.create({ data: { email: `purge${DOMAIN}`, passwordHash: null } });
    const { client } = await registerOAuthClient({
        name: `Purge ${suffix}`, redirectUris: ["http://localhost:4000/callback"],
        grantTypes: ["authorization_code", "refresh_token"], scopes: ["openid"],
    });
    createdClients.push(client.id);

    const ago = (hours) => new Date(Date.now() - hours * 3_600_000);
    const ahead = (hours) => new Date(Date.now() + hours * 3_600_000);
    const base = { userId: user.id, oauthClientId: client.id, scopes: ["openid"] };
    const tag = randomBytes(4).toString("hex");

    await prisma.authorizationCode.createMany({ data: [
        { ...base, codeHash: `old-${tag}`, redirectUri: "x", expiresAt: ago(48) },
        { ...base, codeHash: `fresh-${tag}`, redirectUri: "x", expiresAt: ago(1) },
    ] });
    await prisma.accessToken.createMany({ data: [
        { ...base, tokenHash: `old-${tag}`, expiresAt: ago(48) },
        { ...base, tokenHash: `recent-${tag}`, expiresAt: ago(2) },
        { ...base, tokenHash: `valid-${tag}`, expiresAt: ahead(1) },
    ] });
    await prisma.refreshToken.createMany({ data: [
        { ...base, tokenHash: `old-${tag}`, familyId: "f", expiresAt: ago(72) },
        { ...base, tokenHash: `live-${tag}`, familyId: "f", expiresAt: ahead(240) },
    ] });

    const removed = await purgeExpired();
    assert.ok(removed.authorizationCodes >= 1 && removed.accessTokens >= 1 && removed.refreshTokens >= 1);

    const left = async (model, prefix) =>
        (await prisma[model].findMany({ where: { OR: [
            { [model === "authorizationCode" ? "codeHash" : "tokenHash"]: { endsWith: tag } },
        ] } })).map((row) => (row.codeHash ?? row.tokenHash).replace(`-${tag}`, "")).sort();
    void left;

    const names = (rows) => rows.map((r) => (r.codeHash ?? r.tokenHash).replace(`-${tag}`, "")).sort();
    const endsWithTag = (field) => ({ [field]: { endsWith: tag } });

    assert.deepEqual(names(await prisma.authorizationCode.findMany({ where: endsWithTag("codeHash") })), ["fresh"]);
    assert.deepEqual(names(await prisma.accessToken.findMany({ where: endsWithTag("tokenHash") })), ["recent", "valid"]);
    assert.deepEqual(names(await prisma.refreshToken.findMany({ where: endsWithTag("tokenHash") })), ["live"]);
});

// ---------------------------------------------------------------- disabled client

test("access tokens stop working the moment their client is disabled", async () => {
    const user = await prisma.user.create({ data: { email: `tok${DOMAIN}`, passwordHash: null } });
    const { client } = await registerOAuthClient({
        name: `Disable ${suffix}`, redirectUris: ["http://localhost:4000/callback"],
        grantTypes: ["authorization_code"], scopes: ["openid", "profile"],
    });
    createdClients.push(client.id);

    const raw = randomBytes(32).toString("base64url");
    await prisma.accessToken.create({ data: {
        tokenHash: sha256Hex(raw), userId: user.id, oauthClientId: client.id,
        scopes: ["profile"], expiresAt: new Date(Date.now() + 3_600_000),
    } });

    const before = await request(app).get("/api/me").set("Authorization", `Bearer ${raw}`);
    assert.equal(before.status, 200);

    await prisma.oAuthClient.update({ where: { id: client.id }, data: { disabledAt: new Date() } });

    const after = await request(app).get("/api/me").set("Authorization", `Bearer ${raw}`);
    assert.equal(after.status, 401);
    assert.equal(after.body.error, "invalid_token");
});
