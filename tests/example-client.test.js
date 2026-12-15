/**
 * Proof that the example client app in /examples really works against our server.
 *
 * Two real HTTP servers run (the auth server and the example client). A small
 * "browser" below follows redirects and keeps cookies, exactly like a person would:
 *   client / -> client /login -> auth /oauth/authorize -> auth /auth/login (type password)
 *   -> auth /oauth/consent (click Approve) -> client /callback -> client / (logged in)
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { randomBytes } from "node:crypto";

import authApp from "../src/app.js";
import env from "../src/config/env.js";
import prisma from "../src/config/prisma.js";
import { hashPassword } from "../src/services/password.service.js";
import { registerOAuthClient } from "../src/services/oauthClient.service.js";
import { createClientApp } from "../examples/client-app/app.js";

const suffix = randomBytes(5).toString("hex");
const EMAIL = `example-${suffix}@example.test`;
const PASSWORD = "an example password 123";

let authServer, clientServer, authUrl, clientUrl, registered;

const listen = (server) =>
    new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server.address().port)));

/** Minimal browser: manual redirects, one shared cookie jar (like localhost in a real browser). */
function createBrowser() {
    const jar = new Map();

    async function request(url, { method = "GET", form } = {}) {
        for (let hop = 0; hop < 15; hop++) {
            const response = await fetch(url, {
                method,
                redirect: "manual",
                headers: {
                    ...(jar.size ? { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } : {}),
                    ...(form ? { "Content-Type": "application/x-www-form-urlencoded" } : {}),
                },
                body: form ? new URLSearchParams(form) : undefined,
            });

            for (const cookie of response.headers.getSetCookie()) {
                const [pair] = cookie.split(";");
                const index = pair.indexOf("=");
                jar.set(pair.slice(0, index), pair.slice(index + 1));
            }

            if (response.status >= 300 && response.status < 400) {
                url = new URL(response.headers.get("location"), url).toString();
                method = "GET";
                form = undefined;
                continue;
            }

            return { status: response.status, text: await response.text(), url };
        }

        throw new Error("too many redirects");
    }

    return { request };
}

const csrfFrom = (html) => /name="_csrf" value="([^"]+)"/.exec(html)[1];

before(async () => {
    await prisma.user.create({
        data: { email: EMAIL, passwordHash: await hashPassword(PASSWORD), emailVerified: true },
    });

    authServer = http.createServer(authApp);
    clientServer = http.createServer();

    const authPort = await listen(authServer);
    const clientPort = await listen(clientServer);
    authUrl = `http://127.0.0.1:${authPort}`;
    clientUrl = `http://127.0.0.1:${clientPort}`;

    // "Register Project A" with the auth server (what the admin API does).
    registered = await registerOAuthClient({
        name: `Example ${suffix}`,
        redirectUris: [`${clientUrl}/callback`],
        grantTypes: ["authorization_code"],
        scopes: ["openid", "profile", "email"],
    });

    clientServer.on("request", createClientApp({
        authServerUrl: authUrl,
        clientId: registered.client.clientId,
        clientSecret: registered.clientSecret,
        redirectUri: `${clientUrl}/callback`,
        // The test server listens on a random port, but tokens name PUBLIC_BASE_URL as issuer.
        issuer: env.PUBLIC_BASE_URL,
        jwksUri: `${authUrl}/oauth/jwks`,
    }));
});

after(async () => {
    authServer.close();
    clientServer.close();
    await prisma.user.deleteMany({ where: { email: EMAIL } });
    await prisma.oAuthClient.deleteMany({ where: { id: registered.client.id } });
    await prisma.$disconnect();
});

test("a separate project logs a user in through the auth server, end to end", async () => {
    const browser = createBrowser();

    // 1. Not logged in yet.
    const home = await browser.request(`${clientUrl}/`);
    assert.match(home.text, /Log in/);

    // 2. Click "Log in": redirected through the auth server, which asks for a password.
    const loginPage = await browser.request(`${clientUrl}/login`);
    assert.ok(loginPage.url.startsWith(`${authUrl}/auth/login`), `landed on ${loginPage.url}`);

    // 3. Type the password. The auth server continues to the consent screen.
    const consentPage = await browser.request(`${authUrl}/auth/login`, {
        method: "POST",
        form: { _csrf: csrfFrom(loginPage.text), email: EMAIL, password: PASSWORD },
    });
    assert.ok(consentPage.url.startsWith(`${authUrl}/oauth/consent`), `landed on ${consentPage.url}`);
    assert.match(consentPage.text, /Example/);

    // 4. Click "Approve": back to the client app, now logged in.
    const welcome = await browser.request(`${authUrl}/oauth/consent`, {
        method: "POST",
        form: { _csrf: csrfFrom(consentPage.text), decision: "approve" },
    });
    assert.equal(welcome.url, `${clientUrl}/`);
    assert.match(welcome.text, new RegExp(`id="email">${EMAIL.replace(/[.+]/g, "\\$&")}<`));

    // 5. Still logged in on the next visit; the client has no password anywhere.
    const again = await browser.request(`${clientUrl}/`);
    assert.match(again.text, /Logged in as/);

    // 6. Logging out revokes the token at the auth server.
    const token = await prisma.accessToken.findFirst({
        where: { client: { clientId: registered.client.clientId } },
    });
    assert.equal(token.revokedAt, null);

    const loggedOut = await browser.request(`${clientUrl}/logout`);
    assert.match(loggedOut.text, /Log in/);

    const revoked = await prisma.accessToken.findUnique({ where: { id: token.id } });
    assert.ok(revoked.revokedAt, "token revoked at the auth server");
});

test("the client rejects a forged callback (wrong state) and a denied login", async () => {
    const browser = createBrowser();
    await browser.request(`${clientUrl}/login`); // starts a login, remembers the real state

    const forged = await browser.request(`${clientUrl}/callback?code=stolen&state=wrong`);
    assert.equal(forged.status, 400);

    const denied = await browser.request(`${clientUrl}/callback?error=access_denied`);
    assert.equal(denied.status, 400);
    assert.match(denied.text, /Login failed/);
});

test("a user who clicks Deny comes back to the client with an error, not logged in", async () => {
    const browser = createBrowser();
    const loginPage = await browser.request(`${clientUrl}/login`);
    const consentPage = await browser.request(`${authUrl}/auth/login`, {
        method: "POST",
        form: { _csrf: csrfFrom(loginPage.text), email: EMAIL, password: PASSWORD },
    });
    console.log("DEBUG consent url:", consentPage.url, consentPage.status, consentPage.text.slice(0, 200));
    const result = await browser.request(`${authUrl}/oauth/consent`, {
        method: "POST",
        form: { _csrf: csrfFrom(consentPage.text), decision: "deny" },
    });
    assert.equal(result.status, 400);
    assert.match(result.text, /access_denied/);
});
