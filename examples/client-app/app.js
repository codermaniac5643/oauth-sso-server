/**
 * EXAMPLE CLIENT APP: "Project A" using our auth server to log its users in.
 *
 * This is everything a separate project needs. It has NO user table and NO
 * passwords: it never sees them. It only holds three secrets-or-settings it got
 * when it was registered with the auth server:
 *   clientId, clientSecret, redirectUri
 *
 * Needs only: express, express-session, jose (and Node 18+ for `fetch`).
 */
import express from "express";
import session from "express-session";
import { createHash, randomBytes } from "node:crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const escapeHtml = (value) =>
    String(value).replace(/[&<>"']/g, (c) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[c]);

export function createClientApp({
    authServerUrl,   // e.g. "http://localhost:3000"  (where the auth server runs)
    clientId,        // given to you at registration; public
    clientSecret,    // given to you at registration; KEEP PRIVATE, server-side only
    redirectUri,     // e.g. "http://localhost:4000/callback"; must match registration exactly
    sessionSecret = randomBytes(32).toString("hex"),
    issuer = authServerUrl, // the `iss` the id_token must carry (the server's PUBLIC_BASE_URL)
    jwksUri,                // optional override; normally found through discovery
}) {
    // LEARN (OIDC): the id_token is a signed statement "this is user X, who logged in
    // for app Y". We verify it with the server's PUBLIC keys, published at a URL that
    // the discovery document tells us. No shared secret needed for this part.
    let jwks;

    async function verifyIdToken(idToken, expectedNonce) {
        if (!jwks) {
            let uri = jwksUri;
            if (!uri) {
                const discovery = await (await fetch(
                    new URL("/.well-known/openid-configuration", authServerUrl)
                )).json();
                uri = discovery.jwks_uri;
            }
            jwks = createRemoteJWKSet(new URL(uri));
        }

        const { payload } = await jwtVerify(idToken, jwks, {
            issuer,              // who issued it must be our auth server
            audience: clientId,  // it must have been issued FOR this app
            algorithms: ["RS256"],
        });

        // The nonce must be the one we invented for THIS login (stops replayed tokens).
        if (payload.nonce !== expectedNonce) {
            throw new Error("id_token nonce mismatch");
        }

        return payload;
    }

    const app = express();

    // This app's OWN session: remembers "who is logged in" via a cookie.
    app.use(session({
        name: "client.sid",
        secret: sessionSecret,
        resave: false,
        saveUninitialized: false,
        cookie: { httpOnly: true, sameSite: "lax" },
    }));

    // ---- Home page: logged in or not? -----------------------------------
    app.get("/", (req, res) => {
        const user = req.session.user;

        res.type("html").send(user
            ? `<h1>Welcome</h1>
               <p>Logged in as <strong id="email">${escapeHtml(user.email ?? "(no email scope)")}</strong></p>
               <p>User id: <span id="uid">${escapeHtml(user.id)}</span></p>
               <p><a href="/logout">Log out</a></p>`
            : `<h1>Project A</h1><p><a href="/login">Log in</a></p>`);
    });

    // ---- Step 1: send the user to the auth server -----------------------
    app.get("/login", (req, res, next) => {
        const state = randomBytes(16).toString("base64url");            // anti-CSRF
        const codeVerifier = randomBytes(32).toString("base64url");     // PKCE secret
        const codeChallenge = createHash("sha256")
            .update(codeVerifier).digest("base64url");                   // PKCE public part

        // Remember them for step 2. They never leave this server (except the challenge).
        const nonce = randomBytes(16).toString("base64url");            // OIDC replay guard
        req.session.oauth = { state, codeVerifier, nonce };

        const url = new URL("/oauth/authorize", authServerUrl);
        url.search = new URLSearchParams({
            response_type: "code",
            client_id: clientId,
            redirect_uri: redirectUri,
            scope: "openid profile email",
            state,
            nonce,
            code_challenge: codeChallenge,
            code_challenge_method: "S256",
        }).toString();

        req.session.save((error) => (error ? next(error) : res.redirect(url.toString())));
    });

    // ---- Step 2: the auth server sends the user back here ---------------
    app.get("/callback", async (req, res, next) => {
        try {
            const pending = req.session.oauth;
            delete req.session.oauth;                                    // single use

            if (req.query.error) {
                return res.status(400).send(`Login failed: ${escapeHtml(req.query.error)}`);
            }

            // The state must come back exactly as we sent it, else this isn't our login attempt.
            if (!pending || typeof req.query.code !== "string" || req.query.state !== pending.state) {
                return res.status(400).send("Invalid login response. Please try again.");
            }

            // Trade the one-time code for tokens, server to server.
            const tokenResponse = await fetch(new URL("/oauth/token", authServerUrl), {
                method: "POST",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded",
                    // Proves WE are the registered app: clientId:clientSecret
                    Authorization: "Basic " + Buffer.from(`${clientId}:${clientSecret}`).toString("base64"),
                },
                body: new URLSearchParams({
                    grant_type: "authorization_code",
                    code: req.query.code,
                    redirect_uri: redirectUri,
                    code_verifier: pending.codeVerifier,                 // proves we started this login
                }),
            });

            const tokens = await tokenResponse.json();

            if (!tokenResponse.ok) {
                return res.status(502).send(`Token exchange failed: ${escapeHtml(tokens.error ?? "unknown")}`);
            }

            if (typeof tokens.id_token !== "string") {
                return res.status(502).send("The server did not return an id_token.");
            }

            // Verify signature, issuer, audience, expiry and nonce. Only then trust it.
            let claims;
            try {
                claims = await verifyIdToken(tokens.id_token, pending.nonce);
            } catch {
                return res.status(502).send("The id_token could not be verified.");
            }

            // Log the user in to THIS app. Real apps would also find-or-create
            // their own local profile row keyed by claims.sub here.
            req.session.user = { id: claims.sub, email: claims.email };
            req.session.accessToken = tokens.access_token;

            req.session.save((error) => (error ? next(error) : res.redirect("/")));
        } catch (error) {
            next(error);
        }
    });

    // ---- Log out: tell the auth server to kill the token, then forget it
    app.get("/logout", async (req, res, next) => {
        try {
            const token = req.session.accessToken;

            if (token) {
                await fetch(new URL("/oauth/revoke", authServerUrl), {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/x-www-form-urlencoded",
                        Authorization: "Basic " + Buffer.from(`${clientId}:${clientSecret}`).toString("base64"),
                    },
                    body: new URLSearchParams({ token }),
                });
            }

            req.session.destroy((error) => (error ? next(error) : res.redirect("/")));
        } catch (error) {
            next(error);
        }
    });

    return app;
}
