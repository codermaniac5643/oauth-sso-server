import { Router } from "express";
import { randomBytes } from "node:crypto";
import { sha256Hex } from "../utils/crypto.js";
import { escapeHtml } from "../utils/html.js";
import { saveSession } from "../utils/session.js";
import prisma from "../config/prisma.js";
import { getProvider } from "../providers/index.js";
import { getCsrfToken, isValidCsrfToken } from "../utils/csrf.js";

const authorizationRoutes = Router();

// LEARN: `offline_access` is the standard scope meaning "let me keep access
// after the user leaves", i.e. issue a refresh token.
const ALLOWED_SCOPES = ["openid", "profile", "email", "offline_access"];

function addQueryParameters(redirectUri, parameters) {
    const url = new URL(redirectUri);

    for (const [key, value] of Object.entries(parameters)) {
        if (value !== undefined && value !== null) {
            url.searchParams.set(key, value);
        }
    }

    return url.toString();
}

// LEARN: a client can limit which login methods it accepts (e.g. only Google).
// The session remembers how the user signed in (`authMethod`: "password",
// "google", "github"); an empty allowedProviders list means "anything goes".
function loginMethodAllowed(client, req) {
    if (client.allowedProviders.length === 0) {
        return true;
    }

    return client.allowedProviders.includes(req.session.authMethod);
}

// Creates the consent record + one-time code and sends the browser back to the
// client. Used by the consent form and by first-party auto-approval.
async function approveAndRedirect(req, res, client, pending) {
    await prisma.userConsent.upsert({
        where: {
            userId_oauthClientId: {
                userId: req.session.userId,
                oauthClientId: client.id,
            },
        },
        create: {
            userId: req.session.userId,
            oauthClientId: client.id,
            scopes: pending.scopes,
        },
        update: {
            scopes: pending.scopes,
        },
    });

    // The raw authorization code is returned to the client once.
    // Only its SHA-256 hash is stored in the database.
    const code = randomBytes(32).toString("base64url");

    await prisma.authorizationCode.create({
        data: {
            codeHash: sha256Hex(code),
            oauthClientId: client.id,
            userId: req.session.userId,
            redirectUri: pending.redirectUri,
            scopes: pending.scopes,
            codeChallenge: pending.codeChallenge,
            codeChallengeMethod: pending.codeChallengeMethod,
            nonce: pending.nonce || null,
            expiresAt: new Date(Date.now() + 5 * 60 * 1000),
        },
    });

    delete req.session.pendingAuthorization;
    await saveSession(req);

    return res.redirect(303, addQueryParameters(pending.redirectUri, {
        code,
        state: pending.state,
    }));
}

authorizationRoutes.get("/authorize", async (req, res) => {
    const {
        response_type: responseType,
        client_id: clientId,
        redirect_uri: redirectUri,
        scope,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod,
        nonce,
        provider,
        prompt,
    } = req.query;

    if (
        responseType !== "code" ||
        typeof clientId !== "string" ||
        typeof redirectUri !== "string" ||
        typeof state !== "string" ||
        state.length === 0 ||
        state.length > 1024
    ) {
        return res.status(400).json({ error: "invalid_request" });
    }

    const client = await prisma.oAuthClient.findUnique({
        where: { clientId },
    });

    if (!client || client.disabledAt) {
        return res.status(400).json({ error: "invalid_client" });
    }

    if (!client.redirectUris.includes(redirectUri)) {
        return res.status(400).json({ error: "invalid_redirect_uri" });
    }

    if (!client.grantTypes.includes("authorization_code")) {
        return res.status(400).json({ error: "unauthorized_client" });
    }

    if (
        typeof codeChallenge !== "string" ||
        !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge) ||
        codeChallengeMethod !== "S256"
    ) {
        return res.status(400).json({
            error: "invalid_request",
            error_description: "A valid PKCE S256 code challenge is required",
        });
    }

    const requestedScopes =
        typeof scope === "string" && scope.trim()
            ? [...new Set(scope.trim().split(/\s+/))]
            : [];

    if (!requestedScopes.every((item) => client.scopes.includes(item))) {
        return res.status(400).json({ error: "invalid_scope" });
    }

    if (!requestedScopes.every((item) => ALLOWED_SCOPES.includes(item))) {
        return res.status(400).json({ error: "invalid_scope" });
    }

    // A refresh token can only be issued to clients registered for that grant.
    if (
        requestedScopes.includes("offline_access") &&
        !client.grantTypes.includes("refresh_token")
    ) {
        return res.status(400).json({
            error: "invalid_scope",
            error_description: "This client is not allowed offline_access",
        });
    }

    // LEARN: `nonce` is an OIDC replay guard. The client invents it, we copy it
    // into the id_token, and the client checks it came back unchanged.
    if (nonce !== undefined && (typeof nonce !== "string" || nonce.length > 512)) {
        return res.status(400).json({
            error: "invalid_request",
            error_description: "nonce must be a string of at most 512 characters",
        });
    }

    // LEARN (OIDC `prompt`): by default, someone already signed in here is passed straight
    // through, so a client never learns there was a choice. A client can ask for more:
    //   prompt=select_account  show "Continue as <you> / Use a different account"
    //   prompt=login           ignore the current sign-in and ask for credentials again
    const promptValues = typeof prompt === "string" ? prompt.split(/\s+/) : [];
    const forceLogin = promptValues.includes("login");
    const chooseAccount = !forceLogin && promptValues.includes("select_account");

    req.session.pendingAuthorization = {
        needsAccountChoice: chooseAccount && Boolean(req.session.userId),
        nonce: nonce || null,
        clientId,
        redirectUri,
        scopes: requestedScopes,
        state,
        codeChallenge,
        codeChallengeMethod,
    };

    if (forceLogin && req.session.userId) {
        signOutOfThisServer(req);
    }

    // The pending request lives in the session: make sure it is stored BEFORE the
    // browser follows the redirect (see utils/session.js).
    await saveSession(req);

    if (!req.session.userId) {
        // LEARN: a client may name the provider it wants ("google" or "github"), so the
        // person goes straight there instead of choosing on our login page. Only an
        // enabled provider is honoured; /auth/:provider still applies the client's
        // allowedProviders, so naming one cannot get around that rule.
        if (typeof provider === "string" && getProvider(provider)) {
            return res.redirect(303, `/auth/${provider}`);
        }
        return res.redirect(303, "/auth/login");
    }

    return res.redirect(303, req.session.pendingAuthorization.needsAccountChoice
        ? "/oauth/account"
        : "/oauth/consent");
});

// Ends the sign-in on THIS server only (the pending request is kept, so the person
// can sign in as someone else and carry on). Does not touch the client app's session.
function signOutOfThisServer(req) {
    delete req.session.userId;
    delete req.session.authMethod;
    delete req.session.mfaVerified;
}

authorizationRoutes.get("/account", async (req, res, next) => {
    try {
        const pending = req.session.pendingAuthorization;

        if (!req.session.userId || !pending) {
            return res.redirect(303, "/auth/login");
        }

        const [user, client] = await Promise.all([
            prisma.user.findUnique({ where: { id: req.session.userId } }),
            prisma.oAuthClient.findUnique({ where: { clientId: pending.clientId } }),
        ]);

        if (!user || !client || client.disabledAt) {
            delete req.session.pendingAuthorization;
            return res.status(400).send("The authorization request is no longer valid");
        }

        return res.type("html").send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Choose an account</title></head>
      <body>
        <h1>Choose an account</h1>
        <p>to continue to <strong>${escapeHtml(client.name)}</strong></p>
        <form method="post" action="/oauth/account">
          <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
          <p><button type="submit" name="decision" value="continue">
            Continue as ${escapeHtml(user.email)}
          </button></p>
          <p><button type="submit" name="decision" value="switch">
            Use a different account
          </button></p>
        </form>
      </body>
    </html>`);
    } catch (error) {
        return next(error);
    }
});

authorizationRoutes.post("/account", async (req, res, next) => {
    try {
        const pending = req.session.pendingAuthorization;

        if (!req.session.userId || !pending) {
            return res.redirect(303, "/auth/login");
        }

        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        if (!["continue", "switch"].includes(req.body.decision)) {
            return res.status(400).send("Invalid choice");
        }

        pending.needsAccountChoice = false;

        if (req.body.decision === "switch") {
            signOutOfThisServer(req);
        }

        req.session.pendingAuthorization = pending;
        await saveSession(req);

        return res.redirect(303, req.body.decision === "switch" ? "/auth/login" : "/oauth/consent");
    } catch (error) {
        return next(error);
    }
});

authorizationRoutes.get("/consent", async (req, res) => {
    if (!req.session.userId) {
        return res.redirect(303, "/auth/login");
    }

    const pending = req.session.pendingAuthorization;

    if (!pending) {
        return res.status(400).send("No pending authorization request");
    }

    // The client asked for an account choice that has not been made yet.
    if (pending.needsAccountChoice) {
        return res.redirect(303, "/oauth/account");
    }

    const client = await prisma.oAuthClient.findUnique({
        where: { clientId: pending.clientId },
    });

    if (
        !client ||
        client.disabledAt ||
        !client.redirectUris.includes(pending.redirectUri)
    ) {
        delete req.session.pendingAuthorization;
        return res.status(400).send("The authorization request is no longer valid");
    }

    if (!loginMethodAllowed(client, req)) {
        // Signed in with a method this client does not accept: sign out and
        // ask again, the login page will only offer the allowed methods.
        delete req.session.userId;
        delete req.session.authMethod;
        await saveSession(req);
        return res.redirect(303, "/auth/login");
    }

    // First-party clients (our own apps) skip the consent screen.
    if (client.isFirstParty) {
        return approveAndRedirect(req, res, client, pending);
    }

    const csrfToken = getCsrfToken(req);
    const clientName = escapeHtml(client.name);

    const scopes = pending.scopes.length
        ? `<ul>${pending.scopes.map(
            (scope) => `<li>${escapeHtml(scope)}</li>`
        ).join("")}</ul>`
        : "<p>No additional scopes requested.</p>";

    return res.type("html").send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Authorize application</title></head>
      <body>
        <h1>Authorize application</h1>
        <p><strong>${clientName}</strong> is requesting access to:</p>
        ${scopes}
        <form method="post" action="/oauth/consent">
          <input type="hidden" name="_csrf" value="${csrfToken}">
          <button type="submit" name="decision" value="approve">
            Approve
          </button>
          <button type="submit" name="decision" value="deny">
            Deny
          </button>
        </form>
      </body>
    </html>
  `);
});

authorizationRoutes.post("/consent", async (req, res) => {
    if (!req.session.userId) {
        return res.redirect(303, "/auth/login");
    }

    if (!isValidCsrfToken(req, req.body._csrf)) {
        return res.status(403).send("Invalid CSRF token");
    }

    const pending = req.session.pendingAuthorization;

    if (!pending) {
        return res.status(400).send("No pending authorization request");
    }

    if (pending.needsAccountChoice) {
        return res.status(400).send("Choose an account first");
    }

    if (!["approve", "deny"].includes(req.body.decision)) {
        return res.status(400).send("Invalid consent decision");
    }

    const client = await prisma.oAuthClient.findUnique({
        where: { clientId: pending.clientId },
    });

    if (
        !client ||
        client.disabledAt ||
        !client.redirectUris.includes(pending.redirectUri) ||
        !client.grantTypes.includes("authorization_code") ||
        !pending.scopes.every((scope) => client.scopes.includes(scope))
    ) {
        delete req.session.pendingAuthorization;
        return res.status(400).send("The authorization request is no longer valid");
    }

    if (req.body.decision === "deny") {
        delete req.session.pendingAuthorization;
        await saveSession(req);

        return res.redirect(303, addQueryParameters(pending.redirectUri, {
            error: "access_denied",
            state: pending.state,
        }));
    }

    if (!loginMethodAllowed(client, req)) {
        return res.status(403).send("This sign-in method is not allowed for this application");
    }

    return approveAndRedirect(req, res, client, pending);
});

export default authorizationRoutes;