import { Router } from "express";
import { timingSafeEqual } from "node:crypto";

import { getProvider } from "../providers/index.js";
import { generateSocialSecrets, ProviderError } from "../providers/common.js";
import { IdentityError, resolveUserFromProfile } from "../services/identity.service.js";
import { escapeHtml } from "../utils/html.js";
import { startSession } from "../utils/loginSession.js";
import { getPendingClient, methodAllowedForClient } from "../services/loginPolicy.service.js";

const socialRoutes = Router();

const SOCIAL_SESSION_MAX_AGE_MS = 10 * 60 * 1000;

function errorPage(res, status, message) {
    return res.status(status).type("html").send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Sign-in problem</title></head>
      <body>
        <h1>Sign-in problem</h1>
        <p>${escapeHtml(message)}</p>
        <p><a href="/auth/login">Back to sign in</a></p>
      </body>
    </html>`);
}

function sameValue(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const x = Buffer.from(a);
    const y = Buffer.from(b);
    return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * Step 1: the user clicked "Continue with Google".
 * LEARN: we invent three random values and keep them in the server-side session:
 *   state         comes back in the callback; proves the callback belongs to the
 *                 browser that started it (stops login CSRF)
 *   nonce         ends up inside the id_token (stops token replay)
 *   codeVerifier  PKCE secret for the code exchange
 * Only the hashed/derived forms ever travel through the user's browser.
 */
socialRoutes.get("/:provider", async (req, res, next) => {
    const provider = getProvider(req.params.provider);
    if (!provider) return next(); // unknown provider -> 404

    const linking = req.query.link === "1";

    try {
        // Enforce the client's allowedProviders (not only on the login page).
        if (!linking) {
            const client = await getPendingClient(req);
            if (!methodAllowedForClient(client, provider.name)) {
                return errorPage(res, 403, `Sign-in with ${provider.label} is not available for this application.`);
            }
        }
    } catch (error) {
        return next(error);
    }

    if (linking && !req.session.userId) {
        return res.redirect(303, "/auth/login");
    }

    const secrets = generateSocialSecrets();

    req.session.socialAuth = {
        provider: provider.name,
        state: secrets.state,
        nonce: secrets.nonce,
        codeVerifier: secrets.codeVerifier,
        linkUserId: linking ? req.session.userId : null,
        createdAt: Date.now(),
    };

    req.session.save((error) => {
        if (error) return next(error);
        return res.redirect(303, provider.buildAuthorizationUrl(secrets));
    });
});

/**
 * Step 2: Google sends the browser back here with ?code&state (or ?error).
 */
socialRoutes.get("/:provider/callback", async (req, res, next) => {
    const provider = getProvider(req.params.provider);
    if (!provider) return next();

    try {
        // One-time use: remove it whatever happens next.
        const pending = req.session.socialAuth;
        delete req.session.socialAuth;

        if (
            !pending ||
            pending.provider !== provider.name ||
            Date.now() - pending.createdAt > SOCIAL_SESSION_MAX_AGE_MS ||
            !sameValue(pending.state, req.query.state)
        ) {
            return errorPage(res, 400, "This sign-in attempt expired or is invalid. Please try again.");
        }

        if (typeof req.query.error === "string") {
            return errorPage(res, 400, `Sign-in with ${provider.label} was cancelled or denied.`);
        }

        if (typeof req.query.code !== "string" || !req.query.code) {
            return errorPage(res, 400, "The sign-in response was incomplete. Please try again.");
        }

        // Link mode is only valid for the same logged-in user who started it.
        if (pending.linkUserId && req.session.userId !== pending.linkUserId) {
            return errorPage(res, 400, "Your session changed during sign-in. Please try again.");
        }

        const profile = await provider.fetchProfile({
            code: req.query.code,
            codeVerifier: pending.codeVerifier,
            nonce: pending.nonce,
        });

        const { user } = await resolveUserFromProfile(profile, {
            linkUserId: pending.linkUserId,
        });

        // Link mode (already signed in) is not a new sign-in: nothing to challenge.
        if (pending.linkUserId) {
            const pendingAuthorization = req.session.pendingAuthorization;
            const authMethod = req.session.authMethod;

            return req.session.regenerate((regenerateError) => {
                if (regenerateError) return next(regenerateError);

                req.session.userId = user.id;
                req.session.authMethod = authMethod;
                req.session.pendingAuthorization = pendingAuthorization;

                req.session.save((saveError) => {
                    if (saveError) return next(saveError);
                    return res.redirect(303, pendingAuthorization ? "/oauth/consent" : "/auth/account");
                });
            });
        }

        // A normal sign-in goes through the shared helper, which asks for the
        // second step when the account has two-step verification on.
        return startSession(req, { user, authMethod: provider.name }, (error, result) => {
            if (error) return next(error);
            if (result.mfaRequired) return res.redirect(303, "/auth/mfa");
            return res.redirect(303, result.pendingAuthorization ? "/oauth/consent" : "/auth/account");
        });
    } catch (error) {
        if (error instanceof ProviderError) {
            console.warn(`[social] ${provider.name}: ${error.message}`);
            return errorPage(res, 502, "We could not complete sign-in with the provider. Please try again.");
        }

        if (error instanceof IdentityError) {
            return errorPage(res, error.status, error.message);
        }

        return next(error);
    }
});

export default socialRoutes;
