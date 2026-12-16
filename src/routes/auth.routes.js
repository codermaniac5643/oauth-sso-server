import { Router } from "express";
import prisma from "../config/prisma.js";
import {
    hashPassword,
    passwordNeedsRehash,
    verifyLoginPassword,
} from "../services/password.service.js";
import { escapeHtml } from "../utils/html.js";
import { listProviders } from "../providers/index.js";
import { getCsrfToken, isValidCsrfToken } from "../utils/csrf.js";
import { startSession } from "../utils/loginSession.js";
import { sendVerificationEmail } from "../services/emailToken.service.js";
import { IdentityError, unlinkIdentity } from "../services/identity.service.js";
import { getPendingClient, methodAllowedForClient } from "../services/loginPolicy.service.js";

const authRoutes = Router();

function socialButtons(client) {
    return listProviders()
        .filter((provider) => methodAllowedForClient(client, provider.name))
        .map((provider) =>
            `<p><a href="/auth/${escapeHtml(provider.name)}">Continue with ${escapeHtml(provider.label)}</a></p>`
        )
        .join("");
}

function clientBanner(client) {
    if (!client) return "";

    const logo = client.logoUrl
        ? `<img src="${escapeHtml(client.logoUrl)}" alt="" width="48" height="48"> `
        : "";

    return `<p>${logo}Sign in to continue to <strong>${escapeHtml(client.name)}</strong></p>`;
}

function loginPage(csrfToken, message = "", client = null) {
    const showPassword = methodAllowedForClient(client, "password");

    const passwordForm = showPassword ? `
        <form method="post" action="/auth/login">
          <input type="hidden" name="_csrf" value="${csrfToken}">
          <label>Email
            <input type="email" name="email" required autocomplete="email">
          </label>
          <br>
          <label>Password
            <input type="password" name="password" required
                   autocomplete="current-password">
          </label>
          <br>
          <button type="submit">Sign in</button>
        </form>
        <p><a href="/auth/register">Create an account</a> · <a href="/auth/forgot-password">Forgot password?</a></p>` : "";

    return `
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Sign in</title></head>
      <body>
        <h1>Sign in</h1>
        ${clientBanner(client)}
        <p>${escapeHtml(message)}</p>
        ${socialButtons(client)}
        ${passwordForm}
      </body>
    </html>`;
}

authRoutes.get("/register", (req, res) => {
    const csrfToken = getCsrfToken(req);

    res.type("html").send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Create account</title></head>
      <body>
        <h1>Create account</h1>
        <form method="post" action="/auth/register">
          <input type="hidden" name="_csrf" value="${csrfToken}">
          <label>Email
            <input type="email" name="email" required autocomplete="email">
          </label>
          <br>
          <label>Password (at least 12 characters)
            <input type="password" name="password" minlength="12"
                   maxlength="128" required autocomplete="new-password">
          </label>
          <br>
          <button type="submit">Register</button>
        </form>
      </body>
    </html>`);
});

authRoutes.post("/register", async (req, res) => {
    if (!isValidCsrfToken(req, req.body._csrf)) {
        return res.status(403).send("Invalid CSRF token");
    }

    const email =
        typeof req.body.email === "string"
            ? req.body.email.trim().toLowerCase()
            : "";

    const password = req.body.password;

    if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        typeof password !== "string" ||
        password.length < 12 ||
        password.length > 128
    ) {
        return res.status(400).send("Invalid email or password");
    }

    try {
        const created = await prisma.user.create({
            data: {
                email,
                passwordHash: await hashPassword(password),
            },
        });

        // Best effort: a mail problem must not block registration.
        sendVerificationEmail(created).catch((mailError) => {
            console.error("[auth] could not queue verification email", mailError.message);
        });
    } catch (error) {
        if (error.code === "P2002") {
            return res.status(409).send("An account with this email already exists");
        }

        throw error;
    }

    return res.redirect(303, "/auth/login");
});

authRoutes.get("/login", async (req, res, next) => {
    try {
        const client = await getPendingClient(req);
        res.type("html").send(loginPage(getCsrfToken(req), "", client));
    } catch (error) {
        next(error);
    }
});

authRoutes.post("/login", async (req, res, next) => {
    try {
        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const pendingClient = await getPendingClient(req);

        // The login page hides the form, but the server must refuse it too.
        if (!methodAllowedForClient(pendingClient, "password")) {
            return res.status(403).send(loginPage(
                getCsrfToken(req),
                "Password sign-in is not available for this application",
                pendingClient
            ));
        }

        const email =
            typeof req.body.email === "string"
                ? req.body.email.trim().toLowerCase()
                : "";

        const password = req.body.password;

        if (typeof password !== "string" || password.length > 128) {
            return res.status(401).send(loginPage(
                getCsrfToken(req),
                "Invalid email or password",
                pendingClient
            ));
        }

        const user = await prisma.user.findUnique({
            where: { email },
        });

        // Always does one full password check, even for unknown emails (timing).
        const valid = await verifyLoginPassword(password, user?.passwordHash);

        if (!valid) {
            return res.status(401).send(loginPage(
                getCsrfToken(req),
                "Invalid email or password",
                pendingClient
            ));
        }

        // Upgrade an old-parameter hash now, while we hold the plaintext password.
        if (passwordNeedsRehash(user.passwordHash)) {
            try {
                await prisma.user.update({
                    where: { id: user.id },
                    data: { passwordHash: await hashPassword(password) },
                });
            } catch (rehashError) {
                // Never block a valid login because the upgrade failed; it retries next time.
                console.error("[auth] password rehash failed", rehashError);
            }
        }

        startSession(req, { user, authMethod: "password" }, (error, result) => {
            if (error) return next(error);

            if (result.mfaRequired) return res.redirect(303, "/auth/mfa");

            if (result.pendingAuthorization) {
                return res.redirect(303, "/oauth/consent");
            }

            return res.type("html").send(
                'Sign-in successful. <a href="/auth/account">Your account</a>'
            );
        });
    } catch (error) {
        next(error);
    }
});

/**
 * LEARN: the "account" page is where an already-authenticated user links extra
 * sign-in methods. Linking REQUIRES being logged in, which is exactly the proof
 * of ownership that automatic email matching cannot give us.
 */
authRoutes.get("/account", async (req, res, next) => {
    try {
        if (!req.session.userId) {
            return res.redirect(303, "/auth/login");
        }

        const user = await prisma.user.findUnique({
            where: { id: req.session.userId },
            include: { identities: true },
        });

        if (!user) {
            return res.redirect(303, "/auth/login");
        }

        const linked = new Set(user.identities.map((identity) => identity.provider));

        const identityList = user.identities.length
            ? `<ul>${user.identities.map((identity) =>
                `<li>${escapeHtml(identity.provider)} (${escapeHtml(identity.email ?? "no email")})
                   <form method="post" action="/auth/unlink/${escapeHtml(identity.provider)}" style="display:inline">
                     <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
                     <button type="submit">Unlink</button>
                   </form></li>`
            ).join("")}</ul>`
            : "<p>No external accounts linked.</p>";

        const linkButtons = listProviders()
            .filter((provider) => !linked.has(provider.name))
            .map((provider) =>
                `<p><a href="/auth/${escapeHtml(provider.name)}?link=1">Link ${escapeHtml(provider.label)}</a></p>`
            )
            .join("");

        return res.type("html").send(`
    <!doctype html>
    <html>
      <head><meta charset="utf-8"><title>Your account</title></head>
      <body>
        <h1>Your account</h1>
        <p>Email: ${escapeHtml(user.email)}
           (${user.emailVerified ? "verified" : "not verified"})</p>
        ${user.emailVerified ? "" : `<form method="post" action="/auth/verify-email/send">
          <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
          <button type="submit">Send verification email</button>
        </form>`}
        ${user.name ? `<p>Name: ${escapeHtml(user.name)}</p>` : ""}
        ${req.query.message ? `<p><strong>${escapeHtml(String(req.query.message).slice(0, 200))}</strong></p>` : ""}
        <h2>Two-step verification</h2>
        ${user.mfaEnabledAt
            ? `<p>On. <a href="/auth/mfa/recovery-codes">New recovery codes</a> · <a href="/auth/mfa/disable">Turn off</a></p>`
            : `<p>Off. <a href="/auth/mfa/setup">Turn on</a> (recommended)</p>`}
        <h2>Linked sign-in methods</h2>
        ${identityList}
        ${linkButtons}
        <form method="post" action="/auth/logout">
          <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
          <button type="submit">Sign out</button>
        </form>
      </body>
    </html>`);
    } catch (error) {
        return next(error);
    }
});

authRoutes.post("/unlink/:provider", async (req, res, next) => {
    try {
        if (!req.session.userId) {
            return res.redirect(303, "/auth/login");
        }

        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        let message = "Sign-in method removed.";

        try {
            await unlinkIdentity(req.session.userId, req.params.provider);
        } catch (error) {
            if (!(error instanceof IdentityError)) throw error;
            message = error.message;
        }

        return res.redirect(303, `/auth/account?message=${encodeURIComponent(message)}`);
    } catch (error) {
        return next(error);
    }
});

authRoutes.post("/logout", (req, res, next) => {
    if (!isValidCsrfToken(req, req.body._csrf)) {
        return res.status(403).send("Invalid CSRF token");
    }

    req.session.destroy((error) => {
        if (error) return next(error);

        res.clearCookie("oauth.sid", {
            httpOnly: true,
            secure: process.env.NODE_ENV === "production",
            sameSite: "lax",
        });

        return res.redirect(303, "/auth/login");
    });
});

export default authRoutes;