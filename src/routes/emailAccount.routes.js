import { Router } from "express";

import prisma from "../config/prisma.js";
import { escapeHtml } from "../utils/html.js";
import { getCsrfToken, isValidCsrfToken } from "../utils/csrf.js";
import { hashPassword } from "../services/password.service.js";
import {
    PURPOSE_RESET,
    PURPOSE_VERIFY,
    consumeEmailToken,
    peekEmailToken,
    sendPasswordResetEmail,
    sendVerificationEmail,
} from "../services/emailToken.service.js";

/**
 * LEARN: both flows below follow the same safe pattern.
 *  1. A link with a one-time random token is mailed to the address.
 *  2. Opening the link (GET) only SHOWS a page; it changes nothing. Mail scanners
 *     and link previewers open links automatically, and must not use them up.
 *  3. A button on that page (POST + CSRF) really does the action and burns the token.
 *  4. "Forgot password" answers the same way whether or not the email exists, so it
 *     cannot be used to find out who has an account.
 */
const emailAccountRoutes = Router();

function page(title, body) {
    return `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>
<body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;
}

const linkExpired = page(
    "Link not valid",
    '<p>This link is invalid, expired or already used.</p><p><a href="/auth/forgot-password">Request a new password reset</a> · <a href="/auth/account">Your account</a></p>'
);

// ---------------------------------------------------------------- forgot password

emailAccountRoutes.get("/forgot-password", (req, res) => {
    res.type("html").send(page("Forgot password", `
        <form method="post" action="/auth/forgot-password">
          <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
          <label>Email <input type="email" name="email" required autocomplete="email"></label>
          <button type="submit">Send reset link</button>
        </form>`));
});

emailAccountRoutes.post("/forgot-password", async (req, res, next) => {
    try {
        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const email = typeof req.body.email === "string"
            ? req.body.email.trim().toLowerCase().slice(0, 254)
            : "";

        const user = email ? await prisma.user.findUnique({ where: { email } }) : null;

        if (user) {
            await sendPasswordResetEmail(user);
        }

        // Identical answer for known and unknown emails.
        return res.type("html").send(page("Check your email",
            "<p>If an account exists for that address, a reset link is on its way. It works for 30 minutes.</p>"));
    } catch (error) {
        return next(error);
    }
});

// ---------------------------------------------------------------- reset password

function resetForm(req, token, message = "") {
    return page("Choose a new password", `
        <p>${escapeHtml(message)}</p>
        <form method="post" action="/auth/reset-password">
          <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
          <input type="hidden" name="token" value="${escapeHtml(token)}">
          <label>New password (at least 12 characters)
            <input type="password" name="password" minlength="12" maxlength="128"
                   required autocomplete="new-password"></label>
          <button type="submit">Change password</button>
        </form>`);
}

emailAccountRoutes.get("/reset-password", async (req, res, next) => {
    try {
        const token = String(req.query.token ?? "");
        if (!(await peekEmailToken(token, PURPOSE_RESET))) {
            return res.status(400).type("html").send(linkExpired);
        }

        return res.type("html").send(resetForm(req, token));
    } catch (error) {
        return next(error);
    }
});

emailAccountRoutes.post("/reset-password", async (req, res, next) => {
    try {
        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const rawToken = String(req.body.token ?? "");
        const password = req.body.password;

        if (!(await peekEmailToken(rawToken, PURPOSE_RESET))) {
            return res.status(400).type("html").send(linkExpired);
        }

        // Check the password BEFORE using up the token, so a typo does not waste the link.
        if (typeof password !== "string" || password.length < 12 || password.length > 128) {
            return res.status(400).type("html").send(
                resetForm(req, rawToken, "The password must be 12 to 128 characters long."));
        }

        const token = await consumeEmailToken(rawToken, PURPOSE_RESET);
        if (!token) {
            return res.status(400).type("html").send(linkExpired);
        }

        const now = new Date();
        const userId = token.userId;

        await prisma.$transaction([
            prisma.user.update({
                where: { id: userId },
                data: {
                    passwordHash: await hashPassword(password),
                    // Opening the mailed link proves control of the address, but only if
                    // the address has not changed since the link was sent.
                    ...(token.user.email === token.email ? { emailVerified: true } : {}),
                },
            }),
            // Whoever knew the old password (or had a stolen session/token) is cut off.
            prisma.refreshToken.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt: now } }),
            prisma.accessToken.updateMany({ where: { userId, revokedAt: null }, data: { revokedAt: now } }),
            prisma.$executeRaw`DELETE FROM sessions.session WHERE sess->>'userId' = ${userId}`,
        ]);

        return res.type("html").send(page("Password changed",
            '<p>Your password was changed and all other sessions and app tokens were signed out.</p><p><a href="/auth/login">Sign in</a></p>'));
    } catch (error) {
        return next(error);
    }
});

// ---------------------------------------------------------------- verify email

emailAccountRoutes.post("/verify-email/send", async (req, res, next) => {
    try {
        if (!req.session.userId) return res.redirect(303, "/auth/login");

        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const user = await prisma.user.findUnique({ where: { id: req.session.userId } });
        if (user && !user.emailVerified) {
            await sendVerificationEmail(user);
        }

        return res.redirect(303, `/auth/account?message=${encodeURIComponent("Verification email sent. Check your inbox.")}`);
    } catch (error) {
        return next(error);
    }
});

emailAccountRoutes.get("/verify-email", async (req, res, next) => {
    try {
        const token = String(req.query.token ?? "");
        if (!(await peekEmailToken(token, PURPOSE_VERIFY))) {
            return res.status(400).type("html").send(linkExpired);
        }

        return res.type("html").send(page("Confirm your email", `
            <form method="post" action="/auth/verify-email">
              <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
              <input type="hidden" name="token" value="${escapeHtml(token)}">
              <button type="submit">Confirm my email address</button>
            </form>`));
    } catch (error) {
        return next(error);
    }
});

emailAccountRoutes.post("/verify-email", async (req, res, next) => {
    try {
        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const token = await consumeEmailToken(String(req.body.token ?? ""), PURPOSE_VERIFY);

        if (!token || token.user.email !== token.email) {
            return res.status(400).type("html").send(linkExpired);
        }

        await prisma.user.update({ where: { id: token.userId }, data: { emailVerified: true } });

        return res.type("html").send(page("Email confirmed",
            '<p>Thank you, your email address is confirmed.</p><p><a href="/auth/account">Your account</a></p>'));
    } catch (error) {
        return next(error);
    }
});

export default emailAccountRoutes;
