import { Router } from "express";
import QRCode from "qrcode";

import prisma from "../config/prisma.js";
import env from "../config/env.js";
import { escapeHtml } from "../utils/html.js";
import { getCsrfToken, isValidCsrfToken } from "../utils/csrf.js";
import { decryptSecret, encryptSecret } from "../utils/secretBox.js";
import { otpauthUri } from "../utils/totp.js";
import { MFA_PENDING_MAX_AGE_MS } from "../utils/loginSession.js";
import {
    disableMfa,
    enableMfa,
    generateSecret,
    regenerateRecoveryCodes,
    verifySecondFactor,
} from "../services/mfa.service.js";

/**
 * LEARN: two-step verification (MFA). Password = something you KNOW; the code from
 * your phone = something you HAVE. A stolen password alone no longer logs anyone in.
 * Sign-in with MFA has two stages: stage 1 (password / Google / GitHub) leaves the
 * session "half signed in" (`mfaPending`); stage 2 (here) asks for the code.
 */
const mfaRoutes = Router();

const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${escapeHtml(title)}</title></head>
<body><h1>${escapeHtml(title)}</h1>${body}</body></html>`;

// Brute-force guard per ACCOUNT (the per-IP limiter alone could be dodged with many IPs):
// 10 wrong codes in 15 minutes pauses code checking for that account.
// In memory, like the other rate limits (single server).
const failures = new Map();
const FAIL_LIMIT = 10;
const FAIL_WINDOW_MS = 15 * 60 * 1000;

function recentFailures(userId) {
    const now = Date.now();
    const list = (failures.get(userId) ?? []).filter((t) => now - t < FAIL_WINDOW_MS);
    failures.set(userId, list);
    return list;
}

export const resetMfaFailuresForTests = () => failures.clear();

async function checkCode(userId, input) {
    if (recentFailures(userId).length >= FAIL_LIMIT) return { locked: true };

    const method = await verifySecondFactor(userId, input);
    if (!method) recentFailures(userId).push(Date.now());
    else failures.delete(userId);

    return { method };
}

const codeForm = (req, action, label, extra = "") => `
    <form method="post" action="${action}" autocomplete="off">
      <input type="hidden" name="_csrf" value="${getCsrfToken(req)}">
      ${extra}
      <label>${label}
        <input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="20">
      </label>
      <button type="submit">Confirm</button>
    </form>`;

// ------------------------------------------------------------ stage 2 of sign-in

function pendingOrNull(req) {
    const pending = req.session.mfaPending;
    if (!pending || Date.now() - pending.createdAt > MFA_PENDING_MAX_AGE_MS) return null;
    return pending;
}

mfaRoutes.get("/mfa", (req, res) => {
    if (!pendingOrNull(req)) return res.redirect(303, "/auth/login");

    return res.type("html").send(page("Two-step verification", `
        <p>Enter the 6-digit code from your authenticator app, or one of your recovery codes.</p>
        ${codeForm(req, "/auth/mfa", "Code")}`));
});

mfaRoutes.post("/mfa", async (req, res, next) => {
    try {
        const pending = pendingOrNull(req);
        if (!pending) return res.redirect(303, "/auth/login");

        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        const { method, locked } = await checkCode(pending.userId, req.body.code);

        if (!method) {
            pending.attempts += 1;

            // After 5 wrong tries the half-finished sign-in is thrown away.
            if (locked || pending.attempts >= 5) {
                delete req.session.mfaPending;
                return req.session.save(() => res.status(429).type("html").send(page("Too many attempts",
                    '<p>Too many wrong codes. <a href="/auth/login">Start again</a> in a few minutes.</p>')));
            }

            return req.session.save(() => res.status(401).type("html").send(page("Two-step verification", `
                <p>That code was not correct.</p>${codeForm(req, "/auth/mfa", "Code")}`)));
        }

        // Second step passed: now (and only now) the session becomes a real login.
        const pendingAuthorization = req.session.pendingAuthorization;

        req.session.regenerate((error) => {
            if (error) return next(error);

            req.session.userId = pending.userId;
            req.session.authMethod = pending.authMethod;
            req.session.mfaVerified = true;
            req.session.pendingAuthorization = pendingAuthorization;

            req.session.save((saveError) => {
                if (saveError) return next(saveError);
                return res.redirect(303, pendingAuthorization ? "/oauth/consent" : "/auth/account");
            });
        });
    } catch (error) {
        return next(error);
    }
});

// ------------------------------------------------------------ managing MFA (signed in)

function requireLogin(req, res, next) {
    if (!req.session.userId) return res.redirect(303, "/auth/login");
    return next();
}

const recoveryPage = (codes) => page("Save your recovery codes", `
    <p>Each code works <strong>once</strong> if you lose your phone. Store them somewhere safe
    (a password manager). They are shown only now.</p>
    <pre>${codes.map(escapeHtml).join("\n")}</pre>
    <p><a href="/auth/account">Done</a></p>`);

mfaRoutes.get("/mfa/setup", requireLogin, async (req, res, next) => {
    try {
        const user = await prisma.user.findUnique({ where: { id: req.session.userId } });
        if (!user) return res.redirect(303, "/auth/login");
        if (user.mfaEnabledAt) return res.redirect(303, "/auth/account");

        const secret = generateSecret();
        req.session.mfaSetupSecret = encryptSecret(secret); // not in the database until confirmed

        const uri = otpauthUri({ secret, account: user.email, issuer: new URL(env.PUBLIC_BASE_URL).host });
        const qr = await QRCode.toString(uri, { type: "svg", margin: 1, width: 220 });

        return req.session.save(() => res.type("html").send(page("Set up two-step verification", `
            <ol>
              <li>Install an authenticator app (Google Authenticator, Authy, 1Password...).</li>
              <li>Scan this QR code, or type the key by hand: <code>${escapeHtml(secret)}</code></li>
              <li>Enter the 6-digit code the app shows.</li>
            </ol>
            ${qr}
            ${codeForm(req, "/auth/mfa/setup", "6-digit code")}`)));
    } catch (error) {
        return next(error);
    }
});

mfaRoutes.post("/mfa/setup", requireLogin, async (req, res, next) => {
    try {
        if (!isValidCsrfToken(req, req.body._csrf)) {
            return res.status(403).send("Invalid CSRF token");
        }

        if (!req.session.mfaSetupSecret) return res.redirect(303, "/auth/mfa/setup");

        const secret = decryptSecret(req.session.mfaSetupSecret);
        const codes = await enableMfa(req.session.userId, secret, req.body.code);

        if (!codes) {
            return res.status(400).type("html").send(page("Set up two-step verification", `
                <p>That code was not correct. Check the time on your phone and try again.</p>
                <p><a href="/auth/mfa/setup">Try again</a> (you will get a new QR code: scan it again)</p>`));
        }

        delete req.session.mfaSetupSecret;
        req.session.mfaVerified = true;

        return req.session.save(() => res.type("html").send(recoveryPage(codes)));
    } catch (error) {
        return next(error);
    }
});

// Turning MFA off or making new recovery codes needs a valid code: a stolen session alone is not enough.
for (const [path, label] of [["/mfa/disable", "turn off"], ["/mfa/recovery-codes", "make new recovery codes"]]) {
    mfaRoutes.get(path, requireLogin, (req, res) => {
        res.type("html").send(page("Confirm it is you", `
            <p>To ${label}, enter a code from your authenticator app.</p>${codeForm(req, `/auth${path}`, "Code")}`));
    });

    mfaRoutes.post(path, requireLogin, async (req, res, next) => {
        try {
            if (!isValidCsrfToken(req, req.body._csrf)) {
                return res.status(403).send("Invalid CSRF token");
            }

            const { method } = await checkCode(req.session.userId, req.body.code);

            if (!method) {
                return res.status(401).type("html").send(page("Confirm it is you",
                    `<p>That code was not correct.</p>${codeForm(req, `/auth${path}`, "Code")}`));
            }

            if (path === "/mfa/disable") {
                await disableMfa(req.session.userId);
                return res.redirect(303, `/auth/account?message=${encodeURIComponent("Two-step verification is off.")}`);
            }

            return res.type("html").send(recoveryPage(await regenerateRecoveryCodes(req.session.userId)));
        } catch (error) {
            return next(error);
        }
    });
}

export default mfaRoutes;
