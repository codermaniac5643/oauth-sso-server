import { randomBytes } from "node:crypto";
import prisma from "../config/prisma.js";
import env from "../config/env.js";
import { sha256Hex } from "../utils/crypto.js";
import { sendMailInBackground } from "./email.service.js";

export const PURPOSE_VERIFY = "verify_email";
export const PURPOSE_RESET = "reset_password";

const TTL_MS = {
    [PURPOSE_VERIFY]: 24 * 60 * 60 * 1000,
    [PURPOSE_RESET]: 30 * 60 * 1000, // short: a reset link is as powerful as a password
};

/** Creates a token (only its hash is stored) and cancels older unused ones of the same kind. */
export async function createEmailToken(user, purpose) {
    const raw = randomBytes(32).toString("base64url");

    await prisma.$transaction([
        prisma.emailToken.updateMany({
            where: { userId: user.id, purpose, usedAt: null },
            data: { usedAt: new Date() },
        }),
        prisma.emailToken.create({
            data: {
                userId: user.id,
                purpose,
                email: user.email,
                tokenHash: sha256Hex(raw),
                expiresAt: new Date(Date.now() + TTL_MS[purpose]),
            },
        }),
    ]);

    return raw;
}

/** Looks a token up WITHOUT using it (used to show the form). */
export async function peekEmailToken(raw, purpose) {
    if (typeof raw !== "string" || raw.length < 20 || raw.length > 200) return null;

    const token = await prisma.emailToken.findUnique({
        where: { tokenHash: sha256Hex(raw) },
        include: { user: true },
    });

    if (!token || token.purpose !== purpose || token.usedAt || token.expiresAt <= new Date()) {
        return null;
    }

    return token;
}

/**
 * Uses a token exactly once: the UPDATE only matches while usedAt is still null,
 * so two simultaneous clicks cannot both succeed. Returns the token row or null.
 */
export async function consumeEmailToken(raw, purpose) {
    const token = await peekEmailToken(raw, purpose);
    if (!token) return null;

    const claimed = await prisma.emailToken.updateMany({
        where: { id: token.id, usedAt: null, expiresAt: { gt: new Date() } },
        data: { usedAt: new Date() },
    });

    return claimed.count === 1 ? token : null;
}

export async function sendVerificationEmail(user) {
    const raw = await createEmailToken(user, PURPOSE_VERIFY);
    const link = `${env.PUBLIC_BASE_URL}/auth/verify-email?token=${raw}`;

    sendMailInBackground({
        to: user.email,
        subject: "Confirm your email address",
        text: `Confirm that this is your email address by opening:\n\n${link}\n\nThe link works for 24 hours. If you did not create an account, ignore this email.`,
        html: `<p>Confirm that this is your email address:</p><p><a href="${link}">Confirm email</a></p><p>The link works for 24 hours. If you did not create an account, ignore this email.</p>`,
    });
}

export async function sendPasswordResetEmail(user) {
    const raw = await createEmailToken(user, PURPOSE_RESET);
    const link = `${env.PUBLIC_BASE_URL}/auth/reset-password?token=${raw}`;

    sendMailInBackground({
        to: user.email,
        subject: "Reset your password",
        text: `Choose a new password by opening:\n\n${link}\n\nThe link works for 30 minutes. If you did not ask for this, ignore this email; your password stays as it is.`,
        html: `<p>Choose a new password:</p><p><a href="${link}">Reset password</a></p><p>The link works for 30 minutes. If you did not ask for this, ignore this email; your password stays as it is.</p>`,
    });
}
