import { randomBytes } from "node:crypto";
import prisma from "../config/prisma.js";
import { sha256Hex } from "../utils/crypto.js";
import { decryptSecret, encryptSecret } from "../utils/secretBox.js";
import { generateSecret, verifyTotp } from "../utils/totp.js";

const RECOVERY_CODE_COUNT = 10;

export { generateSecret };

function newRecoveryCode() {
    // 10 chars from a confusion-free alphabet, shown as xxxxx-xxxxx (~50 bits).
    const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
    const bytes = randomBytes(10);
    const chars = Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
    return `${chars.slice(0, 5)}-${chars.slice(5)}`;
}

const normalizeRecovery = (input) => String(input ?? "").trim().toLowerCase().replace(/\s/g, "");

async function replaceRecoveryCodes(tx, userId) {
    const codes = Array.from({ length: RECOVERY_CODE_COUNT }, newRecoveryCode);

    await tx.mfaRecoveryCode.deleteMany({ where: { userId } });
    await tx.mfaRecoveryCode.createMany({
        data: codes.map((code) => ({ userId, codeHash: sha256Hex(code) })),
    });

    return codes; // shown to the user ONCE
}

/** Confirms the first code from the app, then switches MFA on. Returns recovery codes or null. */
export async function enableMfa(userId, secret, code) {
    if (verifyTotp(secret, code) === null) return null;

    return prisma.$transaction(async (tx) => {
        await tx.user.update({
            where: { id: userId },
            data: {
                mfaSecretEnc: encryptSecret(secret),
                mfaEnabledAt: new Date(),
                mfaLastStep: null,
            },
        });

        return replaceRecoveryCodes(tx, userId);
    });
}

/**
 * Checks a TOTP code OR a recovery code for a user who has MFA on.
 * A TOTP time-slot can be accepted only once (replay protection), enforced by an
 * atomic UPDATE; a recovery code likewise. Returns "totp" | "recovery" | null.
 */
export async function verifySecondFactor(userId, input) {
    const user = await prisma.user.findUnique({ where: { id: userId } });
    if (!user?.mfaEnabledAt || !user.mfaSecretEnc) return null;

    const step = verifyTotp(decryptSecret(user.mfaSecretEnc), input);

    if (step !== null) {
        const claimed = await prisma.user.updateMany({
            where: {
                id: userId,
                OR: [{ mfaLastStep: null }, { mfaLastStep: { lt: step } }],
            },
            data: { mfaLastStep: step },
        });

        return claimed.count === 1 ? "totp" : null;
    }

    const recovery = normalizeRecovery(input);

    if (/^[a-z0-9]{5}-[a-z0-9]{5}$/.test(recovery)) {
        const used = await prisma.mfaRecoveryCode.updateMany({
            where: { userId, codeHash: sha256Hex(recovery), usedAt: null },
            data: { usedAt: new Date() },
        });

        return used.count === 1 ? "recovery" : null;
    }

    return null;
}

export async function disableMfa(userId) {
    await prisma.$transaction([
        prisma.user.update({
            where: { id: userId },
            data: { mfaSecretEnc: null, mfaEnabledAt: null, mfaLastStep: null },
        }),
        prisma.mfaRecoveryCode.deleteMany({ where: { userId } }),
    ]);
}

export function regenerateRecoveryCodes(userId) {
    return prisma.$transaction((tx) => replaceRecoveryCodes(tx, userId));
}

export function countRecoveryCodes(userId) {
    return prisma.mfaRecoveryCode.count({ where: { userId, usedAt: null } });
}
