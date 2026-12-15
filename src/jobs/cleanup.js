import prisma from "../config/prisma.js";

/**
 * LEARN: codes and tokens are only useful until they expire, but the rows stay in
 * the database forever unless something removes them. Left alone the tables grow
 * without limit, slowing queries and keeping stale credential hashes around.
 *
 * We keep expired rows for a grace period before purging them, because they still help:
 *  - an expired refresh token that is replayed should be recognised, not "unknown"
 *  - recent rows help when investigating an incident
 * Rows still within their lifetime are never touched.
 */
const GRACE_MS = 24 * 60 * 60 * 1000; // 1 day

export async function purgeExpired(now = new Date()) {
    const cutoff = new Date(now.getTime() - GRACE_MS);

    const [codes, accessTokens, refreshTokens] = await prisma.$transaction([
        prisma.authorizationCode.deleteMany({ where: { expiresAt: { lt: cutoff } } }),
        prisma.accessToken.deleteMany({ where: { expiresAt: { lt: cutoff } } }),
        prisma.refreshToken.deleteMany({ where: { expiresAt: { lt: cutoff } } }),
    ]);

    return {
        authorizationCodes: codes.count,
        accessTokens: accessTokens.count,
        refreshTokens: refreshTokens.count,
    };
}

const HOUR_MS = 60 * 60 * 1000;

/** Runs once now, then hourly. The timer does not keep the process alive. */
export function startCleanupJob() {
    const run = async () => {
        try {
            const removed = await purgeExpired();
            const total = Object.values(removed).reduce((a, b) => a + b, 0);
            if (total > 0) console.log("[cleanup] purged expired rows", removed);
        } catch (error) {
            console.error("[cleanup] failed", error);
        }
    };

    run();
    const timer = setInterval(run, HOUR_MS);
    timer.unref();
    return timer;
}
