import { Router } from "express";

import prisma from "../config/prisma.js";
import { sha256Hex } from "../utils/crypto.js";
import { authenticateClient } from "../services/clientAuth.service.js";

const revocationRoutes = Router();

/**
 * LEARN (RFC 7009): "logout" for tokens. A client sends a token it no longer
 * wants valid. Two rules matter:
 *  1. Always answer 200, even for unknown tokens, so the endpoint can't be
 *     used to probe which tokens exist.
 *  2. A client may only revoke ITS OWN tokens.
 * Phase 1 fix: revoking a refresh token now revokes its whole "family".
 * Rotation creates a chain of refresh tokens (A -> B -> C). If only A were
 * revoked, a stolen C would keep working, which defeats the point of logging out.
 */
revocationRoutes.post("/revoke", async (req, res, next) => {
    try {
        const token = req.body?.token;

        if (typeof token !== "string" || !token) {
            return res.status(400).json({ error: "invalid_request" });
        }

        const auth = await authenticateClient(req, "oauth-revoke");

        if (auth.error) {
            if (auth.challenge) res.set("WWW-Authenticate", auth.challenge);
            return res.status(auth.status).json({ error: auth.error });
        }

        const { client } = auth;
        const tokenHash = sha256Hex(token);
        const now = new Date();

        await prisma.accessToken.updateMany({
            where: { tokenHash, oauthClientId: client.id, revokedAt: null },
            data: { revokedAt: now },
        });

        const refreshToken = await prisma.refreshToken.findFirst({
            where: { tokenHash, oauthClientId: client.id },
            select: { familyId: true },
        });

        if (refreshToken) {
            await prisma.refreshToken.updateMany({
                where: {
                    familyId: refreshToken.familyId,
                    oauthClientId: client.id,
                    revokedAt: null,
                },
                data: { revokedAt: now },
            });
        }

        res.set("Cache-Control", "no-store");
        res.set("Pragma", "no-cache");

        return res.status(200).json({});
    } catch (error) {
        next(error);
    }
});

export default revocationRoutes;
